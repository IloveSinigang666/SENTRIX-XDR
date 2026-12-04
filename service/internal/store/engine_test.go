package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

func runEngine(t *testing.T, db *DB) *detect.Engine {
	t.Helper()
	return detect.New(db)
}

func TestEngineServiceInstallRuleFires(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := runEngine(t, db)

	// synthetic 7045 service-install event (the seeded rule matches it)
	now := time.Now().UTC()
	if _, err := db.CreateEvents(ctx, []EventIn{{
		EndpointID: ep.ID, Type: "system_event", TS: &now,
		Label: "Service installed", Payload: json.RawMessage(`{"eventId":"7045","ServiceName":"evilsvc"}`),
	}}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}

	dets, total, err := db.ListDetections(ctx, "", "", "", 10, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if total != 1 {
		t.Fatalf("want 1 detection, got %d", total)
	}
	d := dets[0]
	if d.RuleID == nil || *d.RuleID != "rule-7045-service-install" {
		t.Fatalf("wrong rule: %+v", d.RuleID)
	}
	if d.Sev != "medium" || d.Status != "new" {
		t.Fatalf("unexpected detection: %+v", d)
	}

	// risk rescore: one medium = 10 points
	e2, _ := db.EndpointByID(ctx, ep.ID)
	if e2.Risk != 10 {
		t.Fatalf("risk not updated: %d", e2.Risk)
	}

	// idempotent: second run must not duplicate the detection
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if _, total, _ := db.ListDetections(ctx, "", "", "", 10, 0); total != 1 {
		t.Fatalf("detection duplicated: %d", total)
	}
}

func TestEngineThresholdAndCorrelation(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := runEngine(t, db)

	// two service installs -> two open detections -> correlate into one incident
	now := time.Now().UTC()
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "system_event", TS: &now, Label: "svc1",
			Payload: json.RawMessage(`{"eventId":"7045","ServiceName":"a"}`)},
		{EndpointID: ep.ID, Type: "security_event", TS: &now, Label: "audit clear",
			Payload: json.RawMessage(`{"eventId":"1102"}`)},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	// threshold rule: 5 application errors in 30 minutes (seeded rule)
	for i := 0; i < 5; i++ {
		if _, err := db.CreateEvents(ctx, []EventIn{{
			EndpointID: ep.ID, Type: "app_event", TS: &now, Label: "app crash",
			Payload: json.RawMessage(`{"provider":"Application Error"}`),
		}}, false); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, total, _ := db.ListDetections(ctx, "", "", "", 20, 0)
	if total < 3 {
		t.Fatalf("want >=3 detections (2 rules + threshold), got %d", total)
	}

	// the two rule-based detections correlate into one incident
	incs, itotal, err := db.ListIncidents(ctx, "", 10, 0)
	if err != nil || itotal != 1 {
		t.Fatalf("correlation: incidents=%d err=%v", itotal, err)
	}
	if incs[0].Sev != "high" { // escalated to the highest open detection sev
		t.Fatalf("incident sev: %s", incs[0].Sev)
	}

	// resolving everything decays risk: the threshold arm re-fires while the
	// burst window is still active (lab semantics), so clear the events too
	for _, d := range dets {
		if _, err := db.SetDetectionStatus(ctx, d.ID, "resolved"); err != nil {
			t.Fatalf("resolve: %v", err)
		}
	}
	if _, err := db.PurgeEvents(ctx, PurgeScope{}); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	e2, _ := db.EndpointByID(ctx, ep.ID)
	if e2.Risk != 0 {
		t.Fatalf("risk did not decay: %d", e2.Risk)
	}
}

func TestEngineIocMatch(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := runEngine(t, db)

	// outbound connection to the seeded lab IOC 185.220.101.47
	now := time.Now().UTC()
	if _, err := db.CreateEvents(ctx, []EventIn{{
		EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "beacon",
		Payload: json.RawMessage(`{"DestinationIp":"185.220.101.47","DestinationPort":"443"}`),
	}}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	// the sweep detection (no rule) plus the seeded in_iocs rule detection
	dets, _, err := db.ListDetections(ctx, "", "critical", "", 10, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	sweep := 0
	for _, d := range dets {
		if d.Title == "IOC match: outbound connection" {
			sweep++
			if d.RuleID != nil {
				t.Fatalf("sweep detection should have no rule: %+v", d.RuleID)
			}
		}
	}
	if sweep != 1 {
		t.Fatalf("want exactly 1 IOC sweep detection, got %d", sweep)
	}
	e2, _ := db.EndpointByID(ctx, ep.ID)
	if e2.Risk < 40 { // critical = 40 points per detection
		t.Fatalf("risk not updated: %d", e2.Risk)
	}
}

func TestEnginePokeDoesNotBlock(t *testing.T) {
	engine := runEngine(t, openTest(t))
	// pokes must never block, even without a running Start loop
	for i := 0; i < 10; i++ {
		engine.Poke()
	}
}
