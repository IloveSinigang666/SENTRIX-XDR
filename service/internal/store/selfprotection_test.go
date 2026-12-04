package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// G2: the watchdog self-ingests a telemetry_gap event -> detection fires.
func TestTelemetryGap(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"lastEventAt": now.Add(-5 * time.Minute).Format(time.RFC3339),
		"silenceSec":  300,
		"source":      "watchdog",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "telemetry_gap", TS: &now, Label: "telemetry_gap", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Security telemetry stopped flowing" {
			return
		}
	}
	t.Fatalf("telemetry-gap detection missing: %+v", dets)
}

// G3: SCM reported the EDR service terminating unexpectedly (7034).
func TestServiceStoppedTamper(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"provider": "Service Control Manager",
		"eventId":  7034,
		"param1":   "aegis-edr",
		"param2":   "1",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "system_event", TS: &now, Label: "service crashed", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Security service was stopped or crashed" {
			return
		}
	}
	t.Fatalf("service-stopped detection missing: %+v", dets)
}

// G4: Sysmon logged its own state change to Stopped.
func TestSysmonStopped(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"provider": "Microsoft-Windows-Sysmon",
		"eventId":  4,
		"State":    "Stopped",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "sysmon_state", TS: &now, Label: "sysmon stopped", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Sysmon was stopped or reconfigured" {
			return
		}
	}
	t.Fatalf("sysmon-state detection missing: %+v", dets)
}

// G5: Security 1102 - audit log cleared.
func TestLogCleared(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"provider": "Microsoft-Windows-Eventlog",
		"eventId":  1102,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "audit_cleared", TS: &now, Label: "audit cleared", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Security log was cleared" {
			return
		}
	}
	t.Fatalf("log-cleared detection missing: %+v", dets)
}
