package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// The exclusion allowlist: a known-benign unsigned tool (GHelper pattern -
// user-writable path + callout) must not fire, while a non-excluded one does.
func TestExclusionsSuppressBehavioralDetectors(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	if _, err := db.CreateExclusion(ctx, "image", "GHelper.exe", "ASUS utility - known good"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	now := time.Now().UTC()
	mk := func(pid, image, dest string) []EventIn {
		proc, _ := json.Marshal(map[string]any{
			"Pid": pid, "Image": image, "User": "RENE", "Signed": false,
		})
		conn, _ := json.Marshal(map[string]any{
			"Pid": pid, "DestinationIp": dest, "DestinationPort": "443",
		})
		return []EventIn{
			{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: image, Payload: proc},
			{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "conn", Payload: conn},
		}
	}

	// excluded process: no detections
	if _, err := db.CreateEvents(ctx, mk("6001", `C:\Users\rene\GHelper\GHelper.exe`, "1.2.3.4"), false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, total, _ := db.ListDetections(ctx, "", "", "", 10, 0); total != 0 {
		t.Fatalf("excluded process fired: %d detections", total)
	}

	// non-excluded process: fires
	if _, err := db.CreateEvents(ctx, mk("6002", `C:\Users\rene\GHelper\evil.exe`, "5.6.7.8"), false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, total, _ := db.ListDetections(ctx, "", "", "", 10, 0); total != 1 {
		t.Fatalf("non-excluded process did not fire: %d", total)
	}
}

// The reverse-shell acceptance test: an unsigned exe phones home to an
// attacker IP -> critical detection (and, with a second signal, an incident).
// A NEW attack instance (new pid) opens a NEW detection even while the first
// is open - dedup is per process instance, not per endpoint.
func TestBehavioralUnsignedNet(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	proc := map[string]any{
		"Pid": "7777", "Image": `C:\Users\rene\Downloads\svc.exe`,
		"User": "RENE", "Signed": false, "CommandLine": `svc.exe`,
		"source": "process_snapshot", "snapshot": "true",
	}
	conn := map[string]any{
		"Pid": "7777", "DestinationIp": "10.66.66.10", "DestinationPort": "4444", "Protocol": "tcp",
	}
	procJSON, _ := json.Marshal(proc)
	connJSON, _ := json.Marshal(conn)
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "svc.exe", Payload: procJSON},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "svc.exe -> 10.66.66.10:4444", Payload: connJSON},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}

	dets, total, err := db.ListDetections(ctx, "", "critical", "", 10, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if total != 1 {
		t.Fatalf("want 1 critical behavioral detection, got %d", total)
	}
	d := dets[0]
	if d.RuleID == nil || *d.RuleID != detect.BuiltinUnsignedNet {
		t.Fatalf("wrong rule: %+v", d.RuleID)
	}
	var ev struct {
		Process struct {
			Pid    string `json:"pid"`
			Image  string `json:"image"`
			Signed bool   `json:"signed"`
		} `json:"process"`
		Connection struct {
			Destination string `json:"destination"`
			Port        string `json:"port"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(d.Evidence, &ev); err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if ev.Process.Pid != "7777" || ev.Connection.Destination != "10.66.66.10" || ev.Process.Signed {
		t.Fatalf("evidence wrong: %s", d.Evidence)
	}

	// risk jumped: critical (40) + the Downloads-path detector (25) = 65
	e2, _ := db.EndpointByID(ctx, ep.ID)
	if e2.Risk < 40 {
		t.Fatalf("risk not updated: %d", e2.Risk)
	}

	// idempotent across ticks
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if _, total, _ := db.ListDetections(ctx, "", "critical", "", 10, 0); total != 1 {
		t.Fatalf("detection duplicated on re-evaluation: %d", total)
	}

	// a NEW attack instance (new pid) opens a NEW detection even while the
	// first is still open - every attack attempt streams to SOAR/webhooks
	now2 := time.Now().UTC()
	proc2, _ := json.Marshal(map[string]any{
		"Pid": "9100", "Image": `C:\Users\rene\Downloads\svc2.exe`,
		"User": "RENE", "Signed": false, "source": "process_snapshot", "snapshot": "true",
	})
	conn2, _ := json.Marshal(map[string]any{
		"Pid": "9100", "DestinationIp": "10.66.66.10", "DestinationPort": "4445",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now2, Label: "svc2.exe", Payload: proc2},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now2, Label: "svc2.exe -> 10.66.66.10:4445", Payload: conn2},
	}, false); err != nil {
		t.Fatalf("ingest 2: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("third run: %v", err)
	}
	if _, total, _ := db.ListDetections(ctx, "", "critical", "", 10, 0); total != 2 {
		t.Fatalf("new instance must open a new detection: got %d", total)
	}
}

func TestPurgeFindings(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})

	// seed a detection + an incident directly
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO detections
		(id, endpoint_id, sev, status, title, evidence, ts, updated_at)
		VALUES ('d-x', ?, 'high', 'new', 't', '[]', ?, ?)`, ep.ID, Now(), Now()); err != nil {
		t.Fatalf("seed det: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO incidents
		(id, title, sev, status, endpoint_ids, detection_ids, summary, timeline, notes, opened_at, updated_at)
		VALUES ('i-x', 't', 'high', 'open', '[]', '[]', '', '[]', '[]', ?, ?)`, Now(), Now()); err != nil {
		t.Fatalf("seed inc: %v", err)
	}

	dets, incs, err := db.PurgeFindings(ctx)
	if err != nil || dets != 1 || incs != 1 {
		t.Fatalf("purge: dets=%d incs=%d err=%v", dets, incs, err)
	}
	if _, itotal, _ := db.ListDetections(ctx, "", "", "", 10, 0); itotal != 0 {
		t.Fatalf("detections survived: %d", itotal)
	}
	if _, itotal, _ := db.ListIncidents(ctx, "", 10, 0); itotal != 0 {
		t.Fatalf("incidents survived: %d", itotal)
	}
}

func TestBehavioralUserPathAndCmdline(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	mk := func(pid, image, cmdline string) EventIn {
		p := map[string]any{"Pid": pid, "Image": image, "CommandLine": cmdline}
		j, _ := json.Marshal(p)
		return EventIn{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: image, Payload: j}
	}
	if _, err := db.CreateEvents(ctx, []EventIn{
		mk("5001", `C:\Users\rene\AppData\Local\Temp\dropper.exe`, `dropper.exe`),
		mk("5002", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell -enc SQBFAFgA(`),
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	// userpath (high) + cmdline (high) -> correlated into one incident
	incs, itotal, err := db.ListIncidents(ctx, "", 10, 0)
	if err != nil || itotal != 1 {
		t.Fatalf("incidents: %d err=%v", itotal, err)
	}
	if incs[0].Sev != "high" {
		t.Fatalf("incident sev: %s", incs[0].Sev)
	}

	// disabling a builtin rule stops its detector: clear state AND events (the
	// cmdline detector legitimately re-evaluates anything still in its window)
	if _, err := db.SetRuleEnabled(ctx, detect.BuiltinUserPathExec, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `DELETE FROM detections`); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `DELETE FROM incidents`); err != nil {
		t.Fatalf("clear inc: %v", err)
	}
	if _, err := db.PurgeEvents(ctx, PurgeScope{}); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if _, err := db.CreateEvents(ctx, []EventIn{
		mk("5003", `C:\Users\rene\AppData\Local\Temp\dropper2.exe`, `dropper2.exe`),
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, total, _ := db.ListDetections(ctx, "", "", "", 20, 0)
	if total != 0 {
		for _, d := range dets {
			t.Logf("unexpected detection: %s (rule %v)", d.Title, d.RuleID)
		}
		t.Fatalf("disabled builtin rule still fired: %d detections", total)
	}
}
