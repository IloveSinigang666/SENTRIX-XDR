package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// The hidden-consumer test: total CPU is high while the visible process
// table explains almost none of it -> critical "hidden process" detection.
func TestHiddenResourceConsumer(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	hm, _ := json.Marshal(map[string]any{"cpuPct": 90.0, "memPct": 60.0})
	proc, _ := json.Marshal(map[string]any{
		"Pid": "100", "Image": `C:\Windows\explorer.exe`, "cpuPct": 3.0,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "host_metrics", TS: &now, Label: "heartbeat", Payload: hm},
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "explorer", Payload: proc},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, total, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	found := false
	for _, d := range dets {
		if d.Title == "Hidden process consuming resources" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hidden-consumer detection missing (%d critical): %+v", total, dets)
	}
}

// The evasion test: an unsigned user-path process exits right after Task
// Manager starts and respawns -> critical "hides when Task Manager opens".
func TestEvasionSelfTermination(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	tm := time.Now().UTC()
	exitAt := tm.Add(3 * time.Second)
	respawnAt := tm.Add(6 * time.Second)
	origAt := tm.Add(-time.Hour)

	tmProc, _ := json.Marshal(map[string]any{"Pid": "100", "Image": `C:\Windows\System32\taskmgr.exe`, "Signed": true})
	oldProc, _ := json.Marshal(map[string]any{"Pid": "555", "Image": `C:\Users\rene\mal\svc.exe`, "Signed": false})
	exitEv, _ := json.Marshal(map[string]any{"Pid": "555", "Image": `C:\Users\rene\mal\svc.exe`, "exit": true})
	newProc, _ := json.Marshal(map[string]any{"Pid": "556", "Image": `C:\Users\rene\mal\svc.exe`, "Signed": false})

	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &tm, Label: "taskmgr", Payload: tmProc},
		{EndpointID: ep.ID, Type: "process_exit", TS: &exitAt, Label: "svc exited", Payload: exitEv},
		{EndpointID: ep.ID, Type: "process_create", TS: &respawnAt, Label: "svc respawn", Payload: newProc},
		// the original creation, before taskmgr started
		{EndpointID: ep.ID, Type: "process_create", TS: &origAt, Label: "svc orig", Payload: oldProc},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, _, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	found := false
	for _, d := range dets {
		if d.Title == "Process hides when Task Manager opens" {
			found = true
		}
	}
	if !found {
		t.Fatalf("evasion detection missing")
	}
}

// The respawn-loop test: the same image recreated 3 times in 30 minutes.
func TestRespawnLoop(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	var events []EventIn
	for i, pid := range []string{"7001", "7002", "7003"} {
		p, _ := json.Marshal(map[string]any{
			"Pid": pid, "Image": `C:\Users\rene\watchdog\beacon.exe`, "Signed": false,
		})
		events = append(events, EventIn{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "beacon", Payload: p})
		_ = i
	}
	if _, err := db.CreateEvents(ctx, events, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	found := false
	for _, d := range dets {
		if d.Title == "Watchdog respawn loop detected" {
			found = true
		}
	}
	if !found {
		t.Fatalf("respawn-loop detection missing: %+v", dets)
	}
}

// The resource-hog test: unsigned user-path process at 80% CPU.
func TestResourceHog(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	proc, _ := json.Marshal(map[string]any{
		"Pid": "8000", "Image": `C:\Users\rene\miner.exe`, "Signed": false, "cpuPct": 80.0,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "miner", Payload: proc},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, _, _ := db.ListDetections(ctx, "", "medium", "", 10, 0)
	found := false
	for _, d := range dets {
		if d.Title == "Suspicious process consuming excessive resources" {
			found = true
		}
	}
	if !found {
		t.Fatalf("resource-hog detection missing: %+v", dets)
	}
}
