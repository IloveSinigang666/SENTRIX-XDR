package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// Dual-source test: a confirmed Toolhelp-vs-NtQuery discrepancy must produce
// the critical "Process hidden from a system enumeration API" detection.
func TestProcessHiding(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Pid":        "4242",
		"Image":      `C:\Users\rene\mal\rootkit.exe`,
		"HiddenFrom": "toolhelp",
		"FirstSeen":  now.Add(-time.Minute).Format(time.RFC3339),
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_hiding", TS: &now, Label: "rootkit hidden", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, _, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Process hidden from a system enumeration API" {
			return
		}
	}
	t.Fatalf("process-hiding detection missing: %+v", dets)
}

// An excluded image must not fire the process-hiding detector.
func TestProcessHidingExcluded(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	if _, err := db.CreateExclusion(ctx, "image", "GHelper.exe", "known good"); err != nil {
		t.Fatalf("exclusion: %v", err)
	}

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Pid":        "500",
		"Image":      `C:\Tools\GHelper\GHelper.exe`,
		"HiddenFrom": "ntquery",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_hiding", TS: &now, Label: "ghelper", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, total, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Process hidden from a system enumeration API" {
			t.Fatalf("excluded image still fired: %+v", d)
		}
	}
	_ = total
}
