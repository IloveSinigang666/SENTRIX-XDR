package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// Phase 3: detections on DIFFERENT endpoints whose evidence references the
// same user entity merge into one "Linked activity via user:..." incident.
func TestEntityCorrelationAcrossEndpoints(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "WS-01"})
	engine := detect.New(db)

	// a second endpoint (lab fleet / multi-host story)
	ep2ID := "11111111-2222-3333-4444-555555555555"
	if _, err := db.sql.ExecContext(ctx,
		`INSERT OR IGNORE INTO endpoints (id, hostname, os, status, enrolled_at, agent_token_hash)
		 VALUES (?, 'WS-02', 'windows', 'online', ?, 'x')`,
		ep2ID, Now()); err != nil {
		t.Fatalf("second endpoint: %v", err)
	}

	now := time.Now().UTC()
	// endpoint 1: unsigned process called out (evidence carries the user)
	ev1, _ := json.Marshal(map[string]any{
		"Pid": "5001", "Image": `C:\Users\rene\Downloads\svch0st.exe`,
		"Signed": false, "User": `RENE\rene`,
		"DestinationIp": "45.33.32.156", "DestinationPort": "4444",
	})
	con1, _ := json.Marshal(map[string]any{
		"Pid": "5001", "Image": `C:\Users\rene\Downloads\svch0st.exe`,
		"User": `RENE\rene`, "DestinationIp": "45.33.32.156", "DestinationPort": "4444",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "dropped", Payload: ev1},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "reverse shell", Payload: con1},
	}, false); err != nil {
		t.Fatalf("ingest ep1: %v", err)
	}

	// endpoint 2: failed logons for the same user (brute force signal)
	for i := 0; i < 12; i++ {
		ev2, _ := json.Marshal(map[string]any{
			"TargetUserName": `RENE\rene`, "WorkstationName": "WS-02", "EventID": 4625,
		})
		at := now.Add(time.Duration(i) * 30 * time.Second)
		if _, err := db.CreateEvents(ctx, []EventIn{
			{EndpointID: ep2ID, Type: "logon_failed", TS: &at, Label: "logon failed", Payload: ev2},
		}, false); err != nil {
			t.Fatalf("ingest ep2: %v", err)
		}
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	dets, total, _ := db.ListDetections(ctx, "", "", "", 50, 0)
	if total < 2 {
		t.Fatalf("expected at least 2 detections (callout + brute force), got %d", total)
	}
	_ = dets

	inc, _, _ := db.ListIncidents(ctx, "", 20, 0)
	linked := false
	for _, i := range inc {
		if len(i.Title) > 0 && i.Title[:19] == "Linked activity via" {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("cross-endpoint entity incident missing; incidents: %+v", inc)
	}
}
