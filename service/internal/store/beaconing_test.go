package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// helper: one net_connect event to a destination at a given time
func ingestConn(t *testing.T, db *DB, ctx context.Context, ep Endpoint, image, ip, port string, at time.Time) {
	t.Helper()
	ev, _ := json.Marshal(map[string]any{
		"Pid":            itoa(int(at.UnixNano() % 100000)),
		"Image":          image,
		"Signed":         false,
		"DestinationIp":  ip,
		"DestinationPort": port,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "net_connect", TS: &at, Label: "conn", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

// 8 connections to one destination at a steady 60s cadence -> beaconing fires.
func TestBeaconingFires(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	start := time.Now().UTC().Add(-10 * time.Minute)
	for i := 0; i < 8; i++ {
		ingestConn(t, db, ctx, ep, `C:\Users\rene\Downloads\svch0st.exe`, "45.33.32.156", "443",
			start.Add(time.Duration(i)*60*time.Second))
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDetection(t, db, ctx, "C2 beaconing pattern") {
		t.Fatalf("beaconing detection missing for steady 60s cadence")
	}
}

// bursty browser traffic (random-ish gaps) must NOT trip the detector.
func TestBurstyTrafficNotFlagged(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	start := time.Now().UTC().Add(-10 * time.Minute)
	gaps := []time.Duration{1, 2, 45, 3, 120, 4, 7, 90} // seconds - bursts, not cadence
	at := start
	for _, g := range gaps {
		at = at.Add(g * time.Second)
		ingestConn(t, db, ctx, ep, `C:\Program Files\app.exe`, "104.18.32.7", "443", at)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasDetection(t, db, ctx, "C2 beaconing pattern") {
		t.Fatalf("bursty traffic flagged as beaconing")
	}
}
