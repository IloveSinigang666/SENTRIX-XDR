package collector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"aegis/agent/agent"
	"aegis/service/internal/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSQLiteSinkIngestAndHeartbeat(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	_, ep, err := db.EnsureLocalIdentity(ctx, store.HostInfo{Hostname: "test-pc"})
	if err != nil {
		t.Fatalf("identity: %v", err)
	}

	sink := &sqliteSink{db: db, endpointID: ep.ID}
	if err := sink.Heartbeat(ctx, agent.Metrics{CPUPct: 12.5, MemPct: 40, DiskPct: 66, UptimeSec: 999}, "0.2.0"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	got, err := db.EndpointByID(ctx, ep.ID)
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	if got.Status != "online" || got.UptimeSeconds != 999 || got.AgentVersion != "0.2.0" {
		t.Fatalf("heartbeat not applied: %+v", got)
	}
	if got.CPUPct == nil || *got.CPUPct < 12 || *got.CPUPct > 13 {
		t.Fatalf("cpu not recorded: %+v", got.CPUPct)
	}

	now := time.Now().UTC()
	if err := sink.Ingest(ctx, []agent.InEvent{
		{Type: "process_create", Label: "notepad.exe", TS: &now,
			Payload: map[string]any{"Pid": "123", "Image": "notepad.exe"}},
		{Type: "net_connect", Label: "out", TS: &now,
			Payload: map[string]any{"DestinationIp": "1.1.1.1"}},
	}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	events, total, err := db.ListEvents(ctx, store.EventFilter{})
	if err != nil || total != 2 || len(events) != 2 {
		t.Fatalf("events: total=%d len=%d err=%v", total, len(events), err)
	}
	for _, e := range events {
		if e.IsSynthetic {
			t.Fatal("collector telemetry must not be flagged synthetic")
		}
		if e.EndpointID != ep.ID {
			t.Fatalf("endpoint not stamped: %+v", e)
		}
	}
}

func TestCollectorResumesBookmarks(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, store.HostInfo{Hostname: "test-pc"})

	// persist a cursor as if a previous run had collected
	if err := db.SetBookmarks(ctx, map[string]uint64{"Microsoft-Windows-Sysmon/Operational": 555}); err != nil {
		t.Fatalf("seed bookmark: %v", err)
	}

	c := New(db, ep, store.HostInfo{Hostname: "test-pc"}, time.Second)
	if c.bookmarks["Microsoft-Windows-Sysmon/Operational"] != 555 {
		t.Fatalf("bookmark not restored: %+v", c.bookmarks)
	}

	// one full cycle stores a heartbeat (host_metrics) without errors, even
	// though no event-log channels exist in the test environment.
	c.Once = true
	if err := c.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	events, _, _ := db.ListEvents(ctx, store.EventFilter{})
	if len(events) == 0 {
		t.Fatal("expected at least the host_metrics event")
	}
}
