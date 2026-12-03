package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func openTest(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestIdentityIsIdempotent(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	host := HostInfo{Hostname: "test-pc", OS: "windows", Arch: "amd64"}

	user, ep, err := db.EnsureLocalIdentity(ctx, host)
	if err != nil {
		t.Fatalf("first bootstrap: %v", err)
	}
	if user.Role != "admin" || user.Email == "" {
		t.Fatalf("unexpected user: %+v", user)
	}
	if ep.Hostname != "test-pc" || ep.Status != "online" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}

	user2, ep2, err := db.EnsureLocalIdentity(ctx, host)
	if err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	if user2.ID != user.ID || ep2.ID != ep.ID {
		t.Fatalf("bootstrap created duplicate rows: %+v %+v", user2, ep2)
	}
}

func TestEventsAndOverview(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, err := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	n, err := db.CreateEvents(ctx, []Event{
		{EndpointID: ep.ID, Type: "process_create", Label: "notepad.exe", Payload: json.RawMessage(`{"Pid":"1"}`)},
		{EndpointID: ep.ID, Type: "net_connect", Label: "outbound", Payload: json.RawMessage(`{"DestinationIp":"10.0.0.1"}`)},
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if n != 2 {
		t.Fatalf("want 2 rows, got %d", n)
	}

	items, total, err := db.ListEvents(ctx, EventFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if total != 2 || len(items) != 2 {
		t.Fatalf("want 2 events, got total=%d len=%d", total, len(items))
	}
	if items[0].Hostname != "test-pc" {
		t.Fatalf("hostname not joined: %+v", items[0])
	}

	filtered, total, err := db.ListEvents(ctx, EventFilter{Type: "net_connect"})
	if err != nil || total != 1 || filtered[0].Type != "net_connect" {
		t.Fatalf("type filter failed: %v total=%d", err, total)
	}

	// Case-insensitive label search (SQLite LIKE defaults to ASCII-insensitive,
	// but keep the explicit check meaningful).
	if _, total, err := db.ListEvents(ctx, EventFilter{Q: "NOTEPAD"}); err != nil || total != 1 {
		t.Fatalf("search failed: %v total=%d", err, total)
	}

	ov, err := db.Overview(ctx)
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if ov.EndpointsTotal != 1 || ov.Events24h != 2 {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	if len(ov.EventsByHour) != 24 {
		t.Fatalf("want 24 hourly buckets, got %d", len(ov.EventsByHour))
	}
}
