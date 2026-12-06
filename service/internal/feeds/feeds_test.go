package feeds

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aegis/service/internal/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(t.TempDir() + `\feeds.db`)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The authentik poller must fetch events with the bearer token, map
// login/login_failed to idp_* types, and advance the cursor so events are
// ingested exactly once.
func TestPollAuthentik(t *testing.T) {
	var seenAuth string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		seenAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{
					"pk": 3, "action": "login_failed", "created": "2026-12-06T10:00:03Z",
					"client_ip": "203.0.113.9", "user": map[string]any{"username": "RENE\\rene"},
				},
				{
					"pk": 2, "action": "login", "created": "2026-12-06T10:00:01Z",
					"client_ip": "192.168.1.50", "user": map[string]any{"username": "RENE\\rene"},
				},
				{
					"pk": 1, "action": "login", "created": "2026-12-05T09:00:00Z", // older than cursor
					"client_ip": "192.168.1.50", "user": map[string]any{"username": "RENE\\rene"},
				},
			},
		})
	}))
	defer srv.Close()

	db := openDB(t)
	ctx := context.Background()
	_, ep, err := db.EnsureLocalIdentity(ctx, store.HostInfo{Hostname: "feeds-test"})
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	_ = db.SetSetting(ctx, "feeds-authentik-cursor", "2026-12-06T09:00:00Z")

	p := New(db, ep.ID)
	if err := p.pollAuthentik(ctx, Config{AuthentikURL: srv.URL, AuthentikToken: "tok123"}); err != nil {
		t.Fatalf("poll: %v", err)
	}
	if seenAuth != "Bearer tok123" {
		t.Fatalf("bearer token not sent: %q", seenAuth)
	}
	if calls != 1 {
		t.Fatalf("expected 1 call, got %d", calls)
	}

	// exactly the two events newer than the cursor landed, oldest first
	events, err := db.RecentEventsByTypes(ctx, []string{"idp_login", "idp_login_failed"},
		time.Now().Add(-24*time.Hour), 50)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 ingested events, got %d", len(events))
	}
	// RecentEventsByTypes is newest-first
	if events[0].Type != "idp_login_failed" || events[1].Type != "idp_login" {
		t.Fatalf("wrong types: %s, %s", events[0].Type, events[1].Type)
	}

	// second poll: cursor advanced, nothing new -> no duplicates
	if err := p.pollAuthentik(ctx, Config{AuthentikURL: srv.URL, AuthentikToken: "tok123"}); err != nil {
		t.Fatalf("poll2: %v", err)
	}
	events2, _ := db.RecentEventsByTypes(ctx, []string{"idp_login", "idp_login_failed"},
		time.Now().Add(-24*time.Hour), 50)
	if len(events2) != 2 {
		t.Fatalf("cursor did not dedupe: %d events after second poll", len(events2))
	}
}
