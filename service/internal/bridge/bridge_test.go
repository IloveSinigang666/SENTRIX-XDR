//go:build windows

package bridge_test

// End-to-end Phase 1 proof: the lab chi router (the same 27 routes the
// Postgres deployment serves) runs on the SQLite store and is reachable
// through the named pipe, with per-request JWT auth — no TCP anywhere.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"

	"aegis/internal/api"
	"aegis/internal/config"
	"aegis/service/internal/bridge"
	"aegis/service/internal/pipe"
	"aegis/service/internal/store"
)

func setup(t *testing.T) (string, *store.DB, *api.Server) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "aegis.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	user, _, err := db.EnsureLocalIdentity(context.Background(), store.HostInfo{Hostname: "test-pc", OS: "windows"})
	if err != nil {
		t.Fatalf("identity: %v", err)
	}

	cfg := config.Config{
		JWTSecret:   "test-secret",
		IngestToken: "test-ingest",
		FrontendURL: "tauri://localhost",
	}
	server := api.New(cfg, db)

	name := fmt.Sprintf(`\\.\pipe\aegis-edr-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := pipe.Listen(name, bridge.HTTP(server.Routes(), func() string {
		tok, err := server.IssueToken(user)
		if err != nil {
			t.Fatalf("issue token: %v", err)
		}
		return "Bearer " + tok
	}))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve() }()

	// wait until the pipe answers
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := pipeCall(name, "GET", "/healthz", nil); err == nil {
			return name, db, server
		}
		if time.Now().After(deadline) {
			t.Fatal("pipe never became ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type reply struct {
	ID     string          `json:"id"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

func pipeCall(name, method, path string, body any) (reply, error) {
	conn, err := winio.DialPipe(name, nil)
	if err != nil {
		return reply{}, err
	}
	defer conn.Close()

	req := map[string]any{"id": "1", "method": method, "path": path}
	if body != nil {
		req["body"] = body
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return reply{}, err
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := conn.Write(append(header[:], payload...)); err != nil {
		return reply{}, err
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return reply{}, err
	}
	n := binary.LittleEndian.Uint32(header[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return reply{}, err
	}
	var r reply
	if err := json.Unmarshal(buf, &r); err != nil {
		return reply{}, err
	}
	return r, nil
}

func TestFullRoutesOverPipe(t *testing.T) {
	name, db, server := setup(t)
	ctx := context.Background()

	// unauthenticated health check
	r, err := pipeCall(name, "GET", "/healthz", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("healthz: %+v err=%v", r, err)
	}

	// auth is enforced on the router itself: no bearer -> 401 (the pipe bridge
	// always mints a token, so probe the handler directly here)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, httptest.NewRequest("GET", "/api/me", nil))
	if rec.Code != 401 {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// the bridge injects the local user's JWT, so the dashboard API answers
	r, err = pipeCall(name, "GET", "/api/me", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("me: %+v err=%v", r, err)
	}
	var me map[string]any
	if err := json.Unmarshal(r.Body, &me); err != nil || me["role"] != "admin" {
		t.Fatalf("me body: %s err=%v", r.Body, err)
	}

	// overview
	r, err = pipeCall(name, "GET", "/api/overview/stats", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("overview: %+v err=%v", r, err)
	}

	// rules and iocs are seeded by the schema
	r, err = pipeCall(name, "GET", "/api/rules", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("rules: %+v err=%v", r, err)
	}
	var rules struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(r.Body, &rules)
	if len(rules.Items) < 5 {
		t.Fatalf("expected >=5 seeded rules, got %d", len(rules.Items))
	}

	r, _ = pipeCall(name, "GET", "/api/iocs", nil)
	if r.Status != 200 {
		t.Fatalf("iocs status %d", r.Status)
	}

	// endpoints list
	r, err = pipeCall(name, "GET", "/api/endpoints", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("endpoints: %+v err=%v", r, err)
	}

	// events appear after ingestion
	_, ep, err := db.EnsureLocalIdentity(ctx, store.HostInfo{Hostname: "test-pc"})
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	now := time.Now().UTC()
	if _, err := db.CreateEvents(ctx, []store.EventIn{
		{EndpointID: ep.ID, Type: "process_create", Label: "e2e", TS: &now},
	}, false); err != nil {
		t.Fatalf("insert: %v", err)
	}
	r, err = pipeCall(name, "GET", "/api/events?limit=10", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("events: %+v err=%v", r, err)
	}
	var events struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(r.Body, &events); err != nil || events.Total != 1 {
		t.Fatalf("events total: %s err=%v", r.Body, err)
	}

	// response propose + list + reject (analyst route)
	r, err = pipeCall(name, "POST", "/api/responses", map[string]any{
		"kind": "isolate", "endpointId": ep.ID, "title": "E2E isolate",
	})
	if err != nil || r.Status != 201 {
		t.Fatalf("propose: %+v err=%v", r, err)
	}
	var proposed struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(r.Body, &proposed)
	r, err = pipeCall(name, "PATCH", "/api/responses/"+proposed.ID, map[string]any{"decision": "reject"})
	if err != nil || r.Status != 200 {
		t.Fatalf("reject: %+v err=%v", r, err)
	}

	// audit ledger recorded the mutation (admin route)
	r, err = pipeCall(name, "GET", "/api/audit", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("audit: %+v err=%v", r, err)
	}
	var audit struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(r.Body, &audit)
	if len(audit.Items) == 0 {
		t.Fatal("audit ledger empty after mutations")
	}

	// process graph endpoint
	r, err = pipeCall(name, "GET", "/api/endpoints/"+ep.ID+"/process-graph", nil)
	if err != nil || r.Status != 200 {
		t.Fatalf("graph: %+v err=%v", r, err)
	}
}
