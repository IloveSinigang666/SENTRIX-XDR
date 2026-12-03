package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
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

	now := time.Now().UTC()
	n, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", Label: "notepad.exe", Payload: json.RawMessage(`{"Pid":"4242"}`), TS: &now},
		{EndpointID: ep.ID, Type: "net_connect", Label: "outbound", Payload: json.RawMessage(`{"DestinationIp":"10.0.0.1","Pid":"4242"}`), TS: &now},
	}, false)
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

func TestPurgeEvents(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	now := time.Now().UTC()
	old := now.Add(-48 * time.Hour)
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "a", TS: &now},
		{EndpointID: ep.ID, Type: "b", TS: &old},
	}, false); err != nil {
		t.Fatalf("insert: %v", err)
	}
	cutoff := now.Add(-24 * time.Hour)
	deleted, err := db.PurgeEvents(ctx, PurgeScope{Before: &cutoff})
	if err != nil || deleted != 1 {
		t.Fatalf("purge: deleted=%d err=%v", deleted, err)
	}
	if _, total, _ := db.ListEvents(ctx, EventFilter{}); total != 1 {
		t.Fatalf("want 1 event after purge, got %d", total)
	}
}

func TestEnrollmentAndHeartbeat(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()

	code, err := db.CreateEnrollmentCode(ctx, "", 30*time.Minute)
	if err != nil {
		t.Fatalf("create code: %v", err)
	}
	if code.Status != "pending" || code.Code == "" {
		t.Fatalf("unexpected code: %+v", code)
	}

	ep, token, err := db.RedeemCode(ctx, RedeemInput{Code: code.Code, Hostname: "agent-1", IP: "10.1.1.5"})
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if token == "" || ep.Hostname != "agent-1" {
		t.Fatalf("unexpected redeem result: %s %+v", token, ep)
	}
	if _, _, err := db.RedeemCode(ctx, RedeemInput{Code: code.Code, Hostname: "agent-2"}); err != ErrNotFound {
		t.Fatalf("expected reused code to fail with ErrNotFound, got %v", err)
	}

	id, err := db.EndpointIDByToken(ctx, token)
	if err != nil || id != ep.ID {
		t.Fatalf("token lookup: id=%s err=%v", id, err)
	}

	if err := db.Heartbeat(ctx, ep.ID, Heartbeat{UptimeSeconds: 120}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	got, err := db.EndpointByID(ctx, ep.ID)
	if err != nil || got.Status != "online" || got.UptimeSeconds != 120 {
		t.Fatalf("heartbeat not applied: %+v err=%v", got, err)
	}

	revoked, err := db.RevokeEndpoint(ctx, ep.ID)
	if err != nil || revoked.Status != "offline" {
		t.Fatalf("revoke: %+v err=%v", revoked, err)
	}
	if _, err := db.EndpointIDByToken(ctx, token); err != ErrNotFound {
		t.Fatalf("revoked token still valid: %v", err)
	}
}

func TestResponseActionLifecycle(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})

	steps := `["step one","step two"]`
	id, err := db.InsertResponseAction(ctx, "isolate", ep.ID, "Isolate host", "test", steps, `{}`, "tester")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	actions, err := db.ListResponseActions(ctx, "pending")
	if err != nil || len(actions) != 1 || actions[0].Steps == nil || len(actions[0].Steps) != 2 {
		t.Fatalf("list pending: %+v err=%v", actions, err)
	}

	if err := db.RejectResponseAction(ctx, id, "tester"); err != nil {
		t.Fatalf("reject: %v", err)
	}
	if err := db.RejectResponseAction(ctx, id, "tester"); err == nil {
		t.Fatalf("double reject should fail")
	}
}

func TestEscalateDetectionCreatesIncident(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})

	detID := "det-test-1"
	_, err := db.SQL().ExecContext(ctx, `INSERT INTO detections
		(id, endpoint_id, sev, status, title, description, evidence, ts, updated_at)
		VALUES (?, ?, 'high', 'new', 'Suspicious process', 'desc', '[]', ?, ?)`,
		detID, ep.ID, Now(), Now())
	if err != nil {
		t.Fatalf("seed detection: %v", err)
	}

	inc, err := db.EscalateDetection(ctx, detID, "tester")
	if err != nil {
		t.Fatalf("escalate: %v", err)
	}
	if inc.Sev != "high" || inc.Status != "open" {
		t.Fatalf("unexpected incident: %+v", inc)
	}

	// idempotent: escalating again returns the same incident
	inc2, err := db.EscalateDetection(ctx, detID, "tester")
	if err != nil || inc2.ID != inc.ID {
		t.Fatalf("second escalate: %+v err=%v", inc2, err)
	}

	if err := db.AddIncidentNote(ctx, inc.ID, "tester", "looking into it"); err != nil {
		t.Fatalf("note: %v", err)
	}
	got, _ := db.IncidentByID(ctx, inc.ID)
	var notes []map[string]any
	if err := json.Unmarshal(got.Notes, &notes); err != nil || len(notes) != 1 {
		t.Fatalf("notes not appended: %s err=%v", got.Notes, err)
	}
}

func TestProcessGraphEdgesAndNames(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	now := time.Now().UTC()

	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", Label: "explorer", TS: &now,
			Payload: json.RawMessage(`{"Pid":"100","Image":"C:\\Windows\\explorer.exe"}`)},
		{EndpointID: ep.ID, Type: "process_create", Label: "cmd", TS: &now,
			Payload: json.RawMessage(`{"Pid":"200","ParentPid":"100","Image":"C:\\Windows\\cmd.exe"}`)},
		{EndpointID: ep.ID, Type: "net_connect", Label: "out", TS: &now,
			Payload: json.RawMessage(`{"Pid":"200","DestinationIp":"1.2.3.4","DestinationPort":"443"}`)},
	}, false); err != nil {
		t.Fatalf("insert: %v", err)
	}

	g, err := db.ProcessGraph(ctx, ep.ID, 500)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	if len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("unexpected graph: %d nodes %d edges", len(g.Nodes), len(g.Edges))
	}
	// find the cmd node: should have its network attached
	found := false
	for _, n := range g.Nodes {
		if n.PID == "200" {
			found = true
			if len(n.Net) != 1 || n.Net[0].Destination != "1.2.3.4" {
				t.Fatalf("net not attached: %+v", n.Net)
			}
			if n.PPID != "100" {
				t.Fatalf("ppid missing: %+v", n)
			}
		}
	}
	if !found {
		t.Fatalf("cmd node missing: %+v", g.Nodes)
	}
}

func TestAuditChain(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := db.AppendAudit(ctx, "", "tester", "TEST_ACTION", "target", "success", "127.0.0.1"); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	entries, err := db.ListAudit(ctx, AuditFilter{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("list: n=%d err=%v", len(entries), err)
	}
	integrity, err := db.VerifyAudit(ctx)
	if err != nil || !integrity.OK || integrity.Entries != 3 {
		t.Fatalf("verify: %+v err=%v", integrity, err)
	}
	// filter by result
	warns, _ := db.ListAudit(ctx, AuditFilter{Result: "warning"})
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %d", len(warns))
	}
}

func TestReports(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	body, err := db.BuildReportBody(ctx, "posture")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if body == "" {
		t.Fatal("empty report body")
	}
	rep, err := db.CreateReport(ctx, Report{Name: "Posture", Type: "posture", Status: "ready", Body: body, CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := db.ReportByID(ctx, rep.ID)
	if err != nil || got.Body != body {
		t.Fatalf("fetch: %+v err=%v", got, err)
	}
}

func TestCorrelateDetections(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})

	for _, id := range []string{"d1", "d2"} {
		if _, err := db.SQL().ExecContext(ctx, `INSERT INTO detections
			(id, endpoint_id, sev, status, title, evidence, ts, updated_at)
			VALUES (?, ?, 'medium', 'new', 't', '[]', ?, ?)`, id, ep.ID, Now(), Now()); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	created, joined, err := db.CorrelateDetections(ctx)
	if err != nil || created != 1 || joined != 0 {
		t.Fatalf("correlate: created=%d joined=%d err=%v", created, joined, err)
	}
	// third detection joins the existing incident
	if _, err := db.SQL().ExecContext(ctx, `INSERT INTO detections
		(id, endpoint_id, sev, status, title, evidence, ts, updated_at)
		VALUES ('d3', ?, 'medium', 'new', 't', '[]', ?, ?)`, ep.ID, Now(), Now()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	created, joined, err = db.CorrelateDetections(ctx)
	if err != nil || created != 0 || joined != 1 {
		t.Fatalf("correlate 2: created=%d joined=%d err=%v", created, joined, err)
	}
}
