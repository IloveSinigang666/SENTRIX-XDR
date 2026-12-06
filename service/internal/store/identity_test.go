package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// helper: one IdP login event with a source IP
func ingestIdpLogin(t *testing.T, db *DB, ctx context.Context, ep Endpoint, user, ip string, at time.Time, failed bool) {
	t.Helper()
	ev, _ := json.Marshal(map[string]any{
		"User":     user,
		"SourceIp": ip,
		"source":   "authentik",
	})
	eventType := "idp_login"
	label := "IdP login"
	if failed {
		eventType = "idp_login_failed"
		label = "IdP login failed"
	}
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: eventType, TS: &at, Label: label, Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

// two logins for one account from different IPs within 15 min -> impossible travel.
func TestImpossibleTravel(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ingestIdpLogin(t, db, ctx, ep, `RENE\rene`, "192.168.1.50", now, false)
	ingestIdpLogin(t, db, ctx, ep, `RENE\rene`, "203.0.113.77", now.Add(4*time.Minute), false)
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDetection(t, db, ctx, "Impossible travel login") {
		t.Fatalf("impossible-travel detection missing")
	}
}

// logins from the SAME IP are normal - no alert.
func TestSameIpNoTravel(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ingestIdpLogin(t, db, ctx, ep, `RENE\rene`, "192.168.1.50", now, false)
	ingestIdpLogin(t, db, ctx, ep, `RENE\rene`, "192.168.1.50", now.Add(4*time.Minute), false)
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasDetection(t, db, ctx, "Impossible travel login") {
		t.Fatalf("same-IP logins flagged as impossible travel")
	}
}

// 6 failed IdP logins for one account -> credential fatigue.
func TestIdpCredentialFatigue(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	for i := 0; i < 6; i++ {
		ingestIdpLogin(t, db, ctx, ep, `RENE\rene`, "203.0.113.99", now.Add(time.Duration(i)*time.Minute), true)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDetection(t, db, ctx, "Identity credential fatigue") {
		t.Fatalf("IdP credential-fatigue detection missing")
	}
}
