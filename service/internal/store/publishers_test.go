package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// helper: ingest one signed process_create event with a publisher label
func ingestSignedProc(t *testing.T, db *DB, ctx context.Context, ep Endpoint, publisher, image string, at time.Time) {
	t.Helper()
	ev, _ := json.Marshal(map[string]any{
		"Pid":       itoa(int(at.UnixNano() % 100000)),
		"Image":     image,
		"Signed":    true,
		"Publisher": publisher,
		"User":      `RENE\jdoe`,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &at, Label: publisher, Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

// hasDetection reports whether any open detection carries the title.
func hasDetection(t *testing.T, db *DB, ctx context.Context, title string) bool {
	t.Helper()
	dets, _, _ := db.ListDetections(ctx, "", "", "", 50, 0)
	for _, d := range dets {
		if d.Title == title {
			return true
		}
	}
	return false
}

// Phase 0 core: signed binaries never alert user-path; a publisher becomes
// trusted after 3 distinct images; an UNSIGNED one-off in a user path still
// alerts at the demoted medium severity.
func TestPublisherTrustGating(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()

	// signed images (per-user install): never a user-path alert
	ingestSignedProc(t, db, ctx, ep, "Spotify AB", `C:\Users\rene\AppData\Roaming\Spotify\Spotify.exe`, now)
	ingestSignedProc(t, db, ctx, ep, "Spotify AB", `C:\Users\rene\AppData\Roaming\Spotify\SpotifyLauncher.exe`, now)
	ingestSignedProc(t, db, ctx, ep, "Spotify AB", `C:\Users\rene\AppData\Roaming\Spotify\SpotifyAutostart.exe`, now)
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasDetection(t, db, ctx, "Executable ran from a user-writable path") {
		t.Fatalf("signed per-user install flagged by user-path detector")
	}
	pubRows, err := db.TrustedPublishers(ctx)
	if err != nil {
		t.Fatalf("trusted: %v", err)
	}
	if len(pubRows["Spotify AB"]) != 3 {
		t.Fatalf("expected 3 learned images, got %d", len(pubRows["Spotify AB"]))
	}

	// unsigned one-off dropped in Downloads (no publisher): medium telemetry
	ev, _ := json.Marshal(map[string]any{
		"Pid": "5510", "Image": `C:\Users\rene\Downloads\tool.exe`,
		"Signed": false, "User": `RENE\jdoe`,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "tool", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run2: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "", "", 50, 0)
	for _, d := range dets {
		if d.Title == "Executable ran from a user-writable path" && d.Sev != "medium" {
			t.Fatalf("untrusted unsigned user-path alert should be medium, got %s", d.Sev)
		}
	}
}

// unsigned helpers inside a trusted publisher's install dir are trusted too.
func TestTrustedDirectoryCoversHelpers(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	// establish the publisher
	for _, img := range []string{
		`C:\Users\rene\AppData\Roaming\Spotify\Spotify.exe`,
		`C:\Users\rene\AppData\Roaming\Spotify\SpotifyLauncher.exe`,
		`C:\Users\rene\AppData\Roaming\Spotify\SpotifyAutostart.exe`,
	} {
		ingestSignedProc(t, db, ctx, ep, "Spotify AB", img, now)
	}

	// unsigned crashpad helper in the same dir + immediate connection:
	// user-path + fast-callout would both fire without the dir trust
	ev, _ := json.Marshal(map[string]any{
		"Pid": "9001", "Image": `C:\Users\rene\AppData\Roaming\Spotify\crashpad_handler.exe`,
		"Signed": false, "User": `RENE\jdoe`,
	})
	con, _ := json.Marshal(map[string]any{
		"Pid": "9001", "Image": `C:\Users\rene\AppData\Roaming\Spotify\crashpad_handler.exe`,
		"DestinationIp": "104.76.31.9", "DestinationPort": "443",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "helper", Payload: ev},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "helper callout", Payload: con},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if hasDetection(t, db, ctx, "Executable ran from a user-writable path") {
		t.Fatalf("trusted-dir unsigned helper still flagged (user-path)")
	}
	if hasDetection(t, db, ctx, "Dropped executable phoned home immediately") {
		t.Fatalf("trusted-dir unsigned helper still flagged (fast-callout)")
	}
}

// trust must NEVER gate an IOC match: a trusted publisher's process hitting a
// known-bad IP still alerts critical.
func TestTrustDoesNotGateIoc(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	if _, err := db.CreateIoc(ctx, Ioc{Type: "ip", Value: "185.220.101.47", Verdict: "malicious", Confidence: 92, Source: "test"}); err != nil {
		t.Fatalf("ioc: %v", err)
	}

	now := time.Now().UTC()
	// trusted publisher: 3 images
	for _, img := range []string{
		`C:\Users\rene\AppData\Roaming\Spotify\Spotify.exe`,
		`C:\Users\rene\AppData\Roaming\Spotify\SpotifyLauncher.exe`,
		`C:\Users\rene\AppData\Roaming\Spotify\SpotifyAutostart.exe`,
	} {
		ingestSignedProc(t, db, ctx, ep, "Spotify AB", img, now)
	}
	// signed trusted process calling the IOC
	con, _ := json.Marshal(map[string]any{
		"Pid": "777", "Image": `C:\Users\rene\AppData\Roaming\Spotify\Spotify.exe`,
		"DestinationIp": "185.220.101.47", "DestinationPort": "443",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "ioc conn", Payload: con},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDetection(t, db, ctx, "IOC match: outbound connection") {
		t.Fatalf("trust suppressed an IOC match - unacceptable")
	}
}

// unsigned dropped malware (no publisher, temp dir) keeps firing at the old
// severities - the trust layer must not dull the reverse-shell catch.
func TestUnsignedMalwareStillFires(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Pid": "6660", "Image": `C:\Users\rene\Downloads\svch0st.exe`,
		"Signed": false, "User": `RENE\jdoe`,
	})
	con, _ := json.Marshal(map[string]any{
		"Pid": "6660", "Image": `C:\Users\rene\Downloads\svch0st.exe`,
		"DestinationIp": "45.33.32.156", "DestinationPort": "4444",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "dropped", Payload: ev},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "reverse shell", Payload: con},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !hasDetection(t, db, ctx, "Unsigned process made an outbound connection") {
		t.Fatalf("unsigned malware missed by the reverse-shell detector")
	}
}
