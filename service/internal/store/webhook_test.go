package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aegis/internal/detect"
)

// The SOAR integration acceptance test: an unsigned exe phoning home produces
// a signed webhook delivery whose payload is shaped for SOAR's normalizer
// (id -> sourceRef, sev, mitre, hostname, evidence) and whose X-Aegis-Signature
// verifies with the shared secret.
func TestWebhookEnvelopeAndSignature(t *testing.T) {
	var mu sync.Mutex
	var gotBody []byte
	var gotSig string
	var gotPath string
	delivered := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path
		gotSig = r.Header.Get("X-Aegis-Signature")
		gotBody, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case delivered <- struct{}{}:
		default:
		}
	}))
	defer receiver.Close()

	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	// register the SOAR ingest webhook (receiver + shared secret)
	if _, err := db.CreateWebhook(ctx, receiver.URL+"/api/v1/ingest/webhook/aegis-edr", "testsecret", "detections"); err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// the reverse-shell scenario: unsigned exe + connection by the same pid
	now := time.Now().UTC()
	proc, _ := json.Marshal(map[string]any{
		"Pid": "8888", "Image": `C:\Users\rene\Downloads\shell.exe`,
		"Signed": false, "User": "RENE",
	})
	conn, _ := json.Marshal(map[string]any{
		"Pid": "8888", "DestinationIp": "10.66.66.10", "DestinationPort": "4444",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Payload: proc},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Payload: conn},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}
	// deliveries are async — wait for the receiver to see the POST
	select {
	case <-delivered:
	case <-time.After(8 * time.Second):
		t.Fatal("no webhook delivery received")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotBody) == 0 {
		t.Fatal("empty delivery")
	}
	if !strings.Contains(gotPath, "/api/v1/ingest/webhook/aegis-edr") {
		t.Fatalf("delivered to wrong path: %s", gotPath)
	}

	// signature: bare HMAC-SHA256(secret, body) — SOAR scheme 2
	mac := hmac.New(sha256.New, []byte("testsecret"))
	mac.Write(gotBody)
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(gotSig)) {
		t.Fatalf("signature invalid: %s", gotSig)
	}

	var envelope struct {
		Kind string `json:"kind"`
		Data []struct {
			ID       string          `json:"id"`
			Title    string          `json:"title"`
			Sev      string          `json:"sev"`
			Mitre    string          `json:"mitre"`
			Hostname string          `json:"hostname"`
			Evidence json.RawMessage `json:"evidence"`
		} `json:"data"`
	}
	if err := json.Unmarshal(gotBody, &envelope); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	if envelope.Kind != "detections" || len(envelope.Data) == 0 {
		t.Fatalf("envelope wrong: %s", gotBody)
	}
	entry := envelope.Data[0]
	if entry.Sev != "critical" || entry.Hostname != "test-pc" || entry.Mitre != "T1071" {
		t.Fatalf("entry not SOAR-shaped: %+v", entry)
	}
	if !strings.Contains(string(entry.Evidence), "10.66.66.10") {
		t.Fatalf("evidence missing the connection: %s", entry.Evidence)
	}

	// the delivery attempt is recorded for the UI (the stats write lands
	// shortly after the response — poll rather than assume)
	deadline := time.Now().Add(5 * time.Second)
	for {
		ws, _ := db.ListWebhooks(ctx)
		if len(ws) == 1 && ws[0].FireCount == 1 && ws[0].LastCode != nil && *ws[0].LastCode == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fire stats not recorded: %+v", ws)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
