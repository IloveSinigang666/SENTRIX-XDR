package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// Phase 5 UEBA-lite: an entity linked to a HIGH open detection carries
// risk 75; unlinked entities stay at 0.
func TestEntityRiskRescore(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	// unsigned exe + connection -> critical unsigned-net detection whose
	// evidence references the ip entity
	ev, _ := json.Marshal(map[string]any{
		"Pid": "3100", "Image": `C:\Users\rene\Downloads\beacon.exe`, "Signed": false,
	})
	con, _ := json.Marshal(map[string]any{
		"Pid": "3100", "Image": `C:\Users\rene\Downloads\beacon.exe`,
		"DestinationIp": "45.33.32.156", "DestinationPort": "4444",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_create", TS: &now, Label: "dropped", Payload: ev},
		{EndpointID: ep.ID, Type: "net_connect", TS: &now, Label: "conn", Payload: con},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	// risk was rescored inside the engine tick; verify the ip entity carries it
	ents, err := db.ListEntities(ctx, "ip", "45.33.32.156", 10)
	if err != nil {
		t.Fatalf("entities: %v", err)
	}
	if len(ents) != 1 {
		t.Fatalf("expected the ip entity to exist, got %d", len(ents))
	}
	if ents[0].Risk < 75 {
		t.Fatalf("expected ip entity risk >= 75 from a critical detection, got %d", ents[0].Risk)
	}
}
