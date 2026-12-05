// Throwaway diagnostic: find process_create events for the Temp Sysmon.exe
// launch and print their parent + metadata. Run from service/:
//
//	go run ./cmd/queryevents
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aegis/service/internal/store"
)

func main() {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = os.Getenv("LOCALAPPDATA")
	}
	db, err := store.Open(filepath.Join(base, "AegisEDR", "aegis.db"))
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer db.Close()

	// all process_create events in the last 24h; client-side filter
	since := time.Now().Add(-24 * time.Hour)
	hits, err := db.RecentEventsByTypes(context.Background(),
		[]string{"process_create"}, since, 4000)
	if err != nil {
		fmt.Println("query:", err)
		return
	}
	found := 0
	for _, h := range hits {
		var m map[string]any
		if err := json.Unmarshal(h.Payload, &m); err != nil {
			continue
		}
		img, _ := m["Image"].(string)
		if !strings.Contains(strings.ToLower(img), "sysmon") {
			continue
		}
		found++
		parent, _ := m["ParentImage"].(string)
		ppid, _ := m["ParentPid"]
		pid, _ := m["Pid"]
		user, _ := m["User"].(string)
		cmd, _ := m["CommandLine"].(string)
		src, _ := m["source"].(string)
		fmt.Printf("ts=%s\n  image=%s (pid %v)\n  parent=%s (ppid %v)\n  user=%s source=%s\n  cmd=%s\n\n",
			h.TS.UTC().Format(time.RFC3339), img, pid, parent, ppid, user, src, cmd)
	}
	fmt.Printf("[scanned %d process_create events in the last 24h, %d sysmon matches]\n", len(hits), found)

	dets, total, _ := db.ListDetections(context.Background(), "", "", "", 20, 0)
	fmt.Printf("[detections: %d total, showing %d]\n", total, len(dets))
	for _, d := range dets {
		subj := d.Title
		_ = subj
		fmt.Printf("  %s | %s | %s\n", d.TS, d.Sev, d.Title)
	}
}
