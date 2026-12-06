// Throwaway live smoke: run one authentik poll cycle against the real
// Authentik instance and print what lands in the store.
//
//	go run ./cmd/feedsmoke
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"aegis/service/internal/feeds"
	"aegis/service/internal/store"
)

func main() {
	base := os.TempDir() + `\feedsmoke.db`
	_ = os.Remove(base)
	db, err := store.Open(base)
	if err != nil {
		fmt.Println("open:", err)
		return
	}
	defer db.Close()
	ctx := context.Background()
	_, ep, err := db.EnsureLocalIdentity(ctx, store.HostInfo{Hostname: "RENE"})
	if err != nil {
		fmt.Println("identity:", err)
		return
	}
	_ = feeds.SaveConfig(ctx, db, feeds.Config{
		AuthentikURL:   "http://localhost:9000",
		AuthentikToken: "kyo-feed-token-change-me-0000000000",
		MailpitURL:     "http://localhost:8025",
		IntervalSec:    30,
	})
	p := feeds.New(db, ep.ID)
	if err := p.PollOnce(ctx); err != nil {
		fmt.Println("poll:", err)
		return
	}
	events, err := db.RecentEventsByTypes(ctx,
		[]string{"idp_login", "idp_login_failed", "idp_logout", "idp_event", "email_received"},
		time.Now().Add(-24*time.Hour), 20)
	if err != nil {
		fmt.Println("query:", err)
		return
	}
	fmt.Printf("idp/email events in the last 24h: %d\n", len(events))
	for _, e := range events {
		fmt.Printf("  %s %s\n", e.TS.Format("15:04:05"), e.Type)
	}
}
