// aegis-service is the local control plane for the Aegis EDR Windows app.
// It owns the SQLite store and serves the UI over a named pipe — it never
// opens a TCP socket.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"aegis/service/internal/api"
	"aegis/service/internal/bridge"
	"aegis/service/internal/pipe"
	"aegis/service/internal/store"
)

const version = "0.1.0"

func main() {
	dbPath := flag.String("db", "", `SQLite database path (default %ProgramData%\AegisEDR\aegis.db)`)
	pipeName := flag.String("pipe", `\\.\pipe\aegis-edr-control`, "named pipe path")
	console := flag.Bool("console", false, "run in the foreground (default; service mode lands in Phase 6)")
	flag.Parse()

	path := *dbPath
	if path == "" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = os.Getenv("LOCALAPPDATA")
		}
		path = filepath.Join(base, "AegisEDR", "aegis.db")
	}

	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-service: ")
	if !*console {
		log.Printf("starting (console output); pass -console to silence this notice")
	}

	db, err := store.Open(path)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer db.Close()

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "this-pc"
	}

	user, endpoint, err := db.EnsureLocalIdentity(context.Background(), store.HostInfo{
		Hostname: host,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	})
	if err != nil {
		log.Fatalf("bootstrap identity: %v", err)
	}

	handler := &api.Handler{
		DB:       db,
		User:     user,
		Endpoint: endpoint,
		Version:  version,
		Started:  time.Now(),
	}

	srv, err := pipe.Listen(*pipeName, bridge.HTTP(handler.Routes()))
	if err != nil {
		log.Fatalf("pipe listen: %v", err)
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	log.Printf("v%s ready · pipe %s · db %s · host %s", version, srv.Addr(), path, endpoint.Hostname)
	if err := srv.Serve(); err != nil {
		log.Fatalf("pipe serve: %v", err)
	}
	log.Printf("stopped")
}
