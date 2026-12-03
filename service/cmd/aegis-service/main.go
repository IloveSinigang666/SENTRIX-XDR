// aegis-service is the local control plane for the Aegis EDR Windows app.
// It owns the SQLite store and serves the full dashboard API over a named
// pipe — it never opens a TCP socket.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"aegis/internal/api"
	"aegis/internal/config"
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

	// Per-boot secrets: nothing about them needs to outlive the process. The
	// bridge mints a fresh dashboard JWT for every pipe request, so sessions
	// survive restarts without persisted keys.
	secret, err := randomToken(32)
	if err != nil {
		log.Fatalf("generate session secret: %v", err)
	}
	ingest, err := randomToken(32)
	if err != nil {
		log.Fatalf("generate ingest token: %v", err)
	}

	cfg := config.Config{
		Port:        "0", // no listener: HTTP is bridged onto the named pipe
		DatabaseURL: db.Path(),
		JWTSecret:   secret,
		IngestToken: ingest,
		FrontendURL: "tauri://localhost",
	}
	server := api.New(cfg, db)
	routes := server.Routes()

	// Every pipe request carries a just-minted JWT for the local user, so the
	// existing requireAuth/requireRole middleware applies unchanged. The
	// desktop app is single-user (admin); per-caller roles arrive with the
	// elevated-helper work in Phase 6.
	bearer := func() string {
		token, err := server.IssueToken(user)
		if err != nil {
			log.Printf("mint session token: %v", err)
			return ""
		}
		return "Bearer " + token
	}

	srv, err := pipe.Listen(*pipeName, bridge.HTTP(routes, bearer))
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

func randomToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
