// aegis-service is the local control plane for the Aegis EDR Windows app.
// It owns the SQLite store, collects real Windows telemetry through the
// shared agent loop, evaluates detections, executes approved response
// actions and serves the dashboard API over a named pipe - it never opens
// a TCP socket.
//
// Modes:
//   - console (default): runs in the foreground as the logged-in user;
//     destructive actions route through the elevated aegis-action helper.
//   - `svc run`: LocalSystem service installed by `svc install` / the NSIS
//     hook; actions run directly (SYSTEM token is elevated).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"aegis/agent/agent"
	"aegis/internal/api"
	"aegis/internal/config"
	"aegis/internal/detect"
	"aegis/internal/intel"
	"aegis/service/internal/actions"
	"aegis/service/internal/bridge"
	"aegis/service/internal/collector"
	"aegis/service/internal/feeds"
	"aegis/service/internal/watchdog"
	apisvc "aegis/service/internal/api"
	"aegis/service/internal/pipe"
	"aegis/service/internal/store"
)

const version = "0.1.0"

/* flags (registered on CommandLine; the svc subcommand re-parses os.Args) */

var (
	dbPath        = flag.String("db", "", `SQLite database path (default %ProgramData%\AegisEDR\aegis.db)`)
	pipeFlag      = flag.String("pipe", `\\.\pipe\aegis-edr-control`, "named pipe path")
	consoleFlag   = flag.Bool("console", false, "silence the console-mode notice")
	noCollect     = flag.Bool("no-collect", false, "disable telemetry collection (diagnostics)")
	retentionDays = flag.Int("retention-days", 14, "delete events older than this many days (0 disables)")
	retentionGB   = flag.Int("retention-gb", 2, "database size cap in GiB (0 disables)")
	collectEvery  = flag.Duration("interval", 15*time.Second, "telemetry collection interval")
	helperPath    = flag.String("helper", "", "path to aegis-action.exe (default: same directory)")
)

func optionsFromFlags() coreOptions {
	return coreOptions{
		dbPath:        *dbPath,
		pipeName:      *pipeFlag,
		noCollect:     *noCollect,
		retentionDays: *retentionDays,
		retentionGB:   *retentionGB,
		interval:      *collectEvery,
		helperPath:    *helperPath,
	}
}

func main() {
	// `aegis-service svc <install|uninstall|run|debug|cleanup>` manages the
	// Windows service; everything else is the console control plane.
	if len(os.Args) >= 2 && os.Args[1] == "svc" {
		log.SetFlags(log.LstdFlags | log.Lmsgprefix)
		log.SetPrefix("aegis-service: ")
		runSvc(os.Args[2:])
		return
	}

	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-service: ")
	if !*consoleFlag {
		log.Printf("console mode; install as a service with: aegis-service svc install")
	}

	if err := runCore(signalContext(), optionsFromFlags()); err != nil {
		log.Fatalf("core: %v", err)
	}
}

func signalContext() context.Context {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	_ = stop // the returned ctx is cancelled on signal; stop runs at exit
	return ctx
}

// runCore is the whole control plane: store, identity, API-over-pipe,
// collector, detection engine, response engine, retention.
func runCore(ctx context.Context, opts coreOptions) error {
	path := opts.dbPath
	if path == "" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = os.Getenv("LOCALAPPDATA")
		}
		path = filepath.Join(base, "AegisEDR", "aegis.db")
	}
	vaultDir := filepath.Join(filepath.Dir(path), "vault")

	db, err := store.Open(path)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer db.Close()

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "this-pc"
	}
	facts := store.HostInfo{
		Hostname:  host,
		OS:        runtime.GOOS,
		OSVersion: agent.OSVersion(),
		Build:     windowsBuild(),
		Arch:      runtime.GOARCH,
		IP:        agent.LocalIP(),
	}

	user, endpoint, err := db.EnsureLocalIdentity(ctx, facts)
	if err != nil {
		return fmt.Errorf("bootstrap identity: %w", err)
	}

	// Per-boot secrets: nothing about them needs to outlive the process. The
	// bridge mints a fresh dashboard JWT for every pipe request, so sessions
	// survive restarts without persisted keys.
	secret, err := randomToken(32)
	if err != nil {
		return fmt.Errorf("generate session secret: %w", err)
	}
	ingest, err := randomToken(32)
	if err != nil {
		return fmt.Errorf("generate ingest token: %w", err)
	}

	/* response engine: real actions, direct when elevated (installed
	   service = LocalSystem), via the UAC helper when console/unelevated */
	helperExe := opts.helperPath
	if helperExe == "" {
		if exe, err := os.Executable(); err == nil {
			helperExe = filepath.Join(filepath.Dir(exe), "aegis-action.exe")
		} else {
			helperExe = filepath.Join(filepath.Dir(path), "aegis-action.exe")
		}
	}
	engine := actions.NewEngine(db, helperExe, vaultDir)

	cfg := config.Config{
		Port:        "0", // no listener: HTTP is bridged onto the named pipe
		DatabaseURL: db.Path(),
		JWTSecret:   secret,
		IngestToken: ingest,
		FrontendURL: "tauri://localhost",
	}
	server := api.New(cfg, db)
	server.Executor = engine
	server.LiftHook = engine.LiftIsolation

	// The desktop route surface: the lab router plus this-device endpoints.
	var col *collector.Collector
	local := &apisvc.Local{
		Lab:     server.Routes(),
		DB:      db,
		Started: time.Now(),
		Version: version,
		RestoreItem: func(rctx context.Context, item store.QuarantineItem) error {
			return engine.Restore(rctx, item.VaultPath, item.OriginalPath)
		},
		DiscardItem: func(rctx context.Context, item store.QuarantineItem) error {
			return engine.Discard(rctx, item.VaultPath)
		},
	}

	// Every pipe request carries a just-minted JWT for the local user, so the
	// existing requireAuth/requireRole middleware applies unchanged. The
	// desktop app is single-user (admin); per-caller roles arrive with the
	// elevated-helper hardening in Phase 6.
	bearer := func() string {
		token, err := server.IssueToken(user)
		if err != nil {
			log.Printf("mint session token: %v", err)
			return ""
		}
		return "Bearer " + token
	}

	// TI provider keys: dashboard-entered (DPAPI-encrypted in settings) win
	// over environment variables.
	intel.SetKeyResolver(local.ResolveIntelKey)

	local.SetCredentialUser(user.ID, user.Email)

	// Settings-managed API token (machine integrations): arm the shared
	// middleware from the DPAPI-protected setting at boot.
	local.EnsureServiceUser = server.EnsureServiceUser
	local.SetAPIToken = server.SetAPIToken
	if err := local.InitAPIToken(ctx); err != nil {
		log.Printf("api token init: %v", err)
	}

	srv, err := pipe.Listen(opts.pipeName, bridge.HTTP(local, bearer))
	if err != nil {
		return fmt.Errorf("pipe listen: %w", err)
	}
	defer srv.Close()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	/* detection engine: evaluates rules + IOCs every 10s, and immediately
	   after each collector ingest */
	detector := detect.New(db)
	detector.Start(ctx, 10*time.Second)

	/* telemetry collection (real Windows Event Log + proc/net snapshots) */
	if opts.noCollect {
		log.Printf("telemetry collection disabled (-no-collect)")
	} else {
		col = collector.New(db, endpoint, facts, opts.interval)
		col.AfterIngest = detector.Poke
		local.Collector = col
		local.LiveProcesses = col.LiveProcesses
		go func() {
			if err := col.Start(ctx); err != nil {
				log.Printf("collector stopped with error: %v", err)
			}
		}()
		log.Printf("telemetry collection running (interval %s)", opts.interval)
	}

	/* self-protection watchdog: telemetry-gap + Sysmon disappearance
	   self-ingestion (the behavioral detectors turn them into alerts) */
	wd := watchdog.New(db, endpoint, opts.interval)
	wd.SysmonInstalled = apisvc.SysmonInstalled
	go wd.Run(ctx)

	// external feed pollers (Phase 4/6): IdP + email sources self-ingest as
	// idp_login / idp_login_failed / email_received events; config lives in
	// Settings > Integrations
	feeds := feeds.New(db, endpoint.ID)
	go feeds.Run(ctx)

	/* isolation auto-revert: expired containment windows lift on start and
	   every minute thereafter (the locked 4h cap) */
	if reverted, err := engine.RevertIfExpired(ctx, endpoint.ID); err != nil {
		log.Printf("isolation revert: %v (will retry)", err)
	} else if reverted {
		log.Printf("isolation window expired - firewall rules lifted")
	}
	go isolationWatch(ctx, engine, endpoint.ID)

	/* retention: age prune every 10 min, size prune + checkpoint with it,
	   weekly VACUUM to reclaim file space */
	go retentionLoop(ctx, db, opts.retentionDays, opts.retentionGB)

	log.Printf("v%s ready - pipe %s - db %s - host %s", version, srv.Addr(), path, endpoint.Hostname)
	if err := srv.Serve(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("pipe serve: %w", err)
	}
	log.Printf("stopped")
	return nil
}

// isolationWatch lifts expired containment windows (4h auto-revert).
func isolationWatch(ctx context.Context, engine *actions.Engine, endpointID string) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if ok, err := engine.RevertIfExpired(ctx, endpointID); err != nil {
				log.Printf("isolation watch: %v", err)
			} else if ok {
				log.Printf("isolation window expired - firewall rules lifted")
			}
		}
	}
}

// retentionLoop enforces the locked limits (14 days / 2 GB by default).
func retentionLoop(ctx context.Context, db *store.DB, days, gb int) {
	maxAge := time.Duration(days) * 24 * time.Hour
	maxBytes := int64(gb) << 30
	if days <= 0 {
		maxAge = 0
	}
	if gb <= 0 {
		maxBytes = 0
	}
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	vacuum := time.NewTicker(7 * 24 * time.Hour)
	defer vacuum.Stop()

	prune := func() {
		removed, err := db.PruneEvents(ctx, maxAge, maxBytes)
		if err != nil {
			log.Printf("retention: %v", err)
		}
		if removed > 0 {
			_ = db.Checkpoint(ctx)
			log.Printf("retention: pruned %d events (db %s)", removed, humanBytes(db.DBBytes()))
		}
	}
	prune() // first pass at startup
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			prune()
		case <-vacuum.C:
			if err := db.Vacuum(ctx); err == nil {
				log.Printf("retention: vacuum complete (db %s)", humanBytes(db.DBBytes()))
			}
		}
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	i := 0
	f := float64(n)
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func windowsBuild() string {
	v := agent.OSVersion()
	// OSVersion() renders "Windows 11 Pro (build 22631.4317)"; extract the
	// build numbers for the os_build column.
	if i := strings.Index(v, "build "); i >= 0 {
		return strings.Trim(v[i+6:], " ()")
	}
	return ""
}

func randomToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func dirOf(path string) string { return filepath.Dir(path) }
