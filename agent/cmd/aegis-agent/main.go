// aegis-agent is the Phase 2 Windows endpoint agent: enrollment, heartbeats
// with host metrics, and real Windows Event Log collection (Sysmon / Security
// / System / Application). Real telemetry is stored with is_synthetic=false -
// the locked decision keeps it separate from eventgen lab data.
//
// The collect/heartbeat cycle itself lives in agent.RunLoop; this file only
// wires enrollment, state persistence and the HTTP sink.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"aegis/agent/agent"
)

var (
	apiURL   = flag.String("api", envOr("AEGIS_API", "http://localhost:8081"), "API base URL")
	code     = flag.String("code", "", "enrollment code (first run)")
	stateP   = flag.String("state", "", "state file path (default %LOCALAPPDATA%\\AegisEDR\\agent-state.json)")
	interval = flag.Duration("interval", 15*time.Second, "heartbeat + collect cycle")
	backfill = flag.Int("backfill", 50, "initial recent records per channel on first run")
	procscan = flag.Bool("procscan", true, "report the live process table as process_create telemetry")
	netscan  = flag.Bool("netscan", true, "report established TCP connections as net_connect telemetry")
	chans    = flag.String("channels", "", "comma-separated channel list (default: sysmon,security,system,application)")
	allWfp   = flag.Bool("all-wfp", false, "keep Windows Filtering Platform allow events (Security 5156) - ~10k/day of noise, off by default")
	diskPath = flag.String("disk", "C:\\", "disk usage path")
	name     = flag.String("name", "", "override hostname (lab use)")
	once     = flag.Bool("once", false, "run one cycle and exit")
	logfile  = flag.String("logfile", "", "append logs to this file (service mode)")
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var client = &http.Client{Timeout: 20 * time.Second}

func main() {
	// `aegis-agent svc <install|uninstall|run|debug>` manages the Windows
	// service; everything else is the classic console agent.
	if len(os.Args) >= 2 && os.Args[1] == "svc" {
		svcMain(os.Args[2:])
		return
	}

	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-agent: ")
	setupLogFile()
	runAgent(context.Background())
}

// svcMain handles the service subcommands. Only install/uninstall need an
// elevated shell; `run` is invoked by the service control manager itself.
func svcMain(args []string) {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-agent: ")
	sub := "run"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	// re-point flag parsing at the remaining args
	os.Args = append([]string{os.Args[0]}, args...)
	flag.Parse()

	switch sub {
	case "install":
		state := *stateP
		if state == "" {
			state = agent.ServiceStatePath()
		}
		logf := *logfile
		if logf == "" {
			logf = agent.ServiceLogPath()
		}
		if err := agent.InstallService([]string{
			"svc", "run", "-api", *apiURL, "-state", state, "-logfile", logf,
		}); err != nil {
			log.Fatalf("install: %v", err)
		}
		if st, err := agent.QueryService(); err == nil {
			log.Printf("service %s installed (%s)", agent.ServiceName, st)
		}
		log.Printf("state: %s - log: %s - start it with: Start-Service %s (deploy\\agent-service.ps1 does all of this)", state, logf, agent.ServiceName)
	case "uninstall":
		if err := agent.UninstallService(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		log.Printf("service %s removed (state and logs kept)", agent.ServiceName)
	case "status":
		st, err := agent.QueryService()
		if err != nil {
			log.Fatalf("status: %v (needs an elevated shell - or run: sc query %s)", err, agent.ServiceName)
		}
		log.Printf("service %s: %s", agent.ServiceName, st)
	case "run":
		// invoked by the service control manager
		log.SetFlags(log.LstdFlags | log.Lmsgprefix)
		log.SetPrefix("aegis-agent: ")
		setupLogFile()
		log.Printf("service start requested")
		if err := agent.RunService(func(ctx context.Context) { runAgent(ctx) }); err != nil {
			log.Fatalf("service run: %v", err)
		}
		log.Printf("service stopped")
	case "debug":
		// same loop as the service, but on the console - for troubleshooting
		log.Printf("debug mode: running the service loop on the console (Ctrl+C to stop)")
		runAgent(context.Background())
	default:
		log.Fatalf("unknown svc subcommand %q (install|uninstall|status|run|debug)", sub)
	}
}

func setupLogFile() {
	if *logfile == "" {
		return
	}
	if dir := filepath.Dir(*logfile); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	f, err := os.OpenFile(*logfile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("logfile open failed, logging to stderr: %v", err)
		return
	}
	log.SetOutput(f)
}

// runAgent enrolls (or restores state), then hands control to the shared
// agent.RunLoop with an HTTP sink. It returns promptly once ctx is cancelled
// (service stop).
func runAgent(ctx context.Context) {
	statePath := *stateP
	if statePath == "" {
		sp, err := agent.StatePath()
		if err != nil {
			log.Fatalf("state path: %v", err)
		}
		statePath = sp
	}

	st, err := agent.LoadState(statePath)
	switch {
	case err == nil:
		log.Printf("loaded state: endpoint %s (%d bookmarks)", st.EndpointID, len(st.Bookmarks))
	case *code == "":
		log.Fatalf("no state at %s and no -code given (get one from an admin: POST /api/enrollment/codes)", statePath)
	default:
		hostname := *name
		if hostname == "" {
			hostname, _ = os.Hostname()
		}
		body, _ := json.Marshal(map[string]any{
			"code": *code, "hostname": hostname,
			"os": runtime.GOOS, "osVersion": agent.OSVersion(),
			"agentVersion": agent.AgentVersion, "ip": agent.LocalIP(),
			"group": "windows-agents",
		})
		sc, out, err := post("/api/enrollment/redeem", "", json.RawMessage(body))
		if err != nil || sc != 201 {
			log.Fatalf("enroll: HTTP %d %s (%v)", sc, out, err)
		}
		var red struct {
			Endpoint   struct{ ID string `json:"id"` } `json:"endpoint"`
			AgentToken string                          `json:"agentToken"`
		}
		if err := json.Unmarshal(out, &red); err != nil {
			log.Fatalf("enroll response: %v", err)
		}
		st = &agent.State{
			EndpointID: red.Endpoint.ID,
			AgentToken: red.AgentToken,
			Hostname:   hostname,
			Bookmarks:  map[string]uint64{},
		}
		if err := st.Save(statePath); err != nil {
			log.Fatalf("save state: %v", err)
		}
		log.Printf("enrolled as %s (%s)", st.Hostname, st.EndpointID)
	}

	channels := agent.DefaultChannels
	if *chans != "" {
		channels = nil
		for _, c := range strings.Split(*chans, ",") {
			channels = append(channels, agent.Channel{Name: strings.TrimSpace(c), Kind: "application"})
		}
	}

	sink := &httpSink{token: st.AgentToken}
	opts := agent.Options{
		Interval: *interval,
		Backfill: *backfill,
		Channels: channels,
		AllWFP:   *allWfp,
		ProcScan: *procscan,
		NetScan:  *netscan,
		DiskPath: *diskPath,
		Once:     *once,

		EndpointID: st.EndpointID,
		Bookmarks:  st.Bookmarks,
		OnBookmarks: func(bm map[string]uint64) error {
			return st.Save(statePath)
		},
	}
	if err := agent.RunLoop(ctx, opts, sink); err != nil {
		log.Fatalf("agent loop: %v", err)
	}
}

// httpSink delivers heartbeats and telemetry to the control-plane API.
type httpSink struct{ token string }

func (h *httpSink) Heartbeat(ctx context.Context, m agent.Metrics, version string) error {
	sc, out, err := postCtx(ctx, "/api/agent/heartbeat", h.token, map[string]any{
		"uptimeSeconds": m.UptimeSec,
		"cpuPct":        m.CPUPct, "memPct": m.MemPct, "diskPct": m.DiskPct,
		"health": "good", "agentVersion": version,
	})
	if err != nil || sc != 200 {
		return fmt.Errorf("HTTP %d %s (%v)", sc, out, err)
	}
	return nil
}

func (h *httpSink) Ingest(ctx context.Context, events []agent.InEvent) error {
	sc, out, err := postCtx(ctx, "/api/agent/events", h.token, map[string]any{"events": events})
	if err != nil || sc != 200 {
		return fmt.Errorf("HTTP %d %s (%v)", sc, out, err)
	}
	return nil
}

func post(path, token string, body any) (int, []byte, error) {
	return postCtx(context.Background(), path, token, body)
}

func postCtx(ctx context.Context, path, token string, body any) (int, []byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", *apiURL+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out := new(bytes.Buffer)
	_, _ = out.ReadFrom(resp.Body)
	return resp.StatusCode, out.Bytes(), nil
}
