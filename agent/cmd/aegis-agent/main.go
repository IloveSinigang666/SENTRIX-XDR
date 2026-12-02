// aegis-agent is the Phase 2 Windows endpoint agent: enrollment, heartbeats
// with host metrics, and real Windows Event Log collection (Sysmon / Security
// / System / Application). Real telemetry is stored with is_synthetic=false —
// the locked decision keeps it separate from eventgen lab data.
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

	"aegis/agent/internal/agent"
	"aegis/agent/internal/wel"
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
	allWfp   = flag.Bool("all-wfp", false, "keep Windows Filtering Platform allow events (Security 5156) — ~10k/day of noise, off by default")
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

func post(path, token string, body any) (int, []byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest("POST", *apiURL+path, bytes.NewReader(b))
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
		log.Printf("state: %s · log: %s · start it with: Start-Service %s (deploy\\agent-service.ps1 does all of this)", state, logf, agent.ServiceName)
	case "uninstall":
		if err := agent.UninstallService(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		log.Printf("service %s removed (state and logs kept)", agent.ServiceName)
	case "status":
		st, err := agent.QueryService()
		if err != nil {
			log.Fatalf("status: %v (needs an elevated shell — or run: sc query %s)", err, agent.ServiceName)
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
		// same loop as the service, but on the console — for troubleshooting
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

// runAgent is the shared agent loop for console and service modes. It returns
// promptly once ctx is cancelled (service stop).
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
			"agent.AgentVersion": agent.AgentVersion, "ip": agent.LocalIP(),
			"group": "windows-agents",
		})
		sc, out, err := post("/api/enrollment/redeem", "", json.RawMessage(body))
		if err != nil || sc != 201 {
			log.Fatalf("enroll: HTTP %d %s (%v)", sc, out, err)
		}
		var red struct {
			Endpoint   struct{ ID string `json:"id"` } `json:"endpoint"`
			AgentToken string                         `json:"agentToken"`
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
	// skip channels this machine cannot read (missing Sysmon, non-admin Security…)
	var active []agent.Channel
	for _, c := range channels {
		if wel.ChannelExists(c.Name) {
			active = append(active, c)
			log.Printf("collecting channel %q", c.Name)
		} else {
			log.Printf("channel unavailable, skipping: %q", c.Name)
		}
	}
	if len(active) == 0 {
		log.Printf("warning: no readable channels — heartbeats only")
	}

	agent.PrimeMetrics()
	collectors := make([]agent.Collector, len(active))
	for i, c := range active {
		col := agent.Collector{Channel: c, Backfill: *backfill}
		if c.Kind == "security" && !*allWfp {
			col.ExcludeIDs = []uint32{5156} // WFP allow events duplicate netscan telemetry
			log.Printf("excluding Security 5156 (wfp allow) — -all-wfp to keep")
		}
		collectors[i] = col
	}
	var tracker *agent.ProcTracker
	if *procscan {
		// Re-report the full table every 20 cycles (~5 min at the default
		// interval) so the live graph drops processes that have exited.
		tracker = &agent.ProcTracker{FullEvery: 20}
		log.Printf("process snapshot enabled (process_create telemetry without Sysmon/4688)")
	}
	var conns *agent.ConnTracker
	if *netscan {
		conns = &agent.ConnTracker{}
		log.Printf("network snapshot enabled (net_connect telemetry)")
	}

	for cycle := 0; ; cycle++ {
		runCycle(st, collectors, tracker, conns, statePath)
		if *once || ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}

func runCycle(st *agent.State, collectors []agent.Collector, tracker *agent.ProcTracker, conns *agent.ConnTracker, statePath string) {
	/* heartbeat + host metrics */
	m := agent.CollectMetrics(*diskPath)
	sc, out, err := post("/api/agent/heartbeat", st.AgentToken, map[string]any{
		"uptimeSeconds": m.UptimeSec,
		"cpuPct":        m.CPUPct, "memPct": m.MemPct, "diskPct": m.DiskPct,
		"health": "good", "agent.AgentVersion": agent.AgentVersion,
	})
	if err != nil || sc != 200 {
		log.Printf("heartbeat: HTTP %d %s (%v)", sc, out, err)
		return
	}

	/* host metrics as a telemetry event */
	now := time.Now()
	evs := []agent.InEvent{{
		EndpointID: st.EndpointID,
		TS:         &now,
		Type:       "host_metrics",
		Label:      fmt.Sprintf("heartbeat: cpu %.0f%% mem %.0f%% disk %.0f%%", m.CPUPct, m.MemPct, m.DiskPct),
		Payload:    map[string]any{"cpuPct": m.CPUPct, "memPct": m.MemPct, "diskPct": m.DiskPct, "source": "agent"},
	}}

	/* event log collection */
	dirty := false
	for i := range collectors {
		evs2, bm, err := collectors[i].Collect(st.Bookmarks[collectors[i].Channel.Name])
		if err != nil {
			// channel rotated, locked or a parse issue — log it so failures
			// are visible; retry next cycle.
			log.Printf("collect %q: %v", collectors[i].Channel.Name, err)
			continue
		}
		if len(evs2) > 0 {
			log.Printf("collect %q: %d events (bm %d -> %d)", collectors[i].Channel.Name, len(evs2), st.Bookmarks[collectors[i].Channel.Name], bm)
		}
		if bm != st.Bookmarks[collectors[i].Channel.Name] {
			st.Bookmarks[collectors[i].Channel.Name] = bm
			dirty = true
		}
		for j := range evs2 {
			evs2[j].EndpointID = st.EndpointID
		}
		evs = append(evs, evs2...)
	}

	/* live process table → process_create telemetry (works without Sysmon/4688) */
	var images map[uint32]string
	if tracker != nil {
		procs := tracker.Scan()
		for i := range procs {
			procs[i].EndpointID = st.EndpointID
		}
		evs = append(evs, procs...)
		images = tracker.Images()
	}

	/* established TCP connections → net_connect telemetry */
	if conns != nil {
		nets := conns.Scan(images)
		for i := range nets {
			nets[i].EndpointID = st.EndpointID
		}
		evs = append(evs, nets...)
	}

	if len(evs) > 1 {
		sc, out, err := post("/api/agent/events", st.AgentToken, map[string]any{"events": evs})
		if err != nil || sc != 200 {
			log.Printf("ingest: HTTP %d %s (%v)", sc, out, err)
			return
		}
		log.Printf("ingested %d events (1 heartbeat + %d telemetry)", len(evs), len(evs)-1)
	} else {
		log.Printf("heartbeat ok (no new event records)")
	}

	if dirty {
		if err := st.Save(statePath); err != nil {
			log.Printf("save state: %v", err)
		}
	}
}
