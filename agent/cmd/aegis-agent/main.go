// aegis-agent is the Phase 2 Windows endpoint agent: enrollment, heartbeats
// with host metrics, and real Windows Event Log collection (Sysmon / Security
// / System / Application). Real telemetry is stored with is_synthetic=false —
// the locked decision keeps it separate from eventgen lab data.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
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
	chans    = flag.String("channels", "", "comma-separated channel list (default: sysmon,security,system,application)")
	diskPath = flag.String("disk", "C:\\", "disk usage path")
	name     = flag.String("name", "", "override hostname (lab use)")
	once     = flag.Bool("once", false, "run one cycle and exit")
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
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("aegis-agent: ")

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
		collectors[i] = agent.Collector{Channel: c, Backfill: *backfill}
	}

	for cycle := 0; ; cycle++ {
		runCycle(st, collectors, statePath)
		if *once {
			return
		}
		time.Sleep(*interval)
	}
}

func runCycle(st *agent.State, collectors []agent.Collector, statePath string) {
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
			continue // channel rotated or momentarily locked — retry next cycle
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

	if len(evs) > 1 {
		sc, out, err := post("/api/agent/events", st.AgentToken, map[string]any{"events": evs})
		if err != nil || sc != 200 {
			log.Printf("ingest: HTTP %d %s (%v)", sc, out, err)
			return
		}
		log.Printf("ingested %d events (1 heartbeat + %d event log records)", len(evs), len(evs)-1)
	} else {
		log.Printf("heartbeat ok (no new event records)")
	}

	if dirty {
		if err := st.Save(statePath); err != nil {
			log.Printf("save state: %v", err)
		}
	}
}
