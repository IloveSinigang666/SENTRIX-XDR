package agent

// RunLoop is the shared agent cycle, extracted from cmd/aegis-agent so the
// desktop service can drive the exact same collection code against a local
// sink instead of the HTTP API. Console agent and desktop collector share
// this code path; behaviour differences live entirely in the Sink.

import (
	"context"
	"fmt"
	"log"
	"time"

	"aegis/agent/wel"
)

// Sink is where RunLoop delivers heartbeats and telemetry.
type Sink interface {
	// Heartbeat records host health. Implementations must be idempotent.
	Heartbeat(ctx context.Context, m Metrics, version string) error
	// Ingest stores one batch of telemetry events (oldest-first).
	Ingest(ctx context.Context, events []InEvent) error
}

// Options configures RunLoop.
type Options struct {
	Interval time.Duration
	Backfill int // initial recent records per channel on first run
	Channels []Channel
	// AllWFP keeps Security 5156 (WFP allow) events; off by default because
	// they duplicate net_scan telemetry at ~10k/day of noise.
	AllWFP   bool
	ProcScan bool
	NetScan  bool
	DiskPath string
	Once     bool

	// Bookmarks seeds the per-channel EventRecordID cursors and is updated
	// in place as collection advances. OnBookmarks is called whenever the
	// map changes so the caller can persist it (state file / SQLite row).
	Bookmarks   map[string]uint64
	OnBookmarks func(bookmarks map[string]uint64) error

	// EndpointID is stamped onto every telemetry event before it reaches the
	// sink (the desktop sink targets its local endpoint; the console agent
	// targets the enrolled one).
	EndpointID string

	// Logf receives lifecycle messages; nil defaults to log.Printf.
	Logf func(format string, args ...any)
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// RunLoop runs collect+heartbeat cycles until ctx is cancelled (returns nil)
// or opts.Once completes a single cycle.
func RunLoop(ctx context.Context, opts Options, sink Sink) error {
	if opts.Interval <= 0 {
		opts.Interval = 15 * time.Second
	}
	if opts.Bookmarks == nil {
		opts.Bookmarks = map[string]uint64{}
	}

	// skip channels this machine cannot read (missing Sysmon, non-admin Security...)
	var active []Channel
	for _, c := range opts.Channels {
		if wel.ChannelExists(c.Name) {
			active = append(active, c)
			opts.logf("collecting channel %q", c.Name)
		} else {
			opts.logf("channel unavailable, skipping: %q", c.Name)
		}
	}
	if len(active) == 0 {
		opts.logf("warning: no readable channels - heartbeats only")
	}

	PrimeMetrics()
	collectors := make([]Collector, len(active))
	for i, c := range active {
		col := Collector{Channel: c, Backfill: opts.Backfill}
		if c.Kind == "security" && !opts.AllWFP {
			col.ExcludeIDs = []uint32{5156} // WFP allow events duplicate netscan telemetry
			opts.logf("excluding Security 5156 (wfp allow)")
		}
		collectors[i] = col
	}
	var tracker *ProcTracker
	if opts.ProcScan {
		// Re-report the full table every 20 cycles (~5 min at the default
		// interval) so the live graph drops processes that have exited.
		tracker = &ProcTracker{FullEvery: 20}
		opts.logf("process snapshot enabled")
	}
	var conns *ConnTracker
	if opts.NetScan {
		conns = &ConnTracker{}
		opts.logf("network snapshot enabled")
	}

	for cycle := 0; ; cycle++ {
		runCycle(ctx, &opts, sink, collectors, tracker, conns)
		if opts.Once || ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(opts.Interval):
		}
	}
}

func runCycle(ctx context.Context, opts *Options, sink Sink, collectors []Collector, tracker *ProcTracker, conns *ConnTracker) {
	/* heartbeat + host metrics */
	m := CollectMetrics(opts.DiskPath)
	if err := sink.Heartbeat(ctx, m, AgentVersion); err != nil {
		opts.logf("heartbeat: %v", err)
		return
	}

	/* host metrics as a telemetry event */
	now := time.Now()
	evs := []InEvent{{
		EndpointID: opts.EndpointID,
		TS:         &now,
		Type:       "host_metrics",
		Label:      fmt.Sprintf("heartbeat: cpu %.0f%% mem %.0f%% disk %.0f%%", m.CPUPct, m.MemPct, m.DiskPct),
		Payload:    map[string]any{"cpuPct": m.CPUPct, "memPct": m.MemPct, "diskPct": m.DiskPct, "source": "agent"},
	}}

	/* event log collection */
	dirty := false
	for i := range collectors {
		evs2, bm, err := collectors[i].Collect(opts.Bookmarks[collectors[i].Channel.Name])
		if err != nil {
			// channel rotated, locked or a parse issue - log it so failures
			// are visible; retry next cycle.
			opts.logf("collect %q: %v", collectors[i].Channel.Name, err)
			continue
		}
		if bm != opts.Bookmarks[collectors[i].Channel.Name] {
			opts.Bookmarks[collectors[i].Channel.Name] = bm
			dirty = true
		}
		for j := range evs2 {
			evs2[j].EndpointID = opts.EndpointID
		}
		evs = append(evs, evs2...)
	}

	/* live process table -> process_create telemetry (works without Sysmon/4688) */
	var images map[uint32]string
	if tracker != nil {
		procs := tracker.Scan()
		for i := range procs {
			procs[i].EndpointID = opts.EndpointID
		}
		evs = append(evs, procs...)
		images = tracker.Images()
	}

	/* established TCP connections -> net_connect telemetry */
	if conns != nil {
		nets := conns.Scan(images)
		for i := range nets {
			nets[i].EndpointID = opts.EndpointID
		}
		evs = append(evs, nets...)
	}

	if len(evs) > 1 {
		if err := sink.Ingest(ctx, evs); err != nil {
			opts.logf("ingest: %v", err)
			return
		}
		opts.logf("ingested %d events (1 heartbeat + %d telemetry)", len(evs), len(evs)-1)
	} else {
		opts.logf("heartbeat ok (no new event records)")
	}

	if dirty && opts.OnBookmarks != nil {
		if err := opts.OnBookmarks(opts.Bookmarks); err != nil {
			opts.logf("save bookmarks: %v", err)
		}
	}
}
