// Package collector drives the shared agent.RunLoop against the local SQLite
// store: the desktop app collects its own Windows Event Log telemetry with
// the exact code path the lab agent uses, minus enrollment and HTTP.
package collector

import (
	"context"
	"encoding/json"
	"time"

	"aegis/agent/agent"
	"aegis/service/internal/store"
)

// Collector owns the telemetry loop for this machine.
type Collector struct {
	db        *store.DB
	endpoint  store.Endpoint
	facts     store.HostInfo
	interval  time.Duration
	Once      bool // run a single cycle (diagnostics/tests)
	bookmarks map[string]uint64

	// AfterIngest, when set, is called after each batch lands (the service
	// uses it to wake the detection engine immediately).
	AfterIngest func()
}

// New builds the collector for the local endpoint and restores the persisted
// channel bookmarks so collection resumes without gaps or duplicates.
func New(db *store.DB, ep store.Endpoint, facts store.HostInfo, interval time.Duration) *Collector {
	c := &Collector{db: db, endpoint: ep, facts: facts, interval: interval, bookmarks: map[string]uint64{}}
	if bm, err := db.AllBookmarks(context.Background()); err == nil && bm != nil {
		c.bookmarks = bm
	}
	return c
}

// LiveProcess is one row of the machine's real-time process table.
type LiveProcess struct {
	PID     uint32 `json:"pid"`
	Image   string `json:"image"`
	User    string `json:"user,omitempty"`
	Started string `json:"started,omitempty"`
	Hash    string `json:"hash,omitempty"`
	Signed  *bool  `json:"signed,omitempty"`
}

// LiveProcesses returns the current process table - a real-time Toolhelp32
// snapshot (not the event history), so response actions can only target
// processes that exist right now.
func (c *Collector) LiveProcesses(ctx context.Context) ([]LiveProcess, error) {
	procs, err := agent.SnapshotProcesses()
	if err != nil {
		return nil, err
	}
	out := make([]LiveProcess, 0, len(procs))
	for _, p := range procs {
		lp := LiveProcess{PID: p.PID, Image: p.Image, User: p.User, Hash: p.Hash}
		if !p.Started.IsZero() {
			lp.Started = p.Started.UTC().Format(time.RFC3339Nano)
		}
		if p.Verified {
			v := p.Signed
			lp.Signed = &v
		}
		out = append(out, lp)
	}
	return out, nil
}

// Start runs the collection loop until ctx is cancelled. It returns after the
// first cycle completes (or fails), so the caller learns the collector is
// alive; the loop keeps running in the background.
func (c *Collector) Start(ctx context.Context) error {
	// refresh machine facts + liveness on every start
	if err := c.db.UpdateHostFacts(ctx, c.facts); err != nil {
		return err
	}

	sink := &sqliteSink{db: c.db, endpointID: c.endpoint.ID, afterIngest: c.AfterIngest}
	opts := agent.Options{
		Interval: c.interval,
		Backfill: 50, // first run per channel: keep the 50 most recent records
		Channels: agent.DefaultChannels,
		ProcScan: true, // process_create telemetry works without Sysmon/4688
		NetScan:  true,
		DiskPath: `C:\`,
		Once:     c.Once,

		EndpointID: c.endpoint.ID,
		Bookmarks:  c.bookmarks,
		OnBookmarks: func(bm map[string]uint64) error {
			return c.db.SetBookmarks(ctx, bm)
		},
	}
	return agent.RunLoop(ctx, opts, sink)
}

// sqliteSink writes telemetry straight into the local store with
// is_synthetic=false - real telemetry per the locked decision.
type sqliteSink struct {
	db          *store.DB
	endpointID  string
	afterIngest func()
}

func (s *sqliteSink) Heartbeat(ctx context.Context, m agent.Metrics, version string) error {
	h := store.Heartbeat{
		UptimeSeconds: int64(m.UptimeSec),
		AgentVersion:  &version,
		CPUPct:        f32(m.CPUPct),
		MemPct:        f32(m.MemPct),
		DiskPct:       f32(m.DiskPct),
	}
	return s.db.Heartbeat(ctx, s.endpointID, h)
}

func (s *sqliteSink) Ingest(ctx context.Context, events []agent.InEvent) error {
	in := make([]store.EventIn, 0, len(events))
	for _, e := range events {
		payload, err := json.Marshal(e.Payload)
		if err != nil {
			payload = json.RawMessage(`{}`)
		}
		ep := e.EndpointID
		if ep == "" {
			ep = s.endpointID
		}
		in = append(in, store.EventIn{
			EndpointID: ep,
			TS:         e.TS,
			Type:       e.Type,
			Label:      e.Label,
			Payload:    payload,
		})
	}
	_, err := s.db.CreateEvents(ctx, in, false)
	if err == nil && s.afterIngest != nil {
		s.afterIngest()
	}
	return err
}

func f32(v float64) *float32 { x := float32(v); return &x }

// compile-time check: the sink satisfies the shared agent interface
var _ agent.Sink = (*sqliteSink)(nil)
