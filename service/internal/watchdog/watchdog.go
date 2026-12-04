// Package watchdog is the service's self-protection loop: it observes its
// own telemetry flow and the Sysmon service, and self-ingests events when
// either degrades. The behavioral detectors turn those events into
// detections (telemetry gap = someone paused or blinded the EDR; Sysmon
// disappearance = tampering with the kernel telemetry source).
package watchdog

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"aegis/service/internal/store"
)

type Watchdog struct {
	db       *store.DB
	endpoint store.Endpoint
	// Check every tick; a gap is declared after max(3 ticks, 2 minutes)
	// without any new event while telemetry was flowing before.
	interval time.Duration
	// SysmonInstalled, when set, is polled for service presence transitions.
	SysmonInstalled func() bool
}

func New(db *store.DB, ep store.Endpoint, interval time.Duration) *Watchdog {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Watchdog{db: db, endpoint: ep, interval: interval}
}

// Run blocks until ctx is cancelled. State is per-run: a gap episode is
// reported once, then stays quiet until telemetry resumes.
func (w *Watchdog) Run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	flowing := false // saw events recently
	gapReported := false
	sysmonWas := true // unknown -> assume present, transitions only alert

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		maxTS, err := w.db.MaxEventTS(ctx)
		if err != nil {
			continue
		}
		now := time.Now().UTC()
		gapLimit := 3 * w.interval
		if gapLimit < 2*time.Minute {
			gapLimit = 2 * time.Minute
		}

		switch {
		case maxTS != nil && now.Sub(*maxTS) <= gapLimit:
			flowing = true
			gapReported = false
		case maxTS != nil && flowing && !gapReported:
			gapReported = true
			w.ingest(ctx, "telemetry_gap", map[string]any{
				"lastEventAt": maxTS.UTC().Format(time.RFC3339),
				"silenceSec":  int(now.Sub(*maxTS).Seconds()),
				"source":      "watchdog",
			})
			log.Printf("watchdog: telemetry gap - no events for %s", now.Sub(*maxTS).Round(time.Second))
		case maxTS == nil:
			// no telemetry ever recorded - nothing to guard yet
		}

		if w.SysmonInstalled != nil {
			present := w.SysmonInstalled()
			if sysmonWas && !present {
				w.ingest(ctx, "sysmon_state", map[string]any{
					"State":  "Stopped",
					"source": "watchdog",
				})
				log.Printf("watchdog: Sysmon service disappeared")
			}
			sysmonWas = present
		}
	}
}

// ingest self-reports an observation into the normal event pipeline so the
// detection engine and the audit history see it like any other telemetry.
func (w *Watchdog) ingest(ctx context.Context, eventType string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	now := time.Now().UTC()
	_, err := w.db.CreateEvents(ctx, []store.EventIn{{
		EndpointID: w.endpoint.ID,
		Type:       eventType,
		TS:         &now,
		Label:      eventType,
		Payload:    raw,
	}}, false)
	if err != nil {
		log.Printf("watchdog: ingest %s: %v", eventType, err)
	}
}
