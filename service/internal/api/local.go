// Package api layers desktop-only endpoints on top of the lab chi router.
// The lab's 27 routes stay byte-identical; this wrapper only claims the
// /api/collector/* subtree, which has no meaning in the multi-host lab.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"aegis/service/internal/collector"
	"aegis/service/internal/store"
)

// Local serves the merged route surface for the desktop pipe.
type Local struct {
	Lab       http.Handler
	DB        *store.DB
	Collector *collector.Collector
	Started   time.Time
	Version   string
}

func (l *Local) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/collector/status" && r.Method == http.MethodGet {
		l.collectorStatus(w, r)
		return
	}
	l.Lab.ServeHTTP(w, r)
}

func (l *Local) collectorStatus(w http.ResponseWriter, r *http.Request) {
	st, err := l.DB.CollectorStatus(r.Context())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	type status struct {
		store.CollectorStatus
		EventsPerMin float64 `json:"eventsPerMin"`
		UptimeSec    int64   `json:"uptimeSec"`
		Version      string  `json:"version"`
	}
	out := status{CollectorStatus: st, UptimeSec: int64(time.Since(l.Started).Seconds()), Version: l.Version}
	// events/min over the last 5 minutes of ingest
	cutoff := store.FromTime(time.Now().Add(-5 * time.Minute))
	var recent int64
	if err := l.DB.SQL().QueryRowContext(r.Context(),
		`SELECT count(*) FROM events WHERE ingested_at > ?`, cutoff).Scan(&recent); err == nil {
		out.EventsPerMin = float64(recent) / 5
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
