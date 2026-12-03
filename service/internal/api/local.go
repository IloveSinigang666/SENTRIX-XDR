// Package api layers desktop-only endpoints on top of the lab chi router.
// The lab's routes stay byte-identical; this wrapper claims the subtrees
// that only exist on this device: /api/collector/* and /api/quarantine*.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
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

	// Vault operations run through the engine's runner (direct or elevated
	// helper). Nil hooks degrade to ledger-only responses.
	RestoreItem func(ctx context.Context, item store.QuarantineItem) error
	DiscardItem func(ctx context.Context, item store.QuarantineItem) error
}

func (l *Local) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/collector/status" && r.Method == http.MethodGet:
		l.collectorStatus(w, r)
		return
	case path == "/api/quarantine" && r.Method == http.MethodGet:
		l.quarantineList(w, r)
		return
	case strings.HasSuffix(path, "/restore") && strings.HasPrefix(path, "/api/quarantine/") && r.Method == http.MethodPost:
		l.quarantineRestore(w, r)
		return
	case strings.HasSuffix(path, "/delete") && strings.HasPrefix(path, "/api/quarantine/") && r.Method == http.MethodPost:
		l.quarantineDelete(w, r)
		return
	}
	l.Lab.ServeHTTP(w, r)
}

func (l *Local) collectorStatus(w http.ResponseWriter, r *http.Request) {
	st, err := l.DB.CollectorStatus(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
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
	writeJSON(w, http.StatusOK, out)
}

func (l *Local) quarantineList(w http.ResponseWriter, r *http.Request) {
	items, err := l.DB.ListQuarantine(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (l *Local) quarantineRestore(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/quarantine/"), "/restore")
	item, err := l.DB.QuarantineByID(r.Context(), id)
	if err != nil {
		status := http.StatusInternalServerError
		if err == store.ErrNotFound {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if item.RestoredAt != nil {
		writeErr(w, http.StatusConflict, "already restored")
		return
	}
	if l.RestoreItem != nil {
		if err := l.RestoreItem(r.Context(), item); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := l.DB.MarkQuarantineRestored(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored", "path": item.OriginalPath})
}

func (l *Local) quarantineDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/quarantine/"), "/delete")
	item, err := l.DB.QuarantineByID(r.Context(), id)
	if err != nil {
		status := http.StatusInternalServerError
		if err == store.ErrNotFound {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	if item.RestoredAt == nil && l.DiscardItem != nil {
		// destroy the only copy — explicit, audited via the response row
		if err := l.DiscardItem(r.Context(), item); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := l.DB.DeleteQuarantine(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": "true"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
