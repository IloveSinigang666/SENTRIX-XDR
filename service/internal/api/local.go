// Package api is the Phase 0 local HTTP surface: a small subset of the lab
// routes, served over the named pipe. Phase 1 replaces this with the full chi
// router from server/internal/api once the SQLite store implements the
// complete interface.
package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"aegis/service/internal/store"
)

// Handler holds the service's API dependencies.
type Handler struct {
	DB       *store.DB
	User     store.User
	Endpoint store.Endpoint
	Version  string
	Started  time.Time
}

// Routes builds the local router.
func (h *Handler) Routes() http.Handler {
	m := http.NewServeMux()

	m.HandleFunc("GET /healthz", h.health)
	m.HandleFunc("GET /api/me", h.me)
	m.HandleFunc("GET /api/overview/stats", h.overview)
	m.HandleFunc("GET /api/endpoints", h.endpoints)
	m.HandleFunc("GET /api/endpoints/{id}", h.endpoint)
	m.HandleFunc("GET /api/events", h.events)
	m.HandleFunc("POST /api/events", h.ingest)
	m.HandleFunc("GET /api/collector/status", h.collector)

	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "path": r.URL.Path})
	})
	return m
}

func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	if err := h.DB.Ping(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"service":   "aegis-edr",
		"version":   h.Version,
		"uptimeSec": int64(time.Since(h.Started).Seconds()),
		"transport": "named-pipe",
	})
}

func (h *Handler) me(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.User)
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	st, err := h.DB.Overview(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *Handler) endpoints(w http.ResponseWriter, r *http.Request) {
	items, total, err := h.DB.ListEndpoints(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (h *Handler) endpoint(w http.ResponseWriter, r *http.Request) {
	e, err := h.DB.EndpointByID(r.Context(), r.PathValue("id"))
	if err != nil {
		status := http.StatusInternalServerError
		if err == store.ErrNotFound {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.EventFilter{
		EndpointID: q.Get("endpointId"),
		Type:       q.Get("type"),
		Q:          q.Get("q"),
		Limit:      atoi(q.Get("limit"), 100),
		Offset:     atoi(q.Get("offset"), 0),
	}
	if since := q.Get("since"); since != "" {
		if t, err := time.Parse(time.RFC3339, since); err == nil {
			f.Since = t
		}
	}
	items, total, err := h.DB.ListEvents(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

type ingestEvent struct {
	EndpointID string          `json:"endpointId"`
	TS         string          `json:"ts"`
	Type       string          `json:"type"`
	Label      string          `json:"label"`
	Payload    json.RawMessage `json:"payload"`
}

func (h *Handler) ingest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events      []ingestEvent `json:"events"`
		IsSynthetic bool          `json:"isSynthetic"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	events := make([]store.Event, 0, len(body.Events))
	for _, e := range body.Events {
		ep := e.EndpointID
		if ep == "" {
			ep = h.Endpoint.ID
		}
		events = append(events, store.Event{
			EndpointID:  ep,
			TS:          e.TS,
			Type:        e.Type,
			Label:       e.Label,
			Payload:     e.Payload,
			IsSynthetic: body.IsSynthetic,
		})
	}
	n, err := h.DB.CreateEvents(r.Context(), events)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ingested": n})
}

func (h *Handler) collector(w http.ResponseWriter, r *http.Request) {
	st, err := h.DB.CollectorStatus(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func atoi(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}
