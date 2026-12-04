package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"aegis/internal/intel"
	"aegis/internal/respond"
	"aegis/internal/store"
)

/* ---------------- TI enrichment ---------------- */

// handleIocProviders reports which enrichment providers are configured. The
// enabled flag reflects the real environment (API keys), nothing is simulated.
func (s *Server) handleIocProviders(w http.ResponseWriter, r *http.Request) {
	type prov struct {
		Name    string `json:"name"`
		EnvKey  string `json:"envKey"`
		Kind    string `json:"kind"`
		Enabled bool   `json:"enabled"`
	}
	out := []prov{}
	for _, p := range intel.Providers() {
		out = append(out, prov{Name: p.Name, EnvKey: p.EnvKey, Kind: p.Kind, Enabled: p.Enabled})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleEnrich(w http.ResponseWriter, r *http.Request) {
	value := strings.TrimSpace(r.URL.Query().Get("value"))
	if value == "" {
		writeErr(w, http.StatusBadRequest, "value query parameter is required")
		return
	}
	res := intel.Enrich(r.Context(), func(v string) (string, int, string, bool) {
		return s.store.LookupIoc(r.Context(), v)
	}, value)
	writeJSON(w, http.StatusOK, res)
}

/* ---------------- response actions ---------------- */

func (s *Server) handleListResponses(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListResponseActions(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "response query failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleProposeResponse(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind       string          `json:"kind"`
		EndpointID string          `json:"endpointId"`
		Title      string          `json:"title"`
		Detail     string          `json:"detail"`
		Params     json.RawMessage `json:"params"`
	}
	if err := decode(r, &in); err != nil || in.Kind == "" || in.EndpointID == "" {
		writeErr(w, http.StatusBadRequest, "kind and endpointId are required")
		return
	}
	u, _ := UserFromCtx(r.Context())
	title := in.Title
	if title == "" {
		title = in.Kind + " - " + in.EndpointID
	}
	id, err := respond.Propose(r.Context(), s.store, in.Kind, in.EndpointID, title, in.Detail, in.Params, u.Email)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "RESPONSE_PROPOSE", in.Kind+" - "+in.EndpointID, "success")
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "status": "pending"})
}

func (s *Server) handleDecideResponse(w http.ResponseWriter, r *http.Request) {
	var in struct{ Decision string }
	if err := decode(r, &in); err != nil || in.Decision == "" {
		writeErr(w, http.StatusBadRequest, "decision (approve|reject) is required")
		return
	}
	u, _ := UserFromCtx(r.Context())
	var err error
	if in.Decision == "approve" {
		err = respond.Approve(r.Context(), s.store, r.PathValue("id"), u.Email, s.Executor)
	} else if in.Decision == "reject" {
		err = respond.Reject(r.Context(), s.store, r.PathValue("id"), u.Email)
	} else {
		writeErr(w, http.StatusBadRequest, "decision must be approve or reject")
		return
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.audit(r, "RESPONSE_"+strings.ToUpper(in.Decision), r.PathValue("id"), "success")
	writeJSON(w, http.StatusOK, map[string]string{"decision": in.Decision})
}

func (s *Server) handleLiftIsolation(w http.ResponseWriter, r *http.Request) {
	var err error
	if s.LiftHook != nil {
		err = s.LiftHook(r.Context(), r.PathValue("id"))
	} else {
		err = respond.LiftIsolation(r.Context(), s.store, r.PathValue("id"))
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lift failed")
		return
	}
	s.audit(r, "ISOLATION_LIFT", r.PathValue("id"), "success")
	writeJSON(w, http.StatusOK, map[string]string{"isolated": "false"})
}

/* ---------------- webhooks ---------------- */

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "webhook query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var in struct{ URL, Secret, Kind string }
	if err := decode(r, &in); err != nil || in.URL == "" || !strings.HasPrefix(in.URL, "http") {
		writeErr(w, http.StatusBadRequest, "url is required")
		return
	}
	if in.Kind == "" {
		in.Kind = "detections"
	}
	wh, err := s.store.CreateWebhook(r.Context(), in.URL, in.Secret, in.Kind)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "webhook creation failed")
		return
	}
	s.audit(r, "WEBHOOK_CREATE", wh.URL, "success")
	writeJSON(w, http.StatusCreated, wh)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteWebhook(r.Context(), r.PathValue("id")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "delete failed")
		return
	}
	s.audit(r, "WEBHOOK_DELETE", r.PathValue("id"), "success")
	writeJSON(w, http.StatusOK, map[string]string{"deleted": "true"})
}

/* ---------------- exports (SIEM-friendly) ---------------- */

func (s *Server) handleExportEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, _, err := s.store.ListEvents(r.Context(), store.EventFilter{Limit: limit})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "export failed")
		return
	}
	var b strings.Builder
	b.WriteString("ts,hostname,type,label,origin\n")
	for _, e := range items {
		origin := "real"
		if e.IsSynthetic {
			origin = "synthetic"
		}
		label := strings.ReplaceAll(e.Label, "\"", "'")
		label = strings.ReplaceAll(label, "\n", " ")
		b.WriteString(fmt.Sprintf("%s,%s,%s,\"%s\",%s\n", e.TS, e.Hostname, e.Type, label, origin))
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=aegis-events.csv")
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleExportDetections(w http.ResponseWriter, r *http.Request) {
	items, _, err := s.store.ListDetections(r.Context(), "", "", "", 1000, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "export failed")
		return
	}
	var b strings.Builder
	b.WriteString("ts,hostname,severity,status,title,mitre\n")
	for _, d := range items {
		title := strings.ReplaceAll(d.Title, "\"", "'")
		b.WriteString(fmt.Sprintf("%s,%s,%s,%s,\"%s\",%s\n", d.TS, d.Hostname, d.Sev, d.Status, title, d.Mitre))
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=aegis-detections.csv")
	_, _ = w.Write([]byte(b.String()))
}

/* ---------------- bench ---------------- */

func (s *Server) handleBench(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("events"))
	endpointID, err := s.store.FirstEndpointID(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "no endpoints enrolled - enroll a host or run eventgen first")
		return
	}
	res, err := s.store.BenchIngest(r.Context(), endpointID, n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "bench failed")
		return
	}
	s.audit(r, "BENCH_RUN", fmt.Sprintf("%d events", res.Events), "warning")
	writeJSON(w, http.StatusOK, res)
}
