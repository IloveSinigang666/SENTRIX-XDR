package api

import (
	"errors"
	"net/http"
	"strconv"

	"aegis/internal/detect"
	"aegis/internal/store"
)

/* ---------------- detections ---------------- */

func (s *Server) handleListDetections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.store.ListDetections(r.Context(),
		q.Get("status"), q.Get("sev"), q.Get("endpointId"), limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "detection query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleDetectionStatus(w http.ResponseWriter, r *http.Request) {
	var in struct{ Status string }
	if err := decode(r, &in); err != nil || in.Status == "" {
		writeErr(w, http.StatusBadRequest, "status is required")
		return
	}
	switch in.Status {
	case "new", "in_progress", "contained", "resolved", "false_positive":
	default:
		writeErr(w, http.StatusBadRequest, "invalid status")
		return
	}
	d, err := s.store.SetDetectionStatus(r.Context(), r.PathValue("id"), in.Status)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "detection not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

/* ---------------- rules ---------------- */

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var in store.RuleInput
	if err := decode(r, &in); err != nil || in.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	rule, err := s.store.CreateRule(r.Context(), in)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule creation failed")
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleRuleEnabled(w http.ResponseWriter, r *http.Request) {
	var in struct{ Enabled bool }
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rule, err := s.store.SetRuleEnabled(r.Context(), r.PathValue("id"), in.Enabled)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

// handleImportSigma accepts raw Sigma YAML (subset) and creates a disabled
// rule; enabling it is a separate, deliberate action.
func (s *Server) handleImportSigma(w http.ResponseWriter, r *http.Request) {
	var in struct{ Content string }
	if err := decode(r, &in); err != nil || in.Content == "" {
		writeErr(w, http.StatusBadRequest, "content (Sigma YAML) is required")
		return
	}
	name, sev, mitre, specJSON, err := detect.SigmaToRule(in.Content)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := false
	rule, err := s.store.CreateRule(r.Context(), store.RuleInput{
		Name: name, Format: "sigma", Severity: sev, Mitre: mitre,
		Spec: []byte(specJSON), Content: in.Content, Enabled: &enabled,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "rule import failed")
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

/* ---------------- iocs ---------------- */

func (s *Server) handleListIocs(w http.ResponseWriter, r *http.Request) {
	iocs, err := s.store.ListIocs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ioc query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": iocs})
}

func (s *Server) handleCreateIoc(w http.ResponseWriter, r *http.Request) {
	var in store.Ioc
	if err := decode(r, &in); err != nil || in.Value == "" {
		writeErr(w, http.StatusBadRequest, "value is required")
		return
	}
	ioc, err := s.store.CreateIoc(r.Context(), in)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ioc creation failed")
		return
	}
	writeJSON(w, http.StatusCreated, ioc)
}
