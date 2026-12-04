package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aegis/internal/store"
)

/* ---------------- incidents ---------------- */

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.store.ListIncidents(r.Context(), q.Get("status"), limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "incident query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleIncidentStatus(w http.ResponseWriter, r *http.Request) {
	var in struct{ Status string }
	if err := decode(r, &in); err != nil || in.Status == "" {
		writeErr(w, http.StatusBadRequest, "status is required")
		return
	}
	switch in.Status {
	case "open", "investigating", "contained", "closed":
	default:
		writeErr(w, http.StatusBadRequest, "invalid status")
		return
	}
	if err := s.store.SetIncidentStatus(r.Context(), r.PathValue("id"), in.Status); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "incident not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	s.audit(r, "INCIDENT_STATUS", r.PathValue("id")+" -> "+in.Status, "success")
	writeJSON(w, http.StatusOK, map[string]string{"status": in.Status})
}

func (s *Server) handleIncidentNote(w http.ResponseWriter, r *http.Request) {
	var in struct{ Text string }
	if err := decode(r, &in); err != nil || in.Text == "" {
		writeErr(w, http.StatusBadRequest, "text is required")
		return
	}
	u, _ := UserFromCtx(r.Context())
	who := u.Name
	if who == "" {
		who = u.Email
	}
	if err := s.store.AddIncidentNote(r.Context(), r.PathValue("id"), who, in.Text); err != nil {
		writeErr(w, http.StatusInternalServerError, "note failed")
		return
	}
	inc, err := s.store.IncidentByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "incident query failed")
		return
	}
	s.audit(r, "INCIDENT_NOTE", inc.ID, "success")
	writeJSON(w, http.StatusOK, inc)
}

/* ---------------- reports ---------------- */

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	reports, err := s.store.ListReports(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "report query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": reports})
}

func (s *Server) handleCreateReport(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Type string }
	if err := decode(r, &in); err != nil || in.Type == "" {
		writeErr(w, http.StatusBadRequest, "type is required (posture|detections|incidents|endpoints)")
		return
	}
	switch in.Type {
	case "posture", "detections", "incidents", "endpoints":
	default:
		writeErr(w, http.StatusBadRequest, "invalid report type")
		return
	}
	if in.Name == "" {
		in.Name = strings.Title(in.Type) + " report - " + time.Now().UTC().Format("2006-01-02")
	}
	u, _ := UserFromCtx(r.Context())
	body, err := s.store.BuildReportBody(r.Context(), in.Type)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "report build failed")
		return
	}
	rep, err := s.store.CreateReport(r.Context(), store.Report{
		Name: in.Name, Type: in.Type, Status: "ready", Body: body, CreatedBy: u.Email,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "report persist failed")
		return
	}
	s.audit(r, "REPORT_CREATE", rep.Name, "success")
	writeJSON(w, http.StatusCreated, rep)
}

func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.store.ReportByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "report not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "report query failed")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

/* ---------------- process graph ---------------- */

func (s *Server) handleProcessGraph(w http.ResponseWriter, r *http.Request) {
	g, err := s.store.ProcessGraph(r.Context(), r.PathValue("id"), 2000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "graph build failed")
		return
	}
	writeJSON(w, http.StatusOK, g)
}
