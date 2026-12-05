package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"aegis/internal/store"
)

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	return dec.Decode(v)
}

/* ---------------- auth ---------------- */

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	u, hash, err := s.store.Authenticate(r.Context(), in.Email)
	if errors.Is(err, store.ErrNotFound) {
		// Constant-ish time: still run bcrypt against a dummy hash.
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$C6UzMDM.H6dfI/f/IKcEeO7KrTbiQyOpDCJUzAuE8zWqbpGjcN0Ha"), []byte(in.Password))
		s.auditActor(r, "", in.Email, "AUTH_LOGIN", in.Email, "failure")
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "login failed")
		return
	}
	if u.Status != "active" {
		s.auditActor(r, u.ID, u.Name, "AUTH_LOGIN", u.Email, "failure")
		writeErr(w, http.StatusForbidden, "account disabled")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		s.auditActor(r, u.ID, u.Name, "AUTH_LOGIN", u.Email, "failure")
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	token, err := s.issueJWT(u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token signing failed")
		return
	}
	s.auditActor(r, u.ID, u.Name, "AUTH_LOGIN", u.Email, "success")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": u})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFromCtx(r.Context())
	writeJSON(w, http.StatusOK, u)
}

/* ---------------- overview + endpoints ---------------- */

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.Overview(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "stats query failed")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleListEndpoints(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.store.ListEndpoints(r.Context(), store.EndpointFilter{
		Q:      q.Get("q"),
		Status: q.Get("status"),
		Group:  q.Get("group"),
		Health: q.Get("health"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "endpoint query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleGetEndpoint(w http.ResponseWriter, r *http.Request) {
	e, err := s.store.EndpointByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "endpoint query failed")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

/* ---------------- events ---------------- */

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	var since time.Time
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = t
	}
	items, total, err := s.store.ListEvents(r.Context(), store.EventFilter{
		EndpointID: q.Get("endpointId"),
		Type:       q.Get("type"),
		Q:          q.Get("q"),
		Since:      since,
		Limit:      limit,
		Offset:     offset,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "event query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

/* ---------------- entities (Phase 1 XDR foundation) ---------------- */

func (s *Server) handleListEntities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.store.ListEntities(r.Context(), q.Get("type"), q.Get("q"), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entity query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleEntityEvents(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" {
		writeErr(w, http.StatusBadRequest, "key query parameter required")
		return
	}
	items, err := s.store.EntityEvents(r.Context(), key, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entity event query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// handlePurgeEvents deletes events in bulk (admin). Scope comes as an optional
// JSON body: { "before": RFC3339, "types": ["security_event", ...],
// "syntheticOnly": bool }. Every call lands in the audit ledger.
func (s *Server) handlePurgeEvents(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Before        string   `json:"before"`
		Types         []string `json:"types"`
		SyntheticOnly bool     `json:"syntheticOnly"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	sc := store.PurgeScope{Types: in.Types, SyntheticOnly: in.SyntheticOnly}
	if in.Before != "" {
		t, err := time.Parse(time.RFC3339, in.Before)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "before must be RFC3339")
			return
		}
		sc.Before = &t
	}
	deleted, err := s.store.PurgeEvents(r.Context(), sc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "purge failed")
		return
	}
	scope := "all"
	if sc.Before != nil {
		scope = "before " + in.Before
	}
	if len(sc.Types) > 0 {
		scope = strings.Join(sc.Types, ",")
	}
	if sc.SyntheticOnly {
		scope += " (synthetic only)"
	}
	s.audit(r, "EVENTS_PURGE", scope, fmt.Sprintf("deleted %d events", deleted))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

// handleIngest accepts event batches. Auth is service token (synthetic,
// flagged is_synthetic = true) or agent token (real telemetry).
func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	var in struct{ Events []store.EventIn }
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(in.Events) == 0 || len(in.Events) > 5000 {
		writeErr(w, http.StatusBadRequest, "events must contain 1..5000 items")
		return
	}

	// Determine auth mode: agent token sets endpoint context; service token
	// requires explicit endpointId per event and forces the synthetic flag.
	synthetic := false
	if id, ok := EndpointIDFromCtx(r.Context()); ok {
		for i := range in.Events {
			in.Events[i].EndpointID = id
		}
	} else if _, ok := ServiceFromCtx(r.Context()); ok {
		synthetic = true
	} else {
		writeErr(w, http.StatusUnauthorized, "agent or service token required")
		return
	}

	for _, e := range in.Events {
		if e.EndpointID == "" || e.Type == "" {
			writeErr(w, http.StatusBadRequest, "each event needs endpointId and type")
			return
		}
	}
	n, err := s.store.CreateEvents(r.Context(), in.Events, synthetic)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "event insert failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inserted": n, "synthetic": synthetic})
}

/* ---------------- agent ---------------- */

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var h store.Heartbeat
	if err := decode(r, &h); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	endpointID, ok := EndpointIDFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "agent token required")
		return
	}
	if err := s.store.Heartbeat(r.Context(), endpointID, h); err != nil {
		writeErr(w, http.StatusInternalServerError, "heartbeat failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleServiceHeartbeat lets the synthetic generator refresh endpoint
// liveness by endpointId (body), authenticated with the service token.
func (s *Server) handleServiceHeartbeat(w http.ResponseWriter, r *http.Request) {
	var in struct {
		EndpointID string `json:"endpointId"`
		store.Heartbeat
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if in.EndpointID == "" {
		writeErr(w, http.StatusBadRequest, "endpointId is required")
		return
	}
	if _, err := s.store.EndpointByID(r.Context(), in.EndpointID); err != nil {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if err := s.store.Heartbeat(r.Context(), in.EndpointID, in.Heartbeat); err != nil {
		writeErr(w, http.StatusInternalServerError, "heartbeat failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

/* ---------------- enrollment ---------------- */

func (s *Server) handleCreateEnrollment(w http.ResponseWriter, r *http.Request) {
	var in struct{ TTLMinutes int `json:"ttlMinutes"` }
	_ = decode(r, &in)
	if in.TTLMinutes <= 0 || in.TTLMinutes > 24*60 {
		in.TTLMinutes = 30
	}
	u, _ := UserFromCtx(r.Context())
	c, err := s.store.CreateEnrollmentCode(r.Context(), u.ID, time.Duration(in.TTLMinutes)*time.Minute)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "code creation failed")
		return
	}
	s.audit(r, "ENROLLMENT_CREATE", c.Code, "success")
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleListEnrollment(w http.ResponseWriter, r *http.Request) {
	codes, err := s.store.ListEnrollmentCodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "code query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": codes})
}

func (s *Server) handleRevokeEnrollment(w http.ResponseWriter, r *http.Request) {
	err := s.store.RevokeEnrollmentCode(r.Context(), r.PathValue("code"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "code not found or already used")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "revoke failed")
		return
	}
	s.audit(r, "ENROLLMENT_REVOKE", r.PathValue("code"), "success")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleRedeem(w http.ResponseWriter, r *http.Request) {
	var in store.RedeemInput
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if in.Code == "" || in.Hostname == "" {
		writeErr(w, http.StatusBadRequest, "code and hostname are required")
		return
	}
	e, agentToken, err := s.store.RedeemCode(r.Context(), in)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "code invalid, expired or revoked")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "hostname already enrolled")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "enrollment failed")
	default:
		s.auditActor(r, "", "system", "ENROLLMENT_REDEEM", in.Hostname, "success")
		writeJSON(w, http.StatusCreated, map[string]any{"endpoint": e, "agentToken": agentToken})
	}
}

/* ---------------- meta ---------------- */

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "database unreachable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "time": s.now().UTC().Format(time.RFC3339)})
}
