package api

import (
	"net"
	"net/http"
	"strconv"

	"aegis/internal/store"
)

// audit records a mutation in the append-only ledger. Audit failures never
// fail the underlying operation; they are best-effort by design.
func (s *Server) auditActor(r *http.Request, actorID, actorName, action, target, result string) {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	_ = s.store.AppendAudit(r.Context(), actorID, actorName, action, target, result, ip)
}

func (s *Server) audit(r *http.Request, action, target, result string) {
	actorID, actorName := "", "system"
	if u, ok := UserFromCtx(r.Context()); ok {
		actorID = u.ID
		actorName = u.Name
		if actorName == "" {
			actorName = u.Email
		}
	}
	s.auditActor(r, actorID, actorName, action, target, result)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := s.store.ListAudit(r.Context(), store.AuditFilter{
		Q:      q.Get("q"),
		Result: q.Get("result"),
		Limit:  limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit query failed")
		return
	}
	integrity, err := s.store.VerifyAudit(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit verification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "integrity": integrity})
}
