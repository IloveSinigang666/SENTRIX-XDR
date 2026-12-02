package api

import (
	"errors"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"aegis/internal/store"
)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "user query failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Email, Role, Password string }
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Email = strings.TrimSpace(strings.ToLower(in.Email))
	in.Role = strings.TrimSpace(in.Role)
	if in.Name == "" || !strings.Contains(in.Email, "@") {
		writeErr(w, http.StatusBadRequest, "name and a valid email are required")
		return
	}
	if in.Role == "" {
		in.Role = "analyst"
	}
	switch in.Role {
	case "admin", "analyst", "viewer":
	default:
		writeErr(w, http.StatusBadRequest, "invalid role")
		return
	}
	if in.Password == "" {
		in.Password = "aegis-demo"
	}
	if len(in.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "password hash failed")
		return
	}
	u, err := s.store.CreateUser(r.Context(), in.Name, in.Email, in.Role, string(hash))
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "email already exists")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "user creation failed")
		return
	}
	s.audit(r, "USER_CREATE", u.Email, "success")
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var in struct{ Role, Status string }
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if in.Role != "" {
		switch in.Role {
		case "admin", "analyst", "viewer":
		default:
			writeErr(w, http.StatusBadRequest, "invalid role")
			return
		}
	}
	if in.Status != "" {
		switch in.Status {
		case "active", "disabled":
		default:
			writeErr(w, http.StatusBadRequest, "invalid status")
			return
		}
	}
	u, err := s.store.UpdateUser(r.Context(), r.PathValue("id"), in.Role, in.Status)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "user update failed")
		return
	}
	s.audit(r, "USER_UPDATE", u.Email, "success")
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleRevokeEndpoint(w http.ResponseWriter, r *http.Request) {
	e, err := s.store.RevokeEndpoint(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "revoke failed")
		return
	}
	s.audit(r, "AGENT_REVOKE", e.Hostname, "success")
	writeJSON(w, http.StatusOK, e)
}
