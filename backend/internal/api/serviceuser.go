package api

// Settings-managed API token (machine integrations): when configured, a
// request bearing exactly this token authenticates as the dedicated SOAR
// service account — no user login round-trip. RBAC stays in the path (the
// service account is a real user row with the analyst role), mirroring how
// the agent and ingest tokens have their own middleware lanes.

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"

	"aegis/internal/store"
)

// ServiceUserEmail is the dedicated machine-integration account.
const ServiceUserEmail = "svc-soar@aegis.local"

// ServiceUserName / ServiceUserRole keep the account recognizable in the
// dashboard's user list.
const (
	ServiceUserName = "SOAR Integration"
	ServiceUserRole = "analyst"
)

// apiTokenGuard is the runtime token state; settable because the desktop
// service reads the token from its DPAPI-protected settings at boot and on
// rotation, while the lab reads it from the environment.
type apiTokenGuard struct {
	mu    sync.RWMutex
	token string
}

// EnsureServiceUser provisions the machine-integration account when an API
// token is configured. Existing accounts are left untouched.
func (s *Server) EnsureServiceUser(ctx context.Context) error {
	if s.cfg.APIToken == "" && s.apiToken.get() == "" {
		return nil
	}
	if _, _, err := s.store.Authenticate(ctx, ServiceUserEmail); err == nil {
		return nil // already provisioned
	}
	_, err := s.store.CreateUser(ctx, ServiceUserName, ServiceUserEmail, ServiceUserRole, "")
	if err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

// SetAPIToken arms (or disarms, with "") the static API token at runtime.
func (s *Server) SetAPIToken(token string) { s.apiToken.set(token) }

// userForAPIToken resolves the service account when the presented bearer
// equals the configured token. ok=false falls through to JWT verification.
func (s *Server) userForAPIToken(ctx context.Context, token string) (store.User, bool) {
	configured := s.cfg.APIToken
	if runtime := s.apiToken.get(); runtime != "" {
		configured = runtime
	}
	if configured == "" {
		return store.User{}, false
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(configured)) != 1 {
		return store.User{}, false
	}
	u, _, err := s.store.Authenticate(ctx, ServiceUserEmail)
	if err != nil || u.Status != "active" {
		return store.User{}, false
	}
	return u, true
}

func (g *apiTokenGuard) get() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.token
}

func (g *apiTokenGuard) set(token string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.token = token
}
