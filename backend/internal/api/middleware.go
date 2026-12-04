package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"aegis/internal/store"
)

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxEndpointID
)

// UserFromCtx returns the authenticated dashboard user (if any).
func UserFromCtx(ctx context.Context) (store.User, bool) {
	u, ok := ctx.Value(ctxUser).(store.User)
	return u, ok
}

// EndpointIDFromCtx returns the agent-authenticated endpoint id (if any).
func EndpointIDFromCtx(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(ctxEndpointID).(string)
	return id, ok
}

var roleLevel = map[string]int{"viewer": 1, "analyst": 2, "admin": 3}

func (s *Server) issueJWT(u store.User) (string, error) {
	claims := jwt.MapClaims{
		"sub":   u.ID,
		"email": u.Email,
		"name":  u.Name,
		"role":  u.Role,
		"exp":   jwt.NewNumericDate(s.now().Add(12 * time.Hour)),
		"iat":   jwt.NewNumericDate(s.now()),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(s.cfg.JWTSecret))
}

// IssueToken exposes JWT minting to non-HTTP transports. The desktop service
// mints one per named-pipe request so the RBAC middleware stays in the path.
func (s *Server) IssueToken(u store.User) (string, error) { return s.issueJWT(u) }

func (s *Server) parseJWT(tokenStr string) (store.User, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(s.cfg.JWTSecret), nil
	})
	if err != nil || !token.Valid {
		return store.User{}, errors.New("invalid token")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return store.User{}, errors.New("invalid claims")
	}
	sub, _ := claims["sub"].(string)
	u, err := s.store.UserByID(s.ctx(), sub)
	if err != nil {
		return store.User{}, errors.New("unknown user")
	}
	if u.Status != "active" {
		return store.User{}, errors.New("user disabled")
	}
	return u, nil
}

/* --------------- middleware --------------- */

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || token == "" {
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		// Settings-managed API token (machine integrations, e.g. SOAR):
		// authenticates as the dedicated service account, RBAC unchanged.
		if u, ok := s.userForAPIToken(r.Context(), token); ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxUser, u)))
			return
		}
		u, err := s.parseJWT(token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		s.store.TouchUser(r.Context(), u.ID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxUser, u)))
	})
}

// requireRole enforces the RBAC hierarchy: viewer < analyst < admin.
func (s *Server) requireRole(min string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := UserFromCtx(r.Context())
			if !ok {
				writeErr(w, http.StatusUnauthorized, "not authenticated")
				return
			}
			if roleLevel[u.Role] < roleLevel[min] {
				writeErr(w, http.StatusForbidden, "requires "+min+" role")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requireAgent authenticates an endpoint agent via its one-time token.
func (s *Server) requireAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(token, "agt_") {
			writeErr(w, http.StatusUnauthorized, "agent token required")
			return
		}
		id, err := s.store.EndpointIDByToken(r.Context(), token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "unknown agent token")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxEndpointID, id)))
	})
}

// requireService authenticates the synthetic event generator / automation.
func (s *Server) requireService(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" || token != s.cfg.IngestToken {
			writeErr(w, http.StatusUnauthorized, "service token required")
			return
		}
		ctx := context.WithValue(r.Context(), ctxService, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
