// Package api wires the HTTP routes, middleware and handlers for the
// Aegis EDR control-plane API (Phase 1: auth, RBAC, enrollment, endpoints,
// overview, raw events).
package api

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"

	"aegis/internal/config"
	"aegis/internal/respond"
)

type ctxKeyService int

const ctxService ctxKeyService = 0

// ServiceFromCtx reports whether the request used the service token.
func ServiceFromCtx(ctx context.Context) (bool, bool) {
	v, ok := ctx.Value(ctxService).(bool)
	return v, ok
}

type Server struct {
	cfg      config.Config
	store    Store
	apiToken apiTokenGuard // settings-managed API token (machine integrations)
	// Executor, when set, performs approved response actions for real (the
	// desktop service). The lab deployment leaves it nil - simulated stepper.
	Executor respond.Executor
	// LiftHook, when set, replaces respond.LiftIsolation so the desktop can
	// remove real firewall rules together with the inventory flag.
	LiftHook func(ctx context.Context, endpointID string) error
}

// New wires the API onto any Store implementation (Postgres in the lab
// deployment, SQLite in the desktop service).
func New(cfg config.Config, st Store) *Server {
	return &Server{cfg: cfg, store: st}
}

// helpers used by middleware/handlers (kept tiny; clock is swappable for tests)
func (s *Server) now() time.Time          { return time.Now() }
func (s *Server) ctx() context.Context    { return context.Background() }

func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{
			s.cfg.FrontendURL,
			"http://localhost:5173", "http://127.0.0.1:5173", // vite dev (first choice)
			"http://localhost:5174", "http://127.0.0.1:5174", // vite dev (port bumped when 5173 is taken)
			"http://localhost:4173", "http://127.0.0.1:4173", // vite preview / playwright
			"http://tauri.localhost", "https://tauri.localhost", // packaged desktop app (Tauri webview)
			"tauri://localhost", // Tauri custom-scheme origins on non-Windows hosts
		},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		ExposedHeaders:   []string{"X-Request-Id"},
		AllowCredentials: false,
		MaxAge:           300,
	}))

	r.Get("/healthz", s.handleHealthz)

	r.Route("/api", func(r chi.Router) {
		/* --- dashboard: user JWT --- */
		r.Post("/auth/login", s.handleLogin)

		r.Group(func(r chi.Router) {
			r.Use(s.requireAuth)

			r.Get("/me", s.handleMe)
			r.Get("/overview/stats", s.handleOverview)

			// read: any authenticated role (viewer+)
			r.Get("/endpoints", s.handleListEndpoints)
			r.Get("/endpoints/{id}", s.handleGetEndpoint)
			r.Get("/events", s.handleListEvents)
r.Get("/entities", s.handleListEntities)
r.Get("/entities/events", s.handleEntityEvents)
			r.Get("/detections", s.handleListDetections)
			r.Get("/rules", s.handleListRules)
			r.Get("/iocs", s.handleListIocs)
			r.Get("/incidents", s.handleListIncidents)
			r.Get("/reports", s.handleListReports)
			r.Get("/reports/{id}", s.handleGetReport)
			r.Get("/endpoints/{id}/process-graph", s.handleProcessGraph)
			r.Get("/responses", s.handleListResponses)
			r.Get("/webhooks", s.handleListWebhooks)
			r.Get("/iocs/enrich", s.handleEnrich)
			r.Get("/export/events.csv", s.handleExportEvents)
			r.Get("/export/detections.csv", s.handleExportDetections)
			r.With(s.requireRole("admin")).Post("/events/purge", s.handlePurgeEvents)
			r.With(s.requireRole("admin")).Get("/audit", s.handleListAudit)
			r.With(s.requireRole("admin")).Get("/users", s.handleListUsers)
			r.With(s.requireRole("admin")).Get("/iocs/providers", s.handleIocProviders)

			// write: analyst and above
			r.With(s.requireRole("analyst")).Patch("/detections/{id}/status", s.handleDetectionStatus)
			r.With(s.requireRole("analyst")).Post("/detections/{id}/notes", s.handleDetectionNote)
			r.With(s.requireRole("analyst")).Post("/detections/{id}/escalate", s.handleEscalateDetection)
			r.With(s.requireRole("analyst")).Post("/rules", s.handleCreateRule)
			r.With(s.requireRole("analyst")).Patch("/rules/{id}/enabled", s.handleRuleEnabled)
			r.With(s.requireRole("analyst")).Post("/rules/import", s.handleImportSigma)
			r.With(s.requireRole("analyst")).Post("/iocs", s.handleCreateIoc)
			r.With(s.requireRole("analyst")).Patch("/incidents/{id}/status", s.handleIncidentStatus)
			r.With(s.requireRole("analyst")).Post("/incidents/{id}/notes", s.handleIncidentNote)
			r.With(s.requireRole("analyst")).Post("/reports", s.handleCreateReport)
			r.With(s.requireRole("analyst")).Post("/responses", s.handleProposeResponse)
			r.With(s.requireRole("analyst")).Patch("/responses/{id}", s.handleDecideResponse)
			r.With(s.requireRole("analyst")).Post("/endpoints/{id}/lift-isolation", s.handleLiftIsolation)
			r.With(s.requireRole("analyst")).Post("/webhooks", s.handleCreateWebhook)
			r.With(s.requireRole("admin")).Delete("/webhooks/{id}", s.handleDeleteWebhook)
			r.With(s.requireRole("admin")).Post("/bench", s.handleBench)
			r.With(s.requireRole("admin")).Post("/users", s.handleCreateUser)
			r.With(s.requireRole("admin")).Patch("/users/{id}", s.handleUpdateUser)
			r.With(s.requireRole("admin")).Post("/endpoints/{id}/revoke", s.handleRevokeEndpoint)

			// enrollment management: admin only (locked decision: RBAC day one)
			r.Route("/enrollment", func(r chi.Router) {
				r.With(s.requireRole("admin")).Post("/codes", s.handleCreateEnrollment)
				r.With(s.requireRole("admin")).Get("/codes", s.handleListEnrollment)
				r.With(s.requireRole("admin")).Delete("/codes/{code}", s.handleRevokeEnrollment)
			})
		})

		// agent bootstrap: unauthenticated, guarded by the code itself
		r.Post("/enrollment/redeem", s.handleRedeem)
	})

	/* --- agent plane: agent token --- */
	r.Group(func(r chi.Router) {
		r.Use(s.requireAgent)
		r.Post("/api/agent/heartbeat", s.handleHeartbeat)
		r.Post("/api/agent/events", s.handleIngest)
	})

	/* --- service plane: eventgen / automation --- */
	r.Group(func(r chi.Router) {
		r.Use(s.requireService)
		r.Post("/api/ingest/events", s.handleIngest)
		r.Post("/api/ingest/heartbeat", s.handleServiceHeartbeat)
	})

	return r
}
