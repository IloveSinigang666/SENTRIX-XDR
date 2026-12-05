package api

// Store is the persistence surface the API needs. Declaring it as an
// interface (instead of the concrete Postgres store) lets the desktop
// service back the exact same routes with a SQLite implementation.
// aegis/internal/store.Store satisfies it; so does the service's store.
import (
	"context"
	"encoding/json"
	"time"

	"aegis/internal/store"
)

type Store interface {
	// health
	Ping(ctx context.Context) error

	// users
	Authenticate(ctx context.Context, email string) (store.User, string, error)
	UserByID(ctx context.Context, id string) (store.User, error)
	TouchUser(ctx context.Context, id string)
	ListUsers(ctx context.Context) ([]store.User, error)
	CreateUser(ctx context.Context, name, email, role, passwordHash string) (store.User, error)
	UpdateUser(ctx context.Context, id, role, status string) (store.User, error)

	// endpoints
	ListEndpoints(ctx context.Context, f store.EndpointFilter) ([]store.Endpoint, int, error)
	EndpointByID(ctx context.Context, id string) (store.Endpoint, error)
	EndpointIDByToken(ctx context.Context, plainToken string) (string, error)
	RevokeEndpoint(ctx context.Context, id string) (store.Endpoint, error)
	FirstEndpointID(ctx context.Context) (string, error)
	Heartbeat(ctx context.Context, endpointID string, h store.Heartbeat) error

	// enrollment
	CreateEnrollmentCode(ctx context.Context, createdBy string, ttl time.Duration) (store.EnrollmentCode, error)
	ListEnrollmentCodes(ctx context.Context) ([]store.EnrollmentCode, error)
	RevokeEnrollmentCode(ctx context.Context, code string) error
	RedeemCode(ctx context.Context, in store.RedeemInput) (store.Endpoint, string, error)

	// events
	CreateEvents(ctx context.Context, in []store.EventIn, isSynthetic bool) (int64, error)
	ListEvents(ctx context.Context, f store.EventFilter) ([]store.Event, int, error)
	PurgeEvents(ctx context.Context, sc store.PurgeScope) (int64, error)
	Overview(ctx context.Context) (store.OverviewStats, error)

	// entities (Phase 1 XDR foundation)
	ListEntities(ctx context.Context, etype, q string, limit int) ([]store.Entity, error)
	EntityEvents(ctx context.Context, key string, limit int) ([]store.Event, error)

	// rules
	ListRules(ctx context.Context) ([]store.Rule, error)
	CreateRule(ctx context.Context, in store.RuleInput) (store.Rule, error)
	SetRuleEnabled(ctx context.Context, id string, enabled bool) (store.Rule, error)

	// detections
	ListDetections(ctx context.Context, status, sev, endpointID string, limit, offset int) ([]store.Detection, int, error)
	SetDetectionStatus(ctx context.Context, id, status string) (store.Detection, error)
	AddDetectionNote(ctx context.Context, id, who, text string) (store.Detection, error)
	EscalateDetection(ctx context.Context, id, actor string) (store.Incident, error)

	// iocs
	ListIocs(ctx context.Context) ([]store.Ioc, error)
	CreateIoc(ctx context.Context, i store.Ioc) (store.Ioc, error)
	LookupIoc(ctx context.Context, value string) (verdict string, confidence int, context string, ok bool)

	// incidents
	ListIncidents(ctx context.Context, status string, limit, offset int) ([]store.Incident, int, error)
	IncidentByID(ctx context.Context, id string) (store.Incident, error)
	SetIncidentStatus(ctx context.Context, id, status string) error
	AddIncidentNote(ctx context.Context, id, who, text string) error

	// reports
	ListReports(ctx context.Context) ([]store.Report, error)
	CreateReport(ctx context.Context, r store.Report) (store.Report, error)
	ReportByID(ctx context.Context, id string) (store.Report, error)
	BuildReportBody(ctx context.Context, kind string) (string, error)

	// response actions (read side + engine persistence)
	ListResponseActions(ctx context.Context, status string) ([]store.ResponseAction, error)
	InsertResponseAction(ctx context.Context, kind, endpointID, title, detail, stepsJSON, paramsJSON, by string) (string, error)
	StartResponseAction(ctx context.Context, id, by string) error
	RejectResponseAction(ctx context.Context, id, by string) error
	ResponseActionState(ctx context.Context, id string) (kind string, total, stepIdx int, err error)
	ResponseActionParams(ctx context.Context, id string) (json.RawMessage, error)
	BumpResponseStep(ctx context.Context, id string) error
	CompleteResponseAction(ctx context.Context, id string) (kind, endpointID string, err error)
	FailResponseAction(ctx context.Context, id, reason string) error
	SetEndpointIsolated(ctx context.Context, endpointID string, isolated bool) error
	LiftIsolation(ctx context.Context, endpointID string) error

	// webhooks
	ListWebhooks(ctx context.Context) ([]store.Webhook, error)
	CreateWebhook(ctx context.Context, url, secret, kind string) (store.Webhook, error)
	DeleteWebhook(ctx context.Context, id string) error

	// misc
	BenchIngest(ctx context.Context, endpointID string, n int) (store.BenchResult, error)
	AppendAudit(ctx context.Context, actorID, actorName, action, target, result, ip string) error
	ListAudit(ctx context.Context, f store.AuditFilter) ([]store.AuditEntry, error)
	VerifyAudit(ctx context.Context) (store.AuditIntegrity, error)
	ProcessGraph(ctx context.Context, endpointID string, limit int) (store.ProcessGraph, error)
}
