package store

// The SQLite implementation returns the same DTOs as the lab Postgres store
// so the existing chi handlers in server/internal/api can be reused verbatim
// behind the api.Store interface. Importing the lab store for types pulls
// pgx into this binary; deliberate for Phase 1, split into a shared model
// package later.
import lab "aegis/internal/store"

type (
	User           = lab.User
	Endpoint       = lab.Endpoint
	Event          = lab.Event
	EnrollmentCode = lab.EnrollmentCode
	EndpointFilter = lab.EndpointFilter
	Heartbeat      = lab.Heartbeat
	RedeemInput    = lab.RedeemInput
	EventIn        = lab.EventIn
	EventFilter    = lab.EventFilter
	PurgeScope     = lab.PurgeScope
	OverviewStats  = lab.OverviewStats
	EventBucket    = lab.EventBucket
	GroupCount     = lab.GroupCount
	Rule           = lab.Rule
	RuleInput      = lab.RuleInput
	Detection      = lab.Detection
	Ioc            = lab.Ioc
	Incident       = lab.Incident
	Report         = lab.Report
	ResponseAction = lab.ResponseAction
	Webhook        = lab.Webhook
	BenchResult    = lab.BenchResult
	AuditEntry     = lab.AuditEntry
	AuditFilter    = lab.AuditFilter
	AuditIntegrity = lab.AuditIntegrity
	ProcessGraph   = lab.ProcessGraph
	GraphNode      = lab.GraphNode
	GraphEdge      = lab.GraphEdge
	GraphNet       = lab.GraphNet
	GraphDetection = lab.GraphDetection
	Entity         = lab.Entity
)

var (
	ErrNotFound = lab.ErrNotFound
	ErrConflict = lab.ErrConflict
)

// CollectorStatus summarises capture state for the UI (local-only concept,
// not part of the lab API).
type CollectorStatus struct {
	Running   bool     `json:"running"`
	Events    int64    `json:"events"`
	LastEvent *string  `json:"lastEvent,omitempty"`
	Channels  []string `json:"channels"`
	DBPath    string   `json:"dbPath"`
	DBBytes   int64    `json:"dbBytes"`
}
