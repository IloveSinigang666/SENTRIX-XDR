// Package store wraps Postgres access for the Aegis API. Query functions are
// grouped by aggregate; types mirror the dashboard DTOs (frontend/src/mock/types.ts).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"aegis/internal/ocsf"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

type User struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Name      string  `json:"name"`
	Role      string  `json:"role"`
	Status    string  `json:"status"`
	LastSeen  *string `json:"lastActiveAt,omitempty"`
	CreatedAt string  `json:"createdAt"`
}

type Endpoint struct {
	ID               string   `json:"id"`
	Hostname         string   `json:"hostname"`
	IP               *string  `json:"ip"`
	OS               string   `json:"os"`
	OSVersion        *string  `json:"osVersion"`
	AgentVersion     string   `json:"agentVersion"`
	Group            string   `json:"group"`
	Status           string   `json:"status"`
	Health           string   `json:"health"`
	Risk             int      `json:"risk"`
	TelemetryMode    string   `json:"telemetryMode"`
	Isolated         bool     `json:"isolated"`
	EnrolledAt       string   `json:"enrolledAt"`
	LastHeartbeat    *string  `json:"lastHeartbeatAt,omitempty"`
	UptimeSeconds    int64    `json:"uptimeSeconds"`
	CPUPct           *float32 `json:"cpuPct"`
	MemPct           *float32 `json:"memPct"`
	DiskPct          *float32 `json:"diskPct"`
}

type Event struct {
	ID          int64           `json:"id"`
	EndpointID  string          `json:"endpointId"`
	Hostname    string          `json:"hostname"`
	TS          string          `json:"ts"`
	Type        string          `json:"type"`
	Label       string          `json:"label"`
	Payload     json.RawMessage `json:"payload"`
	IsSynthetic bool            `json:"isSynthetic"`
}

type EnrollmentCode struct {
	Code        string  `json:"code"`
	CreatedBy   *string `json:"createdBy"`
	CreatedAt   string  `json:"createdAt"`
	ExpiresAt   string  `json:"expiresAt"`
	Status      string  `json:"status"`
	RedeemedBy  *string `json:"redeemedBy,omitempty"`
	RedeemedAt  *string `json:"redeemedAt,omitempty"`
}

type Store struct{ Pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Store { return &Store{Pool: pool} }

// Ping verifies the database is reachable (healthz).
func (s *Store) Ping(ctx context.Context) error { return s.Pool.Ping(ctx) }

/* ---------------- users ---------------- */

const userCols = `id, email, name, role, status, last_active_at::text, created_at::text`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.LastSeen, &u.CreatedAt)
	return u, err
}

// Authenticate fetches the user by email together with the stored bcrypt
// hash for login verification.
func (s *Store) Authenticate(ctx context.Context, email string) (User, string, error) {
	var u User
	var hash string
	err := s.Pool.QueryRow(ctx,
		`SELECT id, email, name, role, status, last_active_at::text, created_at::text, password_hash
		 FROM users WHERE email = $1`, email).
		Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.LastSeen, &u.CreatedAt, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, "", ErrNotFound
	}
	if err != nil {
		return u, "", err
	}
	return u, hash, nil
}

func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	u, err := scanUser(s.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *Store) TouchUser(ctx context.Context, id string) {
	_, _ = s.Pool.Exec(ctx, `UPDATE users SET last_active_at = now() WHERE id = $1`, id)
}

// SeedUsers creates the three demo RBAC accounts when the users table is
// empty. Lab-only credentials, documented in the README.
func (s *Store) SeedUsers(ctx context.Context, hash func(string) (string, error)) error {
	var n int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	const pass = "aegis-demo"
	h, err := hash(pass)
	if err != nil {
		return err
	}
	for _, u := range []struct{ email, name, role string }{
		{"t.reyes@corp.local", "T. Reyes", "admin"},
		{"m.chen@corp.local", "M. Chen", "analyst"},
		{"j.walker@corp.local", "J. Walker", "viewer"},
	} {
		if _, err := s.Pool.Exec(ctx,
			`INSERT INTO users (email, name, role, password_hash) VALUES ($1, $2, $3, $4)`,
			u.email, u.name, u.role, h); err != nil {
			return err
		}
	}
	fmt.Println("store: seeded demo users (t.reyes / m.chen / j.walker, password 'aegis-demo')")
	return nil
}

/* ---------------- agent tokens ---------------- */

// GenerateAgentToken returns a plaintext agent token ("agt_...") and its
// SHA-256 hash for storage.
func GenerateAgentToken() (string, string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	plain := "agt_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plain))
	return plain, hex.EncodeToString(sum[:]), nil
}

func HashAgentToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

/* ---------------- endpoints ---------------- */

const epCols = `id, hostname, ip, os, os_version, agent_version, group_name, status, health,
	risk, telemetry_mode, isolated, enrolled_at::text, last_heartbeat_at::text, uptime_seconds,
	cpu_pct, mem_pct, disk_pct`

func scanEndpoint(row pgx.Row) (Endpoint, error) {
	var e Endpoint
	err := row.Scan(&e.ID, &e.Hostname, &e.IP, &e.OS, &e.OSVersion, &e.AgentVersion,
		&e.Group, &e.Status, &e.Health, &e.Risk, &e.TelemetryMode, &e.Isolated,
		&e.EnrolledAt, &e.LastHeartbeat, &e.UptimeSeconds, &e.CPUPct, &e.MemPct, &e.DiskPct)
	return e, err
}

// MarkStale flips endpoints offline when heartbeats stop for 90 seconds.
func (s *Store) MarkStale(ctx context.Context) {
	_, _ = s.Pool.Exec(ctx, `UPDATE endpoints SET status = 'offline'
		WHERE status = 'online' AND last_heartbeat_at < now() - interval '90 seconds'`)
}

type EndpointFilter struct {
	Q      string
	Status string
	Group  string
	Health string
	Limit  int
	Offset int
}

func (s *Store) ListEndpoints(ctx context.Context, f EndpointFilter) ([]Endpoint, int, error) {
	s.MarkStale(ctx)
	where := "WHERE TRUE"
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(" AND %s", cond)
	}
	if f.Q != "" {
		args = append(args, "%"+f.Q+"%")
		where += fmt.Sprintf(" AND (hostname ILIKE $%d OR ip ILIKE $%d)", len(args), len(args))
	}
	if f.Status != "" {
		add("status = $"+fmt.Sprint(len(args)+1), f.Status)
	}
	if f.Group != "" {
		add("group_name = $"+fmt.Sprint(len(args)+1), f.Group)
	}
	if f.Health != "" {
		add("health = $"+fmt.Sprint(len(args)+1), f.Health)
	}

	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM endpoints `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.Pool.Query(ctx, `SELECT `+epCols+` FROM endpoints `+where+
		fmt.Sprintf(` ORDER BY hostname LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (s *Store) EndpointByID(ctx context.Context, id string) (Endpoint, error) {
	e, err := scanEndpoint(s.Pool.QueryRow(ctx, `SELECT `+epCols+` FROM endpoints WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

func (s *Store) EndpointIDByToken(ctx context.Context, plainToken string) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx,
		`SELECT id FROM endpoints WHERE agent_token_hash = $1`,
		HashAgentToken(plainToken)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

type Heartbeat struct {
	UptimeSeconds int64    `json:"uptimeSeconds"`
	AgentVersion  *string  `json:"agentVersion"`
	CPUPct        *float32 `json:"cpuPct"`
	MemPct        *float32 `json:"memPct"`
	DiskPct       *float32 `json:"diskPct"`
	Health        *string  `json:"health"`
}

func (s *Store) Heartbeat(ctx context.Context, endpointID string, h Heartbeat) error {
	if h.Health == nil || *h.Health == "" {
		good := "good"
		h.Health = &good
	}
	_, err := s.Pool.Exec(ctx, `UPDATE endpoints SET
		status = 'online', last_heartbeat_at = now(), uptime_seconds = $2,
		agent_version = COALESCE($3, agent_version), cpu_pct = $4, mem_pct = $5,
		disk_pct = $6, health = $7
		WHERE id = $1`, endpointID, h.UptimeSeconds, h.AgentVersion,
		h.CPUPct, h.MemPct, h.DiskPct, h.Health)
	return err
}

/* ---------------- enrollment ---------------- */

func (s *Store) CreateEnrollmentCode(ctx context.Context, createdBy string, ttl time.Duration) (EnrollmentCode, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return EnrollmentCode{}, err
	}
	code := fmt.Sprintf("EDR-%s-%s", hex.EncodeToString(raw[:6]), hex.EncodeToString(raw[6:]))
	var c EnrollmentCode
	err := s.Pool.QueryRow(ctx, `INSERT INTO enrollment_codes (code, created_by, expires_at)
		VALUES ($1, NULLIF($2, '')::uuid, $3)
		RETURNING code, created_by::text, created_at::text, expires_at::text, status, NULL::text, NULL::text`,
		code, createdBy, time.Now().Add(ttl)).Scan(
		&c.Code, &c.CreatedBy, &c.CreatedAt, &c.ExpiresAt, &c.Status, &c.RedeemedBy, &c.RedeemedAt)
	return c, err
}

func (s *Store) ListEnrollmentCodes(ctx context.Context) ([]EnrollmentCode, error) {
	rows, err := s.Pool.Query(ctx, `SELECT code, created_by::text, created_at::text, expires_at::text, status,
		redeemed_endpoint_id::text, redeemed_at::text
		FROM enrollment_codes ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollmentCode{}
	for rows.Next() {
		var c EnrollmentCode
		if err := rows.Scan(&c.Code, &c.CreatedBy, &c.CreatedAt, &c.ExpiresAt, &c.Status, &c.RedeemedBy, &c.RedeemedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) RevokeEnrollmentCode(ctx context.Context, code string) error {
	ct, err := s.Pool.Exec(ctx,
		`UPDATE enrollment_codes SET status = 'revoked' WHERE code = $1 AND status = 'pending'`, code)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

type RedeemInput struct {
	Code         string `json:"code"`
	Hostname     string `json:"hostname"`
	IP           string `json:"ip"`
	OS           string `json:"os"`
	OSVersion    string `json:"osVersion"`
	AgentVersion string `json:"agentVersion"`
	Group        string `json:"group"`
}

// RedeemCode atomically consumes a pending code and enrolls the endpoint,
// returning the new endpoint plus the one-time agent token.
func (s *Store) RedeemCode(ctx context.Context, in RedeemInput) (Endpoint, string, error) {
	if in.OS == "" {
		in.OS = "windows"
	}
	if in.AgentVersion == "" {
		in.AgentVersion = "1.0.0"
	}
	if in.Group == "" {
		in.Group = "default"
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return Endpoint{}, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var code string
	err = tx.QueryRow(ctx, `SELECT code FROM enrollment_codes
		WHERE code = $1 AND status = 'pending' AND expires_at > now() FOR UPDATE`, in.Code).Scan(&code)
	if errors.Is(err, pgx.ErrNoRows) {
		return Endpoint{}, "", ErrNotFound
	}
	if err != nil {
		return Endpoint{}, "", err
	}

	plain, hash, err := GenerateAgentToken()
	if err != nil {
		return Endpoint{}, "", err
	}
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO endpoints
		(hostname, ip, os, os_version, agent_version, group_name, status, agent_token_hash, last_heartbeat_at)
		VALUES ($1, NULLIF($2,''), $3, NULLIF($4,''), $5, $6, 'online', $7, now())
		RETURNING id`, in.Hostname, in.IP, in.OS, in.OSVersion, in.AgentVersion, in.Group, hash).Scan(&id)
	if err != nil {
		if isUniqueViolation(err) {
			return Endpoint{}, "", ErrConflict
		}
		return Endpoint{}, "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE enrollment_codes
		SET status = 'used', redeemed_endpoint_id = $2, redeemed_at = now() WHERE code = $1`, in.Code, id); err != nil {
		return Endpoint{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return Endpoint{}, "", err
	}
	e, err := s.EndpointByID(ctx, id)
	return e, plain, err
}

func isUniqueViolation(err error) bool {
	var pgErr interface{ SQLState() string }
	if errors.As(err, &pgErr) {
		return pgErr.SQLState() == "23505"
	}
	return false
}

/* ---------------- events ---------------- */

type EventIn struct {
	EndpointID string          `json:"endpointId"`
	TS         *time.Time      `json:"ts"`
	Type       string          `json:"type"`
	Label      string          `json:"label"`
	Payload    json.RawMessage `json:"payload"`
}

// CreateEvents bulk-inserts events. isSynthetic is forced true for service
// token ingestion (synthetic eventgen) and false for real agent tokens.
func (s *Store) CreateEvents(ctx context.Context, in []EventIn, isSynthetic bool) (int64, error) {
	if len(in) == 0 {
		return 0, nil
	}
	rows := make([][]any, 0, len(in))
	touched := map[string]bool{}
	for _, e := range in {
		payload := e.Payload
		if len(payload) == 0 {
			payload = json.RawMessage(`{}`)
		}
		ts := time.Now()
		if e.TS != nil {
			ts = *e.TS
		}
		keys := ocsf.ExtractEntityKeys(e.Type, payload)
		keysJSON, _ := json.Marshal(keys)
		for _, k := range keys {
			touched[k] = true
		}
		rows = append(rows, []any{e.EndpointID, ts, e.Type, e.Label, payload, isSynthetic, keysJSON})
	}
	n, err := s.Pool.CopyFrom(ctx, pgx.Identifier{"events"},
		[]string{"endpoint_id", "ts", "type", "label", "payload", "is_synthetic", "entity_keys"},
		pgx.CopyFromRows(rows))
	if err == nil && len(touched) > 0 {
		if terr := s.touchEntities(ctx, touched, time.Now().UTC()); terr != nil {
			return n, terr
		}
	}
	return n, err
}

type EventFilter struct {
	EndpointID string
	Type       string
	Q          string
	Since      time.Time
	Limit      int
	Offset     int
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	if f.EndpointID != "" {
		args = append(args, f.EndpointID)
		where += fmt.Sprintf(" AND e.endpoint_id = $%d", len(args))
	}
	if !f.Since.IsZero() {
		args = append(args, f.Since)
		where += fmt.Sprintf(" AND e.ts >= $%d", len(args))
	}
	if f.Type != "" {
		args = append(args, f.Type)
		where += fmt.Sprintf(" AND e.type = $%d", len(args))
	}
	if f.Q != "" {
		args = append(args, "%"+f.Q+"%")
		where += fmt.Sprintf(" AND (e.label ILIKE $%d OR e.payload::text ILIKE $%d)", len(args), len(args))
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM events e `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.Pool.Query(ctx, `SELECT e.id, e.endpoint_id, ep.hostname, e.ts::text, e.type,
		e.label, e.payload, e.is_synthetic FROM events e
		JOIN endpoints ep ON ep.id = e.endpoint_id `+where+
		fmt.Sprintf(` ORDER BY e.ts DESC, e.id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.ID, &ev.EndpointID, &ev.Hostname, &ev.TS, &ev.Type,
			&ev.Label, &ev.Payload, &ev.IsSynthetic); err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

// PurgeScope selects which events to delete. A zero scope clears everything.
type PurgeScope struct {
	Before        *time.Time // only events strictly older than this
	Types         []string   // only these event types (nil = any)
	SyntheticOnly bool       // only is_synthetic = true rows (eventgen lab data)
}

// PurgeEvents deletes matching rows and returns how many were removed.
// The admin purge endpoint calls this; every call is audit-logged there.
func (s *Store) PurgeEvents(ctx context.Context, sc PurgeScope) (int64, error) {
	where := "WHERE TRUE"
	args := []any{}
	if sc.Before != nil {
		args = append(args, *sc.Before)
		where += fmt.Sprintf(" AND ts < $%d", len(args))
	}
	if len(sc.Types) > 0 {
		args = append(args, sc.Types)
		where += fmt.Sprintf(" AND type = ANY($%d)", len(args))
	}
	if sc.SyntheticOnly {
		where += " AND is_synthetic"
	}
	tag, err := s.Pool.Exec(ctx, "DELETE FROM events "+where, args...)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

/* ---------------- overview ---------------- */

type OverviewStats struct {
	EndpointsTotal    int             `json:"total"`
	EndpointsOnline   int             `json:"online"`
	EndpointsOffline  int             `json:"offline"`
	Isolated          int             `json:"isolated"`
	AvgRisk           float64         `json:"avgRisk"`
	Events24h         int64           `json:"events24h"`
	Detections        int             `json:"detections"`  // Phase 3
	Incidents         int             `json:"incidents"`   // Phase 4
	ByHealth          map[string]int  `json:"byHealth"`
	EventsByHour      []EventBucket   `json:"eventsByHour"`
	TopGroups         []GroupCount    `json:"topGroups"`
}

type EventBucket struct {
	Hour  string `json:"hour"`
	Count int64  `json:"count"`
}

type GroupCount struct {
	Group  string `json:"group"`
	Total  int    `json:"total"`
	Online int    `json:"online"`
}

func (s *Store) Overview(ctx context.Context) (OverviewStats, error) {
	s.MarkStale(ctx)
	var st OverviewStats
	st.ByHealth = map[string]int{}

	err := s.Pool.QueryRow(ctx, `SELECT count(*),
		count(*) FILTER (WHERE status = 'online'),
		count(*) FILTER (WHERE status = 'offline'),
		count(*) FILTER (WHERE isolated),
		COALESCE(avg(risk), 0) FROM endpoints`).Scan(
		&st.EndpointsTotal, &st.EndpointsOnline, &st.EndpointsOffline, &st.Isolated, &st.AvgRisk)
	if err != nil {
		return st, err
	}
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM events WHERE ts > now() - interval '24 hours'`).Scan(&st.Events24h); err != nil {
		return st, err
	}
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM detections WHERE status IN ('new','in_progress')`).Scan(&st.Detections); err != nil {
		return st, err
	}
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM incidents WHERE status IN ('open','investigating')`).Scan(&st.Incidents); err != nil {
		return st, err
	}

	healthRows, err := s.Pool.Query(ctx, `SELECT health, count(*) FROM endpoints GROUP BY health`)
	if err != nil {
		return st, err
	}
	defer healthRows.Close()
	for healthRows.Next() {
		var k string
		var v int
		if err := healthRows.Scan(&k, &v); err != nil {
			return st, err
		}
		st.ByHealth[k] = v
	}

	bucketRows, err := s.Pool.Query(ctx, `SELECT to_char(h, 'HH24:00'), COALESCE(c, 0) FROM
		generate_series(date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour') h
		LEFT JOIN (
			SELECT date_trunc('hour', ts) AS hb, count(*) AS c FROM events
			WHERE ts > now() - interval '24 hours' GROUP BY 1
		) x ON x.hb = h ORDER BY h`)
	if err != nil {
		return st, err
	}
	defer bucketRows.Close()
	st.EventsByHour = []EventBucket{}
	for bucketRows.Next() {
		var b EventBucket
		if err := bucketRows.Scan(&b.Hour, &b.Count); err != nil {
			return st, err
		}
		st.EventsByHour = append(st.EventsByHour, b)
	}

	groupRows, err := s.Pool.Query(ctx, `SELECT group_name, count(*),
		count(*) FILTER (WHERE status = 'online') FROM endpoints GROUP BY group_name ORDER BY 2 DESC`)
	if err != nil {
		return st, err
	}
	defer groupRows.Close()
	st.TopGroups = []GroupCount{}
	for groupRows.Next() {
		var g GroupCount
		if err := groupRows.Scan(&g.Group, &g.Total, &g.Online); err != nil {
			return st, err
		}
		st.TopGroups = append(st.TopGroups, g)
	}
	return st, nil
}
