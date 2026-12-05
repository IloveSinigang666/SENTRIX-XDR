package store

// Core aggregates: users, endpoints, enrollment, events, overview.
// SQLite port of the lab Postgres store (server/internal/store/store.go):
// same DTOs, same semantics, fixed-width UTC text timestamps, ?-params.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"aegis/internal/ocsf"
	"github.com/google/uuid"
)

/* ---------------- users ---------------- */

const userCols = `id, email, name, role, status, last_active_at, created_at`

func scanUser(row *sql.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.LastSeen, &u.CreatedAt)
	return u, err
}

func scanUsers(rows *sql.Rows) ([]User, error) {
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.LastSeen, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Authenticate fetches the user by email together with the stored bcrypt
// hash for login verification.
func (s *DB) Authenticate(ctx context.Context, email string) (User, string, error) {
	var u User
	var hash string
	row := s.sql.QueryRowContext(ctx,
		`SELECT id, email, name, role, status, last_active_at, created_at, password_hash
		 FROM users WHERE email = ?`, email).
		Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.Status, &u.LastSeen, &u.CreatedAt, &hash)
	if errors.Is(row, sql.ErrNoRows) {
		return u, "", ErrNotFound
	}
	if row != nil {
		return u, "", row
	}
	return u, hash, nil
}

func (s *DB) UserByID(ctx context.Context, id string) (User, error) {
	u, err := scanUser(s.sql.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func (s *DB) TouchUser(ctx context.Context, id string) {
	_, _ = s.sql.ExecContext(ctx, `UPDATE users SET last_active_at = ? WHERE id = ?`, Now(), id)
}

func (s *DB) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return scanUsers(rows)
}

func (s *DB) CreateUser(ctx context.Context, name, email, role, passwordHash string) (User, error) {
	id := uuid.NewString()
	_, err := s.sql.ExecContext(ctx,
		`INSERT INTO users (id, name, email, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, name, email, role, passwordHash, Now())
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// UpdateUser applies only the supplied fields. Empty strings mean "leave as is".
func (s *DB) UpdateUser(ctx context.Context, id, role, status string) (User, error) {
	ct, err := s.sql.ExecContext(ctx, `UPDATE users SET
		role = COALESCE(NULLIF(?, ''), role),
		status = COALESCE(NULLIF(?, ''), status)
		WHERE id = ?`, role, status, id)
	if err != nil {
		return User{}, err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return User{}, ErrNotFound
	}
	return s.UserByID(ctx, id)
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

const endpointCols = `id, hostname, ip, os, os_version, agent_version, group_name, status, health,
	risk, telemetry_mode, isolated, enrolled_at, last_heartbeat_at, uptime_seconds,
	cpu_pct, mem_pct, disk_pct`

func endpointScan(e *Endpoint) []any {
	return []any{&e.ID, &e.Hostname, &e.IP, &e.OS, &e.OSVersion, &e.AgentVersion, &e.Group,
		&e.Status, &e.Health, &e.Risk, &e.TelemetryMode, &e.Isolated, &e.EnrolledAt,
		&e.LastHeartbeat, &e.UptimeSeconds, &e.CPUPct, &e.MemPct, &e.DiskPct}
}

// MarkStale flips endpoints offline when heartbeats stop for 90 seconds.
func (s *DB) MarkStale(ctx context.Context) {
	cutoff := FromTime(time.Now().Add(-90 * time.Second))
	_, _ = s.sql.ExecContext(ctx,
		`UPDATE endpoints SET status = 'offline'
		 WHERE status = 'online' AND last_heartbeat_at IS NOT NULL AND last_heartbeat_at < ?`, cutoff)
}

func (s *DB) ListEndpoints(ctx context.Context, f EndpointFilter) ([]Endpoint, int, error) {
	s.MarkStale(ctx)
	where := "WHERE TRUE"
	args := []any{}
	if f.Q != "" {
		like := "%" + f.Q + "%"
		args = append(args, like, like)
		where += " AND (hostname LIKE ? OR ip LIKE ?)"
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where += " AND status = ?"
	}
	if f.Group != "" {
		args = append(args, f.Group)
		where += " AND group_name = ?"
	}
	if f.Health != "" {
		args = append(args, f.Health)
		where += " AND health = ?"
	}

	var total int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM endpoints `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	pageArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, err := s.sql.QueryContext(ctx, `SELECT `+endpointCols+` FROM endpoints `+where+
		` ORDER BY hostname LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		if err := rows.Scan(endpointScan(&e)...); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (s *DB) EndpointByID(ctx context.Context, id string) (Endpoint, error) {
	var e Endpoint
	err := s.sql.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE id = ?`, id).
		Scan(endpointScan(&e)...)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

func (s *DB) EndpointIDByToken(ctx context.Context, plainToken string) (string, error) {
	var id string
	err := s.sql.QueryRowContext(ctx,
		`SELECT id FROM endpoints WHERE agent_token_hash = ?`, HashAgentToken(plainToken)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

func (s *DB) Heartbeat(ctx context.Context, endpointID string, h Heartbeat) error {
	if h.Health == nil || *h.Health == "" {
		good := "good"
		h.Health = &good
	}
	_, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET
		status = 'online', last_heartbeat_at = ?, uptime_seconds = ?,
		agent_version = COALESCE(?, agent_version), cpu_pct = ?, mem_pct = ?,
		disk_pct = ?, health = ?
		WHERE id = ?`, Now(), h.UptimeSeconds, h.AgentVersion, h.CPUPct, h.MemPct, h.DiskPct, h.Health, endpointID)
	return err
}

func (s *DB) RevokeEndpoint(ctx context.Context, id string) (Endpoint, error) {
	_, hash, err := GenerateAgentToken()
	if err != nil {
		return Endpoint{}, err
	}
	ct, err := s.sql.ExecContext(ctx,
		`UPDATE endpoints SET status = 'offline', agent_token_hash = ? WHERE id = ?`, hash, id)
	if err != nil {
		return Endpoint{}, err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return Endpoint{}, ErrNotFound
	}
	return s.EndpointByID(ctx, id)
}

func (s *DB) FirstEndpointID(ctx context.Context) (string, error) {
	var id string
	err := s.sql.QueryRowContext(ctx, `SELECT id FROM endpoints ORDER BY hostname LIMIT 1`).Scan(&id)
	if err != nil {
		return "", ErrNotFound
	}
	return id, nil
}

/* ---------------- enrollment ---------------- */

func (s *DB) CreateEnrollmentCode(ctx context.Context, createdBy string, ttl time.Duration) (EnrollmentCode, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return EnrollmentCode{}, err
	}
	code := fmt.Sprintf("EDR-%s-%s", hex.EncodeToString(raw[:6]), hex.EncodeToString(raw[6:]))
	var createdByArg any
	if createdBy != "" {
		createdByArg = createdBy
	}
	expires := FromTime(time.Now().Add(ttl))
	_, err := s.sql.ExecContext(ctx,
		`INSERT INTO enrollment_codes (code, created_by, created_at, expires_at, status)
		 VALUES (?, ?, ?, ?, 'pending')`, code, createdByArg, Now(), expires)
	if err != nil {
		return EnrollmentCode{}, err
	}
	return EnrollmentCode{Code: code, CreatedBy: &createdBy, CreatedAt: Now(), ExpiresAt: expires, Status: "pending"}, nil
}

func (s *DB) ListEnrollmentCodes(ctx context.Context) ([]EnrollmentCode, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT code, created_by, created_at, expires_at, status,
		redeemed_endpoint_id, redeemed_at FROM enrollment_codes ORDER BY created_at DESC`)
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

func (s *DB) RevokeEnrollmentCode(ctx context.Context, code string) error {
	ct, err := s.sql.ExecContext(ctx,
		`UPDATE enrollment_codes SET status = 'revoked' WHERE code = ? AND status = 'pending'`, code)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RedeemCode atomically consumes a pending code and enrolls the endpoint,
// returning the new endpoint plus the one-time agent token.
func (s *DB) RedeemCode(ctx context.Context, in RedeemInput) (Endpoint, string, error) {
	if in.OS == "" {
		in.OS = "windows"
	}
	if in.AgentVersion == "" {
		in.AgentVersion = "1.0.0"
	}
	if in.Group == "" {
		in.Group = "default"
	}
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return Endpoint{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var code string
	err = tx.QueryRowContext(ctx, `SELECT code FROM enrollment_codes
		WHERE code = ? AND status = 'pending' AND expires_at > ?`, in.Code, Now()).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return Endpoint{}, "", ErrNotFound
	}
	if err != nil {
		return Endpoint{}, "", err
	}

	plain, hash, err := GenerateAgentToken()
	if err != nil {
		return Endpoint{}, "", err
	}
	id := uuid.NewString()
	var ipArg any
	if in.IP != "" {
		ipArg = in.IP
	}
	var osv any
	if in.OSVersion != "" {
		osv = in.OSVersion
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO endpoints
		(id, hostname, ip, os, os_version, agent_version, group_name, status, agent_token_hash, last_heartbeat_at, enrolled_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?)`,
		id, in.Hostname, ipArg, in.OS, osv, in.AgentVersion, in.Group, hash, Now(), Now())
	if err != nil {
		if isUniqueViolation(err) {
			return Endpoint{}, "", ErrConflict
		}
		return Endpoint{}, "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_codes
		SET status = 'used', redeemed_endpoint_id = ?, redeemed_at = ? WHERE code = ?`, id, Now(), in.Code); err != nil {
		return Endpoint{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Endpoint{}, "", err
	}
	e, err := s.EndpointByID(ctx, id)
	return e, plain, err
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

/* ---------------- events ---------------- */

// CreateEvents bulk-inserts events. isSynthetic is forced true for service
// token ingestion (synthetic eventgen) and false for real agent tokens.
func (s *DB) CreateEvents(ctx context.Context, in []EventIn, isSynthetic bool) (int64, error) {
	if len(in) == 0 {
		return 0, nil
	}
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events (endpoint_id, ts, type, label, payload, is_synthetic, ingested_at, entity_keys)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	var n int64
	now := FromTime(time.Now())
	for _, e := range in {
		payload := e.Payload
		if len(payload) == 0 {
			payload = json.RawMessage(`{}`)
		}
		ts := time.Now()
		if e.TS != nil {
			ts = *e.TS
		}
		// entity graph: user/ip/domain keys this event touches
		keys := ocsf.ExtractEntityKeys(e.Type, payload)
		keysJSON, _ := json.Marshal(keys)
		if _, err := stmt.ExecContext(ctx, e.EndpointID, FromTime(ts), e.Type, e.Label, string(payload), isSynthetic, now, string(keysJSON)); err != nil {
			return n, err
		}
		if len(keys) > 0 {
			if err := touchEntitiesTx(ctx, tx, keys, ts); err != nil {
				return n, err
			}
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return n, err
	}
	return n, nil
}

func (s *DB) ListEvents(ctx context.Context, f EventFilter) ([]Event, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	if f.EndpointID != "" {
		args = append(args, f.EndpointID)
		where += " AND e.endpoint_id = ?"
	}
	if !f.Since.IsZero() {
		args = append(args, FromTime(f.Since))
		where += " AND e.ts >= ?"
	}
	if f.Type != "" {
		args = append(args, f.Type)
		where += " AND e.type = ?"
	}
	if f.Q != "" {
		like := "%" + f.Q + "%"
		args = append(args, like, like)
		where += " AND (e.label LIKE ? OR e.payload LIKE ?)"
	}
	var total int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM events e `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	pageArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, err := s.sql.QueryContext(ctx, `SELECT e.id, e.endpoint_id, ep.hostname, e.ts, e.type,
		e.label, e.payload, e.is_synthetic FROM events e
		JOIN endpoints ep ON ep.id = e.endpoint_id `+where+
		` ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var ev Event
		var payload string
		if err := rows.Scan(&ev.ID, &ev.EndpointID, &ev.Hostname, &ev.TS, &ev.Type,
			&ev.Label, &payload, &ev.IsSynthetic); err != nil {
			return nil, 0, err
		}
		if payload == "" {
			payload = "{}"
		}
		ev.Payload = json.RawMessage(payload)
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

// PurgeEvents deletes matching rows and returns how many were removed.
func (s *DB) PurgeEvents(ctx context.Context, sc PurgeScope) (int64, error) {
	where := "WHERE TRUE"
	args := []any{}
	if sc.Before != nil {
		args = append(args, FromTime(*sc.Before))
		where += " AND ts < ?"
	}
	if len(sc.Types) > 0 {
		args = append(args, sc.Types)
		where += fmt.Sprintf(" AND type IN (%s)", placeholders(len(sc.Types)))
	}
	if sc.SyntheticOnly {
		where += " AND is_synthetic = 1"
	}
	res, err := s.sql.ExecContext(ctx, "DELETE FROM events "+where, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// placeholders renders "?, ?, ?" for IN clauses.
func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

/* ---------------- overview ---------------- */

func (s *DB) Overview(ctx context.Context) (OverviewStats, error) {
	s.MarkStale(ctx)
	var st OverviewStats
	st.ByHealth = map[string]int{}

	err := s.sql.QueryRowContext(ctx, `SELECT count(*),
		COALESCE(sum(CASE WHEN status = 'online' THEN 1 ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN status = 'offline' THEN 1 ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN isolated = 1 THEN 1 ELSE 0 END), 0),
		COALESCE(avg(risk), 0) FROM endpoints`).
		Scan(&st.EndpointsTotal, &st.EndpointsOnline, &st.EndpointsOffline, &st.Isolated, &st.AvgRisk)
	if err != nil {
		return st, err
	}

	cutoff := FromTime(time.Now().Add(-24 * time.Hour))
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE ts > ?`, cutoff).Scan(&st.Events24h); err != nil {
		return st, err
	}
	if err := s.sql.QueryRowContext(ctx,
		`SELECT count(*) FROM detections WHERE status IN ('new','in_progress')`).Scan(&st.Detections); err != nil {
		return st, err
	}
	if err := s.sql.QueryRowContext(ctx,
		`SELECT count(*) FROM incidents WHERE status IN ('open','investigating')`).Scan(&st.Incidents); err != nil {
		return st, err
	}

	healthRows, err := s.sql.QueryContext(ctx, `SELECT health, count(*) FROM endpoints GROUP BY health`)
	if err != nil {
		return st, err
	}
	for healthRows.Next() {
		var k string
		var v int
		if err := healthRows.Scan(&k, &v); err != nil {
			healthRows.Close()
			return st, err
		}
		st.ByHealth[k] = v
	}
	healthRows.Close()

	counts := map[string]int64{}
	bucketRows, err := s.sql.QueryContext(ctx,
		`SELECT substr(ts, 1, 13) AS hb, count(*) AS c FROM events
		 WHERE ts > ? GROUP BY hb`, cutoff)
	if err != nil {
		return st, err
	}
	for bucketRows.Next() {
		var h string
		var c int64
		if err := bucketRows.Scan(&h, &c); err != nil {
			bucketRows.Close()
			return st, err
		}
		counts[h] = c
	}
	bucketRows.Close()

	st.EventsByHour = []EventBucket{}
	hour := time.Now().UTC().Truncate(time.Hour)
	for i := 23; i >= 0; i-- {
		h := hour.Add(-time.Duration(i) * time.Hour)
		st.EventsByHour = append(st.EventsByHour, EventBucket{
			Hour:  h.Format("15:00"),
			Count: counts[h.Format("2006-01-02T15")],
		})
	}

	groupRows, err := s.sql.QueryContext(ctx, `SELECT group_name, count(*),
		COALESCE(sum(CASE WHEN status = 'online' THEN 1 ELSE 0 END), 0)
		FROM endpoints GROUP BY group_name ORDER BY 2 DESC`)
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
	return st, groupRows.Err()
}

/* ---------------- local identity (desktop bootstrap) ---------------- */

// HostInfo is the machine identity captured at first run.
type HostInfo struct {
	Hostname  string
	OS        string
	OSVersion string
	Build     string
	Arch      string
	IP        string
}

// EnsureLocalIdentity creates the single local user and endpoint rows on
// first run and returns them. Subsequent calls return the existing rows.
// The desktop app has no login screen: the bridge mints a JWT for this user.
func (s *DB) EnsureLocalIdentity(ctx context.Context, h HostInfo) (User, Endpoint, error) {
	var user User
	row := s.sql.QueryRowContext(ctx,
		`SELECT id, email, name, role, status, last_active_at, created_at FROM users ORDER BY created_at LIMIT 1`)
	err := row.Scan(&user.ID, &user.Email, &user.Name, &user.Role, &user.Status, &user.LastSeen, &user.CreatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		user = User{
			ID:        uuid.NewString(),
			Email:     "local\\" + strings.ToLower(h.Hostname),
			Name:      h.Hostname,
			Role:      "admin",
			Status:    "active",
			CreatedAt: Now(),
		}
		if _, err := s.sql.ExecContext(ctx,
			`INSERT INTO users (id, email, name, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			user.ID, user.Email, user.Name, user.Role, user.Status, user.CreatedAt); err != nil {
			return User{}, Endpoint{}, fmt.Errorf("seed local user: %w", err)
		}
	case err != nil:
		return User{}, Endpoint{}, fmt.Errorf("load local user: %w", err)
	}

	var ep Endpoint
	err = s.sql.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints ORDER BY enrolled_at LIMIT 1`).
		Scan(endpointScan(&ep)...)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		ep = Endpoint{
			ID:            uuid.NewString(),
			Hostname:      h.Hostname,
			OS:            orDefault(h.OS, "windows"),
			AgentVersion:  "0.1.0",
			Group:         "this-pc",
			Status:        "online",
			Health:        "good",
			TelemetryMode: "full",
			EnrolledAt:    Now(),
		}
		now := Now()
		ep.LastHeartbeat = &now
		if h.IP != "" {
			ep.IP = &h.IP
		}
		if h.OSVersion != "" {
			ep.OSVersion = &h.OSVersion
		}
		if _, err := s.sql.ExecContext(ctx,
			`INSERT INTO endpoints (id, hostname, ip, os, os_version, os_build, arch, install_id,
				agent_version, group_name, status, health, enrolled_at, last_heartbeat_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ep.ID, ep.Hostname, ep.IP, ep.OS, ep.OSVersion, nullString(h.Build), nullString(h.Arch),
			uuid.NewString(), ep.AgentVersion, ep.Group, ep.Status, ep.Health, ep.EnrolledAt, ep.LastHeartbeat); err != nil {
			return User{}, Endpoint{}, fmt.Errorf("seed local endpoint: %w", err)
		}
	case err != nil:
		return User{}, Endpoint{}, fmt.Errorf("load local endpoint: %w", err)
	}
	return user, ep, nil
}

// CollectorStatus reads the capture summary for the UI.
func (s *DB) CollectorStatus(ctx context.Context) (CollectorStatus, error) {
	st := CollectorStatus{Running: true, Channels: []string{}, DBPath: s.path, DBBytes: s.DBBytes()}
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM events`).Scan(&st.Events); err != nil {
		return st, err
	}
	if err := s.sql.QueryRowContext(ctx, `SELECT max(ts) FROM events`).Scan(&st.LastEvent); err != nil {
		return st, err
	}
	rows, err := s.sql.QueryContext(ctx, `SELECT channel FROM collector_state ORDER BY channel`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var ch string
		if err := rows.Scan(&ch); err != nil {
			return st, err
		}
		st.Channels = append(st.Channels, ch)
	}
	return st, rows.Err()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
