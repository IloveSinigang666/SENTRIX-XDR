package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// HostInfo is the machine identity captured at first run.
type HostInfo struct {
	Hostname  string
	OS        string
	OSVersion string
	Build     string
	Arch      string
	IP        string
}

// EnsureLocalIdentity creates the single local user and endpoint rows on first
// run and returns them. Subsequent calls return the existing rows.
func (s *DB) EnsureLocalIdentity(ctx context.Context, h HostInfo) (User, Endpoint, error) {
	var user User
	err := s.sql.QueryRowContext(ctx,
		`SELECT id, email, name, role, status, last_active_at, created_at FROM users ORDER BY created_at LIMIT 1`).
		Scan(&user.ID, &user.Email, &user.Name, &user.Role, &user.Status, &user.LastSeen, &user.CreatedAt)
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

const endpointCols = `id, hostname, ip, os, os_version, agent_version, group_name, status, health,
	risk, telemetry_mode, isolated, enrolled_at, last_heartbeat_at, uptime_seconds, cpu_pct, mem_pct, disk_pct`

func endpointScan(e *Endpoint) []any {
	return []any{&e.ID, &e.Hostname, &e.IP, &e.OS, &e.OSVersion, &e.AgentVersion, &e.Group,
		&e.Status, &e.Health, &e.Risk, &e.TelemetryMode, &e.Isolated, &e.EnrolledAt,
		&e.LastHeartbeat, &e.UptimeSeconds, &e.CPUPct, &e.MemPct, &e.DiskPct}
}

// ListEndpoints returns the local endpoint rows (always one).
func (s *DB) ListEndpoints(ctx context.Context) ([]Endpoint, int, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT `+endpointCols+` FROM endpoints ORDER BY hostname`)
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
	return out, len(out), rows.Err()
}

// EndpointByID returns one endpoint.
func (s *DB) EndpointByID(ctx context.Context, id string) (Endpoint, error) {
	var e Endpoint
	err := s.sql.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM endpoints WHERE id = ?`, id).
		Scan(endpointScan(&e)...)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// EventFilter narrows the event explorer query.
type EventFilter struct {
	EndpointID string
	Type       string
	Q          string
	Since      time.Time
	Limit      int
	Offset     int
}

// ListEvents returns a page of events plus the total count.
func (s *DB) ListEvents(ctx context.Context, f EventFilter) ([]Event, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.EndpointID != "" {
		where = append(where, "e.endpoint_id = ?")
		args = append(args, f.EndpointID)
	}
	if !f.Since.IsZero() {
		where = append(where, "e.ts >= ?")
		args = append(args, FromTime(f.Since))
	}
	if f.Type != "" {
		where = append(where, "e.type = ?")
		args = append(args, f.Type)
	}
	if f.Q != "" {
		where = append(where, "(e.label LIKE ? COLLATE NOCASE OR e.payload LIKE ? COLLATE NOCASE)")
		like := "%" + f.Q + "%"
		args = append(args, like, like)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM events e WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	pageArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	rows, err := s.sql.QueryContext(ctx, `SELECT e.id, e.endpoint_id, ep.hostname, e.ts, e.type,
		e.label, e.payload, e.is_synthetic FROM events e
		JOIN endpoints ep ON ep.id = e.endpoint_id
		WHERE `+clause+` ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?`, pageArgs...)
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

// CreateEvents bulk-inserts telemetry. Returns the number of rows written.
func (s *DB) CreateEvents(ctx context.Context, events []Event) (int64, error) {
	if len(events) == 0 {
		return 0, nil
	}
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO events (endpoint_id, ts, type, label, payload, is_synthetic, ingested_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	now := Now()
	var n int64
	for _, e := range events {
		ts := e.TS
		if ts == "" {
			ts = now
		}
		payload := []byte(e.Payload)
		if len(payload) == 0 {
			payload = []byte("{}")
		}
		if _, err := stmt.ExecContext(ctx, e.EndpointID, ts, e.Type, e.Label, string(payload), e.IsSynthetic, now); err != nil {
			return n, err
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return n, err
	}
	return n, nil
}

// Overview aggregates the dashboard header.
func (s *DB) Overview(ctx context.Context) (OverviewStats, error) {
	st := OverviewStats{ByHealth: map[string]int{}}

	err := s.sql.QueryRowContext(ctx, `SELECT count(*),
		COALESCE(sum(status = 'online'), 0),
		COALESCE(sum(status = 'offline'), 0),
		COALESCE(sum(isolated), 0),
		COALESCE(avg(risk), 0) FROM endpoints`).
		Scan(&st.EndpointsTotal, &st.EndpointsOnline, &st.EndpointsOffline, &st.Isolated, &st.AvgRisk)
	if err != nil {
		return st, err
	}

	cutoff := FromTime(time.Now().Add(-24 * time.Hour))
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE ts > ?`, cutoff).Scan(&st.Events24h); err != nil {
		return st, err
	}
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM detections WHERE status IN ('new','in_progress')`).Scan(&st.Detections); err != nil {
		return st, err
	}
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM incidents WHERE status IN ('open','investigating')`).Scan(&st.Incidents); err != nil {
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
	hourRows, err := s.sql.QueryContext(ctx,
		`SELECT substr(ts, 1, 13) AS h, count(*) FROM events WHERE ts > ? GROUP BY h`, cutoff)
	if err != nil {
		return st, err
	}
	for hourRows.Next() {
		var h string
		var c int64
		if err := hourRows.Scan(&h, &c); err != nil {
			hourRows.Close()
			return st, err
		}
		counts[h] = c
	}
	hourRows.Close()

	st.EventsByHour = []EventBucket{}
	now := time.Now().UTC().Truncate(time.Hour)
	for i := 23; i >= 0; i-- {
		hour := now.Add(-time.Duration(i) * time.Hour)
		key := hour.Format("2006-01-02T15")
		st.EventsByHour = append(st.EventsByHour, EventBucket{Hour: hour.Format("15:00"), Count: counts[key]})
	}

	groupRows, err := s.sql.QueryContext(ctx, `SELECT group_name, count(*),
		COALESCE(sum(status = 'online'), 0) FROM endpoints GROUP BY group_name ORDER BY 2 DESC`)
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

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// CollectorStatus summarises capture state for the UI.
type CollectorStatus struct {
	Running   bool     `json:"running"`
	Events    int64    `json:"events"`
	LastEvent *string  `json:"lastEvent,omitempty"`
	Channels  []string `json:"channels"`
	DBPath    string   `json:"dbPath"`
	DBBytes   int64    `json:"dbBytes"`
}

// CollectorStatus reads the capture summary.
func (s *DB) CollectorStatus(ctx context.Context) (CollectorStatus, error) {
	st := CollectorStatus{Running: true, Channels: []string{}, DBPath: s.path}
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

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
