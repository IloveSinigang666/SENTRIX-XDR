package store

// Rules, detections and IOCs — SQLite port of server/internal/store/detect.go.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

/* ---------------- rules ---------------- */

const ruleCols = `id, name, format, enabled, severity, mitre, CAST(spec AS BLOB), content,
	version, hits_7d, last_hit, created_at`

func scanRule(row *sql.Row) (Rule, error) {
	var r Rule
	err := row.Scan(&r.ID, &r.Name, &r.Format, &r.Enabled, &r.Severity, &r.Mitre,
		&r.Spec, &r.Content, &r.Version, &r.Hits7d, &r.LastHit, &r.CreatedAt)
	return r, err
}

func (s *DB) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT `+ruleCols+` FROM rules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Name, &r.Format, &r.Enabled, &r.Severity, &r.Mitre,
			&r.Spec, &r.Content, &r.Version, &r.Hits7d, &r.LastHit, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *DB) RuleByID(ctx context.Context, id string) (Rule, error) {
	r, err := scanRule(s.sql.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *DB) CreateRule(ctx context.Context, in RuleInput) (Rule, error) {
	if in.Format == "" {
		in.Format = "sigma"
	}
	if in.Severity == "" {
		in.Severity = "medium"
	}
	if in.Mitre == "" {
		in.Mitre = "none"
	}
	enabled := false
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	spec := in.Spec
	if len(spec) == 0 {
		spec = json.RawMessage(`{}`)
	}
	now := Now()
	id := uuid.NewString()
	_, err := s.sql.ExecContext(ctx, `INSERT INTO rules
		(id, name, format, enabled, severity, mitre, spec, content, version, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		id, in.Name, in.Format, enabled, in.Severity, in.Mitre, string(spec), in.Content, now, now)
	if err != nil {
		return Rule{}, err
	}
	return s.RuleByID(ctx, id)
}

func (s *DB) SetRuleEnabled(ctx context.Context, id string, enabled bool) (Rule, error) {
	ct, err := s.sql.ExecContext(ctx,
		`UPDATE rules SET enabled = ?, updated_at = ? WHERE id = ?`, enabled, Now(), id)
	if err != nil {
		return Rule{}, err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return Rule{}, ErrNotFound
	}
	return s.RuleByID(ctx, id)
}

/* ---------------- detections ---------------- */

const detCols = `d.id, d.rule_id, d.endpoint_id, ep.hostname,
	d.sev, d.confidence, d.status, d.title, d.description, CAST(d.evidence AS BLOB), d.mitre, CAST(d.notes AS BLOB),
	d.ts, d.updated_at`

func scanDetection(row *sql.Row) (Detection, error) {
	var d Detection
	err := row.Scan(&d.ID, &d.RuleID, &d.EndpointID, &d.Hostname, &d.Sev, &d.Confidence,
		&d.Status, &d.Title, &d.Description, &d.Evidence, &d.Mitre, &d.Notes, &d.TS, &d.UpdatedAt)
	return d, err
}

func (s *DB) ListDetections(ctx context.Context, status, sev, endpointID string, limit, offset int) ([]Detection, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += " AND d.status = ?"
	}
	if sev != "" {
		args = append(args, sev)
		where += " AND d.sev = ?"
	}
	if endpointID != "" {
		args = append(args, endpointID)
		where += " AND d.endpoint_id = ?"
	}
	var total int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM detections d `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.sql.QueryContext(ctx, `SELECT `+detCols+`
		FROM detections d JOIN endpoints ep ON ep.id = d.endpoint_id `+where+
		` ORDER BY (CASE d.sev WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END), d.ts DESC
		LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Detection{}
	for rows.Next() {
		var d Detection
		if err := rows.Scan(&d.ID, &d.RuleID, &d.EndpointID, &d.Hostname, &d.Sev, &d.Confidence,
			&d.Status, &d.Title, &d.Description, &d.Evidence, &d.Mitre, &d.Notes, &d.TS, &d.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

func (s *DB) DetectionByID(ctx context.Context, id string) (Detection, error) {
	d, err := scanDetection(s.sql.QueryRowContext(ctx, `SELECT `+detCols+`
		FROM detections d JOIN endpoints ep ON ep.id = d.endpoint_id WHERE d.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

func (s *DB) SetDetectionStatus(ctx context.Context, id, status string) (Detection, error) {
	ct, err := s.sql.ExecContext(ctx,
		`UPDATE detections SET status = ?, updated_at = ? WHERE id = ?`, status, Now(), id)
	if err != nil {
		return Detection{}, err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return Detection{}, ErrNotFound
	}
	return s.DetectionByID(ctx, id)
}

func (s *DB) AddDetectionNote(ctx context.Context, id, who, text string) (Detection, error) {
	note, _ := json.Marshal(map[string]any{"who": who, "text": text, "ts": nowRFC3339()})
	if err := s.appendJSON(ctx, "detections", "notes", id, note); err != nil {
		return Detection{}, err
	}
	return s.DetectionByID(ctx, id)
}

var sevRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// EscalateDetection attaches a detection to an open incident for the endpoint,
// creating an incident when none exists. It is idempotent per detection.
func (s *DB) EscalateDetection(ctx context.Context, id, actor string) (Incident, error) {
	d, err := s.DetectionByID(ctx, id)
	if err != nil {
		return Incident{}, err
	}

	var incID string
	err = s.sql.QueryRowContext(ctx, `SELECT id FROM incidents
		WHERE status IN ('open','investigating')
		  AND EXISTS (SELECT 1 FROM json_each(detection_ids) WHERE json_each.value = ?)
		LIMIT 1`, id).Scan(&incID)
	if err == nil {
		return s.IncidentByID(ctx, incID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Incident{}, err
	}

	err = s.sql.QueryRowContext(ctx, `SELECT id FROM incidents
		WHERE status IN ('open','investigating')
		  AND EXISTS (SELECT 1 FROM json_each(endpoint_ids) WHERE json_each.value = ?)
		LIMIT 1`, d.EndpointID).Scan(&incID)
	if err == nil {
		inc, err := s.IncidentByID(ctx, incID)
		if err != nil {
			return Incident{}, err
		}
		if sevRank[d.Sev] > sevRank[inc.Sev] {
			inc.Sev = d.Sev
		}
		var detIDs []string
		_ = json.Unmarshal(inc.DetectionIDs, &detIDs)
		detIDs = append(detIDs, id)
		inc.DetectionIDs, _ = json.Marshal(detIDs)
		tl := appendJSONItem(inc.Timeline, map[string]any{
			"ts": nowRFC3339(), "who": actor, "kind": "detection",
			"text": "Detection escalated: " + d.Title,
		})
		inc.Timeline = tl
		inc.UpdatedAt = Now()
		_, err = s.sql.ExecContext(ctx, `UPDATE incidents SET
			detection_ids = ?, sev = ?, timeline = ?, updated_at = ? WHERE id = ?`,
			string(inc.DetectionIDs), inc.Sev, string(tl), inc.UpdatedAt, incID)
		if err != nil {
			return Incident{}, err
		}
		return inc, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Incident{}, err
	}

	endpoints, _ := json.Marshal([]string{d.EndpointID})
	detections, _ := json.Marshal([]string{id})
	tl, _ := json.Marshal([]map[string]any{{
		"ts": nowRFC3339(), "who": actor, "kind": "status",
		"text": "Incident opened from detection " + id,
	}})
	newID := uuid.NewString()
	_, err = s.sql.ExecContext(ctx, `INSERT INTO incidents
		(id, title, sev, status, endpoint_ids, detection_ids, summary, timeline, opened_at, updated_at)
		VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)`,
		newID, "Escalated: "+d.Title, d.Sev, string(endpoints), string(detections),
		d.Description, string(tl), Now(), Now())
	if err != nil {
		return Incident{}, err
	}
	return s.IncidentByID(ctx, newID)
}

/* ---------------- iocs ---------------- */

func (s *DB) ListIocs(ctx context.Context) ([]Ioc, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, type, value, verdict, confidence, source, context, first_seen
		FROM iocs ORDER BY confidence DESC, value`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ioc{}
	for rows.Next() {
		var i Ioc
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Verdict, &i.Confidence, &i.Source, &i.Context, &i.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *DB) CreateIoc(ctx context.Context, i Ioc) (Ioc, error) {
	if i.Verdict == "" {
		i.Verdict = "suspicious"
	}
	if i.Confidence == 0 {
		i.Confidence = 50
	}
	if i.Source == "" {
		i.Source = "internal"
	}
	// infer type
	if i.Type == "" {
		switch {
		case isIPOr(i.Value):
			i.Type = "ip"
		case len(i.Value) == 64:
			i.Type = "sha256"
		case len(i.Value) >= 32:
			i.Type = "sha256"
		default:
			i.Type = "domain"
		}
	}
	now := Now()
	var id string
	err := s.sql.QueryRowContext(ctx, `INSERT INTO iocs (id, type, value, verdict, confidence, source, context, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (value) DO UPDATE SET last_seen = excluded.last_seen RETURNING id`,
		uuid.NewString(), i.Type, i.Value, i.Verdict, i.Confidence, i.Source, i.Context, now, now).Scan(&id)
	if err != nil {
		return Ioc{}, err
	}
	i.ID = id
	i.FirstSeen = now
	return i, nil
}

// LookupIoc returns verdict/confidence/context for an exact IOC value match.
func (s *DB) LookupIoc(ctx context.Context, value string) (verdict string, confidence int, context string, ok bool) {
	err := s.sql.QueryRowContext(ctx,
		`SELECT verdict, confidence, COALESCE(context,'') FROM iocs WHERE value = ?`, value).
		Scan(&verdict, &confidence, &context)
	if err != nil {
		return "", 0, "", false
	}
	return verdict, confidence, context, true
}

func isIPOr(v string) bool {
	parts := splitDots(v)
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

func splitDots(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	out = append(out, cur)
	return out
}

/* ---------------- shared JSON helpers ---------------- */

// appendJSON appends one JSON value to a TEXT JSON array column
// (Postgres used `col || $2::jsonb`; here read-modify-write in one tx).
func (s *DB) appendJSON(ctx context.Context, table, column, id string, item []byte) error {
	tx, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var raw string
	if err := tx.QueryRowContext(ctx,
		`SELECT `+column+` FROM `+table+` WHERE id = ?`, id).Scan(&raw); err != nil {
		return err
	}
	merged, err := jsonAppend(raw, item)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE `+table+` SET `+column+` = ? WHERE id = ?`, merged, id); err != nil {
		return err
	}
	return tx.Commit()
}

// jsonAppend appends item to a JSON array string, tolerating empty/invalid input.
func jsonAppend(raw string, item []byte) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw = "[]"
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return "", err
	}
	arr = append(arr, item)
	out, err := json.Marshal(arr)
	return string(out), err
}

// appendJSONItem returns raw with item appended (pure helper for read-modify-write).
func appendJSONItem(raw json.RawMessage, item map[string]any) json.RawMessage {
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err != nil || arr == nil {
		arr = []map[string]any{}
	}
	arr = append(arr, item)
	out, _ := json.Marshal(arr)
	return out
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
