package store

// SQLite implementation of the detect.EngineStore interface. Same semantics
// as the Postgres version (server/internal/store/engine.go): payload field
// lookups use json_extract, ILIKE becomes LIKE, FILTER becomes CASE sums.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"aegis/internal/detect"
	"aegis/internal/ocsf"
)

var _ detect.EngineStore = (*DB)(nil)

func (s *DB) MaxEventTS(ctx context.Context) (*time.Time, error) {
	var raw sql.NullString
	if err := s.sql.QueryRowContext(ctx, `SELECT max(ts) FROM events`).Scan(&raw); err != nil {
		return nil, err
	}
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	t, err := ParseTime(raw.String)
	if err != nil {
		return nil, nil // unreadable timestamp: keep the current watermark
	}
	return &t, nil
}

func (s *DB) EnabledRules(ctx context.Context) ([]detect.RuleRow, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, severity, mitre, name, spec FROM rules WHERE enabled = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.RuleRow
	for rows.Next() {
		var r detect.RuleRow
		var spec string
		if err := rows.Scan(&r.ID, &r.Sev, &r.Mitre, &r.Name, &spec); err != nil {
			return nil, err
		}
		r.Spec = []byte(spec)
		out = append(out, r)
	}
	return out, rows.Err()
}

// IocDomainHits matches dns_query events against domain-kind IOCs (exact
// match or subdomain), mirroring IocNetHits. Title of the produced
// detection is matched in the NOT EXISTS dedup below.
func (s *DB) IocDomainHits(ctx context.Context, watermark time.Time) ([]detect.IocHit, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT e.endpoint_id, i.value, i.verdict, i.confidence, e.ts, e.payload
		FROM events e JOIN iocs i ON i.type = 'domain'
		  AND (LOWER(json_extract(e.payload, '$.QueryName')) = LOWER(i.value)
		       OR LOWER(json_extract(e.payload, '$.QueryName')) LIKE '%.' || LOWER(i.value))
		WHERE e.type = 'dns_query' AND e.ts > ?
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.title = 'IOC match: DNS query'
		        AND d.endpoint_id = e.endpoint_id AND d.status IN ('new','in_progress'))
		LIMIT 20`, FromTime(watermark))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.IocHit
	for rows.Next() {
		var h detect.IocHit
		var ts, payload string
		if err := rows.Scan(&h.EndpointID, &h.Value, &h.Verdict, &h.Confidence, &ts, &payload); err != nil {
			return nil, err
		}
		if h.TS, err = ParseTime(ts); err != nil {
			h.TS = time.Now().UTC()
		}
		h.Payload = []byte(payload)
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *DB) MatchEvents(ctx context.Context, q detect.MatchQuery) ([]detect.EventHit, error) {
	if q.Op != "eq" && q.Op != "contains" && q.Op != "in_iocs" {
		return nil, nil
	}
	value := q.Value
	if q.Op == "contains" {
		value = "%" + q.Value + "%"
	}

	fieldExpr := "json_extract(e.payload, '$." + q.Field + "')"
	if q.Field == "eventId" || q.Field == "EventID" {
		fieldExpr = "COALESCE(json_extract(e.payload, '$.eventId'), json_extract(e.payload, '$.EventID'))"
	}

	var rowsSQL string
	var args []any
	if q.Op == "in_iocs" {
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e JOIN iocs i ON i.type = ? AND i.value = ` + fieldExpr + `
			WHERE e.type = ? AND e.ts > ?
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = ? AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{q.Value, q.Type, FromTime(q.Watermark), q.RuleID}
	} else {
		opSQL := map[string]string{"eq": "=", "contains": "LIKE"}[q.Op]
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e
			WHERE e.type = ? AND ` + fieldExpr + ` ` + opSQL + ` ? AND e.ts > ?
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = ? AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{q.Type, value, FromTime(q.Watermark), q.RuleID}
	}

	rows, err := s.sql.QueryContext(ctx, rowsSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.EventHit
	for rows.Next() {
		var h detect.EventHit
		var ts, payload string
		if err := rows.Scan(&h.EndpointID, &ts, &payload); err != nil {
			return nil, err
		}
		if h.TS, err = ParseTime(ts); err != nil {
			h.TS = time.Now().UTC()
		}
		h.Payload = []byte(payload)
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *DB) ThresholdBursts(ctx context.Context, q detect.ThresholdQuery) ([]detect.EndpointCount, error) {
	// Burst volume keys on ingest time (ingested_at): a large backfill dump
	// in a short period IS the anomaly, regardless of event timestamps.
	rows, err := s.sql.QueryContext(ctx, `SELECT e.endpoint_id, count(*)
		FROM events e
		WHERE e.ingested_at > ?
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.rule_id = ? AND d.endpoint_id = e.endpoint_id
		        AND d.status IN ('new','in_progress'))
		GROUP BY e.endpoint_id HAVING count(*) >= ? LIMIT ?`,
		FromTime(q.Since), q.RuleID, q.Count, q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.EndpointCount
	for rows.Next() {
		var h detect.EndpointCount
		if err := rows.Scan(&h.EndpointID, &h.Count); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *DB) IocNetHits(ctx context.Context, watermark time.Time) ([]detect.IocHit, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT e.endpoint_id, i.value, i.verdict, i.confidence, e.ts, e.payload
		FROM events e JOIN iocs i ON i.type = 'ip' AND i.value = json_extract(e.payload, '$.DestinationIp')
		WHERE e.type = 'net_connect' AND e.ts > ?
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.title = 'IOC match: outbound connection'
		        AND d.endpoint_id = e.endpoint_id AND d.status IN ('new','in_progress'))
		LIMIT 20`, FromTime(watermark))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.IocHit
	for rows.Next() {
		var h detect.IocHit
		var ts, payload string
		if err := rows.Scan(&h.EndpointID, &h.Value, &h.Verdict, &h.Confidence, &ts, &payload); err != nil {
			return nil, err
		}
		if h.TS, err = ParseTime(ts); err != nil {
			h.TS = time.Now().UTC()
		}
		h.Payload = []byte(payload)
		out = append(out, h)
	}
	return out, rows.Err()
}

// RecentEventsByTypes returns the most recent events of the given types
// across all endpoints (behavioral detectors correlate across the window).
func (s *DB) RecentEventsByTypes(ctx context.Context, types []string, since time.Time, limit int) ([]detect.EventHit, error) {
	if len(types) == 0 {
		return nil, nil
	}
	qs := strings.TrimSuffix(strings.Repeat("?, ", len(types)), ", ")
	args := make([]any, 0, len(types)+2)
	for _, t := range types {
		args = append(args, t)
	}
	args = append(args, FromTime(since), limit)
	rows, err := s.sql.QueryContext(ctx, `SELECT e.endpoint_id, e.ts, e.type, e.payload FROM events e
		WHERE e.type IN (`+qs+`) AND e.ts > ?
		ORDER BY e.ts DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.EventHit
	for rows.Next() {
		var h detect.EventHit
		var ts, payload, typ string
		if err := rows.Scan(&h.EndpointID, &ts, &typ, &payload); err != nil {
			return nil, err
		}
		h.Type = typ
		if h.TS, err = ParseTime(ts); err != nil {
			h.TS = time.Now().UTC()
		}
		h.Payload = []byte(payload)
		out = append(out, h)
	}
	return out, rows.Err()
}

// HasOpenDetection reports whether an open detection already exists for the
// (rule, endpoint) pair - subject-scoped when a subject is given, so a NEW
// instance (new pid) still opens a new detection while an older one is open.
func (s *DB) HasOpenDetection(ctx context.Context, ruleID, endpointID, subject string) (bool, error) {
	q := `SELECT 1 FROM detections
		WHERE rule_id = ? AND endpoint_id = ? AND status IN ('new','in_progress')`
	args := []any{ruleID, endpointID}
	if subject != "" {
		q += ` AND subject = ?`
		args = append(args, subject)
	}
	q += ` LIMIT 1`
	var one int
	err := s.sql.QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// PurgeFindings clears all detections and incidents (admin data reset).
// Events, rules, settings and the audit ledger are untouched.
func (s *DB) PurgeFindings(ctx context.Context) (detections, incidents int64, err error) {
	res, err := s.sql.ExecContext(ctx, `DELETE FROM detections`)
	if err != nil {
		return 0, 0, err
	}
	detections, _ = res.RowsAffected()
	res2, err := s.sql.ExecContext(ctx, `DELETE FROM incidents`)
	if err != nil {
		return detections, 0, err
	}
	incidents, _ = res2.RowsAffected()
	return detections, incidents, nil
}

// Exclusions resolves the process allowlist for the behavioral detectors
// (dashboard-entered exclusions win; the table is the single source).
func (s *DB) Exclusions(ctx context.Context) ([]detect.Exclusion, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT kind, value FROM exclusions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.Exclusion
	for rows.Next() {
		var ex detect.Exclusion
		if err := rows.Scan(&ex.Kind, &ex.Value); err != nil {
			return nil, err
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}

// DetectionDetailByID adapts the full Detection DTO to the lean view the
// webhook envelope builder uses.
func (s *DB) DetectionDetailByID(ctx context.Context, id string) (detect.DetectionDetail, error) {
	d, err := s.DetectionByID(ctx, id)
	if err != nil {
		return detect.DetectionDetail{}, err
	}
	return detect.DetectionDetail{
		ID:          d.ID,
		Title:       d.Title,
		Description: d.Description,
		Sev:         d.Sev,
		Confidence:  d.Confidence,
		Mitre:       d.Mitre,
		TS:          d.TS,
		Hostname:    d.Hostname,
		Status:      d.Status,
		Evidence:    string(d.Evidence),
	}, nil
}

func (s *DB) InsertDetection(ctx context.Context, d detect.DetectionInsert) (string, error) {
	now := Now()
	id := uuid.NewString()
	var ruleArg any
	if d.RuleID != nil {
		ruleArg = *d.RuleID
	}
	_, err := s.sql.ExecContext(ctx, `INSERT INTO detections
		(id, rule_id, endpoint_id, subject, sev, confidence, title, description, evidence, mitre, ts, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, ruleArg, d.EndpointID, d.Subject, d.Sev, d.Confidence, d.Title, d.Description, string(d.Evidence), d.Mitre, now, now)
	if err != nil {
		return "", err
	}
	return id, nil
}

func (s *DB) BumpRuleHits(ctx context.Context, ruleID string) error {
	_, err := s.sql.ExecContext(ctx,
		`UPDATE rules SET hits_7d = hits_7d + 1, last_hit = ? WHERE id = ?`, Now(), ruleID)
	return err
}

// RescoreRisk recomputes endpoint risk from open detections.
func (s *DB) RescoreRisk(ctx context.Context) error {
	if _, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET risk = MIN(100, (
		SELECT 40 * COALESCE(sum(CASE WHEN sev='critical' THEN 1 ELSE 0 END), 0)
		     + 25 * COALESCE(sum(CASE WHEN sev='high' THEN 1 ELSE 0 END), 0)
		     + 10 * COALESCE(sum(CASE WHEN sev='medium' THEN 1 ELSE 0 END), 0)
		     +  5 * COALESCE(sum(CASE WHEN sev='low' THEN 1 ELSE 0 END), 0)
		FROM detections WHERE endpoint_id = endpoints.id
		  AND status IN ('new','in_progress','contained')))
		WHERE EXISTS (SELECT 1 FROM detections d WHERE d.endpoint_id = endpoints.id
		  AND d.status IN ('new','in_progress','contained'))`); err != nil {
		return err
	}
	// endpoints whose detections all closed decay back toward 0
	_, err := s.sql.ExecContext(ctx, `UPDATE endpoints SET risk = 0
		WHERE risk > 0 AND NOT EXISTS (
			SELECT 1 FROM detections d WHERE d.endpoint_id = endpoints.id
			  AND d.status IN ('new','in_progress','contained'))`)
	if err != nil {
		return err
	}
	// entity risk (Phase 5 UEBA-lite): an entity's risk mirrors the highest
	// open detection severity that references it - low 25, medium 50, high
	// 75, critical 100. Entities nothing open references decay to 0.
	return s.RescoreEntityRisk(ctx)
}

// RescoreEntityRisk recomputes entities.risk from linked open detections.
func (s *DB) RescoreEntityRisk(ctx context.Context) error {
	rows, err := s.sql.QueryContext(ctx,
		`SELECT evidence, sev FROM detections WHERE status IN ('new','in_progress','contained')`)
	if err != nil {
		return err
	}
	risk := map[string]int{}
	for rows.Next() {
		var evidence []byte
		var sev string
		if err := rows.Scan(&evidence, &sev); err != nil {
			rows.Close()
			return err
		}
		r := sevRank[sev] * 25
		for _, key := range ocsf.EntityKeysFromEvidence(evidence) {
			if risk[key] < r {
				risk[key] = r
			}
		}
	}
	rows.Close()
	batch, err := s.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for key, r := range risk {
		if _, err := batch.ExecContext(ctx,
			`UPDATE entities SET risk = ? WHERE key = ?`, r, key); err != nil {
			_ = batch.Rollback()
			return err
		}
	}
	if err := batch.Commit(); err != nil {
		return err
	}
	keys := make([]any, 0, len(risk))
	for k := range risk {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		_, err = s.sql.ExecContext(ctx, `UPDATE entities SET risk = 0 WHERE risk > 0`)
		return err
	}
	_, err = s.sql.ExecContext(ctx, `UPDATE entities SET risk = 0
		WHERE risk > 0 AND key NOT IN (`+placeholders(len(keys))+`)`, keys...)
	return err
}
