package store

// Postgres implementation of the detect.EngineStore interface. The engine
// (aegis/internal/detect) owns the evaluation logic; this file owns the SQL.

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"aegis/internal/detect"
	"aegis/internal/ocsf"
)

var _ detect.EngineStore = (*Store)(nil)

func (s *Store) MaxEventTS(ctx context.Context) (*time.Time, error) {
	var maxTS *time.Time
	err := s.Pool.QueryRow(ctx, `SELECT max(ts) FROM events`).Scan(&maxTS)
	return maxTS, err
}

func (s *Store) EnabledRules(ctx context.Context) ([]detect.RuleRow, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, severity, mitre, name, spec FROM rules WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.RuleRow
	for rows.Next() {
		var r detect.RuleRow
		if err := rows.Scan(&r.ID, &r.Sev, &r.Mitre, &r.Name, &r.Spec); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) MatchEvents(ctx context.Context, q detect.MatchQuery) ([]detect.EventHit, error) {
	if q.Op != "eq" && q.Op != "contains" && q.Op != "in_iocs" {
		return nil, nil
	}
	valueSQL := q.Value
	if q.Op == "contains" {
		valueSQL = "%" + q.Value + "%"
	}

	fieldExpr := "e.payload->>" + pgQuote(q.Field)
	if q.Field == "eventId" || q.Field == "EventID" {
		fieldExpr = "COALESCE(e.payload->>'eventId', e.payload->>'EventID')"
	}

	var rowsSQL string
	var args []any
	if q.Op == "in_iocs" {
		// Join event field against the IOC list of the given type.
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e JOIN iocs i ON i.type = $1 AND i.value = ` + fieldExpr + `
			WHERE e.type = $2 AND e.ts > $3
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = $4 AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{q.Value, q.Type, q.Watermark, q.RuleID}
	} else {
		opSQL := map[string]string{"eq": "=", "contains": "ILIKE"}[q.Op]
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e
			WHERE e.type = $1 AND ` + fieldExpr + ` ` + opSQL + ` $2 AND e.ts > $3
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = $4 AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{q.Type, valueSQL, q.Watermark, q.RuleID}
	}

	rows, err := s.Pool.Query(ctx, rowsSQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.EventHit
	for rows.Next() {
		var h detect.EventHit
		if err := rows.Scan(&h.EndpointID, &h.TS, &h.Payload); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) ThresholdBursts(ctx context.Context, q detect.ThresholdQuery) ([]detect.EndpointCount, error) {
	rows, err := s.Pool.Query(ctx, `SELECT e.endpoint_id, count(*)
		FROM events e
		WHERE e.ingested_at > $1
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.rule_id = $2 AND d.endpoint_id = e.endpoint_id
		        AND d.status IN ('new','in_progress'))
		GROUP BY e.endpoint_id HAVING count(*) >= $3 LIMIT $4`,
		q.Since, q.RuleID, q.Count, q.Limit)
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

func (s *Store) IocNetHits(ctx context.Context, watermark time.Time) ([]detect.IocHit, error) {
	rows, err := s.Pool.Query(ctx, `SELECT e.endpoint_id, i.value, i.verdict, i.confidence, e.ts, e.payload
		FROM events e JOIN iocs i ON i.type = 'ip' AND i.value = e.payload->>'DestinationIp'
		WHERE e.type = 'net_connect' AND e.ts > $1
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.title = 'IOC match: outbound connection'
		        AND d.endpoint_id = e.endpoint_id AND d.status IN ('new','in_progress'))
		LIMIT 20`, watermark)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.IocHit
	for rows.Next() {
		var h detect.IocHit
		if err := rows.Scan(&h.EndpointID, &h.Value, &h.Verdict, &h.Confidence, &h.TS, &h.Payload); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// IocDomainHits matches dns_query events against domain-kind IOCs (exact
// match or subdomain), mirroring IocNetHits. Title of the produced
// detection is matched in the NOT EXISTS dedup below.
func (s *Store) IocDomainHits(ctx context.Context, watermark time.Time) ([]detect.IocHit, error) {
	rows, err := s.Pool.Query(ctx, `SELECT e.endpoint_id, i.value, i.verdict, i.confidence, e.ts, e.payload
		FROM events e JOIN iocs i ON i.type = 'domain'
		  AND (LOWER(e.payload->>'QueryName') = LOWER(i.value)
		       OR LOWER(e.payload->>'QueryName') LIKE '%.' || LOWER(i.value))
		WHERE e.type = 'dns_query' AND e.ts > $1
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.title = 'IOC match: DNS query'
		        AND d.endpoint_id = e.endpoint_id AND d.status IN ('new','in_progress'))
		LIMIT 20`, watermark)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.IocHit
	for rows.Next() {
		var h detect.IocHit
		if err := rows.Scan(&h.EndpointID, &h.Value, &h.Verdict, &h.Confidence, &h.TS, &h.Payload); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RecentEventsByTypes returns the most recent events of the given types
// across all endpoints (behavioral detectors correlate across the window).
func (s *Store) RecentEventsByTypes(ctx context.Context, types []string, since time.Time, limit int) ([]detect.EventHit, error) {
	rows, err := s.Pool.Query(ctx, `SELECT e.endpoint_id, e.ts, e.type, e.payload FROM events e
		WHERE e.type = ANY($1) AND e.ts > $2
		ORDER BY e.ts DESC LIMIT $3`, types, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detect.EventHit
	for rows.Next() {
		var h detect.EventHit
		if err := rows.Scan(&h.EndpointID, &h.TS, &h.Type, &h.Payload); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// HasOpenDetection reports whether an open detection already exists for the
// (rule, endpoint) pair - subject-scoped when a subject is given.
func (s *Store) HasOpenDetection(ctx context.Context, ruleID, endpointID, subject string) (bool, error) {
	q := `SELECT 1 FROM detections
		WHERE rule_id = $1 AND endpoint_id = $2 AND status IN ('new','in_progress')`
	args := []any{ruleID, endpointID}
	if subject != "" {
		q += ` AND subject = $3`
		args = append(args, subject)
	}
	q += ` LIMIT 1`
	var one int
	err := s.Pool.QueryRow(ctx, q, args...).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Exclusions resolves the process allowlist for the behavioral detectors.
func (s *Store) Exclusions(ctx context.Context) ([]detect.Exclusion, error) {
	rows, err := s.Pool.Query(ctx, `SELECT kind, value FROM exclusions ORDER BY created_at DESC`)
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
func (s *Store) DetectionDetailByID(ctx context.Context, id string) (detect.DetectionDetail, error) {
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

func (s *Store) InsertDetection(ctx context.Context, d detect.DetectionInsert) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO detections
		(rule_id, endpoint_id, subject, sev, confidence, title, description, evidence, mitre)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		d.RuleID, d.EndpointID, d.Subject, d.Sev, d.Confidence, d.Title, d.Description, d.Evidence, d.Mitre).Scan(&id)
	return id, err
}

func (s *Store) BumpRuleHits(ctx context.Context, ruleID string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE rules SET hits_7d = hits_7d + 1, last_hit = now() WHERE id = $1`, ruleID)
	return err
}

// RescoreRisk recomputes endpoint risk from open detections.
func (s *Store) RescoreRisk(ctx context.Context) error {
	if _, err := s.Pool.Exec(ctx, `WITH open AS (
		SELECT endpoint_id,
		       40 * count(*) FILTER (WHERE sev = 'critical')
		     + 25 * count(*) FILTER (WHERE sev = 'high')
		     + 10 * count(*) FILTER (WHERE sev = 'medium')
		     +  5 * count(*) FILTER (WHERE sev = 'low') AS pts
		FROM detections WHERE status IN ('new','in_progress','contained') GROUP BY endpoint_id
	)
	UPDATE endpoints SET risk = LEAST(100, COALESCE(pts, 0))
	FROM open WHERE endpoints.id = open.endpoint_id`); err != nil {
		return err
	}
	// endpoints whose detections all closed decay back toward 0
	if _, err := s.Pool.Exec(ctx, `UPDATE endpoints SET risk = 0
		WHERE risk > 0 AND NOT EXISTS (
			SELECT 1 FROM detections d WHERE d.endpoint_id = endpoints.id
			  AND d.status IN ('new','in_progress','contained'))`); err != nil {
		return err
	}
	// entity risk (Phase 5 UEBA-lite): mirror the highest linked open
	// detection severity onto the entity; decay the rest to 0
	return s.RescoreEntityRisk(ctx)
}

// RescoreEntityRisk recomputes entities.risk from linked open detections.
func (s *Store) RescoreEntityRisk(ctx context.Context) error {
	rows, err := s.Pool.Query(ctx,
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
	batch := &pgx.Batch{}
	for key, r := range risk {
		batch.Queue(`UPDATE entities SET risk = $1 WHERE key = $2`, r, key)
	}
	if batch.Len() > 0 {
		if err := s.Pool.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	if len(risk) == 0 {
		_, err = s.Pool.Exec(ctx, `UPDATE entities SET risk = 0 WHERE risk > 0`)
		return err
	}
	keys := make([]string, 0, len(risk))
	for k := range risk {
		keys = append(keys, k)
	}
	_, err = s.Pool.Exec(ctx,
		`UPDATE entities SET risk = 0 WHERE risk > 0 AND NOT (key = ANY($1))`, keys)
	return err
}

func pgQuote(s string) string { return "'" + s + "'" }
