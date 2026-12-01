// Package detect evaluates rules and IOCs against the event stream and
// maintains detections + endpoint risk scores. It runs on a ticker inside
// the API process; a real deployment would swap this for a stream processor.
package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"aegis/internal/store"
)

type RuleSpec struct {
	Match     *Match    `json:"match,omitempty"`
	Threshold *Threshold `json:"threshold,omitempty"`
}

type Match struct {
	Type  string `json:"type"`
	Field string `json:"field"`
	Op    string `json:"op"` // eq | contains | in_iocs
	Value string `json:"value"`
}

type Threshold struct {
	Count         int    `json:"count"`
	WindowMinutes int    `json:"windowMinutes"`
	GroupBy       string `json:"groupBy"` // endpoint_id (only grouping for now)
}

type Engine struct {
	fired []map[string]any
	pool      *pgxpool.Pool
	store     *store.Store
	watermark time.Time
}

func New(pool *pgxpool.Pool) *Engine {
	return &Engine{pool: pool, store: store.New(pool), watermark: time.Now().Add(-5 * time.Minute)}
}

// RunOnce evaluates all enabled rules against events since the watermark.
func (e *Engine) RunOnce(ctx context.Context) error {
	var maxTS *time.Time
	if err := e.pool.QueryRow(ctx, `SELECT max(ts) FROM events`).Scan(&maxTS); err != nil {
		return err
	}

	if err := e.matchRules(ctx); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := e.matchIocs(ctx); err != nil {
		return fmt.Errorf("iocs: %w", err)
	}
	if created, joined, err := e.store.CorrelateDetections(ctx); err != nil {
		return fmt.Errorf("correlate: %w", err)
	} else if created > 0 || joined > 0 {
		log.Printf("detect: correlation created %d, joined %d incident(s)", created, joined)
	}
	if len(e.fired) > 0 {
		e.store.NotifyWebhooks(ctx, "detections", e.fired)
		e.fired = nil
	}
	if err := e.rescore(ctx); err != nil {
		return fmt.Errorf("rescore: %w", err)
	}

	if maxTS != nil && maxTS.After(e.watermark) {
		e.watermark = *maxTS
	}
	return nil
}

// matchRules fires event-match and threshold rules.
func (e *Engine) matchRules(ctx context.Context) error {
	rows, err := e.pool.Query(ctx, `SELECT id, severity, mitre, name, spec FROM rules WHERE enabled`)
	if err != nil {
		return err
	}
	type ruleRow struct {
		id       string
		sev      string
		mitre    string
		name     string
		specText []byte
	}
	var rules []ruleRow
	for rows.Next() {
		var r ruleRow
		if err := rows.Scan(&r.id, &r.sev, &r.mitre, &r.name, &r.specText); err != nil {
			rows.Close()
			return err
		}
		rules = append(rules, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, r := range rules {
		var spec RuleSpec
		if err := json.Unmarshal(r.specText, &spec); err != nil {
			log.Printf("detect: rule %s bad spec: %v", r.name, err)
			continue
		}
		if spec.Match != nil {
			if err := e.fireMatchRule(ctx, r.id, r.name, r.sev, r.mitre, spec.Match); err != nil {
				return err
			}
		}
		if spec.Threshold != nil {
			if err := e.fireThresholdRule(ctx, r.id, r.name, r.sev, r.mitre, spec.Threshold); err != nil {
				return err
			}
		}
	}
	return nil
}

// fireMatchRule: any new matching event on an endpoint → one open detection
// per (rule, endpoint) with evidence sample.
func (e *Engine) fireMatchRule(ctx context.Context, ruleID, name, sev, mitre string, m *Match) error {
	opSQL := map[string]string{
		"eq":       "=",
		"contains": "ILIKE",
	}[m.Op]
	if opSQL == "" {
		return nil
	}
	valueSQL := m.Value
	if m.Op == "contains" {
		valueSQL = "%" + m.Value + "%"
	}

	fieldExpr := "e.payload->>" + quote(m.Field)
	if m.Field == "eventId" || m.Field == "EventID" {
		fieldExpr = "COALESCE(e.payload->>'eventId', e.payload->>'EventID')"
	}

	var rowsSQL string
	var args []any
	if m.Op == "in_iocs" {
		// Join event field against the IOC list of the given type.
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e JOIN iocs i ON i.type = $1 AND i.value = ` + fieldExpr + `
			WHERE e.type = $2 AND e.ts > $3
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = $4 AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{m.Value, m.Type, e.watermark, ruleID}
	} else {
		rowsSQL = `SELECT e.endpoint_id, e.ts, e.payload
			FROM events e
			WHERE e.type = $1 AND ` + fieldExpr + ` ` + opSQL + ` $2 AND e.ts > $3
			  AND NOT EXISTS (SELECT 1 FROM detections d
			      WHERE d.rule_id = $4 AND d.endpoint_id = e.endpoint_id
			        AND d.status IN ('new','in_progress'))
			LIMIT 20`
		args = []any{m.Type, valueSQL, e.watermark, ruleID}
	}

	rows, err := e.pool.Query(ctx, rowsSQL, args...)
	if err != nil {
		return err
	}
	type hit struct {
		endpointID string
		ts         time.Time
		payload    []byte
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.endpointID, &h.ts, &h.payload); err != nil {
			rows.Close()
			return err
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, h := range hits {
		ev := json.RawMessage(h.payload)
		evidence, _ := json.Marshal([]json.RawMessage{ev})
		if _, err := e.pool.Exec(ctx, `INSERT INTO detections
			(rule_id, endpoint_id, sev, confidence, title, description, evidence, mitre)
			VALUES ($1, $2, $3, 75, $4, $5, $6, $7)`,
			ruleID, h.endpointID, sev, name,
			"Matched rule "+name+" at "+h.ts.UTC().Format(time.RFC3339),
			string(evidence), mitre); err != nil {
			return err
		}
		e.bumpRule(ctx, ruleID, h.endpointID)
		e.fired = append(e.fired, map[string]any{"title": name, "endpoint": h.endpointID, "sev": sev})
	}
	return nil
}

// fireThresholdRule: group_by endpoint over a window; breach → detection.
func (e *Engine) fireThresholdRule(ctx context.Context, ruleID, name, sev, mitre string, t *Threshold) error {
	if t.Count <= 0 || t.WindowMinutes <= 0 {
		return nil
	}
	since := time.Now().Add(-time.Duration(t.WindowMinutes) * time.Minute)
	// Burst volume keys on ingest time (ingested_at): a large backfill dump
	// in a short period IS the anomaly, regardless of event timestamps.
	rows, err := e.pool.Query(ctx, `SELECT e.endpoint_id, count(*)
		FROM events e
		WHERE e.ingested_at > $1
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.rule_id = $2 AND d.endpoint_id = e.endpoint_id
		        AND d.status IN ('new','in_progress'))
		GROUP BY e.endpoint_id HAVING count(*) >= $3 LIMIT 20`,
		since, ruleID, t.Count)
	if err != nil {
		return err
	}
	type hit struct {
		id  string
		cnt int
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.id, &h.cnt); err != nil {
			rows.Close()
			return err
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, h := range hits {
		evidence, _ := json.Marshal(map[string]any{
			"eventsInWindow": h.cnt,
			"windowMinutes":  t.WindowMinutes,
			"threshold":      t.Count,
		})
		if _, err := e.pool.Exec(ctx, `INSERT INTO detections
			(rule_id, endpoint_id, sev, confidence, title, description, evidence, mitre)
			VALUES ($1, $2, $3, 65, $4, $5, $6, $7)`,
			ruleID, h.id, sev, name,
			fmt.Sprintf("%d events in %d minutes (threshold %d)", h.cnt, t.WindowMinutes, t.Count),
			string(evidence), mitre); err != nil {
			return err
		}
		e.bumpRule(ctx, ruleID, h.id)
		e.fired = append(e.fired, map[string]any{"title": name, "endpoint": h.id, "sev": sev})
	}
	return nil
}

// matchIocs: standalone IOC sweep across recent net_connect events (covers
// IOCs added after the connection rules were created).
func (e *Engine) matchIocs(ctx context.Context) error {
	rows, err := e.pool.Query(ctx, `SELECT e.endpoint_id, i.value, i.verdict, i.confidence, e.ts, e.payload
		FROM events e JOIN iocs i ON i.type = 'ip' AND i.value = e.payload->>'DestinationIp'
		WHERE e.type = 'net_connect' AND e.ts > $1
		  AND NOT EXISTS (SELECT 1 FROM detections d
		      WHERE d.title = 'IOC match: outbound connection'
		        AND d.endpoint_id = e.endpoint_id AND d.status IN ('new','in_progress'))
		LIMIT 20`, e.watermark)
	if err != nil {
		return err
	}
	type hit struct {
		endpointID, value, verdict string
		confidence                 int
		ts                         time.Time
		payload                    []byte
	}
	var hits []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.endpointID, &h.value, &h.verdict, &h.confidence, &h.ts, &h.payload); err != nil {
			rows.Close()
			return err
		}
		hits = append(hits, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, h := range hits {
		evidence, _ := json.Marshal([]map[string]any{{
			"ioc":    h.value,
			"verdict": h.verdict,
			"event":  json.RawMessage(h.payload),
		}})
		if _, err := e.pool.Exec(ctx, `INSERT INTO detections
			(rule_id, endpoint_id, sev, confidence, title, description, evidence, mitre)
			VALUES (NULL, $1, 'critical', $2, 'IOC match: outbound connection', $3, $4, 'T1071.001')`,
			h.endpointID, h.confidence,
			"Contacted "+h.value+" (verdict "+h.verdict+")",
			string(evidence)); err != nil {
			return err
		}
	}
	return nil
}

// rescore recomputes endpoint risk from open detections.
func (e *Engine) rescore(ctx context.Context) error {
	_, err := e.pool.Exec(ctx, `WITH open AS (
		SELECT endpoint_id,
		       40 * count(*) FILTER (WHERE sev = 'critical')
		     + 25 * count(*) FILTER (WHERE sev = 'high')
		     + 10 * count(*) FILTER (WHERE sev = 'medium')
		     +  5 * count(*) FILTER (WHERE sev = 'low') AS pts
		FROM detections WHERE status IN ('new','in_progress','contained') GROUP BY endpoint_id
	)
	UPDATE endpoints SET risk = LEAST(100, COALESCE(pts, 0))
	FROM open WHERE endpoints.id = open.endpoint_id`)
	if err != nil {
		return err
	}
	// endpoints whose detections all closed decay back toward 0
	_, err = e.pool.Exec(ctx, `UPDATE endpoints SET risk = 0
		WHERE risk > 0 AND NOT EXISTS (
			SELECT 1 FROM detections d WHERE d.endpoint_id = endpoints.id
			  AND d.status IN ('new','in_progress','contained'))`)
	return err
}

func (e *Engine) bumpRule(ctx context.Context, ruleID, endpointID string) {
	if _, err := e.pool.Exec(ctx, `UPDATE rules SET hits_7d = hits_7d + 1, last_hit = now() WHERE id = $1`, ruleID); err != nil {
		return
	}
	_ = endpointID
}

func quote(s string) string { return "'" + s + "'" }

// Start launches the evaluation loop until ctx is cancelled.
func (e *Engine) Start(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := e.RunOnce(ctx); err != nil {
					log.Printf("detect: %v", err)
				}
			}
		}
	}()
}
