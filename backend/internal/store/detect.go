package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

/* ---------------- rules ---------------- */

type Rule struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Format    string  `json:"format"`
	Enabled   bool    `json:"enabled"`
	Severity  string  `json:"severity"`
	Mitre     string  `json:"mitre"`
	Spec      json.RawMessage `json:"spec"`
	Content   string  `json:"content"`
	Version   int     `json:"version"`
	Hits7d    int     `json:"hits7d"`
	LastHit   *string `json:"lastHit,omitempty"`
	CreatedAt string  `json:"createdAt"`
}

func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, name, format, enabled, severity, mitre, spec, content,
		version, hits_7d, last_hit::text, created_at::text FROM rules ORDER BY name`)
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

func (s *Store) RuleByID(ctx context.Context, id string) (Rule, error) {
	var r Rule
	err := s.Pool.QueryRow(ctx, `SELECT id, name, format, enabled, severity, mitre, spec, content,
		version, hits_7d, last_hit::text, created_at::text FROM rules WHERE id = $1`, id).
		Scan(&r.ID, &r.Name, &r.Format, &r.Enabled, &r.Severity, &r.Mitre, &r.Spec, &r.Content,
			&r.Version, &r.Hits7d, &r.LastHit, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

type RuleInput struct {
	Name     string          `json:"name"`
	Format   string          `json:"format"`
	Severity string          `json:"severity"`
	Mitre    string          `json:"mitre"`
	Spec     json.RawMessage `json:"spec"`
	Content  string          `json:"content"`
	Enabled  *bool           `json:"enabled"`
}

func (s *Store) CreateRule(ctx context.Context, in RuleInput) (Rule, error) {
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
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO rules (name, format, enabled, severity, mitre, spec, content)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		in.Name, in.Format, enabled, in.Severity, in.Mitre, in.Spec, in.Content).Scan(&id)
	if err != nil {
		return Rule{}, err
	}
	return s.RuleByID(ctx, id)
}

func (s *Store) SetRuleEnabled(ctx context.Context, id string, enabled bool) (Rule, error) {
	ct, err := s.Pool.Exec(ctx, `UPDATE rules SET enabled = $2, updated_at = now() WHERE id = $1`, id, enabled)
	if err != nil {
		return Rule{}, err
	}
	if ct.RowsAffected() == 0 {
		return Rule{}, ErrNotFound
	}
	return s.RuleByID(ctx, id)
}

/* ---------------- detections ---------------- */

type Detection struct {
	ID          string  `json:"id"`
	RuleID      *string `json:"ruleId"`
	EndpointID  string  `json:"endpointId"`
	Hostname    string  `json:"hostname"`
	Sev         string  `json:"sev"`
	Confidence  int     `json:"confidence"`
	Status      string  `json:"status"`
	Title       string  `json:"title"`
	Description string  `json:"description"`
	Evidence    json.RawMessage `json:"evidence"`
	Mitre       string  `json:"mitre"`
	Notes       json.RawMessage `json:"notes"`
	TS          string  `json:"ts"`
	UpdatedAt   string  `json:"updatedAt"`
}

func (s *Store) ListDetections(ctx context.Context, status, sev, endpointID string, limit, offset int) ([]Detection, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + cond
	}
	if status != "" {
		add("d.status = $"+fmtInt(len(args)+1), status)
	}
	if sev != "" {
		add("d.sev = $"+fmtInt(len(args)+1), sev)
	}
	if endpointID != "" {
		add("d.endpoint_id = $"+fmtInt(len(args)+1), endpointID)
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM detections d `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit, offset)
	rows, err := s.Pool.Query(ctx, `SELECT d.id, d.rule_id::text, d.endpoint_id, ep.hostname,
		d.sev, d.confidence, d.status, d.title, d.description, d.evidence, d.mitre, d.notes,
		d.ts::text, d.updated_at::text
		FROM detections d JOIN endpoints ep ON ep.id = d.endpoint_id `+where+
		" ORDER BY (CASE d.sev WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END), d.ts DESC"+
		fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args)), args...)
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

func (s *Store) SetDetectionStatus(ctx context.Context, id, status string) (Detection, error) {
	ct, err := s.Pool.Exec(ctx, `UPDATE detections SET status = $2, updated_at = now() WHERE id = $1`, id, status)
	if err != nil {
		return Detection{}, err
	}
	if ct.RowsAffected() == 0 {
		return Detection{}, ErrNotFound
	}
	var d Detection
	err = s.Pool.QueryRow(ctx, `SELECT d.id, d.rule_id::text, d.endpoint_id, ep.hostname,
		d.sev, d.confidence, d.status, d.title, d.description, d.evidence, d.mitre, d.notes,
		d.ts::text, d.updated_at::text
		FROM detections d JOIN endpoints ep ON ep.id = d.endpoint_id WHERE d.id = $1`, id).
		Scan(&d.ID, &d.RuleID, &d.EndpointID, &d.Hostname, &d.Sev, &d.Confidence, &d.Status,
			&d.Title, &d.Description, &d.Evidence, &d.Mitre, &d.Notes, &d.TS, &d.UpdatedAt)
	return d, err
}

// DetectionByID returns one detection with its endpoint hostname.
func (s *Store) DetectionByID(ctx context.Context, id string) (Detection, error) {
	var d Detection
	err := s.Pool.QueryRow(ctx, `SELECT d.id, d.rule_id::text, d.endpoint_id, ep.hostname,
		d.sev, d.confidence, d.status, d.title, d.description, d.evidence, d.mitre, d.notes,
		d.ts::text, d.updated_at::text
		FROM detections d JOIN endpoints ep ON ep.id = d.endpoint_id WHERE d.id = $1`, id).
		Scan(&d.ID, &d.RuleID, &d.EndpointID, &d.Hostname, &d.Sev, &d.Confidence, &d.Status,
			&d.Title, &d.Description, &d.Evidence, &d.Mitre, &d.Notes, &d.TS, &d.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

func (s *Store) AddDetectionNote(ctx context.Context, id, who, text string) (Detection, error) {
	note, _ := json.Marshal(map[string]any{"who": who, "text": text, "ts": timeNowRFC3339()})
	ct, err := s.Pool.Exec(ctx, `UPDATE detections SET notes = notes || $2::jsonb, updated_at = now() WHERE id = $1`, id, note)
	if err != nil {
		return Detection{}, err
	}
	if ct.RowsAffected() == 0 {
		return Detection{}, ErrNotFound
	}
	return s.DetectionByID(ctx, id)
}

var sevRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// EscalateDetection attaches a detection to an open incident for the endpoint,
// creating an incident when none exists. It is idempotent per detection.
func (s *Store) EscalateDetection(ctx context.Context, id, actor string) (Incident, error) {
	d, err := s.DetectionByID(ctx, id)
	if err != nil {
		return Incident{}, err
	}

	var incID string
	err = s.Pool.QueryRow(ctx, `SELECT id FROM incidents WHERE detection_ids ? $1 LIMIT 1`, id).Scan(&incID)
	if err == nil {
		return s.IncidentByID(ctx, incID)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, err
	}

	err = s.Pool.QueryRow(ctx, `SELECT id FROM incidents
		WHERE status IN ('open','investigating') AND endpoint_ids ? $1 LIMIT 1`, d.EndpointID).Scan(&incID)
	if err == nil {
		tl, _ := json.Marshal(map[string]any{
			"ts": timeNowRFC3339(), "who": actor, "kind": "detection",
			"text": "Detection escalated: " + d.Title,
		})
		_, err = s.Pool.Exec(ctx, `UPDATE incidents SET
			detection_ids = detection_ids || $2::jsonb,
			sev = CASE WHEN $3::int > (CASE sev WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END)
				THEN $4 ELSE sev END,
			timeline = timeline || $5::jsonb,
			updated_at = now() WHERE id = $1`,
			incID, `["`+id+`"]`, sevRank[d.Sev], d.Sev, tl)
		if err != nil {
			return Incident{}, err
		}
		return s.IncidentByID(ctx, incID)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, err
	}

	endpoints, _ := json.Marshal([]string{d.EndpointID})
	detections, _ := json.Marshal([]string{id})
	tl, _ := json.Marshal(map[string]any{
		"ts": timeNowRFC3339(), "who": actor, "kind": "status",
		"text": "Incident opened from detection " + id,
	})
	var newID string
	err = s.Pool.QueryRow(ctx, `INSERT INTO incidents
		(title, sev, status, endpoint_ids, detection_ids, summary, timeline)
		VALUES ($1, $2, 'open', $3, $4, $5, jsonb_build_array($6::jsonb)) RETURNING id`,
		"Escalated: "+d.Title, d.Sev, endpoints, detections,
		d.Description, string(tl)).Scan(&newID)
	if err != nil {
		return Incident{}, err
	}
	return s.IncidentByID(ctx, newID)
}

/* ---------------- iocs ---------------- */

type Ioc struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	Verdict    string `json:"verdict"`
	Confidence int    `json:"confidence"`
	Source     string `json:"source"`
	Context    string `json:"context"`
	FirstSeen  string `json:"firstSeen"`
}

func (s *Store) ListIocs(ctx context.Context) ([]Ioc, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, type, value, verdict, confidence, source, context, first_seen::text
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

func (s *Store) CreateIoc(ctx context.Context, i Ioc) (Ioc, error) {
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
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO iocs (type, value, verdict, confidence, source, context)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (value) DO UPDATE SET last_seen = now() RETURNING id`,
		i.Type, i.Value, i.Verdict, i.Confidence, i.Source, i.Context).Scan(&id)
	if err != nil {
		return Ioc{}, err
	}
	return i, nil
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

func fmtInt(n int) string { return strconv.Itoa(n) }
