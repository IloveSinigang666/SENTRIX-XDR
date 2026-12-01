package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func timeNow() time.Time { return time.Now().UTC() }

// LookupIoc returns verdict/confidence/context for an exact IOC value match.
func (s *Store) LookupIoc(ctx context.Context, value string) (verdict string, confidence int, context string, ok bool) {
	err := s.Pool.QueryRow(ctx, `SELECT verdict, confidence, COALESCE(context,'') FROM iocs WHERE value = $1`, value).
		Scan(&verdict, &confidence, &context)
	if err != nil {
		return "", 0, "", false
	}
	return verdict, confidence, context, true
}

// FirstEndpointID returns any endpoint id (bench helper).
func (s *Store) FirstEndpointID(ctx context.Context) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `SELECT id FROM endpoints ORDER BY hostname LIMIT 1`).Scan(&id)
	if err != nil {
		return "", ErrNotFound
	}
	return id, nil
}

/* ---------------- incidents ---------------- */

type Incident struct {
	ID           string          `json:"id"`
	Title        string          `json:"title"`
	Sev          string          `json:"sev"`
	Status       string          `json:"status"`
	EndpointIDs  json.RawMessage `json:"endpointIds"`
	DetectionIDs json.RawMessage `json:"detectionIds"`
	Summary      string          `json:"summary"`
	Timeline     json.RawMessage `json:"timeline"`
	Notes        json.RawMessage `json:"notes"`
	OpenedAt     string          `json:"openedAt"`
	UpdatedAt    string          `json:"updatedAt"`
}

func (s *Store) ListIncidents(ctx context.Context, status string, limit, offset int) ([]Incident, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += " AND status = $1"
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM incidents `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	args = append(args, limit, offset)
	rows, err := s.Pool.Query(ctx, `SELECT id, title, sev, status, endpoint_ids, detection_ids,
		summary, timeline, notes, opened_at::text, updated_at::text FROM incidents `+where+
		` ORDER BY (CASE sev WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END), opened_at DESC`+
		` LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		var i Incident
		if err := rows.Scan(&i.ID, &i.Title, &i.Sev, &i.Status, &i.EndpointIDs, &i.DetectionIDs,
			&i.Summary, &i.Timeline, &i.Notes, &i.OpenedAt, &i.UpdatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, i)
	}
	return out, total, rows.Err()
}

func (s *Store) IncidentByID(ctx context.Context, id string) (Incident, error) {
	var i Incident
	err := s.Pool.QueryRow(ctx, `SELECT id, title, sev, status, endpoint_ids, detection_ids,
		summary, timeline, notes, opened_at::text, updated_at::text FROM incidents WHERE id = $1`, id).
		Scan(&i.ID, &i.Title, &i.Sev, &i.Status, &i.EndpointIDs, &i.DetectionIDs,
			&i.Summary, &i.Timeline, &i.Notes, &i.OpenedAt, &i.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

func (s *Store) SetIncidentStatus(ctx context.Context, id, status string) error {
	ct, err := s.Pool.Exec(ctx, `UPDATE incidents SET status = $2, updated_at = now() WHERE id = $1`, id, status)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) AddIncidentNote(ctx context.Context, id, who, text string) error {
	note, _ := json.Marshal(map[string]any{"who": who, "text": text, "ts": timeNowRFC3339()})
	_, err := s.Pool.Exec(ctx, `UPDATE incidents SET notes = notes || $2::jsonb, updated_at = now() WHERE id = $1`, id, note)
	return err
}

// CorrelateDetections groups open detections per endpoint into incidents.
// An incident opens when an endpoint has >= 2 open detections; later open
// detections on that endpoint join the existing incident. Returns the count
// of incidents created and updated.
func (s *Store) CorrelateDetections(ctx context.Context) (created, joined int, err error) {
	rows, err := s.Pool.Query(ctx, `SELECT endpoint_id,
		json_agg(id ORDER BY ts) AS det_ids,
		count(*),
		CASE
			WHEN bool_or(sev = 'critical') THEN 'critical'
			WHEN bool_or(sev = 'high') THEN 'high'
			WHEN bool_or(sev = 'medium') THEN 'medium'
			ELSE 'low'
		END AS sev
		FROM detections
		WHERE status IN ('new','in_progress')
		GROUP BY endpoint_id HAVING count(*) >= 2`)
	if err != nil {
		return 0, 0, err
	}
	type grp struct {
		endpointID string
		detIDs     []byte
		count      int
		sev        string
	}
	var groups []grp
	for rows.Next() {
		var g grp
		if err := rows.Scan(&g.endpointID, &g.detIDs, &g.count, &g.sev); err != nil {
			rows.Close()
			return 0, 0, err
		}
		groups = append(groups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}

	for _, g := range groups {
		// existing OPEN incident for this endpoint?
		var incID string
		err := s.Pool.QueryRow(ctx, `SELECT id FROM incidents
			WHERE status IN ('open','investigating') AND endpoint_ids ? $1 LIMIT 1`, g.endpointID).Scan(&incID)
		if err == nil {
			// join: refresh detection_ids from the current open set
			_, err = s.Pool.Exec(ctx, `UPDATE incidents SET
				detection_ids = (
					SELECT COALESCE(jsonb_agg(DISTINCT id), '[]'::jsonb) FROM (
						SELECT id::text AS id FROM detections WHERE endpoint_id = $1 AND status IN ('new','in_progress')
						UNION
						SELECT jsonb_array_elements_text(detection_ids) AS id FROM incidents WHERE id = $2
					) u
				),
				updated_at = now()
				WHERE id = $2`, g.endpointID, incID)
			if err != nil {
				return created, joined, err
			}
			joined++
			continue
		}
		if err != pgx.ErrNoRows {
			return created, joined, err
		}

		summary, _ := json.Marshal(map[string]any{
			"event":    "incident_opened",
			"by":       "correlation-engine",
			"kind":     "status",
			"ts":       timeNowRFC3339(),
			"endpoint": g.endpointID,
		})
		endpoints, _ := json.Marshal([]string{g.endpointID})
		if _, err := s.Pool.Exec(ctx, `INSERT INTO incidents (title, sev, endpoint_ids, detection_ids, summary, timeline)
			VALUES ($1, $2, $3,
				(SELECT jsonb_agg(id) FROM detections WHERE endpoint_id = $4 AND status IN ('new','in_progress')),
				$5, jsonb_build_array($6::jsonb))`,
			"Multi-signal activity on "+hostFor(ctx, s, g.endpointID), g.sev, endpoints, g.endpointID,
			strconv.Itoa(g.count) + " open detections correlated on this endpoint within the evaluation window",
			string(summary)); err != nil {
			return created, joined, err
		}
		created++
	}
	return created, joined, nil
}

func hostFor(ctx context.Context, s *Store, endpointID string) string {
	var host string
	_ = s.Pool.QueryRow(ctx, `SELECT hostname FROM endpoints WHERE id = $1`, endpointID).Scan(&host)
	if host == "" {
		host = endpointID
	}
	return host
}

func timeNowRFC3339() string {
	return nowRFC3339()
}

/* ---------------- reports ---------------- */

type Report struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Status    string `json:"status"`
	Body      string `json:"body,omitempty"` // list endpoint doesn't scan it; single fetch does
	CreatedBy string `json:"createdBy"`
	CreatedAt string `json:"createdAt"`
}

func (s *Store) ListReports(ctx context.Context) ([]Report, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, name, type, status, created_by, created_at::text
		FROM reports ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Report{}
	for rows.Next() {
		var r Report
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &r.Status, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateReport(ctx context.Context, r Report) (Report, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO reports (name, type, status, body, created_by)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		r.Name, r.Type, r.Status, r.Body, r.CreatedBy).Scan(&id)
	if err != nil {
		return Report{}, err
	}
	return s.ReportByID(ctx, id)
}

func (s *Store) ReportByID(ctx context.Context, id string) (Report, error) {
	var r Report
	err := s.Pool.QueryRow(ctx, `SELECT id, name, type, status, body, created_by, created_at::text
		FROM reports WHERE id = $1`, id).
		Scan(&r.ID, &r.Name, &r.Type, &r.Status, &r.Body, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

/* ---------------- process graph ---------------- */

type GraphNode struct {
	PID     string `json:"pid"`
	Image   string `json:"image"`
	User    string `json:"user,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Count   int    `json:"count"`
	Risk    string `json:"risk,omitempty"`
}

type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type ProcessGraph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// ProcessGraph builds a parent/child process tree from process_create event
// payloads (Image / ParentImage keys; falls back to PID linkage).
func (s *Store) ProcessGraph(ctx context.Context, endpointID string, limit int) (ProcessGraph, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `SELECT payload FROM events
		WHERE endpoint_id = $1 AND type = 'process_create' ORDER BY ts DESC LIMIT $2`, endpointID, limit)
	if err != nil {
		return ProcessGraph{}, err
	}
	defer rows.Close()

	nodes := map[string]*GraphNode{}
	edges := map[string]bool{}
	var g ProcessGraph

	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return g, err
		}
		var p map[string]any
		if err := json.Unmarshal(payload, &p); err != nil {
			continue
		}
		img := str(p, "Image", "New_Process_Name", "image")
		parent := str(p, "ParentImage", "Creator_Process_Name", "parent")
		if img == "" {
			continue
		}
		if n, ok := nodes[img]; ok {
			n.Count++
		} else {
			nodes[img] = &GraphNode{PID: img, Image: baseName(img), User: str(p, "User", "Subject_User_Name"), Cmdline: str(p, "CommandLine", "Process_Command_Line"), Count: 1}
			if parent != "" {
				if _, risky := suspicious[strings.ToLower(baseName(img))]; risky {
					nodes[img].Risk = "high"
				}
			}
		}
		if parent != "" {
			if _, ok := nodes[parent]; !ok {
				nodes[parent] = &GraphNode{PID: parent, Image: baseName(parent), Count: 0}
			}
			key := parent + "->" + img
			if !edges[key] {
				edges[key] = true
				g.Edges = append(g.Edges, GraphEdge{From: parent, To: img})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return g, err
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, *n)
	}
	return g, nil
}

var suspicious = map[string]bool{
	"powershell.exe": true, "wscript.exe": true, "cscript.exe": true, "cmd.exe": true,
	"mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true,
	"bitsadmin.exe": true, "schtasks.exe": true, "vssadmin.exe": true, "bcdedit.exe": true,
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

func nowRFC3339() string {
	return timeNow().Format("2006-01-02T15:04:05Z07:00")
}
