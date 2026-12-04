package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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

		// Timeline entries use the UI shape ({ts, who, kind, text}) - the
		// drawer renders `text` verbatim; structured fields go in detection_ids
		// / endpoint_ids, not free-text JSON.
		tl, _ := json.Marshal([]map[string]any{{
			"ts":   timeNowRFC3339(),
			"who":  "correlation-engine",
			"kind": "status",
			"text": fmt.Sprintf("Incident opened - %d open detections correlated on this endpoint", g.count),
		}})
		endpoints, _ := json.Marshal([]string{g.endpointID})
		if _, err := s.Pool.Exec(ctx, `INSERT INTO incidents (title, sev, endpoint_ids, detection_ids, summary, timeline)
			VALUES ($1, $2, $3,
				(SELECT jsonb_agg(id) FROM detections WHERE endpoint_id = $4 AND status IN ('new','in_progress')),
				$5, $6::jsonb)`,
			"Multi-signal activity on "+hostFor(ctx, s, g.endpointID), g.sev, endpoints, g.endpointID,
			strconv.Itoa(g.count) + " open detections correlated on this endpoint within the evaluation window",
			string(tl)); err != nil {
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

type GraphNet struct {
	Destination string `json:"destination"`
	Port        string `json:"port"`
	Protocol    string `json:"protocol,omitempty"`
	Source      string `json:"source,omitempty"`
}

type GraphDetection struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Sev    string `json:"sev"`
	Status string `json:"status"`
	TS     string `json:"ts"`
}

type GraphNode struct {
	ID         string           `json:"id"`
	PID        string           `json:"pid"`
	PPID       string           `json:"ppid,omitempty"`
	Image      string           `json:"image"`
	Path       string           `json:"path,omitempty"`
	User       string           `json:"user,omitempty"`
	Cmdline    string           `json:"cmdline,omitempty"`
	Started    string           `json:"started,omitempty"`
	Hash       string           `json:"hash,omitempty"`
	Signed     *bool            `json:"signed,omitempty"`
	Count      int              `json:"count"`
	Risk       string           `json:"risk,omitempty"`
	Net        []GraphNet       `json:"net,omitempty"`
	Detections []GraphDetection `json:"detections,omitempty"`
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
// payloads. Nodes are keyed by PID when the payload has one (snapshot / Sysmon
// / 4688), so each process instance is its own node; older image-only payloads
// fall back to an image key. Network activity and related detections are
// attached so the Process Explorer inspector has the same detail as the mock.
func (s *Store) ProcessGraph(ctx context.Context, endpointID string, limit int) (ProcessGraph, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	// Prefer the most recent full process-table snapshot so the graph reflects
	// the current table instead of accumulating every process the host has ever
	// run. Endpoints with only Sysmon/4688 events fall back to all events.
	var snapTS string
	_ = s.Pool.QueryRow(ctx, `SELECT COALESCE(max(ts)::text, '') FROM events
		WHERE endpoint_id = $1 AND type = 'process_create'
		AND payload->>'source' = 'process_snapshot'
		AND payload->>'snapshot' = 'true'`, endpointID).Scan(&snapTS)

	// The event ts doubles as the node's Started fallback for payloads that
	// carry no start time (4688). COALESCE keeps NULL ts rows scannable.
	q := `SELECT payload, COALESCE(to_char(ts AT TIME ZONE 'UTC',
		'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), '')
		FROM events WHERE endpoint_id = $1 AND type = 'process_create'`
	args := []any{endpointID, limit}
	if snapTS != "" {
		q += ` AND ts >= $3`
		args = append(args, snapTS)
	}
	q += ` ORDER BY ts DESC LIMIT $2`
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return ProcessGraph{}, err
	}
	defer rows.Close()

	payloads := make([]map[string]any, 0, limit)
	startedAt := make([]string, 0, limit) // event ts per payload, parallel slice
	for rows.Next() {
		var payload []byte
		var started string
		if err := rows.Scan(&payload, &started); err != nil {
			return ProcessGraph{}, err
		}
		var p map[string]any
		if err := json.Unmarshal(payload, &p); err != nil {
			continue
		}
		payloads = append(payloads, p)
		startedAt = append(startedAt, started)
	}
	if err := rows.Err(); err != nil {
		return ProcessGraph{}, err
	}

	// First pass: count executions and keep the newest payload per node (the
	// query is DESC, so the first occurrence wins).
	counts := map[string]int{}
	meta := map[string]map[string]any{}
	startedMeta := map[string]string{} // Started fallback, parallel to meta
	order := make([]string, 0, len(payloads))
	for i, p := range payloads {
		key := procKey(p)
		if key == "" {
			continue
		}
		counts[key]++
		if _, ok := meta[key]; !ok {
			meta[key] = p
			startedMeta[key] = startedAt[i]
			order = append(order, key)
		}
	}

	nodes := map[string]*GraphNode{}
	for _, key := range order {
		n := buildGraphNode(key, meta[key], startedMeta[key])
		n.Count = counts[key]
		nodes[key] = n
	}

	// Second pass: parent/child edges. A parent that is not in the window is
	// materialised as a placeholder so the tree still shows ancestry.
	edges := map[string]bool{}
	var g ProcessGraph
	for _, p := range payloads {
		key := procKey(p)
		if key == "" {
			continue
		}
		child, ok := nodes[key]
		if !ok {
			continue
		}
		pkey := parentKey(p)
		if pkey == "" || pkey == key {
			continue
		}
		if _, ok := nodes[pkey]; !ok {
			nodes[pkey] = placeholderGraphNode(pkey, p)
			order = append(order, pkey)
		}
		if child.PPID == "" {
			child.PPID = trimPIDKey(pkey)
		}
		ek := pkey + "->" + key
		if !edges[ek] {
			edges[ek] = true
			g.Edges = append(g.Edges, GraphEdge{From: pkey, To: key})
		}
	}

	// Name the imageless placeholder parents from history: short-lived
	// creators (git hooks, installers, shells) often exit before the next
	// full snapshot, leaving a PID-only stub in the window. Older events
	// frequently still know them - best effort, boot-time ancestors that no
	// event ever captured stay PID-only (Sysmon closes that gap).
	s.fillPlaceholderNames(ctx, endpointID, nodes)

	s.attachNetwork(ctx, endpointID, nodes)
	s.attachDetections(ctx, endpointID, nodes)

	for _, key := range order {
		if n, ok := nodes[key]; ok {
			g.Nodes = append(g.Nodes, *n)
		}
	}
	return g, nil
}

func procKey(p map[string]any) string {
	// Child PID. Field precedence matters: the agent snapshot uses "Pid",
	// Sysmon EID 1 uses "ProcessId" (decimal), while 4688 identifies the new
	// process as "NewProcessId" - its "ProcessId" is the CREATING process.
	if pid := numStr(p, "Pid", "NewProcessId", "ProcessId", "PID", "pid"); pid != "" && pid != "0" {
		return "pid:" + pid
	}
	if img := str(p, "Image", "New_Process_Name", "NewProcessName", "image"); img != "" {
		return "img:" + strings.ToLower(img)
	}
	return ""
}

func parentKey(p map[string]any) string {
	// Parent PID: agent snapshot "ParentPid", Sysmon "ParentProcessId", and
	// 4688 "ProcessId" (the creator's PID - matched last on purpose).
	if ppid := numStr(p, "ParentPid", "ParentProcessId", "PPID", "ppid", "ProcessId"); ppid != "" && ppid != "0" {
		return "pid:" + ppid
	}
	// Parent image: Sysmon/agent "ParentImage", Windows 11 4688
	// "ParentProcessName", legacy ECS "Creator_Process_Name", classic 4688
	// "ProcessName" - all identify the creating process.
	if parent := str(p, "ParentImage", "ParentProcessName", "Creator_Process_Name", "ProcessName", "parent"); parent != "" {
		return "img:" + strings.ToLower(parent)
	}
	return ""
}

func trimPIDKey(key string) string {
	return strings.TrimPrefix(key, "pid:")
}

func buildGraphNode(key string, p map[string]any, startedFallback string) *GraphNode {
	img := str(p, "Image", "New_Process_Name", "NewProcessName", "image")
	user := str(p, "User", "Subject_User_Name", "SubjectUserName", "user")
	// 4688 splits the account across SubjectDomainName + SubjectUserName;
	// compose DOMAIN\user to match the agent snapshot's format.
	if dom := str(p, "SubjectDomainName"); dom != "" && user != "" && !strings.Contains(user, `\`) {
		user = dom + `\` + user
	}
	started := str(p, "Started", "UtcTime", "started")
	if started == "" {
		started = startedFallback // 4688 payloads carry no start time; use the event ts
	}
	n := &GraphNode{
		ID:      key,
		PID:     numStr(p, "Pid", "NewProcessId", "ProcessId", "PID", "pid"),
		Image:   baseName(img),
		Path:    img,
		User:    user,
		Cmdline: str(p, "CommandLine", "Process_Command_Line", "cmdline"),
		Started: started,
		Hash:    str(p, "Hash", "SHA256", "hash"),
	}
	if v, ok := p["Signed"]; ok {
		if b, ok := v.(bool); ok {
			n.Signed = &b
		}
	}
	n.Risk = riskFor(n)
	return n
}

func placeholderGraphNode(key string, p map[string]any) *GraphNode {
	// The creating process's image arrives under different names per source:
	// Sysmon/agent "ParentImage", Windows 11 4688 "ParentProcessName",
	// classic 4688 "ProcessName", legacy ECS "Creator_Process_Name".
	img := str(p, "ParentImage", "ParentProcessName", "Creator_Process_Name", "ProcessName", "parent")
	return &GraphNode{
		ID:    key,
		PID:   trimPIDKey(key),
		Image: baseName(img),
		Path:  img,
		Count: 0,
	}
}

// fillPlaceholderNames resolves imageless pid-keyed nodes (usually exited
// parents materialised from a child's edge) against process_create history
// outside the graph window. Each missing PID gets three correlated index
// seeks (own name via Pid, creator name via NewProcessId / ProcessId) and the
// newest candidate wins; payloads are then interpreted with the same helpers
// the graph builder uses.
func (s *Store) fillPlaceholderNames(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
	missing := map[string]bool{} // decimal PID -> present
	for key, n := range nodes {
		if n.Image != "" || n.Path != "" || !strings.HasPrefix(key, "pid:") {
			continue
		}
		if pid := trimPIDKey(key); pid != "" && pid != "0" {
			missing[pid] = true
		}
	}
	if len(missing) == 0 {
		return
	}
	dec := make([]string, 0, len(missing))
	hexv := make([]string, 0, len(missing))
	for pid := range missing {
		dec = append(dec, pid)
		if v, err := strconv.ParseUint(pid, 10, 32); err == nil {
			hexv = append(hexv, "0x"+strconv.FormatUint(v, 16)) // lower() makes case irrelevant
		} else {
			hexv = append(hexv, "") // keep the unnest pairing aligned
		}
	}

	// Three bounded arms (one per PID field) instead of one OR: each arm is an
	// ordered index-only scan over its covering expression index that stops at
	// its own LIMIT. The OR form materialised every matching row into a bitmap
	// before the LIMIT applied - one busy creator PID in the placeholder set
	// meant thousands of random heap reads and a multi-second graph request.
	// One correlated index seek per (PID, field) instead of a set-membership
	// scan: a placeholder PID that names a hot creator (e.g. the service
	// host) matches tens of thousands of child events, so ANY()-form scans
	// read every one of them to extract a single name. Each arm below walks
	// its expression index straight to the newest match for exactly one PID -
	// O(1) per seek, no bitmap, no sort over the matches.
	rows, err := s.Pool.Query(ctx, `SELECT w.pid, s.ts, s.payload
		FROM (SELECT unnest($2::text[]) AS pid, unnest($3::text[]) AS hex) w
		CROSS JOIN LATERAL (
			(SELECT to_char(e.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS ts, e.payload
			   FROM events e
			   WHERE e.endpoint_id = $1 AND e.type = 'process_create' AND e.payload->>'Pid' = w.pid
			   ORDER BY e.ts DESC LIMIT 1)
			UNION ALL
			(SELECT to_char(e.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), e.payload
			   FROM events e
			   WHERE e.endpoint_id = $1 AND e.type = 'process_create' AND lower(e.payload->>'NewProcessId') = w.hex
			   ORDER BY e.ts DESC LIMIT 1)
			UNION ALL
			(SELECT to_char(e.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), e.payload
			   FROM events e
			   WHERE e.endpoint_id = $1 AND e.type = 'process_create' AND lower(e.payload->>'ProcessId') = w.hex
			   ORDER BY e.ts DESC LIMIT 1)
		) s`, endpointID, dec, hexv)
	if err != nil {
		return // enrichment is best effort - the graph stays as-is
	}
	defer rows.Close()

	type cand struct {
		ts  string // fixed-width UTC format, sorts chronologically
		raw []byte
	}
	cands := make([]cand, 0, len(missing))
	for rows.Next() {
		var pid, ts string
		var raw []byte
		if err := rows.Scan(&pid, &ts, &raw); err != nil {
			return
		}
		if ts == "" || raw == nil {
			continue
		}
		cands = append(cands, cand{ts: ts, raw: raw})
	}
	if rows.Err() != nil {
		return
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].ts > cands[j].ts })

	payloads := make([]map[string]any, 0, len(cands))
	for _, c := range cands {
		var p map[string]any
		if err := json.Unmarshal(c.raw, &p); err != nil {
			continue
		}
		payloads = append(payloads, p)
	}
	applyPlaceholderNames(nodes, payloads)
}

// applyPlaceholderNames builds newest-first pid->image and creator-pid->image
// maps from the given payloads and fills every imageless pid-keyed node.
func applyPlaceholderNames(nodes map[string]*GraphNode, payloads []map[string]any) {
	ownName := map[string]string{}     // own pid -> image (newest wins)
	creatorName := map[string]string{} // creator pid -> image (newest wins)
	for _, p := range payloads {       // newest first: first hit wins
		if img := str(p, "Image", "New_Process_Name", "NewProcessName", "image"); img != "" {
			if pid := numStr(p, "Pid", "NewProcessId", "ProcessId", "PID", "pid"); pid != "" && pid != "0" {
				if _, ok := ownName[pid]; !ok {
					ownName[pid] = img
				}
			}
		}
		if img := str(p, "ParentImage", "ParentProcessName", "Creator_Process_Name", "ProcessName", "parent"); img != "" {
			if ppid := numStr(p, "ParentPid", "ParentProcessId", "PPID", "ppid", "ProcessId"); ppid != "" && ppid != "0" {
				if _, ok := creatorName[ppid]; !ok {
					creatorName[ppid] = img
				}
			}
		}
	}
	for key, n := range nodes {
		if n.Image != "" || n.Path != "" || !strings.HasPrefix(key, "pid:") {
			continue
		}
		pid := n.PID
		if pid == "" {
			pid = trimPIDKey(key)
		}
		img := ownName[pid]
		if img == "" {
			img = creatorName[pid]
		}
		if img == "" {
			continue // genuinely unobserved (e.g. boot-time ancestry)
		}
		n.Image = baseName(img)
		n.Path = img
		n.Risk = riskFor(n)
	}
}

func riskFor(n *GraphNode) string {
	if n.Signed != nil && !*n.Signed {
		return "high" // unsigned / untrusted image
	}
	if suspicious[strings.ToLower(n.Image)] {
		return "high" // script / shell interpreter on the watchlist
	}
	return ""
}

// attachNetwork folds recent net_connect events onto the owning PID's node.
// Connections are de-duplicated per node and capped so the inspector stays
// readable.
func (s *Store) attachNetwork(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
	rows, err := s.Pool.Query(ctx, `SELECT payload FROM events
		WHERE endpoint_id = $1 AND type = 'net_connect' ORDER BY ts DESC LIMIT 2000`, endpointID)
	if err != nil {
		return
	}
	defer rows.Close()

	seen := map[string]map[string]bool{}
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return
		}
		var p map[string]any
		if err := json.Unmarshal(payload, &p); err != nil {
			continue
		}
		pid := numStr(p, "Pid", "ProcessId", "pid")
		if pid == "" {
			continue
		}
		n, ok := nodes["pid:"+pid]
		if !ok || len(n.Net) >= 8 {
			continue
		}
		dest := str(p, "DestinationIp", "DestinationAddress", "dest")
		port := numStr(p, "DestinationPort", "destPort")
		if dest == "" || port == "" {
			continue
		}
		if seen[pid] == nil {
			seen[pid] = map[string]bool{}
		}
		key := dest + ":" + port
		if seen[pid][key] {
			continue
		}
		seen[pid][key] = true
		n.Net = append(n.Net, GraphNet{
			Destination: dest,
			Port:        port,
			Protocol:    str(p, "Protocol"),
			Source:      str(p, "SourceIp", "SourceAddress"),
		})
	}
}

// attachDetections links endpoint detections to process nodes whose image name
// or path appears in the detection evidence. This mirrors the mock's
// "related detections" panel without a dedicated join table.
func (s *Store) attachDetections(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
	rows, err := s.Pool.Query(ctx, `SELECT id, sev, status, title, evidence, ts::text
		FROM detections WHERE endpoint_id = $1 AND status <> 'false_positive'
		ORDER BY ts DESC LIMIT 200`, endpointID)
	if err != nil {
		return
	}
	defer rows.Close()

	type det struct {
		id, sev, status, title, ts string
		pids                       map[string]bool
		images                     []string
		text                       string
	}
	var list []det
	for rows.Next() {
		var d det
		var raw []byte
		if err := rows.Scan(&d.id, &d.sev, &d.status, &d.title, &raw, &d.ts); err != nil {
			return
		}
		d.text = strings.ToLower(string(raw))
		var evs []map[string]any
		if json.Unmarshal(raw, &evs) == nil {
			d.pids = map[string]bool{}
			for _, e := range evs {
				if pid := numStr(e, "Pid", "NewProcessId", "ProcessId", "pid"); pid != "" {
					d.pids[pid] = true
				}
				for _, k := range []string{"Image", "ParentImage", "New_Process_Name", "NewProcessName", "ParentProcessName", "ProcessName", "Creator_Process_Name"} {
					if img := str(e, k); img != "" {
						d.images = append(d.images, strings.ToLower(img))
					}
				}
			}
		}
		list = append(list, d)
	}
	if len(list) == 0 {
		return
	}
	for _, n := range nodes {
		if n.Image == "" && n.Path == "" {
			continue
		}
		base := strings.ToLower(n.Image)
		path := strings.ToLower(n.Path)
		for _, d := range list {
			if len(n.Detections) >= 5 {
				break
			}
			matched := false
			// A PID in the evidence identifies the exact process instance.
			if len(d.pids) > 0 && n.PID != "" {
				matched = d.pids[n.PID]
			} else {
				for _, img := range d.images {
					if base != "" && strings.Contains(img, base) {
						matched = true
						break
					}
					if path != "" && strings.Contains(img, path) {
						matched = true
						break
					}
				}
				if !matched && path != "" && strings.Contains(d.text, path) {
					matched = true
				}
			}
			if matched {
				n.Detections = append(n.Detections, GraphDetection{
					ID: d.id, Title: d.title, Sev: d.sev, Status: d.status, TS: d.ts,
				})
			}
		}
	}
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

// numStr renders a JSON number or numeric string as a plain decimal string.
// Payload PIDs arrive as float64 after unmarshalling into map[string]any.
// Windows Event Log PIDs are hex strings ("0x55f8"), so they are normalised
// to decimal here - otherwise 4688/Sysmon keys would never match the decimal
// PIDs in the agent's snapshot payloads.
func numStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case string:
			if x != "" {
				return decStr(x)
			}
		case float64:
			return strconv.FormatUint(uint64(x), 10)
		case json.Number:
			return x.String()
		case int:
			return strconv.Itoa(x)
		case int64:
			return strconv.FormatInt(x, 10)
		}
	}
	return ""
}

// decStr converts "0x..."-style hex values (Windows Event Log PIDs and logon
// ids) to plain decimal; anything else passes through unchanged.
func decStr(s string) string {
	if len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X") {
		if v, err := strconv.ParseUint(s[2:], 16, 64); err == nil {
			return strconv.FormatUint(v, 10)
		}
	}
	return s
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
