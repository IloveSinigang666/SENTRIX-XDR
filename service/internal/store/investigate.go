package store

// Incidents, reports and the process graph - SQLite port of
// server/internal/store/investigate.go. The Postgres LATERAL/unnest
// placeholder-name lookups become correlated LIMIT-1 seeks per (PID, field),
// served by the expression indexes in the schema.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

/* ---------------- incidents ---------------- */

const incCols = `id, title, sev, status, CAST(endpoint_ids AS BLOB), CAST(detection_ids AS BLOB),
	summary, CAST(timeline AS BLOB), CAST(notes AS BLOB), opened_at, updated_at`

func (s *DB) ListIncidents(ctx context.Context, status string, limit, offset int) ([]Incident, int, error) {
	where := "WHERE TRUE"
	args := []any{}
	if status != "" {
		args = append(args, status)
		where += " AND status = ?"
	}
	var total int
	if err := s.sql.QueryRowContext(ctx, `SELECT count(*) FROM incidents `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.sql.QueryContext(ctx, `SELECT `+incCols+` FROM incidents `+where+
		` ORDER BY (CASE sev WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END), opened_at DESC
		 LIMIT ? OFFSET ?`, pageArgs...)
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

func (s *DB) IncidentByID(ctx context.Context, id string) (Incident, error) {
	var i Incident
	err := s.sql.QueryRowContext(ctx, `SELECT `+incCols+` FROM incidents WHERE id = ?`, id).
		Scan(&i.ID, &i.Title, &i.Sev, &i.Status, &i.EndpointIDs, &i.DetectionIDs,
			&i.Summary, &i.Timeline, &i.Notes, &i.OpenedAt, &i.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

func (s *DB) SetIncidentStatus(ctx context.Context, id, status string) error {
	ct, err := s.sql.ExecContext(ctx,
		`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?`, status, Now(), id)
	if err != nil {
		return err
	}
	if n, _ := ct.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *DB) AddIncidentNote(ctx context.Context, id, who, text string) error {
	note, _ := json.Marshal(map[string]any{"who": who, "text": text, "ts": nowRFC3339()})
	if err := s.appendJSON(ctx, "incidents", "notes", id, note); err != nil {
		return err
	}
	_, err := s.sql.ExecContext(ctx, `UPDATE incidents SET updated_at = ? WHERE id = ?`, Now(), id)
	return err
}

// CorrelateDetections groups open detections per endpoint into incidents.
// An incident opens when an endpoint has >= 2 open detections; later open
// detections on that endpoint join the existing incident. Returns the count
// of incidents created and updated.
func (s *DB) CorrelateDetections(ctx context.Context) (created, joined int, err error) {
	type row struct {
		endpointID string
		detID      string
		ts         string
		sev        string
	}
	rows, err := s.sql.QueryContext(ctx, `SELECT endpoint_id, id, ts, sev FROM detections
		WHERE status IN ('new','in_progress') ORDER BY endpoint_id, ts`)
	if err != nil {
		return 0, 0, err
	}
	groups := map[string][]row{}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.endpointID, &r.detID, &r.ts, &r.sev); err != nil {
			rows.Close()
			return 0, 0, err
		}
		groups[r.endpointID] = append(groups[r.endpointID], r)
	}
	rows.Close()

	for endpointID, items := range groups {
		if len(items) < 2 {
			continue
		}
		sev := "low"
		for _, it := range items {
			if sevRank[it.sev] > sevRank[sev] {
				sev = it.sev
			}
		}

		var incID string
		err := s.sql.QueryRowContext(ctx, `SELECT id FROM incidents
			WHERE status IN ('open','investigating')
			  AND EXISTS (SELECT 1 FROM json_each(endpoint_ids) WHERE json_each.value = ?)
			LIMIT 1`, endpointID).Scan(&incID)
		if err == nil {
			// join: refresh detection_ids from the current open set
			inc, err := s.IncidentByID(ctx, incID)
			if err != nil {
				return created, joined, err
			}
			var detIDs []string
			_ = json.Unmarshal(inc.DetectionIDs, &detIDs)
			seen := map[string]bool{}
			for _, id := range detIDs {
				seen[id] = true
			}
			changed := false
			for _, it := range items {
				if !seen[it.detID] {
					detIDs = append(detIDs, it.detID)
					seen[it.detID] = true
					changed = true
				}
			}
			if !changed {
				joined++ // already a member; nothing to write
				continue
			}
			merged, _ := json.Marshal(detIDs)
			if _, err := s.sql.ExecContext(ctx,
				`UPDATE incidents SET detection_ids = ?, updated_at = ? WHERE id = ?`,
				string(merged), Now(), incID); err != nil {
				return created, joined, err
			}
			joined++
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return created, joined, err
		}

		detIDs := make([]string, 0, len(items))
		for _, it := range items {
			detIDs = append(detIDs, it.detID)
		}
		detsJSON, _ := json.Marshal(detIDs)
		epsJSON, _ := json.Marshal([]string{endpointID})
		// summary is human text (the drawer renders it verbatim); structured
		// context lives in the timeline entries, shaped for the UI.
		summary := fmt.Sprintf("%d open detections correlated on this endpoint within the evaluation window", len(items))
		tl, _ := json.Marshal([]map[string]any{{
			"ts":   nowRFC3339(),
			"who":  "correlation-engine",
			"kind": "status",
			"text": fmt.Sprintf("Incident opened - %d open detections correlated on this endpoint", len(items)),
		}})
		_, err = s.sql.ExecContext(ctx, `INSERT INTO incidents
			(id, title, sev, status, endpoint_ids, detection_ids, summary, timeline, opened_at, updated_at)
			VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), "Multi-signal activity on "+s.hostFor(ctx, endpointID), sev,
			string(epsJSON), string(detsJSON), summary, string(tl), Now(), Now())
		if err != nil {
			return created, joined, err
		}
		created++
	}
	return created, joined, nil
}

func (s *DB) hostFor(ctx context.Context, endpointID string) string {
	var host string
	_ = s.sql.QueryRowContext(ctx, `SELECT hostname FROM endpoints WHERE id = ?`, endpointID).Scan(&host)
	if host == "" {
		host = endpointID
	}
	return host
}

/* ---------------- reports ---------------- */

func (s *DB) ListReports(ctx context.Context) ([]Report, error) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, name, type, status, created_by, created_at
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

func (s *DB) CreateReport(ctx context.Context, r Report) (Report, error) {
	id := uuid.NewString()
	_, err := s.sql.ExecContext(ctx, `INSERT INTO reports (id, name, type, status, body, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, r.Name, r.Type, r.Status, r.Body, r.CreatedBy, Now())
	if err != nil {
		return Report{}, err
	}
	return s.ReportByID(ctx, id)
}

func (s *DB) ReportByID(ctx context.Context, id string) (Report, error) {
	var r Report
	err := s.sql.QueryRowContext(ctx, `SELECT id, name, type, status, body, created_by, created_at
		FROM reports WHERE id = ?`, id).
		Scan(&r.ID, &r.Name, &r.Type, &r.Status, &r.Body, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

/* ---------------- process graph ---------------- */

// ProcessGraph builds a parent/child process tree from process_create event
// payloads. Nodes are keyed by PID when the payload has one (snapshot / Sysmon
// / 4688), so each process instance is its own node; older image-only payloads
// fall back to an image key. Network activity and related detections are
// attached so the Process Explorer inspector has the same detail as the mock.
func (s *DB) ProcessGraph(ctx context.Context, endpointID string, limit int) (ProcessGraph, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	// Prefer the most recent full process-table snapshot so the graph reflects
	// the current table instead of accumulating every process the host has ever
	// run. Endpoints with only Sysmon/4688 events fall back to all events.
	var snapTS sql.NullString
	_ = s.sql.QueryRowContext(ctx, `SELECT max(ts) FROM events
		WHERE endpoint_id = ? AND type = 'process_create'
		AND json_extract(payload, '$.source') = 'process_snapshot'
		AND json_extract(payload, '$.snapshot') = 'true'`, endpointID).Scan(&snapTS)

	q := `SELECT payload, ts FROM events WHERE endpoint_id = ? AND type = 'process_create'`
	args := []any{endpointID, limit}
	if snapTS.Valid && snapTS.String != "" {
		q += ` AND ts >= ?`
		args = append(args, snapTS.String)
	}
	q += ` ORDER BY ts DESC LIMIT ?`
	rows, err := s.sql.QueryContext(ctx, q, args...)
	if err != nil {
		return ProcessGraph{}, err
	}
	payloads := make([]map[string]any, 0, limit)
	startedAt := make([]string, 0, limit) // event ts per payload, parallel slice
	for rows.Next() {
		var payload, started string
		if err := rows.Scan(&payload, &started); err != nil {
			rows.Close()
			return ProcessGraph{}, err
		}
		var p map[string]any
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			continue
		}
		payloads = append(payloads, p)
		startedAt = append(startedAt, started)
	}
	rows.Close()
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
	// full snapshot, leaving a PID-only stub in the window.
	s.fillPlaceholderNames(ctx, endpointID, nodes)

	s.attachNetwork(ctx, endpointID, nodes)
	s.attachDetections(ctx, endpointID, nodes)

	for _, key := range order {
		if n, ok := nodes[key]; ok {
			g.Nodes = append(g.Nodes, *n)
		}
	}
	if g.Nodes == nil {
		g.Nodes = []GraphNode{}
	}
	if g.Edges == nil {
		g.Edges = []GraphEdge{}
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
// outside the graph window. Each missing PID gets up to three correlated
// LIMIT-1 seeks (own name via Pid, creator name via NewProcessId / ProcessId)
// and the newest candidate wins.
func (s *DB) fillPlaceholderNames(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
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

	type cand struct {
		ts  string // fixed-width UTC format, sorts chronologically
		raw string
	}
	cands := make([]cand, 0, len(missing))
	seek := func(field, value string) {
		var ts, raw string
		if err := s.sql.QueryRowContext(ctx, `SELECT ts, payload FROM events
			WHERE endpoint_id = ? AND type = 'process_create' AND json_extract(payload, '$.`+field+`') = ?
			ORDER BY ts DESC LIMIT 1`, endpointID, value).Scan(&ts, &raw); err != nil {
			return
		}
		cands = append(cands, cand{ts: ts, raw: raw})
	}
	for pid := range missing {
		seek("Pid", pid)
		if v, err := strconv.ParseUint(pid, 10, 32); err == nil {
			hexv := "0x" + strconv.FormatUint(v, 16) // lower() makes case irrelevant
			seek("NewProcessId", hexv)
			seek("ProcessId", hexv)
		}
	}
	if len(cands) == 0 {
		return
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].ts > cands[j].ts })

	payloads := make([]map[string]any, 0, len(cands))
	for _, c := range cands {
		var p map[string]any
		if err := json.Unmarshal([]byte(c.raw), &p); err != nil {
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
func (s *DB) attachNetwork(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
	rows, err := s.sql.QueryContext(ctx, `SELECT payload FROM events
		WHERE endpoint_id = ? AND type = 'net_connect' ORDER BY ts DESC LIMIT 2000`, endpointID)
	if err != nil {
		return
	}
	defer rows.Close()

	seen := map[string]map[string]bool{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return
		}
		var p map[string]any
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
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
// or path appears in the detection evidence.
func (s *DB) attachDetections(ctx context.Context, endpointID string, nodes map[string]*GraphNode) {
	rows, err := s.sql.QueryContext(ctx, `SELECT id, sev, status, title, evidence, ts
		FROM detections WHERE endpoint_id = ? AND status <> 'false_positive'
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
		var raw string
		if err := rows.Scan(&d.id, &d.sev, &d.status, &d.title, &raw, &d.ts); err != nil {
			return
		}
		d.text = strings.ToLower(raw)
		var evs []map[string]any
		if json.Unmarshal([]byte(raw), &evs) == nil {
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
