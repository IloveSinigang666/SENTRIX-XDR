package detect

// Built-in behavioral detectors: cross-event correlations the rule language
// cannot express (a spec matches ONE event; these join process_create with
// net_connect and inspect paths/command lines). They are seeded as rule rows
// so they appear in the Rules page and can be toggled; the logic here is
// always the same, gated on each rule's enabled flag.
//
// The reverse-shell catch lives here: an unsigned executable that establishes
// an outbound connection is the single strongest signal a dropped payload is
// phoning home.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const behavioralWindow = 30 * time.Minute

// Exclusion is one process-allowlist entry resolved by the store (kind:
// image = image basename, path = path prefix, hash = SHA-256).
type Exclusion struct {
	Kind  string
	Value string
}

// exclusionMatcher precomputes the allowlist for fast per-process checks.
type exclusionMatcher struct {
	names    map[string]bool
	prefixes []string
	hashes   map[string]bool
}

func buildExclusionMatcher(exs []Exclusion) *exclusionMatcher {
	m := &exclusionMatcher{names: map[string]bool{}, hashes: map[string]bool{}}
	for _, ex := range exs {
		v := strings.ToLower(strings.TrimSpace(ex.Value))
		switch ex.Kind {
		case "image":
			if v != "" {
				m.names[strings.ToLower(baseName(v))] = true
				m.names[v] = true // value given as bare name already
			}
		case "path":
			if v != "" {
				v = strings.ReplaceAll(v, "/", "\\")
				if !strings.HasSuffix(v, "\\") {
					v += "\\"
				}
				m.prefixes = append(m.prefixes, v)
			}
		case "hash":
			if v != "" {
				m.hashes[strings.ToLower(v)] = true
			}
		}
	}
	return m
}

// matchesImage reports whether a process image (full path) + hash is excluded.
func (m *exclusionMatcher) matchesImage(image, hash string) bool {
	if m == nil || (image == "" && hash == "") {
		return false
	}
	lo := strings.ToLower(strings.ReplaceAll(image, "/", "\\"))
	if lo != "" {
		if m.names[lo] || m.names[strings.ToLower(baseName(lo))] {
			return true
		}
		for _, p := range m.prefixes {
			if strings.HasPrefix(lo, p) {
				return true
			}
		}
	}
	if hash != "" && m.hashes[strings.ToLower(hash)] {
		return true
	}
	return false
}

// BuiltinRuleIDs are the rule rows backing these detectors. Fixed UUIDs so
// both the lab (rules.id is a uuid column) and the desktop service (TEXT)
// can seed and reference them.
const (
	BuiltinUnsignedNet  = "00000000-0000-0000-0000-00000000a001"
	BuiltinUserPathExec = "00000000-0000-0000-0000-00000000a002"
	BuiltinSuspCmdline  = "00000000-0000-0000-0000-00000000a003"
)

var behavioralRuleMeta = map[string]struct{ sev, mitre, title string }{
	BuiltinUnsignedNet:  {"critical", "T1071", "Unsigned process made an outbound connection"},
	BuiltinUserPathExec: {"high", "T1059", "Executable ran from a user-writable path"},
	BuiltinSuspCmdline:  {"high", "T1059.001", "Suspicious command line detected"},
}

// user-writable path fragments (lowercase) - classic dropper locations
var userPathMarkers = []string{
	`\appdata\local\temp\`, `\appdata\roaming\`, `\appdata\local\apps\`,
	`\downloads\`, `\users\public\`, `c:\temp\`, `\inetpub\wwwroot\`,
}

var suspiciousCmdPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)-{1,2}enc(odedcommand)?\s`),
	regexp.MustCompile(`(?i)\biex\s*\(|invoke-expression\b`),
	regexp.MustCompile(`(?i)downloadstring|downloadfile\(`),
	regexp.MustCompile(`(?i)certutil\b.*(-urlcache|-verifyctl)`),
	regexp.MustCompile(`(?i)bitsadmin\s+/transfer`),
	regexp.MustCompile(`(?i)-w\s+(hidden|h)\b|-windowstyle\s+hidden`),
	regexp.MustCompile(`(?i)vssadmin\s+delete\s+shadows`),
	regexp.MustCompile(`(?i)reg\s+save\s+hklm\\(sam|system|security)`),
}

// behavioral runs the cross-event detectors over the recent window.
func (e *Engine) behavioral(ctx context.Context, rules []RuleRow) error {
	enabled := map[string]bool{}
	for _, r := range rules {
		enabled[r.ID] = true
	}
	active := false
	for _, id := range []string{BuiltinUnsignedNet, BuiltinUserPathExec, BuiltinSuspCmdline} {
		if enabled[id] {
			active = true
			break
		}
	}
	if !active {
		return nil
	}

	hits, err := e.st.RecentEventsByTypes(ctx,
		[]string{"process_create", "net_connect"},
		time.Now().Add(-behavioralWindow), 600)
	if err != nil {
		return err
	}

	// process allowlist: known-benign tools never reach the detectors
	exs, err := e.st.Exclusions(ctx)
	if err != nil {
		return err
	}
	excl := buildExclusionMatcher(exs)

	var procs, conns []EventHit
	for _, h := range hits {
		if h.EndpointID == "" || len(h.Payload) == 0 {
			continue
		}
		if strings.HasPrefix(h.TS.Format("2006-01-02T15:04:05"), "0001") {
			continue // bad timestamp guard
		}
		// partition by type using the payload marker we can trust from the row
		// order: the store returns mixed types, so re-detect via a cheap scan
		procsOrConns(&procs, &conns, h)
	}

	for _, r := range rules {
		if !enabled[r.ID] {
			continue
		}
		switch r.ID {
		case BuiltinUnsignedNet:
			if err := e.detUnsignedNet(ctx, procs, conns, excl); err != nil {
				return err
			}
		case BuiltinUserPathExec:
			if err := e.detUserPath(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinSuspCmdline:
			if err := e.detCmdline(ctx, procs, excl); err != nil {
				return err
			}
		}
	}
	return nil
}

// procsOrConns partitions events by their payload shape (process_create
// payloads carry Image/Pid; net_connect carries DestinationIp).
func procsOrConns(procs, conns *[]EventHit, h EventHit) {
	var m map[string]any
	if json.Unmarshal(h.Payload, &m) != nil {
		return
	}
	if strField(m, "DestinationIp") != "" || strField(m, "DestinationAddress") != "" {
		*conns = append(*conns, h)
		return
	}
	if strField(m, "Image") != "" || strField(m, "New_Process_Name") != "" ||
		strField(m, "NewProcessName") != "" || mapHas(m, "Pid") {
		*procs = append(*procs, h)
	}
}

// detUnsignedNet: unsigned process (Signed=false in the snapshot payload)
// with a recent outbound connection -> one critical detection per endpoint.
func (e *Engine) detUnsignedNet(ctx context.Context, procs, conns []EventHit, excl *exclusionMatcher) error {
	if len(conns) == 0 {
		return nil
	}
	// pid -> newest unsigned process payload per endpoint
	type procInfo struct {
		pid, image, user, cmdline string
	}
	unsigned := map[string]map[string]procInfo{} // endpointID -> pid -> info
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		if pid == "" || pid == "0" {
			continue
		}
		signed, present := boolField(m, "Signed")
		if !present || signed {
			continue // unknown signature or signed: not this detector
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if unsigned[p.EndpointID] == nil {
			unsigned[p.EndpointID] = map[string]procInfo{}
		}
		if _, seen := unsigned[p.EndpointID][pid]; !seen {
			unsigned[p.EndpointID][pid] = procInfo{
				pid: pid, image: image,
				user:    strField(m, "User", "SubjectUserName"),
				cmdline: strField(m, "CommandLine", "Process_Command_Line"),
			}
		}
	}
	if len(unsigned) == 0 {
		return nil
	}

	meta := behavioralRuleMeta[BuiltinUnsignedNet]
	fired := map[string]bool{}
	for _, c := range conns {
		var m map[string]any
		if json.Unmarshal(c.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "ProcessId", "pid")
		if pid == "" {
			continue
		}
		proc, ok := unsigned[c.EndpointID][pid]
		if !ok {
			continue
		}
		dedupKey := c.EndpointID + ":" + pid
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinUnsignedNet, c.EndpointID, pid)
		if err != nil {
			return err
		}
		if has {
			fired[dedupKey] = true
			continue
		}
		dest := strField(m, "DestinationIp", "DestinationAddress", "dest")
		port := pidField(m, "DestinationPort", "destPort")
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": proc.pid, "image": proc.image, "user": proc.user, "signed": false, "commandLine": proc.cmdline},
			"connection": map[string]any{"destination": dest, "port": port},
			"observedAt": c.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinUnsignedNet),
			EndpointID:  c.EndpointID,
			Subject:     pid,
			Sev:         meta.sev,
			Confidence:  85,
			Title:       meta.title,
			Description: fmt.Sprintf("%s (unsigned, pid %s) established a connection to %s:%s - typical of a reverse shell or downloader calling home.", baseName(proc.image), proc.pid, dest, port),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinUnsignedNet); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": c.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - unsigned %s (pid %s) -> %s:%s", meta.title, baseName(proc.image), proc.pid, dest, port)
		fired[dedupKey] = true
	}
	return nil
}

// detUserPath: a process executed from a user-writable location.
func (e *Engine) detUserPath(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinUserPathExec]
	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		path := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if path == "" || !inUserWritablePath(path) {
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		if excl != nil && excl.matchesImage(path, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinUserPathExec, p.EndpointID, pid)
		if err != nil {
			return err
		}
		if has {
			fired[p.EndpointID] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": path, "user": strField(m, "User", "SubjectUserName")},
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinUserPathExec),
			EndpointID:  p.EndpointID,
			Subject:     pid,
			Sev:         meta.sev,
			Confidence:  70,
			Title:       meta.title,
			Description: fmt.Sprintf("%s was launched from a user-writable location - a common dropper/stager pattern for payload delivery.", path),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinUserPathExec); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s)", meta.title, path, pid)
		fired[p.EndpointID] = true
	}
	return nil
}

// detCmdline: command lines matching known malicious patterns.
func (e *Engine) detCmdline(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinSuspCmdline]
	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		cmd := strField(m, "CommandLine", "Process_Command_Line", "cmdline")
		if cmd == "" {
			continue
		}
		matched := ""
		for _, rx := range suspiciousCmdPatterns {
			if rx.MatchString(cmd) {
				matched = rx.String()
				break
			}
		}
		if matched == "" {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinSuspCmdline, p.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			fired[p.EndpointID] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image, "commandLine": cmd},
			"pattern":    matched,
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinSuspCmdline),
			EndpointID:  p.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  80,
			Title:       meta.title,
			Description: fmt.Sprintf("Command line on %s matched a known malicious pattern: %s", baseName(image), truncateStr(cmd, 200)),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinSuspCmdline); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s)", meta.title, baseName(image), pid)
		fired[p.EndpointID] = true
	}
	return nil
}

/* ---- payload helpers ---- */

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				if x != "" {
					return x
				}
			case float64:
				return strconv.FormatUint(uint64(x), 10)
			}
		}
	}
	return ""
}

func mapHas(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

// pidField normalises string/number/hex PID fields to plain decimal.
func pidField(m map[string]any, keys ...string) string {
	v := strField(m, keys...)
	if len(v) > 2 && (v[:2] == "0x" || v[:2] == "0X") {
		if n, err := strconv.ParseUint(v[2:], 16, 64); err == nil {
			return strconv.FormatUint(n, 10)
		}
	}
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return v
}

func boolField(m map[string]any, key string) (val, present bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		b, err := strconv.ParseBool(strings.ToLower(x))
		return b, err == nil
	}
	return false, false
}

func inUserWritablePath(path string) bool {
	lo := strings.ToLower(path)
	for _, marker := range userPathMarkers {
		if strings.Contains(lo, marker) {
			return true
		}
	}
	return false
}

func strPtr(s string) *string { return &s }

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
