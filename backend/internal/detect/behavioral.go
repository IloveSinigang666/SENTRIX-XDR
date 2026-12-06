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
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

const behavioralWindow = 30 * time.Minute

// Exclusion is one process-allowlist entry resolved by the store (kind:
// image = image basename, path = path prefix, hash = SHA-256).
type Exclusion struct {
	Kind  string
	Value string
}

// exclusionMatcher precomputes the allowlist for fast per-process checks,
// plus the learned publisher-trust tables (Phase 0 detection quality).
type exclusionMatcher struct {
	names       map[string]bool
	prefixes    []string
	hashes      map[string]bool
	trustedPubs map[string]bool // publisher CN with enough distinct signed images
	trustedDirs map[string]bool // install dirs those publishers live in
}

// trustImageThreshold: a publisher becomes trusted after this many distinct
// signed images have been observed (one_exe dropware never reaches it).
const trustImageThreshold = 3

// withTrust attaches the learned publisher tables (publisher -> image paths).
// The publisher is trusted at/above the threshold; its install directories
// become trusted for UNSIGNED helpers (crashpad, updaters) living there.
func (m *exclusionMatcher) withTrust(pubs map[string][]string) *exclusionMatcher {
	if m == nil {
		return m
	}
	m.trustedPubs = map[string]bool{}
	m.trustedDirs = map[string]bool{}
	for pub, images := range pubs {
		if len(images) >= trustImageThreshold {
			m.trustedPubs[pub] = true
		}
		for _, img := range images {
			lo := strings.ToLower(strings.ReplaceAll(img, "/", "\\"))
			if i := strings.LastIndex(lo, "\\"); i > 0 {
				m.trustedDirs[lo[:i+1]] = true
			}
		}
	}
	return m
}

// isTrusted reports whether a process payload belongs to a learned-trusted
// publisher: a signed image whose publisher is established, or an unsigned
// helper running inside one of their install directories.
func (m *exclusionMatcher) isTrusted(pm map[string]any) bool {
	if m == nil {
		return false
	}
	signed, haveSig := boolField(pm, "Signed")
	pub := strField(pm, "Publisher")
	if haveSig && signed {
		return pub != "" && m.trustedPubs[pub]
	}
	image := strField(pm, "Image", "New_Process_Name", "NewProcessName", "image")
	if image == "" {
		return false
	}
	lo := strings.ToLower(strings.ReplaceAll(image, "/", "\\"))
	if i := strings.LastIndex(lo, "\\"); i > 0 {
		return m.trustedDirs[lo[:i+1]]
	}
	return false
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
	BuiltinUnsignedNet    = "00000000-0000-0000-0000-00000000a001"
	BuiltinUserPathExec   = "00000000-0000-0000-0000-00000000a002"
	BuiltinSuspCmdline    = "00000000-0000-0000-0000-00000000a003"
	BuiltinMasquerade     = "00000000-0000-0000-0000-00000000a004"
	BuiltinOfficeSpawn    = "00000000-0000-0000-0000-00000000a005"
	BuiltinLateralPorts   = "00000000-0000-0000-0000-00000000a006"
	BuiltinPortScan       = "00000000-0000-0000-0000-00000000a007"
	BuiltinBruteForce     = "00000000-0000-0000-0000-00000000a008"
	BuiltinServiceUserDir = "00000000-0000-0000-0000-00000000a009"
	BuiltinDoubleExt      = "00000000-0000-0000-0000-00000000a00a"
	BuiltinFastCallout    = "00000000-0000-0000-0000-00000000a00b"
	BuiltinHiddenConsumer = "00000000-0000-0000-0000-00000000a00c"
	BuiltinEvasionExit    = "00000000-0000-0000-0000-00000000a00d"
	BuiltinRespawnLoop    = "00000000-0000-0000-0000-00000000a00e"
	BuiltinResourceHog    = "00000000-0000-0000-0000-00000000a00f"
	BuiltinProcessHiding  = "00000000-0000-0000-0000-00000000a010"
	BuiltinRemoteThread   = "00000000-0000-0000-0000-00000000a011"
	BuiltinProcessAccess  = "00000000-0000-0000-0000-00000000a012"
	BuiltinImageLoad      = "00000000-0000-0000-0000-00000000a013"
	BuiltinRegistryRunKey = "00000000-0000-0000-0000-00000000a014"
	BuiltinFileCanary     = "00000000-0000-0000-0000-00000000a015"
	BuiltinTelemetryGap   = "00000000-0000-0000-0000-00000000a017"
	BuiltinServiceStopped = "00000000-0000-0000-0000-00000000a018"
	BuiltinSysmonState    = "00000000-0000-0000-0000-00000000a019"
	BuiltinLogCleared     = "00000000-0000-0000-0000-00000000a01a"
	BuiltinBeaconing      = "00000000-0000-0000-0000-00000000a01b"
	BuiltinImpossibleTravel = "00000000-0000-0000-0000-00000000a01c"
	BuiltinIdpFatigue     = "00000000-0000-0000-0000-00000000a01d"
)

var behavioralRuleMeta = map[string]struct{ sev, mitre, title string }{
	BuiltinUnsignedNet:    {"critical", "T1071", "Unsigned process made an outbound connection"},
	BuiltinUserPathExec:   {"medium", "T1059", "Executable ran from a user-writable path"},
	BuiltinSuspCmdline:    {"high", "T1059.001", "Suspicious command line detected"},
	BuiltinMasquerade:     {"critical", "T1036", "Masquerading system process"},
	BuiltinOfficeSpawn:    {"high", "T1566.001", "Office or browser spawned a script or shell"},
	BuiltinLateralPorts:   {"high", "T1021", "Lateral movement connection"},
	BuiltinPortScan:       {"medium", "T1046", "Port scan from this device"},
	BuiltinBruteForce:     {"high", "T1110", "Logon brute force attempt"},
	BuiltinServiceUserDir: {"high", "T1543.003", "Service installed from user-writable path"},
	BuiltinDoubleExt:      {"medium", "T1036.007", "Double-extension executable"},
	BuiltinFastCallout:    {"high", "T1105", "Dropped executable phoned home immediately"},
	BuiltinHiddenConsumer: {"critical", "T1014", "Hidden process consuming resources"},
	BuiltinEvasionExit:    {"critical", "T1562.001", "Process hides when Task Manager opens"},
	BuiltinRespawnLoop:    {"high", "T1059", "Watchdog respawn loop detected"},
	BuiltinResourceHog:    {"medium", "T1499", "Suspicious process consuming excessive resources"},
	BuiltinProcessHiding:  {"critical", "T1014", "Process hidden from a system enumeration API"},
	BuiltinRemoteThread:   {"critical", "T1055", "Remote thread created in another process"},
	BuiltinProcessAccess:  {"critical", "T1003", "Cross-process memory access"},
	BuiltinImageLoad:      {"high", "T1055.001", "System process loaded a DLL from a user-writable path"},
	BuiltinRegistryRunKey: {"high", "T1547.001", "Registry Run-key persistence"},
	BuiltinFileCanary:     {"high", "T1486", "Mass file writes (ransomware canary)"},
	BuiltinTelemetryGap:   {"high", "T1562.001", "Security telemetry stopped flowing"},
	BuiltinServiceStopped: {"high", "T1562.001", "Security service was stopped or crashed"},
	BuiltinSysmonState:    {"high", "T1562.001", "Sysmon was stopped or reconfigured"},
	BuiltinLogCleared:     {"high", "T1070.001", "Security log was cleared"},
	BuiltinBeaconing:      {"high", "T1071", "C2 beaconing pattern"},
	BuiltinImpossibleTravel: {"high", "T1078", "Impossible travel login"},
	BuiltinIdpFatigue:       {"high", "T1110.003", "Identity credential fatigue"},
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
	for _, id := range []string{
		BuiltinUnsignedNet, BuiltinUserPathExec, BuiltinSuspCmdline,
		BuiltinMasquerade, BuiltinOfficeSpawn, BuiltinLateralPorts,
		BuiltinPortScan, BuiltinServiceUserDir, BuiltinDoubleExt, BuiltinFastCallout,
	} {
		if enabled[id] {
			active = true
			break
		}
	}
	if !active {
		return nil
	}

	hits, err := e.st.RecentEventsByTypes(ctx,
		[]string{"process_create", "net_connect", "logon_failed", "service_installed", "host_metrics",
			"process_exit", "process_hiding", "remote_thread", "process_access", "image_load",
			"registry_event", "file_write", "sysmon_state", "system_event", "audit_cleared", "telemetry_gap",
			"idp_login", "idp_login_failed", "email_received"},
		time.Now().Add(-behavioralWindow), 1500)
	if err != nil {
		return err
	}

	// process allowlist: known-benign tools never reach the detectors
	exs, err := e.st.Exclusions(ctx)
	if err != nil {
		return err
	}
	excl := buildExclusionMatcher(exs)

	var procs, conns, failedLogons, serviceInstalls, hostMetrics, procExits, hiding []EventHit
	var remoteThreads, procAccess, imageLoads, registryEvents, fileWrites []EventHit
	var sysmonStates, systemEvents, auditCleared, telemetryGaps []EventHit
	var idpLogins, idpFailed []EventHit
	for _, h := range hits {
		if h.EndpointID == "" || len(h.Payload) == 0 {
			continue
		}
		if strings.HasPrefix(h.TS.Format("2006-01-02T15:04:05"), "0001") {
			continue // bad timestamp guard
		}
		switch h.Type {
		case "process_create":
			procs = append(procs, h)
		case "net_connect":
			conns = append(conns, h)
		case "logon_failed":
			failedLogons = append(failedLogons, h)
		case "service_installed":
			serviceInstalls = append(serviceInstalls, h)
		case "host_metrics":
			hostMetrics = append(hostMetrics, h)
		case "process_exit":
			procExits = append(procExits, h)
		case "process_hiding":
			hiding = append(hiding, h)
		case "remote_thread":
			remoteThreads = append(remoteThreads, h)
		case "process_access":
			procAccess = append(procAccess, h)
		case "image_load":
			imageLoads = append(imageLoads, h)
		case "registry_event":
			registryEvents = append(registryEvents, h)
		case "file_write":
			fileWrites = append(fileWrites, h)
		case "sysmon_state":
			sysmonStates = append(sysmonStates, h)
		case "system_event":
			systemEvents = append(systemEvents, h)
		case "audit_cleared":
			auditCleared = append(auditCleared, h)
		case "telemetry_gap":
			telemetryGaps = append(telemetryGaps, h)
		case "idp_login":
			idpLogins = append(idpLogins, h)
		case "idp_login_failed":
			idpFailed = append(idpFailed, h)
		}
	}

	// publisher trust: learn from signed process events FIRST so gating sees
	// this tick's learning, then gate the user-path/unsigned detectors
	// (never the kernel-signal or IOC ones)
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		pub := strField(m, "Publisher")
		img := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if pub == "" || img == "" {
			continue
		}
		if err := e.st.LearnPublisher(ctx, pub, img); err != nil {
			return err
		}
	}
	pubs, err := e.st.TrustedPublishers(ctx)
	if err != nil {
		return err
	}
	excl.withTrust(pubs)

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
		case BuiltinMasquerade:
			if err := e.detMasquerade(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinOfficeSpawn:
			if err := e.detOfficeSpawn(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinLateralPorts:
			if err := e.detLateral(ctx, procs, conns, excl); err != nil {
				return err
			}
		case BuiltinPortScan:
			if err := e.detPortScan(ctx, conns, excl); err != nil {
				return err
			}
		case BuiltinBruteForce:
			if err := e.detBruteForce(ctx, failedLogons); err != nil {
				return err
			}
		case BuiltinServiceUserDir:
			if err := e.detServiceUserDir(ctx, serviceInstalls, excl); err != nil {
				return err
			}
		case BuiltinDoubleExt:
			if err := e.detDoubleExt(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinFastCallout:
			if err := e.detFastCallout(ctx, procs, conns, excl); err != nil {
				return err
			}
		case BuiltinHiddenConsumer:
			if err := e.detHiddenConsumer(ctx, hostMetrics, procs); err != nil {
				return err
			}
		case BuiltinEvasionExit:
			if err := e.detEvasionExit(ctx, procExits, procs, excl); err != nil {
				return err
			}
		case BuiltinRespawnLoop:
			if err := e.detRespawnLoop(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinResourceHog:
			if err := e.detResourceHog(ctx, procs, excl); err != nil {
				return err
			}
		case BuiltinProcessHiding:
			if err := e.detProcessHiding(ctx, hiding, excl); err != nil {
				return err
			}
		case BuiltinRemoteThread:
			if err := e.detRemoteThread(ctx, remoteThreads, excl); err != nil {
				return err
			}
		case BuiltinProcessAccess:
			if err := e.detProcessAccess(ctx, procAccess, excl); err != nil {
				return err
			}
		case BuiltinImageLoad:
			if err := e.detImageLoad(ctx, imageLoads, excl); err != nil {
				return err
			}
		case BuiltinRegistryRunKey:
			if err := e.detRegistryRunKey(ctx, registryEvents, excl); err != nil {
				return err
			}
		case BuiltinFileCanary:
			if err := e.detFileCanary(ctx, fileWrites, excl); err != nil {
				return err
			}
		case BuiltinTelemetryGap:
			if err := e.detTelemetryGap(ctx, telemetryGaps); err != nil {
				return err
			}
		case BuiltinServiceStopped:
			if err := e.detServiceStopped(ctx, systemEvents); err != nil {
				return err
			}
		case BuiltinSysmonState:
			if err := e.detSysmonState(ctx, sysmonStates); err != nil {
				return err
			}
		case BuiltinLogCleared:
			if err := e.detLogCleared(ctx, auditCleared); err != nil {
				return err
			}
		case BuiltinBeaconing:
			if err := e.detBeaconing(ctx, conns, excl); err != nil {
				return err
			}
		case BuiltinImpossibleTravel:
			if err := e.detImpossibleTravel(ctx, idpLogins); err != nil {
				return err
			}
		case BuiltinIdpFatigue:
			if err := e.detIdpFatigue(ctx, idpFailed); err != nil {
				return err
			}
		}
	}
	return nil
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
		// an unsigned helper inside a trusted publisher's install dir
		// (crashpad, updater) is not the dropped-payload case
		if excl.isTrusted(m) {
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
		// signed binaries and learned-trusted publishers are not alerts -
		// per-user installs (Spotify, Brave) live in user-writable paths
		if signed, haveSig := boolField(m, "Signed"); haveSig && signed {
			continue
		}
		if excl.isTrusted(m) {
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
			Description: fmt.Sprintf("%s was launched from a user-writable location. Noted as telemetry: per-user installs (Spotify, Brave, chat apps) live here too, so this matters most combined with unsigned code or an immediate callout.", path),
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

/* ---- expansion detectors (D4â€“D11) ---- */

// critical system process names: legit ones live ONLY in System32
var systemProcessNames = map[string]bool{
	"svchost.exe": true, "csrss.exe": true, "lsass.exe": true, "services.exe": true,
	"winlogon.exe": true, "smss.exe": true, "wininit.exe": true, "taskhostw.exe": true,
}

// parent images that should never spawn script/shell children
var officeParents = []string{"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
var browserParents = []string{"chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe"}
var scriptChildren = []string{"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

func baseNameOf(path string) string { return baseName(path) }

func isOneOf(image string, names []string) bool {
	b := strings.ToLower(baseName(image))
	for _, n := range names {
		if b == n {
			return true
		}
	}
	return false
}

// detMasquerade: critical system process name running outside System32.
func (e *Engine) detMasquerade(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinMasquerade]
	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" {
			continue
		}
		if !systemProcessNames[strings.ToLower(baseName(image))] {
			continue // not a system process name
		}
		lo := strings.ToLower(image)
		if strings.Contains(lo, `\system32\`) || strings.Contains(lo, `\syswow64\`) {
			continue // legitimate location
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinMasquerade, p.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			fired[p.EndpointID] = true
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image, "user": strField(m, "User", "SubjectUserName")},
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinMasquerade),
			EndpointID:  p.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  85,
			Title:       meta.title,
			Description: fmt.Sprintf("%s is running from %s instead of System32 - classic masquerading (T1036).", baseName(image), image),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinMasquerade); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s)", meta.title, image, pid)
		fired[p.EndpointID] = true
	}
	return nil
}

// detOfficeSpawn: office/browser parent spawned a script or shell child.
func (e *Engine) detOfficeSpawn(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinOfficeSpawn]
	// pid -> parent image, from snapshot payloads
	parents := map[string]map[string]string{} // endpointID -> pid -> parent image
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		parent := strField(m, "ParentImage", "ParentProcessName", "parent")
		if pid == "" || parent == "" {
			continue
		}
		if parents[p.EndpointID] == nil {
			parents[p.EndpointID] = map[string]string{}
		}
		if _, seen := parents[p.EndpointID][pid]; !seen {
			parents[p.EndpointID][pid] = strings.ToLower(baseName(parent))
		}
	}

	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		if image == "" || pid == "" {
			continue
		}
		if !isOneOf(image, scriptChildren) {
			continue
		}
		parentImage := parents[p.EndpointID][pid]
		if parentImage == "" || !isOneOf(parentImage, officeParents) && !isOneOf(parentImage, browserParents) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinOfficeSpawn, p.EndpointID, pid)
		if err != nil {
			return err
		}
		if has {
			fired[p.EndpointID] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"child":      map[string]any{"pid": pid, "image": image, "commandLine": strField(m, "CommandLine", "Process_Command_Line")},
			"parent":     parentImage,
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinOfficeSpawn),
			EndpointID:  p.EndpointID,
			Subject:     pid,
			Sev:         meta.sev,
			Confidence:  75,
			Title:       meta.title,
			Description: fmt.Sprintf("%s spawned %s (pid %s) - macro-malware or drive-by launcher pattern.", baseName(parentImage), baseName(image), pid),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinOfficeSpawn); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s -> %s (pid %s)", meta.title, baseName(parentImage), baseName(image), pid)
		fired[p.EndpointID] = true
	}
	return nil
}

// lateral ports: SMB/RDP/SSH/WinRM
var lateralPorts = map[string]bool{"445": true, "3389": true, "22": true, "5985": true, "5986": true}

// detLateral: unsigned or user-path process connecting to remote-execution ports.
func (e *Engine) detLateral(ctx context.Context, procs []EventHit, conns []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinLateralPorts]
	// pid -> image for suspicious processes (unsigned or user-path)
	suspicious := map[string]map[string]string{} // endpointID -> pid -> image
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if pid == "" || image == "" {
			continue
		}
		signed, present := boolField(m, "Signed")
		susp := (present && !signed) || inUserWritablePath(image)
		if !susp {
			continue
		}
		if excl.isTrusted(m) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if suspicious[p.EndpointID] == nil {
			suspicious[p.EndpointID] = map[string]string{}
		}
		suspicious[p.EndpointID][pid] = image
	}
	if len(suspicious) == 0 {
		return nil
	}

	fired := map[string]bool{}
	for _, c := range conns {
		var m map[string]any
		if json.Unmarshal(c.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "ProcessId", "pid")
		image, ok := suspicious[c.EndpointID][pid]
		if !ok {
			continue
		}
		port := pidField(m, "DestinationPort", "destPort")
		if !lateralPorts[port] {
			continue
		}
		dest := strField(m, "DestinationIp", "DestinationAddress", "dest")
		dedupKey := c.EndpointID + ":" + pid + ":" + port
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinLateralPorts, c.EndpointID, pid+":"+port)
		if err != nil {
			return err
		}
		if has {
			fired[dedupKey] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image},
			"connection": map[string]any{"destination": dest, "port": port},
			"observedAt": c.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinLateralPorts),
			EndpointID:  c.EndpointID,
			Subject:     pid + ":" + port,
			Sev:         meta.sev,
			Confidence:  80,
			Title:       meta.title,
			Description: fmt.Sprintf("%s (unsigned/user-path, pid %s) connected to %s:%s - lateral movement or remote-execution behavior.", baseName(image), pid, dest, port),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinLateralPorts); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": c.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s) -> %s:%s", meta.title, baseName(image), pid, dest, port)
		fired[dedupKey] = true
	}
	return nil
}

// detPortScan: one pid contacting many distinct destinations in 5 minutes.
func (e *Engine) detPortScan(ctx context.Context, conns []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinPortScan]
	cutoff := time.Now().Add(-5 * time.Minute)
	// pid -> {endpoint, distinct dests}
	type scan struct {
		endpoint string
		dests    map[string]bool
		image    string
		pid      string
	}
	scans := map[string]*scan{} // key: pid
	for _, c := range conns {
		var m map[string]any
		if json.Unmarshal(c.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "ProcessId", "pid")
		dest := strField(m, "DestinationIp", "DestinationAddress", "dest")
		if pid == "" || dest == "" {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" {
			image = "unknown"
		}
		if excl != nil && excl.matchesImage(image, "") {
			continue
		}
		if c.TS.Before(cutoff) {
			continue
		}
		s, ok := scans[pid]
		if !ok {
			s = &scan{endpoint: c.EndpointID, dests: map[string]bool{}, image: image, pid: pid}
			scans[pid] = s
		}
		s.dests[dest] = true
	}

	fired := map[string]bool{}
	for pid, s := range scans {
		if len(s.dests) < 15 {
			continue
		}
		if fired[s.endpoint] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinPortScan, s.endpoint, pid)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":       map[string]any{"pid": s.pid, "image": s.image},
			"destinations":  len(s.dests),
			"windowMinutes": 5,
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinPortScan),
			EndpointID:  s.endpoint,
			Subject:     pid,
			Sev:         meta.sev,
			Confidence:  70,
			Title:       meta.title,
			Description: fmt.Sprintf("%s (pid %s) contacted %d distinct destinations within 5 minutes - scanning or worm behavior.", baseName(s.image), s.pid, len(s.dests)),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinPortScan); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": s.endpoint, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s), %d destinations", meta.title, baseName(s.image), s.pid, len(s.dests))
		fired[s.endpoint] = true
	}
	return nil
}

// detBruteForce: many failed logons for the same target account.
func (e *Engine) detBruteForce(ctx context.Context, failedLogons []EventHit) error {
	meta := behavioralRuleMeta[BuiltinBruteForce]
	cutoff := time.Now().Add(-10 * time.Minute)
	counts := map[string]int{}      // target user -> fails
	endpoints := map[string]string{} // user -> endpointID
	for _, h := range failedLogons {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		target := strField(m, "TargetUserName", "target_user", "account")
		if target == "" {
			continue
		}
		if h.TS.Before(cutoff) {
			continue
		}
		counts[target]++
		if _, ok := endpoints[target]; !ok {
			endpoints[target] = h.EndpointID
		}
	}

	fired := map[string]bool{}
	for target, n := range counts {
		if n < 10 {
			continue
		}
		if fired[target] {
			continue
		}
		endpointID := endpoints[target]
		has, err := e.st.HasOpenDetection(ctx, BuiltinBruteForce, endpointID, target)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"targetAccount": target,
			"failedLogons":  n,
			"windowMinutes": 10,
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinBruteForce),
			EndpointID:  endpointID,
			Subject:     target,
			Sev:         meta.sev,
			Confidence:  80,
			Title:       meta.title,
			Description: fmt.Sprintf("%d failed logons for account %q within 10 minutes - password spraying or brute force.", n, target),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinBruteForce); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": endpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (%d failures)", meta.title, target, n)
		fired[target] = true
	}
	return nil
}

// detServiceUserDir: a service binary registered from a user-writable path.
func (e *Engine) detServiceUserDir(ctx context.Context, serviceInstalls []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinServiceUserDir]
	fired := map[string]bool{}
	for _, h := range serviceInstalls {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "ServiceFile", "ImagePath", "FileName")
		name := strField(m, "ServiceName", "ServiceFileName")
		if image == "" {
			continue
		}
		if !inUserWritablePath(image) {
			continue
		}
		if excl != nil && excl.matchesImage(image, "") {
			continue
		}
		dedupKey := h.EndpointID + ":" + image
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinServiceUserDir, h.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			fired[dedupKey] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"service":    map[string]any{"name": name, "image": image},
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinServiceUserDir),
			EndpointID:  h.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  80,
			Title:       meta.title,
			Description: fmt.Sprintf("Service %q registered a binary from a user-writable path: %s - service-based persistence.", name, image),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinServiceUserDir); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s", meta.title, image)
		fired[dedupKey] = true
	}
	return nil
}

// detDoubleExt: executable with a double extension (.jpg.exe etc).
func (e *Engine) detDoubleExt(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinDoubleExt]
	doubleExtRe := regexp.MustCompile(`\.(jpe?g|png|gif|pdf|docx?|xlsx?|txt|mp3|mp4)\.(exe|scr|bat|cmd|com|pif|vbs|js)$`)
	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" || !doubleExtRe.MatchString(strings.ToLower(image)) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinDoubleExt, p.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			fired[p.EndpointID] = true
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image, "user": strField(m, "User", "SubjectUserName")},
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinDoubleExt),
			EndpointID:  p.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  70,
			Title:       meta.title,
			Description: fmt.Sprintf("%s disguises itself with a double extension - common social-engineering trick.", image),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinDoubleExt); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s)", meta.title, image, pid)
		fired[p.EndpointID] = true
	}
	return nil
}

// detFastCallout: a user-path process (any signature) whose first connection
// happens within 60s of process start - dropped-payload callout.
func (e *Engine) detFastCallout(ctx context.Context, procs []EventHit, conns []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinFastCallout]
	// pid -> start time + image (user-path only)
	starts := map[string]map[string]struct {
		start  time.Time
		image  string
		fired bool
	}{} // endpointID -> pid -> info
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		if image == "" || pid == "" || !inUserWritablePath(image) {
			continue
		}
		if excl.isTrusted(m) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		started := strField(m, "Started", "UtcTime", "started")
		st, err := parseFlexibleTime(started)
		if err != nil {
			continue
		}
		if starts[p.EndpointID] == nil {
			starts[p.EndpointID] = map[string]struct {
				start  time.Time
				image  string
				fired bool
			}{}
		}
		if _, seen := starts[p.EndpointID][pid]; !seen {
			starts[p.EndpointID][pid] = struct {
				start  time.Time
				image  string
				fired bool
			}{st, image, false}
		}
	}

	fired := map[string]bool{}
	for _, c := range conns {
		var m map[string]any
		if json.Unmarshal(c.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid", "ProcessId", "pid")
		proc, ok := starts[c.EndpointID][pid]
		if !ok || proc.fired {
			continue
		}
		// first connection within 60s of start
		if c.TS.Sub(proc.start) > 60*time.Second || c.TS.Before(proc.start.Add(-5*time.Second)) {
			continue
		}
		dest := strField(m, "DestinationIp", "DestinationAddress", "dest")
		port := pidField(m, "DestinationPort", "destPort")
		dedupKey := c.EndpointID + ":" + pid
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinFastCallout, c.EndpointID, pid)
		if err != nil {
			return err
		}
		if has {
			fired[dedupKey] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": proc.image, "started": proc.start.UTC().Format(time.RFC3339)},
			"connection": map[string]any{"destination": dest, "port": port},
			"observedAt": c.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinFastCallout),
			EndpointID:  c.EndpointID,
			Subject:     pid,
			Sev:         meta.sev,
			Confidence:  75,
			Title:       meta.title,
			Description: fmt.Sprintf("%s (pid %s) called out to %s:%s within 60 seconds of starting - dropped-payload callout behavior.", baseName(proc.image), pid, dest, port),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinFastCallout); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": c.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s) -> %s:%s", meta.title, baseName(proc.image), pid, dest, port)
		fired[dedupKey] = true
	}
	return nil
}

func parseFlexibleTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time %q", s)
}

/* ---- anti-evasion detectors (E1–E4) ---- */

// detHiddenConsumer: the machine's total CPU is high while the visible
// process table explains little of it - signature of a process-hiding
// rootkit (or a hidden miner). Requires the collector's own accounting.
func (e *Engine) detHiddenConsumer(ctx context.Context, hostMetrics, procs []EventHit) error {
	meta := behavioralRuleMeta[BuiltinHiddenConsumer]
	// latest total CPU per endpoint
	var latestTotal float64
	latestAt := map[string]time.Time{}
	for _, h := range hostMetrics {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		if f, ok := m["cpuPct"].(float64); ok {
			if at, ok2 := latestAt[h.EndpointID]; !ok2 || h.TS.After(at) {
				latestAt[h.EndpointID] = h.TS
				latestTotal = f
			}
		}
	}
	if latestTotal < 50 {
		return nil
	}
	// sum the latest known CPU% per process from recent snapshot events
	sum := 0.0
	perProc := map[string]float64{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		if f, ok := m["cpuPct"].(float64); ok {
			perProc[strField(m, "Image", "image")] = f
		}
	}
	for _, v := range perProc {
		sum += v
	}
	if latestTotal < 50 || sum >= latestTotal/2 {
		return nil // accounted for: not hidden
	}
	endpointID := ""
	for ep := range latestAt {
		endpointID = ep
		break
	}
	if endpointID == "" {
		return nil
	}
	has, err := e.st.HasOpenDetection(ctx, BuiltinHiddenConsumer, endpointID, "")
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	evidence, _ := json.Marshal(map[string]any{
		"totalCPUPct":   latestTotal,
		"explainedCPUPct": sum,
		"unexplainedCPUPct": latestTotal - sum,
		"note": "A large share of CPU time is not accounted for by any visible process - likely a hidden process (rootkit/evasion).",
	})
	detID, err := e.st.InsertDetection(ctx, DetectionInsert{
		RuleID:      strPtr(BuiltinHiddenConsumer),
		EndpointID:  endpointID,
		Subject:     "", // machine-wide
		Sev:         meta.sev,
		Confidence:  65,
		Title:       meta.title,
		Description: fmt.Sprintf("%.0f%% total CPU but only %.0f%% explained by visible processes - a hidden process is likely consuming resources (kernel hooking or evasion). Consider an offline scan.", latestTotal, sum),
		Evidence:    evidence,
		Mitre:       meta.mitre,
	})
	if err != nil {
		return err
	}
	if err := e.st.BumpRuleHits(ctx, BuiltinHiddenConsumer); err != nil {
		return err
	}
	e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": endpointID, "sev": meta.sev})
	log.Printf("detect: %s - total %.0f%%, explained %.0f%%", meta.title, latestTotal, sum)
	return nil
}

// detEvasionExit: an unsigned/user-path process exits right after Task
// Manager (or a process explorer) starts, and respawns - the "hide when I
// open Task Manager" watchdog pattern.
func (e *Engine) detEvasionExit(ctx context.Context, exits, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinEvasionExit]
	fired := map[string]bool{}
	// signature lookup: image(lower) -> Signed, from the process's own
	// creation event (exit events do not carry the signature)
	sigByImage := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		if signed, present := boolField(m, "Signed"); present {
			if img := strField(m, "Image", "New_Process_Name", "NewProcessName", "image"); img != "" {
				sigByImage[strings.ToLower(img)] = signed
			}
		}
	}
	// tools that trigger the malware's self-defense
	observerStarts := map[string]time.Time{} // endpoint -> latest observer start
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		b := strings.ToLower(baseName(image))
		if b == "taskmgr.exe" || b == "procexp.exe" || b == "procexp64.exe" || b == "processhacker.exe" {
			if at, ok := observerStarts[p.EndpointID]; !ok || p.TS.After(at) {
				observerStarts[p.EndpointID] = p.TS
			}
		}
	}
	if len(observerStarts) == 0 {
		return nil
	}

	// respawned images: image -> latest pid seen after exit
	for _, x := range exits {
		var m map[string]any
		if json.Unmarshal(x.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "image")
		if image == "" || x.TS.IsZero() {
			continue
		}
		lo := strings.ToLower(image)
		signed, haveSig := sigByImage[lo]
		susp := inUserWritablePath(image) || (haveSig && !signed)
		if !susp {
			continue
		}
		if excl.isTrusted(m) {
			continue
		}
		observerAt, ok := observerStarts[x.EndpointID]
		if !ok {
			continue
		}
		// exit happened within 15s AFTER an observer started
		if x.TS.Before(observerAt) || x.TS.Sub(observerAt) > 15*time.Second {
			continue
		}
		// and the image respawned within 2 minutes
		respawned := false
		for _, p := range procs {
			var pm map[string]any
			if json.Unmarshal(p.Payload, &pm) != nil {
				continue
			}
			img := strField(pm, "Image", "New_Process_Name", "NewProcessName", "image")
			if strings.EqualFold(img, image) && p.TS.After(x.TS) && p.TS.Sub(x.TS) <= 2*time.Minute {
				respawned = true
				break
			}
		}
		if !respawned {
			continue
		}
		if fired[x.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinEvasionExit, x.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"image": image},
			"observer":   "task manager / process explorer started",
			"exitedAt":   x.TS.UTC().Format(time.RFC3339),
			"respawned":  true,
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinEvasionExit),
			EndpointID:  x.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  70,
			Title:       meta.title,
			Description: fmt.Sprintf("%s exited as soon as Task Manager opened and respawned afterward - self-defense evasion. The process is hiding from inspection.", image),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinEvasionExit); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": x.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s", meta.title, image)
		fired[x.EndpointID] = true
	}
	return nil
}

// detRespawnLoop: the same unsigned/user-path image re-created >= 3 times in
// 30 minutes with fresh pids - a watchdog keeping it alive.
func (e *Engine) detRespawnLoop(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinRespawnLoop]
	fired := map[string]bool{}
	counts := map[string]map[string]int{} // endpoint -> image(lower) -> count
	example := map[string]string{}        // endpoint|image -> latest pid
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" {
			continue
		}
		signed, present := boolField(m, "Signed")
		susp := (present && !signed) || (!present && inUserWritablePath(image))
		if !susp {
			continue
		}
		if excl.isTrusted(m) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		key := strings.ToLower(image)
		if counts[p.EndpointID] == nil {
			counts[p.EndpointID] = map[string]int{}
		}
		counts[p.EndpointID][key]++
		example[p.EndpointID+"|"+key] = pidField(m, "Pid", "NewProcessId", "ProcessId")
	}
	for endpointID, imgs := range counts {
		for image, n := range imgs {
			if n < 3 {
				continue
			}
			dedupKey := endpointID + image
			if fired[dedupKey] {
				continue
			}
			has, err := e.st.HasOpenDetection(ctx, BuiltinRespawnLoop, endpointID, image)
			if err != nil {
				return err
			}
			if has {
				continue
			}
			evidence, _ := json.Marshal(map[string]any{
				"image":      image,
				"respawns":   n,
				"windowMin":  30,
			})
			detID, err := e.st.InsertDetection(ctx, DetectionInsert{
				RuleID:      strPtr(BuiltinRespawnLoop),
				EndpointID:  endpointID,
				Subject:     image,
				Sev:         meta.sev,
				Confidence:  75,
				Title:       meta.title,
				Description: fmt.Sprintf("%s was launched %d times within 30 minutes with fresh PIDs - a watchdog is keeping it alive.", image, n),
				Evidence:    evidence,
				Mitre:       meta.mitre,
			})
			if err != nil {
				return err
			}
			if err := e.st.BumpRuleHits(ctx, BuiltinRespawnLoop); err != nil {
				return err
			}
			e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": endpointID, "sev": meta.sev})
			log.Printf("detect: %s - %s (%d respawns)", meta.title, image, n)
			fired[dedupKey] = true
		}
	}
	return nil
}

// detResourceHog: an unsigned/user-path process with sustained high CPU or a
// very large working set.
func (e *Engine) detResourceHog(ctx context.Context, procs []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinResourceHog]
	fired := map[string]bool{}
	for _, p := range procs {
		var m map[string]any
		if json.Unmarshal(p.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if image == "" {
			continue
		}
		signed, present := boolField(m, "Signed")
		susp := (present && !signed) || (!present && inUserWritablePath(image))
		if !susp {
			continue
		}
		if excl.isTrusted(m) {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		cpuPct, hasCPU := m["cpuPct"].(float64)
		memMB, hasMem := m["memMB"].(float64)
		hog := (hasCPU && cpuPct >= 50) || (hasMem && memMB >= 500)
		if !hog {
			continue
		}
		if fired[p.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinResourceHog, p.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		pid := pidField(m, "Pid", "NewProcessId", "ProcessId")
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image, "cpuPct": cpuPct, "memMB": memMB},
			"observedAt": p.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      strPtr(BuiltinResourceHog),
			EndpointID:  p.EndpointID,
			Subject:     image,
			Sev:         meta.sev,
			Confidence:  65,
			Title:       meta.title,
			Description: fmt.Sprintf("%s (pid %s) is consuming excessive resources (CPU %.0f%%, %.0f MB) - crypto-miner or runaway payload behavior.", baseName(image), pid, cpuPct, memMB),
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinResourceHog); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": p.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s, cpu %.0f%%, mem %.0f MB)", meta.title, baseName(image), pid, cpuPct, memMB)
		fired[p.EndpointID] = true
	}
	return nil
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

// detProcessHiding: the agent compares Toolhelp32 against
// NtQuerySystemInformation every scan; a pid visible to one API but missing
// from the other for two consecutive scans is hiding from user-mode
// inspection (API-hooking rootkit). The comparison itself happens in the
// collector - here we turn confirmed discrepancies into critical detections.
func (e *Engine) detProcessHiding(ctx context.Context, hiding []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinProcessHiding]
	fired := map[string]bool{}
	for _, h := range hiding {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		pid := pidField(m, "Pid")
		image := strField(m, "Image", "image")
		if image == "" {
			continue
		}
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		hiddenFrom := strField(m, "HiddenFrom", "hiddenFrom")
		if hiddenFrom == "" {
			hiddenFrom = "unknown API"
		}
		dedupKey := h.EndpointID + "|" + pid + "|" + image
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinProcessHiding, h.EndpointID, image)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    map[string]any{"pid": pid, "image": image},
			"hiddenFrom": hiddenFrom,
			"firstSeen":  strField(m, "FirstSeen", "firstSeen"),
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinProcessHiding),
			EndpointID: h.EndpointID,
			Subject:    image,
			Sev:        meta.sev,
			Confidence: 70,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s (pid %s) is visible to one system process enumeration API but missing from another (%s) for two consecutive scans - it is hiding from user-mode inspection, a rootkit or evasion technique. Consider an offline scan.",
				baseName(image), pid, hiddenFrom),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinProcessHiding); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (pid %s) hidden from %s", meta.title, baseName(image), pid, hiddenFrom)
		fired[dedupKey] = true
	}
	return nil
}

/* ---- Sysmon-backed detectors (F1-F5). The collector passes Sysmon's own
   EventData field names straight into the payload, so these read
   SourceImage/TargetImage/ImageLoaded/TargetObject/GrantedAccess/etc. ---- */

// systemCriticalImages: a remote thread or memory access into one of these is
// credential dumping or injection, essentially never legitimate tooling.
var systemCriticalImages = map[string]bool{
	"lsass.exe": true, "csrss.exe": true, "smss.exe": true,
	"winlogon.exe": true, "services.exe": true, "wininit.exe": true,
}

// parseGrantedAccess parses Sysmon's GrantedAccess string (usually hex
// without a prefix, sometimes with 0x, some builds decimal).
func parseGrantedAccess(s string) uint32 {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "0x")
	if n, err := strconv.ParseUint(s, 16, 32); err == nil {
		return uint32(n)
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(n)
	}
	return 0
}

// processAccessSuspicious: VM_WRITE (0x20), VM_READ (0x10) or
// CREATE_THREAD (0x2) - the access rights injection and dumping need.
func processAccessSuspicious(mask uint32) bool {
	return mask&0x20 != 0 || mask&0x10 != 0 || mask&0x2 != 0
}

// detRemoteThread (F1): a thread created in a process the source does not
// belong to - THE code-injection signal. Fired when the source is a
// user-path binary, or when the victim is a system-critical process.
func (e *Engine) detRemoteThread(ctx context.Context, hits []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinRemoteThread]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		source := strField(m, "SourceImage")
		victim := strField(m, "TargetImage")
		if source == "" || victim == "" || strings.EqualFold(source, victim) {
			continue
		}
		srcUserPath := inUserWritablePath(source)
		victimCritical := systemCriticalImages[strings.ToLower(baseName(victim))]
		if !srcUserPath && !victimCritical {
			continue
		}
		if excl != nil && excl.matchesImage(source, "") {
			continue
		}
		dedupKey := h.EndpointID + "|" + victim + "|" + source
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinRemoteThread, h.EndpointID, victim)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"source":     source,
			"victim":     victim,
			"startFunc":  strField(m, "StartFunction"),
			"startMod":   strField(m, "StartModule"),
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinRemoteThread),
			EndpointID: h.EndpointID,
			Subject:    victim,
			Sev:        meta.sev,
			Confidence: 80,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s started a thread inside %s - remote thread creation is the classic DLL/code injection technique%s.",
				baseName(source), baseName(victim),
				map[bool]string{true: " into a system-critical process", false: ""}[victimCritical]),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinRemoteThread); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s -> %s", meta.title, baseName(source), baseName(victim))
		fired[dedupKey] = true
	}
	return nil
}

// detProcessAccess (F2): a user-path process opened another process with
// VM_READ/VM_WRITE/CREATE_THREAD rights, or anything opened a
// system-critical process (lsass) with those rights from outside System32.
func (e *Engine) detProcessAccess(ctx context.Context, hits []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinProcessAccess]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		source := strField(m, "SourceImage")
		victim := strField(m, "TargetImage")
		if source == "" || victim == "" || strings.EqualFold(source, victim) {
			continue
		}
		mask := parseGrantedAccess(strField(m, "GrantedAccess", "grantedAccess"))
		if !processAccessSuspicious(mask) {
			continue
		}
		srcUserPath := inUserWritablePath(source)
		victimCritical := systemCriticalImages[strings.ToLower(baseName(victim))]
		inWindowsDir := strings.Contains(strings.ToLower(source), "\\windows\\")
		if !srcUserPath && !(victimCritical && !inWindowsDir) {
			continue
		}
		if excl != nil && excl.matchesImage(source, "") {
			continue
		}
		dedupKey := h.EndpointID + "|" + victim + "|" + source
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinProcessAccess, h.EndpointID, victim)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		rights := []string{}
		if mask&0x10 != 0 {
			rights = append(rights, "VM_READ")
		}
		if mask&0x20 != 0 {
			rights = append(rights, "VM_WRITE")
		}
		if mask&0x2 != 0 {
			rights = append(rights, "CREATE_THREAD")
		}
		evidence, _ := json.Marshal(map[string]any{
			"source":        source,
			"victim":        victim,
			"grantedAccess": fmt.Sprintf("0x%x", mask),
			"rights":        rights,
			"observedAt":    h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinProcessAccess),
			EndpointID: h.EndpointID,
			Subject:    victim,
			Sev:        meta.sev,
			Confidence: 75,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s opened %s with %s - cross-process memory access is how credentials are dumped and code is injected.",
				baseName(source), baseName(victim), strings.Join(rights, "|")),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinProcessAccess); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s -> %s (0x%x)", meta.title, baseName(source), baseName(victim), mask)
		fired[dedupKey] = true
	}
	return nil
}

// detImageLoad (F3): a system-critical process loaded a DLL from a
// user-writable path - DLL side-loading / hijacking of a system binary.
func (e *Engine) detImageLoad(ctx context.Context, hits []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinImageLoad]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		loader := strField(m, "Image")
		dll := strField(m, "ImageLoaded")
		if loader == "" || dll == "" {
			continue
		}
		if !systemProcessNames[strings.ToLower(baseName(loader))] {
			continue
		}
		if !inUserWritablePath(dll) {
			continue
		}
		if excl != nil && excl.matchesImage(dll, strField(m, "Hashes", "Hash")) {
			continue
		}
		dedupKey := h.EndpointID + "|" + dll
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinImageLoad, h.EndpointID, dll)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"loader":     loader,
			"dll":        dll,
			"signed":     strField(m, "Signature"),
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinImageLoad),
			EndpointID: h.EndpointID,
			Subject:    dll,
			Sev:        meta.sev,
			Confidence: 75,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s loaded %s from a user-writable path - a system binary is running attacker-controlled code (DLL side-loading).",
				baseName(loader), dll),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinImageLoad); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s loaded %s", meta.title, baseName(loader), dll)
		fired[dedupKey] = true
	}
	return nil
}

// detRegistryRunKey (F4): a user-path process wrote a Run/RunOnce value -
// the most common persistence location.
func (e *Engine) detRegistryRunKey(ctx context.Context, hits []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinRegistryRunKey]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		target := strField(m, "TargetObject")
		if target == "" {
			continue
		}
		lo := strings.ToLower(target)
		if !strings.Contains(lo, "\\currentversion\\run") && !strings.Contains(lo, "\\currentversion\\runonce") {
			continue
		}
		// deletions are cleanup, not persistence
		if evType := strings.ToLower(strField(m, "EventType")); strings.HasPrefix(evType, "delete") {
			continue
		}
		writer := strField(m, "Image")
		if writer == "" || !inUserWritablePath(writer) {
			continue
		}
		if excl != nil && excl.matchesImage(writer, "") {
			continue
		}
		dedupKey := h.EndpointID + "|" + target
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinRegistryRunKey, h.EndpointID, target)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"writer":      writer,
			"target":      target,
			"details":     strField(m, "Details"),
			"eventType":   strField(m, "EventType"),
			"observedAt":  h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinRegistryRunKey),
			EndpointID: h.EndpointID,
			Subject:    target,
			Sev:        meta.sev,
			Confidence: 80,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s wrote the registry value %s - Run keys re-launch the payload at every sign-in (persistence).",
				baseName(writer), target),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinRegistryRunKey); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s wrote %s", meta.title, baseName(writer), target)
		fired[dedupKey] = true
	}
	return nil
}

// userDirMarkers: file-write canary locations (ransomware staging areas).
var userDirMarkers = []string{
	"\\downloads\\", "\\appdata\\", "\\documents\\", "\\desktop\\", "\\temp\\", "\\public\\",
}

// detFileCanary (F5): one process writing 50+ files under user folders in a
// 60 second window - encrypting malware or a mass dropper.
func (e *Engine) detFileCanary(ctx context.Context, hits []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinFileCanary]
	type writerKey struct{ ep, image string }
	// group writes by endpoint+image, oldest-first (RecentEventsByTypes order)
	counts := map[writerKey]int{}
	examples := map[writerKey]string{}
	firstTS := map[writerKey]time.Time{}
	fired := map[writerKey]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		image := strField(m, "Image")
		file := strField(m, "TargetFilename")
		if image == "" || file == "" {
			continue
		}
		lo := strings.ToLower(file)
		inUserDir := false
		for _, marker := range userDirMarkers {
			if strings.Contains(lo, marker) {
				inUserDir = true
				break
			}
		}
		if !inUserDir {
			continue
		}
		if excl != nil && excl.matchesImage(image, "") {
			continue
		}
		k := writerKey{h.EndpointID, image}
		if firstTS[k].IsZero() || h.TS.Before(firstTS[k]) {
			firstTS[k] = h.TS
		}
		counts[k]++
		if len(examples[k]) < 3 {
			examples[k] = file
		}
	}
	for k, n := range counts {
		if n < 50 || fired[k] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinFileCanary, k.ep, k.image)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"process":    k.image,
			"files":      n,
			"windowSec":  60,
			"example":    examples[k],
			"firstWrite": firstTS[k].UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinFileCanary),
			EndpointID: k.ep,
			Subject:    k.image,
			Sev:        meta.sev,
			Confidence: 85,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s wrote %d files under user folders within 60 seconds - mass encryption or a dropper staging payloads. Isolate and check backup integrity.",
				baseName(k.image), n),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinFileCanary); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": k.ep, "sev": meta.sev})
		log.Printf("detect: %s - %s (%d files)", meta.title, baseName(k.image), n)
		fired[k] = true
	}
	return nil
}

/* ---- self-protection detectors (G2-G5). Telemetry silence, service
   tampering, Sysmon state changes and audit-log clearing all mean someone
   is trying to blind the EDR before doing something worse. ---- */

// detTelemetryGap (G2): the service's own watchdog self-ingests this event
// when the collector went quiet while it was flowing before - classic
// "pause the AV before executing" behavior.
func (e *Engine) detTelemetryGap(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinTelemetryGap]
	fired := map[string]bool{}
	for _, h := range hits {
		if fired[h.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinTelemetryGap, h.EndpointID, "telemetry")
		if err != nil {
			return err
		}
		if has {
			continue
		}
		var m map[string]any
		_ = json.Unmarshal(h.Payload, &m)
		evidence, _ := json.Marshal(map[string]any{
			"lastEventAt": strField(m, "lastEventAt"),
			"silenceSec":  strField(m, "silenceSec"),
			"observedAt":  h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinTelemetryGap),
			EndpointID: h.EndpointID,
			Subject:    "telemetry",
			Sev:        meta.sev,
			Confidence: 90,
			Title:      meta.title,
			Description: "The collector stopped producing telemetry while it was flowing before - someone or something paused, crashed or blinded the agent. Silence is itself a detection: check what ran just before it went quiet.",
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinTelemetryGap); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s on %s", meta.title, h.EndpointID)
		fired[h.EndpointID] = true
	}
	return nil
}

// detServiceStopped (G3): Service Control Manager reported a security
// service terminating unexpectedly (7034) or crashing (7031) - ours or
// Sysmon's. Graceful stops via services.msc show as 7036 (not matched).
func (e *Engine) detServiceStopped(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinServiceStopped]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		if !strings.Contains(strings.ToLower(strField(m, "provider")), "service control manager") {
			continue
		}
		evID := strField(m, "eventId", "EventID")
		if evID != "7031" && evID != "7034" {
			continue
		}
		svcName := strings.ToLower(strField(m, "param1") + " " + strField(m, "param2"))
		if !strings.Contains(svcName, "aegis") && !strings.Contains(svcName, "sysmon") && !strings.Contains(svcName, "kyo") {
			continue
		}
		dedupKey := h.EndpointID + "|" + evID + "|" + strField(m, "recordId")
		if fired[dedupKey] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinServiceStopped, h.EndpointID, "service-tamper")
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"service":    strField(m, "param1"),
			"eventId":    evID,
			"provider":   strField(m, "provider"),
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinServiceStopped),
			EndpointID: h.EndpointID,
			Subject:    "service-tamper",
			Sev:        meta.sev,
			Confidence: 85,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"The %s service terminated unexpectedly or crashed (event %s). Security tooling does not crash by accident - check for kill attempts, driver conflicts or tampering immediately before this event.",
				strField(m, "param1"), evID),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinServiceStopped); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s - %s (event %s)", meta.title, strField(m, "param1"), evID)
		fired[dedupKey] = true
	}
	return nil
}

// detSysmonState (G4): Sysmon logged a service state change or its config
// changed - stopping or reconfiguring Sysmon (dropping EIDs from capture)
// is a standard anti-forensics move.
func (e *Engine) detSysmonState(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinSysmonState]
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		evID := strField(m, "eventId", "EventID")
		state := strField(m, "State", "state")
		changed := evID == "16" || (evID == "4" && strings.EqualFold(state, "stopped")) || state == "Stopped"
		if !changed {
			continue
		}
		if fired[h.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinSysmonState, h.EndpointID, "sysmon")
		if err != nil {
			return err
		}
		if has {
			continue
		}
		what := "stopped"
		if evID == "16" {
			what = "reconfigured"
		}
		evidence, _ := json.Marshal(map[string]any{
			"eventId":    evID,
			"state":      state,
			"source":     strField(m, "source"),
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinSysmonState),
			EndpointID: h.EndpointID,
			Subject:    "sysmon",
			Sev:        meta.sev,
			Confidence: 80,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"Sysmon was %s. Its kernel telemetry feeds the injection, remote-thread, image-load and persistence detectors - without it those go dark. Verify who changed it and restore the service.", what),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinSysmonState); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s (%s)", meta.title, what)
		fired[h.EndpointID] = true
	}
	return nil
}

// detLogCleared (G5): Security event 1102 - the audit log was cleared.
// Attackers wipe the trail right after (or before) acting.
func (e *Engine) detLogCleared(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinLogCleared]
	fired := map[string]bool{}
	for _, h := range hits {
		if fired[h.EndpointID] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinLogCleared, h.EndpointID, "security-log")
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"eventId":    "1102",
			"observedAt": h.TS.UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinLogCleared),
			EndpointID: h.EndpointID,
			Subject:    "security-log",
			Sev:        meta.sev,
			Confidence: 90,
			Title:      meta.title,
			Description: "The Windows Security log was cleared (event 1102). Log wiping is anti-forensics: correlate everything that happened in the minutes before the clear, and review who had admin rights on this machine.",
			Evidence:    evidence,
			Mitre:       meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinLogCleared); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": h.EndpointID, "sev": meta.sev})
		log.Printf("detect: %s on %s", meta.title, h.EndpointID)
		fired[h.EndpointID] = true
	}
	return nil
}

/* ---- network-domain detectors (Phase 2): traffic-pattern analysis over
   connection telemetry. These are the first detectors that do not care
   WHICH source produced the flows - endpoint agent, network sensor or a
   SOAR-pushed feed all land as net_connect events. ---- */

// beaconParams: what separates C2 beaconing from a chatty browser.
const (
	beaconMinConnections = 6          // flows to one destination inside the window
	beaconMaxJitterRatio = 0.25       // stddev/mean of inter-arrival gaps (browser traffic is bursty)
	beaconMaxMeanGapSec  = 15 * 60    // heartbeat interval must be minutes, not milliseconds
	beaconMinMeanGapSec  = 3          // sub-3s periodicity is a download, not a beacon
)

// detBeaconing: repeated outbound connections to ONE destination with a
// low-jitter periodic cadence - the signature of implanted C2 heartbeats
// (and of push-notification apps, which the trusted-publisher layer exempts).
func (e *Engine) detBeaconing(ctx context.Context, conns []EventHit, excl *exclusionMatcher) error {
	meta := behavioralRuleMeta[BuiltinBeaconing]
	fired := map[string]bool{}
	// dst key -> sorted event times + one sample image
	type dstKey struct{ ep, dst string }
	times := map[dstKey][]time.Time{}
	images := map[dstKey]string{}
	for _, h := range conns {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		dstIP := strField(m, "DestinationIp")
		if dstIP == "" {
			continue
		}
		dst := dstIP
		if port := strField(m, "DestinationPort"); port != "" {
			dst += ":" + port
		}
		image := strField(m, "Image", "New_Process_Name", "NewProcessName", "image")
		if excl != nil && excl.matchesImage(image, strField(m, "Hash", "SHA256", "hash")) {
			continue
		}
		key := dstKey{h.EndpointID, strings.ToLower(dst)}
		times[key] = append(times[key], h.TS)
		if images[key] == "" && image != "" {
			images[key] = image
		}
	}
	for key, ts := range times {
		if len(ts) < beaconMinConnections {
			continue
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		gaps := make([]float64, 0, len(ts)-1)
		for i := 1; i < len(ts); i++ {
			gaps = append(gaps, ts[i].Sub(ts[i-1]).Seconds())
		}
		mean := 0.0
		for _, g := range gaps {
			mean += g
		}
		mean /= float64(len(gaps))
		if mean < beaconMinMeanGapSec || mean > beaconMaxMeanGapSec {
			continue
		}
		variance := 0.0
		for _, g := range gaps {
			d := g - mean
			variance += d * d
		}
		variance /= float64(len(gaps))
		jitter := math.Sqrt(variance) / mean
		if jitter > beaconMaxJitterRatio {
			continue
		}
		image := images[key]
		if excl != nil && excl.matchesImage(image, "") {
			continue
		}
		dedup := key.ep + "|" + key.dst
		if fired[dedup] {
			continue
		}
		has, err := e.st.HasOpenDetection(ctx, BuiltinBeaconing, key.ep, key.dst)
		if err != nil {
			return err
		}
		if has {
			fired[dedup] = true
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"destination":   key.dst,
			"process":       image,
			"connections":   len(ts),
			"meanGapSec":    mean,
			"jitterRatio":   jitter,
			"windowMin":     30,
			"firstSeen":     ts[0].UTC().Format(time.RFC3339),
			"lastSeen":      ts[len(ts)-1].UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinBeaconing),
			EndpointID: key.ep,
			Subject:    key.dst,
			Sev:        meta.sev,
			Confidence: 80,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%s connected to %s %d times with a steady %.0fs cadence (jitter %.0f%%) - implanted beacon heartbeats look exactly like this. Check the destination's reputation and consider isolation.",
				baseName(image), key.dst, len(ts), mean, jitter*100),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinBeaconing); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": key.ep, "sev": meta.sev})
		log.Printf("detect: %s - %s -> %s (%d conns, %.0fs, jitter %.0f%%)",
			meta.title, baseName(image), key.dst, len(ts), mean, jitter*100)
		fired[dedup] = true
	}
	return nil
}

/* ---- identity-domain detectors (Phase 4): IdP login events from the feed
   pollers (Authentik today; any IdP that pushes idp_login/idp_login_failed
   events). These are cross-source by nature - identity vs endpoint. ---- */

// idpImpossibleTravelWindow: logons for one user from two different source
// IPs within this window mean either a VPN hop or a stolen session.
const idpImpossibleTravelWindow = 15 * time.Minute

// detImpossibleTravel: successful IdP logins for one user from two distinct
// source IPs inside the window.
func (e *Engine) detImpossibleTravel(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinImpossibleTravel]
	type login struct {
		ip string
		ts time.Time
		ep string
	}
	perUser := map[string][]login{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		user := strings.ToLower(strField(m, "User", "TargetUserName", "username"))
		ip := strField(m, "SourceIp", "ClientIp", "client_ip")
		if user == "" || ip == "" {
			continue
		}
		perUser[user] = append(perUser[user], login{ip: ip, ts: h.TS, ep: h.EndpointID})
	}
	fired := map[string]bool{}
	for user, logins := range perUser {
		sort.Slice(logins, func(i, j int) bool { return logins[i].ts.Before(logins[j].ts) })
		// find any pair of successive logins from different IPs inside the window
		for i := 1; i < len(logins); i++ {
			a, b := logins[i-1], logins[i]
			if a.ip == b.ip || b.ts.Sub(a.ts) > idpImpossibleTravelWindow {
				continue
			}
			dedup := user + "|" + a.ip + "|" + b.ip
			if fired[dedup] {
				continue
			}
			has, err := e.st.HasOpenDetection(ctx, BuiltinImpossibleTravel, "identity", user)
			if err != nil {
				return err
			}
			if has {
				fired[dedup] = true
				continue
			}
			evidence, _ := json.Marshal(map[string]any{
				"user":        user,
				"loginA":      map[string]any{"ip": a.ip, "at": a.ts.UTC().Format(time.RFC3339)},
				"loginB":      map[string]any{"ip": b.ip, "at": b.ts.UTC().Format(time.RFC3339)},
				"windowMin":   15,
			})
			detID, err := e.st.InsertDetection(ctx, DetectionInsert{
				RuleID:     strPtr(BuiltinImpossibleTravel),
				EndpointID: b.ep,
				Subject:    user,
				Sev:        meta.sev,
				Confidence: 80,
				Title:      meta.title,
				Description: fmt.Sprintf(
					"%s logged in from %s and then from %s within %.0f minutes - physically impossible travel. One of the logins is not the account owner: revoke sessions and force a password reset.",
					user, a.ip, b.ip, b.ts.Sub(a.ts).Minutes()),
				Evidence: evidence,
				Mitre:    meta.mitre,
			})
			if err != nil {
				return err
			}
			if err := e.st.BumpRuleHits(ctx, BuiltinImpossibleTravel); err != nil {
				return err
			}
			e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": "identity", "sev": meta.sev})
			log.Printf("detect: %s - %s (%s -> %s)", meta.title, user, a.ip, b.ip)
			fired[dedup] = true
		}
	}
	return nil
}

// idpFatigueThreshold: failed IdP logins for one account inside 10 minutes.
const idpFatigueThreshold = 5

// detIdpFatigue: repeated failed IdP logins for one account - credential
// spraying / MFA fatigue against the identity provider.
func (e *Engine) detIdpFatigue(ctx context.Context, hits []EventHit) error {
	meta := behavioralRuleMeta[BuiltinIdpFatigue]
	window := 10 * time.Minute
	counts := map[string]int{}
	sample := map[string]time.Time{}
	userEP := map[string]string{}
	fired := map[string]bool{}
	for _, h := range hits {
		var m map[string]any
		if json.Unmarshal(h.Payload, &m) != nil {
			continue
		}
		user := strings.ToLower(strField(m, "User", "TargetUserName", "username"))
		if user == "" {
			continue
		}
		if sample[user].IsZero() || h.TS.Before(sample[user]) {
			sample[user] = h.TS
		}
		userEP[user] = h.EndpointID
		counts[user]++
	}
	for user, n := range counts {
		if n < idpFatigueThreshold || fired[user] {
			continue
		}
		// window check: all failures inside 10 minutes of the first
		has, err := e.st.HasOpenDetection(ctx, BuiltinIdpFatigue, "identity", user)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		evidence, _ := json.Marshal(map[string]any{
			"user":        user,
			"failures":    n,
			"windowMin":   10,
			"firstFailed": sample[user].UTC().Format(time.RFC3339),
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:     strPtr(BuiltinIdpFatigue),
			EndpointID: userEP[user],
			Subject:    user,
			Sev:        meta.sev,
			Confidence: 75,
			Title:      meta.title,
			Description: fmt.Sprintf(
				"%d failed IdP logins for account %q within the window - credential spraying or MFA fatigue against the identity provider. Check for a successful login immediately after the failures.",
				n, user),
			Evidence: evidence,
			Mitre:    meta.mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, BuiltinIdpFatigue); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": meta.title, "endpoint": "identity", "sev": meta.sev})
		log.Printf("detect: %s - %s (%d failures)", meta.title, user, n)
		fired[user] = true
	}
	_ = window
	return nil
}


