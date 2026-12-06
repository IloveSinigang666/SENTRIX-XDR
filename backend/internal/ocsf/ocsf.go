// Package ocsf maps Kyo EDR event types to the Open Cybersecurity Schema
// Framework (OCSF) class/activity model. Every source (endpoint agent,
// network, identity, cloud) normalizes into this shape so cross-domain
// correlation and SOAR fan-out speak one language.
//
// The mapping intentionally covers the classes the EDR can produce today and
// the ones planned for later phases (email, cloud audit) - phases 2/4/6 fill
// those sources in without changing the schema.
package ocsf

import (
	"encoding/json"
	"strings"
)

// OCSF class identifiers (category.class_uid).
const (
	ClassFileSystemActivity = 1001
	ClassKernelActivity     = 1002
	ClassMemoryActivity     = 1003
	ClassModuleActivity     = 1004
	ClassProcessActivity    = 1005
	ClassScheduledJob       = 1006
	ClassScriptingActivity  = 1007
	ClassSystemActivity     = 1008
	ClassAuthentication     = 3002
	ClassUserActivity       = 3003
	ClassNetworkActivity    = 4001
	ClassHTTPActivity       = 4002
	ClassDNSActivity        = 4003
	ClassEmailActivity      = 4004
)

var classNames = map[int]string{
	ClassFileSystemActivity: "File System Activity",
	ClassKernelActivity:     "Kernel Activity",
	ClassMemoryActivity:     "Memory Activity",
	ClassModuleActivity:     "Module Activity",
	ClassProcessActivity:    "Process Activity",
	ClassScheduledJob:       "Scheduled Job Activity",
	ClassScriptingActivity:  "Scripting Activity",
	ClassSystemActivity:     "System Activity",
	ClassAuthentication:     "Authentication",
	ClassUserActivity:       "User Activity",
	ClassNetworkActivity:    "Network Activity",
	ClassHTTPActivity:       "HTTP Activity",
	ClassDNSActivity:        "DNS Activity",
	ClassEmailActivity:      "Email Activity",
}

// OCSF activity identifiers per class (subset actually used).
const (
	ActivityUnknown = 0
	ActivityCreate  = 1
	ActivityDelete  = 3
	ActivityTraffic = 5
	ActivityLogon   = 1
	ActivityLogoff  = 2
	ActivityFailed  = 9
	ActivityClear   = 8
)

// Event is the normalized OCSF envelope the API and SOAR export use.
type Event struct {
	ClassUID    int            `json:"class_uid"`
	ClassName   string         `json:"class_name"`
	ActivityID  int            `json:"activity_id"`
	Activity    string         `json:"activity"`
	TypeName    string         `json:"type_name"` // "<ClassName>/<Activity>"
	SeverityID  int            `json:"severity_id"`
	Severity    string         `json:"severity"`
	ActorUser   string         `json:"actor.user,omitempty"`
	ProcessName string         `json:"process.name,omitempty"`
	CmdLine     string         `json:"process.cmd_line,omitempty"`
	SrcIP       string         `json:"src_endpoint.ip,omitempty"`
	DstIP       string         `json:"dst_endpoint.ip,omitempty"`
	DstPort     string         `json:"dst_endpoint.port,omitempty"`
	Domain      string         `json:"domain,omitempty"`
	FileName    string         `json:"file.name,omitempty"`
	FilePath    string         `json:"file.path,omitempty"`
	Hostname    string         `json:"metadata.hostname,omitempty"`
	Raw         map[string]any `json:"-"`
}

// activityName resolves a class+activity pair to its label. ActivityCreate
// and ActivityLogon share id 1 - the class disambiguates.
func activityName(classUID, activityID int) string {
	if activityID == ActivityCreate {
		if classUID == ClassAuthentication {
			return "Logon"
		}
		return "Create"
	}
	switch activityID {
	case ActivityDelete:
		return "Delete"
	case ActivityTraffic:
		return "Traffic"
	case ActivityLogoff:
		return "Logoff"
	case ActivityFailed:
		return "Failed"
	case ActivityClear:
		return "Clear"
	}
	return "Unknown"
}

// classify maps one Kyo event type to its OCSF class + activity.
func classify(eventType string) (classUID, activityID int) {
	switch eventType {
	case "process_create", "process_snapshot":
		return ClassProcessActivity, ActivityCreate
	case "process_terminate":
		return ClassProcessActivity, ActivityDelete
	case "remote_thread", "process_access", "process_hiding", "process_tamper":
		return ClassProcessActivity, ActivityUnknown
	case "net_connect":
		return ClassNetworkActivity, ActivityTraffic
	case "dns_query":
		return ClassDNSActivity, ActivityUnknown
	case "file_write", "file_delete", "file_delete_detected", "file_time":
		return ClassFileSystemActivity, ActivityUnknown
	case "registry_event":
		return ClassSystemActivity, ActivityUnknown
	case "image_load", "driver_load", "file_stream":
		return ClassModuleActivity, ActivityCreate
	case "logon", "idp_login":
		return ClassAuthentication, ActivityLogon
	case "logon_failed", "idp_login_failed":
		return ClassAuthentication, ActivityFailed
	case "logoff", "idp_logout":
		return ClassAuthentication, ActivityLogoff
	case "logon_explicit":
		return ClassAuthentication, ActivityLogon
	case "email_received":
		return ClassEmailActivity, ActivityCreate
	case "idp_event":
		return ClassAuthentication, ActivityUnknown
	case "audit_cleared":
		return ClassSystemActivity, ActivityClear
	case "service_installed", "sched_task":
		return ClassScheduledJob, ActivityCreate
	case "sysmon_state", "sysmon_config", "telemetry_gap", "system_event", "app_event", "security_event":
		return ClassSystemActivity, ActivityUnknown
	case "wmi_filter", "wmi_consumer", "wmi_binding", "pipe_created", "clipboard":
		return ClassSystemActivity, ActivityCreate
	}
	return ClassSystemActivity, ActivityUnknown
}

// Map converts one stored event (type + payload) to the OCSF envelope.
// hostname is the endpoint's hostname (metadata). severity comes from the
// detection when mapped at alert time, else informational (1).
func Map(eventType string, payload []byte, hostname string) Event {
	classUID, activityID := classify(eventType)
	ev := Event{
		ClassUID:   classUID,
		ClassName:  classNames[classUID],
		ActivityID: activityID,
		Activity:   activityName(classUID, activityID),
		SeverityID: 1,
		Severity:   "informational",
		Hostname:   hostname,
		TypeName:   classNames[classUID] + "/" + activityName(classUID, activityID),
	}
	var m map[string]any
	if json.Unmarshal(payload, &m) != nil {
		return ev
	}
	ev.Raw = m
	ev.ActorUser = first(m, "User", "SubjectUserName", "TargetUserName", "SourceImage_user")
	ev.ProcessName = first(m, "Image", "SourceImage", "TargetImage")
	ev.CmdLine = first(m, "CommandLine", "Process_Command_Line")
	ev.SrcIP = first(m, "SourceIp", "LocalIp")
	ev.DstIP = first(m, "DestinationIp")
	ev.DstPort = first(m, "DestinationPort")
	ev.Domain = first(m, "QueryName", "DestinationHostname")
	file := first(m, "TargetFilename", "ImageLoaded", "TargetObject")
	ev.FileName = base(file)
	ev.FilePath = file
	if c := first(m, "computer"); c != "" {
		ev.Hostname = c
	}
	return ev
}

// ExtractEntityKeys returns the entity keys an event touches, in the
// "type:key" form (user/ip/domain; hosts are already first-class endpoints).
// The stores persist these links for the entity graph. Loopback and empty
// values are skipped.
func ExtractEntityKeys(eventType string, payload []byte) []string {
	var m map[string]any
	if json.Unmarshal(payload, &m) != nil {
		return nil
	}
	seen := map[string]bool{}
	add := func(k string) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
	}
	if u := first(m, "User", "SubjectUserName", "TargetUserName"); u != "" {
		add("user:" + strings.ToLower(u))
	}
	for _, f := range []string{"DestinationIp", "SourceIp"} {
		if ip := first(m, f); ip != "" && ip != "127.0.0.1" && ip != "::1" && ip != "0.0.0.0" {
			add("ip:" + strings.ToLower(ip))
		}
	}
	if d := first(m, "QueryName", "DestinationHostname"); d != "" {
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		if d != "" && !strings.HasSuffix(d, ".microsoft.com") && !strings.HasSuffix(d, ".windows.com") {
			add("domain:" + d)
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	return keys
}

// EntityKeysFromEvidence extracts entity keys from a detection's evidence
// payload, recursing into nested objects and arrays (evidence shapes vary by
// detector). Used by the cross-endpoint correlator to link detections that
// touch the same user/IP/domain.
func EntityKeysFromEvidence(evidence []byte) []string {
	var v any
	if json.Unmarshal(evidence, &v) != nil {
		return nil
	}
	seen := map[string]bool{}
	add := func(kind, val string) {
		val = strings.TrimSpace(val)
		if val == "" || seen[kind+":"+strings.ToLower(val)] {
			return
		}
		seen[kind+":"+strings.ToLower(val)] = true
	}
	var walk func(node any)
	walk = func(node any) {
		switch x := node.(type) {
		case map[string]any:
			for k, val := range x {
				if s, ok := val.(string); ok {
					switch strings.ToLower(k) {
					case "user", "subjectusername", "targetusername", "targetaccount", "actor":
						add("user", s)
					case "destinationip", "sourceip", "ioc", "destination", "dst":
						if netLike(s) {
							add("ip", s)
						}
					case "queryname", "destinationhostname", "domain":
						add("domain", strings.TrimSuffix(strings.ToLower(s), "."))
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(v)
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	return keys
}

// netLike filters evidence values that look like IPs (ioc entries may be
// domains or hashes too - only IPs become ip: entities here).
func netLike(s string) bool {
	if s == "" || s == "127.0.0.1" || s == "::1" || s == "0.0.0.0" {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func first(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				if x != "" {
					return x
				}
			case float64:
				trimmed := strings.TrimRight(strings.TrimRight(
					strings.TrimPrefix(jsonNumber(x), "0"), "0"), ".")
				return trimmed
			}
		}
	}
	return ""
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func base(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		return path[i+1:]
	}
	return path
}
