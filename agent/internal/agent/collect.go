package agent

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"

	"aegis/agent/internal/wel"
)

// InEvent mirrors the API's ingest DTO (server/internal/store EventIn).
type InEvent struct {
	EndpointID string         `json:"endpointId"`
	TS         *time.Time     `json:"ts,omitempty"`
	Type       string         `json:"type"`
	Label      string         `json:"label"`
	Payload    map[string]any `json:"payload"`
}

type Channel struct {
	Name string
	Kind string // sysmon | security | system | application
}

// DefaultChannels: Sysmon first ( richest), then Windows Security audit,
// then generic channels so every machine produces telemetry.
var DefaultChannels = []Channel{
	{Name: "Microsoft-Windows-Sysmon/Operational", Kind: "sysmon"},
	{Name: "Security", Kind: "security"},
	{Name: "System", Kind: "system"},
	{Name: "Application", Kind: "application"},
}

var sysmonTypes = map[uint32]string{
	1: "process_create", 2: "file_time", 3: "net_connect", 4: "sysmon_state",
	5: "process_terminate", 6: "driver_load", 7: "image_load", 8: "remote_thread",
	9: "raw_access", 10: "process_access", 11: "file_write", 12: "registry_event",
	13: "registry_event", 14: "registry_event", 15: "file_stream", 16: "sysmon_config",
	17: "pipe_created", 18: "pipe_created", 19: "wmi_filter", 20: "wmi_consumer",
	21: "wmi_binding", 22: "dns_query", 23: "file_delete", 24: "clipboard",
	25: "process_tamper", 26: "file_delete_detected", 27: "file_block", 28: "proc_block",
}

var securityTypes = map[uint32]string{
	4624: "logon", 4625: "logon_failed", 4634: "logoff", 4648: "logon_explicit",
	4672: "special_logon", 4688: "process_create", 4698: "sched_task",
	4720: "account_created", 4722: "account_enabled", 4724: "pwd_reset",
	4726: "account_deleted", 4732: "group_member_added", 4733: "group_member_removed",
	1102: "audit_cleared", 7045: "service_installed",
}

func eventType(kind string, id uint32) string {
	switch kind {
	case "sysmon":
		if t, ok := sysmonTypes[id]; ok {
			return t
		}
		return "sysmon_event"
	case "security":
		if t, ok := securityTypes[id]; ok {
			return t
		}
		return "security_event"
	case "system":
		return "system_event"
	default:
		return "app_event"
	}
}

// Collector reads new records from a channel, bookmarking by EventRecordID.
type Collector struct {
	Channel  Channel
	Backfill int // initial recent records on first run
	Max      int // per-cycle cap
	// ExcludeIDs filters Event IDs out at the query level (wevt XPath), so
	// noisy-but-low-value events never reach ingest. Default: WFP allow (5156)
	// duplicates the agent's own net_connect telemetry at ~10k/day.
	ExcludeIDs []uint32
}

// Collect returns new events oldest-first and the updated bookmark (the
// highest EventRecordID seen, so re-reads never resend old records).
func (c Collector) Collect(bookmark uint64) ([]InEvent, uint64, error) {
	conds := []string{}
	if bookmark > 0 {
		conds = append(conds, fmt.Sprintf("EventRecordID > %d", bookmark))
	}
	for _, id := range c.ExcludeIDs {
		conds = append(conds, fmt.Sprintf("EventID != %d", id))
	}
	xpath := ""
	if len(conds) > 0 {
		xpath = "*[System[" + strings.Join(conds, " and ") + "]]"
	}
	q, err := wel.Query(c.Channel.Name, xpath, bookmark == 0)
	if err != nil && len(c.ExcludeIDs) > 0 {
		// XPath rejected (wevt builds vary) — safety net: fall back to the
		// bookmark-only query. Noisy-but-labeled beats blind.
		q, err = wel.Query(c.Channel.Name,
			fmt.Sprintf("*[System[(EventRecordID > %d)]]", bookmark), bookmark == 0)
	}
	if err != nil {
		return nil, bookmark, err
	}
	defer q.Close()

	handles, err := q.Next(uint32(c.max(bookmark)))
	if err != nil {
		return nil, bookmark, err
	}
	defer wel.Free(handles)

	events := make([]InEvent, 0, len(handles))
	newBM := bookmark
	for _, h := range handles {
		xmlStr, err := wel.RenderXML(h)
		if err != nil {
			continue
		}
		var ev wel.Event
		if err := xml.Unmarshal([]byte(xmlStr), &ev); err != nil {
			continue
		}
		if ev.System.EventRecordID <= newBM {
			continue // already ingested (reverse-direction safety net)
		}
		if ev.System.EventRecordID > newBM {
			newBM = ev.System.EventRecordID
		}

		ie := InEvent{
			Type:    eventType(c.Channel.Kind, ev.System.EventID.Value),
			Payload: ev.Payload(),
		}
		if ts, err := time.Parse(time.RFC3339Nano, ev.System.TimeCreated.SystemTime); err == nil {
			ie.TS = &ts
		}
		ie.Label = humanLabel(c.Channel.Kind, &ev)
		events = append(events, ie)
	}

	if bookmark == 0 && c.Backfill > 0 && len(events) > c.Backfill {
		// First run: keep only the most recent Backfill records (events are
		// oldest-first; trim the front).
		trim := len(events) - c.Backfill
		events = events[trim:]
	}
	return events, newBM, nil
}

func (c Collector) max(bookmark uint64) int {
	if bookmark == 0 && c.Backfill > 0 {
		return c.Backfill * 2 // over-read in reverse then trim
	}
	if c.Max > 0 {
		return c.Max
	}
	return 500
}

func humanLabel(kind string, ev *wel.Event) string {
	switch kind {
	case "sysmon":
		switch ev.System.EventID.Value {
		case 1:
			return ev.Field("Image") + " " + truncate(ev.Field("CommandLine"), 160)
		case 3:
			return ev.Field("Image") + " -> " + ev.Field("DestinationIp") + ":" + ev.Field("DestinationPort")
		case 11:
			return "write " + ev.Field("TargetFilename")
		case 22:
			return ev.Field("QueryName") + " (" + ev.Field("QueryResults") + ")"
		case 10:
			return ev.Field("SourceImage") + " -> " + ev.Field("TargetImage")
		default:
			return genericLabel(ev)
		}
	case "security":
		switch ev.System.EventID.Value {
		case 4688:
			// Process creation: show the new process + command line
			return truncate(ev.Field("NewProcessName"), 90) + " " + truncate(ev.Field("CommandLine"), 120)
		case 4689:
			return "process exit: " + ev.Field("ProcessName")
		case 4624, 4625, 4634:
			// logon / logon failed / logoff — account + logon type
			return ev.Field("TargetUserName") + " (" + ev.Field("LogonType") + ")"
		case 4648:
			// explicit-credential logon: who used which account
			return ev.Field("SubjectUserName") + " as " + ev.Field("TargetUserName")
		case 4672:
			return "special privileges: " + ev.Field("TargetUserName")
		case 4720:
			return "account created: " + ev.Field("TargetUserName")
		case 4722:
			return "account enabled: " + ev.Field("TargetUserName")
		case 4724:
			return "password reset: " + ev.Field("TargetUserName")
		case 4726:
			return "account deleted: " + ev.Field("TargetUserName")
		case 4732:
			return "member added to " + ev.Field("TargetUserName") + ": " + ev.Field("MemberName")
		case 4733:
			return "member removed from " + ev.Field("TargetUserName") + ": " + ev.Field("MemberName")
		case 4798:
			return "group enum: " + ev.Field("TargetUserName") + " by " + ev.Field("SubjectUserName")
		case 4799:
			return "group members: " + ev.Field("TargetUserName")
		case 1102:
			return "audit log cleared by " + ev.Field("SubjectUserName")
		case 4698:
			return "scheduled task created: " + ev.Field("TaskName")
		case 4663, 4656:
			return "object access: " + ev.Field("ObjectName") + " by " + imgBase(ev.Field("ProcessName"))
		case 5140:
			return "share connect: " + ev.Field("ShareName") + " from " + ev.Field("IpAddress")
		case 5145:
			return "share check: " + ev.Field("ShareName") + " " + ev.Field("RelativeTargetName")
		case 5154:
			return "wfp permit " + imgBase(ev.Field("Application")) + " (" + ev.Field("RuleName") + ")"
		case 5156:
			// Windows Filtering Platform: connection allowed (very chatty —
			// excluded by default, see Collector.ExcludeIDs)
			return "tcp allow " + imgBase(ev.Field("Application")) + " -> " + ev.Field("DestinationIp") + ":" + ev.Field("DestinationPort")
		case 5157:
			return "tcp blocked " + imgBase(ev.Field("Application")) + " -> " + ev.Field("DestinationIp") + ":" + ev.Field("DestinationPort")
		case 5158:
			return "bind blocked " + imgBase(ev.Field("Application")) + " port " + ev.Field("DestinationPort")
		case 5379:
			return "credential read: " + ev.Field("TargetName")
		default:
			// never emit an empty " ()" label — generic builder uses the
			// first non-empty EventData values
			return genericLabel(ev)
		}
	default:
		return genericLabel(ev)
	}
}

// genericLabel builds a readable line from provider + EventData values
// (RenderingInfo messages are frequently absent from raw XML output).
func genericLabel(ev *wel.Event) string {
	if ev.Rendering != "" {
		return truncate(ev.Rendering, 160)
	}
	parts := make([]string, 0, 3)
	for _, d := range ev.EventData.Data {
		if d.Value != "" {
			parts = append(parts, d.Value)
			if len(parts) == 3 {
				break
			}
		}
	}
	if len(parts) == 0 {
		return ev.System.Provider.Name + " · event " + itoa(ev.System.EventID.Value)
	}
	return ev.System.Provider.Name + ": " + truncate(strings.Join(parts, " · "), 140)
}

func itoa(v uint32) string {
	return strconv.FormatUint(uint64(v), 10)
}

// imgBase returns the filename part of an image path (either separator).
func imgBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
