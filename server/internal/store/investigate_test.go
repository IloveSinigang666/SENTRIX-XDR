package store

import (
	"encoding/json"
	"testing"
)

// graphPayload unmarshals a JSON object the same way ProcessGraph does
// (float64 numbers, string EventData values).
func graphPayload(t *testing.T, s string) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return p
}

// Agent snapshot payload: decimal Pid/ParentPid, full Image paths.
func TestProcKeysSnapshot(t *testing.T) {
	p := graphPayload(t, `{"Image":"C:\\Windows\\System32\\notepad.exe",
		"ParentImage":"C:\\Windows\\explorer.exe","Pid":1234,"ParentPid":776,
		"User":"CORP\\jdoe","source":"process_snapshot","snapshot":true}`)
	if got, want := procKey(p), "pid:1234"; got != want {
		t.Errorf("procKey = %q, want %q", got, want)
	}
	if got, want := parentKey(p), "pid:776"; got != want {
		t.Errorf("parentKey = %q, want %q", got, want)
	}
	n := buildGraphNode(procKey(p), p, "")
	if n.PID != "1234" || n.Image != "notepad.exe" || n.Path != `C:\Windows\System32\notepad.exe` {
		t.Errorf("node = %+v", n)
	}
	if n.User != `CORP\jdoe` {
		t.Errorf("User = %q, want CORP\\jdoe (snapshot user must not be recomposed)", n.User)
	}
}

// Sysmon EID 1 payload: decimal string ProcessId/ParentProcessId, Image/ParentImage.
func TestProcKeysSysmon(t *testing.T) {
	p := graphPayload(t, `{"Image":"C:\\Windows\\System32\\cmd.exe","ProcessId":"4848",
		"ParentProcessId":"776","ParentImage":"C:\\Windows\\explorer.exe",
		"User":"CORP\\jdoe","UtcTime":"2026-12-02 10:00:00.123"}`)
	if got, want := procKey(p), "pid:4848"; got != want {
		t.Errorf("procKey = %q, want %q", got, want)
	}
	if got, want := parentKey(p), "pid:776"; got != want {
		t.Errorf("parentKey = %q, want %q", got, want)
	}
	n := buildGraphNode(procKey(p), p, "2026-12-02T09:00:00.000Z")
	if n.PID != "4848" || n.Image != "cmd.exe" {
		t.Errorf("node = %+v", n)
	}
	// Payload UtcTime wins over the event ts fallback.
	if n.Started != "2026-12-02 10:00:00.123" {
		t.Errorf("Started = %q, want payload UtcTime", n.Started)
	}
}

// 4688 payload: NewProcessId/NewProcessName are the child (hex PIDs);
// ProcessId/ProcessName are the CREATING process; account is split across
// SubjectDomainName + SubjectUserName.
func TestProcKeys4688(t *testing.T) {
	p := graphPayload(t, `{"NewProcessId":"0x55f8","NewProcessName":"C:\\Windows\\System32\\cmd.exe",
		"ProcessId":"0x1a4","ProcessName":"C:\\Windows\\explorer.exe",
		"CommandLine":"cmd /c whoami","SubjectUserName":"jdoe","SubjectDomainName":"CORP"}`)
	if got, want := procKey(p), "pid:22008"; got != want { // 0x55f8 = 22008
		t.Errorf("procKey = %q, want %q", got, want)
	}
	if got, want := parentKey(p), "pid:420"; got != want { // 0x1a4 = 420
		t.Errorf("parentKey = %q, want %q", got, want)
	}
	n := buildGraphNode(procKey(p), p, "2026-12-02T10:00:00.000Z")
	if n.PID != "22008" || n.Image != "cmd.exe" || n.Path != `C:\Windows\System32\cmd.exe` {
		t.Errorf("node = %+v", n)
	}
	if n.User != `CORP\jdoe` {
		t.Errorf("User = %q, want CORP\\jdoe", n.User)
	}
	if n.Cmdline != "cmd /c whoami" {
		t.Errorf("Cmdline = %q", n.Cmdline)
	}
	// No start time in the payload — the event ts fallback must be used.
	if n.Started != "2026-12-02T10:00:00.000Z" {
		t.Errorf("Started = %q, want event ts fallback", n.Started)
	}
	if riskFor(n) != "high" {
		t.Errorf("riskFor(cmd.exe) = %q, want high", riskFor(n))
	}
}

// A parent missing from the window is materialised from the child's payload.
func TestPlaceholderGraphNode4688(t *testing.T) {
	p := graphPayload(t, `{"NewProcessId":"0x55f8","NewProcessName":"C:\\Windows\\System32\\cmd.exe",
		"ProcessId":"0x1a4","ProcessName":"C:\\Windows\\explorer.exe"}`)
	key := parentKey(p) // pid:420
	n := placeholderGraphNode(key, p)
	if n.ID != "pid:420" || n.PID != "420" || n.Image != "explorer.exe" {
		t.Errorf("placeholder = %+v", n)
	}
	if n.Count != 0 {
		t.Errorf("placeholder Count = %d, want 0", n.Count)
	}
}

// Windows 11 4688 carries the creator's image in "ParentProcessName"
// (the classic "ProcessName" field is absent on that schema).
func TestParentKey4688NewSchema(t *testing.T) {
	p := graphPayload(t, `{"NewProcessId":"0xd9c","NewProcessName":"C:\\Program Files\\Git\\mingw64\\bin\\git.exe",
		"ProcessId":"0x552c","ParentProcessName":"C:\\Program Files\\Git\\cmd\\git.exe"}`)
	if got, want := parentKey(p), "pid:21804"; got != want { // 0x552c = 21804
		t.Errorf("parentKey = %q, want %q", got, want)
	}
	ph := placeholderGraphNode(parentKey(p), p)
	if ph.Image != "git.exe" || ph.Path != `C:\Program Files\Git\cmd\git.exe` {
		t.Errorf("placeholder = %+v", ph)
	}
}

// Imageless placeholders are backfilled from history: newest event wins, and
// the node's own creation event beats a creator-side mention.
func TestApplyPlaceholderNames(t *testing.T) {
	nodes := map[string]*GraphNode{
		"pid:1228": {ID: "pid:1228", PID: "1228", Count: 0},   // resolvable via creator mention
		"pid:3192": {ID: "pid:3192", PID: "3192", Count: 0},   // resolvable via own event
		"pid:9999": {ID: "pid:9999", PID: "9999", Count: 0},   // no traces anywhere
		"pid:1111": {ID: "pid:1111", PID: "1111", Image: "keep.exe", Count: 2}, // already named
	}
	// newest-first order, like the SQL ORDER BY ts DESC
	payloads := []map[string]any{
		graphPayload(t, `{"Pid":1111,"Image":"C:\\old\\keep.exe"}`),
		graphPayload(t, `{"Pid":3192,"Image":"C:\\newer\\git.exe"}`),        // newest own event must win
		graphPayload(t, `{"Pid":3192,"Image":"C:\\older\\git.exe"}`),        // older own event
		graphPayload(t, `{"NewProcessId":"0x6ec","NewProcessName":"C:\\Windows\\System32\\wininit.exe","ProcessId":"0x4cc","ParentProcessName":"C:\\Windows\\System32\\smss.exe"}`),
		graphPayload(t, `{"Pid":555,"Image":"C:\\Windows\\notepad.exe"}`), // unrelated
	}
	applyPlaceholderNames(nodes, payloads)
	if nodes["pid:1228"].Image != "smss.exe" {
		t.Errorf("1228 = %q, want smss.exe via creator mention (hex decode)", nodes["pid:1228"].Image)
	}
	if nodes["pid:3192"].Image != "git.exe" || nodes["pid:3192"].Path != `C:\newer\git.exe` {
		t.Errorf("3192 = %+v, want newest own event", nodes["pid:3192"])
	}
	if nodes["pid:9999"].Image != "" {
		t.Errorf("9999 = %q, want still unknown", nodes["pid:9999"].Image)
	}
	if nodes["pid:1111"].Image != "keep.exe" {
		t.Errorf("1111 = %q, want untouched", nodes["pid:1111"].Image)
	}
}

func TestDecStr(t *testing.T) {
	cases := map[string]string{
		"0x55f8": "22008", "0X10": "16", "4848": "4848",
		"0x0": "0", "notahex": "notahex", "0x": "0x",
	}
	for in, want := range cases {
		if got := decStr(in); got != want {
			t.Errorf("decStr(%q) = %q, want %q", in, got, want)
		}
	}
}
