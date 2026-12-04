package agent

// Dual-source process enumeration: NtQuerySystemInformation walks the kernel's
// EPROCESS list through a different code path than Toolhelp32 snapshots. A
// process visible to one API but missing from the other is hiding from user-
// mode inspection (API-hooking rootkits, name-based evasion). Two consecutive
// scans must agree before an event fires, so PID-reuse races do not alert.

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ntdll = windows.NewLazySystemDLL("ntdll.dll")
var procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")

// SystemProcessInformation class + x64 offsets into SYSTEM_PROCESS_INFORMATION.
const (
	systemProcessInformation = 5
	statusInfoLengthMismatch = 0xC0000004

	spiNextEntryOffset = 0x00
	spiImageNameLen    = 0x38 // UNICODE_STRING.Length (uint16)
	spiImageNameBuf    = 0x40 // UNICODE_STRING.Buffer (pointer, x64)
	spiUniqueProcessID = 0x50 // HANDLE (pointer-sized, x64)
	spiEntryMinSize    = 0x58
)

// ntQueryProcesses returns the kernel's live pid -> image-name table via
// NtQuerySystemInformation. Image names may be empty for protected entries;
// the pid is still meaningful. System Idle (0) and System (4) are excluded -
// Toolhelp names them differently and they are never interesting.
func ntQueryProcesses() (map[uint32]string, error) {
	size := uint32(1 << 20)
	var buf []byte
	for attempt := 0; attempt < 5; attempt++ {
		buf = make([]byte, size)
		var ret uint32
		status, _, _ := procNtQuerySystemInformation.Call(
			systemProcessInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
			uintptr(unsafe.Pointer(&ret)),
		)
		if status == 0 {
			return parseSystemProcessInfo(buf), nil
		}
		if status != statusInfoLengthMismatch {
			return nil, fmt.Errorf("NtQuerySystemInformation status 0x%08x", status)
		}
		if ret > size {
			size = ret
		} else {
			size *= 2
		}
		if size > 64<<20 {
			return nil, fmt.Errorf("NtQuerySystemInformation buffer exceeds 64 MB")
		}
	}
	return nil, fmt.Errorf("NtQuerySystemInformation buffer never settled")
}

// parseSystemProcessInfo walks the linked list of SYSTEM_PROCESS_INFORMATION
// entries using raw x64 offsets (the struct is not stable across SDKs). The
// image-name pointer refers into the same allocation, so the name is read via
// a bounds-checked offset into buf (never a kernel-pointer conversion).
func parseSystemProcessInfo(buf []byte) map[uint32]string {
	out := make(map[uint32]string, 256)
	base := uintptr(unsafe.Pointer(&buf[0]))
	var offset uintptr
	for offset+spiEntryMinSize <= uintptr(len(buf)) {
		entry := unsafe.Pointer(&buf[offset])
		next := *(*uint32)(unsafe.Add(entry, spiNextEntryOffset))
		pid := *(*uintptr)(unsafe.Add(entry, spiUniqueProcessID))
		if pid != 0 && pid != 4 {
			name := ""
			nameLen := int(*(*uint16)(unsafe.Add(entry, spiImageNameLen)))
			if nameLen > 0 && nameLen <= 1024 {
				strAddr := *(*uintptr)(unsafe.Add(entry, spiImageNameBuf))
				if strAddr >= base && strAddr+uintptr(nameLen) <= base+uintptr(len(buf)) {
					strOff := strAddr - base
					raw := unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(&buf[0]), strOff)), uintptr(nameLen)/2)
					name = windows.UTF16ToString(raw)
				}
			}
			out[uint32(pid)] = name
		}
		if next == 0 {
			break
		}
		offset += uintptr(next)
	}
	return out
}

// hidingSample tracks a pid that disagrees between the two enumeration
// sources, until it is confirmed on a second consecutive scan.
type hidingSample struct {
	pid        uint32
	image      string
	hiddenFrom string // which API can NOT see it: "toolhelp" or "ntquery"
	firstSeen  time.Time
	scans      int
}

// checkHidden compares the Toolhelp table against the kernel list and emits
// process_hiding events for pids that disagreed for two consecutive scans.
// A failed NT query returns no events and keeps pending state for next scan.
func (t *ProcTracker) checkHidden(current map[uint32]string, now time.Time) []InEvent {
	nt, err := ntQueryProcesses()
	if err != nil {
		return nil
	}
	if t.hidingPending == nil {
		t.hidingPending = make(map[uint32]*hidingSample, 8)
	}

	// candidates: pid visible to exactly one source
	candidates := map[uint32]hidingSample{}
	for pid, name := range nt {
		if _, ok := current[pid]; !ok {
			image := name
			if image == "" {
				image = fmt.Sprintf("pid %d", pid)
			}
			candidates[pid] = hidingSample{pid: pid, image: image, hiddenFrom: "toolhelp"}
		}
	}
	for pid, image := range current {
		if _, ok := nt[pid]; !ok {
			candidates[pid] = hidingSample{pid: pid, image: image, hiddenFrom: "ntquery"}
		}
	}

	// advance pending samples; drop ones visible to both sources again
	var events []InEvent
	for _, s := range t.hidingPending {
		if c, live := candidates[s.pid]; live && c.image == s.image {
			s.scans++
			if s.scans == 2 {
				events = append(events, hidingEvent(s, now))
			}
			continue // keep tracking until it resolves or exits
		}
		delete(t.hidingPending, s.pid)
	}
	// register new candidates
	for pid, c := range candidates {
		if _, tracked := t.hidingPending[pid]; tracked {
			continue
		}
		c.firstSeen = now
		c.scans = 1
		s := c
		t.hidingPending[pid] = &s
	}
	return events
}

// hidingEvent builds the process_hiding InEvent for a confirmed discrepancy.
func hidingEvent(s *hidingSample, now time.Time) InEvent {
	payload := map[string]any{
		"Pid":        s.pid,
		"Image":      s.image,
		"HiddenFrom": s.hiddenFrom,
		"FirstSeen":  s.firstSeen.Format(time.RFC3339),
		"source":     "process_snapshot",
	}
	return InEvent{
		TS:      &now,
		Type:    "process_hiding",
		Label:   fmt.Sprintf("%s (pid %d) hidden from %s", s.image, s.pid, s.hiddenFrom),
		Payload: payload,
	}
}
