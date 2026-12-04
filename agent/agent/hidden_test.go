package agent

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// Live check: the kernel list must enumerate and contain a plausible number
// of processes with at least one recognizable image name.
func TestNtQueryProcessesLive(t *testing.T) {
	pids, err := ntQueryProcesses()
	if err != nil {
		t.Fatalf("ntQueryProcesses: %v", err)
	}
	if len(pids) < 10 {
		t.Fatalf("suspiciously few processes: %d", len(pids))
	}
	named := 0
	for _, name := range pids {
		if name != "" {
			named++
		}
	}
	if named == 0 {
		t.Fatalf("no image names in the kernel list")
	}
	t.Logf("kernel list: %d pids, %d named", len(pids), named)
}

// Parser check: a synthetic two-entry SYSTEM_PROCESS_INFORMATION buffer -
// entry 1 named, entry 2 unnamed - must parse exactly. System Idle (0) and
// System (4) pids are skipped.
func TestParseSystemProcessInfo(t *testing.T) {
	const entrySize = uintptr(0x58)
	buf := make([]byte, entrySize*3+32) // 3 entries + embedded name bytes
	putStr := func(off uintptr, s string) {
		for i, r := range []uint16(utf16(s)) {
			binary.LittleEndian.PutUint16(buf[off+uintptr(i)*2:], r)
		}
	}
	// entry 0: named, pid 4242, next -> 0x58
	binary.LittleEndian.PutUint32(buf[spiNextEntryOffset:], uint32(entrySize))
	binary.LittleEndian.PutUint16(buf[spiImageNameLen:], 10) // 5 UTF-16 chars
	nameAddr := entrySize * 3 // embedded after the entries
	strAddr := uint64(uintptr(unsafe.Pointer(&buf[0]))) + uint64(nameAddr)
	binary.LittleEndian.PutUint64(buf[spiImageNameBuf:], strAddr)
	putStr(nameAddr, "hello")
	binary.LittleEndian.PutUint64(buf[spiUniqueProcessID:], 4242)

	// entry 1: unnamed, pid 99, next -> 0x58
	binary.LittleEndian.PutUint32(buf[entrySize+spiNextEntryOffset:], uint32(entrySize))
	binary.LittleEndian.PutUint64(buf[entrySize+spiUniqueProcessID:], 99)

	// entry 2: pid 4 (System) must be skipped
	binary.LittleEndian.PutUint64(buf[entrySize*2+spiUniqueProcessID:], 4)

	out := parseSystemProcessInfo(buf)
	if len(out) != 2 {
		t.Fatalf("want 2 entries, got %d: %v", len(out), out)
	}
	if out[4242] != "hello" {
		t.Fatalf("entry 0: want \"hello\", got %q", out[4242])
	}
	if name, ok := out[99]; !ok || name != "" {
		t.Fatalf("entry 1: want present+empty, got %q ok=%v", name, ok)
	}
}

// utf16 encodes an ASCII string as UTF-16 code units (test helper).
func utf16(s string) []uint16 {
	out := make([]uint16, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = uint16(s[i])
	}
	return out
}
