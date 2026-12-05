package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProcessInfo is one live entry from the process table, enriched with the
// metadata the Process Explorer inspector shows.
type ProcessInfo struct {
	PID      uint32
	PPID     uint32
	Image    string // full path when readable, else the Toolhelp base name
	Parent   string // parent image, resolved from the same snapshot
	User     string // DOMAIN\user that owns the process
	Started  time.Time
	Hash     string // SHA-256 of the image, when readable
	Signed   bool
	Verified bool   // hash + signature were actually checked
	Publisher string // embedded Authenticode signer display name, "" if none
	CPUTotalNs uint64
	MemMB    float64
}

// cpuSample is the previous scan's kernel+user CPU time for a pid.
type cpuSample struct {
	totalNs uint64
	at      time.Time
}

// procResource reads kernel+user CPU time (nanoseconds) and working set (MB)
// for a live process. Errors leave zeros (reported as 0% CPU).
func procResource(h windows.Handle) (totalNs uint64, memMB float64) {
	var ctime, etime, ktime, utime windows.Filetime
	if err := windows.GetProcessTimes(h, &ctime, &etime, &ktime, &utime); err == nil {
		totalNs = uint64(ktime.Nanoseconds()) + uint64(utime.Nanoseconds())
	}
	// GetProcessMemoryInfo is not in x/sys/windows - declare via psapi.
	var pmc processMemoryCounters
	r1, _, _ := procGetProcessMemoryInfo.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pmc)),
		unsafe.Sizeof(pmc),
	)
	if r1 != 0 {
		memMB = float64(pmc.WorkingSetSize) / (1024 * 1024)
	}
	return totalNs, memMB
}

// processMemoryCounters mirrors PROCESS_MEMORY_COUNTERS (psapi).
type processMemoryCounters struct {
	cb                      uint32
	PageFaultCount          uint32
	PeakWorkingSetSize      uintptr
	WorkingSetSize          uintptr
	QuotaPeakPagedPoolUsage uintptr
	QuotaPagedPoolUsage     uintptr
	QuotaNonPagedPoolUsage  uintptr
	PagefileUsage           uintptr
	PeakPagefileUsage       uintptr
}

var procpsapi = windows.NewLazySystemDLL("psapi.dll")
var procGetProcessMemoryInfo = procpsapi.NewProc("GetProcessMemoryInfo")

// SnapshotProcesses enumerates the live process table with Toolhelp32 and
// opens each process once for its image path, owner and start time. Unlike
// the Event Log channels (Sysmon / Security 4688), this needs no audit policy
// or elevation, so it is the fallback that lets the Process Explorer see
// processes that were already running before the agent started.
func SnapshotProcesses() ([]ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))

	byPID := make(map[uint32]string, 256)
	out := make([]ProcessInfo, 0, 256)
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == 0 {
			continue // System Idle Process - not useful as a graph node
		}
		p := ProcessInfo{PID: e.ProcessID, PPID: e.ParentProcessID}
		p.Image, p.User, p.Started, p.CPUTotalNs, p.MemMB = inspectProcess(e.ProcessID)
		if p.Image == "" {
			p.Image = windows.UTF16ToString(e.ExeFile[:])
		}
		byPID[p.PID] = p.Image
		out = append(out, p)
	}
	for i := range out {
		if out[i].PPID == out[i].PID {
			continue
		}
		if parent, ok := byPID[out[i].PPID]; ok {
			out[i].Parent = parent
		}
	}
	return out, nil
}

// rememberParents folds a previous pid->image map into the bounded memory.
func (t *ProcTracker) rememberParents(seen map[uint32]string) {
	if len(seen) == 0 {
		return
	}
	if t.memory == nil {
		t.memory = make(map[uint32]string, 64)
	}
	for pid, img := range seen {
		if _, ok := t.memory[pid]; !ok {
			t.memOrder = append(t.memOrder, pid)
		}
		t.memory[pid] = img // newest image wins (PID reuse)
	}
	for len(t.memOrder) > maxParentMemory {
		delete(t.memory, t.memOrder[0])
		t.memOrder = t.memOrder[1:]
	}
}

// inspectProcess opens pid once and reads everything the inspector needs.
// Failures are per-field: protected or short-lived processes still yield the
// Toolhelp base name via the caller.
func inspectProcess(pid uint32) (image, user string, started time.Time, cpuNs uint64, memMB float64) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", "", time.Time{}, 0, 0
	}
	defer windows.CloseHandle(h)
	image, user, started = imagePath(h), tokenUser(h), processStart(h)
	cpuNs, memMB = procResource(h)
	return image, user, started, cpuNs, memMB
}

func imagePath(h windows.Handle) string {
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func tokenUser(h windows.Handle) string {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu.User.Sid == nil {
		return ""
	}
	return accountName(tu.User.Sid)
}

func accountName(sid *windows.SID) string {
	name := make([]uint16, 256)
	domain := make([]uint16, 256)
	nameLen := uint32(len(name))
	domainLen := uint32(len(domain))
	var use uint32
	if err := windows.LookupAccountSid(nil, sid, &name[0], &nameLen, &domain[0], &domainLen, &use); err != nil {
		return sid.String()
	}
	user := windows.UTF16ToString(name[:nameLen])
	dom := windows.UTF16ToString(domain[:domainLen])
	if dom != "" {
		return dom + `\` + user
	}
	return user
}

func processStart(h windows.Handle) time.Time {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}
	}
	return time.Unix(0, creation.Nanoseconds()).UTC()
}

/* ---------------- image hashing + signature ---------------- */

// fileMeta caches the expensive per-image work (read + hash + verify) so a
// snapshot of ~250 processes only inspects each distinct executable once.
type fileMeta struct {
	size      int64
	mod       time.Time
	hash      string
	signed    bool
	verified  bool
	publisher string // embedded Authenticode signer, "" for unsigned/catalog
}

const maxHashBytes = 512 << 20 // don't hash huge installers/images

// maxParentMemory bounds the pid->image memory used to name parents that
// exited between scans (typical: shells and installers that spawn a child and
// die before the next full snapshot).
const maxParentMemory = 4096

func inspectFile(path string) fileMeta {
	fi, err := os.Stat(path)
	if err != nil {
		return fileMeta{}
	}
	m := fileMeta{size: fi.Size(), mod: fi.ModTime()}
	if m.size > maxHashBytes {
		return m
	}
	m.hash = fileSHA256(path)
	if m.hash == "" {
		return m
	}
	m.signed = fileSigned(path)
	m.verified = true
	if m.signed {
		m.publisher = EmbeddedSigner(path)
	}
	return m
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

/* ---------------- Authenticode (embedded + catalog) ---------------- */

var (
	wintrustDLL = windows.NewLazySystemDLL("wintrust.dll")

	procCryptCATAdminAcquireContext         = wintrustDLL.NewProc("CryptCATAdminAcquireContext")
	procCryptCATAdminCalcHashFromFileHandle = wintrustDLL.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATAdminEnumCatalogFromHash    = wintrustDLL.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATCatalogInfoFromContext      = wintrustDLL.NewProc("CryptCATCatalogInfoFromContext")
	procCryptCATAdminReleaseCatalogContext  = wintrustDLL.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATAdminReleaseContext         = wintrustDLL.NewProc("CryptCATAdminReleaseContext")
)

const maxPath = 260

type catalogInfo struct {
	cbStruct       uint32
	wszCatalogFile [maxPath]uint16
}

type winTrustCatalogInfo struct {
	cbStruct             uint32
	dwCatalogVersion     uint32
	pcwszCatalogFilePath *uint16
	pcwszMemberTag       *uint16
	pcwszMemberFilePath  *uint16
	hMemberFile          windows.Handle
	pbCalculatedFileHash *byte
	cbCalculatedFileHash uint32
	hCatAdmin            windows.Handle
}

// fileSigned reports whether the image has a trusted Authenticode signature,
// either embedded in the PE or in a system catalog. Windows system binaries are
// usually catalog-signed, so checking only the embedded signature would flag
// powershell.exe, conhost.exe and friends as unsigned.
func fileSigned(path string) bool {
	return verifyEmbedded(path) || verifyCatalog(path)
}

func verifyEmbedded(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	file := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: p,
	}
	data := windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		ProvFlags:        windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return err == nil
}

// verifyCatalog checks the system catalog using the SHA-1 catalog admin
// context. WinVerifyTrustEx rejects SHA-256 catalog members on this platform
// (TRUST_E_NOSIGNATURE) even though the member exists, while the SHA-1 member
// validates; Windows catalogs ship both for compatibility.
func verifyCatalog(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	hFile := windows.Handle(f.Fd())

	var hCat windows.Handle
	if r, _, _ := procCryptCATAdminAcquireContext.Call(
		uintptr(unsafe.Pointer(&hCat)), 0, 0); r == 0 {
		return false
	}
	defer procCryptCATAdminReleaseContext.Call(uintptr(hCat), 0)

	hash, ok := catalogHash(hFile)
	if !ok {
		return false
	}

	hCatInfo, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(
		uintptr(hCat), uintptr(unsafe.Pointer(&hash[0])), uintptr(len(hash)), 0, 0)
	if hCatInfo == 0 {
		return false
	}
	defer procCryptCATAdminReleaseCatalogContext.Call(uintptr(hCat), hCatInfo, 0)

	ci := catalogInfo{cbStruct: uint32(unsafe.Sizeof(catalogInfo{}))}
	if r, _, _ := procCryptCATCatalogInfoFromContext.Call(
		hCatInfo, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
		return false
	}

	filePath, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	tag, err := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	if err != nil {
		return false
	}
	// The hash pass leaves the file pointer at EOF; WinVerifyTrust reads the
	// member file, so rewind first.
	f.Seek(0, 0)

	wci := winTrustCatalogInfo{
		cbStruct:             uint32(unsafe.Sizeof(winTrustCatalogInfo{})),
		pcwszCatalogFilePath: &ci.wszCatalogFile[0],
		pcwszMemberTag:       tag,
		pcwszMemberFilePath:  filePath,
		hMemberFile:          hFile,
		pbCalculatedFileHash: &hash[0],
		cbCalculatedFileHash: uint32(len(hash)),
		hCatAdmin:            hCat,
	}
	data := windows.WinTrustData{
		Size:                             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                         windows.WTD_UI_NONE,
		RevocationChecks:                 windows.WTD_REVOKE_NONE,
		UnionChoice:                      windows.WTD_CHOICE_CATALOG,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&wci),
		StateAction:                      windows.WTD_STATEACTION_VERIFY,
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return err == nil
}

func catalogHash(hFile windows.Handle) ([]byte, bool) {
	var size uint32
	// A first call with a nil buffer reports the required size.
	procCryptCATAdminCalcHashFromFileHandle.Call(uintptr(hFile),
		uintptr(unsafe.Pointer(&size)), 0, 0)
	if size == 0 || size > 128 {
		return nil, false
	}
	hash := make([]byte, size)
	if r, _, _ := procCryptCATAdminCalcHashFromFileHandle.Call(uintptr(hFile),
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); r != 0 {
		return hash[:size], true
	}
	return nil, false
}

/* ---------------- tracker ---------------- */

// ProcTracker diffs successive process-table snapshots and emits a
// process_create event the first time it sees a (pid, image) pair. The first
// scan therefore reports every process that is currently running, and later
// scans report only processes started since the previous cycle.
type ProcTracker struct {
	seen  map[uint32]string // pid -> image
	files map[string]fileMeta
	scans int
	// cpu tracking for per-process CPU% (delta of kernel+user time between
	// scans, normalised to wall time) and working-set samples.
	cpu      map[uint32]cpuSample
	lastScan time.Time
	// memory remembers pid -> image from previous scans. The live table only
	// resolves a child's parent while both are running; this lets a snapshot
	// still name a parent that exited since the last scan. Bounded FIFO.
	memory   map[uint32]string
	memOrder []uint32
	// hidingPending tracks pids whose visibility disagrees between Toolhelp32
	// and NtQuerySystemInformation (dual-source rootkit check, hidden.go).
	hidingPending map[uint32]*hidingSample
	// FullEvery re-reports the whole process table every N scans so the server
	// can rebuild a current view and drop processes that have exited.
	FullEvery int
}

// Scan returns process_create events for newly observed processes. It never
// errors: a failed snapshot (e.g. transient access denial) yields no events
// and is retried on the next cycle.
func (t *ProcTracker) Scan() []InEvent {
	procs, err := SnapshotProcesses()
	if err != nil {
		return nil
	}
	if t.seen == nil {
		t.seen = make(map[uint32]string, len(procs))
	}
	if t.files == nil {
		t.files = make(map[string]fileMeta)
	}
	now := time.Now()
	t.scans++
	full := t.scans == 1 || (t.FullEvery > 0 && t.scans%t.FullEvery == 0)
	// Fold the previous scan into the exited-parent memory while t.seen is
	// still the previous map; the fallback below uses it during this scan.
	t.rememberParents(t.seen)
	current := make(map[uint32]string, len(procs))
	events := make([]InEvent, 0, len(procs))
	for _, p := range procs {
		current[p.PID] = p.Image
		if p.Parent == "" && p.PPID != 0 && p.PPID != p.PID {
			// Parent absent from the live table: it exited since the last
			// scan - fall back to the tracker's pid->image memory.
			if m, ok := t.memory[p.PPID]; ok {
				p.Parent = m
			}
		}
		if !full {
			if prev, ok := t.seen[p.PID]; ok && prev == p.Image {
				continue
			}
		}
		meta, ok := t.files[p.Image]
		if !ok {
			meta = inspectFile(p.Image)
			t.files[p.Image] = meta
		}
		p.Hash, p.Signed, p.Verified = meta.hash, meta.signed, meta.verified
		p.Publisher = meta.publisher

		// per-process CPU%: delta of kernel+user time over elapsed wall time
		var cpuPct float64
		if prev, ok := t.cpu[p.PID]; ok {
			elapsed := now.Sub(prev.at).Seconds()
			if elapsed > 0 {
				cpuPct = float64(p.CPUTotalNs-prev.totalNs) / elapsed / 1e6
				if cpuPct < 0 {
					cpuPct = 0
				}
				if cpuPct > 100 {
					cpuPct = 100
				}
			}
		}
		if t.cpu == nil {
			t.cpu = map[uint32]cpuSample{}
		}
		t.cpu[p.PID] = cpuSample{totalNs: p.CPUTotalNs, at: now}

		payload := map[string]any{
			"Image":       p.Image,
			"ParentImage": p.Parent,
			"Pid":         p.PID,
			"ParentPid":   p.PPID,
			"source":      "process_snapshot",
			// Full scans mark every row so the server can locate the latest
			// complete process table instead of mixing it with incremental
			// new-process events.
			"snapshot": full,
		}
		if p.User != "" {
			payload["User"] = p.User
		}
		if !p.Started.IsZero() {
			payload["Started"] = p.Started.Format(time.RFC3339)
		}
		if p.Hash != "" {
			payload["Hash"] = p.Hash
		}
		if p.Verified {
			payload["Signed"] = p.Signed
		}
		if p.Publisher != "" {
			payload["Publisher"] = p.Publisher
		}
		payload["cpuPct"] = cpuPct
		payload["memMB"] = p.MemMB
		events = append(events, InEvent{
			TS:      &now,
			Type:    "process_create",
			Label:   fmt.Sprintf("%s (pid %d)", p.Image, p.PID),
			Payload: payload,
		})
	}
	// Exit events: pids present in the previous scan but gone now. These feed
	// the evasion detector (processes that hide when Task Manager opens).
	if t.lastScan.IsZero() {
		t.lastScan = now
	}
	for pid, img := range t.seen {
		if _, still := current[pid]; still {
			continue
		}
		payload := map[string]any{
			"Pid":     pid,
			"Image":   img,
			"exit":    true,
			"source":  "process_snapshot",
		}
		events = append(events, InEvent{
			TS:      &now,
			Type:    "process_exit",
			Label:   fmt.Sprintf("%s (pid %d) exited", img, pid),
			Payload: payload,
		})
	}
	t.lastScan = now

	// dual-source rootkit check: pids the two enumeration APIs disagree on
	events = append(events, t.checkHidden(current, now)...)

	t.seen = current
	return events
}

// Images returns the latest pid -> image map for the TCP tracker.
func (t *ProcTracker) Images() map[uint32]string { return t.seen }
