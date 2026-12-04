//go:build windows

package actions

// Direct execution of the response actions on Windows. The elevated helper
// binary (cmd/aegis-action) calls into the exact same functions, so the
// semantics cannot drift between the two paths.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Direct executes actions with the current process token (elevated).
type Direct struct {
	VaultDir string
}

// NewDirect builds the in-process executor.
func NewDirect(vaultDir string) *Direct { return &Direct{VaultDir: vaultDir} }

/* ---------------- isolation (Windows Firewall) ---------------- */

// firewall rules are tagged with ruleTag so lift removes exactly ours.
func (d *Direct) Isolate(_ context.Context, tag string, until time.Time) error {
	_ = until
	rules := []struct{ name, args string }{
		{tag + " Block Outbound", `dir=out action=block profile=any`},
		{tag + " Block Inbound", `dir=in action=block profile=any`},
		{tag + " Allow Loopback Out", `dir=out action=allow profile=any remoteip=127.0.0.0/8`},
		{tag + " Allow Loopback In", `dir=in action=allow profile=any remoteip=127.0.0.0/8`},
	}
	for _, r := range rules {
		if out, err := netsh("delete", "rule", fmt.Sprintf("name=%q", r.name)); err == nil && !strings.Contains(out, "Ok.") {
			// delete first for idempotency; ignore "rule does not exist"
		}
	}
	for _, r := range rules {
		if _, err := netsh("add", "rule", fmt.Sprintf("name=%q", r.name), r.args); err != nil {
			return fmt.Errorf("firewall rule %q: %w", r.name, err)
		}
	}
	return nil
}

func (d *Direct) Lift(_ context.Context, tag string) error {
	for _, suffix := range []string{"Block Outbound", "Block Inbound", "Allow Loopback Out", "Allow Loopback In"} {
		if _, err := netsh("delete", "rule", fmt.Sprintf("name=%q", tag+" "+suffix)); err != nil {
			return fmt.Errorf("firewall delete %q: %w", tag+" "+suffix, err)
		}
	}
	return nil
}

func netsh(args ...string) (string, error) {
	out, err := runCommand("netsh", append([]string{"advfirewall", "firewall"}, args...)...)
	if err != nil {
		return out, err
	}
	return out, nil
}

/* ---------------- process termination ---------------- */

func (d *Direct) KillProcess(_ context.Context, p Params) error {
	if err := ValidateKill(p, windows.GetCurrentProcessId(), ownImage()); err != nil {
		return err
	}
	pid := p.PID
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return fmt.Errorf("open pid %d: %w (already exited?)", pid, err)
	}
	defer windows.CloseHandle(h)

	// verification: exact image path
	var imageBuf [windows.MAX_LONG_PATH]uint16
	var size uint32 = uint32(len(imageBuf))
	if err := windows.QueryFullProcessImageName(h, 0, &imageBuf[0], &size); err != nil {
		return fmt.Errorf("query image of pid %d: %w", pid, err)
	}
	image := windows.UTF16ToString(imageBuf[:size])
	if !strings.EqualFold(image, p.Image) {
		return fmt.Errorf("pid %d image mismatch: running %q, proposal said %q - re-pick the process from Process Explorer (the PID may have been reused)", pid, image, p.Image)
	}

	// verification: creation time within +/-5s of what the UI showed
	if p.CreatedAt != "" {
		created, err := parseWTime(p.CreatedAt)
		if err != nil {
			return fmt.Errorf("bad createdAt: %w", err)
		}
		var ctime, etime, ktime, utime windows.Filetime
		if err := windows.GetProcessTimes(h, &ctime, &etime, &ktime, &utime); err != nil {
			return fmt.Errorf("process times: %w", err)
		}
		actual := time.Unix(0, ctime.Nanoseconds())
		delta := actual.Sub(created)
		if delta < 0 {
			delta = -delta
		}
		if delta > 5*time.Second {
			return fmt.Errorf("pid %d creation time mismatch: process started %s, proposal saw %s - the process was probably restarted; re-pick it from Process Explorer",
				pid, actual.Format(time.RFC3339Nano), created.Format(time.RFC3339Nano))
		}
	}

	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("terminate pid %d: %w", pid, err)
	}
	return nil
}

func parseWTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05.000Z", s)
}

func ownImage() string {
	var buf [windows.MAX_LONG_PATH]uint16
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(windows.CurrentProcess(), 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

/* ---------------- quarantine vault ---------------- */

// vaultKeyFile lives next to the vault; ACL-restricted to SYSTEM+Admins by
// ensureKeyFile (the helper is elevated when it runs).
func (d *Direct) vaultKey() ([]byte, error) {
	if err := os.MkdirAll(d.VaultDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(d.VaultDir, "vault.key")
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) == 32 {
		return raw, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := writeRestricted(keyPath, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Quarantine AES-256-GCM encrypts the file into the vault, then removes the
// original. Guards run first; the hash must match what the proposal saw.
func (d *Direct) Quarantine(_ context.Context, p Params, vaultDir string) (Result, error) {
	if err := ValidateQuarantine(p.Path); err != nil {
		return Result{}, err
	}
	raw, err := os.ReadFile(p.Path)
	if err != nil {
		return Result{}, fmt.Errorf("read %s: %w", p.Path, err)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if p.SHA256 != "" && !strings.EqualFold(got, p.SHA256) {
		return Result{}, fmt.Errorf("file changed since detection: have %s, expected %s", got[:12], p.SHA256[:12])
	}

	key, err := d.vaultKey()
	if err != nil {
		return Result{}, fmt.Errorf("vault key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Result{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Result{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Result{}, err
	}
	sealed := gcm.Seal(nonce, nonce, raw, nil)

	id := newID()
	vaultPath := filepath.Join(vaultDir, id+".vault")
	if err := os.WriteFile(vaultPath, sealed, 0o600); err != nil {
		return Result{}, fmt.Errorf("write vault: %w", err)
	}
	if err := os.Remove(p.Path); err != nil {
		_ = os.Remove(vaultPath)
		return Result{}, fmt.Errorf("remove original: %w", err)
	}
	return Result{QuarantineID: id, VaultPath: vaultPath, SHA256: got, Size: int64(len(raw))}, nil
}

func (d *Direct) Restore(_ context.Context, vaultPath, originalPath string) error {
	key, err := d.vaultKey()
	if err != nil {
		return err
	}
	sealed, err := os.ReadFile(vaultPath)
	if err != nil {
		return fmt.Errorf("read vault: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(sealed) < gcm.NonceSize() {
		return errors.New("vault blob truncated")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return fmt.Errorf("decrypt (wrong key or tampered): %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(originalPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(originalPath, plain, 0o644); err != nil {
		return fmt.Errorf("restore %s: %w", originalPath, err)
	}
	return os.Remove(vaultPath)
}

func (d *Direct) DiscardVault(_ context.Context, vaultPath string) error {
	return os.Remove(vaultPath)
}

/* ---------------- local account disable ---------------- */

func (d *Direct) DisableAccount(_ context.Context, username string) error {
	caller := callerUser()
	rid, err := userRID(username)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", username, err)
	}
	admins, err := enabledAdminCount()
	if err != nil {
		return fmt.Errorf("count enabled admins: %w", err)
	}
	if err := ValidateDisableAccount(username, caller, rid, admins); err != nil {
		return err
	}
	return setUserFlags(username, func(flags uint32) uint32 { return flags | UF_ACCOUNTDISABLE })
}

/* ---------------- netapi32 ---------------- */

const (
	UF_ACCOUNTDISABLE = 0x0002
	NERR_Success      = 0
)

var (
	netapi32              = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserGetInfo    = netapi32.NewProc("NetUserGetInfo")
	procNetUserSetInfo    = netapi32.NewProc("NetUserSetInfo")
	procNetApiBufferFree  = netapi32.NewProc("NetApiBufferFree")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetUserEnum       = netapi32.NewProc("NetUserEnum")
)

type userInfo1 struct {
	Name       *uint16
	Password   *uint16
	PasswordAge uint32
	Priv       uint32
	HomeDir    *uint16
	Comment    *uint16
	Flags      uint32
	ScriptPath *uint16
}

func userRID(name string) (uint32, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var sidType uint32
	// two-pass: query required SID size first
	var bufLen uint32 = 0
	var domainLen uint32 = 0
	err = windows.LookupAccountName(nil, namePtr, nil, &bufLen, nil, &domainLen, &sidType)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return 0, err
	}
	buf := make([]byte, bufLen)
	sid := (*windows.SID)(unsafe.Pointer(&buf[0]))
	domainBuf := make([]uint16, domainLen+1)
	if err := windows.LookupAccountName(nil, namePtr, sid, &bufLen, &domainBuf[0], &domainLen, &sidType); err != nil {
		return 0, err
	}
	return sid.SubAuthority(uint32(sid.SubAuthorityCount() - 1)), nil
}

func callerUser() string {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	name, _, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return ""
	}
	return name
}

// enabledAdminCount counts enabled user accounts in the local Administrators
// group (resolved via the well-known SID, so it is localization-proof).
func enabledAdminCount() (int, error) {
	adminsSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return 0, err
	}
	name, domain, _, err := adminsSID.LookupAccount("")
	if err != nil {
		return 0, err
	}
	groupName := name
	if domain != "" {
		groupName = domain + `\` + name
	}

	gnamePtr, err := windows.UTF16PtrFromString(groupName)
	if err != nil {
		return 0, err
	}
	var bufPtr *byte
	var entriesRead, totalEntries uint32
	var resume uint32
	r1, _, callErr := procNetLocalGroupGetMembers.Call(
		0, uintptr(unsafe.Pointer(gnamePtr)), 3,
		uintptr(unsafe.Pointer(&bufPtr)), 0xFFFFFFFF,
		uintptr(unsafe.Pointer(&entriesRead)), uintptr(unsafe.Pointer(&totalEntries)),
		uintptr(unsafe.Pointer(&resume)))
	if r1 != NERR_Success {
		if callErr != windows.ERROR_SUCCESS && callErr.Error() != "The operation completed successfully." {
			return 0, fmt.Errorf("NetLocalGroupGetMembers: %w", callErr)
		}
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(bufPtr)))

	count := 0
	type membersInfo3 struct {
		DomainAndName *uint16
	}
	members := unsafe.Slice((*membersInfo3)(unsafe.Pointer(bufPtr)), entriesRead)
	for _, m := range members {
		dn := windows.UTF16PtrToString(m.DomainAndName)
		// "DOMAIN\name" - take the account part for NetUserGetInfo
		user := dn
		if i := strings.LastIndex(dn, `\`); i >= 0 {
			user = dn[i+1:]
		}
		enabled, err := accountEnabled(user)
		if err != nil {
			continue // foreign/trust accounts: skip
		}
		if enabled {
			count++
		}
	}
	return count, nil
}

func accountEnabled(name string) (bool, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	var bufPtr *byte
	r1, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(namePtr)), 1, uintptr(unsafe.Pointer(&bufPtr)))
	if r1 != NERR_Success {
		return false, fmt.Errorf("NetUserGetInfo(%s): rc=%d", name, r1)
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(bufPtr)))
	u := (*userInfo1)(unsafe.Pointer(bufPtr))
	return u.Flags&UF_ACCOUNTDISABLE == 0, nil
}

// setUserFlags read-modify-writes the account flags via level 1 / level 1008.
func setUserFlags(name string, mutate func(uint32) uint32) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var bufPtr *byte
	r1, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(namePtr)), 1, uintptr(unsafe.Pointer(&bufPtr)))
	if r1 != NERR_Success {
		return fmt.Errorf("NetUserGetInfo(%s): rc=%d", name, r1)
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(bufPtr)))
	flags := (*userInfo1)(unsafe.Pointer(bufPtr)).Flags

	type userInfo1008 struct{ Flags uint32 }
	newFlags := mutate(flags)
	arg := userInfo1008{Flags: newFlags}
	var parmErr uint32
	r2, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(namePtr)), 1008,
		uintptr(unsafe.Pointer(&arg)), uintptr(unsafe.Pointer(&parmErr)))
	if r2 != NERR_Success {
		return fmt.Errorf("NetUserSetInfo(%s): rc=%d parm=%d", name, r2, parmErr)
	}
	return nil
}

/* ---------------- small helpers ---------------- */

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func runCommand(name string, args ...string) (string, error) {
	cmd := osCommand(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
