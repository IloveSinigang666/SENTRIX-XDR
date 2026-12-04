// Package actions performs the real response actions on this machine:
// network isolation (Windows Firewall), process termination, file
// quarantine (AES-GCM vault) and local account disable.
//
// Two execution paths share one implementation:
//   - direct: the process token is already elevated (the installed service
//     runs as LocalSystem) - actions run in-process;
//   - helper: the console service is unelevated, so it spawns the
//     aegis-action.exe helper via the UAC "runas" verb and drives it over
//     the \\.\pipe\aegis-edr-admin pipe.
//
// Every path enforces the same guards: refuse to kill system-critical
// processes, refuse to quarantine files under Windows/Program Files, refuse
// to disable RID 500/501, the current user, or the last enabled admin.
package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// IsolationDuration is the locked auto-revert window.
const IsolationDuration = 4 * time.Hour

// Params are the kind-specific targets carried by a proposal.
type Params struct {
	// killproc
	PID       uint32 `json:"pid,omitempty"`
	Image     string `json:"image,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`

	// quarantine
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`

	// disableacct
	Username string `json:"username,omitempty"`
}

// Result is what one action reports back.
type Result struct {
	// quarantine vault metadata (kind = quarantine)
	QuarantineID string `json:"quarantineId,omitempty"`
	VaultPath    string `json:"vaultPath,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Size         int64  `json:"size,omitempty"`
	// isolate
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// Runner executes one action. Implementations: direct (elevated token) and
// helper (unelevated service -> elevated aegis-action.exe).
type Runner interface {
	Isolate(ctx context.Context, tag string, until time.Time) error
	Lift(ctx context.Context, tag string) error
	KillProcess(ctx context.Context, p Params) error
	Quarantine(ctx context.Context, p Params, vaultDir string) (Result, error)
	Restore(ctx context.Context, vaultPath, originalPath string) error
	DiscardVault(ctx context.Context, vaultPath string) error
	DisableAccount(ctx context.Context, username string) error
}

/* ---------------- guards (pure, testable) ---------------- */

var systemProcessNames = map[string]bool{
	"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "lsass.exe": true,
}

// ValidateKill refuses protected processes. ownPID and ownImage guard the
// EDR itself; protected are PID <= 4, the kernel, and the session-critical
// processes whose death bluescreens or bricks logon.
func ValidateKill(p Params, ownPID uint32, ownImage string) error {
	if p.PID <= 4 {
		return fmt.Errorf("refusing to terminate pid %d (system idle/kernel)", p.PID)
	}
	if p.PID == ownPID {
		return errors.New("refusing to terminate the Aegis service itself")
	}
	if strings.EqualFold(filepath.Base(p.Image), filepath.Base(ownImage)) {
		return errors.New("refusing to terminate an Aegis component")
	}
	if systemProcessNames[strings.ToLower(filepath.Base(p.Image))] {
		return fmt.Errorf("refusing to terminate protected system process %q", filepath.Base(p.Image))
	}
	if p.Image == "" {
		return errors.New("image path required for verification")
	}
	if p.CreatedAt == "" {
		return errors.New("process creation time required for verification")
	}
	return nil
}

// ValidateQuarantine refuses to vault files that Windows or other software
// depends on. pagefile/hiberfil live under the system root anyway.
func ValidateQuarantine(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("file path is required")
	}
	if filepath.IsAbs(path) {
		vol := filepath.VolumeName(path)
		protected := []string{
			filepath.Join(vol, `\Windows`),
			filepath.Join(vol, `\Program Files`),
			filepath.Join(vol, `\Program Files (x86)`),
			filepath.Join(vol, `\ProgramData\AegisEDR`),
		}
		clean := filepath.Clean(path)
		for _, root := range protected {
			if strings.HasPrefix(strings.ToLower(clean), strings.ToLower(root)+string(filepath.Separator)) ||
				strings.EqualFold(clean, root) {
				return fmt.Errorf("refusing to quarantine under %s", root)
			}
		}
	}
	base := strings.ToLower(filepath.Base(path))
	for _, name := range []string{"pagefile.sys", "hiberfil.sys", "swapfile.sys"} {
		if base == name {
			return fmt.Errorf("refusing to quarantine %s", name)
		}
	}
	return nil
}

// ValidateDisableAccount refuses built-in/administrator accounts (RID 500 /
// 501), the caller's own account, and the last enabled administrator.
func ValidateDisableAccount(username, callerUser string, targetRID uint32, enabledAdminCount int) error {
	if strings.TrimSpace(username) == "" {
		return errors.New("username is required")
	}
	if targetRID == 500 || targetRID == 501 {
		return fmt.Errorf("refusing to disable built-in account (RID %d)", targetRID)
	}
	if callerUser != "" && strings.EqualFold(username, callerUser) {
		return errors.New("refusing to disable the account running Aegis")
	}
	if enabledAdminCount <= 1 {
		return errors.New("refusing to disable the last enabled administrator account")
	}
	return nil
}

/* ---------------- params parsing ---------------- */

func ParseParams(raw json.RawMessage) (Params, error) {
	var p Params
	if len(raw) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return Params{}, fmt.Errorf("bad action params: %w", err)
	}
	return p, nil
}
