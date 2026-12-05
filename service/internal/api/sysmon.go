package api

// Sysmon support: the F1-F6 detectors consume event types only Sysmon
// produces (EID 7/8/10/11/13/22). These helpers report whether Sysmon is
// installed and run the bundled install script (deploy/sysmon), so the
// desktop app can offer a one-click setup from the repair screen.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// SysmonInstalled reports whether the Sysmon64 (or legacy Sysmon) service
// exists on this machine.
func SysmonInstalled() bool {
	for _, name := range []string{"Sysmon64", "Sysmon"} {
		if svcRunning(name) {
			return true
		}
	}
	return false
}

// svcRunning connects to the SCM and checks one service exists.
func svcRunning(name string) bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return false
	}
	defer s.Close()
	return true
}

// sysmonScriptLocates the bundled install script + config. The installer
// drops them next to the service binary under resources\; dev checkouts keep
// them in deploy\sysmon\.
func sysmonScript() (script, config string, err error) {
	var dirs []string
	if exe, e := os.Executable(); e == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if base := os.Getenv("ProgramData"); base != "" {
		dirs = append(dirs, filepath.Join(base, "AegisEDR"))
	}
	// dev fallback: repo layout two levels up from the working directory
	if wd, e := os.Getwd(); e == nil {
		dirs = append(dirs, filepath.Join(wd, "deploy", "sysmon"))
	}
	for _, dir := range dirs {
		s := filepath.Join(dir, "install-sysmon.ps1")
		c := filepath.Join(dir, "sysmon-config.xml")
		if fileExists(s) && fileExists(c) {
			return s, c, nil
		}
	}
	return "", "", fmt.Errorf("install-sysmon.ps1 / sysmon-config.xml not found next to the service binary or under ProgramData\\AegisEDR")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// elevated reports whether this process runs with an elevated token.
func elevated() bool {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer tok.Close()
	var elevation uint32
	var retLen uint32
	err = windows.GetTokenInformation(tok, windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevation)), uint32(unsafe.Sizeof(elevation)), &retLen)
	if err != nil {
		return false
	}
	return elevation != 0
}

func tail(b []byte, n int) string {
	if len(b) > n {
		return string(b[len(b)-n:])
	}
	return string(b)
}

// installLogPath is where every install attempt's full output lands.
func installLogPath() (string, error) {
	base := os.Getenv("ProgramData")
	if base == "" {
		return "", fmt.Errorf("no ProgramData")
	}
	return filepath.Join(base, "AegisEDR", "sysmon-install.log"), nil
}

// cleanPsError strips PowerShell's error-record furniture (parameter names,
// CategoryInfo/FullyQualifiedId lines, framing dashes) so the card shows the
// actual failure text.
func cleanPsError(s string) string {
	lines := strings.Split(s, "\n")
	var keep []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "+") || strings.Contains(ln, "CategoryInfo") ||
			strings.Contains(ln, "FullyQualifiedErrorId") || strings.Contains(ln, "OperationStopped") {
			continue
		}
		keep = append(keep, ln)
	}
	return strings.Join(keep, " | ")
}

// Sysmon install runs asynchronously: the Sysinternals download can outlast
// a pipe request, so the route starts it and the UI polls status.
var sysmonState = struct {
	mu      sync.Mutex
	running bool
	done    bool
	err     string
}{}

// SysmonInstallAsync kicks off the bundled installer in the background.
func SysmonInstallAsync() error {
	script, _, err := sysmonScript()
	if err != nil {
		return err
	}
	sysmonState.mu.Lock()
	if sysmonState.running {
		sysmonState.mu.Unlock()
		return nil // already installing - idempotent
	}
	if SysmonInstalled() {
		sysmonState.mu.Unlock()
		return nil // nothing to do
	}
	if !elevated() {
		sysmonState.mu.Unlock()
		return fmt.Errorf("installing Sysmon requires the elevated service (restart the app after installing the service)")
	}
	sysmonState.running = true
	sysmonState.err = ""
	sysmonState.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell.exe",
			"-NoProfile", "-ExecutionPolicy", "Bypass",
			"-File", script)
		out, err := cmd.CombinedOutput()
		// full transcript on disk - the status card only fits a fragment
		if logPath, lperr := installLogPath(); lperr == nil {
			_ = os.WriteFile(logPath, out, 0o644)
		}
		sysmonState.mu.Lock()
		sysmonState.running = false
		sysmonState.done = true
		if err != nil {
			sysmonState.err = cleanPsError(tail(out, 700))
		}
		sysmonState.mu.Unlock()
	}()
	return nil
}

// SysmonStatusJSON is the payload for /api/sysmon/status.
type SysmonStatusJSON struct {
	Installed bool   `json:"installed"`
	Script    bool   `json:"scriptAvailable"`
	Running   bool   `json:"installing"`
	LastError string `json:"lastError,omitempty"`
	Note      string `json:"note,omitempty"`
}

// SysmonStatus inspects service + script presence + install progress.
func SysmonStatus(_ context.Context) SysmonStatusJSON {
	st := SysmonStatusJSON{Installed: SysmonInstalled()}
	if _, _, err := sysmonScript(); err == nil {
		st.Script = true
	}
	sysmonState.mu.Lock()
	st.Running = sysmonState.running
	st.LastError = sysmonState.err
	sysmonState.mu.Unlock()
	switch {
	case st.Installed:
		st.Note = "Sysmon is installed - the injection and tamper detectors receive its telemetry."
	case st.Running:
		st.Note = "Installing Sysmon (downloads the Sysinternals package, can take a minute)..."
	case st.LastError != "":
		st.Note = "The last Sysmon install attempt failed: " + st.LastError
	case st.Script:
		st.Note = "Sysmon is not installed. Install it to unlock DLL-injection, remote-thread, cross-process-access and persistence detections."
	default:
		st.Note = "Sysmon is not installed and the install script was not found in this deployment."
	}
	return st
}

var _ = time.Second // keep time import if helpers change
