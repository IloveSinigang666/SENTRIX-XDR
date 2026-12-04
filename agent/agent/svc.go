package agent

/* Windows service support: installs the agent as an auto-start LocalSystem
   service (the "real EDR" deployment) so telemetry collection survives
   logoffs and reboots without UAC prompts. Console mode stays the default. */

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const ServiceName = "AegisAgent"

// ProgramDataDir is the machine-wide state/log directory used in service mode.
// SYSTEM's %LOCALAPPDATA% differs from an interactive user's, so the service
// pins its state here instead (keeps one endpoint identity per machine).
func ProgramDataDir() string  { return `C:\ProgramData\AegisEDR` }
func ServiceStatePath() string { return ProgramDataDir() + `\agent-state.json` }
func ServiceLogPath() string   { return ProgramDataDir() + `\agent.log` }

// MigrateStateForService copies an interactive user's state file to the
// machine-wide location so the service keeps the same endpoint identity and
// event bookmarks. Existing service state is never overwritten.
func MigrateStateForService() error {
	src := os.Getenv("LOCALAPPDATA") + `\AegisEDR\agent-state.json`
	dst := ServiceStatePath()
	if _, err := os.Stat(src); err != nil {
		return nil // nothing to migrate (fresh machine or already moved)
	}
	if _, err := os.Stat(dst); err == nil {
		return nil // service state already exists - leave it alone
	}
	if err := os.MkdirAll(ProgramDataDir(), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

// InstallService registers the auto-start LocalSystem service. runArgs are the
// arguments stored in the service binPath (typically ["svc","run","-api",...,
// "-state",...,"-logfile",...]).
func InstallService(runArgs []string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	if err := MigrateStateForService(); err != nil {
		return fmt.Errorf("migrate state: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager connect (elevated shell required): %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(ServiceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists - uninstall it first", ServiceName)
	}

	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		DisplayName:      "Aegis EDR Agent",
		Description:      "Aegis EDR endpoint agent: heartbeats, Windows Event Log, process and network telemetry (LocalSystem).",
	}, runArgs...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// crash recovery: restart after 5s / 10s / 30s, reset the failure counter daily
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("set recovery actions: %w", err)
	}
	return nil
}

// UninstallService stops (if running) and deletes the service. State and logs
// are intentionally kept so a reinstall keeps the endpoint identity.
func UninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager connect (elevated shell required): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed", ServiceName)
	}
	defer s.Close()

	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if st2, err := s.Query(); err == nil && st2.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	return s.Delete()
}

// QueryService reports the service's current state for status output.
func QueryService() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return "", errors.New("not installed")
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "", err
	}
	return svcStateName(st.State), nil
}

func svcStateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start pending"
	case svc.StopPending:
		return "stop pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue pending"
	case svc.PausePending:
		return "pause pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("state %d", uint32(s))
	}
}

// RunService blocks, running the agent under the service control manager.
// run must return promptly once ctx is cancelled.
func RunService(run func(ctx context.Context)) error {
	return svc.Run(ServiceName, &serviceHandler{run: run})
}

type serviceHandler struct{ run func(ctx context.Context) }

func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		h.run(ctx)
		close(done)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepts}
	defer cancel()
	for {
		select {
		case <-done: // loop exited on its own (fatal config error) - report clean stop
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
				time.Sleep(50 * time.Millisecond)
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			default:
				// pause/continue not accepted - ignore
			}
		}
	}
}
