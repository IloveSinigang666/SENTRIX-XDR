//go:build windows

package main

// Windows service support for the desktop control plane: `aegis-service
// svc install` registers an auto-start LocalSystem service so telemetry,
// detection and isolation revert survive logoffs and reboots. The DACL lets
// interactive users start/stop the service but not reconfigure it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"aegis/service/internal/actions"
)

// ServiceName is the SCM name of the desktop control plane.
const ServiceName = "aegis-edr"

// serviceSDDL grants SYSTEM everything, Administrators everything, and
// interactive users start (RP) + stop (WP) + query status only — the locked
// decision: users may restart, not reconfigure.
const serviceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;RPWP;;;IU)"

type coreOptions struct {
	dbPath        string
	pipeName      string
	noCollect     bool
	retentionDays int
	retentionGB   int
	interval      time.Duration
	helperPath    string
	console       bool
}

func serviceStatePath() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return base + `\AegisEDR`
}

func runSvc(args []string) {
	sub := "run"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	// re-point flag parsing at the remaining args (same pattern as the agent)
	os.Args = append([]string{os.Args[0]}, args...)
	flag.Parse()

	switch sub {
	case "install":
		if err := installService(optionsFromFlags()); err != nil {
			log.Fatalf("install: %v", err)
		}
		if st, err := queryService(); err == nil {
			log.Printf("service %s installed (%s)", ServiceName, st)
		}
		log.Printf("start it with: net start %s — the app connects over \\\\.\\pipe\\aegis-edr-control", ServiceName)
	case "uninstall":
		if err := uninstallService(); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
		log.Printf("service %s removed (database and vault kept)", ServiceName)
	case "status":
		st, err := queryService()
		if err != nil {
			log.Fatalf("status: %v", err)
		}
		log.Printf("service %s: %s", ServiceName, st)
	case "run":
		// invoked by the service control manager (LocalSystem)
		logFile := serviceStatePath() + `\service.log`
		if f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			log.SetOutput(f)
		}
		log.Printf("service start requested")
		if err := svc.Run(ServiceName, &handler{opts: optionsFromFlags()}); err != nil {
			log.Fatalf("service run: %v", err)
		}
		log.Printf("service stopped")
	case "debug":
		// the service loop on the console, for troubleshooting
		log.Printf("debug mode: running the service loop on the console (Ctrl+C to stop)")
		if err := runCore(context.Background(), optionsFromFlags()); err != nil {
			log.Fatalf("core: %v", err)
		}
	case "cleanup":
		// uninstaller hook: lift containment, remove firewall rules
		if err := cleanupFirewall(); err != nil {
			log.Fatalf("cleanup: %v", err)
		}
		log.Printf("firewall rules removed; vault and database kept")
	default:
		log.Fatalf("unknown svc subcommand %q (install|uninstall|status|run|debug|cleanup)", sub)
	}
}

func installService(opts coreOptions) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager connect (elevated shell required): %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(ServiceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists — uninstall it first", ServiceName)
	}

	helper := opts.helperPath
	if helper == "" {
		helper = exe[:len(exe)-len(`aegis-service.exe`)] + "aegis-action.exe"
	}
	runArgs := []string{
		"svc", "run",
		"-pipe", opts.pipeName,
		"-helper", helper,
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		DisplayName:      "Aegis EDR",
		Description:      "Local control plane: telemetry collection, detection engine and response actions (LocalSystem).",
	}, runArgs...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// crash recovery: restart after 5s / 10s / 30s, reset daily
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("set recovery actions: %w", err)
	}
	return setServiceDACL(s)
}

// setServiceDACL applies the interactive-users-may-start/stop descriptor.
func setServiceDACL(s *mgr.Service) error {
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL)
	if err != nil {
		return fmt.Errorf("sddl: %w", err)
	}
	return windows.SetKernelObjectSecurity(windows.Handle(s.Handle),
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd)
}

func uninstallService() error {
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

func queryService() (string, error) {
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
	switch st.State {
	case svc.Stopped:
		return "stopped", nil
	case svc.Running:
		return "running", nil
	case svc.StartPending:
		return "start pending", nil
	case svc.StopPending:
		return "stop pending", nil
	default:
		return fmt.Sprintf("state %d", uint32(st.State)), nil
	}
}

type handler struct{ opts coreOptions }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		if err := runCore(ctx, h.opts); err != nil {
			log.Printf("core: %v", err)
		}
		close(done)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepts}
	defer cancel()
	for {
		select {
		case <-done:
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
			}
		}
	}
}

// cleanupFirewall removes the isolation rules (uninstall hook). Runs
// elevated from the NSIS uninstaller.
func cleanupFirewall() error {
	exec := actions.NewDirect(serviceStatePath() + `\vault`)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.Lift(ctx, "AegisEDR Isolate")
}
