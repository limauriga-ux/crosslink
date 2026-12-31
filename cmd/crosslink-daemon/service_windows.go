//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceName = "crosslink"

func windowsInstalledDaemonPath() string {
	programData := strings.TrimSpace(os.Getenv("ProgramData"))
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "CrossLink", "crosslink-daemon.exe")
}

func isWindowsService() bool {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return false
	}
	return isSvc
}

// elog is the Windows event log for service mode.
var elog debug.Log

// crosslinkService implements svc.Handler.
type crosslinkService struct{}

func (s *crosslinkService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithContext(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				elog.Info(1, "service stopping")
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-errCh:
					if err != nil {
						elog.Error(1, fmt.Sprintf("stop error: %v", err))
						return true, 1
					}
				// Let runWithContext's bounded shutdown return its sentinel
				// first; this outer timer is only a service-manager fallback.
				case <-time.After(daemonShutdownTimeout + time.Second):
					elog.Error(1, "service stop timed out")
					return true, 1
				}
				return false, 0
			default:
				elog.Error(1, fmt.Sprintf("unexpected control request #%d", c))
			}
		case err := <-errCh:
			if err != nil {
				elog.Error(1, fmt.Sprintf("run error: %v", err))
				return true, 1
			}
			return false, 0
		}
	}
}

func runService() error {
	var err error
	elog, err = eventlog.Open(windowsServiceName)
	if err != nil {
		return err
	}
	defer elog.Close()

	elog.Info(1, "starting service")
	err = svc.Run(windowsServiceName, &crosslinkService{})
	if err != nil {
		elog.Error(1, fmt.Sprintf("service failed: %v", err))
		return err
	}
	elog.Info(1, "service stopped")
	return nil
}

// installService registers or upgrades CrossLink as a Windows service.
// It copies the running binary into %ProgramData%\CrossLink\crosslink-daemon.exe
// while the service is stopped so the unprivileged GUI can safely stage newer
// embedded binaries into %USERPROFILE%\.crosslink\bin without hitting Windows
// executable file locks.
func installService(configPath, pidFile string, authorizedUID, authorizedGID int, rootOnly bool) error {
	exepath, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	installedPath := windowsInstalledDaemonPath()
	existing, openErr := m.OpenService(windowsServiceName)
	if openErr == nil {
		if stopErr := stopWindowsServiceAndWait(existing, 15*time.Second); stopErr != nil {
			existing.Close()
			return fmt.Errorf("stop existing service: %w", stopErr)
		}
	}

	if err := copyDaemonBinary(exepath, installedPath); err != nil {
		if existing != nil {
			existing.Close()
		}
		return fmt.Errorf("stage service binary: %w", err)
	}

	args := []string{}
	if configPath != "" {
		args = append(args, "-c", configPath)
	}
	if pidFile != "" {
		args = append(args, "--pid-file", pidFile)
	}
	args = append(args, daemonIdentityArgs(authorizedUID, authorizedGID, rootOnly)...)

	if existing != nil {
		defer existing.Close()
		cfg, err := existing.Config()
		if err != nil {
			return fmt.Errorf("read existing service config: %w", err)
		}
		cfg.BinaryPathName = buildWindowsCommandLine(installedPath, args)
		cfg.DisplayName = "CrossLink"
		cfg.Description = "CrossLink VPN daemon"
		cfg.StartType = mgr.StartAutomatic
		if err := existing.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update service config: %w", err)
		}
		if err := configureWindowsServiceRecovery(existing); err != nil {
			return fmt.Errorf("configure service recovery: %w", err)
		}
		if err := startWindowsServiceAndWait(existing, 15*time.Second); err != nil {
			return fmt.Errorf("start updated service: %w", err)
		}
		fmt.Println("service updated and started")
		return nil
	}

	s, err := m.CreateService(windowsServiceName, installedPath, mgr.Config{
		DisplayName: "CrossLink",
		Description: "CrossLink VPN daemon",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return err
	}
	defer s.Close()

	if err := configureWindowsServiceRecovery(s); err != nil {
		return fmt.Errorf("configure service recovery: %w", err)
	}

	// Ignore "already exists" if a previous uninstall left the event log key.
	_ = eventlog.InstallAsEventCreate(windowsServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)

	if err := startWindowsServiceAndWait(s, 15*time.Second); err != nil {
		return fmt.Errorf("start installed service: %w", err)
	}

	fmt.Println("service installed and started")
	return nil
}

const windowsServiceRecoveryResetPeriodSeconds = 86400

// configureWindowsServiceRecovery mirrors macOS LaunchDaemon KeepAlive so an
// unexpected daemon crash or non-zero service exit is restarted by SCM instead
// of leaving the desktop GUI permanently disconnected.
func configureWindowsServiceRecovery(s *mgr.Service) error {
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, windowsServiceRecoveryResetPeriodSeconds); err != nil {
		return err
	}
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

// startInstalledService starts (or restarts) the registered Windows service.
func startInstalledService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(windowsServiceName)
	if err != nil {
		return fmt.Errorf("service %s does not exist: %w", windowsServiceName, err)
	}
	defer s.Close()

	status, err := s.Query()
	if err == nil && status.State != svc.Stopped {
		if stopErr := stopWindowsServiceAndWait(s, 15*time.Second); stopErr != nil {
			return fmt.Errorf("stop service before restart: %w", stopErr)
		}
	}
	if err := startWindowsServiceAndWait(s, 15*time.Second); err != nil {
		return err
	}
	fmt.Println("service started")
	return nil
}

// uninstallService removes the Windows service and its installed binary copy.
func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(windowsServiceName)
	if err != nil {
		return fmt.Errorf("service %s does not exist", windowsServiceName)
	}
	defer s.Close()

	_ = stopWindowsServiceAndWait(s, 15*time.Second)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	_ = eventlog.Remove(windowsServiceName)
	_ = os.Remove(windowsInstalledDaemonPath())

	fmt.Println("service removed")
	return nil
}

func stopWindowsServiceAndWait(s *mgr.Service, timeout time.Duration) error {
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err = s.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service to stop (state=%d)", status.State)
}

func startWindowsServiceAndWait(s *mgr.Service, timeout time.Duration) error {
	if err := s.Start(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := s.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Running {
			return nil
		}
		if status.State == svc.Stopped {
			return fmt.Errorf("service exited during startup")
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service to reach running state")
}

func copyDaemonBinary(src, dst string) error {
	srcClean := filepath.Clean(src)
	dstClean := filepath.Clean(dst)
	if strings.EqualFold(srcClean, dstClean) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dstClean), 0o755); err != nil {
		return err
	}
	in, err := os.Open(srcClean)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dstClean + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Replace destination (retry briefly if SCM just released the image handle).
	var lastErr error
	for range 10 {
		_ = os.Remove(dstClean)
		if err := os.Rename(tmp, dstClean); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return lastErr
}

func buildWindowsCommandLine(exe string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, syscall.EscapeArg(exe))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}
