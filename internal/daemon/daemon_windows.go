//go:build windows

package daemon

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
		return windows.OpenProcess(access, false, pid)
	}
	getProcessExitCode = windows.GetExitCodeProcess
	closeProcessHandle = windows.CloseHandle
)

func IsRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	// Non-elevated GUI processes cannot open a LocalSystem service process with
	// PROCESS_QUERY_INFORMATION (ERROR_ACCESS_DENIED); PROCESS_QUERY_LIMITED_INFORMATION
	// is permitted and sufficient for GetExitCodeProcess.
	h, err := openProcessHandle(windows.PROCESS_QUERY_LIMITED_INFORMATION, uint32(pid))
	if err != nil {
		// Mirror Unix EPERM semantics: if Windows says access denied, the PID
		// exists under a more privileged account.
		return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, syscall.EACCES)
	}
	defer closeProcessHandle(h) //nolint:errcheck
	var code uint32
	if err := getProcessExitCode(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}
