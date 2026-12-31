//go:build windows

package daemon

import (
	"errors"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIsRunningWindowsPermissionsAndExitCodes(t *testing.T) {
	origOpen := openProcessHandle
	origExit := getProcessExitCode
	origClose := closeProcessHandle
	t.Cleanup(func() {
		openProcessHandle = origOpen
		getProcessExitCode = origExit
		closeProcessHandle = origClose
	})

	t.Run("uses limited query rights and checks STILL_ACTIVE", func(t *testing.T) {
		var gotAccess uint32
		var gotPID uint32
		closed := false
		openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
			gotAccess = access
			gotPID = pid
			return windows.Handle(42), nil
		}
		getProcessExitCode = func(h windows.Handle, code *uint32) error {
			*code = 259
			return nil
		}
		closeProcessHandle = func(h windows.Handle) error {
			closed = true
			return nil
		}

		if !IsRunning(1234) {
			t.Fatalf("IsRunning(1234) = false, want true")
		}
		if gotAccess != windows.PROCESS_QUERY_LIMITED_INFORMATION {
			t.Fatalf("access = 0x%x, want PROCESS_QUERY_LIMITED_INFORMATION (0x%x)", gotAccess, windows.PROCESS_QUERY_LIMITED_INFORMATION)
		}
		if gotPID != 1234 {
			t.Fatalf("pid = %d, want 1234", gotPID)
		}
		if !closed {
			t.Fatalf("expected process handle to be closed")
		}
	})

	t.Run("exited process returns false", func(t *testing.T) {
		openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
			return windows.Handle(42), nil
		}
		getProcessExitCode = func(h windows.Handle, code *uint32) error {
			*code = 0
			return nil
		}
		closeProcessHandle = func(h windows.Handle) error { return nil }

		if IsRunning(1234) {
			t.Fatalf("IsRunning(1234) = true for exited process, want false")
		}
	})

	t.Run("ERROR_ACCESS_DENIED treated as running like Unix EPERM", func(t *testing.T) {
		openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
			return 0, windows.ERROR_ACCESS_DENIED
		}
		if !IsRunning(5678) {
			t.Fatalf("IsRunning(5678) = false on ERROR_ACCESS_DENIED, want true")
		}
	})

	t.Run("missing process returns false", func(t *testing.T) {
		openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
			return 0, windows.ERROR_INVALID_PARAMETER
		}
		if IsRunning(9999) {
			t.Fatalf("IsRunning(9999) = true on ERROR_INVALID_PARAMETER, want false")
		}
		if IsRunning(0) || IsRunning(-1) {
			t.Fatalf("non-positive PID must return false")
		}
	})

	t.Run("EACCES treated as running", func(t *testing.T) {
		openProcessHandle = func(access uint32, pid uint32) (windows.Handle, error) {
			return 0, errors.Join(syscall.EACCES)
		}
		if !IsRunning(7777) {
			t.Fatalf("IsRunning(7777) = false on EACCES, want true")
		}
	})
}
