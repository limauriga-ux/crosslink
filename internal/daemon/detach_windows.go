//go:build windows

package daemon

import (
	"os"
	"syscall"
)

const (
	createNoWindow        = 0x08000000
	detachedProcess       = 0x00000008
	createNewProcessGroup = 0x00000200
)

// Detach starts the current program as a detached child process without
// attaching a visible console window.
func Detach(args []string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	env := append(os.Environ(), "CROSSLINK_DAEMON=1")
	procAttr := &os.ProcAttr{
		Env: env,
		Sys: &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: createNoWindow | detachedProcess | createNewProcessGroup,
		},
	}

	p, err := os.StartProcess(exe, args, procAttr)
	if err != nil {
		return 0, err
	}
	return p.Pid, nil
}
