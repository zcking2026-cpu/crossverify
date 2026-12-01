//go:build !windows

package sandbox

import (
	"os/exec"
	"syscall"
)

func startProcessIsolated(cmd *exec.Cmd) (func(kill bool), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	return func(kill bool) {
		if kill {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
	}, nil
}
