//go:build !windows

package setup

import (
	"os/exec"
	"syscall"
)

func newProcessGroup(cmd *exec.Cmd) {}

func interrupt(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }
