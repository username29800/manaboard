//go:build !windows

package setup

import (
	"os/exec"
	"syscall"
)

// 서버를 자기 프로세스 그룹으로 띄운다. 터미널의 Ctrl+C 가 서버에 바로 가지 않고, 마법사가 정리하며 멈춘다.
func newProcessGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func interrupt(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }
