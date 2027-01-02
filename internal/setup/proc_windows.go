//go:build windows

package setup

import (
	"os/exec"
	"syscall"
)

// Windows 에는 SIGTERM 이 없다. 서버를 새 프로세스 그룹으로 띄우고 Ctrl+Break 를 보내면
// Go 런타임이 os.Interrupt 로 받아 서버가 정상 종료한다.
const createNewProcessGroup = 0x00000200

var procGenerateConsoleCtrlEvent = syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")

func newProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup}
}

func interrupt(cmd *exec.Cmd) error {
	const ctrlBreakEvent = 1
	r, _, err := procGenerateConsoleCtrlEvent.Call(ctrlBreakEvent, uintptr(cmd.Process.Pid))
	if r == 0 {
		return err
	}
	return nil
}
