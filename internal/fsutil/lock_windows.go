//go:build windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
)

// errorSharingViolation 은 Win32 ERROR_SHARING_VIOLATION(32). syscall 패키지에 상수가 없다.
const errorSharingViolation syscall.Errno = 32

// lockFile 은 공유 모드 0 으로 파일을 연다. 같은 파일을 다른 핸들이 열고 있으면 공유 위반으로 실패한다.
func lockFile(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, errorSharingViolation) || errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func unlockFile(f *os.File) error { return f.Close() }
