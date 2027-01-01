// Package fsutil 은 파일을 원자적으로 바꾸는 공용 함수.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Replace 는 tmp 를 dst 로 원자적으로 바꾸고 디렉터리 엔트리까지 디스크에 내린다.
//
// Windows 에서는 백신·검색 색인기가 방금 쓴 파일을 잠깐 열어 두면 MoveFileEx 가 "Access is denied" 나
// 공유 위반으로 실패한다. 이런 일시적 오류는 짧게 여러 번 다시 시도한다(최대 약 2초). 다른 OS 에서는 한 번만 시도한다.
func Replace(tmp, dst string) error {
	var err error
	delay := 10 * time.Millisecond
	for attempt := 0; ; attempt++ {
		if err = os.Rename(tmp, dst); err == nil {
			break
		}
		if runtime.GOOS != "windows" || !errors.Is(err, fs.ErrPermission) || attempt >= 8 {
			return err
		}
		time.Sleep(delay)
		delay *= 2
	}
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		d.Sync() // 지원되는 OS 에서 디렉터리 엔트리까지 내린다
		d.Close()
	}
	return nil
}

// WriteAtomic 은 b 를 path 에 원자적으로 쓴다(임시 파일에 쓰고 fsync 한 뒤 바꾼다).
func WriteAtomic(path string, b []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return Replace(tmp, path)
}
