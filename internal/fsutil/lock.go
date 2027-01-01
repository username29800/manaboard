package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// LockFileName 은 데이터 디렉터리 잠금 파일.
const LockFileName = "LOCK"

// ErrLocked 는 다른 프로세스가 데이터 디렉터리를 쓰고 있다.
var ErrLocked = errors.New("fsutil: data directory is in use by another process")

// DirLock 은 데이터 디렉터리의 배타 잠금. 프로세스가 끝나면 OS 가 풀어 준다(비정상 종료에도 남지 않음).
type DirLock struct {
	f    *os.File
	path string
}

// LockDir 은 dir 을 배타적으로 잠근다. 두 프로세스가 같은 저장소 파일에 동시에 쓰면 서로의 레코드를 덮어써
// 체인이 갈라지므로(포크), 서버와 manactl 은 데이터를 열기 전에 반드시 잠근다.
func LockDir(dir string) (*DirLock, error) {
	path := filepath.Join(dir, LockFileName)
	f, err := lockFile(path)
	if err != nil {
		if errors.Is(err, ErrLocked) {
			holder, _ := os.ReadFile(path) // Windows 에서는 잠긴 파일을 읽을 수 없어 비어 있을 수 있다
			if len(holder) > 0 {
				return nil, fmt.Errorf("%w (%s): %s", ErrLocked, dir, holder)
			}
			return nil, fmt.Errorf("%w (%s)", ErrLocked, dir)
		}
		return nil, err
	}
	// 진단용: 잡고 있는 프로세스
	f.Truncate(0)
	f.WriteAt([]byte("pid "+strconv.Itoa(os.Getpid())+" since "+time.Now().UTC().Format(time.RFC3339)+"\n"), 0)
	return &DirLock{f: f, path: path}, nil
}

// Unlock 은 잠금을 푼다.
func (l *DirLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := unlockFile(l.f)
	l.f = nil
	return err
}
