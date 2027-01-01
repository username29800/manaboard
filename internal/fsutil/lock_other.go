//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package fsutil

import "os"

// 잠금을 지원하지 않는 플랫폼(js/wasm 등)에서는 파일만 만든다. 서버는 이런 플랫폼에서 돌지 않는다.
func lockFile(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) }

func unlockFile(f *os.File) error { return f.Close() }
