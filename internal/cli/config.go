package cli

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// MaxConfigSize 는 설정 파일 최대 크기.
const MaxConfigSize = 64 << 10

// ApplyConfigFile 은 "이름 = 값" 줄로 된 설정 파일을 플래그에 적용한다.
//   - 빈 줄과 # 으로 시작하는 줄은 무시한다. 값 양쪽의 따옴표 한 쌍은 벗긴다.
//   - 명령줄에서 이미 준 플래그는 건드리지 않는다(명령줄이 우선).
//   - 여러 번 줄 수 있는 플래그(-admin 등)는 같은 이름을 여러 줄 쓰면 된다.
//   - 모르는 이름은 오류(오타로 보안 설정이 빠지는 것을 막는다). 비밀 값(패스프레이즈)은 넣지 말고 파일 경로만 준다.
func ApplyConfigFile(fs *flag.FlagSet, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(b) > MaxConfigSize {
		return fmt.Errorf("config: %s is larger than %d bytes", path, MaxConfigSize)
	}
	return ApplyConfig(fs, b, path)
}

// ApplyConfig 는 ApplyConfigFile 의 본체(name 은 오류 메시지용).
func ApplyConfig(fs *flag.FlagSet, b []byte, name string) error {
	onCmdline := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { onCmdline[f.Name] = true })
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 4096), MaxConfigSize)
	n := 0
	var errs []error
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			errs = append(errs, fmt.Errorf("config: %s:%d: expected name = value", name, n))
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if k == "config" {
			errs = append(errs, fmt.Errorf("config: %s:%d: config files cannot include other config files", name, n))
			continue
		}
		if fs.Lookup(k) == nil {
			errs = append(errs, fmt.Errorf("config: %s:%d: unknown setting %q", name, n, k))
			continue
		}
		if onCmdline[k] {
			continue
		}
		if err := fs.Set(k, v); err != nil {
			errs = append(errs, fmt.Errorf("config: %s:%d: %s: %w", name, n, k, err))
		}
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
