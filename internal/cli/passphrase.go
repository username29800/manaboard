// Package cli 는 명령행 도구 공용 유틸리티.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ReadPassphrase 는 파일(우선) 또는 표준 입력에서 패스프레이즈를 읽는다.
// 표준 라이브러리에는 터미널 에코 끄기 기능이 없으므로(golang.org/x/term 금지),
// 운영에서는 권한 0600 파일 또는 systemd-creds/Windows DPAPI 등에서 공급하는 방식을 쓸 것.
func ReadPassphrase(file, prompt string) ([]byte, error) {
	if file == "" {
		file = os.Getenv("MANABOARD_PASSPHRASE_FILE")
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		p := []byte(strings.TrimRight(string(b), "\r\n"))
		clear(b)
		if len(p) == 0 {
			return nil, errors.New("empty passphrase file")
		}
		return p, nil
	}
	fmt.Fprint(os.Stderr, prompt+" (입력 내용이 화면에 표시됩니다): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	p := []byte(strings.TrimRight(line, "\r\n"))
	if len(p) == 0 {
		return nil, errors.New("empty passphrase")
	}
	return p, nil
}
