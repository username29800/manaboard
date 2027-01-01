// Package cli 는 명령행 도구 공용 유틸리티.
package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

// MaxInputLine 은 표준 입력이나 파일에서 받는 값 한 개의 최대 바이트 수.
const MaxInputLine = 64 << 10

var (
	// Stdin·Prompt 는 값을 읽을 곳과 물음을 쓸 곳. 시험에서 바꿔 끼운다.
	Stdin  io.Reader = os.Stdin
	Prompt io.Writer = os.Stderr

	shared   *bufio.Reader
	sharedOf io.Reader
)

// stdinReader 는 한 프로세스 안에서 표준 입력을 한 리더로만 읽게 한다. 값 여러 개를 파이프로 한꺼번에
// 넣어도(줄마다 하나) 앞의 읽기가 뒤의 줄을 먹지 않는다.
func stdinReader() *bufio.Reader {
	if shared == nil || sharedOf != Stdin {
		shared, sharedOf = bufio.NewReaderSize(Stdin, 4096), Stdin
	}
	return shared
}

// ReadPassphrase 는 파일(우선) 또는 표준 입력에서 패스프레이즈를 읽는다.
// 표준 라이브러리에는 터미널 에코 끄기 기능이 없으므로(golang.org/x/term 금지),
// 운영에서는 권한 0600 파일 또는 systemd-creds/Windows DPAPI 등에서 공급하는 방식을 쓸 것.
func ReadPassphrase(file, prompt string) ([]byte, error) {
	if file == "" {
		file = os.Getenv("MANABOARD_PASSPHRASE_FILE")
	}
	p, err := ReadValue(file, prompt, true)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ReadValue 는 파일로 받는 값을 읽는다. file 이 있으면 그 파일의 내용(끝의 줄바꿈 제외)을, 없으면 prompt 를
// 표준 오류에 쓰고 표준 입력에서 한 줄을 읽는다. 빈 값은 오류다. secret 이면 입력이 화면에 보인다고 알린다.
func ReadValue(file, prompt string, secret bool) ([]byte, error) {
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, MaxInputLine+1))
		if err != nil {
			return nil, err
		}
		if len(b) > MaxInputLine {
			clear(b)
			return nil, fmt.Errorf("%s: file too large", file)
		}
		p := bytes.TrimRight(b, "\r\n") // 같은 배열을 쓰므로 비밀 값의 사본이 남지 않는다
		if len(p) == 0 {
			return nil, fmt.Errorf("%s: empty file", file)
		}
		return p, nil
	}
	if secret {
		fmt.Fprint(Prompt, prompt+" (입력 내용이 화면에 표시됩니다): ")
	} else {
		fmt.Fprint(Prompt, prompt+": ")
	}
	line, err := readLine(stdinReader(), MaxInputLine)
	if !interactive() {
		fmt.Fprintln(Prompt) // 파이프로 받은 값은 화면에 찍히지 않으므로 물음 줄을 닫는다
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", prompt, err)
	}
	if len(line) == 0 {
		return nil, fmt.Errorf("%s: empty input", prompt)
	}
	return line, nil
}

// interactive 는 표준 입력이 터미널인지(사람이 치고 있는지).
func interactive() bool {
	f, ok := Stdin.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// readLine 은 줄바꿈까지(또는 입력 끝까지) 읽는다. max 바이트를 넘는 줄은 거절한다.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > max+2 { // 줄바꿈(\r\n) 몫
			clear(out)
			return nil, errors.New("input line too long")
		}
		out = append(out, chunk...)
		switch {
		case err == nil:
			return bytes.TrimRight(out, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(out) > 0:
			return bytes.TrimRight(out, "\r\n"), nil
		case errors.Is(err, io.EOF):
			return nil, errors.New("no input (standard input closed)")
		default:
			return nil, err
		}
	}
}
