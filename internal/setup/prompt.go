package setup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// MaxAnswer 는 답 한 줄의 최대 길이(바이트).
const MaxAnswer = 4096

// ErrAborted 는 입력이 끝나(EOF) 마법사를 더 진행할 수 없을 때의 오류.
var ErrAborted = errors.New("setup: input ended — wizard aborted")

// UI 는 마법사가 묻고 알리는 창구다. 터미널(Prompter)과 웹(WebUI)이 같은 절차를 따르도록 마법사는 이것만 쓴다.
type UI interface {
	Say(format string, a ...any)
	Section(n int, title string)
	// Ask 는 값을 묻는다. 빈 답이면 def, check 가 오류를 내면 다시 묻는다.
	Ask(label, def string, check func(string) error) (string, error)
	// Secret 은 비밀 값을 묻는다(웹은 가려진 칸, 터미널은 화면에 보인다).
	Secret(label string, check func(string) error) (string, error)
	Confirm(label string, def bool) (bool, error)
	// Choose 는 1부터 센 번호를 돌려준다.
	Choose(label string, options []string, def int) (int, error)
	Wait(label string) error
}

var _ UI = (*Prompter)(nil)

// Prompter 는 표준 입출력으로 한 줄씩 묻고 답을 읽는다. 파이프로 답을 미리 넣어도 같은 순서로 읽는다.
type Prompter struct {
	in    *bufio.Reader
	out   io.Writer
	piped bool // 입력이 터미널이 아니면 답 뒤에 줄을 바꿔 준다(사람이 친 Enter 가 화면에 없으므로)
}

func NewPrompter(in io.Reader, out io.Writer) *Prompter {
	piped := true
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			piped = false
		}
	}
	return &Prompter{in: bufio.NewReaderSize(in, MaxAnswer), out: out, piped: piped}
}

// line 은 한 줄을 읽는다(줄 끝 CR/LF 제거, 길이 상한). 마지막 줄이 줄바꿈 없이 끝나도 받는다.
func (p *Prompter) line() (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := p.in.ReadLine()
		buf = append(buf, chunk...)
		if len(buf) > MaxAnswer {
			// 나머지는 버린다
			for isPrefix && err == nil {
				_, isPrefix, err = p.in.ReadLine()
			}
			return "", fmt.Errorf("setup: answer longer than %d bytes", MaxAnswer)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				break
			}
			if errors.Is(err, io.EOF) {
				return "", ErrAborted
			}
			return "", err
		}
		if !isPrefix {
			break
		}
	}
	if p.piped {
		fmt.Fprintln(p.out)
	}
	return string(bytes.TrimRight(buf, "\r")), nil
}

// Say 는 안내문을 출력한다.
func (p *Prompter) Say(format string, a ...any) { fmt.Fprintf(p.out, format+"\n", a...) }

// Section 은 단계 제목을 출력한다.
func (p *Prompter) Section(n int, title string) {
	fmt.Fprintf(p.out, "\n── %d. %s ──\n", n, title)
}

// Ask 는 값을 묻는다. 빈 답이면 def 를 돌려준다. check 가 오류를 내면 다시 묻는다.
func (p *Prompter) Ask(label, def string, check func(string) error) (string, error) {
	for {
		if def != "" {
			fmt.Fprintf(p.out, "%s [%s]: ", label, def)
		} else {
			fmt.Fprintf(p.out, "%s: ", label)
		}
		s, err := p.line()
		if err != nil {
			return "", err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			s = def
		}
		if check != nil {
			if err := check(s); err != nil {
				fmt.Fprintf(p.out, "  ! %v\n", err)
				continue
			}
		}
		return s, nil
	}
}

// Secret 은 비밀 값을 묻는다. 표준 라이브러리만으로는 입력을 숨길 수 없으므로 화면에 보인다는 점을 알린다.
// 앞뒤 공백은 그대로 둔다(패스프레이즈의 일부일 수 있다).
func (p *Prompter) Secret(label string, check func(string) error) (string, error) {
	for {
		fmt.Fprintf(p.out, "%s (입력이 화면에 보입니다): ", label)
		s, err := p.line()
		if err != nil {
			return "", err
		}
		if check != nil {
			if err := check(s); err != nil {
				fmt.Fprintf(p.out, "  ! %v\n", err)
				continue
			}
		}
		return s, nil
	}
}

// Confirm 은 예/아니요를 묻는다.
func (p *Prompter) Confirm(label string, def bool) (bool, error) {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for {
		fmt.Fprintf(p.out, "%s [%s]: ", label, hint)
		s, err := p.line()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "":
			return def, nil
		case "y", "yes", "예", "ㅇ":
			return true, nil
		case "n", "no", "아니요", "아니오":
			return false, nil
		}
		fmt.Fprintln(p.out, "  ! y 또는 n 으로 답하세요")
	}
}

// Choose 는 번호로 하나를 고르게 한다(1부터). def 는 기본 번호.
func (p *Prompter) Choose(label string, options []string, def int) (int, error) {
	fmt.Fprintln(p.out, label)
	for i, o := range options {
		fmt.Fprintf(p.out, "  %d) %s\n", i+1, o)
	}
	s, err := p.Ask("번호", strconv.Itoa(def), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > len(options) {
			return fmt.Errorf("1~%d 중에서 고르세요", len(options))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(s)
	return n, nil
}

// Wait 는 Enter 를 기다린다.
func (p *Prompter) Wait(label string) error {
	fmt.Fprintf(p.out, "%s (Enter): ", label)
	_, err := p.line()
	return err
}
