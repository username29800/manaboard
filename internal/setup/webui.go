package setup

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WebUI 는 마법사의 질문을 브라우저로 옮기는 UI 구현이다. 마법사는 자기 고루틴에서 Ask 등을 부르고
// 답이 올 때까지 기다린다. 웹 서버는 Snapshot 으로 지금 상태를 그리고 Answer 로 답을 넘긴다.
type WebUI struct {
	mu      sync.Mutex
	log     []Entry
	q       *Question
	seq     int
	done    bool
	err     error
	changed chan struct{} // 상태가 바뀔 때마다 닫고 새로 만든다
	abort   chan struct{}
	once    sync.Once
}

// Entry 는 진행 기록 한 줄.
type Entry struct {
	Kind   string // section | say | answer
	Text   string // section·say 의 글, answer 의 질문
	Answer string // answer 의 답(비밀 값은 가린다)
}

// Question 은 지금 기다리는 질문.
type Question struct {
	ID      int
	Kind    string // ask | secret | confirm | choose | wait
	Label   string
	Default string   // ask 의 기본값, confirm 의 "yes"/"no", choose 의 기본 번호
	Options []string // choose 의 선택지(1부터)
	Error   string   // 앞선 답이 틀렸을 때의 안내
	answer  chan string
}

// Snapshot 은 화면을 그릴 때의 상태 사본.
type Snapshot struct {
	Log  []Entry
	Q    *Question
	Done bool
	Err  string
}

// ErrStale 은 이미 지나간 질문에 대한 답.
var ErrStale = errors.New("setup: that question is no longer open")

func NewWebUI() *WebUI {
	return &WebUI{changed: make(chan struct{}), abort: make(chan struct{})}
}

// notifyLocked 는 기다리는 쪽을 깨운다.
func (u *WebUI) notifyLocked() {
	close(u.changed)
	u.changed = make(chan struct{})
}

func (u *WebUI) add(e Entry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.log = append(u.log, e)
	u.notifyLocked()
}

func (u *WebUI) Say(format string, a ...any) {
	u.add(Entry{Kind: "say", Text: strings.TrimRight(fmt.Sprintf(format, a...), "\n")})
}

func (u *WebUI) Section(n int, title string) {
	u.add(Entry{Kind: "section", Text: fmt.Sprintf("%d. %s", n, title)})
}

// wait 는 질문을 걸고 답을 기다린다.
func (u *WebUI) wait(q *Question) (string, error) {
	u.mu.Lock()
	if q.ID == 0 {
		u.seq++
		q.ID = u.seq
		q.answer = make(chan string, 1)
	}
	u.q = q
	u.notifyLocked()
	u.mu.Unlock()
	select {
	case a := <-q.answer:
		return a, nil
	case <-u.abort:
		return "", ErrAborted
	}
}

// retry 는 같은 질문을 오류 안내와 함께 다시 건다.
func (u *WebUI) retry(q *Question, err error) {
	q.Error = err.Error()
	q.ID = 0
}

func (u *WebUI) record(label, answer string) {
	u.add(Entry{Kind: "answer", Text: label, Answer: answer})
}

func (u *WebUI) Ask(label, def string, check func(string) error) (string, error) {
	q := &Question{Kind: "ask", Label: label, Default: def}
	for {
		s, err := u.wait(q)
		if err != nil {
			return "", err
		}
		if s = strings.TrimSpace(s); s == "" {
			s = def
		}
		if check != nil {
			if err := check(s); err != nil {
				u.retry(q, err)
				continue
			}
		}
		u.record(label, s)
		return s, nil
	}
}

func (u *WebUI) Secret(label string, check func(string) error) (string, error) {
	q := &Question{Kind: "secret", Label: label}
	for {
		s, err := u.wait(q)
		if err != nil {
			return "", err
		}
		if check != nil {
			if err := check(s); err != nil {
				u.retry(q, err)
				continue
			}
		}
		u.record(label, "(입력함 — 화면에 표시하지 않음)")
		return s, nil
	}
}

func (u *WebUI) Confirm(label string, def bool) (bool, error) {
	d := "no"
	if def {
		d = "yes"
	}
	q := &Question{Kind: "confirm", Label: label, Default: d}
	for {
		s, err := u.wait(q)
		if err != nil {
			return false, err
		}
		switch s {
		case "yes":
			u.record(label, "예")
			return true, nil
		case "no":
			u.record(label, "아니요")
			return false, nil
		}
		u.retry(q, errors.New("예 또는 아니요를 고르세요"))
	}
}

func (u *WebUI) Choose(label string, options []string, def int) (int, error) {
	q := &Question{Kind: "choose", Label: label, Default: strconv.Itoa(def), Options: options}
	for {
		s, err := u.wait(q)
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > len(options) {
			u.retry(q, errors.New("선택지 가운데 하나를 고르세요"))
			continue
		}
		u.record(label, options[n-1])
		return n, nil
	}
}

func (u *WebUI) Wait(label string) error {
	_, err := u.wait(&Question{Kind: "wait", Label: label})
	if err == nil {
		u.record(label, "계속")
	}
	return err
}

// Answer 는 브라우저에서 온 답을 질문 id 에 넘긴다. 지나간 질문이면 ErrStale.
func (u *WebUI) Answer(id int, value string) error {
	if len(value) > MaxAnswer {
		return fmt.Errorf("setup: answer longer than %d bytes", MaxAnswer)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.q == nil || u.q.ID != id {
		return ErrStale
	}
	q := u.q
	u.q = nil
	q.answer <- value
	u.notifyLocked()
	return nil
}

// Finish 는 마법사가 끝났음을 알린다.
func (u *WebUI) Finish(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.done, u.err, u.q = true, err, nil
	u.notifyLocked()
}

// Abort 는 기다리는 질문을 ErrAborted 로 끝내 마법사가 정리(띄운 서버 종료 등)하고 빠져나오게 한다.
func (u *WebUI) Abort() { u.once.Do(func() { close(u.abort) }) }

// Snapshot 은 지금 상태를 복사한다.
func (u *WebUI) Snapshot() Snapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := Snapshot{Log: append([]Entry(nil), u.log...), Done: u.done}
	if u.q != nil {
		c := *u.q
		s.Q = &c
	}
	if u.err != nil {
		s.Err = u.err.Error()
	}
	return s
}

// Settle 은 질문이 걸리거나 끝날 때까지 최대 d 동안 기다린다(작업 중인 단계를 화면이 곧바로 따라가게).
func (u *WebUI) Settle(d time.Duration) {
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	for {
		u.mu.Lock()
		if u.q != nil || u.done {
			u.mu.Unlock()
			return
		}
		ch := u.changed
		u.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			return
		}
	}
}

var _ UI = (*WebUI)(nil)
