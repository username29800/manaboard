package setup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Runner 는 manactl·manacli·manaboard 를 실행한다. 시험에서는 가짜로 바꿔 끼운다.
type Runner interface {
	// Run 은 도구를 끝까지 실행하고 표준 출력과 표준 오류를 돌려준다. stdin 은 도구의 표준 입력이 된다.
	Run(tool string, args []string, stdin string) (stdout, stderr string, err error)
	// Start 는 서버를 띄운다. 출력은 log 에 쓰고, 준비되면(수신 시작) 돌아온다.
	Start(tool string, args []string, log io.Writer) (Server, error)
}

// Server 는 마법사가 띄운 manaboard.
type Server interface {
	Stop() error
}

// ExecRunner 는 실제 실행 파일을 부른다.
type ExecRunner struct {
	Dir   string        // 실행 파일 폴더. 비우면 manasetup 과 같은 폴더, 거기 없으면 PATH
	Ready time.Duration // 서버 준비를 기다릴 시간
}

// Path 는 도구의 실행 파일 경로를 찾는다.
func (r ExecRunner) Path(tool string) (string, error) {
	name := tool
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if r.Dir != "" {
		p := filepath.Join(r.Dir, name)
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("%s not found in %s", name, r.Dir)
		}
		return p, nil
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	p, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("%s not found next to manasetup or in PATH (use -bin DIR)", tool)
	}
	return p, nil
}

const maxToolOutput = 16 << 20

// capWriter 는 상한까지만 모은다.
type capWriter struct{ bytes.Buffer }

func (w *capWriter) Write(b []byte) (int, error) {
	if room := maxToolOutput - w.Len(); room > 0 {
		w.Buffer.Write(b[:min(len(b), room)])
	}
	return len(b), nil
}

func (r ExecRunner) Run(tool string, args []string, stdin string) (string, string, error) {
	p, err := r.Path(tool)
	if err != nil {
		return "", "", err
	}
	cmd := exec.Command(p, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb capWriter
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return out.String(), errb.String(), err
}

// execServer 는 띄운 서버 프로세스.
type execServer struct {
	cmd  *exec.Cmd
	done chan error
}

func (r ExecRunner) Start(tool string, args []string, log io.Writer) (Server, error) {
	p, err := r.Path(tool)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(p, args...)
	newProcessGroup(cmd)
	cmd.Stdin = nil
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := &execServer{cmd: cmd, done: make(chan error, 1)}
	ready := make(chan struct{})
	var once sync.Once
	var tail []string
	var mu sync.Mutex
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			fmt.Fprintln(log, line)
			mu.Lock()
			tail = append(tail, line)
			if len(tail) > 20 {
				tail = tail[1:]
			}
			mu.Unlock()
			if strings.Contains(line, `"msg":"listening"`) {
				once.Do(func() { close(ready) })
			}
		}
		io.Copy(io.Discard, pr)
	}()
	go func() {
		err := cmd.Wait()
		pw.Close()
		s.done <- err
	}()
	wait := r.Ready
	if wait == 0 {
		wait = 90 * time.Second
	}
	select {
	case <-ready:
		// 수신 로그 뒤에 포트를 못 잡고 끝나는 경우가 있어 잠깐 더 본다
		select {
		case err := <-s.done:
			mu.Lock()
			defer mu.Unlock()
			return nil, fmt.Errorf("server exited: %v\n%s", err, strings.Join(tail, "\n"))
		case <-time.After(700 * time.Millisecond):
		}
		return s, nil
	case err := <-s.done:
		mu.Lock()
		defer mu.Unlock()
		return nil, fmt.Errorf("server exited: %v\n%s", err, strings.Join(tail, "\n"))
	case <-time.After(wait):
		s.cmd.Process.Kill()
		<-s.done
		return nil, errors.New("server did not start in time")
	}
}

// Stop 은 서버를 정상 종료시킨다(유닉스 SIGTERM, Windows Ctrl+Break). 15초 안에 끝나지 않으면 강제로 끝낸다.
func (s *execServer) Stop() error {
	if err := interrupt(s.cmd); err != nil {
		s.cmd.Process.Kill()
		<-s.done
		return fmt.Errorf("server killed (graceful stop failed: %w) — run manactl verify", err)
	}
	select {
	case <-s.done:
		return nil
	case <-time.After(15 * time.Second):
		s.cmd.Process.Kill()
		<-s.done
		return errors.New("server killed after 15s — run manactl verify")
	}
}

// Tracker 는 띄운 서버를 기억하는 Runner 다. 마법사가 정리하지 못하고 끝나야 할 때(터미널 Ctrl+C)
// StopAll 로 남은 서버를 멈춘다.
type Tracker struct {
	Runner
	mu   sync.Mutex
	live []*trackedServer
}

type trackedServer struct {
	Server
	t    *Tracker
	once sync.Once
	err  error
}

func (s *trackedServer) Stop() error {
	s.once.Do(func() {
		s.err = s.Server.Stop()
		s.t.mu.Lock()
		defer s.t.mu.Unlock()
		for i, x := range s.t.live {
			if x == s {
				s.t.live = append(s.t.live[:i], s.t.live[i+1:]...)
				break
			}
		}
	})
	return s.err
}

func (t *Tracker) Start(tool string, args []string, log io.Writer) (Server, error) {
	srv, err := t.Runner.Start(tool, args, log)
	if err != nil {
		return nil, err
	}
	s := &trackedServer{Server: srv, t: t}
	t.mu.Lock()
	t.live = append(t.live, s)
	t.mu.Unlock()
	return s, nil
}

// StopAll 은 아직 돌고 있는 서버를 모두 멈춘다.
func (t *Tracker) StopAll() {
	t.mu.Lock()
	live := append([]*trackedServer(nil), t.live...)
	t.mu.Unlock()
	for _, s := range live {
		s.Stop()
	}
}
