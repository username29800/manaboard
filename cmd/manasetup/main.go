// manasetup 은 새 manaboard 서버를 부트스트래핑하는 대화형 설치 마법사다.
//
//	manasetup [-bin DIR]                              터미널에서 묻고 답한다
//	manasetup -web [-web-addr 127.0.0.1:7990] [-bin DIR]  같은 절차를 브라우저로 진행한다
//
// manactl(init·devcert·keygen·add-account·verify), manaboard, manacli 를 차례로 실행한다. 이 도구들은
// -bin 폴더, manasetup 과 같은 폴더, PATH 순서로 찾는다. 터미널 모드는 질문을 표준 입력에서 한 줄씩 읽으므로
// 답을 파이프로 미리 넣어 자동화할 수도 있다.
//
// 웹 모드는 루프백 주소에서만 열린다. 원격 서버라면 SSH 로컬 터널(ssh -L 7990:127.0.0.1:7990 host)을 만든 뒤
// 자기 컴퓨터의 브라우저로 연다. 시작할 때 표준 출력에 나오는 패스프레이즈(하이픈으로 이은 단어 8개)를
// 입력해야 진행할 수 있다. 자세한 절차는 BOOTSTRAP.md 를 본다.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"manaboard/internal/setup"
)

func main() {
	bin := flag.String("bin", "", "manactl·manaboard·manacli 실행 파일 폴더 (기본: manasetup 과 같은 폴더, 없으면 PATH)")
	web := flag.Bool("web", false, "브라우저로 진행하는 웹 UI 를 루프백 주소에 연다")
	webAddr := flag.String("web-addr", "127.0.0.1:7990", "웹 UI 수신 주소 (루프백만: 127.0.0.1, ::1, localhost)")
	flag.Parse()
	er := setup.ExecRunner{Dir: *bin}
	for _, t := range []string{"manactl", "manaboard", "manacli"} {
		if _, err := er.Path(t); err != nil {
			fail(err)
		}
	}
	r := &setup.Tracker{Runner: er}
	if *web {
		if err := runWeb(r, *webAddr); err != nil {
			fail(err)
		}
		return
	}
	// 터미널 모드: 표준 입력을 기다리는 중에는 마법사를 깨울 수 없으므로, Ctrl+C 가 오면 띄운 서버만 멈추고 끝낸다.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\nmanasetup: 중단합니다…")
		r.StopAll()
		os.Exit(130)
	}()
	w := &setup.Wizard{P: setup.NewPrompter(os.Stdin, os.Stdout), R: r, GOOS: runtime.GOOS}
	if err := w.Run(); err != nil {
		r.StopAll()
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func runWeb(r *setup.Tracker, addr string) error {
	ln, err := setup.ListenLoopback(addr)
	if err != nil {
		return err
	}
	pass := setup.NewPassphrase(setup.PassphraseWords)
	ui := setup.NewWebUI()
	ws := setup.NewWebServer(ui, pass, os.Stdout)
	hs := ws.NewHTTPServer()
	go func() {
		if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "manasetup web:", err)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	fmt.Println("manaboard 설치 마법사 — 웹 UI")
	fmt.Printf("  주소:         http://%s/\n", ln.Addr())
	fmt.Printf("  패스프레이즈: %s\n", pass)
	fmt.Println("  이 주소는 이 컴퓨터(루프백)에서만 열립니다. 원격 서버라면 자기 컴퓨터에서 SSH 로컬 터널을 만든 뒤 엽니다:")
	fmt.Printf("    ssh -L %s:127.0.0.1:%s <서버>   →   http://127.0.0.1:%s/\n", port, port, port)
	fmt.Println("  패스프레이즈는 이 화면에만 나오며, 다시 시작하면 바뀝니다. 끝내려면 Ctrl+C.")

	wizardDone := make(chan error, 1)
	go func() {
		w := &setup.Wizard{P: ui, R: r, GOOS: runtime.GOOS}
		err := w.Run()
		ui.Finish(err)
		wizardDone <- err
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var werr error
	select {
	case <-ws.Quit():
		werr = <-wizardDone
	case <-ctx.Done():
		// 질문을 기다리던 마법사를 깨워 정리(띄운 서버 종료·manacli 로그아웃)하게 한다.
		fmt.Println("\nmanasetup: 중단합니다…")
		ui.Abort()
		select {
		case werr = <-wizardDone:
		case <-time.After(30 * time.Second):
			werr = errors.New("setup: wizard did not stop in 30s")
		}
		r.StopAll()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(sctx)
	if werr != nil && !errors.Is(werr, setup.ErrAborted) {
		return werr
	}
	if errors.Is(werr, setup.ErrAborted) {
		return errors.New("setup: aborted")
	}
	fmt.Println("manasetup: 끝.")
	return nil
}
