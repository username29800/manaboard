// manasetup 은 새 manaboard 서버를 부트스트래핑하는 대화형 설치 마법사다.
//
//	manasetup [-bin DIR]
//
// manactl(init·devcert·keygen·add-account·verify), manaboard, manacli 를 차례로 실행한다. 이 도구들은
// -bin 폴더, manasetup 과 같은 폴더, PATH 순서로 찾는다. 질문은 표준 입력에서 한 줄씩 읽으므로 답을
// 파이프로 미리 넣어 자동화할 수도 있다. 자세한 절차는 BOOTSTRAP.md 를 본다.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"manaboard/internal/setup"
)

func main() {
	bin := flag.String("bin", "", "manactl·manaboard·manacli 실행 파일 폴더 (기본: manasetup 과 같은 폴더, 없으면 PATH)")
	flag.Parse()
	r := setup.ExecRunner{Dir: *bin}
	for _, t := range []string{"manactl", "manaboard", "manacli"} {
		if _, err := r.Path(t); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
	w := &setup.Wizard{P: setup.NewPrompter(os.Stdin, os.Stdout), R: r, GOOS: runtime.GOOS}
	if err := w.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
