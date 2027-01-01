// manacli 는 manaboard 문서를 읽고·만들고·쓰고·고치는 명령행 도구다. 에이전트가 manaboard 로 작업할 때 쓰는
// 인터페이스로, 로그인은 로그인 화면과 같은 키 파일 방식이다. 사용법은 manacli help.
package main

import (
	"os"

	"manaboard/internal/agentcli"
)

func main() {
	os.Exit(agentcli.Run(os.Args[1:], agentcli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}))
}
