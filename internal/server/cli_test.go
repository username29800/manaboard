package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/agentcli"
	"manaboard/internal/crypto/keyfile"
)

// TestManacli 는 명령행 도구를 실제 서버에 붙여 본다: 키 파일 로그인(잠금 파일·패스프레이즈), 챌린지 확인,
// 읽기·만들기·고치기(충돌 포함)·포럼 글쓰기·게시판 글쓰기, 권한 거부, 로그아웃 뒤 세션 무효.
func TestManacli(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	must(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.e.srv.Certificate().Raw}), 0o600))
	sessFile := filepath.Join(dir, "sess.json")

	// 에이전트 계정: 잠금 파일로 여는 키
	keyText, unlockText, pub, err := keyfile.CreatePair(h.e.a.KR.ServerID, "agent")
	must(t, err)
	must(t, h.e.a.Accounts.Register("agent", "operator backup passphrase value", ""))
	must(t, h.e.a.Accounts.Approve("agent", "system:test"))
	_, err = h.e.a.Accounts.AddKey("agent", pub, "cli")
	must(t, err)
	keyPath, unlockPath := filepath.Join(dir, "agent.mbkey"), filepath.Join(dir, "agent.mbunlock")
	must(t, os.WriteFile(keyPath, []byte(keyText), 0o600))
	must(t, os.WriteFile(unlockPath, []byte(unlockText), 0o600))

	run := func(stdin string, want int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		env := agentcli.Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
		if code := agentcli.Run(append(args, "-session", sessFile), env); code != want {
			t.Fatalf("manacli %v: exit %d (want %d)\nstdout: %s\nstderr: %s", args, code, want, out.String(), errb.String())
		}
		if want != 0 {
			return errb.String()
		}
		return out.String()
	}
	obj := func(s string) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, s)
		}
		return m
	}

	// 로그인 전에는 아무것도 못 한다
	if e := run("", 1, "whoami"); !strings.Contains(e, "로그인하지 않았습니다") {
		t.Fatal(e)
	}
	// 인증서가 맞지 않는 주소로는 접속하지 않는다(출처 확인은 agentcli 의 TestCheckChallenge)
	other := strings.Replace(h.e.base, "127.0.0.1", "localhost", 1)
	if e := run("", 1, "login", "-server", other, "-key", keyPath, "-unlock", unlockPath, "-ca", caFile); !strings.Contains(e, "certificate") {
		t.Fatalf("certificate mismatch not caught: %s", e)
	}
	run("", 1, "login", "-server", h.e.base, "-key", keyPath, "-unlock", unlockPath) // 시험 서버 CA 를 모르면 실패
	run("", 2, "login", "-server", h.e.base, "-key", keyPath)                        // 잠금 파일 키에는 -unlock 이 필요하다
	if e := run("", 1, "login", "-server", "http://example.com", "-key", keyPath, "-unlock", unlockPath); !strings.Contains(e, "http") {
		t.Fatal(e)
	}
	out := run("", 0, "login", "-server", h.e.base, "-key", keyPath, "-unlock", unlockPath, "-ca", caFile)
	if obj(out)["user"] != "agent" {
		t.Fatal(out)
	}
	if fi, err := os.Stat(sessFile); err != nil || (os.PathSeparator == '/' && fi.Mode().Perm() != 0o600) {
		t.Fatalf("session file: %v %v", fi, err)
	}
	if m := obj(run("", 0, "whoami")); m["user"] != "agent" || m["can_create"] != false {
		t.Fatal(m)
	}

	// 권한이 없으면 서버가 거절한다(권한 판단은 서버가 한다)
	if e := run("", 1, "create", "에이전트 문서", "-title", "x"); !strings.Contains(e, "403") {
		t.Fatal(e)
	}
	h.grant("user:agent", "system:create", "w")
	out = run("# 개요 {#s-1}\n\n첫 판\n", 0, "create", "에이전트 문서", "-type", "1", "-title", "에이전트", "-tags", "a,b", "-file", "-")
	if m := obj(out); m["id"] != "에이전트 문서" {
		t.Fatal(m)
	}
	rd := obj(run("", 0, "read", "에이전트 문서", "-edit"))
	if rd["latest"].(float64) != 1 || !strings.Contains(rd["source"].(string), "첫 판") || rd["can_edit"] != true {
		t.Fatal(rd)
	}
	// 본문만 바꾸면 제목·태그는 그대로
	run("# 개요 {#s-1}\n\n둘째 판\n", 0, "edit", "에이전트 문서", "-base", "1", "-file", "-", "-comment", "에이전트가 고침")
	if raw := run("", 0, "read", "에이전트 문서", "-raw"); !strings.Contains(raw, "둘째 판") || strings.HasPrefix(raw, "{") {
		t.Fatal(raw)
	}
	if info, _ := h.e.a.Docs.Get("에이전트 문서"); info.Meta.Title != "에이전트" || len(info.Meta.Tags) != 2 || info.Rev != 2 {
		t.Fatalf("%+v", info)
	}
	// 낡은 base 는 충돌
	if e := run("x\n", 1, "edit", "에이전트 문서", "-base", "1", "-file", "-"); !strings.Contains(e, "409") {
		t.Fatal(e)
	}
	run("", 2, "edit", "에이전트 문서", "-file", "-") // -base 없음
	run("", 0, "edit", "에이전트 문서", "-base", "2", "-title", "새 제목")
	if info, _ := h.e.a.Docs.Get("에이전트 문서"); info.Meta.Title != "새 제목" || info.Rev != 3 {
		t.Fatalf("%+v", info)
	}

	// 읽기 권한만 있는 문서: 읽을 수 있지만 편집용 원문·고치기는 안 된다. 읽을 수 없는 단락은 빠진다.
	h.post(h.admin, "/new", url.Values{"id": {"공개 문서"}, "type": {"1"}, "title": {"공개"},
		"content": {"# 공개 {#pub}\n\n누구나\n\n# 비밀 {#sec}\n\n관리자만\n"}}, 200)
	h.grant("user:agent", "공개 문서", "r")
	h.grant("user:agent", "공개 문서#sec", "x") // 단락: 참조만 → 숨김
	rd = obj(run("", 0, "read", "공개 문서"))
	if src := rd["source"].(string); !strings.Contains(src, "누구나") || strings.Contains(src, "관리자만") || rd["partial"] != true || rd["can_edit"] != false {
		t.Fatal(rd)
	}
	run("", 1, "read", "공개 문서", "-edit")
	run("x", 1, "edit", "공개 문서", "-base", "1", "-file", "-")
	run("", 1, "read", "없는 문서")

	// 포럼 글쓰기와 게시판 글쓰기
	run("토론 주제\n", 0, "create", "에이전트 토론", "-type", "2", "-title", "토론", "-file", "-")
	if m := obj(run("첫 의견\n", 0, "post", "에이전트 토론", "-file", "-")); m["index"] == "" {
		t.Fatal(m)
	}
	run("답장\n", 0, "post", "에이전트 토론", "-reply", "1", "-file", "-")
	rd = obj(run("", 0, "read", "에이전트 토론"))
	if arts, _ := rd["articles"].([]any); len(arts) < 2 {
		t.Fatalf("articles: %v", rd["articles"])
	}
	h.post(h.admin, "/new", url.Values{"id": {"게시판:에이전트"}, "type": {"6"}, "title": {"에이전트 게시판"}, "content": {"x\n"}}, 200)
	run("본문\n", 1, "write", "게시판:에이전트", "-title", "보고", "-file", "-") // 게시판 W 없음
	h.grant("user:agent", "게시판:에이전트", "rw")
	if m := obj(run("보고 본문\n", 0, "write", "게시판:에이전트", "-type", "1", "-title", "작업 보고", "-file", "-")); m["id"] != "게시판:에이전트/1" {
		t.Fatal(m)
	}
	if m := obj(run("", 0, "board", "게시판:에이전트")); m["count"].(float64) != 1 {
		t.Fatal(m)
	}
	if !strings.Contains(run("", 0, "read", "게시판:에이전트/1", "-raw"), "보고 본문") {
		t.Fatal("board post not readable by path with slash")
	}
	if m := obj(run("", 0, "boards")); len(m["items"].([]any)) != 1 {
		t.Fatal(m)
	}
	if m := obj(run("", 0, "list")); m["total"].(float64) < 3 {
		t.Fatal(m)
	}
	if m := obj(run("", 0, "search", "둘째")); m["total"].(float64) < 1 {
		t.Fatal(m)
	}

	// "내 로그인 기기"에 명령행 세션으로 보인다
	found := false
	for _, s := range h.e.a.Sessions.List("agent", "") {
		found = found || strings.HasPrefix(s.Agent, "manacli")
	}
	if !found {
		t.Fatal("CLI session not labelled")
	}

	// 로그아웃하면 세션 파일이 사라지고 서버에서도 끝난다
	saved, _ := os.ReadFile(sessFile)
	if m := obj(run("", 0, "logout")); m["server_ended"] != true {
		t.Fatal(m)
	}
	if _, err := os.Stat(sessFile); !os.IsNotExist(err) {
		t.Fatal("session file kept")
	}
	must(t, os.WriteFile(sessFile, saved, 0o600))
	if e := run("", 1, "whoami"); !strings.Contains(e, "401") {
		t.Fatalf("old token still works: %s", e)
	}
	os.Remove(sessFile)

	// 패스프레이즈로 여는 키, 표준 입력으로 패스프레이즈
	ktext, kpub, err := keyfile.Create(h.e.a.KR.ServerID, "agent", []byte("correct horse battery staple"))
	must(t, err)
	_, err = h.e.a.Accounts.AddKey("agent", kpub, "cli2")
	must(t, err)
	kp := filepath.Join(dir, "agent2.mbkey")
	must(t, os.WriteFile(kp, []byte(ktext), 0o600))
	run("wrong\n", 1, "login", "-server", h.e.base, "-key", kp, "-ca", caFile)
	run("correct horse battery staple\n", 0, "login", "-server", h.e.base, "-key", kp, "-ca", caFile)
	run("", 0, "whoami")
}
