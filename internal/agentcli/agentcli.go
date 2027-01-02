// Package agentcli 는 manacli(문서를 읽고·만들고·쓰고·고치는 명령행 도구)의 본체다.
//
// 에이전트가 manaboard 로 작업할 수 있게 하는 인터페이스로, 서버의 문서 JSON API(/api/v1/...)를 부른다.
// 로그인은 로그인 화면과 같은 방식이다: 키 파일(.mbkey)을 패스프레이즈 또는 잠금 파일(.mbunlock)로 열고,
// 서버가 준 챌린지에 이 컴퓨터 안에서 서명한다. 비밀키는 서버로 가지 않는다. 서명하기 전에 챌린지에 적힌
// 서버 ID·출처·사용자·키가 키 파일과 접속한 주소와 같은지 확인한다.
//
// 받은 세션 토큰은 세션 파일(권한 0600)에 저장하고 다음 명령에서 쓴다. 세션 파일은 그 자체로 로그인 자격이므로
// 에이전트의 작업 공간 밖에 두고, 끝나면 logout 한다. 출력은 모두 JSON 이다(read -raw 는 원문만).
package agentcli

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/fsutil"
)

// SessionCookie 는 서버의 세션 쿠키 이름.
const SessionCookie = "__Host-mb_session"

const (
	maxKeyFile   = 64 << 10 // 키 파일·잠금 파일 상한
	maxContent   = 2 << 20  // 보낼 본문 상한(서버의 doc.MaxContent 와 같다)
	maxResponse  = 16 << 20 // 받을 응답 상한
	maxChallenge = 5 * time.Minute
)

// Env 는 명령이 쓰는 입출력. 시험에서 바꿔 끼운다.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
}

// Session 은 세션 파일의 내용.
type Session struct {
	Server  string    `json:"server"` // 접속 주소(출처와 같다)
	User    string    `json:"user"`
	KeyID   string    `json:"kid"`
	Token   string    `json:"token"`
	CA      string    `json:"ca,omitempty"` // 서버 인증서를 확인할 CA 파일(절대 경로)
	Created time.Time `json:"created"`
}

// Usage 는 도움말.
const Usage = `manacli — manaboard 문서 명령행 도구(에이전트용)

로그인(로그인 화면과 같은 키 파일 방식):
  manacli login -server URL -key F.mbkey [-unlock F.mbunlock | -passphrase-file P] [-user ID] [-ca CA.pem]
      -unlock 이 없으면 패스프레이즈를 -passphrase-file, 환경 변수 MANACLI_PASSPHRASE_FILE, 표준 입력 순으로 읽는다.
      보안 키(2차 인증)가 필요한 계정은 명령행으로 로그인할 수 없다.
  manacli logout
  manacli whoami

읽기:
  manacli read ID [-rev N] [-sub S] [-edit] [-raw]   원문(마크업). -edit: 고치기용 전체 원문(쓰기 권한), -raw: 원문만 출력
  manacli list [-p N]                                최근 문서
  manacli search [-p N] 검색어
  manacli boards                                     게시판 목록
  manacli board ID [-p N] [-n 10|20|50|100]          게시판 글 목록

쓰기(본문은 -file F, '-file -' 이면 표준 입력):
  manacli create ID -type 1..6 [-title T] [-tags a,b] [-main M] [-cats a,b] [-file F]
  manacli edit ID -base N [-file F] [-title T] [-tags a,b] [-main M] [-cats a,b] [-toc true|false] [-comment C]
      -base 는 read 로 받은 latest(고치기 전에 읽은 판). 그 사이 바뀌었으면 충돌로 거절된다. 주지 않은 칸은 그대로 둔다.
  manacli post ID -file F [-reply N | -edit N | -subthread 이름] [-sub S]   포럼·워크스페이스에 글쓰기
  manacli write 게시판 -type 1|2|3 -title T [-tags a,b] -file F           게시판에 새 글

관리(관리 화면 단락 권한이 있을 때만):
  manacli pending                                    승인 대기 가입 신청
  manacli approve ID | reject ID                     가입 승인·거절
  manacli suspend ID | reinstate ID                  계정 정지·복구(삭제는 화면에서만)
  manacli invite                                     초대 코드 발급(한 번만 보인다)
  manacli grants [-obj 문서ID|접두어*|문서#단락] [-who user:ID|ugroup:그룹|pgroup:그룹|user:]
  manacli grant 주체 대상 허용 [-deny 차단]          예: grant pgroup:editors 매뉴얼/* rw-  (허용 '-' 에 -deny 없음 = 규칙 지우기)
      주체: user:ID, ugroup:그룹(ugroup:all = 모든 사용자), pgroup:권한그룹, docmanagers
      대상: 문서, 문서#단락, 접두어*, dgroup:문서그룹, 가상 문서 system:virtual#create 등

공통: -session F (기본: 환경 변수 MANACLI_SESSION_FILE, 없으면 사용자 설정 폴더의 manaboard/cli-session.json)
`

// Run 은 명령 하나를 실행하고 종료 코드를 돌려준다(0 성공, 1 실패, 2 사용법 오류).
func Run(args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(env.Stdout, Usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	c := &cmd{env: env, name: args[0]}
	err := c.run(args[1:])
	if err == nil {
		return 0
	}
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintf(env.Stderr, "manacli %s: %v\n(manacli help 로 사용법을 봅니다)\n", c.name, err)
		return 2
	}
	fmt.Fprintf(env.Stderr, "manacli %s: %v\n", c.name, err)
	return 1
}

type usageError struct{ error }

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

type cmd struct {
	env     Env
	name    string
	session string
	fs      *flag.FlagSet
}

func (c *cmd) flags() *flag.FlagSet {
	c.fs = flag.NewFlagSet(c.name, flag.ContinueOnError)
	c.fs.SetOutput(io.Discard)
	c.fs.StringVar(&c.session, "session", "", "세션 파일")
	return c.fs
}

// parse 는 플래그를 읽는다. 위치 인자(문서 ID 등)는 플래그 앞에도 뒤에도 올 수 있다.
func (c *cmd) parse(args []string, npos int) ([]string, error) {
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, usageError{err}
		}
		args = c.fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) != npos {
		return nil, usagef("인자 %d개가 필요합니다(받은 것: %d개)", npos, len(pos))
	}
	return pos, nil
}

func (c *cmd) set(name string) bool {
	found := false
	c.fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}

func (c *cmd) run(args []string) error {
	switch c.name {
	case "login":
		return c.login(args)
	case "logout":
		return c.logout(args)
	case "whoami":
		c.flags()
		if _, err := c.parse(args, 0); err != nil {
			return err
		}
		return c.getJSON("/api/v1/whoami", nil)
	case "read":
		return c.read(args)
	case "list":
		fs := c.flags()
		p := fs.Int("p", 1, "쪽")
		if _, err := c.parse(args, 0); err != nil {
			return err
		}
		return c.getJSON("/api/v1/docs", url.Values{"p": {strconv.Itoa(*p)}})
	case "search":
		fs := c.flags()
		p := fs.Int("p", 1, "쪽")
		pos, err := c.parse(args, 1)
		if err != nil {
			return err
		}
		return c.getJSON("/api/v1/search", url.Values{"q": {pos[0]}, "p": {strconv.Itoa(*p)}})
	case "boards":
		c.flags()
		if _, err := c.parse(args, 0); err != nil {
			return err
		}
		return c.getJSON("/api/v1/boards", nil)
	case "board":
		fs := c.flags()
		p := fs.Int("p", 1, "쪽")
		n := fs.Int("n", 20, "한 쪽의 글 수")
		pos, err := c.parse(args, 1)
		if err != nil {
			return err
		}
		return c.getJSON("/api/v1/board/"+escapeID(pos[0]), url.Values{"p": {strconv.Itoa(*p)}, "n": {strconv.Itoa(*n)}})
	case "create":
		return c.create(args)
	case "edit":
		return c.edit(args)
	case "post":
		return c.post(args)
	case "write":
		return c.write(args)
	case "pending", "invite":
		c.flags()
		if _, err := c.parse(args, 0); err != nil {
			return err
		}
		if c.name == "invite" {
			return c.postJSON("/api/v1/admin/invite", nil, map[string]any{})
		}
		return c.getJSON("/api/v1/admin/pending", nil)
	case "approve", "reject", "suspend", "reinstate":
		c.flags()
		pos, err := c.parse(args, 1)
		if err != nil {
			return err
		}
		return c.postJSON("/api/v1/admin/account", nil, map[string]any{"op": c.name, "id": pos[0]})
	case "grants":
		fs := c.flags()
		obj := fs.String("obj", "", "객체(문서ID, 접두어*, 문서#단락)")
		who := fs.String("who", "", "주체(user:아이디, doc:문서, user:)")
		if _, err := c.parse(args, 0); err != nil {
			return err
		}
		return c.getJSON("/api/v1/admin/grants", url.Values{"gobj": {*obj}, "gwho": {*who}})
	case "grant":
		fs := c.flags()
		deny := fs.String("deny", "", "차단 비트(r, w, x 조합)")
		pos, err := c.parse(args, 3)
		if err != nil {
			return err
		}
		return c.postJSON("/api/v1/admin/grant", nil, map[string]any{"who": pos[0], "obj": pos[1], "perm": pos[2], "deny": *deny})
	}
	return usagef("알 수 없는 명령 %q", c.name)
}

// --- 로그인 ---

func (c *cmd) login(args []string) error {
	fs := c.flags()
	server := fs.String("server", "", "서버 주소(예: https://wiki.example.com)")
	keyPath := fs.String("key", "", "키 파일(.mbkey)")
	unlockPath := fs.String("unlock", "", "잠금 파일(.mbunlock)")
	passFile := fs.String("passphrase-file", "", "키 파일 패스프레이즈 파일")
	user := fs.String("user", "", "사용자 ID(키 파일의 것과 같아야 한다)")
	ca := fs.String("ca", "", "서버 인증서를 확인할 CA 파일(PEM)")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	if *server == "" || *keyPath == "" {
		return usagef("-server 와 -key 가 필요합니다")
	}
	if *unlockPath != "" && *passFile != "" {
		return usagef("-unlock 과 -passphrase-file 중 하나만 씁니다")
	}
	origin, err := Origin(*server)
	if err != nil {
		return err
	}
	if *ca != "" {
		if *ca, err = filepath.Abs(*ca); err != nil {
			return err
		}
	}
	keyText, err := readSmall(*keyPath)
	if err != nil {
		return err
	}
	meta, err := keyfile.Inspect(keyText)
	if err != nil {
		return err
	}
	if *user != "" && *user != meta.UserID {
		return fmt.Errorf("키 파일의 사용자(%s)와 -user(%s)가 다릅니다", meta.UserID, *user)
	}
	var key *hybridsig.PrivateKey
	if *unlockPath != "" || meta.Unlock == keyfile.UnlockFile {
		if *unlockPath == "" {
			return usagef("이 키 파일은 잠금 파일(-unlock)로 엽니다")
		}
		unlockText, err := readSmall(*unlockPath)
		if err != nil {
			return err
		}
		if key, _, err = keyfile.OpenPair(keyText, unlockText); err != nil {
			return fmt.Errorf("키 파일을 열 수 없습니다: %w", err)
		}
	} else {
		pass, err := c.passphrase(*passFile)
		if err != nil {
			return err
		}
		key, _, err = keyfile.Open(keyText, pass)
		clear(pass)
		if err != nil {
			return fmt.Errorf("키 파일을 열 수 없습니다(패스프레이즈 확인): %w", err)
		}
	}

	path, err := c.sessionPath()
	if err != nil {
		return err
	}
	if old, err := loadSession(path); err == nil { // 이전 세션은 서버에서 끝낸다
		c.endSession(old)
	}
	s := &Session{Server: origin, User: meta.UserID, KeyID: meta.KeyID, CA: *ca}
	hc, err := s.client()
	if err != nil {
		return err
	}
	var ch struct {
		ID      string `json:"id"`
		Message string `json:"message"`
	}
	if _, err := do(hc, s, "POST", "/api/auth/challenge", map[string]string{"User": meta.UserID, "KeyID": meta.KeyID}, &ch, false); err != nil {
		return err
	}
	msg, err := base64.StdEncoding.DecodeString(ch.Message)
	if err != nil {
		return errors.New("서버가 준 챌린지를 읽을 수 없습니다")
	}
	if err := CheckChallenge(msg, meta, origin, time.Now()); err != nil {
		return err
	}
	sig, err := key.Sign(auth.SignPurpose, msg)
	if err != nil {
		return err
	}
	var res struct {
		OK   bool   `json:"ok"`
		Next string `json:"next"`
	}
	resp, err := do(hc, s, "POST", "/api/auth/verify", map[string]string{"ID": ch.ID, "Signature": base64.StdEncoding.EncodeToString(sig)}, &res, false)
	if err != nil {
		return err
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == SessionCookie && ck.Value != "" {
			s.Token = ck.Value
		}
	}
	if s.Token == "" || !res.OK {
		return errors.New("서버가 세션을 주지 않았습니다")
	}
	if res.Next != "/" {
		c.endSession(s)
		return errors.New("이 계정은 보안 키(2차 인증)가 필요해 명령행으로 로그인할 수 없습니다")
	}
	s.Created = time.Now().UTC()
	if err := saveSession(path, s); err != nil {
		c.endSession(s)
		return err
	}
	return c.out(map[string]any{"user": s.User, "server": s.Server, "session_file": path})
}

// CheckChallenge 는 서명하기 전에 챌린지가 이 키 파일·이 서버를 위한 것인지 확인한다.
func CheckChallenge(msg []byte, meta keyfile.Meta, origin string, now time.Time) error {
	f, err := auth.ParseChallengeMessage(msg)
	if err != nil {
		return errors.New("서버가 준 챌린지 형식이 올바르지 않습니다")
	}
	switch {
	case f.Server != meta.ServerID:
		return fmt.Errorf("이 키 파일은 다른 서버(%s)용입니다: 접속한 서버는 %s", meta.ServerID, f.Server)
	case f.Origin != origin:
		return fmt.Errorf("서버가 밝힌 주소(%s)가 접속한 주소(%s)와 다릅니다", f.Origin, origin)
	case f.UserID != meta.UserID || f.KeyID != meta.KeyID:
		return errors.New("챌린지의 사용자·키가 키 파일과 다릅니다")
	case !f.Expires.After(now) || f.Expires.Sub(now) > maxChallenge:
		return errors.New("챌린지의 유효 시간이 올바르지 않습니다(이 컴퓨터의 시계를 확인하세요)")
	}
	return nil
}

func (c *cmd) passphrase(file string) ([]byte, error) {
	if file == "" {
		file = c.env.Getenv("MANACLI_PASSPHRASE_FILE")
	}
	if file != "" {
		b, err := readSmall(file)
		if err != nil {
			return nil, err
		}
		p := []byte(strings.TrimRight(b, "\r\n"))
		if len(p) == 0 {
			return nil, errors.New("패스프레이즈 파일이 비어 있습니다")
		}
		return p, nil
	}
	fmt.Fprint(c.env.Stderr, "키 파일 패스프레이즈(입력 내용이 화면에 표시됩니다): ")
	line, err := bufio.NewReader(io.LimitReader(c.env.Stdin, 4096)).ReadString('\n')
	if err != nil && line == "" {
		return nil, errors.New("패스프레이즈를 읽지 못했습니다")
	}
	p := []byte(strings.TrimRight(line, "\r\n"))
	if len(p) == 0 {
		return nil, errors.New("패스프레이즈가 비어 있습니다")
	}
	return p, nil
}

func (c *cmd) logout(args []string) error {
	c.flags()
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	path, err := c.sessionPath()
	if err != nil {
		return err
	}
	s, err := loadSession(path)
	if errors.Is(err, os.ErrNotExist) {
		return c.out(map[string]any{"ok": true})
	}
	if err != nil {
		return err
	}
	ended := c.endSession(s)
	if err := os.Remove(path); err != nil {
		return err
	}
	return c.out(map[string]any{"ok": true, "server_ended": ended})
}

// endSession 은 서버에서 세션을 끝낸다(실패해도 계속한다).
func (c *cmd) endSession(s *Session) bool {
	hc, err := s.client()
	if err != nil {
		return false
	}
	resp, err := do(hc, s, "POST", "/logout", nil, nil, true)
	return err == nil && resp.StatusCode == http.StatusSeeOther
}

// --- 읽기 ---

func (c *cmd) read(args []string) error {
	fs := c.flags()
	rev := fs.Int("rev", 0, "판(0 = 지금)")
	sub := fs.String("sub", "", "서브스레드")
	edit := fs.Bool("edit", false, "고치기용 전체 원문")
	raw := fs.Bool("raw", false, "원문만 출력")
	pos, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	q := url.Values{}
	if *rev > 0 {
		q.Set("rev", strconv.Itoa(*rev))
	}
	if *sub != "" {
		q.Set("sub", *sub)
	}
	if *edit {
		q.Set("full", "1")
	}
	if !*raw {
		return c.getJSON("/api/v1/doc/"+escapeID(pos[0]), q)
	}
	var t struct {
		Source string `json:"source"`
	}
	if err := c.call("GET", "/api/v1/doc/"+escapeID(pos[0]), q, nil, &t); err != nil {
		return err
	}
	_, err = io.WriteString(c.env.Stdout, t.Source)
	return err
}

// --- 쓰기 ---

func (c *cmd) content(file string, required bool) (*string, error) {
	if file == "" {
		if required {
			return nil, usagef("본문이 필요합니다(-file F 또는 -file -)")
		}
		return nil, nil
	}
	var r io.Reader
	if file == "-" {
		r = c.env.Stdin
	} else {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxContent+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxContent {
		return nil, fmt.Errorf("본문이 너무 큽니다(최대 %d바이트)", maxContent)
	}
	s := string(b)
	return &s, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (c *cmd) create(args []string) error {
	fs := c.flags()
	typ := fs.Int("type", 1, "형식(1 위키, 2 포럼, 3 워크스페이스, 4 주 분류, 6 게시판)")
	title := fs.String("title", "", "제목")
	tags := fs.String("tags", "", "태그(쉼표로 구분)")
	main := fs.String("main", "", "주 분류 또는 게시판")
	cats := fs.String("cats", "", "분류(쉼표로 구분)")
	file := fs.String("file", "", "본문 파일(- = 표준 입력)")
	pos, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	body, err := c.content(*file, false)
	if err != nil {
		return err
	}
	req := map[string]any{"id": pos[0], "type": *typ, "title": *title, "tags": splitList(*tags), "main": *main, "cats": splitList(*cats), "content": ""}
	if body != nil {
		req["content"] = *body
	}
	return c.postJSON("/api/v1/docs", nil, req)
}

func (c *cmd) edit(args []string) error {
	fs := c.flags()
	base := fs.Int("base", 0, "고치기 전에 읽은 판(read 의 latest)")
	file := fs.String("file", "", "새 본문 파일(- = 표준 입력)")
	title := fs.String("title", "", "제목")
	tags := fs.String("tags", "", "태그")
	main := fs.String("main", "", "주 분류 또는 게시판")
	cats := fs.String("cats", "", "분류")
	toc := fs.Bool("toc", false, "목차 표시")
	comment := fs.String("comment", "", "고친 까닭")
	pos, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	if *base < 1 {
		return usagef("-base 가 필요합니다(manacli read %s 의 latest)", pos[0])
	}
	body, err := c.content(*file, false)
	if err != nil {
		return err
	}
	req := map[string]any{"base": *base, "comment": *comment}
	if body != nil {
		req["content"] = *body
	}
	if c.set("title") {
		req["title"] = *title
	}
	if c.set("tags") {
		req["tags"] = splitList(*tags)
	}
	if c.set("main") {
		req["main"] = *main
	}
	if c.set("cats") {
		req["cats"] = splitList(*cats)
	}
	if c.set("toc") {
		req["toc"] = *toc
	}
	if len(req) == 2 {
		return usagef("바꿀 것이 없습니다(-file, -title 등)")
	}
	return c.postJSON("/api/v1/doc/"+escapeID(pos[0]), url.Values{"action": {"edit"}}, req)
}

func (c *cmd) post(args []string) error {
	fs := c.flags()
	file := fs.String("file", "", "글 본문 파일(- = 표준 입력)")
	reply := fs.Uint64("reply", 0, "이 번호의 글에 답장")
	editN := fs.Uint64("edit", 0, "이 번호의 내 글을 고치는 편집 글")
	subthread := fs.String("subthread", "", "새 서브스레드 이름")
	sub := fs.String("sub", "", "글을 쓸 서브스레드")
	pos, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	body, err := c.content(*file, true)
	if err != nil {
		return err
	}
	req := map[string]any{"kind": "normal", "sub": *sub, "content": *body}
	n := 0
	if *reply > 0 {
		req["kind"], req["target"], n = "reply", *reply, n+1
	}
	if *editN > 0 {
		req["kind"], req["target"], n = "edit", *editN, n+1
	}
	if *subthread != "" {
		req["kind"], req["subid"], n = "subthread", *subthread, n+1
	}
	if n > 1 {
		return usagef("-reply, -edit, -subthread 중 하나만 씁니다")
	}
	return c.postJSON("/api/v1/doc/"+escapeID(pos[0]), url.Values{"action": {"post"}}, req)
}

func (c *cmd) write(args []string) error {
	fs := c.flags()
	typ := fs.Int("type", 1, "글 형식(1 위키, 2 포럼, 3 워크스페이스)")
	title := fs.String("title", "", "제목")
	tags := fs.String("tags", "", "태그")
	file := fs.String("file", "", "본문 파일(- = 표준 입력)")
	pos, err := c.parse(args, 1)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*title) == "" {
		return usagef("-title 이 필요합니다")
	}
	body, err := c.content(*file, true)
	if err != nil {
		return err
	}
	return c.postJSON("/api/v1/doc/"+escapeID(pos[0]), url.Values{"action": {"write"}},
		map[string]any{"type": *typ, "title": *title, "tags": splitList(*tags), "content": *body})
}

// --- 요청 ---

func (c *cmd) getJSON(path string, q url.Values) error {
	var v json.RawMessage
	if err := c.call("GET", path, q, nil, &v); err != nil {
		return err
	}
	return c.out(v)
}

func (c *cmd) postJSON(path string, q url.Values, body any) error {
	var v json.RawMessage
	if err := c.call("POST", path, q, body, &v); err != nil {
		return err
	}
	return c.out(v)
}

func (c *cmd) call(method, path string, q url.Values, body, out any) error {
	spath, err := c.sessionPath()
	if err != nil {
		return err
	}
	s, err := loadSession(spath)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("로그인하지 않았습니다(manacli login)")
	}
	if err != nil {
		return err
	}
	hc, err := s.client()
	if err != nil {
		return err
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	resp, err := do(hc, s, method, path, body, out, true)
	if err != nil && resp != nil && resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w — 세션이 끝났거나 끊겼습니다. 다시 manacli login 하세요", err)
	}
	return err
}

func (c *cmd) out(v any) error {
	enc := json.NewEncoder(c.env.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// do 는 요청 하나를 보낸다. withSession 이면 세션 쿠키를 붙인다. 2xx 가 아니면 서버의 오류 문구로 실패한다.
func do(hc *http.Client, s *Session, method, path string, body, out any, withSession bool) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.Server+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent())
	if withSession && s.Token != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.Token})
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return resp, err
	}
	if len(data) > maxResponse {
		return resp, errors.New("응답이 너무 큽니다")
	}
	if resp.StatusCode/100 != 2 {
		if resp.StatusCode == http.StatusSeeOther && method == "POST" && path == "/logout" {
			return resp, nil
		}
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return resp, fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return resp, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data[:min(len(data), 200)])))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp, fmt.Errorf("응답을 읽을 수 없습니다: %w", err)
		}
	}
	return resp, nil
}

func userAgent() string {
	osName := map[string]string{"windows": "Windows", "linux": "Linux", "darwin": "Mac OS X", "android": "Android"}[runtime.GOOS]
	if osName == "" {
		osName = runtime.GOOS
	}
	return "manacli/1 (" + osName + ")"
}

// escapeID 는 문서 ID 를 경로로 바꾼다('/' 는 그대로, 나머지는 조각마다 이스케이프 — 서버의 DocHref 와 같다).
func escapeID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Origin 은 서버 주소를 출처(scheme://host[:port])로 바꾼다. https 만 받고, http 는 루프백 개발 서버에만 허용한다.
func Origin(server string) (string, error) {
	u, err := url.Parse(strings.TrimRight(server, "/"))
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("서버 주소는 https://호스트[:포트] 형식이어야 합니다")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("http 는 이 컴퓨터(루프백)의 개발 서버에만 쓸 수 있습니다. https 주소를 쓰세요")
		}
	default:
		return "", errors.New("서버 주소는 https:// 로 시작해야 합니다")
	}
	return u.Scheme + "://" + u.Host, nil
}

// client 는 세션의 서버에 맞는 HTTP 클라이언트: TLS 1.3, 양자 내성 키 교환만(서버와 같다), 리다이렉트는 따라가지 않는다.
func (s *Session) client() (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}}
	if s.CA != "" {
		pem, err := readSmall(s.CA)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, errors.New("CA 파일에서 인증서를 읽지 못했습니다")
		}
		tc.RootCAs = pool
	}
	return &http.Client{
		Timeout:       60 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// --- 세션 파일 ---

func (c *cmd) sessionPath() (string, error) {
	if c.session != "" {
		return filepath.Abs(c.session)
	}
	if p := c.env.Getenv("MANACLI_SESSION_FILE"); p != "" {
		return filepath.Abs(p)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("세션 파일 위치를 정할 수 없습니다(-session 을 주세요)")
	}
	return filepath.Join(dir, "manaboard", "cli-session.json"), nil
}

func loadSession(path string) (*Session, error) {
	b, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal([]byte(b), &s); err != nil || s.Token == "" || s.Server == "" {
		return nil, errors.New("세션 파일이 올바르지 않습니다: " + path)
	}
	if _, err := Origin(s.Server); err != nil {
		return nil, err
	}
	return &s, nil
}

func saveSession(path string, s *Session) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, b, 0o600)
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxKeyFile {
		return "", fmt.Errorf("%s: 파일이 너무 큽니다", path)
	}
	return string(b), nil
}
