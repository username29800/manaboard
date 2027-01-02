package setup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner 는 도구를 흉내 낸다: manactl 은 만들 파일을 만들고, manacli 는 정해 둔 JSON 을 돌려준다.
type fakeRunner struct {
	t        *testing.T
	calls    []string
	pendingN int
	pending  [][]string // pending 호출마다 돌려줄 목록(마지막 값을 반복)
	started  bool
	stopped  bool
	accounts map[string]bool
}

func flagVal(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func has(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func (f *fakeRunner) Run(tool string, args []string, stdin string) (string, string, error) {
	f.calls = append(f.calls, tool+" "+strings.Join(args, " "))
	fail := func(msg string) (string, string, error) { return "", msg, errors.New("exit status 1") }
	if tool == "manactl" {
		data := flagVal(args, "-data")
		switch args[0] {
		case "init":
			b, err := os.ReadFile(flagVal(args, "-passphrase-file"))
			if err != nil || len(bytes.TrimSpace(b)) < 20 {
				return fail("error: bad passphrase")
			}
			os.WriteFile(filepath.Join(data, "keyring.mbk"), []byte(`{"server_id":"srv123"}`), 0o600)
			return "keyring created; server id: srv123\n", "", nil
		case "devcert":
			os.WriteFile(filepath.Join(data, "dev-cert.pem"), []byte("cert"), 0o600)
			os.WriteFile(filepath.Join(data, "dev-key.pem"), []byte("key"), 0o600)
			return "", "", nil
		case "keygen":
			out := flagVal(args, "-out")
			if has(args, "-pair") {
				os.WriteFile(strings.TrimSuffix(out, ".mbkey")+".mbunlock", []byte("unlock"), 0o600)
			} else if _, err := os.Stat(flagVal(args, "-passphrase-file")); err != nil {
				return fail("error: no key passphrase")
			}
			os.WriteFile(out, []byte("key"), 0o600)
			os.WriteFile(out+".pub", []byte("pub"), 0o600)
			return "key file: " + out + "\n", "", nil
		case "add-account":
			u := flagVal(args, "-user")
			for _, p := range []string{"-pub", "-password-file", "-passphrase-file"} {
				if _, err := os.Stat(flagVal(args, p)); err != nil {
					return fail("error: missing " + p)
				}
			}
			if f.accounts[u] {
				return fail("error: auth: already exists")
			}
			f.accounts[u] = true
			return "active account: " + u + "\n", "", nil
		case "verify":
			return "store: 3 records\nok\n", "", nil
		}
	}
	if tool == "manacli" {
		if flagVal(args, "-session") == "" {
			f.t.Errorf("manacli without -session: %v", args)
		}
		switch args[0] {
		case "login":
			return `{"user":"alice"}`, "", nil
		case "whoami":
			return `{"user":"alice","read_only":false}`, "", nil
		case "pending":
			list := f.pending[min(f.pendingN, len(f.pending)-1)]
			f.pendingN++
			var items []string
			for _, id := range list {
				items = append(items, fmt.Sprintf(`{"id":%q}`, id))
			}
			return `{"items":[` + strings.Join(items, ",") + `]}`, "", nil
		case "invite":
			return `{"code":"INVITE-CODE-1"}`, "", nil
		case "approve", "grant", "logout":
			return `{}`, "", nil
		}
	}
	return fail("unexpected " + tool + " " + args[0])
}

type fakeServer struct{ f *fakeRunner }

func (s fakeServer) Stop() error { s.f.stopped = true; return nil }

func (f *fakeRunner) Start(tool string, args []string, log io.Writer) (Server, error) {
	f.calls = append(f.calls, "start "+tool+" "+strings.Join(args, " "))
	f.started = true
	return fakeServer{f}, nil
}

func runWizard(t *testing.T, f *fakeRunner, answers ...string) string {
	t.Helper()
	var out bytes.Buffer
	w := &Wizard{P: NewPrompter(strings.NewReader(strings.Join(answers, "\n")+"\n"), &out), R: f, GOOS: "linux"}
	if err := w.Run(); err != nil {
		t.Fatalf("wizard: %v\n%s", err, out.String())
	}
	return out.String()
}

func newFake(t *testing.T) *fakeRunner {
	return &fakeRunner{t: t, accounts: map[string]bool{}, pending: [][]string{{}, {"carol"}}}
}

func calls(f *fakeRunner, prefix string) []string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func TestWizardDev(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	f := newFake(t)
	out := runWizard(t, f,
		"2", "", // 개발, HTTPS
		data, "", // 데이터 폴더, 산출물(기본)
		"",     // 키링 패스프레이즈: 무작위
		"", "", // 수신 주소, 공개 주소
		"",           // 가입 방식(개발 기본 open)
		"alice",      // 첫 관리자
		"",           // 잠금 파일 방식
		"",           // 백업 비밀번호: 무작위
		"bob",        // 다른 -admin
		"",           // 실행 스크립트 만들기: 예
		"",           // 서버 띄우기: 예
		"",           // 보조 관리자 만들기: 예
		"carol", "2", // ID, 운영 관리자
		"", // 가입 신청 마침
		"", // 더 만들기: 아니요(기본)
	)
	setupDir := filepath.Join(root, "manaboard-setup")
	kp, err := os.ReadFile(filepath.Join(setupDir, "keyring.passphrase"))
	must(t, err)
	pw, err := os.ReadFile(filepath.Join(setupDir, "alice.backup.passphrase"))
	must(t, err)
	for _, secret := range []string{strings.TrimSpace(string(kp)), strings.TrimSpace(string(pw))} {
		if len(secret) < 20 || strings.Contains(out, secret) {
			t.Fatalf("secret %q too short or printed", secret)
		}
	}
	conf, err := os.ReadFile(filepath.Join(setupDir, "manaboard.conf"))
	must(t, err)
	for _, want := range []string{"origin           = https://localhost:8443", "admin            = alice", "admin            = bob",
		"dev              = true", "signup           = open", "cert             = " + filepath.Join(data, "dev-cert.pem")} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(string(conf), "passphrase") && strings.Contains(string(conf), string(kp)) {
		t.Fatal("config contains the passphrase")
	}
	if len(calls(f, "manactl devcert")) != 1 || len(calls(f, "manactl keygen")) != 1 || !has(strings.Fields(calls(f, "manactl keygen")[0]), "-pair") {
		t.Fatalf("calls: %v", f.calls)
	}
	if !f.started || !f.stopped {
		t.Fatal("server not started and stopped")
	}
	login := calls(f, "manacli login")
	if len(login) != 1 || !strings.Contains(login[0], "-ca "+filepath.Join(data, "dev-cert.pem")) || !strings.Contains(login[0], "-unlock") {
		t.Fatalf("login: %v", login)
	}
	if len(calls(f, "manacli invite")) != 0 {
		t.Fatal("invite issued in open signup mode")
	}
	if len(calls(f, "manacli approve carol")) != 1 {
		t.Fatalf("calls: %v", f.calls)
	}
	grants := calls(f, "manacli grant user:carol")
	if len(grants) != len(Roles[1].Grants) {
		t.Fatalf("grants: %v", grants)
	}
	if !strings.Contains(grants[0], "system:acl rwx") {
		t.Fatal(grants[0])
	}
	if len(calls(f, "manacli logout")) == 0 {
		t.Fatal("no logout")
	}

	// 다시 실행하면 만든 것은 건너뛴다(키링 재사용, 키 파일 재사용, 계정 있음).
	f2 := newFake(t)
	f2.accounts["alice"] = true
	out = runWizard(t, f2,
		"2", "",
		data, "",
		"", // 기존 키링 패스프레이즈 파일(기본)
		"", "",
		"",
		"alice",
		"",  // 기존 키 파일 쓰기: 예
		"",  // 다른 -admin 없음
		"",  // 설정 파일 새로 쓰기: 예
		"",  // 실행 스크립트 만들기: 예
		"",  // 이미 있는 스크립트 새로 쓰기: 예
		"n", // 서버 띄우지 않음
	)
	if len(calls(f2, "manactl init")) != 0 || len(calls(f2, "manactl keygen")) != 0 || len(calls(f2, "manactl devcert")) != 0 {
		t.Fatalf("resume re-created things: %v", f2.calls)
	}
	if !strings.Contains(out, "이미 있습니다. 건너뜁니다") || f2.started {
		t.Fatalf("resume output:\n%s", out)
	}
}

func TestWizardProduction(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "srv", "data")
	f := newFake(t)
	out := runWizard(t, f,
		"1",
		data, filepath.Join(data, "inside"), filepath.Join(root, "out"), // 데이터 안의 산출물 폴더는 거절
		"2", "short", "a keyring passphrase long enough", // 직접 입력: 짧으면 거절
		"127.0.0.1:9443",
		"http://wiki.test", "https://wiki.test/path", "https://wiki.test", // http·경로는 거절
		filepath.Join(root, "none.pem"), filepath.Join(root, "none-key.pem"),
		"",                                                      // 가입 방식(운영 기본 invite)
		"n",                                                     // 임시 로그인 끔
		filepath.Join(data, "b"), filepath.Join(root, "backup"), // 데이터 안의 백업 폴더는 거절
		"",                 // 체크포인트 없음
		"0.0.0.0:9464", "", // 루프백이 아니면 거절, 기본값
		"Alice", "alice", // 대문자 ID 거절
		"2", "", // 패스프레이즈 방식, 무작위
		"2", "alice-is-the-admin-here", "correct horse battery staple", // 아이디가 들어간 비밀번호는 거절
		"carol, dave",
		"",         // 실행 스크립트: 예
		"",         // systemd 유닛: 예
		"root", "", // 서비스 계정: root 는 거절, 기본 manaboard
		"etc/manaboard.conf", "", // 상대 경로 거절, 기본값
		"", // 봉인한 패스프레이즈 위치
	)
	conf, err := os.ReadFile(filepath.Join(root, "out", "manaboard.conf"))
	must(t, err)
	for _, want := range []string{"origin           = https://wiki.test", "signup           = invite", "temp-login       = false",
		"backup-dir       = " + filepath.Join(root, "backup"), "metrics-addr     = 127.0.0.1:9464", "admin            = carol", "admin            = dave"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(string(conf), "dev") {
		t.Errorf("production config has dev settings:\n%s", conf)
	}
	kg := calls(f, "manactl keygen")
	if len(kg) != 1 || has(strings.Fields(kg[0]), "-pair") || !strings.Contains(kg[0], "alice.key.passphrase") {
		t.Fatalf("keygen: %v", kg)
	}
	if f.started || !strings.Contains(out, "인증서가 없어 서버를 띄울 수 없으므로") {
		t.Fatalf("server step should be skipped without a certificate:\n%s", out)
	}
	unit, err := os.ReadFile(filepath.Join(root, "out", "manaboard.service"))
	must(t, err)
	for _, want := range []string{"\nUser=manaboard\n", "-config /etc/manaboard/manaboard.conf", "keyring-passphrase:/etc/manaboard/keyring-passphrase.cred",
		"\nReadWritePaths=" + data + " " + filepath.Join(root, "backup") + "\n"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if sh, err := os.ReadFile(filepath.Join(root, "out", "start-manaboard.sh")); err != nil || !strings.Contains(string(sh), "exec \"$EXE\" -config") {
		t.Fatalf("launch script: %v\n%s", err, sh)
	}
	if !strings.Contains(out, "systemd-creds") {
		t.Fatal("production summary lacks the sealing step")
	}
}

func TestWizardInviteAndEOF(t *testing.T) {
	root := t.TempDir()
	f := newFake(t)
	f.pending = [][]string{{}, {"someone"}, {"carol"}}
	out := runWizard(t, f,
		"2", "2", // 개발, HTTP
		filepath.Join(root, "data"), "",
		"",
		"", "",
		"2", // invite
		"alice", "", "", "",
		"",               // 실행 스크립트 만들기: 예
		"",               // 서버 띄우기
		"", "carol", "1", // 보조 관리자: 가입 승인 담당
		"", "", // 첫 확인: 다른 사람만 → 다시 확인
		"",  // 두 번째 확인
		"n", // 더 만들지 않음
	)
	if !strings.Contains(out, "INVITE-CODE-1") || !strings.Contains(out, "http://127.0.0.1:8080/signup") {
		t.Fatalf("invite not shown:\n%s", out)
	}
	if len(calls(f, "manacli grant user:carol")) != len(Roles[0].Grants) {
		t.Fatalf("calls: %v", f.calls)
	}
	if strings.Contains(calls(f, "manacli login")[0], "-ca") {
		t.Fatal("HTTP dev login should not pass -ca")
	}

	// 답이 모자라면 멈춘다.
	var b bytes.Buffer
	w := &Wizard{P: NewPrompter(strings.NewReader("2\n"), &b), R: newFake(t), GOOS: "linux"}
	if err := w.Run(); !errors.Is(err, ErrAborted) {
		t.Fatalf("err = %v", err)
	}
}

func TestPrompterLimits(t *testing.T) {
	long := strings.Repeat("a", MaxAnswer+10)
	var out bytes.Buffer
	p := NewPrompter(strings.NewReader(long+"\nok\r\nlast"), &out)
	if _, err := p.Ask("x", "", nil); err == nil {
		t.Fatal("long answer accepted")
	}
	if s, _ := p.Ask("x", "", nil); s != "ok" {
		t.Fatalf("got %q", s)
	}
	if s, _ := p.Ask("x", "", nil); s != "last" {
		t.Fatalf("got %q", s)
	}
	if _, err := p.Ask("x", "", nil); !errors.Is(err, ErrAborted) {
		t.Fatal(err)
	}
}

func TestWithin(t *testing.T) {
	d := filepath.Join("a", "data")
	for p, want := range map[string]bool{d: true, filepath.Join(d, "x"): true, filepath.Join("a", "data2"): false, "a": false, filepath.Join("a", "..data"): false} {
		if within(p, d) != want {
			t.Errorf("within(%q) = %v", p, !want)
		}
	}
}

func FuzzPrompter(f *testing.F) {
	f.Add("1\n\nabc\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		p := NewPrompter(strings.NewReader(in), io.Discard)
		for i := 0; i < 5; i++ {
			s, err := p.Ask("q", "", nil)
			if err != nil {
				break
			}
			if len(s) > MaxAnswer {
				t.Fatal("answer over limit")
			}
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
