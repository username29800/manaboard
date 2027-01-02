// Package setup 은 새 manaboard 서버를 부트스트래핑하는 설치 마법사(manasetup)의 본체다.
//
// 마법사는 manactl(init·devcert·keygen·add-account·verify), manaboard, manacli 를 차례로 실행하는 래퍼다.
// 표준 입출력으로 하나씩 묻고, 답을 파이프로 미리 넣어도 같은 순서로 읽는다. 비밀 값(키링 패스프레이즈,
// 백업 비밀번호, 키 파일 패스프레이즈)은 되도록 무작위로 만들어 설치 폴더의 파일(권한 0600)에만 쓰고
// 화면에는 내지 않는다. 도구에는 파일 경로로 넘긴다.
//
// 단계: 설치 종류 → 폴더 → 키링 → TLS·서버 설정 → 첫 관리자 → 설정 파일 → 무결성 검사 →
// (선택) 서버를 잠시 띄워 manacli 로 관리자 로그인 → 웹 가입 신청을 받아 보조 관리자 승인·권한 위임 → 정리.
// 이미 만든 키링·키 파일·계정이 있으면 건너뛰므로 중간에 멈춘 뒤 다시 실행해도 된다.
package setup

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/fsutil"
)

// Wizard 는 설치 마법사 한 번의 실행.
type Wizard struct {
	P    UI
	R    Runner
	GOOS string

	st state
}

type state struct {
	dev, devHTTP      bool
	data, out         string
	kpFile            string // 키링 패스프레이즈 파일
	serverID          string
	addr, origin      string
	cert, key, ca     string
	signup            string
	tempLogin         bool
	backupDir, cpDir  string
	metrics           string
	admin             string
	extraAdmins       []string
	keyFile           string
	unlockFile        string // 잠금 파일 방식이면
	keyPassFile       string // 패스프레이즈 방식이면
	pwFile            string
	conf              string
	session           string
	files             []string // 만든 파일(요약용)
	secondary         []string // 승인한 보조 관리자
	secondaryRole     map[string]string
	serverLogFile     string
	skippedServerStep bool
	launch            launchState
}

// Role 은 보조 관리자에게 줄 권한 묶음.
type Role struct {
	Name   string
	Desc   string
	Grants []Grant
}

// Grant 는 manacli grant 한 줄(주체는 user:보조관리자).
type Grant struct {
	Obj, Perm string
}

// Roles 는 보조 관리자 역할. -admin 관리자와 달리 규칙으로 받은 권한만 가진다.
// ACL 시스템 데이터(system:acl)의 단락 쓰기에는 문서 전체 W 가 필요하므로(단락 권한 = 문서 권한 ∧ 단락 권한)
// 문서에는 rwx 를 주고, 맡기지 않는 단락은 명시적으로 낮춘다(x 만 = 숨김, rx = 읽기만). 단락 규칙이 없으면 문서
// 권한을 그대로 따르기 때문이다. 문서가 아닌 객체(사용자, 문서 만들기, 권한 구조)는 가상 문서 system:virtual 의
// 단락이다. 규칙을 바꾸려면 권한 단락(grants) W, 권한 구조를 바꾸려면 해당 가상 문서 단락 W 가 필요하다.
var Roles = []Role{
	{
		Name: "가입 승인 담당",
		Desc: "가입 신청 승인·거절과 초대 코드 발급만. 사용자 목록은 읽기만, 나머지 관리 단락은 숨김",
		Grants: []Grant{
			{"system:acl", "rwx"},
			{"system:acl#" + app.SecNewAccounts, "rwx"},
			{"system:acl#" + app.SecUsers, "rx"},
			{"system:acl#" + app.SecDocuments, "x"},
			{"system:acl#" + app.SecGrants, "x"},
			{"system:acl#" + app.SecStructure, "x"},
			{"system:acl#" + app.SecTags, "x"},
			{"system:acl#" + app.SecAudit, "x"},
		},
	},
	{
		Name: "운영 관리자(권한 부여 제외)",
		Desc: "가입·사용자(정지·복구)·문서(휴지통 파기)·태그 요청 관리, 감사 기록 읽기, 문서 생성. 권한 목록·권한 구조는 읽기만",
		Grants: []Grant{
			{"system:acl", "rwx"},
			{"system:acl#" + app.SecNewAccounts, "rwx"},
			{"system:acl#" + app.SecUsers, "rwx"},
			{"system:virtual#user:*", "rwx"},
			{"system:acl#" + app.SecDocuments, "rwx"},
			{"system:acl#" + app.SecTags, "rwx"},
			{"system:acl#" + app.SecAudit, "rx"},
			{"system:acl#" + app.SecGrants, "rx"},
			{"system:acl#" + app.SecStructure, "rx"},
			{"system:virtual#create", "rwx"},
		},
	},
	{
		Name: "전체 위임(권한 부여 포함)",
		Desc: "관리 화면의 모든 단락 + 문서 규칙 설정 + 권한 구조(그룹·프리셋) 관리 + 문서·게시판 생성. 자기가 가진 범위 안에서만 남에게 권한을 줄 수 있다",
		Grants: []Grant{
			{"system:acl", "rwx"},
			{"system:acl#" + app.SecNewAccounts, "rwx"},
			{"system:acl#" + app.SecUsers, "rwx"},
			{"system:virtual#user:*", "rwx"},
			{"system:acl#" + app.SecDocuments, "rwx"},
			{"system:acl#" + app.SecTags, "rwx"},
			{"system:acl#" + app.SecAudit, "rwx"},
			{"system:acl#" + app.SecGrants, "rwx"},
			{"system:acl#" + app.SecStructure, "rwx"},
			{"system:virtual#ugroup:*", "rwx"},
			{"system:virtual#dgroup:*", "rwx"},
			{"system:virtual#preset:*", "rwx"},
			{"system:virtual#create", "rwx"},
			{"system:virtual#create-board", "rwx"},
		},
	},
}

// Run 은 마법사를 처음부터 끝까지 진행한다.
func (w *Wizard) Run() error {
	p := w.P
	p.Say("manaboard 설치 마법사")
	p.Say("새 서버의 키링, 첫 관리자, 설정 파일을 만들고, 원하면 서버를 잠시 띄워 보조 관리자 계정까지 만듭니다.")
	p.Say("서버(manaboard)가 같은 데이터 폴더로 돌고 있으면 먼저 멈추세요. 기본값은 터미널에서는 대괄호 안에 보이며 Enter 로 고르고, 웹에서는 미리 채워져 있습니다.")
	steps := []struct {
		title string
		fn    func() error
	}{
		{"설치 종류", w.stepMode},
		{"폴더", w.stepDirs},
		{"서버 키링", w.stepKeyring},
		{"접속 주소와 서버 설정", w.stepServer},
		{"첫 관리자", w.stepAdmin},
		{"설정 파일", w.stepConfig},
		{"실행 스크립트", w.stepLaunch},
		{"무결성 검사", w.stepVerify},
		{"관리자 로그인과 보조 관리자", w.stepOnline},
	}
	for i, s := range steps {
		p.Section(i+1, s.title)
		if err := s.fn(); err != nil {
			return err
		}
	}
	w.summary()
	return nil
}

// --- 1. 설치 종류 ---

func (w *Wizard) stepMode() error {
	n, err := w.P.Choose("어떤 서버를 설치하나요?", []string{
		"운영 서버(공인 인증서, 공개 주소)",
		"개발·시험 서버(이 컴퓨터에서만 접속)",
	}, 1)
	if err != nil {
		return err
	}
	w.st.dev = n == 2
	if !w.st.dev {
		return nil
	}
	n, err = w.P.Choose("개발 서버의 접속 방식", []string{
		"HTTPS + 개발용 자체 서명 인증서(manactl devcert)",
		"HTTP(루프백 전용, TLS 없음 — 브라우저 화면 확인용)",
	}, 1)
	w.st.devHTTP = n == 2
	return err
}

// --- 2. 폴더 ---

func (w *Wizard) stepDirs() error {
	p := w.P
	def := "data"
	if !w.st.dev && w.GOOS == "linux" {
		def = "/var/lib/manaboard"
	}
	data, err := p.Ask("데이터 폴더", def, nonEmpty)
	if err != nil {
		return err
	}
	if w.st.data, err = filepath.Abs(data); err != nil {
		return err
	}
	if exists(filepath.Join(w.st.data, "keyring.mbk")) {
		p.Say("  이 폴더에는 이미 키링이 있습니다. 만들어 둔 것은 건너뛰고 이어서 진행합니다.")
	} else if ents, err := os.ReadDir(w.st.data); err == nil && len(ents) > 0 {
		ok, err := p.Confirm("  폴더가 비어 있지 않고 키링도 없습니다. 그래도 여기에 설치할까요?", false)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("setup: choose an empty data folder")
		}
	}
	out, err := p.Ask("설치 산출물 폴더(키 파일·비밀 값·설정 파일을 둘 곳, 데이터 폴더 밖)",
		filepath.Join(filepath.Dir(w.st.data), "manaboard-setup"), func(s string) error {
			a, err := filepath.Abs(s)
			if err != nil {
				return err
			}
			if within(a, w.st.data) {
				return errors.New("데이터 폴더 안에 두면 자동 백업에 비밀 값이 들어갑니다. 다른 곳을 고르세요")
			}
			return nil
		})
	if err != nil {
		return err
	}
	w.st.out, _ = filepath.Abs(out)
	for _, d := range []string{w.st.data, w.st.out} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	w.st.session = filepath.Join(w.st.out, "cli-session.json")
	return nil
}

// --- 3. 키링 ---

func (w *Wizard) stepKeyring() error {
	p := w.P
	kp := filepath.Join(w.st.out, "keyring.passphrase")
	if exists(filepath.Join(w.st.data, "keyring.mbk")) {
		def := ""
		if exists(kp) {
			def = kp
		}
		f, err := p.Ask("기존 키링의 패스프레이즈 파일", def, fileExists)
		if err != nil {
			return err
		}
		w.st.kpFile, _ = filepath.Abs(f)
		return w.readServerID()
	}
	if exists(kp) {
		ok, err := p.Confirm("  "+kp+" 가 이미 있습니다. 이 패스프레이즈로 새 키링을 만들까요?", true)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("setup: move %s away first", kp)
		}
	} else if err := w.secretFile(kp, "키링 패스프레이즈", 20, ""); err != nil {
		return err
	}
	w.st.kpFile = kp
	out, err := w.tool("manactl", "init", "-data", w.st.data, "-passphrase-file", kp)
	if err != nil {
		return err
	}
	p.Say("  키링을 만들었습니다. %s", strings.TrimSpace(out))
	p.Say("  키링(%s)과 패스프레이즈는 서로 다른 오프라인 매체에도 따로 보관하세요. 둘을 잃으면 백업이 있어도 복구할 수 없습니다.",
		filepath.Join(w.st.data, "keyring.mbk"))
	return w.readServerID()
}

func (w *Wizard) readServerID() error {
	b, err := os.ReadFile(filepath.Join(w.st.data, "keyring.mbk"))
	if err != nil {
		return err
	}
	var f struct {
		ServerID string `json:"server_id"`
	}
	if json.Unmarshal(b, &f) != nil || f.ServerID == "" {
		return errors.New("setup: malformed keyring file")
	}
	w.st.serverID = f.ServerID
	return nil
}

// secretFile 은 비밀 값을 무작위로 만들거나 직접 받아 파일(0600)에 쓴다. 만든 값은 화면에 내지 않는다.
func (w *Wizard) secretFile(path, what string, minLen int, policyUser string) error {
	n, err := w.P.Choose(what+"를 어떻게 정할까요?", []string{"무작위로 만들어 파일에 저장(권장)", "직접 입력"}, 1)
	if err != nil {
		return err
	}
	check := func(s string) error {
		if len(s) < minLen {
			return fmt.Errorf("%d바이트 이상이어야 합니다", minLen)
		}
		if policyUser != "" {
			if err := passhash.CheckPolicyFor(policyUser, s); err != nil {
				return errors.New("추측하기 쉬운 값입니다(15자 이상, 아이디·흔한 낱말·반복 금지)")
			}
		}
		return nil
	}
	var v string
	if n == 1 {
		for {
			v = randomSecret()
			if check(v) == nil {
				break
			}
		}
	} else if v, err = w.P.Secret(what, check); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(path, []byte(v+"\n"), 0o600); err != nil {
		return err
	}
	w.st.files = append(w.st.files, path)
	w.P.Say("  %s를 %s 에 저장했습니다(권한 0600).", what, path)
	return nil
}

// randomSecret 은 24바이트 무작위 값(base64url 32자).
func randomSecret() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- 4. 접속 주소와 서버 설정 ---

func (w *Wizard) stepServer() error {
	p := w.P
	st := &w.st
	defAddr := "0.0.0.0:443"
	switch {
	case st.devHTTP:
		defAddr = "127.0.0.1:8080"
	case st.dev:
		defAddr = "127.0.0.1:8443"
	}
	var err error
	if st.addr, err = p.Ask("수신 주소(호스트:포트)", defAddr, w.checkAddr); err != nil {
		return err
	}
	_, port, _ := net.SplitHostPort(st.addr)
	defOrigin := "https://wiki.example.com"
	switch {
	case st.devHTTP:
		defOrigin = "http://127.0.0.1:" + port
	case st.dev:
		defOrigin = "https://localhost:" + port
	}
	if st.origin, err = p.Ask("공개 주소(origin, 사용자가 주소창에 치는 값과 정확히 같아야 함)", defOrigin, w.checkOrigin); err != nil {
		return err
	}
	if st.dev && !st.devHTTP {
		st.cert, st.key = filepath.Join(st.data, "dev-cert.pem"), filepath.Join(st.data, "dev-key.pem")
		if exists(st.cert) && exists(st.key) {
			p.Say("  개발용 인증서가 이미 있습니다: %s", st.cert)
		} else {
			if _, err := w.tool("manactl", "devcert", "-data", st.data); err != nil {
				return err
			}
			p.Say("  개발용 인증서를 만들었습니다: %s (브라우저가 경고를 띄웁니다. 운영에 쓰지 마세요)", st.cert)
		}
		st.ca = st.cert
	} else if !st.dev {
		if st.cert, err = p.Ask("TLS 인증서(fullchain.pem)", "/etc/manaboard/tls/fullchain.pem", nonEmpty); err != nil {
			return err
		}
		if st.key, err = p.Ask("TLS 개인키(privkey.pem)", "/etc/manaboard/tls/privkey.pem", nonEmpty); err != nil {
			return err
		}
		if !exists(st.cert) || !exists(st.key) {
			p.Say("  ! 인증서 파일이 아직 없습니다. 설정 파일은 만들지만, 인증서를 둔 뒤에야 서버를 띄울 수 있습니다.")
		}
	}

	signups := []string{"open", "invite", "closed"}
	def := 2
	if st.dev {
		def = 1
	}
	n, err := p.Choose("가입 방식", []string{
		"open — 누구나 신청, 관리자가 승인",
		"invite — 관리자가 발급한 초대 코드가 있어야 신청(운영 권장)",
		"closed — 웹 가입을 받지 않음(보조 관리자도 웹으로 만들 수 없음)",
	}, def)
	if err != nil {
		return err
	}
	st.signup = signups[n-1]
	st.tempLogin = true
	if !st.dev {
		if st.tempLogin, err = p.Confirm("백업 비밀번호 로그인 뒤 읽기 전용 임시 로그인(1시간)을 허용할까요? 기밀 문서를 다루면 끄세요", true); err != nil {
			return err
		}
		if st.backupDir, err = p.Ask("자동 백업 폴더(데이터와 다른 매체, 비우면 끔)", "", w.checkOutsideData); err != nil {
			return err
		}
		if st.cpDir, err = p.Ask("추가 체크포인트 폴더(데이터와 다른 매체, 비우면 없음)", "", w.checkOutsideData); err != nil {
			return err
		}
		if st.metrics, err = p.Ask("모니터링 주소(루프백만, 비우면 끔)", "127.0.0.1:9464", checkLoopbackAddr); err != nil {
			return err
		}
	}
	return nil
}

func (w *Wizard) checkAddr(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return errors.New("호스트:포트 형식으로 적으세요(예: 127.0.0.1:8443)")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("포트가 올바르지 않습니다")
	}
	if w.st.devHTTP && !app.IsLoopbackHost(host) {
		return errors.New("HTTP 개발 서버는 루프백 주소(127.0.0.1 등)에서만 띄울 수 있습니다")
	}
	return nil
}

func (w *Wizard) checkOrigin(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("scheme://호스트[:포트] 형식으로 적으세요(경로 없이)")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && w.st.devHTTP && app.IsLoopbackHost(u.Hostname()):
	default:
		return errors.New("https 주소여야 합니다(http 는 루프백 HTTP 개발 서버만)")
	}
	return nil
}

func (w *Wizard) checkOutsideData(s string) error {
	if s == "" {
		return nil
	}
	a, err := filepath.Abs(s)
	if err != nil {
		return err
	}
	if within(a, w.st.data) {
		return errors.New("데이터 폴더 밖(가능하면 다른 매체)이어야 합니다")
	}
	return nil
}

func checkLoopbackAddr(s string) error {
	if s == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil || !app.IsLoopbackHost(host) {
		return errors.New("루프백 주소:포트여야 합니다(예: 127.0.0.1:9464)")
	}
	return nil
}

// --- 5. 첫 관리자 ---

func (w *Wizard) stepAdmin() error {
	p := w.P
	st := &w.st
	id, err := p.Ask("첫 관리자 ID(영문 소문자·숫자·-·_ 3~32자)", "", checkUserID)
	if err != nil {
		return err
	}
	st.admin = id
	st.keyFile = filepath.Join(st.out, id+".mbkey")
	pub := st.keyFile + ".pub"
	unlock := strings.TrimSuffix(st.keyFile, ".mbkey") + ".mbunlock"
	keyPass := filepath.Join(st.out, id+".key.passphrase")

	reuse := false
	if exists(st.keyFile) && exists(pub) {
		if reuse, err = p.Confirm("  "+st.keyFile+" 가 이미 있습니다. 이 키 파일을 쓸까요?", true); err != nil {
			return err
		}
		if !reuse {
			return fmt.Errorf("setup: move %s away first", st.keyFile)
		}
		switch {
		case exists(unlock):
			st.unlockFile = unlock
		case exists(keyPass):
			st.keyPassFile = keyPass
		default:
			f, err := p.Ask("이 키 파일의 패스프레이즈 파일", "", fileExists)
			if err != nil {
				return err
			}
			st.keyPassFile = f
		}
	}
	if !reuse {
		n, err := p.Choose("키 파일을 여는 방법", []string{
			"잠금 파일(.mbunlock) — 키 파일과 잠금 파일 두 개로 연다(권장, 둘을 다른 곳에 보관)",
			"패스프레이즈 — 키 파일 하나와 외워 둔 패스프레이즈로 연다",
		}, 1)
		if err != nil {
			return err
		}
		args := []string{"keygen", "-data", st.data, "-user", id, "-out", st.keyFile}
		if n == 1 {
			args = append(args, "-pair")
			st.unlockFile = unlock
		} else {
			if err := w.secretFile(keyPass, "키 파일 패스프레이즈", 15, ""); err != nil {
				return err
			}
			args = append(args, "-passphrase-file", keyPass)
			st.keyPassFile = keyPass
		}
		if _, err := w.tool("manactl", args...); err != nil {
			return err
		}
		st.files = append(st.files, st.keyFile, pub)
		if st.unlockFile != "" {
			st.files = append(st.files, st.unlockFile)
		}
		p.Say("  키 파일을 만들었습니다: %s", st.keyFile)
	}

	st.pwFile = filepath.Join(st.out, id+".backup.passphrase")
	if exists(st.pwFile) {
		p.Say("  백업 비밀번호 파일이 이미 있어 그대로 씁니다: %s", st.pwFile)
	} else if err := w.secretFile(st.pwFile, "백업 비밀번호", 15, id); err != nil {
		return err
	}
	_, stderr, err := w.R.Run("manactl", []string{"add-account", "-data", st.data, "-passphrase-file", st.kpFile,
		"-user", id, "-pub", pub, "-password-file", st.pwFile}, "")
	switch {
	case err == nil:
		p.Say("  활성 계정 %s 등록(키 파일 공개키 포함).", id)
	case strings.Contains(stderr, "exists"):
		p.Say("  계정 %s 이(가) 이미 있습니다. 건너뜁니다.", id)
	default:
		return toolError("manactl add-account", stderr, err)
	}

	extra, err := p.Ask("-admin 으로 둘 다른 관리자 ID(모든 권한, 쉼표로 구분, 없으면 비움)", "", func(s string) error {
		for _, x := range splitIDs(s) {
			if err := checkUserID(x); err != nil {
				return fmt.Errorf("%s: %v", x, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, x := range splitIDs(extra) {
		if x != id && !slices.Contains(st.extraAdmins, x) {
			st.extraAdmins = append(st.extraAdmins, x)
		}
	}
	if len(st.extraAdmins) > 0 {
		p.Say("  %s: 아직 계정이 없어도 됩니다. 나중에 같은 ID 로 가입 신청하면 승인 후 관리자가 됩니다.", strings.Join(st.extraAdmins, ", "))
	} else {
		p.Say("  관리자가 한 명이면 계정 복구의 두 사람 승인 규칙을 쓸 수 없습니다. 나중에 -admin 을 한 명 더 두는 것을 권합니다.")
	}
	return nil
}

func checkUserID(s string) error {
	if !auth.ValidUserID(s) {
		return errors.New("영문 소문자·숫자로 시작하는 3~32자(소문자·숫자·-·_)여야 합니다")
	}
	return nil
}

func splitIDs(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// --- 6. 설정 파일 ---

func (w *Wizard) stepConfig() error {
	st := &w.st
	st.conf = filepath.Join(st.out, "manaboard.conf")
	if exists(st.conf) {
		ok, err := w.P.Confirm("  "+st.conf+" 가 이미 있습니다. 새로 쓸까요?", true)
		if err != nil {
			return err
		}
		if !ok {
			w.P.Say("  기존 설정 파일을 그대로 씁니다.")
			return nil
		}
	}
	if err := fsutil.WriteAtomic(st.conf, []byte(w.configText()), 0o600); err != nil {
		return err
	}
	st.files = append(st.files, st.conf)
	w.P.Say("  설정 파일을 썼습니다: %s", st.conf)
	if !st.dev {
		w.P.Say("  운영에서는 /etc/manaboard/manaboard.conf 로 옮기고 서비스 유닛이 그 경로를 쓰게 합니다.")
	}
	return nil
}

func (w *Wizard) configText() string {
	st := &w.st
	var b strings.Builder
	kind := "운영"
	if st.dev {
		kind = "개발"
	}
	fmt.Fprintf(&b, "# manaboard 설정(%s) — manasetup 이 만들었다. 사용: manaboard -config <이 파일> -passphrase-file <키링 패스프레이즈>\n", kind)
	b.WriteString("# 비밀 값은 이 파일에 넣지 않는다. 형식: 이름 = 값 (명령줄 플래그 이름과 같다)\n\n")
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%-16s = %s\n", k, v)
		}
	}
	line("data", st.data)
	line("addr", st.addr)
	line("origin", st.origin)
	line("cert", st.cert)
	line("key", st.key)
	if st.dev {
		line("dev", "true")
	}
	if st.devHTTP {
		line("dev-http", "true")
	}
	b.WriteString("\n# 관리자(모든 권한). 두 명 이상이면 계정 복구에 두 사람 승인이 적용된다.\n")
	line("admin", st.admin)
	for _, a := range st.extraAdmins {
		line("admin", a)
	}
	b.WriteString("\n")
	line("signup", st.signup)
	line("temp-login", strconv.FormatBool(st.tempLogin))
	line("checkpoint-dir", st.cpDir)
	line("backup-dir", st.backupDir)
	line("metrics-addr", st.metrics)
	return b.String()
}

// --- 7. 무결성 검사 ---

func (w *Wizard) stepVerify() error {
	out, err := w.tool("manactl", "verify", "-data", w.st.data, "-passphrase-file", w.st.kpFile)
	if err != nil {
		return err
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l != "" {
			w.P.Say("  %s", l)
		}
	}
	w.P.Say("  저장소 검증을 통과했습니다.")
	return nil
}

// --- 8. 관리자 로그인과 보조 관리자 ---

func (w *Wizard) stepOnline() error {
	p := w.P
	st := &w.st
	if !st.dev && (!exists(st.cert) || !exists(st.key)) {
		p.Say("  인증서가 없어 서버를 띄울 수 없으므로 이 단계를 건너뜁니다. 인증서를 둔 뒤 manasetup 을 다시 실행하면 여기서 이어집니다.")
		st.skippedServerStep = true
		return nil
	}
	p.Say("서버를 잠시 띄워 manacli 로 %s 로그인을 확인하고, 웹 가입 신청을 받아 보조 관리자(-admin 이 아닌, 권한을 나눠 받은 관리자)를 만들 수 있습니다.", st.admin)
	ok, err := p.Confirm("지금 서버를 띄울까요?", true)
	if err != nil {
		return err
	}
	if !ok {
		st.skippedServerStep = true
		return nil
	}
	if !st.dev {
		if st.ca, err = p.Ask("서버 인증서를 확인할 CA 파일(공인 인증서면 비움)", "", func(s string) error {
			if s == "" {
				return nil
			}
			return fileExists(s)
		}); err != nil {
			return err
		}
	}
	st.serverLogFile = filepath.Join(st.out, "bootstrap-server.log")
	logf, err := os.OpenFile(st.serverLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	p.Say("  서버를 띄우는 중입니다(로그: %s)…", st.serverLogFile)
	srv, err := w.R.Start("manaboard", []string{"-config", st.conf, "-passphrase-file", st.kpFile}, logf)
	if err != nil {
		return fmt.Errorf("setup: starting manaboard: %w", err)
	}
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		p.Say("  서버를 멈추는 중입니다…")
		return srv.Stop()
	}
	defer stop()
	p.Say("  서버가 %s 에서 수신 중입니다.", st.addr)

	if err := w.cliLogin(); err != nil {
		if errors.Is(err, errSkip) {
			st.skippedServerStep = true
			return stop()
		}
		return err
	}
	defer w.cli("logout")

	for {
		more, err := p.Confirm("보조 관리자 계정을 만들까요?", len(st.secondary) == 0)
		if err != nil {
			return err
		}
		if !more {
			break
		}
		if err := w.secondaryAdmin(); err != nil {
			if errors.Is(err, errSkip) {
				continue
			}
			return err
		}
	}
	if _, err := w.cli("logout"); err == nil {
		p.Say("  manacli 세션을 닫았습니다.")
	}
	return stop()
}

var errSkip = errors.New("skipped")

func (w *Wizard) cliLogin() error {
	st := &w.st
	args := []string{"login", "-server", st.origin, "-user", st.admin, "-key", st.keyFile}
	if st.unlockFile != "" {
		args = append(args, "-unlock", st.unlockFile)
	} else {
		args = append(args, "-passphrase-file", st.keyPassFile)
	}
	if st.ca != "" {
		args = append(args, "-ca", st.ca)
	}
	for {
		_, err := w.cli(args...)
		if err == nil {
			break
		}
		w.P.Say("  ! manacli 로그인 실패: %v", err)
		w.P.Say("    공개 주소(%s)가 이 컴퓨터에서 닿는지, 인증서가 그 주소용인지 확인하세요.", st.origin)
		n, err := w.P.Choose("어떻게 할까요?", []string{"다시 시도", "이 단계 건너뛰기"}, 1)
		if err != nil {
			return err
		}
		if n == 2 {
			return errSkip
		}
	}
	out, err := w.cli("whoami")
	if err != nil {
		return err
	}
	var who struct {
		User string `json:"user"`
	}
	json.Unmarshal([]byte(out), &who)
	w.P.Say("  manacli 로 %s 로그인했습니다(키 파일 서명, 웹 로그인과 같은 방식).", who.User)
	return nil
}

func (w *Wizard) secondaryAdmin() error {
	p := w.P
	st := &w.st
	id, err := p.Ask("보조 관리자 ID", "", func(s string) error {
		if err := checkUserID(s); err != nil {
			return err
		}
		if s == st.admin || slices.Contains(st.extraAdmins, s) {
			return errors.New("-admin 관리자와 다른 ID 여야 합니다")
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := make([]string, len(Roles))
	for i, r := range Roles {
		names[i] = r.Name + " — " + r.Desc
	}
	n, err := p.Choose("맡길 역할", names, 1)
	if err != nil {
		return err
	}
	role := Roles[n-1]

	// 이미 승인 대기 중이면 바로 승인한다.
	if pending, err := w.pending(); err == nil && slices.Contains(pending, id) {
		p.Say("  %s 가입 신청이 이미 와 있습니다.", id)
	} else {
		switch st.signup {
		case "closed":
			p.Say("  가입 방식이 closed 라 웹으로 신청할 수 없습니다. 설정에서 signup 을 invite 로 바꾼 뒤 다시 실행하세요.")
			return errSkip
		case "invite":
			out, err := w.cli("invite")
			if err != nil {
				return err
			}
			var inv struct {
				Code string `json:"code"`
			}
			if json.Unmarshal([]byte(out), &inv) != nil || inv.Code == "" {
				return errors.New("setup: unexpected invite response")
			}
			p.Say("  초대 코드(한 번만 보입니다. 보조 관리자(%s)에게만 안전하게 전하세요): %s", id, inv.Code)
		}
		p.Say("  보조 관리자에게 브라우저에서 %s/signup 을 열고 아이디 %s 와 백업 비밀번호(15자 이상)로 가입 신청하게 하세요.", st.origin, id)
		if st.dev && !st.devHTTP {
			p.Say("  (개발용 인증서라 브라우저가 경고를 띄웁니다.)")
		}
		for {
			if err := p.Wait("가입 신청을 마쳤으면"); err != nil {
				return err
			}
			pending, err := w.pending()
			if err != nil {
				return err
			}
			if slices.Contains(pending, id) {
				break
			}
			if len(pending) > 0 {
				p.Say("  승인 대기: %s — %s 는 아직 없습니다.", strings.Join(pending, ", "), id)
			} else {
				p.Say("  승인 대기 중인 신청이 없습니다.")
			}
			c, err := p.Choose("어떻게 할까요?", []string{"다시 확인", "이 계정 건너뛰기"}, 1)
			if err != nil {
				return err
			}
			if c == 2 {
				return errSkip
			}
		}
	}
	if _, err := w.cli("approve", id); err != nil {
		return err
	}
	p.Say("  %s 가입을 승인했습니다.", id)
	for _, g := range role.Grants {
		if _, err := w.cli("grant", "user:"+id, g.Obj, g.Perm); err != nil {
			return fmt.Errorf("setup: grant %s %s: %w", g.Obj, g.Perm, err)
		}
		p.Say("  권한: user:%s → %s = %s", id, g.Obj, g.Perm)
	}
	if st.secondaryRole == nil {
		st.secondaryRole = map[string]string{}
	}
	st.secondary = append(st.secondary, id)
	st.secondaryRole[id] = role.Name
	p.Say("  이제 %[1]s 계정으로 %[2]s/recover 에서 백업 비밀번호로 로그인해 마이페이지에서 키 파일을 만든 뒤, 키 파일로 로그인하면 관리 화면을 씁니다.", id, st.origin)
	return nil
}

func (w *Wizard) pending() ([]string, error) {
	out, err := w.cli("pending")
	if err != nil {
		return nil, err
	}
	var v struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, fmt.Errorf("setup: unexpected pending response: %w", err)
	}
	ids := make([]string, 0, len(v.Items))
	for _, it := range v.Items {
		ids = append(ids, it.ID)
	}
	return ids, nil
}

// --- 도구 실행 ---

func (w *Wizard) tool(name string, args ...string) (string, error) {
	out, stderr, err := w.R.Run(name, args, "")
	if err != nil {
		return "", toolError(name+" "+args[0], stderr, err)
	}
	return out, nil
}

// cli 는 마법사 전용 세션 파일로 manacli 를 부른다.
func (w *Wizard) cli(args ...string) (string, error) {
	out, stderr, err := w.R.Run("manacli", append(args, "-session", w.st.session), "")
	if err != nil {
		return "", toolError("manacli "+args[0], stderr, err)
	}
	return out, nil
}

func toolError(what, stderr string, err error) error {
	if s := strings.TrimSpace(stderr); s != "" {
		return fmt.Errorf("%s: %s", what, s)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// --- 요약 ---

func (w *Wizard) summary() {
	p := w.P
	st := &w.st
	p.Section(10, "끝")
	p.Say("서버 ID: %s", st.serverID)
	p.Say("데이터 폴더: %s", st.data)
	p.Say("만든 파일:")
	for _, f := range st.files {
		p.Say("  %s", f)
	}
	if len(st.secondary) > 0 {
		p.Say("보조 관리자:")
		for _, id := range st.secondary {
			p.Say("  %s — %s", id, st.secondaryRole[id])
		}
	}
	p.Say("")
	p.Say("다음 할 일:")
	start := fmt.Sprintf("manaboard -config %s -passphrase-file %s", quote(st.conf), quote(st.kpFile))
	if st.launch.script != "" {
		start = quote(st.launch.script)
		if w.GOOS == "windows" {
			start = "powershell -File " + start
		}
	}
	if st.dev {
		p.Say("  - 서버 실행: %s", start)
		p.Say("  - 브라우저에서 %s/login 을 열고 아이디 %s 와 키 파일로 로그인합니다.", st.origin, st.admin)
		p.Say("  - 산출물 폴더(%s)는 저장소에 커밋하지 마세요.", st.out)
	} else {
		if st.launch.unit != "" {
			p.Say("  - 서비스 설치: %s 머리말의 명령(계정 만들기, 설정 파일을 %s 로 옮기기, 패스프레이즈를 %s 로 봉인하고 평문 지우기, 유닛 설치·시작)을 차례로 실행합니다.",
				st.launch.unit, st.launch.svcConf, st.launch.svcCred)
		} else {
			p.Say("  - 설정 파일을 /etc/manaboard/manaboard.conf 로 옮깁니다.")
			p.Say("  - 키링 패스프레이즈를 봉인합니다(systemd-creds encrypt --name=keyring-passphrase %s ...). 봉인한 뒤 평문 파일은 shred -u 로 지웁니다.", st.kpFile)
		}
		p.Say("  - 키링 파일과 패스프레이즈를 서로 다른 오프라인 매체에 따로 보관합니다.")
		p.Say("  - 키 파일(%s)과 백업 비밀번호 파일을 관리자 본인(%s)에게 안전하게 건넨 뒤 이 서버에서 지웁니다.", st.keyFile, st.admin)
		p.Say("  - 관리자(%s)는 첫 로그인 뒤 마이페이지에서 브라우저로 새 키 파일을 만들고, 서버에서 만든 키는 폐기합니다.", st.admin)
		switch {
		case st.launch.unit != "":
		case w.GOOS == "windows":
			p.Say("  - 시작 시 자동 실행: 관리자 PowerShell 에서 deploy\\windows\\install-task.ps1 -Exe %s -Config %s -PassphraseFile %s -Account <전용 계정>",
				quote(w.manaboardPath()), quote(st.conf), quote(st.kpFile))
		default:
			p.Say("  - 서비스를 등록하고 시작합니다(deploy/systemd/manaboard.service).")
		}
		p.Say("  - 직접 띄울 때: %s", start)
	}
	if st.skippedServerStep {
		p.Say("  - 관리자 로그인·보조 관리자 단계를 건너뛰었습니다. 서버를 띄운 뒤 manasetup 을 다시 실행하거나 manacli 로 직접 하세요.")
	}
	p.Say("  - 자세한 절차와 점검 항목: BOOTSTRAP.md")
}

func quote(s string) string {
	if strings.ContainsAny(s, " \t\"'") {
		return strconv.Quote(s)
	}
	return s
}

// --- 파일 도우미 ---

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func nonEmpty(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("값을 적으세요")
	}
	return nil
}

func fileExists(s string) error {
	if s == "" {
		return errors.New("파일 경로를 적으세요")
	}
	fi, err := os.Stat(s)
	if err != nil {
		return errors.New("파일이 없습니다")
	}
	if fi.IsDir() {
		return errors.New("폴더가 아니라 파일이어야 합니다")
	}
	return nil
}

// within 은 p 가 dir 이거나 그 안에 있는지 본다.
func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

var _ io.Writer = (*capWriter)(nil)
