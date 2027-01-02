package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"manaboard/internal/fsutil"
)

// 실행 스크립트 단계: 마법사가 만든 인스턴스(설정 파일·키링 패스프레이즈 파일·manaboard 실행 파일)를
// 띄우는 스크립트를 산출물 폴더에 만든다.
//   - 유닉스: start-manaboard.sh(0700), Windows: start-manaboard.ps1
//   - 운영 Linux: 이 인스턴스의 경로로 채운 systemd 유닛(manaboard.service)도 만든다. 패스프레이즈는
//     systemd-creds 로 봉인한 자격 증명으로 받고, 쓰기 허용 경로는 데이터·백업·체크포인트 폴더만 둔다.
// 스크립트에는 비밀 값을 넣지 않는다. 패스프레이즈 파일 경로만 넣고, MANABOARD_PASSPHRASE_FILE 로 바꿀 수 있다.

// launchState 는 실행 스크립트 단계가 만든 것.
type launchState struct {
	script  string // 실행 스크립트
	unit    string // systemd 유닛(운영 Linux)
	svcConf string // 유닛이 읽을 설정 파일 위치
	svcCred string // 유닛이 읽을 봉인된 패스프레이즈
	svcUser string
}

// pather 는 도구의 실행 파일 경로를 알려 주는 Runner(ExecRunner, Tracker).
type pather interface {
	Path(tool string) (string, error)
}

// Path 는 감싼 Runner 가 경로를 알면 그것을 돌려준다.
func (t *Tracker) Path(tool string) (string, error) {
	if p, ok := t.Runner.(pather); ok {
		return p.Path(tool)
	}
	return "", errors.New("setup: runner does not know tool paths")
}

func (w *Wizard) manaboardPath() string {
	if p, ok := w.R.(pather); ok {
		if s, err := p.Path("manaboard"); err == nil {
			if a, err := filepath.Abs(s); err == nil {
				return a
			}
			return s
		}
	}
	if w.GOOS == "windows" {
		return "manaboard.exe"
	}
	return "manaboard"
}

var svcUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func (w *Wizard) stepLaunch() error {
	p := w.P
	st := &w.st
	ok, err := p.Confirm("이 인스턴스를 띄우는 실행 스크립트를 만들까요?", true)
	if err != nil || !ok {
		return err
	}
	exe := w.manaboardPath()
	name, text, mode := "start-manaboard.sh", shScript(exe, st.conf, st.kpFile), os.FileMode(0o700)
	if w.GOOS == "windows" {
		name, text, mode = "start-manaboard.ps1", ps1Script(exe, st.conf, st.kpFile), 0o600
	}
	path := filepath.Join(st.out, name)
	if wrote, err := w.writeGenerated(path, text, mode); err != nil {
		return err
	} else if wrote {
		st.launch.script = path
		p.Say("  실행 스크립트를 만들었습니다: %s", path)
	}

	if st.dev || w.GOOS != "linux" {
		return nil
	}
	ok, err = p.Confirm("systemd 서비스 유닛(이 인스턴스의 경로로 채운 manaboard.service)도 만들까요?", true)
	if err != nil || !ok {
		return err
	}
	if st.launch.svcUser, err = p.Ask("서비스를 실행할 시스템 계정", "manaboard", func(s string) error {
		if !svcUserPattern.MatchString(s) || s == "root" {
			return errors.New("root 가 아닌 시스템 계정 이름이어야 합니다(영문 소문자·숫자·_·-)")
		}
		return nil
	}); err != nil {
		return err
	}
	if st.launch.svcConf, err = p.Ask("서비스가 읽을 설정 파일 위치(산출물의 manaboard.conf 를 옮길 곳)", "/etc/manaboard/manaboard.conf", absPath); err != nil {
		return err
	}
	if st.launch.svcCred, err = p.Ask("봉인한 키링 패스프레이즈(systemd-creds) 위치", "/etc/manaboard/keyring-passphrase.cred", absPath); err != nil {
		return err
	}
	unit := filepath.Join(st.out, "manaboard.service")
	if wrote, err := w.writeGenerated(unit, w.systemdUnit(exe), 0o600); err != nil {
		return err
	} else if wrote {
		st.launch.unit = unit
		p.Say("  systemd 유닛을 만들었습니다: %s", unit)
	}
	return nil
}

// absPath 는 절대 경로(유닉스 형식)인지 본다.
func absPath(s string) error {
	if !strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\n\r\"'\\ $`%") {
		return errors.New("공백·따옴표·특수 문자 없는 절대 경로(/ 로 시작)여야 합니다")
	}
	return nil
}

// writeGenerated 는 생성 파일을 쓴다. 이미 있으면 덮어쓸지 묻는다.
func (w *Wizard) writeGenerated(path, text string, mode os.FileMode) (bool, error) {
	if exists(path) {
		ok, err := w.P.Confirm("  "+path+" 가 이미 있습니다. 새로 쓸까요?", true)
		if err != nil || !ok {
			return false, err
		}
	}
	if err := fsutil.WriteAtomic(path, []byte(text), mode); err != nil {
		return false, err
	}
	w.st.files = append(w.st.files, path)
	return true, nil
}

// shQuote 는 sh 작은따옴표 문자열.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// psQuote 는 PowerShell 작은따옴표 문자열.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func shScript(exe, conf, pass string) string {
	return `#!/bin/sh
# manaboard 실행 스크립트 — manasetup 이 만들었다.
# 키링 패스프레이즈 파일은 MANABOARD_PASSPHRASE_FILE 로 바꿀 수 있다. 추가 인자는 manaboard 에 그대로 넘긴다.
# 운영에서는 이 스크립트 대신 서비스 관리자(systemd 등)로 띄우고, 평문 패스프레이즈 파일을 디스크에 두지 않는다.
set -eu
EXE=` + shQuote(exe) + `
CONFIG=` + shQuote(conf) + `
DEFAULT_PASSPHRASE_FILE=` + shQuote(pass) + `
PASSPHRASE_FILE=${MANABOARD_PASSPHRASE_FILE:-$DEFAULT_PASSPHRASE_FILE}
for f in "$EXE" "$CONFIG" "$PASSPHRASE_FILE"; do
	if [ ! -e "$f" ]; then
		echo "start-manaboard: missing $f" >&2
		exit 1
	fi
done
exec "$EXE" -config "$CONFIG" -passphrase-file "$PASSPHRASE_FILE" "$@"
`
}

func ps1Script(exe, conf, pass string) string {
	return `# manaboard 실행 스크립트 — manasetup 이 만들었다.
# 키링 패스프레이즈 파일은 -PassphraseFile 이나 환경 변수 MANABOARD_PASSPHRASE_FILE 로 바꿀 수 있다.
# 추가 인자는 manaboard 에 그대로 넘긴다. 시작 시 자동 실행은 deploy\windows\install-task.ps1 로 등록한다.
param(
    [string] $PassphraseFile = $env:MANABOARD_PASSPHRASE_FILE,
    [Parameter(ValueFromRemainingArguments)] [string[]] $Rest = @()
)
$ErrorActionPreference = 'Stop'
$Exe = ` + psQuote(exe) + `
$Config = ` + psQuote(conf) + `
if (-not $PassphraseFile) { $PassphraseFile = ` + psQuote(pass) + ` }
foreach ($f in @($Exe, $Config, $PassphraseFile)) {
    if (-not (Test-Path -LiteralPath $f)) { throw "start-manaboard: missing $f" }
}
& $Exe -config $Config -passphrase-file $PassphraseFile @Rest
exit $LASTEXITCODE
`
}

// systemdUnit 은 deploy/systemd/manaboard.service 와 같은 격리 설정에 이 인스턴스의 경로를 채운 유닛.
// 격리 설정을 바꿀 때는 두 곳을 같이 고친다(TestSystemdUnitMatchesDeploy 가 확인한다).
func (w *Wizard) systemdUnit(exe string) string {
	st := &w.st
	l := st.launch
	rw := []string{st.data}
	for _, d := range []string{st.backupDir, st.cpDir} {
		if d != "" {
			rw = append(rw, d)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# %s/manaboard.service — manasetup 이 이 인스턴스(서버 ID %s)에 맞춰 만들었다.
#
# 설치:
#   useradd --system --home %s --shell /usr/sbin/nologin %s
#   chown -R %s:%s %s
#   install -D -m 0644 %s %s
#   systemd-creds encrypt --name=keyring-passphrase %s %s && shred -u %s
#   install -m 0644 %s /etc/systemd/system/manaboard.service
#   systemctl daemon-reload && systemctl enable --now manaboard

[Unit]
Description=manaboard wiki (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=%s
Group=%s
ExecStart=%s -config %s -passphrase-file ${CREDENTIALS_DIRECTORY}/keyring-passphrase
LoadCredentialEncrypted=keyring-passphrase:%s
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
`, "/etc/systemd/system", st.serverID,
		st.data, l.svcUser,
		l.svcUser, l.svcUser, strings.Join(rw, " "),
		st.conf, l.svcConf,
		st.kpFile, l.svcCred, st.kpFile,
		filepath.Join(st.out, "manaboard.service"),
		st.origin,
		l.svcUser, l.svcUser, exe, l.svcConf, l.svcCred)
	b.WriteString(`
# 443 포트만 열 수 있게(root 없이)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# 파일 시스템: 데이터·백업·체크포인트 위치만 쓰기 허용
ProtectSystem=strict
ReadWritePaths=` + strings.Join(rw, " ") + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
UMask=0077
`)
	b.WriteString(systemdHardening)
	return b.String()
}

// systemdHardening 은 deploy/systemd/manaboard.service 의 격리 설정과 같다.
const systemdHardening = `
# 커널·프로세스 격리
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# 코어 덤프에 키가 남지 않게
LimitCORE=0

[Install]
WantedBy=multi-user.target
`
