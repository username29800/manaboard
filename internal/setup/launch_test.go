package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestShScript 는 만든 sh 스크립트를 실제로 돌려 본다(가짜 manaboard 가 받은 인자를 찍는다).
// 작은따옴표·공백이 든 경로도 그대로 넘어가야 한다.
func TestShScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := filepath.Join(t.TempDir(), "it's a dir")
	must(t, os.MkdirAll(dir, 0o700))
	exe := filepath.Join(dir, "manaboard")
	must(t, os.WriteFile(exe, []byte("#!/bin/sh\nfor a in \"$@\"; do echo \"[$a]\"; done\n"), 0o700))
	conf, pass := filepath.Join(dir, "manaboard.conf"), filepath.Join(dir, "keyring.passphrase")
	must(t, os.WriteFile(conf, nil, 0o600))
	must(t, os.WriteFile(pass, nil, 0o600))
	script := filepath.Join(dir, "start-manaboard.sh")
	must(t, os.WriteFile(script, []byte(shScript(LaunchSpec{Exe: filepath.ToSlash(exe), Config: filepath.ToSlash(conf), Passphrase: filepath.ToSlash(pass)})), 0o700))

	out, err := exec.Command(sh, script, "-dev").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "[-config]\n[" + filepath.ToSlash(conf) + "]\n[-passphrase-file]\n[" + filepath.ToSlash(pass) + "]\n[-dev]\n"
	if strings.ReplaceAll(string(out), "\r", "") != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
	// 환경 변수로 패스프레이즈 파일을 바꾼다. 없는 파일이면 띄우지 않는다.
	cmd := exec.Command(sh, script)
	cmd.Env = append(os.Environ(), "MANABOARD_PASSPHRASE_FILE="+filepath.ToSlash(filepath.Join(dir, "nope")))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "missing") {
		t.Fatalf("missing passphrase file accepted: %s", out)
	}
}

// TestShScriptDataOnly 는 manactl launch-script 형태(-data 만, 기본 패스프레이즈 없음)를 돌려 본다.
func TestShScriptDataOnly(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "manaboard")
	must(t, os.WriteFile(exe, []byte("#!/bin/sh\nfor a in \"$@\"; do echo \"[$a]\"; done\n"), 0o700))
	data, pass := filepath.ToSlash(filepath.Join(dir, "data")), filepath.Join(dir, "k.passphrase")
	must(t, os.MkdirAll(data, 0o700))
	must(t, os.WriteFile(pass, nil, 0o600))
	script := filepath.Join(dir, "start-manaboard.sh")
	must(t, os.WriteFile(script, []byte(shScript(LaunchSpec{Exe: filepath.ToSlash(exe), Data: data})), 0o700))
	run := func(env ...string) string {
		cmd := exec.Command(sh, script)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.ReplaceAll(string(out), "\r", "")
	}
	if got := run("MANABOARD_PASSPHRASE_FILE="); got != "[-data]\n["+data+"]\n" {
		t.Fatalf("no passphrase: %q", got)
	}
	p := filepath.ToSlash(pass)
	if got := run("MANABOARD_PASSPHRASE_FILE=" + p); got != "[-data]\n["+data+"]\n[-passphrase-file]\n["+p+"]\n" {
		t.Fatalf("env passphrase: %q", got)
	}
}

// TestPs1Script 는 만든 PowerShell 스크립트를 돌려 본다(Windows 에서 PowerShell 이 있을 때).
func TestPs1Script(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	ps, err := exec.LookPath("pwsh")
	if err != nil {
		if ps, err = exec.LookPath("powershell"); err != nil {
			t.Skip("no PowerShell")
		}
	}
	dir := filepath.Join(t.TempDir(), "it's a dir")
	must(t, os.MkdirAll(dir, 0o700))
	exe := filepath.Join(dir, "manaboard.cmd")
	must(t, os.WriteFile(exe, []byte("@echo off\r\necho ARGS %*\r\n"), 0o700))
	conf, pass := filepath.Join(dir, "manaboard.conf"), filepath.Join(dir, "keyring.passphrase")
	must(t, os.WriteFile(conf, nil, 0o600))
	must(t, os.WriteFile(pass, nil, 0o600))
	script := filepath.Join(dir, "start-manaboard.ps1")
	must(t, os.WriteFile(script, []byte(ps1Script(LaunchSpec{Exe: exe, Config: conf, Passphrase: pass})), 0o600))

	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-dev").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if s := string(out); !strings.Contains(s, "-config") || !strings.Contains(s, "manaboard.conf") || !strings.Contains(s, "keyring.passphrase") || !strings.Contains(s, "-dev") {
		t.Fatalf("args: %s", out)
	}
	out, err = exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-PassphraseFile", filepath.Join(dir, "nope")).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "missing") {
		t.Fatalf("missing passphrase file accepted: %s", out)
	}
}

// TestSystemdUnitMatchesDeploy 는 만든 유닛의 격리 설정이 deploy/systemd/manaboard.service 와 같은지 본다.
func TestSystemdUnitMatchesDeploy(t *testing.T) {
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "manaboard.service"))
	must(t, err)
	w := &Wizard{GOOS: "linux"}
	w.st.data, w.st.out, w.st.conf, w.st.kpFile = "/var/lib/mb", "/root/setup", "/root/setup/manaboard.conf", "/root/setup/keyring.passphrase"
	w.st.backupDir, w.st.serverID, w.st.origin = "/mnt/backup/mb", "srv1", "https://wiki.test"
	w.st.launch = launchState{svcUser: "mbsvc", svcConf: "/etc/mb/mb.conf", svcCred: "/etc/mb/pass.cred"}
	unit := w.systemdUnit("/usr/local/bin/manaboard")
	instance := map[string]bool{"Description": true, "User": true, "Group": true, "ExecStart": true, "LoadCredentialEncrypted": true, "ReadWritePaths": true}
	for _, l := range strings.Split(strings.ReplaceAll(string(tmpl), "\r", ""), "\n") {
		k, _, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(l, "#") || instance[k] {
			continue
		}
		if !strings.Contains(unit, "\n"+l+"\n") {
			t.Errorf("generated unit lacks %q", l)
		}
	}
	for _, want := range []string{
		"\nUser=mbsvc\n", "\nGroup=mbsvc\n",
		"\nExecStart=/usr/local/bin/manaboard -config /etc/mb/mb.conf -passphrase-file ${CREDENTIALS_DIRECTORY}/keyring-passphrase\n",
		"\nLoadCredentialEncrypted=keyring-passphrase:/etc/mb/pass.cred\n",
		"\nReadWritePaths=/var/lib/mb /mnt/backup/mb\n",
		"systemd-creds encrypt --name=keyring-passphrase /root/setup/keyring.passphrase /etc/mb/pass.cred",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q\n%s", want, unit)
		}
	}
}

func TestQuoting(t *testing.T) {
	if shQuote(`a'b`) != `'a'\''b'` || psQuote(`a'b`) != `'a''b'` {
		t.Fatal(shQuote(`a'b`), psQuote(`a'b`))
	}
}
