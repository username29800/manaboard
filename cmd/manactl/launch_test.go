package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestLaunchScript 는 manactl launch-script 가 데이터 폴더에 스크립트를 쓰는지 본다.
func TestLaunchScript(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	os.MkdirAll(dir, 0o700)
	exe := filepath.Join(root, "manaboard")
	conf := filepath.Join(root, "manaboard.conf")
	pass := filepath.Join(root, "keyring.passphrase")
	for _, f := range []string{exe, conf, pass} {
		os.WriteFile(f, nil, 0o600)
	}
	empty := ""
	data, passFile = &dir, &empty

	// 초기화하지 않은 폴더는 거절
	if err := cmdLaunchScript("", exe, "sh", false); err == nil || !strings.Contains(err.Error(), "not a manaboard data directory") {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "keyring.mbk"), []byte("{}"), 0o600)

	// 데이터 폴더 안의 패스프레이즈 파일은 거절
	inside := filepath.Join(dir, "p.passphrase")
	os.WriteFile(inside, nil, 0o600)
	passFile = &inside
	if err := cmdLaunchScript("", exe, "sh", false); err == nil || !strings.Contains(err.Error(), "outside the data directory") {
		t.Fatal(err)
	}
	passFile = &pass
	if err := cmdLaunchScript(conf, exe, "bogus", false); err == nil {
		t.Fatal("bad format accepted")
	}
	if err := cmdLaunchScript(conf, filepath.Join(root, "nope"), "sh", false); err == nil {
		t.Fatal("missing exe accepted")
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(cmdLaunchScript(conf, exe, "sh", false))
	b, err := os.ReadFile(filepath.Join(dir, "start-manaboard.sh"))
	must(err)
	absDir, _ := filepath.Abs(dir)
	for _, want := range []string{"-data '" + absDir + "'", "-config '" + conf + "'", "DEFAULT_PASSPHRASE_FILE='" + pass + "'"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("script lacks %q:\n%s", want, b)
		}
	}
	// 이미 있으면 -force 없이는 덮어쓰지 않는다
	if err := cmdLaunchScript(conf, exe, "sh", false); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatal(err)
	}
	must(cmdLaunchScript("", exe, "sh", true))
	b, _ = os.ReadFile(filepath.Join(dir, "start-manaboard.sh"))
	if strings.Contains(string(b), "-config") {
		t.Fatal("-config kept after rewrite without it")
	}
	must(cmdLaunchScript("", exe, "ps1", false))
	b, _ = os.ReadFile(filepath.Join(dir, "start-manaboard.ps1"))
	if !strings.Contains(string(b), "$Fixed = @('-data', '"+absDir+"')") {
		t.Fatalf("ps1:\n%s", b)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, "start-manaboard.sh")); fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
}
