package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withStdin(t *testing.T, in string) *bytes.Buffer {
	t.Helper()
	oldIn, oldP := Stdin, Prompt
	var prompts bytes.Buffer
	Stdin, Prompt = strings.NewReader(in), &prompts
	t.Cleanup(func() { Stdin, Prompt = oldIn, oldP })
	return &prompts
}

// TestReadValueStdin 은 파일을 주지 않은 값들을 표준 입력에서 차례로 한 줄씩 읽는지 본다(파이프로 한꺼번에 넣어도).
func TestReadValueStdin(t *testing.T) {
	prompts := withStdin(t, "public-key-line\r\nbackup password value\nkeyring passphrase")
	for _, want := range []string{"public-key-line", "backup password value", "keyring passphrase"} {
		got, err := ReadValue("", "값", want != "public-key-line")
		if err != nil || string(got) != want {
			t.Fatalf("got %q %v, want %q", got, err, want)
		}
	}
	if _, err := ReadValue("", "남은 값", false); err == nil {
		t.Fatal("read past end of input")
	}
	if !strings.Contains(prompts.String(), "화면에 표시됩니다") {
		t.Fatalf("secret prompt missing a warning: %q", prompts.String())
	}
}

func TestReadValueFileAndLimits(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "v")
	if err := os.WriteFile(f, []byte("from file\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withStdin(t, "ignored\n")
	if got, err := ReadValue(f, "값", true); err != nil || string(got) != "from file" {
		t.Fatalf("%q %v", got, err)
	}
	empty := filepath.Join(dir, "e")
	os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := ReadValue(empty, "값", true); err == nil {
		t.Fatal("empty file accepted")
	}
	big := filepath.Join(dir, "b")
	os.WriteFile(big, bytes.Repeat([]byte("a"), MaxInputLine+1), 0o600)
	if _, err := ReadValue(big, "값", true); err == nil {
		t.Fatal("oversized file accepted")
	}
	withStdin(t, "\nnext\n")
	if _, err := ReadValue("", "값", false); err == nil {
		t.Fatal("empty line accepted")
	}
	withStdin(t, strings.Repeat("a", MaxInputLine+10)+"\n")
	if _, err := ReadValue("", "값", false); err == nil {
		t.Fatal("oversized line accepted")
	}
	withStdin(t, strings.Repeat("b", 10000)+"\n") // 버퍼(4KiB)보다 긴 줄
	if got, err := ReadValue("", "값", false); err != nil || len(got) != 10000 {
		t.Fatalf("long line: %d %v", len(got), err)
	}
}
