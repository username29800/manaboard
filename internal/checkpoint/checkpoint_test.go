package checkpoint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"manaboard/internal/keyring"
	"manaboard/internal/store"
)

func TestCheckpointDetectsTailTruncationAndRollback(t *testing.T) {
	dir, ext := t.TempDir(), t.TempDir()
	kr := keyring.ForTesting()
	sk, err := kr.SigningKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "store.mbs")
	l, _ := store.Open(path, kr.DataKeys("store"), nil)
	l.Append(1, []byte("a"))
	l.Append(1, []byte("b"))
	seq, head := l.Head()
	cp, err := Sign(sk, Body{Server: kr.ServerID, Seq: seq, Head: HeadHex(head), Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := Append([]string{dir, ext}, cp); err != nil {
		t.Fatal(err)
	}
	l.Close()
	raw, _ := os.ReadFile(path)

	verify := func() error {
		cps, err := Load([]string{dir, ext}, sk.Public(), kr.ServerID)
		if err != nil {
			return err
		}
		v, err := NewVerifier(cps)
		if err != nil {
			return err
		}
		l, err := store.Open(path, kr.DataKeys("store"), v.Check)
		if err != nil {
			return err
		}
		defer l.Close()
		last, _ := l.Head()
		return v.Finish(last)
	}
	if err := verify(); err != nil {
		t.Fatalf("clean log rejected: %v", err)
	}

	// 꼬리 절단: 마지막 레코드를 통째로 지운다(체인은 여전히 유효).
	first := 4 + (int(raw[0])<<24 | int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3]))
	os.WriteFile(path, raw[:first], 0o600)
	if err := verify(); err == nil || !strings.Contains(err.Error(), "deleted from the end") {
		t.Fatalf("tail truncation not detected: %v", err)
	}

	// 롤백/포크: 같은 seq 에 다른 내용 → 머리 불일치
	os.WriteFile(path, raw[:first], 0o600)
	l, _ = store.Open(path, kr.DataKeys("store"), nil)
	l.Append(1, []byte("forged"))
	l.Close()
	if err := verify(); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("fork not detected: %v", err)
	}

	// 서명 위조: 체크포인트 파일 변조
	os.WriteFile(path, raw, 0o600)
	b, _ := os.ReadFile(filepath.Join(ext, FileName))
	os.WriteFile(filepath.Join(ext, FileName), []byte(strings.Replace(string(b), `"seq":2`, `"seq":1`, 1)), 0o600)
	if err := verify(); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged checkpoint accepted: %v", err)
	}
}

func TestRebaseResetsBaseline(t *testing.T) {
	dir := t.TempDir()
	kr := keyring.ForTesting()
	sk, _ := kr.SigningKey()
	old, _ := Sign(sk, Body{Server: kr.ServerID, Seq: 10, Head: "aa", Time: time.Now().Add(-time.Hour)})
	rb, _ := Sign(sk, Body{Server: kr.ServerID, Seq: 10, Head: "bb", RebaseFromSeq: 10, RebaseFromHead: "aa", Time: time.Now()})
	Append([]string{dir}, old)
	Append([]string{dir}, rb)
	cps, err := Load([]string{dir}, sk.Public(), kr.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 1 || cps[0].Body.Head != "bb" {
		t.Fatalf("pre-rebase checkpoints must be ignored: %+v", cps)
	}
	if _, err := NewVerifier(cps); err != nil {
		t.Fatal(err)
	}
}
