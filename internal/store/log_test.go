package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"manaboard/internal/crypto/seal"
)

func TestAppendReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, err := Open(path, enc, mac, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"one", "two", "three"} {
		if _, err := l.Append(7, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	var got []string
	l2, err := Open(path, enc, mac, func(r Record) error {
		got = append(got, string(r.Payload))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if len(got) != 3 || got[2] != "three" {
		t.Fatalf("replay mismatch: %v", got)
	}
	if seq, _ := l2.Head(); seq != 3 {
		t.Fatalf("seq = %d", seq)
	}
}

func TestTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, _ := Open(path, enc, mac, nil)
	l.Append(1, []byte("aaaaaaaa"))
	l.Append(1, []byte("bbbbbbbb"))
	l.Close()

	raw, _ := os.ReadFile(path)
	for _, off := range []int{10, len(raw) / 2, len(raw) - 1} {
		bad := append([]byte(nil), raw...)
		bad[off] ^= 0x01
		os.WriteFile(path, bad, 0o600)
		if _, err := Open(path, enc, mac, nil); !errors.Is(err, ErrCorrupt) {
			t.Errorf("flip at %d: expected ErrCorrupt, got %v", off, err)
		}
	}
	// 키가 다르면(다른 서버의 저장소) 열리지 않는다.
	os.WriteFile(path, raw, 0o600)
	if _, err := Open(path, enc, seal.NewKey(), nil); !errors.Is(err, ErrCorrupt) {
		t.Error("opened with wrong MAC key")
	}
}

func TestTornTailRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, _ := Open(path, enc, mac, nil)
	l.Append(1, []byte("kept"))
	l.Append(1, []byte("torn"))
	l.Close()
	raw, _ := os.ReadFile(path)
	// 마지막 레코드를 중간에서 끊는다(쓰기 도중 전원 차단 모사).
	os.WriteFile(path, raw[:len(raw)-10], 0o600)
	if _, err := Open(path, enc, mac, nil); !errors.Is(err, ErrTornTail) {
		t.Fatalf("expected ErrTornTail, got %v", err)
	}
	n, err := RepairTornTail(path, enc, mac)
	if err != nil || n <= 0 {
		t.Fatalf("repair: n=%d err=%v", n, err)
	}
	var got []string
	l, err = Open(path, enc, mac, func(r Record) error { got = append(got, string(r.Payload)); return nil })
	if err != nil || len(got) != 1 || got[0] != "kept" {
		t.Fatalf("after repair: %v %v", got, err)
	}
	// 복구 후 이어서 쓸 수 있어야 한다.
	if seq, err := l.Append(1, []byte("next")); err != nil || seq != 2 {
		t.Fatalf("append after repair: %d %v", seq, err)
	}
	l.Close()
	l, err = Open(path, enc, mac, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	// 변조는 복구 대상이 아니다.
	raw, _ = os.ReadFile(path)
	raw[20] ^= 1
	os.WriteFile(path, raw, 0o600)
	if _, err := RepairTornTail(path, enc, mac); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("repair must refuse corruption, got %v", err)
	}
}

func TestReplayErrorAbortsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, _ := Open(path, enc, mac, nil)
	l.Append(1, []byte("x"))
	l.Close()
	if _, err := Open(path, enc, mac, func(Record) error { return errors.New("boom") }); err == nil {
		t.Fatal("replay error must abort Open")
	}
}

func TestReorderDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, _ := Open(path, enc, mac, nil)
	l.Append(1, []byte("first"))
	l.Close()
	first, _ := os.ReadFile(path)
	l, _ = Open(path, enc, mac, nil)
	l.Append(1, []byte("second"))
	l.Close()
	all, _ := os.ReadFile(path)
	second := all[len(first):]
	// 두 번째 레코드만 남기면(첫 레코드 삭제) 체인이 깨져야 한다.
	os.WriteFile(path, second, 0o600)
	if _, err := Open(path, enc, mac, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatal("deleted leading record not detected")
	}
}
