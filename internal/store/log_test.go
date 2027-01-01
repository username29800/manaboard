package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"manaboard/internal/crypto/seal"
)

// testKeys 는 epoch 별 무작위 키를 가진 KeySource.
type testKeys struct {
	cur  uint32
	enc  map[uint32]*seal.Key
	mac  map[uint32]*seal.Key
	lock sync.Mutex
}

func newKeys() *testKeys {
	return &testKeys{cur: 1, enc: map[uint32]*seal.Key{1: seal.NewKey()}, mac: map[uint32]*seal.Key{1: seal.NewKey()}}
}

func (k *testKeys) Current() uint32 { k.lock.Lock(); defer k.lock.Unlock(); return k.cur }
func (k *testKeys) Keys(e uint32) (*seal.Key, *seal.Key, bool) {
	k.lock.Lock()
	defer k.lock.Unlock()
	enc, ok := k.enc[e]
	return enc, k.mac[e], ok
}
func (k *testKeys) rotate() {
	k.lock.Lock()
	defer k.lock.Unlock()
	k.cur++
	k.enc[k.cur], k.mac[k.cur] = seal.NewKey(), seal.NewKey()
}
func (k *testKeys) drop(e uint32) { k.lock.Lock(); delete(k.enc, e); delete(k.mac, e); k.lock.Unlock() }

func collect(t *testing.T, path string, ks KeySource) []Record {
	t.Helper()
	var out []Record
	l, err := Open(path, ks, func(r Record) error { out = append(out, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	return out
}

func TestAppendReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, err := Open(path, ks, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range []string{"one", "two", "three"} {
		if _, err := l.Append(Kind(7+i), []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	got := collect(t, path, ks)
	if len(got) != 3 || string(got[2].Payload) != "three" || got[2].Kind != 9 || got[2].Seq != 3 {
		t.Fatalf("replay mismatch: %+v", got)
	}
}

func TestMetadataHidden(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(0x0303, []byte("short"))
	l.Append(0x0303, bytes.Repeat([]byte("x"), 300))
	l.Close()
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte{0x03, 0x03}) && bytes.Contains(raw, []byte("short")) {
		t.Fatal("plaintext visible on disk")
	}
	// 짧은 레코드도 최소 패딩 크기 이상이어야 한다.
	n := int(raw[0])<<24 | int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	if n < 256 {
		t.Fatalf("record not padded: %d bytes", n)
	}
}

func TestPadme(t *testing.T) {
	for _, L := range []int{1, 255, 256, 1000, 4097, 1 << 20, 12345678} {
		p := padme(L)
		if p < L || (L >= 256 && float64(p-L)/float64(L) > 0.13) {
			t.Errorf("padme(%d) = %d", L, p)
		}
	}
}

func TestTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("aaaaaaaa"))
	l.Append(1, []byte("bbbbbbbb"))
	l.Close()
	raw, _ := os.ReadFile(path)
	for _, off := range []int{10, len(raw) / 2, len(raw) - 1} {
		bad := append([]byte(nil), raw...)
		bad[off] ^= 0x01
		os.WriteFile(path, bad, 0o600)
		if _, err := Open(path, ks, nil); !errors.Is(err, ErrCorrupt) {
			t.Errorf("flip at %d: expected ErrCorrupt, got %v", off, err)
		}
	}
	os.WriteFile(path, raw, 0o600)
	if _, err := Open(path, newKeys(), nil); err == nil {
		t.Error("opened with wrong keys")
	}
}

func TestReorderDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("first"))
	l.Close()
	first, _ := os.ReadFile(path)
	l, _ = Open(path, ks, nil)
	l.Append(1, []byte("second"))
	l.Close()
	all, _ := os.ReadFile(path)
	os.WriteFile(path, all[len(first):], 0o600)
	if _, err := Open(path, ks, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatal("deleted leading record not detected")
	}
}

func TestTornTailRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("kept"))
	l.Append(1, []byte("torn"))
	l.Close()
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, raw[:len(raw)-10], 0o600)
	if _, err := Open(path, ks, nil); !errors.Is(err, ErrTornTail) {
		t.Fatalf("expected ErrTornTail, got %v", err)
	}
	n, err := RepairTornTail(path, ks)
	if err != nil || n <= 0 {
		t.Fatalf("repair: n=%d err=%v", n, err)
	}
	if got := collect(t, path, ks); len(got) != 1 || string(got[0].Payload) != "kept" {
		t.Fatalf("after repair: %v", got)
	}
	l, _ = Open(path, ks, nil)
	if seq, err := l.Append(1, []byte("next")); err != nil || seq != 2 {
		t.Fatalf("append after repair: %d %v", seq, err)
	}
	l.Close()
	raw, _ = os.ReadFile(path)
	raw[20] ^= 1
	os.WriteFile(path, raw, 0o600)
	if _, err := RepairTornTail(path, ks); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("repair must refuse corruption, got %v", err)
	}
}

func TestLengthTamperNotRepairable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("a"))
	l.Append(1, []byte("b"))
	l.Close()
	raw, _ := os.ReadFile(path)
	first := 4 + (int(raw[0])<<24 | int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3]))
	raw[first+2]++ // 두 번째 레코드 길이를 키움
	os.WriteFile(path, raw, 0o600)
	if _, err := RepairTornTail(path, ks); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("length tamper must be reported as corruption, got %v", err)
	}
}

func TestReplayErrorAbortsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("x"))
	l.Close()
	if _, err := Open(path, ks, func(Record) error { return errors.New("boom") }); err == nil {
		t.Fatal("replay error must abort Open")
	}
}

func TestEpochRotationAndRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(1, []byte("old-epoch"))
	ks.rotate()
	l.Append(2, []byte("new-epoch"))
	if e := l.Epochs(); !e[1] || !e[2] {
		t.Fatalf("epochs = %v", e)
	}
	l.Close()
	orig := collect(t, path, ks)
	if orig[0].Epoch != 1 || orig[1].Epoch != 2 {
		t.Fatalf("epochs not recorded: %+v", orig)
	}
	// 전체 재암호화 후 이전 epoch 를 폐기해도 열려야 한다.
	dst := filepath.Join(dir, "log.new")
	oldHead, newHead, n, err := Rewrite(path, dst, ks)
	if err != nil || n != 2 || oldHead == newHead {
		t.Fatalf("rewrite: n=%d err=%v", n, err)
	}
	ks.drop(1)
	if _, err := Open(path, ks, nil); !errors.Is(err, ErrUnknownEpoch) {
		t.Fatalf("old file must need the dropped epoch, got %v", err)
	}
	got := collect(t, dst, ks)
	if len(got) != 2 || got[0].Epoch != 2 || string(got[0].Payload) != "old-epoch" || got[0].Kind != 1 || !got[0].Time.Equal(orig[0].Time) {
		t.Fatalf("rewritten log mismatch: %+v", got)
	}
}

func TestGroupCommitConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append(1, []byte(fmt.Sprint(i))); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	seq, _ := l.Head()
	l.Close()
	if seq != 50 || len(collect(t, path, ks)) != 50 {
		t.Fatalf("seq=%d", seq)
	}
}

func TestSnapshotIndexAndReplayFrom(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.mbs")
	ks := newKeys()
	l, _ := Open(path, ks, nil)
	l.Append(5, []byte("a"))
	l.Append(SnapshotKind, []byte("snap"))
	l.Append(5, []byte("b"))
	if l.LastSnapshot() != 2 {
		t.Fatalf("LastSnapshot = %d", l.LastSnapshot())
	}
	l.Close()
	l, _ = Open(path, ks, nil)
	defer l.Close()
	if l.LastSnapshot() != 2 {
		t.Fatal("snapshot index not rebuilt on open")
	}
	var seen []string
	l.ReplayFrom(2, func(r Record) error { seen = append(seen, string(r.Payload)); return nil })
	if len(seen) != 2 || seen[0] != "snap" || seen[1] != "b" {
		t.Fatalf("ReplayFrom = %v", seen)
	}
}

func FuzzOpenCorruptLog(f *testing.F) {
	ks := newKeys()
	dir := f.TempDir()
	seedPath := filepath.Join(dir, "seed.mbs")
	l, _ := Open(seedPath, ks, nil)
	l.Append(1, []byte("hello"))
	l.Append(2, []byte("world"))
	l.Close()
	seed, _ := os.ReadFile(seedPath)
	f.Add(seed)
	f.Add([]byte{0, 0, 0, 5, 1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "f.mbs")
		os.WriteFile(p, b, 0o600)
		if l, err := Open(p, ks, nil); err == nil {
			l.Close()
		}
		RepairTornTail(p, ks) // 어떤 입력에도 패닉 없이 오류만 내야 한다
	})
}
