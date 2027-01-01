package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"manaboard/internal/keyring"
)

func TestRecordQueryPrune(t *testing.T) {
	dir := t.TempDir()
	kr := keyring.ForTesting()
	l, err := Open(dir, kr.DataKeys("audit"))
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(l.Record(Entry{Actor: "alice", Action: "login", Result: "ok", Net: Pseudonymize("203.0.113.77")}))
	must(l.Record(Entry{Actor: "bob", Action: "doc.read", Target: "secret", Result: "denied"}))
	got, err := l.Query(1, 10, func(e Entry) bool { return e.Actor == "alice" })
	must(err)
	if len(got) != 1 || got[0].Net != "203.0.113.0/24" {
		t.Fatalf("query = %+v", got)
	}
	l.Close()

	// 오래된 월 파일 정리
	os.WriteFile(filepath.Join(dir, "audit-200001.mbs"), nil, 0o600)
	removed, err := Prune(dir, 12, time.Now())
	must(err)
	if len(removed) != 1 || removed[0] != "audit-200001.mbs" {
		t.Fatalf("prune removed %v", removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit-"+monthOf(time.Now())+".mbs")); err != nil {
		t.Fatal("current month pruned")
	}
}

func TestPseudonymize(t *testing.T) {
	cases := map[string]string{
		"192.0.2.55":          "192.0.2.0/24",
		"2001:db8:1:2:3::4":   "2001:db8:1::/48",
		"::ffff:198.51.100.9": "198.51.100.0/24",
		"not-an-ip":           "",
	}
	for in, want := range cases {
		if got := Pseudonymize(in); got != want {
			t.Errorf("Pseudonymize(%q) = %q, want %q", in, got, want)
		}
	}
}
