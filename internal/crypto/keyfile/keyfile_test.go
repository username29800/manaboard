package keyfile

import (
	"strings"
	"testing"
)

func TestCreateOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("PBKDF2 1M iterations")
	}
	text, pub, err := Create("srv-1", "alice", []byte("key file passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	k, meta, err := Open(text, []byte("key file passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(pub) || meta.UserID != "alice" || meta.ServerID != "srv-1" {
		t.Fatal("opened key file does not match")
	}
	if _, _, err := Open(text, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// 메타데이터(사용자 ID) 바꿔치기 시 열리면 안 된다.
	forged := strings.Replace(text, "a", "b", 1)
	if _, _, err := Open(forged, []byte("key file passphrase")); err == nil {
		t.Fatal("tampered key file accepted")
	}
}

func FuzzDearmor(f *testing.F) {
	f.Add(header + "\neyJtZXRhIjp7fX0=\n" + footer)
	f.Add("garbage")
	f.Fuzz(func(t *testing.T, s string) {
		dearmor(s) // 패닉이 없어야 한다
	})
}
