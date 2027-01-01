package passhash

import (
	"bytes"
	"testing"
)

func newTestHasher(t *testing.T, pepper byte) *Hasher {
	h, err := New(bytes.Repeat([]byte{pepper}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.Iterations = 100_000 // 테스트 속도용 (운영 기본값은 DefaultIterations)
	return h
}

func TestHashVerify(t *testing.T) {
	h := newTestHasher(t, 1)
	enc, err := h.Hash("a sufficiently long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Verify("a sufficiently long passphrase", enc); err != nil {
		t.Fatalf("correct password rejected: %v", err)
	}
	if _, err := h.Verify("a sufficiently long passphrasE", enc); err != ErrMismatch {
		t.Fatalf("wrong password: got %v", err)
	}
	if _, err := newTestHasher(t, 2).Verify("a sufficiently long passphrase", enc); err != ErrMismatch {
		t.Fatal("hash verified without the correct pepper")
	}
	h.Iterations = 200_000
	if rehash, _ := h.Verify("a sufficiently long passphrase", enc); !rehash {
		t.Fatal("expected needsRehash after raising iterations")
	}
}

func TestPolicy(t *testing.T) {
	h := newTestHasher(t, 1)
	if _, err := h.Hash("short"); err != ErrPolicy {
		t.Fatal("short password accepted")
	}
	if _, err := h.Hash("열다섯글자이상의한국어비밀번호문장"); err != nil {
		t.Fatalf("multibyte password rejected: %v", err)
	}
	for _, bad := range []string{"aaaaaaaaaaaaaaaa", "abcabcabcabcabcabc", "123456789012345", "qwertyuiopasdfgh", "password12345678", "Password!!!!!!!!"} {
		if CheckPolicy(bad) == nil {
			t.Errorf("weak password %q accepted", bad)
		}
	}
	if CheckPolicyFor("alice", "my name is alice and this is long") == nil {
		t.Error("password containing user id accepted")
	}
	if CheckPolicy("correct horse battery staple") != nil {
		t.Error("passphrase rejected")
	}
}
