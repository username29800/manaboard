package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/crypto/seal"
)

func newRegistry(t *testing.T) *Registry {
	h, err := passhash.New(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.Iterations = 100_000
	r, err := NewRegistry(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAccountLifecycleAndLogin(t *testing.T) {
	reg := newRegistry(t)
	const pw = "backup password long enough"
	if err := reg.Register("alice", pw, ""); err != nil {
		t.Fatal(err)
	}
	if reg.CheckBackupPassword("alice", pw) == nil {
		t.Fatal("pending account logged in before approval")
	}
	if err := reg.Approve("alice", "test"); err != nil {
		t.Fatal(err)
	}
	if err := reg.CheckBackupPassword("alice", pw); err != nil {
		t.Fatal(err)
	}
	if reg.CheckBackupPassword("nobody", pw) != ErrAuthFailed {
		t.Fatal("unknown account must fail with ErrAuthFailed")
	}

	k, _ := hybridsig.Generate()
	kid, err := reg.AddKey("alice", k.Public(), "laptop")
	if err != nil {
		t.Fatal(err)
	}

	a := NewAuthenticator("srv", "https://wiki.test", reg)
	c, _ := a.Issue("alice", kid)
	sig, _ := k.Sign(SignPurpose, c.Message())
	if u, _, err := a.Verify(c.ID, sig); err != nil || u != "alice" {
		t.Fatalf("login failed: %v", err)
	}
	if _, _, err := a.Verify(c.ID, sig); err == nil {
		t.Fatal("challenge replay accepted")
	}

	// 다른 키로 서명하면 실패
	other, _ := hybridsig.Generate()
	c2, _ := a.Issue("alice", kid)
	sig2, _ := other.Sign(SignPurpose, c2.Message())
	if _, _, err := a.Verify(c2.ID, sig2); err == nil {
		t.Fatal("signature by unregistered key accepted")
	}

	// 만료
	c3, _ := a.Issue("alice", kid)
	sig3, _ := k.Sign(SignPurpose, c3.Message())
	a.now = func() time.Time { return time.Now().Add(2 * challengeTTL) }
	if _, _, err := a.Verify(c3.ID, sig3); err == nil {
		t.Fatal("expired challenge accepted")
	}
	a.now = time.Now

	// 폐기 후 로그인 불가
	reg.RevokeKey("alice", kid)
	c4, _ := a.Issue("alice", kid)
	sig4, _ := k.Sign(SignPurpose, c4.Message())
	if _, _, err := a.Verify(c4.ID, sig4); err == nil {
		t.Fatal("revoked key accepted")
	}
}

func TestKeyLimit(t *testing.T) {
	reg := newRegistry(t)
	reg.Register("bob", "backup password long enough", "")
	reg.Approve("bob", "test")
	for i := range MaxKeysPerAccount + 1 {
		k, _ := hybridsig.Generate()
		_, err := reg.AddKey("bob", k.Public(), "")
		if i < MaxKeysPerAccount && err != nil {
			t.Fatal(err)
		}
		if i == MaxKeysPerAccount && err != ErrTooManyKeys {
			t.Fatalf("expected ErrTooManyKeys, got %v", err)
		}
	}
}

func TestSessions(t *testing.T) {
	s := NewSessionStore(seal.NewKey())
	tok := s.Create("alice", "k1", ScopeFull)
	if ss, ok := s.Get(tok); !ok || ss.UserID != "alice" {
		t.Fatal("session not found")
	}
	last := "A"
	if tok[42] == 'A' {
		last = "B"
	}
	if _, ok := s.Get(tok[:42] + last); ok {
		t.Fatal("forged token accepted")
	}
	s.RevokeKey("alice", "k1")
	if _, ok := s.Get(tok); ok {
		t.Fatal("session survived key revocation")
	}
	enr := s.Create("alice", "", ScopeEnrollment)
	s.now = func() time.Time { return time.Now().Add(EnrollmentTimeout + time.Second) }
	if _, ok := s.Get(enr); ok {
		t.Fatal("enrollment session outlived its timeout")
	}
}

func TestRateLimiter(t *testing.T) {
	r := NewRateLimiter(60, 3)
	for range 3 {
		if !r.Allow("ip") {
			t.Fatal("burst denied")
		}
	}
	if r.Allow("ip") {
		t.Fatal("over burst allowed")
	}
	if !r.Allow("other") {
		t.Fatal("keys not isolated")
	}
}

func TestSessionListAndRevoke(t *testing.T) {
	s := NewSessionStore(seal.NewKey())
	a := s.Create("u", "k1", ScopeFull)
	b := s.Create("u", "k2", ScopeFull)
	c := s.Create("u", "", ScopeEnrollment)
	other := s.Create("v", "", ScopeFull)
	s.Annotate(a, "192.0.2.0/24", "Chrome · Windows")
	list := s.List("u", a)
	if len(list) != 3 {
		t.Fatalf("%d sessions", len(list))
	}
	var handleB string
	for _, x := range list {
		if x.Current != (x.KeyID == "k1") {
			t.Fatal("current flag wrong")
		}
		if x.KeyID == "k2" {
			handleB = x.Handle
		}
		if strings.Contains(a, x.Handle) || strings.Contains(b, x.Handle) {
			t.Fatal("handle reveals token")
		}
	}
	if !s.RevokeHandle("u", handleB) {
		t.Fatal("revoke by handle")
	}
	if _, ok := s.Get(b); ok {
		t.Fatal("revoked session alive")
	}
	if s.RevokeHandle("v", list[0].Handle) {
		t.Fatal("revoked another user's session")
	}
	if n := s.RevokeOthers("u", a); n != 1 {
		t.Fatalf("revoke others = %d", n)
	}
	if _, ok := s.Get(c); ok {
		t.Fatal("other session alive")
	}
	if _, ok := s.Get(a); !ok {
		t.Fatal("current session revoked")
	}
	if _, ok := s.Get(other); !ok {
		t.Fatal("other user's session revoked")
	}
}
