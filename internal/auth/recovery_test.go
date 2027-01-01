package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"manaboard/internal/crypto/hybridsig"
)

func TestRecoveryTwoAdminRule(t *testing.T) {
	reg := newRegistry(t)
	const pw = "original backup sentence here"
	reg.Register("carol", pw, "")
	reg.Approve("carol", "admin1")
	k, _ := hybridsig.Generate()
	if _, err := reg.AddKey("carol", k.Public(), "laptop"); err != nil {
		t.Fatal(err)
	}

	if err := reg.RequestRecovery("carol", "carol"); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("self request: %v", err)
	}
	if _, err := reg.IssueRecovery("carol", "admin2"); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("issue without request: %v", err)
	}
	if err := reg.RequestRecovery("carol", "admin1"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.IssueRecovery("carol", "admin1"); !errors.Is(err, ErrSameAdmin) {
		t.Fatalf("same admin approved: %v", err)
	}
	code, err := reg.IssueRecovery("carol", "admin2")
	if err != nil {
		t.Fatal(err)
	}
	info, _ := reg.Get("carol")
	if info.RecoveryRequest != nil || info.RecoveryIssued.IsZero() {
		t.Fatalf("state after issue: %+v", info)
	}

	const newPW = "a brand new recovery sentence"
	if err := reg.UseRecovery("carol", "WRONG-CODE", newPW); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong code: %v", err)
	}
	// 소문자·공백 차이는 허용
	if err := reg.UseRecovery("carol", strings.ToLower(strings.ReplaceAll(code, "-", " ")), newPW); err != nil {
		t.Fatal(err)
	}
	info, _ = reg.Get("carol")
	if len(info.Keys) != 0 || !info.RecoveryIssued.IsZero() {
		t.Fatalf("keys must be revoked and code consumed: %+v", info)
	}
	if reg.CheckBackupPassword("carol", pw) == nil || reg.CheckBackupPassword("carol", newPW) != nil {
		t.Fatal("backup password was not replaced")
	}
	if err := reg.UseRecovery("carol", code, "yet another long sentence x"); !errors.Is(err, ErrAuthFailed) {
		t.Fatal("recovery code reused")
	}
}

func TestRecoveryExpiresAndCancels(t *testing.T) {
	reg := newRegistry(t)
	reg.Register("dave", "original backup sentence here", "")
	reg.Approve("dave", "a1")
	reg.RequestRecovery("dave", "a1")
	code, err := reg.IssueRecovery("dave", "a2")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	reg.now = func() time.Time { return now.Add(RecoveryTTL + time.Minute) }
	if err := reg.UseRecovery("dave", code, "a brand new recovery sentence"); !errors.Is(err, ErrAuthFailed) {
		t.Fatal("expired code accepted")
	}
	reg.now = time.Now
	if err := reg.CancelRecovery("dave", "a2"); err != nil {
		t.Fatal(err)
	}
	if err := reg.UseRecovery("dave", code, "a brand new recovery sentence"); !errors.Is(err, ErrAuthFailed) {
		t.Fatal("cancelled code accepted")
	}
	if err := reg.CancelRecovery("dave", "a2"); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("double cancel: %v", err)
	}
}

func TestInviteAndPendingCap(t *testing.T) {
	reg := newRegistry(t)
	reg.RequireInvite, reg.MaxPending = true, 2
	const pw = "signup sentence long enough"
	if err := reg.Register("erin", pw, ""); !errors.Is(err, ErrInvite) {
		t.Fatalf("no invite: %v", err)
	}
	code, _ := reg.IssueInvite("admin")
	if reg.OpenInvites() != 1 {
		t.Fatal("invite not counted")
	}
	if err := reg.Register("erin", pw, code); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("frank", pw, code); !errors.Is(err, ErrInvite) {
		t.Fatal("invite reused")
	}
	reg.RequireInvite = false
	if err := reg.Register("frank", pw, ""); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("gina", pw, ""); !errors.Is(err, ErrTooManyPending) {
		t.Fatalf("pending cap: %v", err)
	}
	if err := reg.RegisterTrusted("gina", pw); err != nil {
		t.Fatalf("trusted bypass: %v", err)
	}
	// 만료된 초대 코드
	reg.RequireInvite = true
	c2, _ := reg.IssueInvite("admin")
	now := time.Now()
	reg.now = func() time.Time { return now.Add(InviteTTL + time.Hour) }
	reg.Approve("erin", "a")
	if err := reg.Register("hank", pw, c2); !errors.Is(err, ErrInvite) {
		t.Fatal("expired invite accepted")
	}
}
