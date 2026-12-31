package event_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/crypto/seal"
	"manaboard/internal/event"
	"manaboard/internal/store"
)

type world struct {
	log *store.Log
	reg *auth.Registry
	pol *acl.Policy
}

// open 은 실제 서버 기동과 같은 순서로 상태를 만든다: 빈 상태 → 재생 → 싱크 연결.
func open(t *testing.T, path string, enc, mac *seal.Key) world {
	t.Helper()
	h, err := passhash.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	h.Iterations = 100_000
	reg, err := auth.NewRegistry(h)
	if err != nil {
		t.Fatal(err)
	}
	pol := acl.NewPolicy("root")
	l, err := store.Open(path, enc, mac, event.Replay(reg, pol))
	if err != nil {
		t.Fatal(err)
	}
	reg.AttachSink(l)
	pol.AttachSink(l)
	return world{l, reg, pol}
}

func login(t *testing.T, reg *auth.Registry, user, kid string, k *hybridsig.PrivateKey) error {
	t.Helper()
	a := auth.NewAuthenticator("srv", "https://wiki.test", reg)
	c, err := a.Issue(user, kid)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := k.Sign(auth.SignPurpose, c.Message())
	_, _, err = a.Verify(c.ID, sig)
	return err
}

func TestStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	w := open(t, path, enc, mac)

	const oldPW, newPW = "original backup password", "replacement backup password"
	must(t, w.reg.Register("alice", oldPW))
	must(t, w.reg.Register("bob", oldPW)) // 승인되지 않은 채로 남음
	must(t, w.reg.Approve("alice"))
	k1, _ := hybridsig.Generate()
	k2, _ := hybridsig.Generate()
	kid1, err := w.reg.AddKey("alice", k1.Public(), "laptop")
	must(t, err)
	kid2, err := w.reg.AddKey("alice", k2.Public(), "phone")
	must(t, err)
	must(t, w.reg.RevokeKey("alice", kid1))
	must(t, w.reg.ChangeBackupPassword("alice", newPW))

	d1 := acl.Object{Doc: "d1"}
	sec := acl.Object{Doc: "d1", Section: "s1"}
	must(t, w.pol.Grant("root", acl.User("alice"), acl.Object{Doc: acl.SystemACLDoc}, acl.Read|acl.Write))
	must(t, w.pol.Grant("root", acl.User("alice"), d1, acl.Read|acl.Ref))
	must(t, w.pol.Grant("alice", acl.User("carol"), d1, acl.Read))
	must(t, w.pol.Grant("root", acl.User("carol"), sec, acl.Read))
	must(t, w.pol.Grant("root", acl.Doc("index"), d1, acl.Ref))
	must(t, w.pol.Grant("root", acl.User("alice"), acl.Object{Doc: "tmp"}, acl.Read))
	must(t, w.pol.Grant("root", acl.User("alice"), acl.Object{Doc: "tmp"}, acl.None)) // 회수

	before := snapshot(w.pol)
	w.log.Close()

	w = open(t, path, enc, mac)

	if got := snapshot(w.pol); got != before {
		t.Fatalf("ACL differs after restart:\nbefore %s\nafter  %s", before, got)
	}
	if err := login(t, w.reg, "alice", kid2, k2); err != nil {
		t.Fatalf("active key lost after restart: %v", err)
	}
	if login(t, w.reg, "alice", kid1, k1) == nil {
		t.Fatal("revoked key works again after restart")
	}
	if w.reg.CheckBackupPassword("alice", newPW) != nil || w.reg.CheckBackupPassword("alice", oldPW) == nil {
		t.Fatal("backup password change not persisted")
	}
	if w.reg.CheckBackupPassword("bob", oldPW) == nil {
		t.Fatal("pending account became active after restart")
	}
	// 재시작 후에도 계속 기록되고, 다시 재생된다.
	k3, _ := hybridsig.Generate()
	kid3, err := w.reg.AddKey("alice", k3.Public(), "desktop")
	must(t, err)
	w.log.Close()
	w = open(t, path, enc, mac)
	defer w.log.Close()
	if err := login(t, w.reg, "alice", kid3, k3); err != nil {
		t.Fatalf("key added after first restart lost: %v", err)
	}
}

func snapshot(p *acl.Policy) string {
	var sb strings.Builder
	for _, who := range []acl.Principal{acl.User("alice"), acl.User("carol"), acl.Doc("index")} {
		for _, obj := range []acl.Object{{Doc: acl.SystemACLDoc}, {Doc: "d1"}, {Doc: "d1", Section: "s1"}, {Doc: "tmp"}} {
			sb.WriteString(who.ID + "/" + obj.Doc + "#" + obj.Section + "=" + p.Effective(who, obj).String() + " ")
		}
	}
	return sb.String()
}

type failingSink struct{}

func (failingSink) Append(store.Kind, []byte) (uint64, error) { return 0, errors.New("disk full") }

func TestFailedPersistLeavesStateUnchanged(t *testing.T) {
	h, _ := passhash.New(bytes.Repeat([]byte{7}, 32))
	h.Iterations = 100_000
	reg, _ := auth.NewRegistry(h)
	reg.AttachSink(failingSink{})
	if reg.Register("alice", "original backup password") == nil {
		t.Fatal("register succeeded although persisting failed")
	}
	if reg.Exists("alice") {
		t.Fatal("account exists in memory although it was never persisted")
	}

	pol := acl.NewPolicy("root")
	pol.AttachSink(failingSink{})
	if pol.Grant("root", acl.User("alice"), acl.Object{Doc: "d1"}, acl.Read) == nil {
		t.Fatal("grant succeeded although persisting failed")
	}
	if pol.Effective(acl.User("alice"), acl.Object{Doc: "d1"}) != acl.None {
		t.Fatal("grant applied in memory although it was never persisted")
	}
}

func TestUnknownEventFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.mbs")
	enc, mac := seal.NewKey(), seal.NewKey()
	l, _ := store.Open(path, enc, mac, nil)
	l.Append(0x7fff, []byte("{}"))
	l.Close()
	h, _ := passhash.New(bytes.Repeat([]byte{7}, 32))
	h.Iterations = 100_000
	reg, _ := auth.NewRegistry(h)
	if _, err := store.Open(path, enc, mac, event.Replay(reg, acl.NewPolicy())); err == nil {
		t.Fatal("unknown event kind must abort startup")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
