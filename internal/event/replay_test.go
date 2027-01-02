package event_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/keyring"
	"manaboard/internal/keystore"
	"manaboard/internal/store"
)

type world struct {
	dir  string
	kr   *keyring.Keyring
	log  *store.Log
	j    *event.Journal
	reg  *auth.Registry
	pol  *acl.Policy
	keys *keystore.Store
}

// open 은 실제 서버 기동과 같은 순서로 상태를 만든다: 키 파일 → 빈 상태 → 스냅샷/재생 → 정합 → 싱크 연결.
func open(t *testing.T, dir string, kr *keyring.Keyring) *world {
	t.Helper()
	ks, err := keystore.Open(filepath.Join(dir, "keys.mbk"), kr.KeystoreSealer())
	if err != nil {
		t.Fatal(err)
	}
	h, _ := passhash.New(bytes.Repeat([]byte{7}, 32))
	h.Iterations = 100_000
	reg, err := auth.NewRegistry(h, ks)
	if err != nil {
		t.Fatal(err)
	}
	pol := acl.NewPolicy("root")
	l, err := store.Open(filepath.Join(dir, "store.mbs"), kr.DataKeys("store"), nil)
	if err != nil {
		t.Fatal(err)
	}
	j, err := event.Load(l, []event.Component{reg, pol, ks})
	if err != nil {
		l.Close()
		t.Fatal(err)
	}
	if _, err := ks.Reconcile(); err != nil {
		l.Close()
		t.Fatal(err)
	}
	reg.AttachSink(j)
	pol.AttachSink(j)
	ks.AttachSink(j)
	return &world{dir, kr, l, j, reg, pol, ks}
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

func snapshot(p *acl.Policy) string {
	var sb strings.Builder
	for _, who := range []string{"alice", "carol", "dave"} {
		for _, obj := range []acl.Object{{Doc: acl.SystemACLDoc}, {Doc: "d1"}, {Doc: "d1", Section: "s1"}, {Doc: "tmp"}} {
			sb.WriteString(who + "/" + obj.Doc + "#" + obj.Section + "=" + p.Effective(who, obj).String() + " ")
		}
	}
	return sb.String()
}

func TestStateSurvivesRestartWithSnapshots(t *testing.T) {
	dir, kr := t.TempDir(), keyring.ForTesting()
	w := open(t, dir, kr)

	const oldPW, newPW = "original backup passphrase", "replacement backup passphrase"
	must(t, w.reg.Register("alice", oldPW, ""))
	must(t, w.reg.Register("bob", oldPW, "")) // 승인되지 않은 채로 남음
	must(t, w.reg.Approve("alice", "root"))
	k1, _ := hybridsig.Generate()
	k2, _ := hybridsig.Generate()
	kid1, err := w.reg.AddKey("alice", k1.Public(), "laptop")
	must(t, err)

	// 중간 스냅샷: 이후 재생은 스냅샷 + 나머지 이벤트로 이루어진다.
	if _, err := w.j.Snapshot(); err != nil {
		t.Fatal(err)
	}

	kid2, err := w.reg.AddKey("alice", k2.Public(), "phone")
	must(t, err)
	must(t, w.reg.RevokeKey("alice", kid1))
	must(t, w.reg.ChangeBackupPassword("alice", newPW))
	d1, sec := acl.Object{Doc: "d1"}, acl.Object{Doc: "d1", Section: "s1"}
	rule := func(who string, obj acl.Object, b acl.Bits) error {
		return w.pol.SetRule("root", obj, acl.UserSubject(who), b)
	}
	must(t, rule("alice", acl.Object{Doc: acl.SystemACLDoc}, acl.Bits{Allow: acl.Read | acl.Write}))
	must(t, rule("alice", d1, acl.Bits{Allow: acl.Read | acl.Ref}))
	must(t, rule("carol", d1, acl.Bits{Allow: acl.Read}))
	must(t, rule("carol", sec, acl.Bits{Allow: acl.Read}))
	must(t, w.pol.PutUserGroup("root", acl.UserGroup{ID: "team"}))
	must(t, w.pol.SetUser("root", "dave", acl.UserAttrs{UserGroups: []string{"team"}}))
	must(t, w.pol.PutPreset("root", acl.Preset{ID: "ro", UserGroups: []string{"team"}, Docs: []string{"d1"}, Allow: acl.Ref, Deny: acl.Write}))
	must(t, rule("alice", acl.Object{Doc: "tmp"}, acl.Bits{Allow: acl.Read}))
	must(t, rule("alice", acl.Object{Doc: "tmp"}, acl.Bits{}))

	before := snapshot(w.pol)
	w.log.Close()

	w = open(t, dir, kr)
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

	// 스냅샷 직후 재시작도 같은 상태여야 한다.
	if _, err := w.j.Snapshot(); err != nil {
		t.Fatal(err)
	}
	w.log.Close()
	w = open(t, dir, kr)
	defer w.log.Close()
	if got := snapshot(w.pol); got != before {
		t.Fatal("state differs after restoring from a trailing snapshot")
	}
	if err := login(t, w.reg, "alice", kid2, k2); err != nil {
		t.Fatalf("login after snapshot restore: %v", err)
	}
}

func TestAccountDeletionShredsData(t *testing.T) {
	dir, kr := t.TempDir(), keyring.ForTesting()
	w := open(t, dir, kr)
	must(t, w.reg.Register("alice", "original backup passphrase", ""))
	must(t, w.reg.Approve("alice", "root"))
	if _, err := w.keys.Get("account:alice#0"); err != nil {
		t.Fatal("data key not created")
	}
	backup, _ := os.ReadFile(filepath.Join(dir, "keys.mbk")) // 파기 전 키 파일 백업
	must(t, w.reg.Delete("alice", "root"))
	if _, err := w.keys.Get("account:alice#0"); !errors.Is(err, keystore.ErrDestroyed) {
		t.Fatalf("data key not destroyed: %v", err)
	}
	// 같은 ID 로 재가입하면 새 데이터 키를 쓴다.
	must(t, w.reg.Register("alice", "a different backup passphrase", ""))
	w.log.Close()

	// 공격: 파기 전 키 파일 백업으로 되돌린다 → 기동 시 로그가 파기를 기억하므로 다시 지워져야 한다.
	// (단, 재가입으로 생긴 새 키가 백업에 없으므로 데이터 손실로 기동이 거부된다 — 둘 다 안전한 결과.)
	os.WriteFile(filepath.Join(dir, "keys.mbk"), backup, 0o600)
	ks, _ := keystore.Open(filepath.Join(dir, "keys.mbk"), kr.KeystoreSealer())
	l, _ := store.Open(filepath.Join(dir, "store.mbs"), kr.DataKeys("store"), nil)
	h, _ := passhash.New(bytes.Repeat([]byte{7}, 32))
	h.Iterations = 100_000
	reg, _ := auth.NewRegistry(h, ks)
	if _, err := event.Load(l, []event.Component{reg, acl.NewPolicy(), ks}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Reconcile(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected missing-key refusal, got %v", err)
	}
	if _, err := ks.Get("account:alice#0"); err == nil {
		t.Fatal("destroyed key resurrected from backup")
	}
	l.Close()
}

func TestKeystoreRollbackReDestroys(t *testing.T) {
	dir, kr := t.TempDir(), keyring.ForTesting()
	w := open(t, dir, kr)
	must(t, w.reg.Register("alice", "original backup passphrase", ""))
	backup, _ := os.ReadFile(filepath.Join(dir, "keys.mbk"))
	must(t, w.reg.Reject("alice", "root"))
	w.log.Close()
	os.WriteFile(filepath.Join(dir, "keys.mbk"), backup, 0o600)
	w = open(t, dir, kr) // Reconcile 이 되살아난 키를 다시 지운다
	defer w.log.Close()
	if _, err := w.keys.Get("account:alice#0"); err == nil {
		t.Fatal("rolled-back key file resurrected a destroyed key")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "keys.mbk"))
	if bytes.Equal(raw, backup) {
		t.Fatal("key file not rewritten after reconciliation")
	}
}

type failingSink struct{}

func (failingSink) Commit(store.Kind, []byte, func() error) error { return errors.New("disk full") }

func TestFailedPersistLeavesStateUnchanged(t *testing.T) {
	h, _ := passhash.New(bytes.Repeat([]byte{7}, 32))
	h.Iterations = 100_000
	reg, _ := auth.NewRegistry(h, nil)
	reg.AttachSink(failingSink{})
	if reg.Register("alice", "original backup passphrase", "") == nil {
		t.Fatal("register succeeded although persisting failed")
	}
	if reg.Exists("alice") {
		t.Fatal("account exists in memory although it was never persisted")
	}
	pol := acl.NewPolicy("root")
	pol.AttachSink(failingSink{})
	if pol.SetRule("root", acl.Object{Doc: "d1"}, acl.UserSubject("alice"), acl.Bits{Allow: acl.Read}) == nil {
		t.Fatal("grant succeeded although persisting failed")
	}
	if pol.Effective("alice", acl.Object{Doc: "d1"}) != acl.None {
		t.Fatal("grant applied in memory although it was never persisted")
	}
}

func TestUnknownEventFailsClosed(t *testing.T) {
	dir, kr := t.TempDir(), keyring.ForTesting()
	l, _ := store.Open(filepath.Join(dir, "store.mbs"), kr.DataKeys("store"), nil)
	l.Append(0x7fff, []byte("{}"))
	l.Close()
	w := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = errors.New("panic")
			}
		}()
		l, _ := store.Open(filepath.Join(dir, "store.mbs"), kr.DataKeys("store"), nil)
		defer l.Close()
		_, err = event.Load(l, []event.Component{acl.NewPolicy()})
		return err
	}
	if w() == nil {
		t.Fatal("unknown event kind must abort startup")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
