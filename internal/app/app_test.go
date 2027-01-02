package app

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"manaboard/internal/acl"
	"manaboard/internal/doc"
	"manaboard/internal/fsutil"
	"manaboard/internal/keyring"
)

const testPass = "app package test keyring passphrase"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func testConfig(dir string, extra ...string) Config {
	return Config{DataDir: dir, CheckpointDirs: extra, Origin: "https://wiki.test", Admins: []string{"admin"}, Logger: quiet}
}

// newTestApp 는 dir 에 키링을 만들고(없으면) 앱을 연다.
func newTestApp(t *testing.T, cfg Config) *App {
	t.Helper()
	if testing.Short() {
		t.Skip("app 통합 테스트는 키 유도(PBKDF2 하한) 비용 때문에 -short 에서 건너뜀")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.keyringPath()); err != nil {
		copyFileT(t, templateKeyring(t), cfg.keyringPath())
	}
	a, err := Open(cfg, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

var cl = Client{IP: "192.0.2.10"}

var (
	tmplOnce sync.Once
	tmplPath string
	tmplErr  error
)

// templateKeyring 은 키링을 한 번만 만들고(느린 KDF) 테스트마다 복사해 쓴다. 테스트 간 서버 ID 가 같아도 무방하다.
func templateKeyring(t *testing.T) string {
	tmplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "manaboard-keyring-")
		if err != nil {
			tmplErr = err
			return
		}
		tmplPath = filepath.Join(dir, "keyring.mbk")
		kr, err := keyring.Create(tmplPath, []byte(testPass))
		if err != nil {
			tmplErr = err
			return
		}
		kr.Close()
	})
	if tmplErr != nil {
		t.Fatal(tmplErr)
	}
	return tmplPath
}

func TestBackupVerifyRestore(t *testing.T) {
	root := t.TempDir()
	ext := filepath.Join(root, "ext-checkpoints")
	os.MkdirAll(ext, 0o700)
	a := newTestApp(t, testConfig(filepath.Join(root, "data"), ext))

	if err := a.CreateDoc(cl, "admin", "백업:문서", doc.TypeReference, "# 제목\n\n백업 전 본문\n", doc.Meta{Title: "백업"}); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateDoc(cl, "admin", "백업:작업", doc.TypeWorkspace, "", doc.Meta{Title: "작업"}); err != nil {
		t.Fatal(err)
	}
	if err := a.PutFile(cl, "admin", "백업:작업", "a.txt", doc.TagLatest, "text/plain", []byte("첨부 내용")); err != nil {
		t.Fatal(err)
	}

	bdir := filepath.Join(root, "backup")
	m, err := a.Backup(bdir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(bdir, "keyring.mbk")); err == nil {
		t.Fatal("keyring must not be in the backup")
	}
	if _, err := VerifyBackup(bdir, a.Signer.Public()); err != nil {
		t.Fatalf("fresh backup: %v", err)
	}

	// 백업 뒤의 변경 → 외부 체크포인트가 백업보다 나중 상태를 가리킨다.
	if _, err := a.EditDoc(cl, "admin", "백업:문서", 1, "# 제목\n\n백업 뒤 본문\n", doc.Meta{Title: "백업"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := a.WriteCheckpoint(); err != nil {
		t.Fatal(err)
	}
	a.Close()

	// 변조·추가 파일은 거부
	tamper := filepath.Join(root, "tampered")
	copyDir(t, bdir, tamper)
	f := filepath.Join(tamper, "store.mbs")
	b, _ := os.ReadFile(f)
	b[len(b)-1] ^= 1
	os.WriteFile(f, b, 0o600)
	if _, err := VerifyBackup(tamper, a.Signer.Public()); err == nil {
		t.Fatal("tampered backup verified")
	}
	extra := filepath.Join(root, "extra")
	copyDir(t, bdir, extra)
	os.WriteFile(filepath.Join(extra, "blobs", "evil.blob"), []byte("x"), 0o600)
	if _, err := VerifyBackup(extra, a.Signer.Public()); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("extra file: %v", err)
	}

	// 서명 없이 그냥 복사해 되돌리면 외부 체크포인트가 롤백을 잡아낸다.
	naive := filepath.Join(root, "naive")
	copyDir(t, bdir, naive)
	copyFileT(t, filepath.Join(root, "data", "keyring.mbk"), filepath.Join(naive, "keyring.mbk"))
	if na, err := Open(testConfig(naive, ext), []byte(testPass)); err == nil {
		na.Close()
		t.Fatal("silent rollback was not detected")
	}

	// 정식 복원: rebase 체크포인트로 의도적 롤백을 기록 → 기동된다.
	rdir := filepath.Join(root, "restored")
	os.MkdirAll(rdir, 0o700)
	copyFileT(t, filepath.Join(root, "data", "keyring.mbk"), filepath.Join(rdir, "keyring.mbk"))
	// 데이터 폴더의 실행 스크립트(manactl launch-script)는 복원을 막지 않는다.
	for _, n := range LaunchScriptNames {
		os.WriteFile(filepath.Join(rdir, n), []byte("#!/bin/sh\n"), 0o700)
	}
	kr, err := keyring.Open(filepath.Join(rdir, "keyring.mbk"), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := kr.SigningKey()
	if _, err := RestoreBackup(bdir, rdir, sk, kr.ServerID, []string{ext}); err != nil {
		t.Fatal(err)
	}
	kr.Close()
	r := newTestApp(t, testConfig(rdir, ext))
	if seq, _ := r.Log.Head(); seq != m.Body.Seq {
		t.Fatalf("restored seq %d, want %d", seq, m.Body.Seq)
	}
	src, _, err := r.Source("admin", "백업:문서")
	if err != nil || !strings.Contains(src, "백업 전 본문") {
		t.Fatalf("restored content %q %v", src, err)
	}
	data, _, err := r.GetFile(cl, "admin", "백업:작업", "a.txt", doc.TagLatest)
	if err != nil || !bytes.Equal(data, []byte("첨부 내용")) {
		t.Fatalf("restored file %q %v", data, err)
	}
	// 비어 있지 않은 곳으로는 복원하지 않는다.
	if _, err := RestoreBackup(bdir, rdir, sk, r.KR.ServerID, nil); err == nil {
		t.Fatal("restore into non-empty dir")
	}
}

func TestScheduledBackupKeepsN(t *testing.T) {
	root := t.TempDir()
	cfg := testConfig(filepath.Join(root, "data"))
	cfg.BackupDir, cfg.BackupKeep = filepath.Join(root, "backups"), 2
	a := newTestApp(t, cfg)
	for range 3 {
		if _, err := a.ScheduledBackup(); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(cfg.BackupDir)
	if len(ents) != 2 {
		t.Fatalf("%d backups kept, want 2", len(ents))
	}
	for _, e := range ents {
		if _, err := VerifyBackup(filepath.Join(cfg.BackupDir, e.Name()), a.Signer.Public()); err != nil {
			t.Fatal(err)
		}
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		copyFileT(t, p, to)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func copyFileT(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInboxShreddedWithAccountAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, testConfig(dir))
	if err := a.Accounts.RegisterTrusted("bob", "quiet river crossing at dawn"); err != nil {
		t.Fatal(err)
	}
	if err := a.AdminAccount(cl, "admin", "approve", "bob"); err != nil {
		t.Fatal(err)
	}
	if a.Notify.Unread("bob") != 1 {
		t.Fatal("approval notification missing")
	}
	if err := a.Notify.SetWatch("bob", "도움말:문법", true); err != nil {
		t.Fatal(err)
	}
	if err := a.TakeSnapshot(); err != nil {
		t.Fatal(err)
	}
	a.notify("bob", "test", "", "스냅샷 뒤 알림")
	a.Close()

	b := newTestApp(t, testConfig(dir))
	if b.Notify.Unread("bob") != 2 || !b.Notify.Watching("bob", "도움말:문법") {
		t.Fatalf("restart lost inbox: unread=%d", b.Notify.Unread("bob"))
	}
	if err := b.AdminAccount(cl, "admin", "delete", "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Keys.Get("inbox:bob#0"); err == nil {
		t.Fatal("inbox key survived account deletion")
	}
	b.Close()
	c := newTestApp(t, testConfig(dir))
	if c.Notify.Unread("bob") != 0 {
		t.Fatal("deleted inbox came back")
	}
}

func TestSignupModes(t *testing.T) {
	cfg := testConfig(t.TempDir())
	cfg.SignupMode = SignupClosed
	a := newTestApp(t, cfg)
	if err := a.Register(cl, "zoe", "zoe backup sentence long enough", ""); err != ErrSignupClosed {
		t.Fatalf("closed: %v", err)
	}
	cfg2 := testConfig(t.TempDir())
	cfg2.SignupMode = "bogus"
	if _, err := Open(cfg2, []byte(testPass)); err == nil {
		t.Fatal("unknown signup mode accepted")
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if tmplPath != "" {
		os.RemoveAll(filepath.Dir(tmplPath))
	}
	os.Exit(code)
}

func TestRenameKeepsContentGrantsAndLinks(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, testConfig(dir))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.Accounts.RegisterTrusted("reader", "calm orchard beneath stars"))
	must(a.AdminAccount(cl, "admin", "approve", "reader"))
	must(a.CreateDoc(cl, "admin", "원래", doc.TypeReference, "# 공개\n\n보이는 글\n\n# 비밀 {#secret}\n\n숨은 글\n", doc.Meta{}))
	must(a.CreateDoc(cl, "admin", "가리킴", doc.TypeReference, "[[원래]]", doc.Meta{}))
	must(a.Policy.SetRule("admin", acl.Object{Doc: "원래"}, acl.UserSubject("reader"), acl.Bits{Allow: acl.Read | acl.Ref}))
	must(a.Policy.SetRule("admin", acl.Object{Doc: "가리킴"}, acl.UserSubject("reader"), acl.Bits{Allow: acl.Read | acl.Ref}))
	must(a.Policy.SetRule("admin", acl.Object{Doc: "원래", Section: "secret"}, acl.UserSubject("reader"), acl.Bits{Allow: acl.Ref})) // 단락: 참조만 → 숨김
	must(a.Notify.SetWatch("reader", "원래", true))

	must(a.RenameDoc(cl, "admin", "원래", "바뀐"))
	if !a.can("reader", acl.Object{Doc: "바뀐"}, acl.Read) || a.can("reader", acl.Object{Doc: "원래"}, acl.Read) {
		t.Fatal("grants were not moved")
	}
	if !a.Notify.Watching("reader", "바뀐") {
		t.Fatal("watch not moved")
	}
	p, err := a.ViewDoc(cl, "reader", "가리킴", 0, "")
	must(err)
	if !strings.Contains(p.BodyHTML, "/w/%EB%B0%94%EB%80%90") {
		t.Fatalf("link not following rename: %s", p.BodyHTML)
	}
	if to, ok := a.ResolveRedirect("reader", "원래"); !ok || to != "바뀐" {
		t.Fatal("redirect not resolved")
	}

	// 비교: 숨은 단락은 빼고 비교
	_, err = a.EditDoc(cl, "admin", "바뀐", 1, "# 공개\n\n보이는 글 고침\n\n# 비밀 {#secret}\n\n숨은 글 고침\n", doc.Meta{}, "")
	must(err)
	d, err := a.Diff(cl, "reader", "바뀐", 1, 2)
	must(err)
	for _, h := range d.Hunks {
		for _, l := range h {
			if strings.Contains(l.Text, "숨은") {
				t.Fatal("diff leaked hidden section")
			}
		}
	}
	if d.Added == 0 || d.Deleted == 0 {
		t.Fatalf("diff stats %d/%d", d.Added, d.Deleted)
	}
	if _, err := a.Revert(cl, "reader", "바뀐", 1); err != ErrDenied {
		t.Fatal("reader reverted")
	}
	if _, err := a.Revert(cl, "admin", "바뀐", 1); err != nil {
		t.Fatal(err)
	}
	src, _, _ := a.Source("admin", "바뀐")
	if !strings.Contains(src, "보이는 글\n") {
		t.Fatalf("revert content: %q", src)
	}

	// 재시작 후에도 봉인된 본문을 열 수 있다(봉인 AAD 는 처음 ID)
	must(a.TakeSnapshot())
	must(a.TrashDoc(cl, "admin", "바뀐"))
	a.Close()
	b := newTestApp(t, testConfig(dir))
	if _, err := b.ViewDoc(cl, "reader", "바뀐", 0, ""); err != doc.ErrNotFound {
		t.Fatalf("reader saw trashed doc: %v", err)
	}
	must(b.RestoreDoc(cl, "admin", "바뀐"))
	src, _, err = b.Source("admin", "바뀐")
	if err != nil || !strings.Contains(src, "보이는 글") {
		t.Fatalf("content after restart: %q %v", src, err)
	}
	// 옛 이름으로 새 문서를 만들어도 데이터 키가 겹치지 않는다
	must(b.CreateDoc(cl, "admin", "원래", doc.TypeReference, "새", doc.Meta{}))
}

func TestFullTextSearchRespectsPermissions(t *testing.T) {
	a := newTestApp(t, testConfig(t.TempDir()))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.Accounts.RegisterTrusted("reader", "calm orchard beneath stars"))
	must(a.AdminAccount(cl, "admin", "approve", "reader"))
	must(a.CreateDoc(cl, "admin", "공개문서", doc.TypeReference, "# 소개\n\n여기에 반딧불이 산다\n\n# 기밀 {#secret}\n\n반딧불이 서식지 좌표\n", doc.Meta{}))
	must(a.CreateDoc(cl, "admin", "비공개문서", doc.TypeReference, "반딧불이 비밀 연구", doc.Meta{}))
	must(a.CreateDoc(cl, "admin", "토론", doc.TypeForum, "헤드", doc.Meta{}))
	_, err := a.PostArticle(cl, "admin", "토론", doc.PostRequest{Kind: doc.PostNormal, Content: "반딧불이 관찰 일지"})
	must(err)
	for _, d := range []string{"공개문서", "토론"} {
		must(a.Policy.SetRule("admin", acl.Object{Doc: d}, acl.UserSubject("reader"), acl.Bits{Allow: acl.Read | acl.Ref}))
	}
	must(a.Policy.SetRule("admin", acl.Object{Doc: "공개문서", Section: "secret"}, acl.UserSubject("reader"), acl.Bits{Allow: acl.Ref}))

	res, err := a.Search(cl, "reader", "반딧불이", 1)
	must(err)
	got := map[string]string{}
	for _, h := range res.Hits {
		got[h.Info.ID] = h.Before + h.Match + h.After
		if strings.Contains(h.After, "좌표") || strings.Contains(h.Before, "좌표") {
			t.Fatal("hidden section leaked into snippet")
		}
	}
	if _, ok := got["비공개문서"]; ok {
		t.Fatal("unreadable document found")
	}
	if !strings.Contains(got["공개문서"], "산다") || !strings.Contains(got["토론"], "관찰") {
		t.Fatalf("hits = %v", got)
	}
	if _, err := a.Search(cl, "reader", "x", 1); err != ErrQuery {
		t.Fatal("one-byte query accepted")
	}
	// 관리자는 비공개 문서도 찾는다
	res, _ = a.Search(cl, "admin", "비밀 연구", 1)
	if res.Total != 1 {
		t.Fatalf("admin hits %d", res.Total)
	}
	// 속도 제한
	limited := false
	for range 40 {
		if _, err := a.Search(cl, "reader", "반딧불이", 1); err == ErrRateLimited {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("search not rate limited")
	}
}

func TestPaginate(t *testing.T) {
	items := make([]int, 105)
	p := Paginate(items, 3, 50)
	if p.Page != 3 || p.Pages != 3 || len(p.Items) != 5 {
		t.Fatalf("%+v", p)
	}
	if p := Paginate(items, 99, 50); p.Page != 3 {
		t.Fatal("page not clamped")
	}
	if p := Paginate([]int{}, 1, 50); p.Pages != 1 || len(p.Items) != 0 {
		t.Fatal("empty")
	}
}

func TestFormatVersionGuards(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, testConfig(dir))
	a.Close()
	f, ok, err := ReadFormat(dir)
	if err != nil || !ok || f != CurrentFormat {
		t.Fatalf("format file: %+v %v %v", f, ok, err)
	}
	newer := CurrentFormat
	newer.EventSchema++
	if err := WriteFormat(dir, newer); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(testConfig(dir), []byte(testPass)); !errors.Is(err, ErrFormatNewer) {
		t.Fatalf("newer format: %v", err)
	}
	older := CurrentFormat
	older.Store--
	WriteFormat(dir, older)
	if _, err := Open(testConfig(dir), []byte(testPass)); !errors.Is(err, ErrFormatOlder) {
		t.Fatalf("older format: %v", err)
	}
	if _, err := Migrate(dir, []byte(testPass)); err == nil {
		t.Fatal("migration without a known step succeeded")
	}
	WriteFormat(dir, CurrentFormat)
	if steps, err := Migrate(dir, []byte(testPass)); err != nil || len(steps) != 0 {
		t.Fatalf("current migrate: %v %v", steps, err)
	}
}

func TestRateLimitsPerIPAndPerAccount(t *testing.T) {
	a := newTestApp(t, testConfig(t.TempDir()))
	if err := a.Accounts.RegisterTrusted("victim", "calm orchard beneath stars"); err != nil {
		t.Fatal(err)
	}
	a.AdminAccount(cl, "admin", "approve", "victim")
	// 계정당 제한: 서로 다른 IP 에서 같은 계정을 노려도 순간 6회를 넘으면 막힌다(분산 대입 방어).
	limited := false
	for i := range 20 {
		c := Client{IP: "198.51.100." + strconv.Itoa(i+1)}
		if _, err := a.BackupLogin(c, "victim", "wrong password guess here"); err == ErrRateLimited {
			limited = true
			if i < 6 {
				t.Fatalf("limited too early at attempt %d", i+1)
			}
			break
		}
	}
	if !limited {
		t.Fatal("per-account limit not enforced across IPs")
	}
	// IP 당 제한: 한 IP 에서 여러 계정을 노려도 막힌다.
	limited = false
	for i := range 40 {
		if _, err := a.BackupLogin(Client{IP: "203.0.113.9"}, "user"+strconv.Itoa(i), "wrong password guess here"); err == ErrRateLimited {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("per-IP limit not enforced")
	}
}

func TestAuditRecordsSecurityEvents(t *testing.T) {
	a := newTestApp(t, testConfig(t.TempDir()))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.Accounts.RegisterTrusted("carol", "calm orchard beneath stars"))
	must(a.AdminAccount(cl, "admin", "approve", "carol"))
	a.BackupLogin(cl, "carol", "wrong password guess here")
	must(a.CreateDoc(cl, "admin", "감사:문서", doc.TypeWorkspace, "", doc.Meta{}))
	must(a.PutFile(cl, "admin", "감사:문서", "f.txt", doc.TagLatest, "text/plain", []byte("x")))
	a.GetFile(cl, "admin", "감사:문서", "f.txt", doc.TagLatest)
	a.ViewDoc(cl, "carol", "감사:문서", 0, "") // 권한 없음 → denied 기록
	must(a.SetRule(cl, "admin", acl.Object{Doc: "감사:문서"}, acl.UserSubject("carol"), acl.Bits{Allow: acl.Read}))
	must(a.PurgeDoc(cl, "admin", "감사:문서"))

	entries, err := a.AuditQuery(cl, "admin", 1, 500, nil)
	must(err)
	seen := map[string]string{}
	for _, e := range entries {
		seen[e.Action+"/"+e.Result] = e.Net
	}
	for _, want := range []string{"account.approve/ok", "login.backup/failed", "doc.create/ok", "file.put/ok", "file.get/ok",
		"doc.read/denied", "acl.rule/ok", "doc.purge/ok", "audit.read/ok"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("missing audit record %s (have %v)", want, seen)
		}
	}
	if net := seen["login.backup/failed"]; net != "192.0.2.0/24" {
		t.Errorf("IP not pseudonymized: %q", net)
	}
	if _, err := a.AuditQuery(cl, "carol", 1, 10, nil); err != ErrDenied {
		t.Fatal("non-admin read the audit log")
	}
	if m := a.Metrics(); !strings.Contains(m, "manaboard_login_failures_total 1") || !strings.Contains(m, "manaboard_denied_total") {
		t.Fatalf("metrics:\n%s", m)
	}
}

func TestQuotas(t *testing.T) {
	cfg := testConfig(t.TempDir())
	cfg.QuotaDocs, cfg.QuotaFileBytes = 1, 10
	a := newTestApp(t, cfg)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.Accounts.RegisterTrusted("dan", "calm orchard beneath stars"))
	must(a.AdminAccount(cl, "admin", "approve", "dan"))
	must(a.Policy.SetRule("admin", CreateObject, acl.UserSubject("dan"), acl.Bits{Allow: acl.Write}))
	must(a.CreateDoc(cl, "dan", "댄:작업", doc.TypeWorkspace, "", doc.Meta{}))
	if err := a.CreateDoc(cl, "dan", "댄:둘째", doc.TypeReference, "", doc.Meta{}); err != ErrQuota {
		t.Fatalf("doc quota: %v", err)
	}
	must(a.PutFile(cl, "dan", "댄:작업", "a", doc.TagLatest, "", []byte("12345678")))
	if err := a.PutFile(cl, "dan", "댄:작업", "b", doc.TagLatest, "", []byte("123")); err != ErrQuota {
		t.Fatalf("file quota: %v", err)
	}
	// 관리자는 한도 없음
	must(a.CreateDoc(cl, "admin", "관리:1", doc.TypeReference, "", doc.Meta{}))
	must(a.CreateDoc(cl, "admin", "관리:2", doc.TypeReference, "", doc.Meta{}))
	if u := a.MyUsage("dan"); u.Docs != 1 || u.FileBytes != 8 {
		t.Fatalf("usage %+v", u)
	}
}

func TestSecondProcessCannotOpenSameData(t *testing.T) {
	dir := t.TempDir()
	a := newTestApp(t, testConfig(dir))
	if _, err := Open(testConfig(dir), []byte(testPass)); !errors.Is(err, fsutil.ErrLocked) {
		t.Fatalf("second open of the same data directory: %v", err)
	}
	a.Close()
	b, err := Open(testConfig(dir), []byte(testPass))
	if err != nil {
		t.Fatalf("open after close: %v", err)
	}
	b.Close()
}
