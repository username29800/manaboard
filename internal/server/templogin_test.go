package server

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/keyring"
)

// TestTempLogin 은 백업 비밀번호 세션에서 시작한 읽기 전용 임시 로그인이
// 읽기만 허용하고(실제로는 쓰기 권한이 있어도), 읽을 수 없는 객체와 휴지통 문서는 숨기는지 확인한다.
func TestTempLogin(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)

	k, _ := hybridsig.Generate()
	must(t, e.a.Accounts.Register("admin", "operator backup passphrase value", ""))
	must(t, e.a.Accounts.Approve("admin", "system:test"))
	kid, err := e.a.Accounts.AddKey("admin", k.Public(), "test")
	must(t, err)
	admin := e.client()
	admin.keyLogin("admin", k, kid)

	const davePW = "copper meadow lantern evening"
	must(t, e.a.Accounts.Register("dave", davePW, ""))
	must(t, e.a.Accounts.Approve("dave", "system:test"))

	post := func(c *client, path string, v url.Values, status int) (string, string) {
		t.Helper()
		st, p, body := c.form(path, v)
		if st != status {
			t.Fatalf("POST %s: %d (want %d) %s", path, st, status, body[:min(len(body), 300)])
		}
		return p, body
	}
	get := func(c *client, path string, status int, contains ...string) string {
		t.Helper()
		st, body := c.get(path)
		if st != status {
			t.Fatalf("GET %s: %d (want %d)", path, st, status)
		}
		for _, s := range contains {
			if !strings.Contains(body, s) {
				t.Fatalf("GET %s: missing %q", path, s)
			}
		}
		return body
	}
	grant := func(who, obj, perms string) {
		t.Helper()
		v := url.Values{"who": {who}, "obj": {obj}}
		for _, p := range perms {
			v.Set(string(p), "1")
		}
		post(admin, "/admin/grant", v, 200)
	}

	open, secret, trash := "/w/"+url.PathEscape("읽기:공개"), "/w/"+url.PathEscape("읽기:비밀"), "/w/"+url.PathEscape("읽기:버림")
	post(admin, "/new", url.Values{"id": {"읽기:공개"}, "type": {"2"}, "title": {"공개"}, "content": {"모두 볼 수 있는 물푸레\n"}}, 200)
	post(admin, "/new", url.Values{"id": {"읽기:비밀"}, "type": {"1"}, "title": {"비밀"}, "content": {"보이면 안 되는 자작나무\n"}}, 200)
	post(admin, "/new", url.Values{"id": {"읽기:버림"}, "type": {"1"}, "title": {"버림"}, "content": {"휴지통의 느티나무\n"}}, 200)
	grant("user:dave", "읽기:공개", "rwx") // 원래는 쓰기 권한까지 있다
	grant("user:dave", "읽기:버림", "rwx")
	grant("user:dave", "system:create", "w")
	post(admin, trash+"?action=trash", nil, 200)
	// 휴지통 문서라도 주체에 따라 갈린다: 쓰기 권한이 있는 키 파일 세션은 볼 수 있다는 것이 전제
	if !e.a.Permits(app.Who{User: "dave"}, acl.Object{Doc: "읽기:버림"}, acl.Write) {
		t.Fatal("setup: dave should have write on the trashed doc")
	}

	// 백업 비밀번호 로그인 → 마이페이지에 임시 로그인 버튼
	d := e.client()
	if p, _ := post(d, "/recover", url.Values{"user": {"dave"}, "password": {davePW}}, 200); p != "/me" {
		t.Fatalf("backup login landed on %s", p)
	}
	get(d, "/me", 200, `action="/me/temp-login"`)
	get(d, open, 200) // 백업 비밀번호 세션 그대로는 문서를 못 본다(마이페이지로 돌려보냄)
	if st, p, _ := d.form("/me/temp-login", nil); st != 200 || p != "/" {
		t.Fatalf("temp login: %d %s", st, p)
	}
	get(d, "/", 200, "읽기 전용 임시 로그인", "mb-ro")

	// 읽기: 권한이 있는 문서는 보이되 쓰기 단추는 없다
	body := get(d, open, 200, "물푸레")
	for _, no := range []string{"action=edit", "action=watch", "action=post", "action=trash", "action=rename"} {
		if strings.Contains(body, no) {
			t.Fatalf("read-only page offers %s", no)
		}
	}
	get(d, open+"?action=history", 200)
	get(d, "/search?all=1&q="+url.QueryEscape("물푸레"), 200, "<mark>물푸레</mark>")
	get(d, "/inbox", 200, "읽기 전용 임시 로그인을 시작했습니다")

	// 읽을 수 없는 것과 휴지통 문서는 보이지 않는다(쓰기 권한이 있어도)
	get(d, secret, 403)
	get(d, trash, 404)
	get(d, trash+"?action=history", 404)
	if st, body := d.get("/search?all=1&q=" + url.QueryEscape("자작나무")); st != 200 || strings.Contains(body, "<mark>") {
		t.Fatalf("search leaked unreadable doc: %d", st)
	}

	// 쓰기·관리·편집 화면은 모두 막힌다
	get(d, open+"?action=edit", 403)
	get(d, "/new", 403)
	post(d, open+"?action=post", url.Values{"kind": {"normal"}, "content": {"임시 세션의 글"}}, 403)
	post(d, open+"?action=watch", nil, 403)
	post(d, "/new", url.Values{"id": {"읽기:새것"}, "type": {"1"}, "content": {"x"}}, 403)
	post(d, "/inbox/read", nil, 403)
	post(d, "/admin/grant", url.Values{"who": {"user:dave"}, "obj": {"읽기:비밀"}, "r": {"1"}}, 403)
	if st := d.json("/api/preview", map[string]string{"Doc": "읽기:공개", "Content": "x"}, nil); st != 403 {
		t.Fatalf("preview: %d", st)
	}
	if e.a.Docs.Exists("읽기:새것") {
		t.Fatal("read-only session created a document")
	}

	// 마이페이지는 쓰지 않는다(처음 화면으로), 임시 세션은 키 파일 작업을 할 수 없다
	if st, p, _ := func() (int, string, string) {
		resp := d.do("GET", "/me", nil, "")
		resp.Body.Close()
		return resp.StatusCode, resp.Request.URL.Path, ""
	}(); st != 200 || p != "/" {
		t.Fatalf("/me from temp session: %d %s", st, p)
	}
	post(d, "/me/password", url.Values{"current": {davePW}, "next": {"x"}, "next2": {"x"}}, 401)

	// 끝내기 = 로그아웃
	d.form("/logout", nil)
	if st, p, _ := func() (int, string, string) {
		resp := d.do("GET", open, nil, "")
		resp.Body.Close()
		return resp.StatusCode, resp.Request.URL.Path, ""
	}(); st != 200 || p != "/login" {
		t.Fatalf("after logout: %d %s", st, p)
	}

	// 키 파일 세션과 백업 비밀번호 세션에서는 시작할 수 없고, 운영자가 끄면 거부된다
	if _, err := e.a.StartTempLogin(app.Client{}, "", auth.Session{UserID: "dave", Scope: auth.ScopeFull}); err == nil {
		t.Fatal("temp login from a full session")
	}
	e.a.Cfg.NoTempLogin = true
	if _, err := e.a.StartTempLogin(app.Client{}, "", auth.Session{UserID: "dave", Scope: auth.ScopeEnrollment}); err != app.ErrTempLoginOff {
		t.Fatalf("disabled: %v", err)
	}
	e.a.Cfg.NoTempLogin = false
}

// TestReadOnlyMask 는 읽기 전용 주체의 권한 가리기를 직접 확인한다.
func TestReadOnlyMask(t *testing.T) {
	ro := auth.Session{UserID: "x", Scope: auth.ScopeReadOnly}
	if !app.SessionMay(ro, false) || app.SessionMay(ro, true) {
		t.Fatal("read-only routing")
	}
	for _, s := range []auth.Scope{auth.ScopeEnrollment, auth.ScopePending2FA} {
		if app.SessionMay(auth.Session{Scope: s}, false) {
			t.Fatalf("scope %d may read", s)
		}
	}
	if !app.SessionMay(auth.Session{Scope: auth.ScopeFull}, true) {
		t.Fatal("full session")
	}
	if w := app.WhoOf(ro); !w.ReadOnly || w.User != "x" {
		t.Fatal("WhoOf")
	}
}

// TestPairKeyLogin 은 잠금 파일로 여는 키로 로그인하고, 잠금 파일이 키 개수에 들지 않는지 확인한다.
func TestPairKeyLogin(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)
	must(t, e.a.Accounts.Register("fay", "amber river lantern morning", ""))
	must(t, e.a.Accounts.Approve("fay", "system:test"))

	kt, ut, pub, err := keyfile.CreatePair(e.a.KR.ServerID, "fay")
	must(t, err)
	kid, err := e.a.Accounts.AddKey("fay", pub, "두 파일")
	must(t, err)
	k, _, err := keyfile.OpenPair(kt, ut)
	must(t, err)
	c := e.client()
	c.keyLogin("fay", k, kid)
	if st, body := c.get("/me"); st != 200 || !strings.Contains(body, `name="kg-method" value="file"`) {
		t.Fatalf("my page: %d", st)
	}
	if info, _ := e.a.Accounts.Get("fay"); len(info.Keys) != 1 {
		t.Fatalf("keys counted: %d", len(info.Keys))
	}
}
