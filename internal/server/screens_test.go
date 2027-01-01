package server

import (
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/keyring"
)

// TestNewScreens 는 비교·되돌리기·이름 바꾸기·휴지통·검색·알림·세션·언어·초대·복구 화면을 HTTP 로 훑는다.
func TestNewScreens(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)

	login := func(user, pw string) *client {
		t.Helper()
		k, _ := hybridsig.Generate()
		must(t, e.a.Accounts.Register(user, pw, ""))
		must(t, e.a.Accounts.Approve(user, "system:test"))
		kid, err := e.a.Accounts.AddKey(user, k.Public(), "test")
		must(t, err)
		c := e.client()
		c.keyLogin(user, k, kid)
		return c
	}
	admin := login("admin", "operator backup passphrase value")
	admin2 := login("second", "another operator sentence here")
	carol := login("carol", "lantern river morning chorus")
	grant := func(who, obj, perms string) {
		t.Helper()
		v := url.Values{"who": {who}, "obj": {obj}}
		for _, p := range perms {
			v.Set(string(p), "1")
		}
		if st, _, body := admin.form("/admin/grant", v); st != 200 {
			t.Fatalf("grant %s %s: %d %s", who, obj, st, body)
		}
	}
	expect := func(c *client, path string, status int, contains ...string) string {
		t.Helper()
		st, body := c.get(path)
		if st != status {
			t.Fatalf("GET %s: %d", path, st)
		}
		for _, s := range contains {
			if !strings.Contains(body, s) {
				t.Fatalf("GET %s: missing %q", path, s)
			}
		}
		return body
	}
	post := func(c *client, path string, v url.Values, status int) (string, string) {
		t.Helper()
		st, p, body := c.form(path, v)
		if st != status {
			t.Fatalf("POST %s: %d %s", path, st, body[:min(len(body), 400)])
		}
		return p, body
	}
	doc := "/w/" + url.PathEscape("화면:원본")

	post(admin, "/new", url.Values{"id": {"화면:원본"}, "type": {"1"}, "title": {"원본"}, "content": {"# 하나\n\n첫 판 반딧불\n"}}, 200)
	src, rev, _ := e.a.Docs.Content("화면:원본", 0)
	post(admin, doc+"?action=edit", url.Values{"base": {itoa(rev.Rev)}, "content": {strings.Replace(src, "첫 판", "둘째 판", 1)}, "title": {"원본"}}, 200)

	// 주시 → 알림
	grant("user:second", "화면:원본", "rx")
	post(admin2, doc+"?action=watch", nil, 200)
	src, rev, _ = e.a.Docs.Content("화면:원본", 0)
	post(admin, doc+"?action=edit", url.Values{"base": {itoa(rev.Rev)}, "content": {src + "\n셋째 판\n"}, "title": {"원본"}}, 200)
	expect(admin2, "/", 200, `class="mb-count"`)
	expect(admin2, "/inbox", 200, "화면:원본 문서가 고쳐졌습니다")

	// 비교·역사·되돌리기
	expect(admin, doc+"?action=diff&from=1&to=2", 200, `class="mb-diff"`, "둘째 판")
	expect(admin, doc+"?action=history", 200, "이 판으로 되돌리기", "이전 판과 비교")
	post(admin, doc+"?action=revert", url.Values{"rev": {"1"}}, 200)
	if s, _, _ := e.a.Docs.Content("화면:원본", 0); !strings.Contains(s, "첫 판") {
		t.Fatal("revert did not restore content")
	}

	// 검색·쪽
	expect(admin, "/search?q="+url.QueryEscape("반딧불"), 200, "<mark>반딧불</mark>")
	expect(admin, "/?p=2", 200, "manaboard")

	// 이름 바꾸기 → 옛 이름은 넘겨준다
	p, _ := post(admin, doc+"?action=rename", url.Values{"to": {"화면:새이름"}}, 200)
	if p != "/w/"+url.PathEscape("화면:새이름") && p != "/w/화면:새이름" {
		t.Fatalf("rename landed on %s", p)
	}
	expect(admin, doc, 200, "넘어왔습니다")

	// 휴지통 → 관리 화면 → 되살리기
	newDoc := "/w/" + url.PathEscape("화면:새이름")
	post(admin, newDoc+"?action=trash", nil, 200)
	expect(admin, newDoc, 200, "휴지통에 있습니다")
	expect(admin, "/w/system:acl", 200, "휴지통", "화면:새이름")
	expect(admin2, newDoc, 404)
	post(admin, newDoc+"?action=restore", nil, 200)
	expect(admin2, newDoc, 200, "원본")

	// 세션 목록·다른 기기 로그아웃
	expect(admin, "/me", 200, "로그인한 기기", "(지금 이 기기)")

	// 언어
	post(admin, "/lang", url.Values{"lang": {"en"}, "back": {"/me"}}, 200)
	expect(admin, "/me", 200, `lang="en"`, "My page", "Signed-in devices")
	post(admin, "/lang", url.Values{"lang": {"ko"}, "back": {"//evil.example"}}, 200)
	expect(admin, "/me", 200, `lang="ko"`, "마이페이지")

	// 초대 코드
	_, inv := post(admin, "/admin/invite", nil, 200)
	if !regexp.MustCompile(`[A-Z2-7]{4}(-[A-Z2-7]{4}){7}`).MatchString(inv) {
		t.Fatal("invite code not shown")
	}

	// 복구: 요청한 관리자는 승인할 수 없고, 다른 관리자가 승인해야 코드가 나온다
	grant("user:second", "system:acl", "rw") // 단락 권한은 문서 권한을 넘을 수 없으므로 문서에도 w
	grant("user:second", "system:acl#users", "rw")
	grant("user:second", "user:carol", "rw")
	post(admin, "/admin/recovery", url.Values{"id": {"carol"}, "op": {"request"}}, 200)
	post(admin, "/admin/recovery", url.Values{"id": {"carol"}, "op": {"approve"}}, 400)
	_, page := post(admin2, "/admin/recovery", url.Values{"id": {"carol"}, "op": {"approve"}}, 200)
	code := regexp.MustCompile(`[A-Z2-7]{4}(-[A-Z2-7]{4}){7}`).FindString(page)
	if code == "" {
		t.Fatal("recovery code not shown")
	}
	anon := e.client()
	p, _ = post(anon, "/recover/code", url.Values{"user": {"carol"}, "code": {code}, "password": {"velvet harbor sunrise melody"}, "password2": {"velvet harbor sunrise melody"}}, 200)
	if p != "/me" {
		t.Fatalf("recovery landed on %s", p)
	}
	if st, _ := carol.get("/"); st == 200 {
		if _, b := carol.get("/"); strings.Contains(b, "최근 바뀐 문서") {
			t.Fatal("old session survived recovery")
		}
	}
	if info, _ := e.a.Accounts.Get("carol"); len(info.Keys) != 0 {
		t.Fatal("keys survived recovery")
	}

	// 모니터링
	rec := httptest.NewRecorder()
	NewMetricsServer("127.0.0.1:0", e.a).Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "manaboard_store_seq") || !strings.Contains(rec.Body.String(), `manaboard_accounts{status="active"} 3`) {
		t.Fatalf("metrics:\n%s", rec.Body.String())
	}
}
