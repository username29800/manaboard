package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/checkpoint"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/keyring"
	"manaboard/web"
)

const pass = "integration test keyring passphrase"

type env struct {
	once sync.Once
	t    *testing.T
	dir  string
	a    *app.App
	srv  *httptest.Server
	base string
}

func startEnv(t *testing.T, dir string) *env {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.TLS = TLSConfig(true)
	srv.StartTLS()
	a, err := app.Open(app.Config{DataDir: dir, Origin: srv.URL, Admins: []string{"admin"},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, []byte(pass))
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	static := fstest.MapFS{"app.css": {Data: []byte("x")}, "app.js": {Data: []byte("x")}, "editor.js": {Data: []byte("x")}, "sub/x.txt": {Data: []byte("x")}}
	s, err := New(a, Config{Static: static, Templates: web.Templates(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = s.Handler()
	e := &env{t: t, dir: dir, a: a, srv: srv, base: srv.URL}
	t.Cleanup(e.stop)
	return e
}

func (e *env) stop() { e.once.Do(func() { e.srv.Close(); e.a.Close() }) }

type client struct {
	e *env
	c *http.Client
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	c := *e.srv.Client() // Client() 는 공유 인스턴스를 돌려주므로 복사해 사용자별 쿠키 저장소를 둔다
	c.Jar = jar
	return &client{e, &c}
}

func (c *client) do(method, path string, body io.Reader, ctype string) *http.Response {
	c.e.t.Helper()
	req, _ := http.NewRequest(method, c.e.base+path, body)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return resp
}

func (c *client) get(path string) (int, string) {
	resp := c.do("GET", path, nil, "")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func (c *client) form(path string, v url.Values) (int, string, string) {
	resp := c.do("POST", path, strings.NewReader(v.Encode()), "application/x-www-form-urlencoded")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.Request.URL.Path, string(b)
}

func (c *client) json(path string, in, out any) int {
	b, _ := json.Marshal(in)
	resp := c.do("POST", path, bytes.NewReader(b), "application/json")
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (c *client) keyLogin(user string, k *hybridsig.PrivateKey, kid string) {
	c.e.t.Helper()
	var ch struct{ ID, Message string }
	if st := c.json("/api/auth/challenge", map[string]string{"User": user, "KeyID": kid}, &ch); st != 200 {
		c.e.t.Fatalf("challenge: %d", st)
	}
	msg, _ := base64.StdEncoding.DecodeString(ch.Message)
	sig, _ := k.Sign(auth.SignPurpose, msg)
	if st := c.json("/api/auth/verify", map[string]string{"ID": ch.ID, "Signature": base64.StdEncoding.EncodeToString(sig)}, nil); st != 200 {
		c.e.t.Fatalf("verify: %d", st)
	}
}

func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	kr.Close()
	e := startEnv(t, dir)

	// 관리자 계정 준비 (실제 운영에서는 dev-bootstrap 대신 가입 → 다른 관리자 승인)
	adminKey, _ := hybridsig.Generate()
	must(t, e.a.Accounts.Register("admin", "operator backup passphrase value", ""))
	must(t, e.a.Accounts.Approve("admin", "system:test"))
	adminKID, err := e.a.Accounts.AddKey("admin", adminKey.Public(), "test")
	must(t, err)
	admin := e.client()

	// 로그인 전에는 서비스 접근 불가
	if st, body := admin.get("/"); st != 200 || !strings.Contains(body, "키 파일 로그인") {
		t.Fatalf("anonymous home must redirect to login: %d", st)
	}
	admin.keyLogin("admin", adminKey, adminKID)
	if st, body := admin.get("/"); st != 200 || !strings.Contains(body, "최근 바뀐 문서") {
		t.Fatalf("home after login: %d", st)
	}

	// 문서 만들기
	mk := func(id, typ, content string) {
		t.Helper()
		st, path, body := admin.form("/new", url.Values{"id": {id}, "type": {typ}, "title": {id}, "content": {content}, "toc": {"1"}})
		if st != 200 || !strings.HasPrefix(path, "/w/") {
			t.Fatalf("create %s: %d %s %s", id, st, path, body)
		}
	}
	mk("공개", "1", "# 소개 {#intro}\n누구나\n\n# 비밀 {#secret}\n기밀 내용\n\n[[숨은문서]] 참고")
	mk("숨은문서", "1", "x")
	mk("질문", "2", "질문 헤드")
	if st, body := admin.get("/w/" + url.PathEscape("공개")); st != 200 || !strings.Contains(body, "기밀 내용") || !strings.Contains(body, `class="mb-toc"`) {
		t.Fatalf("admin view: %d", st)
	}

	// 가입 신청 → 승인 → 백업 비밀번호 로그인 → 키 등록 → 키 로그인
	bob := e.client()
	if st, _, _ := bob.form("/signup", url.Values{"user": {"bob"}, "password": {"rivers and quiet hills at dawn"}, "password2": {"rivers and quiet hills at dawn"}}); st != 200 {
		t.Fatalf("signup: %d", st)
	}
	if _, path, _ := bob.form("/recover", url.Values{"user": {"bob"}, "password": {"rivers and quiet hills at dawn"}}); path == "/me" {
		t.Fatal("pending account could log in")
	}
	if _, body := admin.get("/w/system:acl"); !strings.Contains(body, "<strong>bob</strong>") {
		t.Fatalf("pending signup not listed for admin: %s", body[max(0, len(body)-1500):])
	}
	if st, _, _ := admin.form("/admin/account", url.Values{"id": {"bob"}, "op": {"approve"}}); st != 200 {
		t.Fatalf("approve: %d", st)
	}
	if _, path, _ := bob.form("/recover", url.Values{"user": {"bob"}, "password": {"rivers and quiet hills at dawn"}}); path != "/me" {
		t.Fatalf("backup login should land on /me, got %s", path)
	}
	if _, body := bob.get("/"); !strings.Contains(body, "마이페이지") {
		t.Fatal("enrollment session must be confined to the account page")
	}
	bobKey, _ := hybridsig.Generate()
	var kr2 struct{ Kid string }
	if st := bob.json("/api/me/keys", map[string]string{"PublicKey": base64.StdEncoding.EncodeToString(bobKey.Public().Bytes()), "Label": "laptop"}, &kr2); st != 200 {
		t.Fatalf("add key: %d", st)
	}
	bob.keyLogin("bob", bobKey, kr2.Kid)

	// 권한: 기본은 거부
	if st, _ := bob.get("/w/" + url.PathEscape("공개")); st != 403 {
		t.Fatalf("bob read without grant: %d", st)
	}
	if st, _ := bob.get("/w/system:acl"); st != 403 {
		t.Fatalf("bob opened ACL document: %d", st)
	}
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
	grant("user:bob", "공개", "rx")
	grant("user:bob", "공개#secret", "x") // 단락: 읽기 없음 → 숨김
	st, body := bob.get("/w/" + url.PathEscape("공개"))
	if st != 200 || !strings.Contains(body, "누구나") {
		t.Fatalf("bob read with grant: %d", st)
	}
	if strings.Contains(body, "기밀 내용") || !strings.Contains(body, "이 단락을 볼 권한이 없습니다") {
		t.Fatal("hidden section leaked to bob")
	}
	if strings.Contains(body, `href="/w/`+url.PathEscape("숨은문서")+`"`) {
		t.Fatal("reference without X permission rendered as a link")
	}
	// 단락 쓰기 권한 없이 숨은 단락을 바꾸려는 편집은 거부
	grant("user:bob", "공개", "rwx")
	src, rev, _ := e.a.Docs.Content("공개", 0)
	tampered := strings.Replace(src, "기밀 내용", "변조", 1)
	if st, _, _ := bob.form("/w/"+url.PathEscape("공개")+"?action=edit", url.Values{"base": {itoa(rev.Rev)}, "content": {tampered}, "title": {"공개"}}); st != 400 {
		t.Fatalf("edit of a section without section write permission: %d", st)
	}
	// 자기 권한을 넘는 부여 불가
	grant("user:bob", "system:acl", "rw")
	if st, _, _ := bob.form("/admin/grant", url.Values{"who": {"user:carol"}, "obj": {"숨은문서"}, "r": {"1"}}); st != 403 {
		t.Fatalf("bob granted a permission he does not hold: %d", st)
	}

	// 포럼
	grant("user:bob", "질문", "rwx")
	if st, path, _ := bob.form("/w/"+url.PathEscape("질문")+"?action=post", url.Values{"kind": {"normal"}, "content": {"첫 답 <<#0>>"}}); st != 200 || !strings.HasPrefix(path, "/w/") {
		t.Fatalf("post: %d", st)
	}
	if _, body := bob.get("/w/" + url.PathEscape("질문")); !strings.Contains(body, "&lt;&lt;#1&gt;&gt;") || !strings.Contains(body, `href="#head"`) {
		t.Fatal("forum article or bare index link missing")
	}

	// 보안 헤더, 디렉터리 목록, 투명성
	resp := admin.do("GET", "/", nil, "")
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "require-trusted-types-for") || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("security headers missing")
	}
	resp.Body.Close()
	if st, _ := admin.get("/static/sub/"); st != 404 {
		t.Fatalf("directory listing exposed: %d", st)
	}
	var tr struct {
		Checkpoint checkpoint.Signed
		PublicKey  string
	}
	r2 := admin.do("GET", "/api/transparency", nil, "")
	json.NewDecoder(r2.Body).Decode(&tr)
	r2.Body.Close()
	pubRaw, _ := base64.StdEncoding.DecodeString(tr.PublicKey)
	pub, err := hybridsig.ParsePublicKey(pubRaw)
	if err != nil || tr.Checkpoint.Verify(pub) != nil || tr.Checkpoint.Body.Seq == 0 {
		t.Fatalf("transparency checkpoint invalid: %v", err)
	}

	// 교차 출처 POST 차단
	req, _ := http.NewRequest("POST", e.base+"/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, _ = admin.c.Do(req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST: %d", resp.StatusCode)
	}

	// 재시작: 모든 상태가 저장소에서 복원되고 체크포인트 검증을 통과해야 한다
	e.stop()
	e = startEnv(t, dir)
	defer e.stop()
	if !e.a.Policy.Effective(acl.User("bob"), acl.Object{Doc: "공개"}).Has(acl.Read) {
		t.Fatal("grant lost after restart")
	}
	if threads, _ := e.a.Docs.Thread("질문", ""); len(threads) != 1 {
		t.Fatal("forum article lost after restart")
	}
	bob = e.client()
	bob.keyLogin("bob", bobKey, kr2.Kid)
	if st, _ := bob.get("/w/" + url.PathEscape("공개")); st != 200 {
		t.Fatalf("bob after restart: %d", st)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
