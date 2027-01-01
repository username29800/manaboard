package server

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/app"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/doc"
	"manaboard/internal/keyring"
)

// harness 는 여러 사용자로 로그인해 화면을 주고받는 시험 도우미.
type harness struct {
	t     *testing.T
	e     *env
	admin *client
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	h := &harness{t: t, e: startEnv(t, dir)}
	h.admin = h.login("admin")
	return h
}

func (h *harness) login(user string) *client {
	h.t.Helper()
	k, _ := hybridsig.Generate()
	must(h.t, h.e.a.Accounts.Register(user, "operator backup passphrase value", ""))
	must(h.t, h.e.a.Accounts.Approve(user, "system:test"))
	kid, err := h.e.a.Accounts.AddKey(user, k.Public(), "test")
	must(h.t, err)
	c := h.e.client()
	c.keyLogin(user, k, kid)
	return c
}

func (h *harness) post(c *client, path string, v url.Values, status int) string {
	h.t.Helper()
	st, p, body := c.form(path, v)
	if st != status {
		h.t.Fatalf("POST %s: %d (want %d) %s", path, st, status, body[:min(len(body), 300)])
	}
	return p
}

func (h *harness) get(c *client, path string, status int, contains ...string) string {
	h.t.Helper()
	st, body := c.get(path)
	if st != status {
		h.t.Fatalf("GET %s: %d (want %d)", path, st, status)
	}
	for _, s := range contains {
		if !strings.Contains(body, s) {
			h.t.Fatalf("GET %s: missing %q", path, s)
		}
	}
	return body
}

func (h *harness) grant(who, obj, perms string) {
	h.t.Helper()
	v := url.Values{"who": {who}, "obj": {obj}}
	for _, p := range perms {
		v.Set(string(p), "1")
	}
	h.post(h.admin, "/admin/grant", v, 200)
}

// TestIntro 는 게시판·메인 페이지의 소개 문서: 정할 수 있는 사람(게시판 W, 메인은 관리자), 새 문서로 분리,
// 열람자 권한에 따른 표시, 문서 고치기로는 바뀌지 않음을 확인한다.
func TestIntro(t *testing.T) {
	h := newHarness(t)
	bob, carol := h.login("bob"), h.login("carol")
	const board, intro = "게시판:공지", "게시판:공지/소개"
	bp := "/w/" + url.PathEscape(board)

	h.post(h.admin, "/new", url.Values{"id": {board}, "type": {"6"}, "title": {"공지"}, "content": {"옛 소개 본문입니다\n"}}, 200)
	h.grant("user:bob", board, "rwx")
	h.grant("user:bob", "system:create", "w")
	h.grant("user:carol", board, "r")

	// 게시판 W 가 있으면 소개를 정하는 양식이 보이고 새 문서 이름을 제안한다. R 만 있으면 아무것도 없다.
	h.get(bob, bp, 200, "action=intro", `value="`+intro+`"`)
	if body := h.get(carol, bp, 200); strings.Contains(body, "action=intro") || strings.Contains(body, "mb-intro") {
		t.Fatal("carol sees intro controls")
	}
	h.post(carol, bp+"?action=intro", url.Values{"intro": {intro}}, 403)

	// 없는 이름이면 새 위키 문서로 만들고 게시판 본문을 옮긴다
	h.post(bob, bp+"?action=intro", url.Values{"intro": {intro}}, 200)
	info, ok := h.e.a.Docs.Get(intro)
	if !ok || info.Type != doc.TypeReference {
		t.Fatalf("intro doc: %v %v", ok, info.Type)
	}
	if src, _, _ := h.e.a.Docs.Content(intro, 0); !strings.Contains(src, "옛 소개 본문입니다") {
		t.Fatalf("intro doc did not receive the board body: %q", src)
	}
	if src, _, _ := h.e.a.Docs.Content(board, 0); strings.TrimSpace(src) != "" {
		t.Fatalf("board body not moved: %q", src)
	}
	h.get(bob, bp, 200, "mb-intro", "옛 소개 본문입니다", "action=edit")

	// 열람자가 소개 문서를 읽을 수 없으면 보이지 않는다(게시판 권한이 넓혀 주지 않는다)
	if body := h.get(carol, bp, 200); strings.Contains(body, "옛 소개 본문입니다") {
		t.Fatal("carol sees an intro she cannot read")
	}
	h.grant("user:carol", intro, "r")
	if body := h.get(carol, bp, 200, "옛 소개 본문입니다"); strings.Contains(body, "?action=edit") {
		t.Fatal("carol offered to edit the intro")
	}

	// 문서 고치기·되돌리기로는 소개 연결이 바뀌지 않는다
	h.post(bob, bp+"?action=edit", url.Values{"base": {"2"}, "title": {"공지"}, "content": {"게시판 본문\n"}}, 200)
	if i, _ := h.e.a.Docs.Get(board); i.Meta.Intro != intro {
		t.Fatalf("edit dropped the intro link: %q", i.Meta.Intro)
	}

	// 소개로 쓸 수 없는 문서: 게시판 자신, 위키 문서가 아닌 것, 읽을 수 없는 것
	h.post(h.admin, "/new", url.Values{"id": {"토론"}, "type": {"2"}, "title": {"토론"}, "content": {"x\n"}}, 200)
	h.post(h.admin, "/new", url.Values{"id": {"비밀"}, "type": {"1"}, "title": {"비밀"}, "content": {"비밀 내용\n"}}, 200)
	h.grant("user:bob", "토론", "r")
	for _, id := range []string{board, "토론", "비밀"} {
		h.post(bob, bp+"?action=intro", url.Values{"intro": {id}}, map[string]int{board: 400, "토론": 400, "비밀": 400}[id])
	}
	// 연결 끊기
	h.post(bob, bp+"?action=intro", url.Values{"intro": {""}}, 200)
	if body := h.get(carol, bp, 200); strings.Contains(body, "옛 소개 본문입니다") {
		t.Fatal("unlinked intro still shown")
	}

	// 메인 페이지: 관리자만 정한다
	home := "/w/" + url.PathEscape(app.HomeIntroHost) + "?action=intro"
	h.get(h.admin, "/", 200, "action=intro")
	if body := h.get(bob, "/", 200); strings.Contains(body, "action=intro") {
		t.Fatal("bob offered to set the home intro")
	}
	h.post(bob, home, url.Values{"intro": {"비밀"}}, 403)
	if p := h.post(h.admin, home, url.Values{"intro": {"메인 페이지 소개"}}, 200); p != "/" {
		t.Fatalf("home intro redirect: %s", p)
	}
	h.post(h.admin, "/w/"+url.PathEscape("메인 페이지 소개")+"?action=edit", url.Values{"base": {"1"}, "title": {"메인"}, "content": {"# 어서 오세요\n\n마나보드입니다\n"}}, 200)
	h.get(h.admin, "/", 200, "마나보드입니다")
	if body := h.get(bob, "/", 200); strings.Contains(body, "마나보드입니다") {
		t.Fatal("bob sees the home intro without read permission")
	}
	h.grant("user:bob", "메인 페이지 소개", "r")
	h.get(bob, "/", 200, "마나보드입니다")
	// ACL 시스템 문서의 본문은 그대로다
	if src, _, _ := h.e.a.Docs.Content(app.HomeIntroHost, 0); !strings.Contains(src, "{#grants}") {
		t.Fatal("setting the home intro changed the ACL document body")
	}
}
