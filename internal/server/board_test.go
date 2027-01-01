package server

import (
	"errors"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"manaboard/internal/app"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/doc"
	"manaboard/internal/keyring"
)

// TestBoard 는 게시판(type 6)의 글쓰기 권한(게시판 W), 글 목록의 권한 거르기·쪽 나누기·한 쪽 글 수 선택,
// 게시판·주 분류 모아보기 화면을 확인한다.
func TestBoard(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)

	login := func(user string) *client {
		t.Helper()
		k, _ := hybridsig.Generate()
		must(t, e.a.Accounts.Register(user, "operator backup passphrase value", ""))
		must(t, e.a.Accounts.Approve(user, "system:test"))
		kid, err := e.a.Accounts.AddKey(user, k.Public(), "test")
		must(t, err)
		c := e.client()
		c.keyLogin(user, k, kid)
		return c
	}
	admin, bob, carol := login("admin"), login("bob"), login("carol")

	post := func(c *client, path string, v url.Values, status int) string {
		t.Helper()
		st, p, body := c.form(path, v)
		if st != status {
			t.Fatalf("POST %s: %d (want %d) %s", path, st, status, body[:min(len(body), 300)])
		}
		return p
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

	const board = "게시판:자유"
	bp := "/w/" + url.PathEscape(board)
	// 게시판 생성: 관리자와 system:create-board 를 직접 받은 사용자만(문서 생성 권한만으로는 안 된다)
	get(admin, "/new?type=6", 200, `value="6" checked`)
	grant("user:bob", "system:create", "w")
	if body := get(bob, "/new?type=6", 200, `value="1" checked`); strings.Contains(body, `value="6"`) {
		t.Fatal("bob offered the board type without system:create-board")
	}
	post(bob, "/new", url.Values{"id": {"게시판:밥"}, "type": {"6"}, "title": {"밥"}, "content": {"x"}}, 403)
	for _, who := range []string{"*", "doc:" + "아무 문서"} {
		if st, _, _ := admin.form("/admin/grant", url.Values{"who": {who}, "obj": {"system:create-board"}, "w": {"1"}}); st != 400 {
			t.Fatalf("board-create grant to %s: %d", who, st)
		}
	}
	grant("user:bob", "system:create-board", "w")
	get(bob, "/new?type=6", 200, `value="6" checked`)
	post(bob, "/new", url.Values{"id": {"게시판:밥"}, "type": {"6"}, "title": {"밥"}, "content": {"x"}}, 200)
	grant("user:bob", "system:create-board", "")
	post(bob, "/new", url.Values{"id": {"게시판:밥2"}, "type": {"6"}, "title": {"밥2"}, "content": {"x"}}, 403)
	if e.a.CanCreateBoardAs(app.Who{User: "admin", ReadOnly: true}) {
		t.Fatal("read-only session may create boards")
	}

	post(admin, "/new", url.Values{"id": {board}, "type": {"6"}, "title": {"자유게시판"}, "content": {"아무 이야기나 나누는 곳\n"}}, 200)
	post(admin, "/new", url.Values{"id": {"분류:묶음"}, "type": {"4"}, "title": {"묶음"}, "content": {"x\n"}}, 200)
	grant("user:bob", board, "rwx")
	grant("user:carol", board, "rx")

	// 게시판 W 가 있으면 글쓰기 화면과 글쓰기(문서 생성 권한 없이도)
	get(bob, bp, 200, "아무 이야기나", "action=write", "mb-board-size")
	get(bob, bp+"?action=write", 200, `name="title"`, `value="3"`)
	grant("user:bob", "system:create", "") // 게시판 글쓰기는 문서 생성 권한을 묻지 않는다
	if p := post(bob, bp+"?action=write", url.Values{"type": {"2"}, "title": {"첫 토론"}, "content": {"함께 이야기해요\n"}}, 200); p != "/w/"+board+"/1" {
		t.Fatalf("first post landed on %s", p)
	}
	get(bob, bp+"/1", 200, "함께 이야기해요", "게시판 목록으로", "action=post") // 포럼 글: 답장 양식
	for i := 2; i <= 25; i++ {
		if _, err := e.a.PostToBoard(app.Client{}, "bob", board, app.BoardPostRequest{Type: doc.TypeReference, Title: "글 " + strconv.Itoa(i), Content: "본문\n"}); err != nil {
			t.Fatal(err)
		}
	}
	// 제목 없는 글, 게시판에 못 올리는 형식은 거절
	post(bob, bp+"?action=write", url.Values{"type": {"1"}, "title": {"  "}, "content": {"x"}}, 400)
	post(bob, bp+"?action=write", url.Values{"type": {"4"}, "title": {"분류"}, "content": {"x"}}, 400)
	post(bob, bp+"?action=write", url.Values{"type": {"6"}, "title": {"게시판"}, "content": {"x"}}, 400)

	// 쪽 나누기: 기본 20개, 고른 값은 쿠키로 기억, 목록 밖의 값은 기본값
	body := get(bob, bp, 200, "글 25개", "1 / 2", `value="20" selected`)
	if !strings.Contains(body, "글 25<") || strings.Contains(body, ">글 5<") {
		t.Fatal("first page should start with the newest post and stop at 20")
	}
	get(bob, bp+"?n=10", 200, "1 / 3", `value="10" selected`)
	get(bob, bp, 200, "1 / 3") // 쿠키
	get(bob, bp+"?n=10&p=3", 200, "3 / 3", ">글 5<", "첫 토론")
	get(bob, bp+"?n=7", 200, "1 / 2", `value="20" selected`)
	get(bob, bp+"?n=100", 200, `value="100" selected`)
	if body := get(bob, bp+"?n=100", 200); strings.Contains(body, "mb-pager") {
		t.Fatal("single page should have no pager")
	}

	// 게시판 R 만 있는 사람: 읽을 수 있는 글만 보이고, 글쓰기는 막힌다
	grant("user:carol", board+"/1", "r")
	body = get(carol, bp, 200, "글 1개", "첫 토론")
	if strings.Contains(body, "action=write") || strings.Contains(body, ">글 2<") {
		t.Fatal("carol sees write button or unreadable posts")
	}
	get(carol, bp+"?action=write", 403)
	post(carol, bp+"?action=write", url.Values{"type": {"1"}, "title": {"몰래"}, "content": {"x"}}, 403)
	// 문서를 만들 수 있어도 주 분류 자리에 게시판을 적어 글을 올리려면 게시판 W 가 필요하다
	grant("user:carol", "system:create", "w")
	post(carol, "/new", url.Values{"id": {"캐럴의 글"}, "type": {"1"}, "title": {"캐럴"}, "main": {board}, "content": {"x"}}, 403)
	post(carol, "/new", url.Values{"id": {"캐럴의 글"}, "type": {"1"}, "title": {"캐럴"}, "content": {"x"}}, 200)
	post(carol, "/w/"+url.PathEscape("캐럴의 글")+"?action=edit", url.Values{"base": {"1"}, "title": {"캐럴"}, "main": {board}, "content": {"x"}}, 403)
	// W 가 있으면 있는 문서를 게시판으로 옮길 수 있고, 이미 게시판에 있는 글은 W 를 잃어도 고칠 수 있다
	post(bob, "/w/"+url.PathEscape(board+"/2")+"?action=edit", url.Values{"base": {"1"}, "title": {"글 2 고침"}, "main": {board}, "content": {"y"}}, 200)
	grant("user:bob", board, "rx")
	post(bob, "/w/"+url.PathEscape(board+"/2")+"?action=edit", url.Values{"base": {"2"}, "title": {"글 2 또 고침"}, "main": {board}, "content": {"z"}}, 200)
	post(bob, bp+"?action=write", url.Values{"type": {"1"}, "title": {"이제 못 씀"}, "content": {"x"}}, 403)
	get(bob, bp+"?n=10&p=3", 200, "글 2 또 고침", "(고침)")

	// 읽기 전용 주체는 게시판 W 가 있어도 글쓰기 화면을 못 연다
	if _, err := e.a.BoardWritable(app.Who{User: "admin", ReadOnly: true}, board); !errors.Is(err, app.ErrReadOnly) {
		t.Fatalf("read-only board write: %v", err)
	}
	// 게시판은 이름을 바꿀 수 없고, 게시판이 아닌 문서에는 글쓰기가 없다
	post(admin, bp+"?action=rename", url.Values{"to": {"게시판:새"}}, 400)
	get(admin, "/w/"+url.PathEscape("분류:묶음")+"?action=write", 400)

	// 모아보기: 홈 → 게시판·주 분류
	get(carol, "/", 200, `href="/boards"`, `href="/categories"`)
	body = get(carol, "/boards", 200, "자유게시판", "글 1개")
	if strings.Contains(body, "· 글쓰기 가능<") || strings.Contains(body, "/new?type=6") {
		t.Fatal("carol marked as able to post or create boards")
	}
	get(admin, "/boards", 200, "글 25개", "· 글쓰기 가능<", "/new?type=6")
	get(admin, "/categories", 200, "묶음", "소속 문서 0개", `href="/boards"`)
	get(carol, "/categories", 200, "볼 수 있는 주 분류가 없습니다") // 읽을 수 없는 주 분류는 목록에도 없다
}
