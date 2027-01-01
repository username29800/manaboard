package server

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"manaboard/internal/app"
	"manaboard/internal/doc"
)

// TestBoardPin 은 게시판 글 고정: 게시판 생성 권한과 게시판 W 가 모두 있어야 하고, 고정 글은 모든 쪽의 맨 위에
// 보이며, 열람자가 읽을 수 없는 고정 글은 숨고, 문서 고치기로는 고정 목록이 바뀌지 않음을 확인한다.
func TestBoardPin(t *testing.T) {
	h := newHarness(t)
	bob, carol, dave := h.login("bob"), h.login("carol"), h.login("dave")
	const board = "게시판:질문"
	bp := "/w/" + url.PathEscape(board)
	h.post(h.admin, "/new", url.Values{"id": {board}, "type": {"6"}, "title": {"질문"}, "content": {"묻고 답하기\n"}}, 200)
	h.grant("user:bob", board, "rwx")
	h.grant("user:carol", board, "r")
	for i := 1; i <= 15; i++ {
		if _, err := h.e.a.PostToBoard(app.Client{}, "bob", board, app.BoardPostRequest{Type: doc.TypeReference, Title: "질문 " + strconv.Itoa(i), Content: "본문\n"}); err != nil {
			t.Fatal(err)
		}
		if i != 1 { // carol 은 1번 글을 읽을 수 없다
			h.grant("user:carol", board+"/"+strconv.Itoa(i), "r")
		}
	}
	pin := func(c *client, post string, on bool, status int) {
		t.Helper()
		v := url.Values{"post": {post}, "pin": {"0"}}
		if on {
			v.Set("pin", "1")
		}
		h.post(c, bp+"?action=pin", v, status)
	}

	// 게시판 W 만으로는 고정할 수 없다(게시판 생성 권한 필요)
	if body := h.get(bob, bp, 200); strings.Contains(body, "action=pin") {
		t.Fatal("bob offered pinning without board-create permission")
	}
	pin(bob, board+"/1", true, 403)
	// 게시판 생성 권한이 있어도 그 게시판의 W 가 없으면 안 된다
	h.grant("user:dave", "system:create", "w")
	h.grant("user:dave", "system:create-board", "w")
	h.grant("user:dave", board, "r")
	pin(dave, board+"/1", true, 403)

	h.grant("user:bob", "system:create", "w")
	h.grant("user:bob", "system:create-board", "w")
	h.get(bob, bp, 200, "action=pin")
	pin(bob, board+"/1", true, 200)
	pin(bob, board+"/2", true, 200)
	pin(bob, board+"/2", true, 200) // 이미 고정: 그대로

	// 고정 글은 모든 쪽 맨 위에(최근 고정이 앞), 일반 목록에서는 빠진다. 글 수는 그대로.
	for _, page := range []string{"1", "2"} {
		body := h.get(bob, bp+"?n=10&p="+page, 200, "글 15개", "mb-pinned")
		i2, i1 := strings.Index(body, ">질문 2<"), strings.Index(body, ">질문 1<")
		if i2 < 0 || i1 < 0 || i2 > i1 || strings.Index(body, "mb-pinned") > i2 {
			t.Fatalf("page %s: pinned posts not on top in pin order", page)
		}
		if strings.Count(body, ">질문 1<") != 1 {
			t.Fatalf("page %s: pinned post listed twice", page)
		}
	}
	h.get(bob, bp+"?n=10&p=2", 200, "2 / 2") // 고정하지 않은 13개만 쪽을 나눈다

	// 읽을 수 없는 고정 글은 보이지 않고, R 만 있는 사람에게는 고정 단추가 없다
	body := h.get(carol, bp, 200, ">질문 2<", "글 14개")
	if strings.Contains(body, ">질문 1<") || strings.Contains(body, "action=pin") {
		t.Fatal("carol sees an unreadable pinned post or pin buttons")
	}
	pin(carol, board+"/3", true, 403)

	// 게시판에 없는 문서는 고정할 수 없고, 한 게시판에 10개까지
	h.post(h.admin, "/new", url.Values{"id": {"바깥 문서"}, "type": {"1"}, "title": {"바깥"}, "content": {"x\n"}}, 200)
	h.grant("user:bob", "바깥 문서", "r")
	pin(bob, "바깥 문서", true, 400)
	for i := 3; i <= 10; i++ {
		pin(bob, board+"/"+strconv.Itoa(i), true, 200)
	}
	pin(bob, board+"/11", true, 400)

	// 문서 고치기로는 고정 목록이 바뀌지 않는다
	info, _ := h.e.a.Docs.Get(board)
	h.post(bob, bp+"?action=edit", url.Values{"base": {strconv.Itoa(info.Rev)}, "title": {"질문"}, "content": {"새 안내\n"}}, 200)
	if info, _ = h.e.a.Docs.Get(board); len(info.Meta.Pinned) != 10 || info.Meta.Pinned[0] != board+"/10" {
		t.Fatalf("edit changed pins: %v", info.Meta.Pinned)
	}

	// 해제, 그리고 휴지통에 들어간 글은 고정 자리에서 빠진다
	pin(bob, board+"/1", false, 200)
	if n := strings.Count(h.get(bob, bp+"?n=100", 200), `<tr class="mb-pinned">`); n != 9 {
		t.Fatalf("pinned rows after unpin: %d", n)
	}
	h.post(bob, "/w/"+url.PathEscape(board+"/10")+"?action=trash", nil, 200)
	if n := strings.Count(h.get(bob, bp+"?n=100", 200), `<tr class="mb-pinned">`); n != 8 {
		t.Fatalf("pinned rows after trash: %d", n)
	}
	// 읽기 전용 주체는 고정할 수 없다
	if h.e.a.CanPinAs(app.Who{User: "admin", ReadOnly: true}, board) {
		t.Fatal("read-only session may pin")
	}
}
