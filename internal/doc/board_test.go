package doc

import (
	"errors"
	"testing"
	"time"
)

// TestBoardMembership 은 게시판(type 6)이 type 1~3 문서만 글로 받고, 글을 최신순으로 돌려주며,
// 다음 글 번호가 휴지통·이름 바꾼·파기된 글의 번호를 다시 쓰지 않는지 확인한다.
func TestBoardMembership(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("게시판:자유", TypeBoard, "alice", "자유롭게 쓰는 곳", Meta{Title: "자유게시판"}))
	must(t, s.Create("분류:묶음", TypeCategory, "alice", "", Meta{}))

	if got := s.NextPostID("게시판:자유"); got != "게시판:자유/1" {
		t.Fatalf("first post id = %q", got)
	}
	for i, typ := range []TypeCode{TypeReference, TypeForum, TypeWorkspace} {
		id := s.NextPostID("게시판:자유")
		must(t, s.Create(id, typ, "bob", "본문", Meta{Title: "글", MainCategory: "게시판:자유"}))
		if want := "게시판:자유/" + string(rune('1'+i)); id != want {
			t.Fatalf("post id = %q, want %q", id, want)
		}
		time.Sleep(2 * time.Millisecond) // 작성 시각 순서를 분명히
	}
	for _, typ := range []TypeCode{TypeCategory, TypeBoard} {
		if err := s.Create("게시판:자유/x", typ, "bob", "", Meta{MainCategory: "게시판:자유"}); !errors.Is(err, ErrNotPostable) {
			t.Fatalf("type %d on a board: %v", typ, err)
		}
	}
	// 주 분류 자리에 게시판·주 분류 말고 다른 문서는 안 된다
	if err := s.Create("아무개", TypeReference, "bob", "", Meta{MainCategory: "게시판:자유/1"}); err == nil {
		t.Fatal("reference doc accepted as main category")
	}
	// 게시판 자체는 주 분류(type 4)에 들 수 있다
	must(t, s.Create("게시판:공지", TypeBoard, "alice", "", Meta{MainCategory: "분류:묶음"}))

	posts := s.BoardPosts("게시판:자유")
	if len(posts) != 3 || posts[0].ID != "게시판:자유/3" || posts[2].ID != "게시판:자유/1" {
		t.Fatalf("board posts = %+v", posts)
	}

	// 게시판은 이름을 바꿀 수 없다(글의 메타데이터가 옛 이름을 가리키게 되므로)
	if err := s.Rename("게시판:자유", "게시판:새이름", "alice"); !errors.Is(err, ErrWrongType) {
		t.Fatalf("board rename: %v", err)
	}

	// 휴지통의 글은 목록에서 빠지지만 번호는 그대로 차지한다
	must(t, s.TrashDoc("게시판:자유/3", "bob"))
	if n := len(s.BoardPosts("게시판:자유")); n != 2 {
		t.Fatalf("trashed post listed: %d", n)
	}
	if got := s.NextPostID("게시판:자유"); got != "게시판:자유/4" {
		t.Fatalf("next id after trash = %q", got)
	}
	// 이름을 바꾸거나 파기한 글의 번호도 다시 쓰지 않는다
	must(t, s.Rename("게시판:자유/2", "옮긴 글", "bob"))
	must(t, s.RestoreDoc("게시판:자유/3", "bob"))
	must(t, s.Purge("게시판:자유/3", "bob"))
	if got := s.NextPostID("게시판:자유"); got != "게시판:자유/4" {
		t.Fatalf("next id after rename/purge = %q", got)
	}
	// 글을 게시판 밖으로 옮기면(주 분류를 비우면) 목록에서 빠진다
	_, err := s.Revise("게시판:자유/1", "bob", 1, "본문", Meta{Title: "글"}, "")
	must(t, err)
	if posts := s.BoardPosts("게시판:자유"); len(posts) != 1 || posts[0].ID != "옮긴 글" {
		t.Fatalf("board posts after move = %+v", posts)
	}
	// 비슷한 이름의 다른 문서는 번호 계산에 끼지 않는다
	must(t, s.Create("게시판:자유/99x", TypeReference, "bob", "", Meta{}))
	must(t, s.Create("게시판:자유2/50", TypeReference, "bob", "", Meta{}))
	if got := s.NextPostID("게시판:자유"); got != "게시판:자유/4" {
		t.Fatalf("next id with look-alikes = %q", got)
	}
}
