package doc

import (
	"bytes"
	"strings"
	"testing"
)

func newStore(t *testing.T) *Store {
	s := NewStore(nil, t.TempDir())
	if err := s.EnsureSystemDocs("system"); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReferenceDocLifecycle(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("분류:과일", TypeCategory, "alice", "과일 분류", Meta{Title: "과일"}))
	must(t, s.Create("사과", TypeReference, "alice", "# 소개\n[[배]] 와 [[포도]]\n\n> [[배]]", Meta{Title: "사과", Tags: []string{"과일", "과일", " "}, MainCategory: "분류:과일"}))
	must(t, s.Create("배", TypeReference, "bob", "[[사과]]", Meta{MainCategory: "분류:과일"}))

	src, rev, err := s.Content("사과", 0)
	must(t, err)
	if rev.Rev != 1 || len(rev.Meta.Tags) != 1 || !strings.Contains(src, "{#s-") {
		t.Fatalf("content/meta wrong: %q %+v", src, rev.Meta)
	}
	if _, err := s.Revise("사과", "bob", 0, "x", Meta{}, ""); err != ErrConflict {
		t.Fatal("stale base revision accepted")
	}
	if err := s.Create("사과", TypeReference, "x", "", Meta{}); err != ErrExists {
		t.Fatal("duplicate id accepted")
	}
	if _, err := s.Revise("사과", "bob", 1, "x", Meta{MainCategory: "배"}, ""); err == nil {
		t.Fatal("non-category main category accepted")
	}

	g := s.Graph("사과", 10)
	if len(g) == 0 || g[0].Other != "배" {
		t.Fatalf("graph = %+v", g)
	}
	// 사과→배: 본문 0.6 + 인용 0.3, 배→사과: 0.6, 양방향 +0.5, 같은 주 분류 ×1.2
	if want := (0.6 + 0.3 + 0.6 + 0.5) * 1.2; g[0].Weight < want-1e-9 || g[0].Weight > want+1e-9 {
		t.Fatalf("weight = %v, want %v", g[0].Weight, want)
	}
	if m := s.Members("분류:과일"); len(m) != 2 {
		t.Fatalf("members = %v", m)
	}
	if _, err := s.Revise("배", "bob", 1, "[[사과]]", Meta{}, "분류 해제"); err != nil {
		t.Fatal(err)
	}
	log := s.CategoryLog("분류:과일")
	if len(log) != 3 || log[0].Doc != "배" || log[0].Added {
		t.Fatalf("category log = %+v", log)
	}
	must(t, s.Purge("배", "admin"))
	if s.Exists("배") || len(s.Backlinks("사과")) != 0 {
		t.Fatal("purge did not remove document and its links")
	}
}

func TestForumIndexingAndSubthreads(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("질문", TypeForum, "alice", "헤드 본문", Meta{}))
	post := func(by string, r PostRequest) Index {
		t.Helper()
		idx, err := s.Post("질문", by, r)
		must(t, err)
		return idx
	}
	if got := post("bob", PostRequest{Kind: PostNormal, Content: "첫 글"}).String(); got != "<<#1>>" {
		t.Fatalf("got %s", got)
	}
	if got := post("carol", PostRequest{Kind: PostReply, TargetN: 1, Content: "답장"}).String(); got != "<Re<#1>#1>" {
		t.Fatalf("got %s", got)
	}
	if got := post("dave", PostRequest{Kind: PostReply, TargetN: 1, Content: "답장2"}).String(); got != "<Re<#1>#2>" {
		t.Fatalf("got %s", got)
	}
	if _, err := s.Post("질문", "carol", PostRequest{Kind: PostEdit, TargetN: 1, Content: "남의 글 편집"}); err != ErrNotAuthor {
		t.Fatal("non-author edit accepted")
	}
	if got := post("bob", PostRequest{Kind: PostEdit, TargetN: 1, Content: "수정"}).String(); got != "<Ed<#1>#1>" {
		t.Fatalf("got %s", got)
	}
	if got := post("erin", PostRequest{Kind: PostSubthread, Subthread: "me-too", TargetN: 1, Content: "저도 궁금해요"}).String(); got != "<Th:me-too#<Ref-1>#1>" {
		t.Fatalf("got %s", got)
	}
	// 서브스레드 글은 원본과 인덱스를 공유한다(#2)
	if got := post("erin", PostRequest{Kind: PostNormal, Subthread: "me-too", Content: "서브 글"}).String(); got != "<<#2>>" {
		t.Fatalf("got %s", got)
	}
	if got := post("bob", PostRequest{Kind: PostReply, TargetN: 2, Content: "서브 답장"}).String(); got != "<Re<#me-too:2>#1>" {
		t.Fatalf("got %s", got)
	}
	if got := post("bob", PostRequest{Kind: PostNormal, Content: "원본 글"}).String(); got != "<<#3>>" {
		t.Fatalf("got %s", got)
	}

	main, err := s.Thread("질문", "")
	must(t, err)
	for _, a := range main {
		if a.Subthread != "" || strings.Contains(a.Content, "서브") {
			t.Fatalf("subthread article leaked into source thread: %+v", a)
		}
	}
	if main[0].Edits != 1 || main[0].Replies != 2 || len(main[0].Children) != 1 {
		t.Fatalf("counters on #1 wrong: %+v", main[0])
	}
	sub, err := s.Thread("질문", "me-too")
	must(t, err)
	if len(sub) != 3 || sub[0].Index.Kind != IndexSubthread {
		t.Fatalf("subthread view wrong: %+v", sub)
	}
	if subID, _, ok := s.FindArticle("질문", "<Re<#me-too:2>#1>"); !ok || subID != "me-too" {
		t.Fatal("FindArticle failed")
	}
	if _, err := s.Post("질문", "x", PostRequest{Kind: PostReply, TargetN: 99, Content: "x"}); err != ErrBadTarget {
		t.Fatal("reply to missing article accepted")
	}
	if _, err := s.Post("질문", "x", PostRequest{Kind: PostSubthread, Subthread: "me-too", TargetN: 1, Content: "x"}); err != ErrBadSubject {
		t.Fatal("duplicate subthread accepted")
	}
}

func TestWorkspaceFilesAndTags(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("작업", TypeWorkspace, "alice", "이 코드 완성하기", Meta{}))
	must(t, s.PutFile("작업", "main.go", TagLatest, "alice", "text/plain", []byte("v1")))
	must(t, s.PutFile("작업", "main.go", TagLatest, "bob", "text/plain", []byte("v2")))
	b, _, err := s.GetFile("작업", "main.go", TagBase)
	must(t, err)
	l, _, _ := s.GetFile("작업", "main.go", TagLatest)
	if string(b) != "v1" || string(l) != "v2" {
		t.Fatalf("base=%s latest=%s", b, l)
	}
	if err := s.PutFile("작업", "main.go", TagBase, "bob", "", []byte("x")); err != ErrTagImmutable {
		t.Fatal("base overwritten directly")
	}
	must(t, s.Rebase("작업", "main.go", "alice"))
	b, _, _ = s.GetFile("작업", "main.go", TagBase)
	if string(b) != "v2" {
		t.Fatal("rebase did not copy latest to base")
	}
	if err := s.PutFile("작업", "main.go", "review", "bob", "", []byte("x")); err != ErrBadTag {
		t.Fatal("unapproved tag accepted")
	}
	must(t, s.RequestTag("작업", "review", "bob"))
	must(t, s.DecideTag("작업", "review", "admin", true))
	must(t, s.PutFile("작업", "main.go", "review", "bob", "", []byte("r")))
	if err := s.PutFile("작업", "../evil", TagLatest, "bob", "", nil); err != ErrFileName {
		t.Fatal("path traversal file name accepted")
	}
	files, tags, _, err := s.Files("작업")
	must(t, err)
	if len(files) != 1 || len(tags) != 3 {
		t.Fatalf("files=%v tags=%v", files, tags)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("a", TypeReference, "x", "[[b]]", Meta{}))
	must(t, s.Create("t", TypeForum, "x", "head", Meta{}))
	s.Post("t", "y", PostRequest{Kind: PostNormal, Content: "c"})
	snap, err := s.Snapshot()
	must(t, err)
	s2 := NewStore(nil, t.TempDir())
	must(t, s2.Restore(snap))
	snap2, _ := s2.Snapshot()
	if !bytes.Equal(snap, snap2) || len(s2.Backlinks("b")) != 1 {
		t.Fatal("snapshot round trip mismatch")
	}
	if idx, _ := s2.Post("t", "y", PostRequest{Kind: PostNormal, Content: "d"}); idx.N != 2 {
		t.Fatal("index counter not restored")
	}
}

func TestDocIDValidation(t *testing.T) {
	for _, ok := range []string{"사과", "프로젝트/설계", "분류:과일", "C++ (언어)"} {
		if ValidDocID(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", " 앞공백", "a#b", "a|b", "a\u202Eb", "a\u200Bb", "user:alice", "system:acl", "/abs", "a//b", "a::b", "../x", "a/.b"} {
		if ValidDocID(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenameTrashRestore(t *testing.T) {
	s := newStore(t)
	must(t, s.Create("분류:책", TypeCategory, "a", "", Meta{}))
	must(t, s.Create("옛이름", TypeReference, "a", "본문", Meta{MainCategory: "분류:책"}))
	must(t, s.Create("링크", TypeReference, "a", "[[옛이름]]", Meta{}))
	if err := s.Rename("분류:책", "분류:도서", "a"); err != ErrWrongType {
		t.Fatalf("category rename: %v", err)
	}
	if err := s.Rename("옛이름", "링크", "a"); err != ErrExists {
		t.Fatal("rename onto existing doc")
	}
	must(t, s.Rename("옛이름", "새이름", "a"))
	if s.Exists("옛이름") || !s.Exists("새이름") {
		t.Fatal("rename did not move")
	}
	if to, moved := s.Resolve("옛이름"); !moved || to != "새이름" {
		t.Fatal("no redirect")
	}
	if bl := s.Backlinks("새이름"); len(bl) != 1 || bl[0] != "링크" {
		t.Fatalf("backlinks through redirect: %v", bl)
	}
	if m := s.Members("분류:책"); len(m) != 1 || m[0] != "새이름" {
		t.Fatalf("members after rename: %v", m)
	}
	must(t, s.Rename("새이름", "셋째", "a"))
	if to, _ := s.Resolve("옛이름"); to != "셋째" {
		t.Fatalf("redirect chain: %s", to)
	}
	// 옛 이름으로 새 문서를 만들면 넘겨주기가 사라진다
	must(t, s.Create("옛이름", TypeReference, "b", "새 문서", Meta{}))
	if _, moved := s.Resolve("옛이름"); moved {
		t.Fatal("redirect shadows a real document")
	}

	must(t, s.TrashDoc("셋째", "a"))
	if _, err := s.Revise("셋째", "a", 1, "x", Meta{}, ""); err != ErrTrashed {
		t.Fatal("edit in trash")
	}
	for _, in := range s.List() {
		if in.ID == "셋째" {
			t.Fatal("trashed doc listed")
		}
	}
	if len(s.Members("분류:책")) != 0 || len(s.ListTrashed()) != 1 {
		t.Fatal("trash not reflected")
	}
	if err := s.TrashDoc(SystemACL, "a"); err != ErrWrongType {
		t.Fatal("system doc trashed")
	}
	must(t, s.RestoreDoc("셋째", "a"))
	if err := s.RestoreDoc("셋째", "a"); err != ErrNotTrashed {
		t.Fatal("double restore")
	}

	// 스냅샷으로 옮겨도 같은 상태
	snap, err := s.Snapshot()
	must(t, err)
	r := NewStore(nil, t.TempDir())
	must(t, r.Restore(snap))
	if to, _ := r.Resolve("새이름"); to != "셋째" || !r.Exists("셋째") {
		t.Fatal("snapshot lost rename state")
	}
}
