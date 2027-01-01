package notify

import (
	"encoding/json"
	"testing"
)

func TestInboxAndWatches(t *testing.T) {
	s := New(nil)
	if err := s.SetWatch("alice", "문서", true); err != nil {
		t.Fatal(err)
	}
	if !s.Watching("alice", "문서") || len(s.Watchers("문서")) != 1 {
		t.Fatal("watch not recorded")
	}
	for i := range MaxItems + 5 {
		if err := s.Add("alice", Item{Kind: "doc.edit", Doc: "문서", Text: "바뀜"}); err != nil {
			t.Fatal(i, err)
		}
	}
	items, unread := s.List("alice")
	if len(items) != MaxItems || unread != MaxItems || items[0].ID <= items[1].ID {
		t.Fatalf("items=%d unread=%d", len(items), unread)
	}
	if err := s.MarkRead("alice"); err != nil || s.Unread("alice") != 0 {
		t.Fatalf("mark read: %v", err)
	}
	s.Add("alice", Item{Text: "새 알림"})
	if s.Unread("alice") != 1 {
		t.Fatal("new item not unread")
	}
	if err := s.RenameDoc("문서", "새이름"); err != nil || !s.Watching("alice", "새이름") || s.Watching("alice", "문서") {
		t.Fatalf("rename: %v", err)
	}

	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := New(nil)
	if err := r.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if r.Unread("alice") != 1 || !r.Watching("alice", "새이름") {
		t.Fatal("snapshot lost state")
	}
	// 복원 후 ID 가 이어진다
	r.Add("alice", Item{Text: "x"})
	items, _ = r.List("alice")
	if items[0].ID != items[1].ID+1 {
		t.Fatalf("ids not continuous: %d %d", items[0].ID, items[1].ID)
	}

	if err := s.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if items, _ := s.List("alice"); items != nil || len(s.Watchers("새이름")) != 0 {
		t.Fatal("delete kept state")
	}
	var sn snapStore
	b, _ := s.Snapshot()
	json.Unmarshal(b, &sn)
	if sn.Gens["alice"] != 1 {
		t.Fatal("generation not bumped (new inbox would reuse a destroyed key id)")
	}
}
