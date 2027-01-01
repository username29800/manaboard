package acl

import "testing"

func TestDefaultDeny(t *testing.T) {
	p := NewPolicy("root")
	if p.Effective(User("alice"), Object{Doc: "d1"}) != None {
		t.Fatal("default must be deny")
	}
	if p.Effective(User("root"), Object{Doc: "d1"}) != All {
		t.Fatal("admin must have all")
	}
}

func TestNoEscalation(t *testing.T) {
	p := NewPolicy("root")
	d1 := Object{Doc: "d1"}
	if err := p.Grant("alice", User("bob"), d1, Read); err != ErrDenied {
		t.Fatal("user without ACL write could grant")
	}
	must(t, p.Grant("root", User("alice"), Object{Doc: SystemACLDoc}, Read|Write))
	must(t, p.Grant("root", User("alice"), d1, Read|Ref))
	if err := p.Grant("alice", User("bob"), d1, Read|Write); err != ErrDenied {
		t.Fatal("alice granted a permission she does not hold")
	}
	must(t, p.Grant("alice", User("bob"), d1, Read))
	if got := p.Effective(User("bob"), d1); got != Read {
		t.Fatalf("bob = %v", got)
	}
	// root 가 준 W 를 alice 가 회수할 수 없다(alice 는 W 미보유).
	must(t, p.Grant("root", User("bob"), d1, Read|Write))
	must(t, p.Grant("alice", User("bob"), d1, None))
	if got := p.Effective(User("bob"), d1); got != Write {
		t.Fatalf("alice changed bits she does not hold: bob = %v", got)
	}
}

func TestSectionCappedByDocument(t *testing.T) {
	p := NewPolicy("root")
	sec := Object{Doc: "d1", Section: "s1"}
	must(t, p.Grant("root", User("bob"), sec, All))
	if p.Effective(User("bob"), sec) != None {
		t.Fatal("section permission exceeded document permission")
	}
	must(t, p.Grant("root", User("bob"), Object{Doc: "d1"}, Read))
	if p.Effective(User("bob"), sec) != Read {
		t.Fatal("section must be capped to document permission")
	}
	if p.Effective(User("bob"), Object{Doc: "d1", Section: "s2"}) != Read {
		t.Fatal("unset section must inherit document permission")
	}
}

func TestDocumentMasksUser(t *testing.T) {
	p := NewPolicy("root")
	target := Object{Doc: "secret"}
	must(t, p.Grant("root", User("bob"), target, Read|Ref))
	must(t, p.Grant("root", Doc("public-page"), target, Ref))
	got := p.InDocument("bob", "public-page", target)
	if got != Ref {
		t.Fatalf("in-document perm = %v, want --x", got)
	}
}

func TestWildcards(t *testing.T) {
	p := NewPolicy("root")
	must(t, p.Grant("root", User(Wildcard), Object{Doc: Wildcard}, Read|Ref))
	if p.Effective(User("anyone"), Object{Doc: "아무 문서"}) != Read|Ref {
		t.Fatal("wildcard grant not applied")
	}
	if p.Effective(User("anyone"), Object{Doc: SystemACLDoc}) != None {
		t.Fatal("wildcard must never cover system objects")
	}
	if p.Effective(User("anyone"), Object{Doc: "user:bob"}) != None {
		t.Fatal("document wildcard must not cover user objects")
	}
	must(t, p.Grant("root", Doc(Wildcard), Object{Doc: "user:*"}, Ref))
	if p.InDocument("anyone", "page", Object{Doc: "user:bob"}) != None {
		t.Fatal("user perm must still mask document perm")
	}
	if err := p.SystemSet("alice", User("x"), Object{Doc: "d"}, All); err == nil {
		t.Fatal("SystemSet accepted a non-system actor")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
