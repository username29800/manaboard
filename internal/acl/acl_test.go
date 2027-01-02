package acl

import (
	"encoding/json"
	"testing"

	"manaboard/internal/event"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func doc(id string) Object { return Object{Doc: id} }

func TestDefaultDenyAndAdmin(t *testing.T) {
	p := NewPolicy("root")
	if p.Effective("alice", doc("d1")) != None {
		t.Fatal("default must be deny")
	}
	must(t, p.SetRule("t", doc("d1"), UserSubject("root"), Bits{Deny: All}))
	if p.Effective("root", doc("d1")) != All {
		t.Fatal("admin override must win over the account's own rules")
	}
	if p.Own("root", doc("d1")) != None {
		t.Fatal("the account's own rules must stay as they are")
	}
	if p.Effective("", doc("d1")) != None {
		t.Fatal("anonymous")
	}
}

func TestDenyWinsAndSections(t *testing.T) {
	p := NewPolicy()
	must(t, p.PutUserGroup("t", UserGroup{ID: "dev"}))
	must(t, p.SetUser("t", "alice", UserAttrs{UserGroups: []string{"dev"}}))
	must(t, p.SetRule("t", doc("d1"), Subject{SubUserGroup, "dev"}, Bits{Allow: All}))
	must(t, p.SetRule("t", doc("d1"), UserSubject("alice"), Bits{Deny: Write}))
	if got := p.Effective("alice", doc("d1")); got != Read|Ref {
		t.Fatalf("deny must win: %v", got)
	}
	// 단락: 규칙이 없으면 문서를 따르고, 있으면 문서 권한 안에서만.
	if got := p.Effective("alice", Object{"d1", "s"}); got != Read|Ref {
		t.Fatalf("section without rules: %v", got)
	}
	must(t, p.SetRule("t", Object{"d1", "s"}, UserSubject("alice"), Bits{Allow: All}))
	if got := p.Effective("alice", Object{"d1", "s"}); got != Read|Ref {
		t.Fatalf("section must be capped by the document: %v", got)
	}
	must(t, p.SetRule("t", Object{"d1", "s"}, UserSubject("alice"), Bits{Allow: Ref}))
	if got := p.Effective("alice", Object{"d1", "s"}); got != Ref {
		t.Fatalf("section rule: %v", got)
	}
	// 다른 사람은 그룹에 없으면 아무것도 없다
	if p.Effective("bob", doc("d1")) != None {
		t.Fatal("bob")
	}
	// 규칙 지우기
	must(t, p.SetRule("t", doc("d1"), UserSubject("alice"), Bits{}))
	if p.Effective("alice", doc("d1")) != All {
		t.Fatal("rule not removed")
	}
}

func TestAllUsersGroupAndNesting(t *testing.T) {
	p := NewPolicy()
	must(t, p.SetRule("t", doc("guide"), Subject{SubUserGroup, AllUsers}, Bits{Allow: Read | Ref}))
	if p.Effective("nobody-yet", doc("guide")) != Read|Ref {
		t.Fatal("every user is in the all group")
	}
	// team ⊃ dev (team 이 dev 를 포함): dev 구성원은 team 구성원이다.
	must(t, p.PutUserGroup("t", UserGroup{ID: "dev"}))
	must(t, p.PutUserGroup("t", UserGroup{ID: "team", Includes: []string{"dev"}}))
	must(t, p.SetUser("t", "alice", UserAttrs{UserGroups: []string{"dev"}}))
	must(t, p.SetRule("t", doc("d"), Subject{SubUserGroup, "team"}, Bits{Allow: Read}))
	if p.Effective("alice", doc("d")) != Read {
		t.Fatal("nested group membership")
	}
	if p.Effective("bob", doc("d")) != None {
		t.Fatal("bob is not in team")
	}
	// 순환 포함도 멈춘다
	must(t, p.PutUserGroup("t", UserGroup{ID: "dev", Includes: []string{"team"}}))
	_ = p.Effective("alice", doc("d"))
	// 그룹을 지우면 참조도 지워진다
	must(t, p.DeleteUserGroup("t", "dev"))
	if a := p.User("alice"); len(a.UserGroups) != 0 {
		t.Fatalf("dangling membership %v", a)
	}
	if p.PutUserGroup("t", UserGroup{ID: AllUsers}) == nil {
		t.Fatal("built-in group redefined")
	}
}

func TestPresetRendering(t *testing.T) {
	p := NewPolicy()
	must(t, p.PutDocGroup("t", DocGroup{ID: "manuals", Docs: []string{"m1", "m2#intro"}}))
	must(t, p.PutDocGroup("t", DocGroup{ID: "docs", Docs: []string{"d1"}, Includes: []string{"manuals"}}))
	must(t, p.PutPreset("t", Preset{ID: "readers", DocGroups: []string{"docs"}, Allow: Read | Ref}))
	must(t, p.SetRule("t", doc("m2"), UserSubject("alice"), Bits{Allow: All}))
	if p.Effective("alice", doc("m1")) != None {
		t.Fatal("preset not applied yet")
	}
	must(t, p.SetUser("t", "alice", UserAttrs{Presets: []string{"readers"}}))
	for _, d := range []string{"d1", "m1"} {
		if p.Effective("alice", doc(d)) != Read|Ref {
			t.Fatalf("%s: %v", d, p.Effective("alice", doc(d)))
		}
	}
	// 단락 범위: m2#intro 에만 r-x (문서 전체는 alice 규칙 rwx)
	if got := p.Effective("alice", Object{"m2", "intro"}); got != Read|Ref {
		t.Fatalf("section preset: %v", got)
	}
	// 입력이 바뀌면 자동으로 다시 렌더링: 문서 그룹에서 m1 을 빼면 m1 권한이 사라진다.
	must(t, p.PutDocGroup("t", DocGroup{ID: "manuals", Docs: []string{"m2#intro"}}))
	if p.Effective("alice", doc("m1")) != None {
		t.Fatal("render did not follow the doc group")
	}
	// 차단 프리셋이 허용을 이긴다
	must(t, p.PutPreset("t", Preset{ID: "nowrite", Docs: []string{"m2"}, Deny: Write}))
	must(t, p.SetUser("t", "alice", UserAttrs{Presets: []string{"readers", "nowrite"}}))
	if got := p.Effective("alice", doc("m2")); got != Read|Ref {
		t.Fatalf("deny preset: %v", got)
	}
	// 모든 문서 범위
	must(t, p.PutPreset("t", Preset{ID: "everything", DocGroups: []string{AllDocs}, Allow: Ref}))
	must(t, p.SetUser("t", "bob", UserAttrs{Presets: []string{"everything"}}))
	if p.Effective("bob", doc("anything")) != Ref {
		t.Fatal("all-docs preset")
	}
	if rules := p.AllRules(); len(rules) == 0 {
		t.Fatal("no rules listed")
	}
}

func TestPermissionGroup(t *testing.T) {
	p := NewPolicy()
	must(t, p.PutUserGroup("t", UserGroup{ID: "writers"}))
	must(t, p.PutPreset("t", Preset{ID: "editors", PermGroup: true, UserGroups: []string{"writers"}}))
	must(t, p.SetUser("t", "alice", UserAttrs{UserGroups: []string{"writers"}, Presets: []string{"editors"}}))
	// 권한 그룹은 개별 사용자를 받지 않는다: Presets 의 editors 는 무시되고, 사용자 그룹으로만 소속된다.
	if !p.Matches("alice", Subject{SubPermGroup, "editors"}) {
		t.Fatal("alice is in editors through writers")
	}
	if p.Matches("bob", Subject{SubPermGroup, "editors"}) {
		t.Fatal("bob")
	}
	must(t, p.SetRule("t", doc("d"), Subject{SubPermGroup, "editors"}, Bits{Allow: Read | Write}))
	if p.Effective("alice", doc("d")) != Read|Write {
		t.Fatal("perm group rule")
	}
	// 권한 그룹도 범위를 가지면 프리셋처럼 적용된다
	must(t, p.PutPreset("t", Preset{ID: "editors", PermGroup: true, UserGroups: []string{"writers"}, Docs: []string{"e"}, Allow: Ref}))
	if p.Effective("alice", doc("e")) != Ref {
		t.Fatal("perm group scope")
	}
	// 지우면 그 주체의 규칙도 지워진다
	must(t, p.DeletePreset("t", "editors"))
	if p.Effective("alice", doc("d")) != None || p.Rule(doc("d"), Subject{SubPermGroup, "editors"}) != (Bits{}) {
		t.Fatal("rules of a deleted perm group")
	}
}

func TestInheritance(t *testing.T) {
	p := NewPolicy()
	parents := map[string][]string{"post1": {"board"}, "board": {"hub"}}
	p.AttachParents(func(d string) []string { return parents[d] })
	must(t, p.SetRule("t", doc("board"), UserSubject("alice"), Bits{Allow: Read}))
	if p.Effective("alice", doc("post1")) != None {
		t.Fatal("no inheritance until enabled")
	}
	must(t, p.SetInherit("t", "board", true))
	if p.Effective("alice", doc("post1")) != Read {
		t.Fatal("inherited")
	}
	// 상위의 상위도 상속을 켜야 따라간다
	must(t, p.SetRule("t", doc("hub"), UserSubject("bob"), Bits{Allow: Ref}))
	if p.Effective("bob", doc("post1")) != None {
		t.Fatal("hub does not inherit yet")
	}
	must(t, p.SetInherit("t", "hub", true))
	if p.Effective("bob", doc("post1")) != Ref {
		t.Fatal("two levels")
	}
	// 글 자신의 차단이 상속된 허용을 이긴다
	must(t, p.SetRule("t", doc("post1"), UserSubject("alice"), Bits{Deny: Read}))
	if p.Effective("alice", doc("post1")) != None {
		t.Fatal("own deny")
	}
	must(t, p.SetInherit("t", "board", false))
	if p.Inherits("board") {
		t.Fatal("inherit off")
	}
}

func TestVirtualDocument(t *testing.T) {
	p := NewPolicy()
	must(t, p.SetRule("t", Virtual(SecCreate), Subject{SubUserGroup, AllUsers}, Bits{Allow: Write}))
	must(t, p.SetRule("t", Virtual("user:*"), UserSubject("hrteam"), Bits{Allow: Read}))
	must(t, p.SetRule("t", UserObject("carol"), UserSubject("hrteam"), Bits{Deny: Read}))
	if p.Effective("anyone", Virtual(SecCreate)) != Write {
		t.Fatal("create")
	}
	if p.Effective("hrteam", UserObject("alice")) != Read {
		t.Fatal("wildcard user section")
	}
	if p.Effective("hrteam", UserObject("carol")) != None {
		t.Fatal("deny on one user object")
	}
	if p.SetRule("t", Virtual("nonsense"), UserSubject("hrteam"), Bits{Allow: Read}) == nil {
		t.Fatal("unknown virtual section accepted")
	}
	// 예전 객체 이름
	for in, want := range map[string]Object{"system:create": Virtual(SecCreate), "system:create-board": Virtual(SecCreateBoard),
		"user:bob": UserObject("bob"), "user:*": Virtual("user:*"), "문서#s": {"문서", "s"}} {
		if got, ok := ParseObject(in); !ok || got != want {
			t.Errorf("ParseObject(%q) = %v %v", in, got, ok)
		}
	}
}

func TestRenameAndForget(t *testing.T) {
	p := NewPolicy()
	must(t, p.SetRule("t", doc("a"), UserSubject("alice"), Bits{Allow: All}))
	must(t, p.PutDocGroup("t", DocGroup{ID: "g", Docs: []string{"a", "a#s"}}))
	must(t, p.PutPreset("t", Preset{ID: "pr", Docs: []string{"a"}, Allow: Read}))
	must(t, p.SetUser("t", "bob", UserAttrs{Presets: []string{"pr"}}))
	must(t, p.RenameDoc("t", "a", "b"))
	if p.Effective("alice", doc("b")) != All || p.Effective("alice", doc("a")) != None || p.Effective("bob", doc("b")) != Read {
		t.Fatal("rename")
	}
	if g, _ := p.GetDocGroup("g"); len(g.Docs) != 2 || g.Docs[0] != "b" {
		t.Fatalf("group after rename: %v", g.Docs)
	}
	must(t, p.ForgetDoc("t", "b"))
	if p.Effective("alice", doc("b")) != None || p.Effective("bob", doc("b")) != None {
		t.Fatal("forget")
	}
	must(t, p.SetRule("t", doc("x"), UserSubject("bob"), Bits{Allow: Read}))
	must(t, p.SetRule("t", UserObject("bob"), UserSubject("alice"), Bits{Allow: Read}))
	must(t, p.ForgetUser("t", "bob"))
	if p.Effective("bob", doc("x")) != None || p.Effective("alice", UserObject("bob")) != None || len(p.User("bob").Presets) != 0 {
		t.Fatal("forget user")
	}
}

// legacy 는 예전 ACLSet 이벤트 페이로드.
func legacy(t *testing.T, kind uint8, id, d, sec string, perm Perm) []byte {
	b, err := json.Marshal(evLegacySet{Granter: "t", Kind: kind, ID: id, Doc: d, Section: sec, Perm: perm})
	must(t, err)
	return b
}

func TestLegacyEventsConverted(t *testing.T) {
	p := NewPolicy()
	apply := func(b []byte) {
		t.Helper()
		if ok, err := p.ApplyEvent(event.ACLSet, b); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	apply(legacy(t, 2, "*", "*", "", Read|Ref))                // 문서 주체: 버린다
	apply(legacy(t, 1, "alice", "d1", "", All))                // 문서 규칙
	apply(legacy(t, 1, "alice", "d1", "s", Ref))               // 단락 규칙
	apply(legacy(t, 1, "*", "guide", "", Read|Ref))            // 모든 사용자 → 그룹 all
	apply(legacy(t, 1, "bob", "system:create", "", Write))     // 가상 문서
	apply(legacy(t, 1, "bob", "system:create-board", "", All)) // 가상 문서
	apply(legacy(t, 1, "hrteam", "user:*", "", Read))          // 가상 문서 user:*
	apply(legacy(t, 1, "carol", "*", "", Read))                // 모든 문서 → 프리셋
	if p.Effective("alice", doc("d1")) != All || p.Effective("alice", Object{"d1", "s"}) != Ref {
		t.Fatal("doc rules")
	}
	if p.Effective("zed", doc("guide")) != Read|Ref {
		t.Fatal("wildcard user")
	}
	if p.Effective("bob", Virtual(SecCreate)) != Write || p.Effective("bob", Virtual(SecCreateBoard)) != All {
		t.Fatal("virtual")
	}
	if p.Effective("hrteam", UserObject("x")) != Read {
		t.Fatal("user:*")
	}
	if p.Effective("carol", doc("anything")) != Read {
		t.Fatal("all-docs legacy preset")
	}
	// 같은 자리의 나중 값이 이긴다(예전 부여는 최종 값을 기록)
	apply(legacy(t, 1, "carol", "*", "", Read|Ref))
	apply(legacy(t, 1, "alice", "d1", "", None))
	if p.Effective("carol", doc("anything")) != Read|Ref || p.Effective("alice", doc("d1")) != None {
		t.Fatal("later legacy value")
	}
	if a := p.User("carol"); len(a.Presets) != 1 || a.Presets[0] != LegacyPresetID(Read|Ref) {
		t.Fatalf("carol presets %v", a.Presets)
	}
	// 예전 스냅샷(부여 배열)도 읽는다
	old := []evLegacySet{{Kind: 1, ID: "dave", Doc: "d9", Perm: Read}, {Kind: 2, ID: "*", Doc: "*", Perm: Read}}
	b, _ := json.Marshal(old)
	q := NewPolicy()
	must(t, q.Restore(b))
	if q.Effective("dave", doc("d9")) != Read {
		t.Fatal("legacy snapshot")
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	p := NewPolicy()
	must(t, p.SetRule("t", doc("d"), UserSubject("alice"), Bits{Allow: All, Deny: Ref}))
	must(t, p.SetRule("t", Object{"d", "s"}, DocManagers, Bits{Allow: Read}))
	must(t, p.SetInherit("t", "board", true))
	must(t, p.PutUserGroup("t", UserGroup{ID: "g", Title: "그룹", Includes: []string{"h"}}))
	must(t, p.PutDocGroup("t", DocGroup{ID: "dg", Docs: []string{"d"}}))
	must(t, p.PutPreset("t", Preset{ID: "pr", UserGroups: []string{"g"}, DocGroups: []string{"dg"}, Allow: Read}))
	must(t, p.SetUser("t", "alice", UserAttrs{DocManager: true, UserGroups: []string{"g"}}))
	b, err := p.Snapshot()
	must(t, err)
	q := NewPolicy()
	must(t, q.Restore(b))
	b2, err := q.Snapshot()
	must(t, err)
	if string(b) != string(b2) {
		t.Fatalf("snapshot differs\n%s\n%s", b, b2)
	}
	if q.Effective("alice", doc("d")) != Read|Write || q.Effective("alice", Object{"d", "s"}) != Read || !q.Inherits("board") {
		t.Fatal("restored state")
	}
}

func TestValidation(t *testing.T) {
	p := NewPolicy()
	for _, s := range []string{"user:Alice", "ugroup:", "pgroup:x y", "preset:x", "nope", "user:"} {
		if _, ok := ParseSubject(s); ok {
			t.Errorf("subject %q accepted", s)
		}
	}
	if s, ok := ParseSubject("user:*"); !ok || s != (Subject{SubUserGroup, AllUsers}) {
		t.Fatal("legacy wildcard subject")
	}
	if p.SetRule("t", doc("d"), Subject{SubPreset, "x"}, Bits{Allow: Read}) == nil {
		t.Fatal("preset subjects are render-only")
	}
	if p.SetRule("t", doc("d"), UserSubject("alice"), Bits{Allow: 8}) == nil {
		t.Fatal("bad bits")
	}
	if p.PutPreset("t", Preset{ID: "p", Docs: []string{"system:virtual#create"}}) == nil {
		t.Fatal("virtual objects cannot be in a preset scope")
	}
	if p.SetUser("t", "alice", UserAttrs{UserGroups: []string{AllUsers}}) == nil {
		t.Fatal("explicit membership in all")
	}
	if ok, err := p.ApplyEvent(event.ACLRule, []byte(`{"doc":"","kind":1,"id":"alice","allow":1}`)); !ok || err == nil {
		t.Fatal("bad event must fail replay")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("user:alice", "doc#sec", "rwx")
	f.Add("ugroup:all", "system:virtual#user:*", "r-x")
	f.Fuzz(func(t *testing.T, sub, obj, perm string) {
		s, ok := ParseSubject(sub)
		if ok && !validSubject(s) {
			t.Fatal("invalid subject accepted")
		}
		if o, ok := ParseObject(obj); ok && !validObject(o) {
			t.Fatal("invalid object accepted")
		}
		if p, ok := ParsePerm(perm); ok && p&^All != 0 {
			t.Fatal("bad perm")
		}
	})
}
