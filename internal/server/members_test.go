package server

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"manaboard/internal/acl"
)

var reMemberBox = regexp.MustCompile(`name="u" value="([^"]+)"`)

func memberBoxes(body string) []string {
	var out []string
	for _, m := range reMemberBox.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// TestGroupMembersMenu 는 관리 화면 사용자 그룹 단락의 멤버 메뉴(체크박스 목록)를 확인한다:
// '멤버 추가하기'는 직접 소속이 아닌 사용자, '멤버 관리하기'는 직접 소속인 사용자를 보여 주고,
// 목록 머리의 동작 단추로 한꺼번에 넣고 뺀다.
func TestGroupMembersMenu(t *testing.T) {
	h := newHarness(t)
	h.login("alice")
	h.login("bob")
	dave := h.login("dave")
	must(t, h.e.a.Accounts.Register("pend", "operator backup passphrase value", "")) // 승인 대기: 목록에 나오지 않는다
	structure := func(c *client, v url.Values, status int) {
		t.Helper()
		h.post(c, "/admin/structure", v, status)
	}
	structure(h.admin, url.Values{"kind": {"ugroup"}, "id": {"writers"}, "title": {"작가"}}, 200)
	structure(h.admin, url.Values{"kind": {"ugroup"}, "id": {"team"}, "includes": {"writers"}}, 200)

	// 그룹 줄의 메뉴 단추
	h.get(h.admin, "/w/system:acl#h-structure", 200, "gm=writers&amp;gmode=add", "gm=writers&amp;gmode=manage", "멤버 추가하기", "멤버 관리하기")

	// 추가 메뉴: 소속되지 않은 사용자 전부(승인 대기는 빼고), 머리에 '그룹에 추가'
	body := h.get(h.admin, "/w/system:acl?gm=writers&gmode=add", 200, "그룹에 추가", "모두 선택")
	got := memberBoxes(body)
	for _, u := range []string{"admin", "alice", "bob", "dave"} {
		if !slices.Contains(got, u) {
			t.Fatalf("add list lacks %s: %v", u, got)
		}
	}
	if slices.Contains(got, "pend") || strings.Contains(body, `value="remove"`) {
		t.Fatalf("add list: %v", got)
	}
	// 한꺼번에 추가
	h.post(h.admin, "/admin/structure", url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"add"}, "u": {"alice", "bob"}}, 200)
	body = h.get(h.admin, "/w/system:acl?gm=writers&gmode=manage", 200, "그룹에서 삭제")
	if got := memberBoxes(body); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("manage list %v", got)
	}
	if got := memberBoxes(h.get(h.admin, "/w/system:acl?gm=writers&gmode=add", 200)); slices.Contains(got, "alice") || !slices.Contains(got, "dave") {
		t.Fatalf("add list after adding %v", got)
	}
	if !h.e.a.Policy.Matches("alice", acl.Subject{Kind: acl.SubUserGroup, ID: "team"}) {
		t.Fatal("alice is in team through writers")
	}
	// 포함 그룹을 통해서만 속한 사용자는 관리 목록에 없고 수만 보인다
	body = h.get(h.admin, "/w/system:acl?gm=team&gmode=manage", 200, "포함한 다른 그룹을 통해서만")
	if got := memberBoxes(body); len(got) != 0 {
		t.Fatalf("team manage list %v", got)
	}
	// 사용자 찾기
	if got := memberBoxes(h.get(h.admin, "/w/system:acl?gm=writers&gmode=manage&gmq=BO", 200)); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("search %v", got)
	}
	// 한꺼번에 빼기
	h.post(h.admin, "/admin/structure", url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"remove"}, "u": {"bob"}}, 200)
	if got := memberBoxes(h.get(h.admin, "/w/system:acl?gm=writers&gmode=manage", 200)); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("after remove %v", got)
	}

	// 거절: 빈 선택, 기본 그룹 all, 없는 그룹, 없는 사용자(하나라도 안 되면 아무도 바뀌지 않는다)
	structure(h.admin, url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"add"}}, 400)
	structure(h.admin, url.Values{"kind": {"members"}, "id": {"all"}, "op": {"add"}, "u": {"bob"}}, 400)
	structure(h.admin, url.Values{"kind": {"members"}, "id": {"nope"}, "op": {"add"}, "u": {"bob"}}, 400)
	structure(h.admin, url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"add"}, "u": {"bob", "ghost"}}, 404)
	if slices.Contains(h.e.a.Policy.User("bob").UserGroups, "writers") {
		t.Fatal("partial batch applied")
	}
	h.get(h.admin, "/w/system:acl?gm=all&gmode=add", 200) // 메뉴가 뜨지 않을 뿐 화면은 열린다

	// 권한: 구조 단락을 읽을 수만 있으면 목록은 보이지만 동작 단추는 없고, 바꿀 수 없다.
	h.grant("user:dave", "system:acl", "r")
	h.grant("user:dave", "system:acl#structure", "r")
	body = h.get(dave, "/w/system:acl?gm=writers&gmode=add", 200, "모두 선택")
	if strings.Contains(body, "그룹에 추가</button>") {
		t.Fatal("read-only viewer sees the action button")
	}
	structure(dave, url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"add"}, "u": {"bob"}}, 403)
	// 사용자 객체 W 가 있어도, 그 그룹이 주게 될 권한을 가지지 않았으면 넣을 수 없다.
	h.post(h.admin, "/new", url.Values{"id": {"작가 문서"}, "type": {"1"}, "title": {"W"}, "content": {"x\n"}}, 200)
	structure(h.admin, url.Values{"kind": {"preset"}, "id": {"writerperm"}, "ugroups": {"writers"}, "docs": {"작가 문서"}, "w": {"1"}}, 200)
	h.grant("user:dave", "system:acl", "rwx")
	h.grant("user:dave", "system:acl#structure", "rwx")
	h.grant("user:dave", "system:virtual#user:*", "rw")
	structure(dave, url.Values{"kind": {"members"}, "id": {"writers"}, "op": {"add"}, "u": {"bob"}}, 400)
	structure(dave, url.Values{"kind": {"members"}, "id": {"team"}, "op": {"add"}, "u": {"bob"}}, 200) // team 에는 프리셋이 없다
}
