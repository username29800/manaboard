package server

import (
	"net/url"
	"strings"
	"testing"

	"manaboard/internal/acl"
)

// TestDocCentricPermissions 는 문서 중심 권한 모델을 화면으로 확인한다: 새 문서는 만든 사람·문서 관리자만,
// 만든 사람은 자기 권한 그룹 전체에게만 줄 수 있고, 프리셋·문서 그룹은 자동으로 다시 렌더링되며, 차단이 이기고,
// 그룹형 문서의 상속, 일괄 설정, 권한 이상의 부여 거절.
func TestDocCentricPermissions(t *testing.T) {
	h := newHarness(t)
	alice, bob, dave, carol := h.login("alice"), h.login("bob"), h.login("dave"), h.login("carol")
	structure := func(c *client, v url.Values, status int) {
		t.Helper()
		h.post(c, "/admin/structure", v, status)
	}
	// 구조: writers 사용자 그룹(alice, dave), editors 권한 그룹(writers 결합), carol 은 문서 관리자.
	structure(h.admin, url.Values{"kind": {"ugroup"}, "id": {"writers"}, "title": {"작가"}}, 200)
	structure(h.admin, url.Values{"kind": {"preset"}, "id": {"editors"}, "permgroup": {"1"}, "ugroups": {"writers"}}, 200)
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"alice"}, "ugroups": {"writers"}}, 200)
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"dave"}, "ugroups": {"writers"}}, 200)
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"carol"}, "docmanager": {"1"}}, 200)
	h.grant("ugroup:all", "system:virtual#create", "w")

	// 새 문서: 만든 사람과 문서 관리자만.
	h.post(alice, "/new", url.Values{"id": {"앨리스 문서"}, "type": {"1"}, "title": {"A"}, "content": {"# 가 {#s}\n\n본문\n"}}, 200)
	h.get(alice, "/w/"+url.PathEscape("앨리스 문서"), 200, "본문")
	h.get(carol, "/w/"+url.PathEscape("앨리스 문서"), 200, "본문")
	h.get(bob, "/w/"+url.PathEscape("앨리스 문서"), 403)
	h.get(dave, "/w/"+url.PathEscape("앨리스 문서"), 403)

	// 만든 사람의 권한 화면과 권한 그룹 부여.
	page := h.get(alice, "/w/"+url.PathEscape("앨리스 문서")+"?action=perms", 200, "pgroup:editors")
	if !strings.Contains(page, "문서 관리자") {
		t.Fatal("doc manager rule not listed")
	}
	h.get(bob, "/w/"+url.PathEscape("앨리스 문서")+"?action=perms", 403)
	h.post(alice, "/admin/grant", url.Values{"back": {"앨리스 문서"}, "obj": {"앨리스 문서"}, "who": {"pgroup:editors"}, "r": {"1"}, "op": {"set"}}, 200)
	h.get(dave, "/w/"+url.PathEscape("앨리스 문서"), 200, "본문")
	// 그 밖의 부여는 관리자를 통한다.
	for _, v := range []url.Values{
		{"obj": {"앨리스 문서"}, "who": {"user:bob"}, "r": {"1"}},         // 개별 사용자
		{"obj": {"앨리스 문서"}, "who": {"ugroup:all"}, "r": {"1"}},       // 사용자 그룹
		{"obj": {"앨리스 문서#s"}, "who": {"pgroup:editors"}, "r": {"1"}}, // 단락
		{"obj": {"앨리스 문서"}, "who": {"pgroup:editors"}, "dw": {"1"}},  // 차단
	} {
		h.post(alice, "/admin/grant", v, 400)
	}
	h.get(bob, "/w/"+url.PathEscape("앨리스 문서"), 403)
	// 문서 관리자 특성은 새 문서에만: 관리자가 이미 있던 문서에는 규칙이 없다.
	h.post(h.admin, "/new", url.Values{"id": {"옛 문서"}, "type": {"1"}, "title": {"O"}, "content": {"x\n"}}, 200)
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"bob"}, "docmanager": {"1"}}, 200)
	h.get(bob, "/w/"+url.PathEscape("옛 문서"), 200) // 옛 문서도 관리자가 만들었으므로 docmanagers 규칙이 붙어 있다
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"bob"}}, 200)
	h.get(bob, "/w/"+url.PathEscape("옛 문서"), 403)

	// 프리셋 + 문서 그룹: 바뀌면 자동으로 다시 렌더링된다.
	h.post(h.admin, "/new", url.Values{"id": {"매뉴얼/설치"}, "type": {"1"}, "title": {"설치"}, "content": {"설치법\n"}}, 200)
	h.post(h.admin, "/new", url.Values{"id": {"매뉴얼/운영"}, "type": {"1"}, "title": {"운영"}, "content": {"운영법\n"}}, 200)
	structure(h.admin, url.Values{"kind": {"dgroup"}, "id": {"manuals"}, "docs": {"매뉴얼/설치\n매뉴얼/운영"}}, 200)
	structure(h.admin, url.Values{"kind": {"preset"}, "id": {"readers"}, "dgroups": {"manuals"}, "r": {"1"}, "x": {"1"}}, 200)
	structure(h.admin, url.Values{"kind": {"user"}, "id": {"bob"}, "presets": {"readers"}}, 200)
	h.get(bob, "/w/"+url.PathEscape("매뉴얼/운영"), 200, "운영법")
	structure(h.admin, url.Values{"kind": {"dgroup"}, "id": {"manuals"}, "docs": {"매뉴얼/설치"}}, 200)
	h.get(bob, "/w/"+url.PathEscape("매뉴얼/운영"), 403)
	h.get(bob, "/w/"+url.PathEscape("매뉴얼/설치"), 200)
	// 차단이 이긴다
	h.grant("user:bob", "매뉴얼/설치", "")
	h.post(h.admin, "/admin/grant", url.Values{"obj": {"매뉴얼/설치"}, "who": {"user:bob"}, "dr": {"1"}, "op": {"set"}}, 200)
	h.get(bob, "/w/"+url.PathEscape("매뉴얼/설치"), 403)
	// 렌더링 결과가 권한 목록에 출처와 함께 보인다
	h.get(h.admin, "/w/system:acl?gsrc=rendered", 200, "preset:readers", "프리셋(렌더링)")

	// 일괄 설정: 접두어로 여러 문서에 한 번에
	h.post(h.admin, "/admin/grant", url.Values{"obj": {"매뉴얼/*"}, "who": {"user:dave"}, "r": {"1"}, "op": {"set"}}, 200)
	h.get(dave, "/w/"+url.PathEscape("매뉴얼/설치"), 200)
	h.get(dave, "/w/"+url.PathEscape("매뉴얼/운영"), 200)
	h.post(h.admin, "/admin/grant", url.Values{"obj": {"없는접두어/*"}, "who": {"user:dave"}, "r": {"1"}, "op": {"set"}}, 404)

	// 상속: 게시판의 문서 전체 규칙을 글이 물려받는다.
	h.post(h.admin, "/new", url.Values{"id": {"게시판:공지"}, "type": {"6"}, "title": {"공지"}, "content": {"x"}}, 200)
	h.grant("ugroup:all", "게시판:공지", "r")
	h.post(h.admin, "/w/"+url.PathEscape("게시판:공지")+"?action=write", url.Values{"type": {"1"}, "title": {"첫 글"}, "content": {"공지 본문"}}, 200)
	post := "게시판:공지/1"
	h.get(bob, "/w/"+url.PathEscape(post), 403)
	h.post(h.admin, "/admin/inherit", url.Values{"doc": {"게시판:공지"}, "on": {"1"}}, 200)
	h.get(bob, "/w/"+url.PathEscape(post), 200, "공지 본문")
	h.post(h.admin, "/admin/inherit", url.Values{"doc": {"매뉴얼/설치"}, "on": {"1"}}, 400) // 그룹형 문서만

	// 권한 단락 W 를 받은 보조 관리자도 자기가 가진 것 이상은 줄 수 없다.
	h.grant("user:dave", "system:acl", "rwx")
	h.grant("user:dave", "system:acl#grants", "rwx")
	h.post(dave, "/admin/grant", url.Values{"obj": {"매뉴얼/설치"}, "who": {"user:carol"}, "r": {"1"}, "op": {"set"}}, 200)
	h.post(dave, "/admin/grant", url.Values{"obj": {"매뉴얼/설치"}, "who": {"user:carol"}, "w": {"1"}, "op": {"set"}}, 403)
	// 권한 구조: 가상 문서 단락 W 가 있어도, 가지지 않은 권한을 주는 프리셋은 만들 수 없다.
	h.grant("user:dave", "system:virtual#preset:*", "rw")
	structure(dave, url.Values{"kind": {"preset"}, "id": {"davep"}, "docs": {"매뉴얼/설치"}, "r": {"1"}}, 200)
	structure(dave, url.Values{"kind": {"preset"}, "id": {"davew"}, "docs": {"매뉴얼/설치"}, "w": {"1"}}, 400)
	structure(dave, url.Values{"kind": {"preset"}, "id": {"daveall"}, "dgroups": {"all"}, "r": {"1"}}, 400)
	structure(dave, url.Values{"kind": {"ugroup"}, "id": {"nope"}}, 403) // ugroup:* W 없음
	// 문서 관리자 특성은 관리자만 준다
	h.grant("user:dave", "system:virtual#user:*", "rw")
	structure(dave, url.Values{"kind": {"user"}, "id": {"bob"}, "docmanager": {"1"}}, 400)

	// 가상 문서: 게시판 생성 권한은 사용자에게만
	h.post(h.admin, "/admin/grant", url.Values{"obj": {"system:virtual#create-board"}, "who": {"ugroup:writers"}, "w": {"1"}, "op": {"set"}}, 400)
	if h.e.a.Policy.Effective("alice", acl.Virtual(acl.SecCreateBoard)) != acl.None {
		t.Fatal("create-board leaked")
	}
	// 관리 화면에 권한 구조가 보인다
	h.get(h.admin, "/w/system:acl#h-structure", 200, "writers", "editors", "manuals", "readers", "게시판:공지")
}
