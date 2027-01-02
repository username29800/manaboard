package server

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var reDocBox = regexp.MustCompile(`name="d" value="([^"]+)"`)

func docBoxes(body string) []string {
	var out []string
	for _, m := range reDocBox.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// TestDocGroupMenu 는 관리 화면 문서 그룹의 문서 메뉴(체크박스 목록)를 확인한다: 문서 항목을 펼쳐 단락을 고르고,
// '문서 추가하기'는 그룹에 없는 문서·단락, '문서 관리하기'는 직접 든 문서·단락을 보여 준다.
func TestDocGroupMenu(t *testing.T) {
	h := newHarness(t)
	dave := h.login("dave")
	newDoc := func(id, content string) {
		t.Helper()
		h.post(h.admin, "/new", url.Values{"id": {id}, "type": {"1"}, "title": {id + " 제목"}, "content": {content}}, 200)
	}
	newDoc("가이드북", "# 설치 {#install}\n\n설치법\n\n# 운영 {#ops}\n\n운영법\n\n## 백업 {#backup}\n\n백업법\n")
	newDoc("메모", "메모 본문\n")
	newDoc("비밀", "# 공개 {#open}\n\n보임\n\n# 숨김 {#hidden}\n\n안 보임\n")
	structure := func(c *client, v url.Values, status int) {
		t.Helper()
		h.post(c, "/admin/structure", v, status)
	}
	structure(h.admin, url.Values{"kind": {"dgroup"}, "id": {"manuals"}, "title": {"매뉴얼"}}, 200)
	structure(h.admin, url.Values{"kind": {"dgroup"}, "id": {"library"}, "includes": {"manuals"}, "docs": {"비밀"}}, 200)

	// 그룹 줄의 메뉴 단추
	h.get(h.admin, "/w/system:acl#h-structure", 200, "dm=manuals&amp;dmode=add", "dm=manuals&amp;dmode=manage", "문서 추가하기", "문서 관리하기")

	// 추가 메뉴: 문서와 펼칠 단락, 항목 한쪽 끝의 펼치기 단추
	body := h.get(h.admin, "/w/system:acl?dm=manuals&dmode=add", 200, "그룹에 추가", `class="mb-expand`, `aria-expanded="false"`, "모두 펼치기")
	got := docBoxes(body)
	for _, want := range []string{"가이드북", "가이드북#install", "가이드북#ops", "가이드북#backup", "메모", "비밀", "비밀#hidden"} {
		if !slices.Contains(got, want) {
			t.Fatalf("add list lacks %s: %v", want, got)
		}
	}
	if !strings.Contains(body, "설치") || !strings.Contains(body, "mb-lv2") {
		t.Fatal("section titles or levels missing")
	}
	// 문서 하나와 다른 문서의 단락 하나를 함께 추가
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"메모", "가이드북#install"}}, 200)
	body = h.get(h.admin, "/w/system:acl?dm=manuals&dmode=manage", 200, "그룹에서 삭제", "(단락만 들어 있음)")
	if got := docBoxes(body); !slices.Equal(got, []string{"가이드북#install", "메모"}) {
		t.Fatalf("manage list %v", got)
	}
	got = docBoxes(h.get(h.admin, "/w/system:acl?dm=manuals&dmode=add", 200))
	if slices.Contains(got, "메모") || slices.Contains(got, "가이드북#install") || !slices.Contains(got, "가이드북#ops") {
		t.Fatalf("add list after adding %v", got)
	}
	// 포함한 그룹을 통해 든 항목은 관리 목록에 없고 수만 보인다
	body = h.get(h.admin, "/w/system:acl?dm=library&dmode=manage", 200, "포함한 다른 문서 그룹을 통해서만")
	if got := docBoxes(body); !slices.Equal(got, []string{"비밀"}) {
		t.Fatalf("library manage %v", got)
	}
	// 찾기(ID·제목)
	if got := docBoxes(h.get(h.admin, "/w/system:acl?dm=manuals&dmode=manage&dmq="+url.QueryEscape("메모 제목"), 200)); !slices.Equal(got, []string{"메모"}) {
		t.Fatalf("search %v", got)
	}
	// 빼기
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"remove"}, "d": {"가이드북#install"}}, 200)
	if got := docBoxes(h.get(h.admin, "/w/system:acl?dm=manuals&dmode=manage", 200)); !slices.Equal(got, []string{"메모"}) {
		t.Fatalf("after remove %v", got)
	}
	if docs, _ := h.e.a.Policy.DocGroupDocs("manuals"); !slices.Equal(docs, []string{"메모"}) {
		t.Fatalf("group docs %v", docs)
	}

	// 거절: 빈 선택, 모든 문서 그룹, 없는 그룹, 없는 문서, 가상 문서, 잘못된 형식(하나라도 안 되면 그대로)
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}}, 400)
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"all"}, "op": {"add"}, "d": {"메모"}}, 400)
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"nope"}, "op": {"add"}, "d": {"메모"}}, 400)
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"가이드북", "없는문서"}}, 404)
	structure(h.admin, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"system:virtual#create"}}, 400)
	if docs, _ := h.e.a.Policy.DocGroupDocs("manuals"); slices.Contains(docs, "가이드북") {
		t.Fatal("partial batch applied")
	}

	// 읽기 권한: 구조 단락을 읽을 수 있는 사람에게도 읽을 수 있는 문서·단락만 보이고, 동작 단추가 없다.
	h.grant("user:dave", "system:acl", "r")
	h.grant("user:dave", "system:acl#structure", "r")
	h.grant("user:dave", "비밀", "r")
	h.post(h.admin, "/admin/grant", url.Values{"obj": {"비밀#hidden"}, "who": {"user:dave"}, "dr": {"1"}, "op": {"set"}}, 200)
	body = h.get(dave, "/w/system:acl?dm=manuals&dmode=add", 200, "문서 모두 선택")
	got = docBoxes(body)
	if slices.Contains(got, "가이드북") || !slices.Contains(got, "비밀") || !slices.Contains(got, "비밀#open") || slices.Contains(got, "비밀#hidden") {
		t.Fatalf("dave's add list %v", got)
	}
	if strings.Contains(body, "안 보임") || strings.Contains(body, "그룹에 추가</button>") {
		t.Fatal("hidden section or action button leaked")
	}
	structure(dave, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"비밀"}}, 403)
	// 문서 그룹 W 가 있어도, 그 그룹을 범위로 쓰는 프리셋의 권한을 가지지 않은 문서는 넣을 수 없다.
	structure(h.admin, url.Values{"kind": {"preset"}, "id": {"mw"}, "dgroups": {"manuals"}, "w": {"1"}}, 200)
	h.grant("user:dave", "system:virtual#dgroup:*", "rw")
	structure(dave, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"비밀"}}, 400)
	h.grant("user:dave", "비밀", "rw")
	structure(dave, url.Values{"kind": {"dmembers"}, "id": {"manuals"}, "op": {"add"}, "d": {"비밀"}}, 200)
}
