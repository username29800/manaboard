package server

import (
	"strings"
	"testing"
)

// 관리 화면의 안내는 맨 위의 접이식 단락 하나에 모이고, 각 단락에는 남지 않는다.
func TestAdminGuideOnTop(t *testing.T) {
	h := newHarness(t)
	body := h.get(h.admin, "/w/system:acl", 200,
		`<details class="mb-guide mb-admin-guide" id="h-guide">`, "관리 안내",
		`href="#h-grants"`, `href="#h-structure"`, `href="#h-audit"`, "관리자 매뉴얼 전체 보기")
	guide, rest, ok := strings.Cut(body, "</details>")
	if !ok {
		t.Fatal("guide not closed")
	}
	if strings.Contains(guide, "<details open") {
		t.Fatal("guide should start collapsed")
	}
	if i := strings.Index(body, `id="h-guide"`); i < 0 || i > strings.Index(body, `id="h-grants"`) {
		t.Fatal("guide must come before the sections")
	}
	for _, s := range []string{"주체: user:아이디", "실효 권한 =", "특성 전체가", "프리셋은 적용된", "조회하는 것도 기록"} {
		if !strings.Contains(guide, s) {
			t.Errorf("guide lacks %q", s)
		}
		if strings.Contains(rest, s) {
			t.Errorf("section still carries %q", s)
		}
	}
}
