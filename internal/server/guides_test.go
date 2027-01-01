package server

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"manaboard/internal/app"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/keyring"
	"manaboard/web"
)

// TestSeedGuides 는 가이드 문서와 "분류:가이드"가 없을 때만 만들어지고, 바뀐 문서는 그대로 두며,
// 가이드가 분류에 소속되고 모든 사용자에게 보이는지 확인한다.
func TestSeedGuides(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)
	a := e.a

	must(t, a.SeedHelp(web.SyntaxHelp()))
	must(t, a.SeedGuides(web.UserGuide(), web.AdminManual()))
	for _, id := range []string{app.GuideCategory, app.UserGuideDoc, app.AdminManualDoc} {
		if !a.Docs.Exists(id) {
			t.Fatalf("%s not seeded", id)
		}
	}
	if m := a.Docs.Members(app.GuideCategory); strings.Join(m, ",") != app.AdminManualDoc+","+app.UserGuideDoc {
		t.Fatalf("category members: %v", m)
	}

	// 관리자가 고친 내용은 다음 기동에도 유지된다
	src, rev, _ := a.Docs.Content(app.UserGuideDoc, 0)
	edited := src + "\n## 우리 팀 규칙 {#team}\n\n회의록은 금요일에 올립니다.\n"
	_, err = a.Docs.Revise(app.UserGuideDoc, "admin", rev.Rev, edited, rev.Meta, "팀 규칙 추가")
	must(t, err)
	must(t, a.SeedGuides(web.UserGuide(), web.AdminManual()))
	if now, _, _ := a.Docs.Content(app.UserGuideDoc, 0); !strings.Contains(now, "금요일에 올립니다") {
		t.Fatal("edited guide was overwritten")
	}
	if info, _ := a.Docs.Get(app.UserGuideDoc); info.Rev != 2 {
		t.Fatalf("guide revision changed: %d", info.Rev)
	}

	// 휴지통에 있는 문서, 이름을 바꾼 문서는 다시 만들지 않는다
	must(t, a.Docs.TrashDoc(app.AdminManualDoc, "admin"))
	must(t, a.Docs.Rename(app.UserGuideDoc, "가이드:우리 위키 안내", "admin"))
	must(t, a.SeedGuides(web.UserGuide(), web.AdminManual()))
	if a.Docs.Exists(app.UserGuideDoc) {
		t.Fatal("renamed guide was recreated under its old ID")
	}
	if info, _ := a.Docs.Get(app.AdminManualDoc); info.Trashed == nil || info.Rev != 1 {
		t.Fatal("trashed guide was touched")
	}

	// 파기되어 흔적이 없으면 다시 만든다. 분류가 사라졌으면 분류부터 만든다
	must(t, a.Docs.RestoreDoc(app.AdminManualDoc, "admin"))
	must(t, a.Docs.Purge(app.AdminManualDoc, "admin"))
	must(t, a.Docs.Purge(app.GuideCategory, "admin"))
	must(t, a.SeedGuides(web.UserGuide(), web.AdminManual()))
	if !a.Docs.Exists(app.GuideCategory) || !a.Docs.Exists(app.AdminManualDoc) {
		t.Fatal("purged guide or category not recreated")
	}
	// 새 분류에는 다시 만든 매뉴얼과, 이름만 바뀐 채 여전히 이 분류를 주 분류로 가진 가이드가 속한다
	if m := a.Docs.Members(app.GuideCategory); strings.Join(m, ",") != app.AdminManualDoc+",가이드:우리 위키 안내" {
		t.Fatalf("members after reseed: %v", m)
	}
}

// TestGuidesRender 는 심은 가이드가 일반 사용자 화면에서 읽히고, 문서 안 링크가 모두 살아 있는 문서를 가리키는지 확인한다.
func TestGuidesRender(t *testing.T) {
	dir := t.TempDir()
	kr, err := keyring.Create(filepath.Join(dir, "keyring.mbk"), []byte(pass))
	must(t, err)
	kr.Close()
	e := startEnv(t, dir)
	must(t, e.a.SeedHelp(web.SyntaxHelp()))
	must(t, e.a.SeedGuides(web.UserGuide(), web.AdminManual()))

	k, _ := hybridsig.Generate()
	must(t, e.a.Accounts.Register("erin", "quiet harbor lantern morning", ""))
	must(t, e.a.Accounts.Approve("erin", "system:test"))
	kid, err := e.a.Accounts.AddKey("erin", k.Public(), "test")
	must(t, err)
	c := e.client()
	c.keyLogin("erin", k, kid)

	for _, tc := range []struct{ id, quick string }{
		{app.UserGuideDoc, "간단히 알아보기"}, {app.AdminManualDoc, "간단히 알아보기"},
	} {
		st, body := c.get("/w/" + url.PathEscape(tc.id))
		if st != 200 || !strings.Contains(body, tc.quick) || !strings.Contains(body, `class="mb-toc"`) {
			t.Fatalf("%s: %d", tc.id, st)
		}
		if !strings.Contains(body, app.GuideCategory) {
			t.Fatalf("%s: main category not shown", tc.id)
		}
		// 코드로 보여 주는 문법 예시를 빼면 링크 문법이 남아 있으면 안 된다
		if plain := regexp.MustCompile(`(?s)<code>.*?</code>|<pre.*?</pre>`).ReplaceAllString(body, ""); strings.Contains(plain, "[[") {
			t.Fatalf("%s: unrendered link syntax", tc.id)
		}
		// "간단히 알아보기"가 본문 맨 앞 단락이다
		src, _, _ := e.a.Docs.Content(tc.id, 0)
		if h := regexp.MustCompile(`(?m)^## (.+?) \{#`).FindStringSubmatch(src); h == nil || h[1] != "간단히 알아보기" {
			t.Fatalf("%s: first section is %v", tc.id, h)
		}
		// 본문의 [[문서]] 링크는 모두 있는 문서를 가리킨다
		for _, m := range regexp.MustCompile(`\[\[([^\]|#]+)`).FindAllStringSubmatch(src, -1) {
			target := m[1]
			if strings.Contains(target, "::") || strings.HasPrefix(target, "문서 ID") || strings.HasPrefix(target, "스레드") || strings.HasPrefix(target, "user:") {
				continue // 문법 예시
			}
			if !e.a.Docs.Exists(target) {
				t.Errorf("%s links to missing %s", tc.id, target)
			}
		}
	}
	st, body := c.get("/w/" + url.PathEscape(app.GuideCategory))
	if st != 200 || !strings.Contains(body, "위키 이용 가이드") || !strings.Contains(body, "관리자 매뉴얼") {
		t.Fatalf("category page: %d", st)
	}
}
