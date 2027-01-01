package markup

import (
	"regexp"
	"strings"
	"testing"
)

type testResolver struct {
	allowLink  map[string]bool
	allowEmbed map[string]bool
	hidden     map[string]bool
}

func (r testResolver) Link(ref Ref) (string, bool) {
	if r.allowLink[ref.Doc] {
		return "/w/" + ref.Doc, true
	}
	return "", false
}
func (r testResolver) Embed(ref Ref, depth int) EmbedResult {
	if r.allowEmbed[ref.Doc] {
		return EmbedResult{HTML: "<p>embedded " + ref.Doc + "</p>", Allowed: true}
	}
	return EmbedResult{}
}
func (r testResolver) Image(p string) (string, bool) {
	if strings.HasPrefix(p, "file:") {
		return "/w/doc/files/" + strings.TrimPrefix(p, "file:"), true
	}
	return "", false
}
func (r testResolver) SectionVisible(s string) bool      { return !r.hidden[s] }
func (r testResolver) BareIndex(t string) (string, bool) { return "#a-" + t, t == "<<#3>>" }

func render(src string, r testResolver) string { return Render(src, r, 0).HTML }

func TestBasicBlocks(t *testing.T) {
	out := render("# 제목 {#intro}\n\n문단 **굵게** *기울임* ~~취소~~ `코드`\n\n- a\n  - b\n1. x\n\n> 인용\n\n| a | b |\n|:-|-:|\n| 1 | 2 |\n\n---", testResolver{})
	for _, want := range []string{`<h1 id="h-intro">`, "<strong>굵게</strong>", "<em>기울임</em>", "<del>취소</del>", "<code>코드</code>",
		"<ul>", "<ol>", "<blockquote>", "<table>", `class="mb-al-left"`, "<hr>"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestWikiLinksRespectReferencePermission(t *testing.T) {
	r := testResolver{allowLink: map[string]bool{"공개": true}}
	res := Render("[[공개]] [[비밀|숨김]] [[user:alice]]", r, 0)
	if !strings.Contains(res.HTML, `<a class="mb-wiki" href="/w/공개">공개</a>`) {
		t.Fatalf("allowed link missing: %s", res.HTML)
	}
	if strings.Contains(res.HTML, "/w/비밀") || !strings.Contains(res.HTML, "숨김") {
		t.Fatalf("link without reference permission must be plain text: %s", res.HTML)
	}
	if len(res.Links) != 2 {
		t.Fatalf("links for graph = %+v", res.Links)
	}
}

func TestEmbedAndSectionPermissions(t *testing.T) {
	r := testResolver{allowEmbed: map[string]bool{"ok": true}, hidden: map[string]bool{"secret": true}}
	out := render("{{ok}}\n\n{{no}}\n\n## 공개 {#pub}\n보임\n\n## 비밀 {#secret}\n안보임\n\n[TOC]", r)
	if !strings.Contains(out, "embedded ok") || !strings.Contains(out, "임베딩할 권한이 없습니다") {
		t.Fatalf("embed handling wrong: %s", out)
	}
	if strings.Contains(out, "안보임") || !strings.Contains(out, "이 단락을 볼 권한이 없습니다") {
		t.Fatalf("hidden section leaked: %s", out)
	}
	if strings.Contains(out, `href="#h-secret"`) {
		t.Fatal("hidden section listed in TOC")
	}
}

func TestExternalLinksAndImages(t *testing.T) {
	out := render(`[a](https://example.com/x) [b](javascript:alert(1)) <https://example.org> ![img](https://tracker.example/p.png) ![내부](file:pic.png)`, testResolver{})
	if !strings.Contains(out, `href="https://example.com/x" rel="noopener noreferrer nofollow"`) {
		t.Errorf("external link missing: %s", out)
	}
	if strings.Contains(strings.ToLower(out), "javascript:") && strings.Contains(out, "href=\"javascript") {
		t.Errorf("javascript URL linked: %s", out)
	}
	if strings.Contains(out, `<img src="https://tracker`) {
		t.Errorf("external image loaded: %s", out)
	}
	if !strings.Contains(out, `<img src="/w/doc/files/pic.png"`) {
		t.Errorf("internal image missing: %s", out)
	}
}

func TestBareIndexLinks(t *testing.T) {
	out := render("<<#3>> 과 <<#4>> 참고", testResolver{})
	if !strings.Contains(out, `<a class="mb-idx" href="#a-&lt;&lt;#3&gt;&gt;">&lt;&lt;#3&gt;&gt;</a>`) || strings.Contains(out, `#a-&lt;&lt;#4`) {
		t.Fatalf("index linking wrong: %s", out)
	}
}

var xssVectors = []string{
	`<script>alert(1)</script>`,
	`<img src=x onerror=alert(1)>`,
	`<a href="javascript:alert(1)">x</a>`,
	`<a href="JaVaScRiPt:alert(1)">x</a>`,
	`<a href="&#106;avascript:alert(1)">x</a>`,
	`<svg onload=alert(1)>`,
	`<iframe src="https://evil"></iframe>`,
	`<div style="background:url(javascript:alert(1))">x</div>`,
	`<p onclick="alert(1)">x</p>`,
	`<a href="//evil.example">x</a>`,
	`<scr<script>ipt>alert(1)</script>`,
	`<math><mi xlink:href="javascript:alert(1)">x</mi></math>`,
	`<img src="data:image/svg+xml,<svg onload=alert(1)>">`,
	`<form action="https://evil"><input name=x></form>`,
	`<a href="https://ok.example" onmouseover="alert(1)">x</a>`,
	`<p title="x" onfocus=alert(1) autofocus>x</p>`,
	`<!--<script>alert(1)</script>-->`,
	"<a href=\"java\tscript:alert(1)\">x</a>",
	`<base href="https://evil/">`,
	`<meta http-equiv="refresh" content="0;url=https://evil">`,
	`<object data="x"></object><embed src=x>`,
	`<details open ontoggle=alert(1)>`,
}

// 실제 태그(이스케이프되지 않은 '<' 로 시작)만 검사한다. 텍스트로 이스케이프된 공격 문자열은 무해하다.
var (
	reRealTag = regexp.MustCompile(`<[a-zA-Z][^>]*>`)
	reBadTag  = regexp.MustCompile(`(?i)^<\s*(script|iframe|svg|math|object|embed|form|input|base|meta|style|link)\b|\son[a-z]+\s*=|javascript:|data:|="//`)
)

type dangerChecker struct{}

func (dangerChecker) MatchString(s string) bool {
	for _, tag := range reRealTag.FindAllString(s, -1) {
		if reBadTag.MatchString(tag) {
			return true
		}
	}
	return false
}

var reDanger dangerChecker

func TestSanitizerBlocksXSS(t *testing.T) {
	for _, v := range xssVectors {
		out := SanitizeHTML(v, testResolver{})
		if reDanger.MatchString(out) {
			t.Errorf("sanitizer let through %q → %q", v, out)
		}
		// 펜스를 통해서도 동일
		full := render("```html\n"+v+"\n```", testResolver{})
		if reDanger.MatchString(full) {
			t.Errorf("html fence let through %q → %q", v, full)
		}
		// 일반 문단에서는 전부 텍스트
		if p := render(v, testResolver{}); reDanger.MatchString(strings.ReplaceAll(p, "&lt;", "")) && strings.Contains(p, "<script") {
			t.Errorf("paragraph rendered raw HTML: %q", p)
		}
	}
}

func TestSanitizerKeepsSafeMarkup(t *testing.T) {
	out := SanitizeHTML(`<p title="t">a <b>b</b> <a href="https://x.example/?a=1&amp;b=2">l</a><table><tr><td colspan="2">c</td></tr></table><img src="file:p.png" alt="p"><unknown>u</unknown>`, testResolver{})
	for _, want := range []string{`<p title="t">`, "<b>b</b>", `href="https://x.example/?a=1&amp;b=2" rel="noopener noreferrer nofollow"`, `<td colspan="2">`, `<img src="/w/doc/files/p.png" alt="p">`, "u"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "<unknown>") {
		t.Error("unknown tag kept")
	}
	// 닫히지 않은 태그는 닫혀야 한다
	if got := SanitizeHTML("<div><b>x", nil); got != "<div><b>x</b></div>" {
		t.Errorf("unbalanced output: %s", got)
	}
}

func TestDataParsers(t *testing.T) {
	cases := map[string]string{
		"json": `{"name": "위키", "tags": [1, true, null], "nested": {"a": 1.5}}`,
		"xml":  `<root id="1"><child>text</child><child/></root>`,
		"yaml": "name: 위키\ntags:\n  - 1\n  - true\nnested:\n  a: 1.5\n  list: [x, y]\nblock: |\n  line1\n  line2\n- bad",
		"toml": "title = \"위키\"\n[owner]\nname = 'kim'\ndob = 1979-05-27T07:32:00Z\n[[items]]\nid = 1\n[[items]]\nid = 2\ntags = [\"a\", \"b\"]\ninline = { x = 1, y = 2 }",
	}
	for kind, src := range cases {
		if kind == "yaml" {
			src = strings.TrimSuffix(src, "\n- bad")
		}
		n, err := ParseData(kind, src)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if countNodes(n) < 4 {
			t.Errorf("%s: too few nodes", kind)
		}
		if !strings.Contains(TreeHTML(n), "<details") || !strings.Contains(TreeSVG(n), "<svg") {
			t.Errorf("%s: render failed", kind)
		}
	}
	y, _ := ParseYAML("a:\n  b: [1, 2]\n  c: \"q\"\nlist:\n- k: v\n  k2: v2\n")
	if got := TreeHTML(y); !strings.Contains(got, "k2") || !strings.Contains(got, "q") {
		t.Errorf("yaml nested parse wrong: %s", got)
	}
	tm, _ := ParseTOML("[[items]]\nid = 1\n[[items]]\nid = 2\n")
	if items := child(tm, "items"); items == nil || len(items.Children) != 2 {
		t.Error("toml array of tables wrong")
	}
	for _, bad := range []struct{ k, s string }{
		{"json", `{"a": }`}, {"xml", `<!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>`}, {"yaml", "a: &anchor 1"}, {"toml", "a = = 1"}, {"yaml", "a: 1\na: 2"},
	} {
		if _, err := ParseData(bad.k, bad.s); err == nil {
			t.Errorf("%s accepted bad input %q", bad.k, bad.s)
		}
	}
}

func TestDiagrams(t *testing.T) {
	cases := map[string]string{
		"chart": "type: bar\ntitle: 매출\nlabels: 1월, 2월, 3월\nseries: A = 10, 20, -5\nseries: B = 3, 4, 5",
		"flow":  "A[시작] --> B{조건?}\nB -- 예 --> C[처리]\nB -- 아니오 --> D((끝))\nC --> A",
		"venn":  "A: 사과, 배\nB: 배, 포도\nC: 포도, 키위, 배",
		"er":    "entity 사용자 { id PK, 이름 }\nentity 글 { id PK, 작성자 FK }\n사용자 1--* 글 : 작성",
	}
	for kind, src := range cases {
		out := render("```"+kind+"\n"+src+"\n```", testResolver{})
		if !strings.Contains(out, "<svg") || strings.Contains(out, "mb-error") {
			t.Errorf("%s diagram failed: %s", kind, out)
		}
		if strings.Contains(out, "<script") || strings.Contains(out, "style=") {
			t.Errorf("%s diagram unsafe output", kind)
		}
	}
	for _, src := range []string{"type: pie\nseries: A = 1, 2, 3", "type: line\nseries: A = 1, 2"} {
		if _, err := ChartSVG(src); err != nil {
			t.Error(err)
		}
	}
	if out := render("```flow\nA[<script>] --> B\n```", testResolver{}); strings.Contains(out, "<script>") {
		t.Error("diagram label not escaped")
	}
}

func TestAssignSectionIDs(t *testing.T) {
	src := "# a\n## b {#keep}\n```\n# not heading\n```\n"
	out := AssignSectionIDs(src)
	if !regexp.MustCompile(`(?m)^# a \{#s-[0-9a-f]{8}\}$`).MatchString(out) || !strings.Contains(out, "{#keep}") || !strings.Contains(out, "\n# not heading\n") {
		t.Fatalf("AssignSectionIDs = %q", out)
	}
}

func FuzzRender(f *testing.F) {
	for _, v := range xssVectors {
		f.Add(v)
		f.Add("```html\n" + v + "\n```")
	}
	f.Add("# h\n- a\n  - b\n> q\n| a |\n|-|\n| b |\n[[x|y]] {{z}} <<#1>> **a *b* c**")
	f.Fuzz(func(t *testing.T, s string) {
		out := Render(s, testResolver{}, 0).HTML
		if reDanger.MatchString(out) {
			t.Fatalf("unsafe output for %q: %s", s, out)
		}
		san := SanitizeHTML(s, testResolver{})
		if reDanger.MatchString(san) {
			t.Fatalf("sanitizer unsafe for %q: %s", s, san)
		}
	})
}

func FuzzData(f *testing.F) {
	f.Add("yaml", "a:\n  - b: 1\n")
	f.Add("toml", "[a]\nb = [1, {c = 2}]\n")
	f.Add("json", `{"a":[1,{"b":null}]}`)
	f.Add("xml", `<a b="1"><c/></a>`)
	f.Fuzz(func(t *testing.T, kind, s string) {
		if n, err := ParseData(kind, s); err == nil {
			TreeHTML(n)
			TreeSVG(n)
		}
	})
}

func FuzzDiagrams(f *testing.F) {
	f.Add("A --> B\nB -- x --> A")
	f.Add("type: bar\nseries: a = 1, 2")
	f.Add("A: 1, 2\nB: 2, 3")
	f.Add("entity A { x }\nA 1--* B : r")
	f.Fuzz(func(t *testing.T, s string) {
		FlowSVG(s)
		ChartSVG(s)
		VennSVG(s)
		ERSVG(s)
	})
}

func TestAssignSectionIDsCRLF(t *testing.T) {
	// 브라우저 textarea 는 CRLF 로 보낸다. \r 뒤에 ID 가 붙거나, 다시 저장할 때 ID 가 바뀌면 안 된다.
	once := AssignSectionIDs("# 소개\r\n\r\n본문\r\n## 둘\r\n")
	if strings.Contains(once, "\r") {
		t.Fatalf("CR kept: %q", once)
	}
	if !regexp.MustCompile(`(?m)^# 소개 \{#s-[0-9a-f]+\}$`).MatchString(once) {
		t.Fatalf("id not on heading line: %q", once)
	}
	twice := AssignSectionIDs(strings.ReplaceAll(once, "\n", "\r\n"))
	if twice != once {
		t.Fatalf("ids changed on resave:\n%q\n%q", once, twice)
	}
}
