package markup

import (
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// RefKind 는 내부 참조 종류.
type RefKind uint8

const (
	RefDoc     RefKind = iota + 1 // [[문서]] / [[문서#단락]]
	RefUser                       // [[user:아이디]]
	RefArticle                    // [[스레드::<<#3>>]] 또는 스레드 안의 맨 인덱스 토큰
)

// Ref 는 원문에 쓰인 내부 참조.
type Ref struct {
	Kind    RefKind
	Doc     string
	Section string
	Index   string // 포럼 글 인덱스 원문 (RefArticle)
}

// EmbedResult 는 임베딩 결과.
type EmbedResult struct {
	HTML    string
	Allowed bool
	Missing bool
}

// Resolver 는 렌더링 중 ACL·문서 저장소 판단을 위임받는다.
type Resolver interface {
	// Link 는 열람자가 ref 를 참조할 수 있으면(X 권한) 링크 주소를 반환한다. ok=false 면 일반 텍스트로 표시.
	Link(ref Ref) (href string, ok bool)
	// Embed 는 ref 의 내용을 depth 단계 임베딩으로 렌더링한다(R 권한 필요).
	Embed(ref Ref, depth int) EmbedResult
	// Image 는 내부 파일 경로를 이미지 주소로 바꾼다. 외부 주소나 권한 없음이면 ok=false.
	Image(path string) (src string, ok bool)
	// SectionVisible 은 현재 문서의 단락을 열람자가 읽을 수 있는지.
	SectionVisible(section string) bool
	// BareIndex 는 현재 스레드 안의 맨 인덱스 토큰(<<#3>> 등)을 링크로 바꿀 수 있으면 주소를 반환한다.
	BareIndex(token string) (href string, ok bool)
}

// LinkRef 는 가중 링크 그래프용 나가는 링크.
type LinkRef struct {
	Doc    string
	Weight float64
}

// Result 는 렌더링 결과.
type Result struct {
	HTML     string
	Headings []Heading // 열람자에게 보이는 제목만
	Links    []LinkRef
	Embeds   []string
}

// 링크 위치 가중치 (docs/ARCHITECTURE.md "링크 가중치").
const (
	WeightHeading = 1.0
	WeightBody    = 0.6
	WeightQuote   = 0.3
)

type renderer struct {
	r      Resolver
	depth  int
	sb     strings.Builder
	res    *Result
	weight float64
	lim    Limits
	doc    *Document
}

// Render 는 원문을 HTML 로 렌더링한다. depth 는 임베딩 단계(최상위 0).
func Render(src string, r Resolver, depth int) *Result {
	return RenderDoc(Parse(src, DefaultLimits), r, depth)
}

// RenderDoc 은 파싱된 문서를 렌더링한다.
func RenderDoc(d *Document, r Resolver, depth int) *Result {
	rd := &renderer{r: r, depth: depth, res: &Result{}, weight: WeightBody, lim: DefaultLimits, doc: d}
	for _, h := range d.Headings {
		if r.SectionVisible(h.ID) {
			rd.res.Headings = append(rd.res.Headings, h)
		}
	}
	denied := map[string]bool{}
	for _, b := range d.Blocks {
		if !r.SectionVisible(b.Section) {
			if !denied[b.Section] {
				denied[b.Section] = true
				rd.sb.WriteString(`<div class="mb-denied" role="note">이 단락을 볼 권한이 없습니다.</div>`)
			}
			continue
		}
		rd.block(b)
	}
	rd.res.HTML = rd.sb.String()
	return rd.res
}

// TOCHTML 은 목차 HTML 을 만든다.
func TOCHTML(hs []Heading) string {
	if len(hs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(`<nav class="mb-toc" aria-label="목차"><ol>`)
	minL := 6
	for _, h := range hs {
		minL = min(minL, h.Level)
	}
	for _, h := range hs {
		sb.WriteString(`<li class="mb-toc-l` + strconv.Itoa(h.Level-minL+1) + `"><a href="#h-` + html.EscapeString(h.ID) + `">`)
		sb.WriteString(html.EscapeString(stripInline(h.Text)))
		sb.WriteString(`</a></li>`)
	}
	sb.WriteString(`</ol></nav>`)
	return sb.String()
}

func (rd *renderer) w(s string) { rd.sb.WriteString(s) }

func (rd *renderer) block(b *Block) {
	switch b.Kind {
	case BParagraph:
		rd.w("<p>")
		rd.inline(b.Text, 0)
		rd.w("</p>\n")
	case BHeading:
		lv := strconv.Itoa(b.Level)
		old := rd.weight
		rd.weight = WeightHeading
		rd.w(`<h` + lv + ` id="h-` + html.EscapeString(b.ID) + `">`)
		rd.inline(b.Text, 0)
		rd.w(`<a class="mb-anchor" href="#h-` + html.EscapeString(b.ID) + `" aria-label="이 단락 링크">§</a></h` + lv + ">\n")
		rd.weight = old
	case BQuote:
		old := rd.weight
		rd.weight = WeightQuote
		rd.w("<blockquote>\n")
		for _, c := range b.Children {
			rd.block(c)
		}
		rd.w("</blockquote>\n")
		rd.weight = old
	case BList:
		tag := "ul"
		if b.Ordered {
			tag = "ol"
		}
		rd.w("<" + tag)
		if b.Ordered && b.Start != 1 {
			rd.w(` start="` + strconv.Itoa(b.Start) + `"`)
		}
		rd.w(">\n")
		for _, it := range b.Items {
			rd.w("<li>")
			switch it.Task {
			case 1:
				rd.w(`<input type="checkbox" disabled> `)
			case 2:
				rd.w(`<input type="checkbox" checked disabled> `)
			}
			rd.inline(it.Text, 0)
			for _, s := range it.Sub {
				rd.block(s)
			}
			rd.w("</li>\n")
		}
		rd.w("</" + tag + ">\n")
	case BCode:
		rd.code(b)
	case BRule:
		rd.w("<hr>\n")
	case BTOC:
		rd.w(TOCHTML(rd.res.Headings))
	case BTable:
		rd.w(`<div class="mb-table"><table><thead><tr>`)
		for i, h := range b.Header {
			rd.w("<th" + alignAttr(b.Align, i) + ">")
			rd.inline(h, 0)
			rd.w("</th>")
		}
		rd.w("</tr></thead><tbody>\n")
		for _, row := range b.Rows {
			rd.w("<tr>")
			for i, c := range row {
				rd.w("<td" + alignAttr(b.Align, i) + ">")
				rd.inline(c, 0)
				rd.w("</td>")
			}
			rd.w("</tr>\n")
		}
		rd.w("</tbody></table></div>\n")
	case BEmbed:
		rd.embed(b.Target)
	}
}

func alignAttr(a []string, i int) string {
	if i < len(a) && a[i] != "" {
		return ` class="mb-al-` + a[i] + `"` // style 속성은 CSP 로 막혀 있으므로 클래스 사용
	}
	return ""
}

// parseTarget 은 [[...]] / {{...}} 의 대상 문자열을 해석한다.
func parseTarget(t string) (Ref, bool) {
	t = strings.TrimSpace(t)
	if t == "" || len(t) > 256 {
		return Ref{}, false
	}
	if strings.HasPrefix(t, "user:") {
		return Ref{Kind: RefUser, Doc: t}, true
	}
	if d, idx, ok := strings.Cut(t, "::"); ok {
		if !reIndexToken.MatchString(idx) {
			return Ref{}, false
		}
		return Ref{Kind: RefArticle, Doc: strings.TrimSpace(d), Index: idx}, true
	}
	d, sec, _ := strings.Cut(t, "#")
	return Ref{Kind: RefDoc, Doc: strings.TrimSpace(d), Section: strings.TrimSpace(sec)}, true
}

func (rd *renderer) embed(target string) {
	ref, ok := parseTarget(target)
	if !ok || ref.Kind == RefUser {
		rd.w(`<p>` + html.EscapeString("{{"+target+"}}") + `</p>`)
		return
	}
	if rd.depth >= rd.lim.MaxEmbedDepth {
		rd.w(`<div class="mb-denied">임베딩 깊이 제한을 넘었습니다.</div>`)
		return
	}
	er := rd.r.Embed(ref, rd.depth+1)
	switch {
	case er.Missing:
		rd.w(`<div class="mb-denied">임베딩할 문서가 없습니다: ` + html.EscapeString(target) + `</div>`)
	case !er.Allowed:
		rd.w(`<div class="mb-denied">임베딩할 권한이 없습니다.</div>`)
	default:
		rd.res.Embeds = append(rd.res.Embeds, ref.Doc)
		rd.w(`<section class="mb-embed" aria-label="` + html.EscapeString(target) + `">` + er.HTML + `</section>`)
	}
}

// --- 인라인 ---

var (
	reIndexToken = regexp.MustCompile(`^(?:<<#\d{1,18}>>|<(?:Re|Ed)<#(?:[A-Za-z0-9_.-]{1,64}:)?\d{1,18}>#\d{1,18}>|<Th:[A-Za-z0-9_.-]{1,64}#<Ref-(?:[A-Za-z0-9_.-]{1,64}:)?\d{1,18}>#\d{1,18}>)`)
	reAutolink   = regexp.MustCompile(`^<((?:https?|mailto):[^\s<>"]{1,1000})>`)
)

// safeURL 은 외부 링크로 허용되는 주소만 정규화해 반환한다.
func safeURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 2000 || strings.ContainsAny(raw, "\x00\n\r\t <>\"'`") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return "", false
		}
	case "mailto":
	default:
		return "", false
	}
	return u.String(), true
}

func (rd *renderer) text(s string) { rd.sb.WriteString(html.EscapeString(s)) }

var pairs = []struct{ delim, tag string }{
	{"**", "strong"}, {"~~", "del"}, {"==", "mark"}, {",,", "sub"}, {"^", "sup"}, {"*", "em"}, {"_", "em"},
}

func (rd *renderer) inline(s string, depth int) {
	if depth > 8 {
		rd.text(s)
		return
	}
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			if s[i+1] == '\n' {
				rd.w("<br>\n")
				i += 2
				continue
			}
			if strings.IndexByte("\\`*_{}[]()#+-.!|~=^,<>:", s[i+1]) >= 0 {
				rd.text(s[i+1 : i+2])
				i += 2
				continue
			}
		case c == '\n':
			if i >= 2 && s[i-2:i] == "  " {
				rd.w("<br>")
			}
			rd.w("\n")
			i++
			continue
		case c == '`':
			n := 0
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			fence := s[i : i+n]
			if end := strings.Index(s[i+n:], fence); end >= 0 {
				rd.w("<code>")
				rd.text(strings.TrimSpace(s[i+n : i+n+end]))
				rd.w("</code>")
				i += n + end + n
				continue
			}
			rd.text(fence)
			i += n
			continue
		case strings.HasPrefix(s[i:], "[["):
			if end := strings.Index(s[i+2:], "]]"); end >= 0 {
				rd.wikiRef(s[i+2 : i+2+end])
				i += 2 + end + 2
				continue
			}
		case strings.HasPrefix(s[i:], "!["):
			if alt, dest, n, ok := linkParts(s[i+1:]); ok {
				rd.image(alt, dest)
				i += 1 + n
				continue
			}
		case c == '[':
			if label, dest, n, ok := linkParts(s[i:]); ok {
				if u, ok := safeURL(dest); ok {
					rd.w(`<a class="mb-ext" href="` + html.EscapeString(u) + `" rel="noopener noreferrer nofollow">`)
					rd.inline(label, depth+1)
					rd.w(`</a>`)
				} else {
					rd.inline(label, depth+1)
				}
				i += n
				continue
			}
		case c == '<':
			if m := reAutolink.FindStringSubmatch(s[i:]); m != nil {
				if u, ok := safeURL(m[1]); ok {
					rd.w(`<a class="mb-ext" href="` + html.EscapeString(u) + `" rel="noopener noreferrer nofollow">` + html.EscapeString(m[1]) + `</a>`)
					i += len(m[0])
					continue
				}
			}
			if m := reIndexToken.FindString(s[i:]); m != "" {
				if href, ok := rd.r.BareIndex(m); ok {
					rd.w(`<a class="mb-idx" href="` + html.EscapeString(href) + `">` + html.EscapeString(m) + `</a>`)
				} else {
					rd.text(m)
				}
				i += len(m)
				continue
			}
		}
		// 강조 쌍
		matched := false
		for _, p := range pairs {
			if !strings.HasPrefix(s[i:], p.delim) {
				continue
			}
			if p.delim == "_" && i > 0 && isWord(s[i-1]) { // snake_case 보호
				continue
			}
			rest := s[i+len(p.delim):]
			if rest == "" || rest[0] == ' ' || rest[0] == '\n' {
				continue
			}
			end := strings.Index(rest, p.delim)
			if p.delim == "*" { // "**" 와 겹치지 않게
				for end >= 0 && end+1 < len(rest) && rest[end+1] == '*' {
					nx := strings.Index(rest[end+2:], "*")
					if nx < 0 {
						end = -1
						break
					}
					end += 2 + nx
				}
			}
			if end <= 0 || rest[end-1] == ' ' {
				continue
			}
			if p.delim == "_" && end+1 < len(rest) && isWord(rest[end+1]) {
				continue
			}
			rd.w("<" + p.tag + ">")
			rd.inline(rest[:end], depth+1)
			rd.w("</" + p.tag + ">")
			i += len(p.delim) + end + len(p.delim)
			matched = true
			break
		}
		if matched {
			continue
		}
		// 다음 특수 문자까지 한 번에 출력
		j := i + 1
		for j < len(s) && strings.IndexByte("\\\n`[!<*_~=,^", s[j]) < 0 {
			j++
		}
		rd.text(s[i:j])
		i = j
	}
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// linkParts 는 "[label](dest)" 를 해석한다. n 은 소비한 바이트 수.
func linkParts(s string) (label, dest string, n int, ok bool) {
	if len(s) < 4 || s[0] != '[' {
		return
	}
	depth := 0
	for i := 0; i < len(s) && i < 4096; i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				if i+1 < len(s) && s[i+1] == '(' {
					end := strings.IndexByte(s[i+2:], ')')
					if end < 0 || end > 2048 {
						return
					}
					return s[1:i], s[i+2 : i+2+end], i + 3 + end, true
				}
				return
			}
		case '\n':
			if depth > 0 && i > 0 && s[i-1] == '\n' {
				return
			}
		}
	}
	return
}

func (rd *renderer) wikiRef(inner string) {
	target, text, hasText := strings.Cut(inner, "|")
	ref, ok := parseTarget(target)
	display := strings.TrimSpace(text)
	if !hasText || display == "" {
		display = strings.TrimSpace(target)
	}
	if !ok {
		rd.text("[[" + inner + "]]")
		return
	}
	if ref.Kind == RefDoc && ref.Doc != "" {
		rd.res.Links = append(rd.res.Links, LinkRef{Doc: ref.Doc, Weight: rd.weight})
	}
	if href, ok := rd.r.Link(ref); ok {
		cls := "mb-wiki"
		if ref.Kind == RefUser {
			cls = "mb-user"
		}
		rd.w(`<a class="` + cls + `" href="` + html.EscapeString(href) + `">`)
		rd.inline(display, 8) // 링크 안에서는 추가 해석 최소화
		rd.w(`</a>`)
		return
	}
	// 참조 권한이 없으면 문법에 맞아도 일반 텍스트
	rd.text(display)
}

func (rd *renderer) image(alt, dest string) {
	if src, ok := rd.r.Image(strings.TrimSpace(dest)); ok {
		rd.w(`<img src="` + html.EscapeString(src) + `" alt="` + html.EscapeString(alt) + `" loading="lazy" decoding="async">`)
		return
	}
	if u, ok := safeURL(dest); ok {
		// 외부 이미지는 불러오지 않는다(열람자 추적 방지). 링크로만 제공.
		rd.w(`<a class="mb-ext" href="` + html.EscapeString(u) + `" rel="noopener noreferrer nofollow">[이미지: ` + html.EscapeString(alt) + `]</a>`)
		return
	}
	rd.text("[이미지: " + alt + "]")
}

// --- 코드 블록·특수 펜스 ---

func (rd *renderer) code(b *Block) {
	info := b.Info
	kind, view, _ := strings.Cut(info, "-")
	switch {
	case info == "html":
		rd.w(`<div class="mb-html">` + SanitizeHTML(b.Text, rd.r) + `</div>`)
		return
	case (kind == "json" || kind == "xml" || kind == "yaml" || kind == "toml") && (view == "tree" || view == "graph"):
		root, err := ParseData(kind, b.Text)
		if err != nil {
			rd.w(`<div class="mb-error">` + html.EscapeString(kind+" 해석 오류: "+err.Error()) + `</div>`)
			break
		}
		if view == "tree" {
			rd.w(TreeHTML(root))
		} else {
			rd.w(TreeSVG(root))
		}
		return
	case info == "chart":
		rd.diagram(ChartSVG(b.Text))
		return
	case info == "flow":
		rd.diagram(FlowSVG(b.Text))
		return
	case info == "venn":
		rd.diagram(VennSVG(b.Text))
		return
	case info == "er":
		rd.diagram(ERSVG(b.Text))
		return
	}
	cls := ""
	if info != "" {
		cls = ` class="language-` + html.EscapeString(info) + `"`
	}
	rd.w("<pre><code" + cls + ">")
	rd.text(b.Text)
	rd.w("</code></pre>\n")
}

func (rd *renderer) diagram(svg string, err error) {
	if err != nil {
		rd.w(`<div class="mb-error">` + html.EscapeString("다이어그램 오류: "+err.Error()) + `</div>`)
		return
	}
	rd.w(`<figure class="mb-diagram">` + svg + `</figure>`)
}
