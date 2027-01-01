package markup

import (
	"html"
	"regexp"
	"strings"
)

// 허용 목록 기반 HTML sanitizer. 외부 HTML 파서(golang.org/x/net/html)를 쓸 수 없으므로 보수적인
// 자체 토크나이저를 쓴다: 허용된 태그·속성만 정규형으로 다시 쓰고, 나머지는 텍스트로 이스케이프한다.
// 출력은 항상 올바르게 중첩·종료된다. 스크립트, 스타일, 이벤트 속성, 프레임, 폼, SVG/MathML 은 전면 금지.

var allowedTags = map[string]bool{
	"p": true, "br": true, "b": true, "i": true, "u": true, "s": true, "em": true, "strong": true,
	"sub": true, "sup": true, "span": true, "div": true, "ul": true, "ol": true, "li": true,
	"table": true, "thead": true, "tbody": true, "tfoot": true, "tr": true, "th": true, "td": true, "caption": true,
	"blockquote": true, "pre": true, "code": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"hr": true, "a": true, "img": true, "small": true, "mark": true, "abbr": true, "details": true, "summary": true,
	"dl": true, "dt": true, "dd": true, "kbd": true, "samp": true, "var": true, "q": true, "cite": true, "del": true, "ins": true,
	"figure": true, "figcaption": true, "ruby": true, "rt": true, "rp": true, "wbr": true,
}

var voidTags = map[string]bool{"br": true, "hr": true, "img": true, "wbr": true}

// 내용까지 통째로 버리는 태그.
var dropWithContent = map[string]bool{
	"script": true, "style": true, "iframe": true, "object": true, "embed": true, "svg": true, "math": true,
	"template": true, "noscript": true, "textarea": true, "select": true, "frameset": true, "frame": true,
	"noembed": true, "noframes": true, "xmp": true, "plaintext": true, "title": true, "head": true,
}

var allowedAttrs = map[string]map[string]bool{
	"*":       {"title": true, "lang": true, "dir": true},
	"a":       {"href": true},
	"img":     {"src": true, "alt": true, "width": true, "height": true},
	"td":      {"colspan": true, "rowspan": true},
	"th":      {"colspan": true, "rowspan": true, "scope": true},
	"ol":      {"start": true, "reversed": true},
	"details": {"open": true},
	"abbr":    {"title": true},
	"q":       {"cite": false},
}

var (
	reTagName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,15}`)
	reAttr    = regexp.MustCompile(`^[\s/]*([a-zA-Z_:][-a-zA-Z0-9_:.]{0,63})(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+)))?`)
	reNumber  = regexp.MustCompile(`^\d{1,4}$`)
	reEntity  = regexp.MustCompile(`^&(?:[a-zA-Z][a-zA-Z0-9]{1,31}|#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6});`)
)

type sanitizer struct {
	r     Resolver
	sb    strings.Builder
	stack []string
}

// SanitizeHTML 은 허용 목록을 통과한 HTML 만 반환한다. r 은 이미지 주소 해석에 쓰인다(nil 가능).
func SanitizeHTML(src string, r Resolver) string {
	if len(src) > DefaultLimits.MaxSourceBytes {
		src = src[:DefaultLimits.MaxSourceBytes]
	}
	s := &sanitizer{r: r}
	s.run(src)
	for i := len(s.stack) - 1; i >= 0; i-- {
		s.sb.WriteString("</" + s.stack[i] + ">")
	}
	return s.sb.String()
}

func (s *sanitizer) text(t string) {
	// 올바른 엔티티는 그대로 두고 나머지 특수 문자는 이스케이프
	for len(t) > 0 {
		i := strings.IndexAny(t, "&<>\"'")
		if i < 0 {
			s.sb.WriteString(t)
			return
		}
		s.sb.WriteString(t[:i])
		if t[i] == '&' {
			if m := reEntity.FindString(t[i:]); m != "" {
				// 실제 문자로 해석한 뒤 다시 이스케이프 → 이중 해석 공격 방지
				s.sb.WriteString(html.EscapeString(html.UnescapeString(m)))
				t = t[i+len(m):]
				continue
			}
		}
		s.sb.WriteString(html.EscapeString(t[i : i+1]))
		t = t[i+1:]
	}
}

func (s *sanitizer) run(src string) {
	for len(src) > 0 {
		i := strings.IndexByte(src, '<')
		if i < 0 {
			s.text(src)
			return
		}
		s.text(src[:i])
		src = src[i:]
		switch {
		case strings.HasPrefix(src, "<!--"):
			end := strings.Index(src[4:], "-->")
			if end < 0 {
				return
			}
			src = src[4+end+3:]
			continue
		case strings.HasPrefix(src, "<!") || strings.HasPrefix(src, "<?"):
			end := strings.IndexByte(src, '>')
			if end < 0 {
				return
			}
			src = src[end+1:]
			continue
		case strings.HasPrefix(src, "</"):
			name := strings.ToLower(reTagName.FindString(src[2:]))
			end := strings.IndexByte(src, '>')
			if name == "" || end < 0 {
				s.text("<")
				src = src[1:]
				continue
			}
			s.close(name)
			src = src[end+1:]
			continue
		}
		name := strings.ToLower(reTagName.FindString(src[1:]))
		if name == "" {
			s.text("<")
			src = src[1:]
			continue
		}
		rest := src[1+len(name):]
		attrs, n, ok := parseAttrs(rest)
		if !ok {
			s.text("<")
			src = src[1:]
			continue
		}
		src = rest[n:]
		if dropWithContent[name] {
			// 같은 이름의 닫는 태그까지 통째로 버린다(대소문자 무시)
			end := indexFoldASCII(src, "</"+name)
			if end < 0 {
				return
			}
			src = src[end:]
			if gt := strings.IndexByte(src, '>'); gt >= 0 {
				src = src[gt+1:]
			} else {
				return
			}
			continue
		}
		if !allowedTags[name] {
			continue // 태그만 버리고 내용은 유지
		}
		s.open(name, attrs)
	}
}

type attr struct{ k, v string }

// parseAttrs 는 '>' 까지의 속성을 해석한다. n 은 '>' 다음 위치.
func parseAttrs(s string) ([]attr, int, bool) {
	var out []attr
	pos := 0
	for pos < len(s) && pos < 4096 {
		rest := s[pos:]
		trimmed := strings.TrimLeft(rest, " \t\n\r\f/")
		pos += len(rest) - len(trimmed)
		if trimmed == "" {
			return nil, 0, false
		}
		if trimmed[0] == '>' {
			return out, pos + 1, true
		}
		m := reAttr.FindStringSubmatchIndex(trimmed)
		if m == nil {
			return nil, 0, false
		}
		k := strings.ToLower(trimmed[m[2]:m[3]])
		v := ""
		for g := 4; g <= 8; g += 2 {
			if m[g] >= 0 {
				v = trimmed[m[g]:m[g+1]]
			}
		}
		out = append(out, attr{k, html.UnescapeString(v)})
		pos += m[1]
		if len(out) > 32 {
			return nil, 0, false
		}
	}
	return nil, 0, false
}

func (s *sanitizer) open(name string, attrs []attr) {
	if len(s.stack) >= DefaultLimits.MaxDepth*2 {
		return
	}
	s.sb.WriteString("<" + name)
	for _, a := range attrs {
		if !(allowedAttrs["*"][a.k] || allowedAttrs[name][a.k]) {
			continue
		}
		v := a.v
		switch a.k {
		case "href":
			u, ok := safeURL(v)
			if !ok {
				if internal, ok2 := safeInternalPath(v); ok2 {
					u, ok = internal, true
				}
			}
			if !ok {
				continue
			}
			v = u
		case "src":
			if s.r == nil {
				continue
			}
			src, ok := s.r.Image(v)
			if !ok {
				continue
			}
			v = src
		case "width", "height", "colspan", "rowspan", "start":
			if !reNumber.MatchString(v) {
				continue
			}
		case "scope":
			if v != "row" && v != "col" {
				continue
			}
		case "dir":
			if v != "ltr" && v != "rtl" && v != "auto" {
				continue
			}
		}
		if len(v) > 2048 {
			continue
		}
		s.sb.WriteString(" " + a.k + `="` + html.EscapeString(v) + `"`)
	}
	if name == "a" {
		s.sb.WriteString(` rel="noopener noreferrer nofollow"`)
	}
	s.sb.WriteString(">")
	if !voidTags[name] {
		s.stack = append(s.stack, name)
	}
}

func (s *sanitizer) close(name string) {
	for i := len(s.stack) - 1; i >= 0; i-- {
		if s.stack[i] == name {
			for j := len(s.stack) - 1; j >= i; j-- {
				s.sb.WriteString("</" + s.stack[j] + ">")
			}
			s.stack = s.stack[:i]
			return
		}
	}
}

// safeInternalPath 는 같은 사이트 내부 경로(/w/...)만 허용한다. "//host" 같은 프로토콜 상대 주소는 거부.
func safeInternalPath(p string) (string, bool) {
	if !(strings.HasPrefix(p, "/w/") || strings.HasPrefix(p, "/files?")) || strings.ContainsAny(p, "\\\x00\n\r\t \"'<>`") {
		return "", false
	}
	return p, true
}

// indexFoldASCII 는 ASCII 대소문자를 무시하고 sub 의 위치를 찾는다. strings.ToLower 와 달리
// 잘못된 UTF-8 이 섞여 있어도 바이트 위치가 바뀌지 않는다(퍼징으로 발견된 범위 초과 패닉 수정).
func indexFoldASCII(s, sub string) int {
	n := len(sub)
outer:
	for i := 0; i+n <= len(s); i++ {
		for j := 0; j < n; j++ {
			a, b := s[i+j], sub[j]
			if 'A' <= a && a <= 'Z' {
				a += 'a' - 'A'
			}
			if a != b {
				continue outer
			}
		}
		return i
	}
	return -1
}
