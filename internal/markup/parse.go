package markup

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// BlockKind 는 블록 종류.
type BlockKind uint8

const (
	BParagraph BlockKind = iota + 1
	BHeading
	BQuote
	BList
	BCode
	BRule
	BTable
	BTOC
	BEmbed
)

// Block 은 블록 노드.
type Block struct {
	Kind     BlockKind
	Level    int    // 제목 수준
	ID       string // 제목 ID (단락 ID)
	Text     string // 문단/제목/표 셀 원문(인라인 미해석)
	Info     string // 코드 펜스 정보 문자열
	Ordered  bool
	Start    int
	Items    []ListItem
	Children []*Block // 인용
	Header   []string
	Align    []string
	Rows     [][]string
	Target   string // 임베딩 대상
	Section  string // 이 블록이 속한 단락 ID ("" = 첫 제목 이전)
}

// ListItem 은 목록 항목.
type ListItem struct {
	Task int // 0 없음, 1 미완료, 2 완료
	Text string
	Sub  []*Block
}

// Heading 은 목차 항목.
type Heading struct {
	Level int
	ID    string
	Text  string
}

// Document 는 파싱 결과.
type Document struct {
	Blocks   []*Block
	Headings []Heading
}

var (
	reHeading  = regexp.MustCompile(`^(#{1,6})[ \t]+(.*?)(?:[ \t]+\{#([A-Za-z0-9_-]{1,64})\})?[ \t#]*$`)
	reFence    = regexp.MustCompile("^(`{3,}|~{3,})[ \t]*([A-Za-z0-9_+.-]*)[ \t]*$")
	reRule     = regexp.MustCompile(`^(?:-[ \t]*){3,}$|^(?:\*[ \t]*){3,}$|^(?:_[ \t]*){3,}$`)
	reBullet   = regexp.MustCompile(`^([ \t]*)([-*+])[ \t]+(.*)$`)
	reOrdered  = regexp.MustCompile(`^([ \t]*)(\d{1,9})[.)][ \t]+(.*)$`)
	reTask     = regexp.MustCompile(`^\[([ xX])\][ \t]+(.*)$`)
	reTableSep = regexp.MustCompile(`^\|?[ \t]*:?-{1,}:?[ \t]*(\|[ \t]*:?-{1,}:?[ \t]*)*\|?[ \t]*$`)
	reEmbed    = regexp.MustCompile(`^\{\{([^{}\n]{1,256})\}\}$`)
	reSlugBad  = regexp.MustCompile(`[^\p{L}\p{N}_-]+`)
)

type parser struct {
	lim   Limits
	nodes int
}

// Parse 는 원문을 블록 트리로 해석한다. 크기 초과분은 잘린다.
func Parse(src string, lim Limits) *Document {
	if len(src) > lim.MaxSourceBytes {
		src = src[:lim.MaxSourceBytes]
	}
	if !utf8.ValidString(src) {
		src = strings.ToValidUTF8(src, "\uFFFD")
	}
	src = strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\r", "\n")
	p := &parser{lim: lim}
	doc := &Document{Blocks: p.blocks(strings.Split(src, "\n"), 0)}
	// 단락 ID 부여와 목차
	seen := map[string]int{}
	section := ""
	var walk func(bs []*Block)
	walk = func(bs []*Block) {
		for _, b := range bs {
			if b.Kind == BHeading {
				if b.ID == "" {
					b.ID = slug(b.Text)
				}
				if n := seen[b.ID]; n > 0 {
					b.ID = b.ID + "-" + itoa(n)
				}
				seen[b.ID]++
				section = b.ID
				doc.Headings = append(doc.Headings, Heading{Level: b.Level, ID: b.ID, Text: b.Text})
			}
			b.Section = section
		}
	}
	walk(doc.Blocks)
	return doc
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for n > 0 || i == len(b) {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(stripInline(s)))
	s = reSlugBad.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "section"
	}
	if len(s) > 64 {
		s = strings.TrimRight(s[:64], "-")
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// stripInline 은 인라인 문법 기호를 대략 제거한다(슬러그·목차용).
func stripInline(s string) string {
	r := strings.NewReplacer("**", "", "__", "", "~~", "", "==", "", "`", "", "[[", "", "]]", "", "*", "", "_", "")
	return r.Replace(s)
}

func indentOf(s string) int {
	n := 0
	for _, r := range s {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func (p *parser) blocks(lines []string, depth int) []*Block {
	if depth > p.lim.MaxDepth {
		return []*Block{{Kind: BParagraph, Text: strings.Join(lines, "\n")}}
	}
	var out []*Block
	var para []string
	flush := func() {
		if len(para) > 0 {
			out = append(out, &Block{Kind: BParagraph, Text: strings.Join(para, "\n")})
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		p.nodes++
		if p.nodes > p.lim.MaxNodes {
			flush()
			out = append(out, &Block{Kind: BParagraph, Text: "…"})
			return out
		}
		line := lines[i]
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			flush()
		case reFence.MatchString(trim) && indentOf(line) < 4:
			flush()
			m := reFence.FindStringSubmatch(trim)
			var body []string
			j := i + 1
			for ; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if strings.HasPrefix(t, m[1][:3]) && strings.Trim(t, m[1][:1]) == "" && len(t) >= len(m[1]) {
					break
				}
				body = append(body, lines[j])
			}
			out = append(out, &Block{Kind: BCode, Info: strings.ToLower(m[2]), Text: strings.Join(body, "\n")})
			i = j
		case reHeading.MatchString(trim):
			flush()
			m := reHeading.FindStringSubmatch(trim)
			out = append(out, &Block{Kind: BHeading, Level: len(m[1]), Text: m[2], ID: m[3]})
		case reRule.MatchString(trim):
			flush()
			out = append(out, &Block{Kind: BRule})
		case strings.EqualFold(trim, "[TOC]"):
			flush()
			out = append(out, &Block{Kind: BTOC})
		case reEmbed.MatchString(trim):
			flush()
			out = append(out, &Block{Kind: BEmbed, Target: strings.TrimSpace(reEmbed.FindStringSubmatch(trim)[1])})
		case strings.HasPrefix(trim, ">"):
			flush()
			var q []string
			j := i
			for ; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if !strings.HasPrefix(t, ">") {
					break
				}
				t = strings.TrimPrefix(t, ">")
				q = append(q, strings.TrimPrefix(t, " "))
			}
			out = append(out, &Block{Kind: BQuote, Children: p.blocks(q, depth+1)})
			i = j - 1
		case reBullet.MatchString(line) || reOrdered.MatchString(line):
			flush()
			b, n := p.list(lines[i:], depth)
			out = append(out, b)
			i += n - 1
		case strings.Contains(trim, "|") && i+1 < len(lines) && reTableSep.MatchString(strings.TrimSpace(lines[i+1])):
			flush()
			b, n := table(lines[i:])
			out = append(out, b)
			i += n - 1
		default:
			para = append(para, line)
		}
	}
	flush()
	return out
}

func (p *parser) list(lines []string, depth int) (*Block, int) {
	first := lines[0]
	b := &Block{Kind: BList}
	baseIndent := indentOf(first)
	if m := reOrdered.FindStringSubmatch(first); m != nil {
		b.Ordered = true
		b.Start = atoi(m[2])
	}
	match := func(l string) (string, bool) {
		if b.Ordered {
			if m := reOrdered.FindStringSubmatch(l); m != nil && indentOf(l) == baseIndent {
				return m[3], true
			}
		} else if m := reBullet.FindStringSubmatch(l); m != nil && indentOf(l) == baseIndent {
			return m[3], true
		}
		return "", false
	}
	n := 0
	for n < len(lines) {
		text, ok := match(lines[n])
		if !ok {
			break
		}
		item := ListItem{Text: text}
		if m := reTask.FindStringSubmatch(text); m != nil {
			item.Task, item.Text = 1, m[2]
			if m[1] != " " {
				item.Task = 2
			}
		}
		n++
		var sub []string
		for n < len(lines) {
			l := lines[n]
			if strings.TrimSpace(l) == "" {
				// 빈 줄 다음에 더 들여쓴 줄이 오면 같은 항목
				if n+1 < len(lines) && indentOf(lines[n+1]) > baseIndent && strings.TrimSpace(lines[n+1]) != "" {
					sub = append(sub, "")
					n++
					continue
				}
				break
			}
			if indentOf(l) > baseIndent {
				sub = append(sub, l)
				n++
				continue
			}
			if _, ok := match(l); ok {
				break
			}
			// 들여쓰지 않은 이어지는 줄 = 항목 텍스트 계속 (게으른 연속)
			if !reBullet.MatchString(l) && !reOrdered.MatchString(l) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				item.Text += "\n" + strings.TrimSpace(l)
				n++
				continue
			}
			break
		}
		if len(sub) > 0 {
			cut := 1 << 30
			for _, l := range sub {
				if strings.TrimSpace(l) != "" {
					cut = min(cut, indentOf(l))
				}
			}
			for k, l := range sub {
				sub[k] = dedent(l, cut)
			}
			item.Sub = p.blocks(sub, depth+1)
		}
		b.Items = append(b.Items, item)
	}
	return b, max(n, 1)
}

func dedent(l string, n int) string {
	for n > 0 && len(l) > 0 && (l[0] == ' ' || l[0] == '\t') {
		if l[0] == '\t' {
			n -= 4
		} else {
			n--
		}
		l = l[1:]
	}
	return l
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 1e8 {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func splitRow(l string) []string {
	l = strings.TrimSpace(l)
	l = strings.TrimPrefix(l, "|")
	l = strings.TrimSuffix(l, "|")
	var cells []string
	var cur strings.Builder
	esc := false
	for _, r := range l {
		switch {
		case esc:
			if r != '|' {
				cur.WriteRune('\\')
			}
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			esc = true
		case r == '|':
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

func table(lines []string) (*Block, int) {
	b := &Block{Kind: BTable, Header: splitRow(lines[0])}
	for _, c := range splitRow(lines[1]) {
		switch {
		case strings.HasPrefix(c, ":") && strings.HasSuffix(c, ":"):
			b.Align = append(b.Align, "center")
		case strings.HasSuffix(c, ":"):
			b.Align = append(b.Align, "right")
		case strings.HasPrefix(c, ":"):
			b.Align = append(b.Align, "left")
		default:
			b.Align = append(b.Align, "")
		}
	}
	n := 2
	for ; n < len(lines) && n < 10_002; n++ {
		t := strings.TrimSpace(lines[n])
		if t == "" || !strings.Contains(t, "|") {
			break
		}
		row := splitRow(t)
		for len(row) < len(b.Header) {
			row = append(row, "")
		}
		b.Rows = append(b.Rows, row[:len(b.Header)])
	}
	return b, n
}

// AssignSectionIDs 는 ID 가 없는 제목 줄에 무작위 안정 ID({#s-xxxxxxxx})를 붙인 원문을 반환한다.
// 저장 시 호출해, 제목을 고쳐도 단락 ID(=단락 권한의 대상)가 유지되게 한다.
func AssignSectionIDs(src string) string {
	lines := strings.Split(NormalizeNewlines(src), "\n")
	inFence := ""
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if m := reFence.FindStringSubmatch(t); m != nil {
			if inFence == "" {
				inFence = m[1][:1]
			} else if strings.HasPrefix(t, strings.Repeat(inFence, 3)) {
				inFence = ""
			}
			continue
		}
		if inFence != "" {
			continue
		}
		if m := reHeading.FindStringSubmatch(t); m != nil && m[3] == "" {
			var r [4]byte
			rand.Read(r[:])
			lines[i] = strings.TrimRight(l, " \t#") + " {#s-" + hex.EncodeToString(r[:]) + "}"
		}
	}
	return strings.Join(lines, "\n")
}

var (
	reWikiRef  = regexp.MustCompile(`\[\[([^\[\]|\n]{1,256})(?:\|[^\]\n]*)?\]\]`)
	reCodeSpan = regexp.MustCompile("`+[^`]*`+")
)

// ExtractLinks 는 렌더링 없이 원문에서 나가는 문서 링크([[문서]], [[문서#단락]])와 위치 가중치를 뽑는다
// (가중 링크 그래프 계산용). 코드 블록·코드 스팬 안은 무시한다. 임베딩({{문서}})도 본문 링크로 센다.
func ExtractLinks(src string) []LinkRef {
	d := Parse(src, DefaultLimits)
	var out []LinkRef
	add := func(text string, w float64) {
		text = reCodeSpan.ReplaceAllString(text, "")
		for _, m := range reWikiRef.FindAllStringSubmatch(text, -1) {
			if ref, ok := parseTarget(m[1]); ok && ref.Kind == RefDoc && ref.Doc != "" {
				out = append(out, LinkRef{Doc: ref.Doc, Weight: w})
			}
		}
	}
	var walk func(bs []*Block, w float64)
	walk = func(bs []*Block, w float64) {
		for _, b := range bs {
			switch b.Kind {
			case BHeading:
				add(b.Text, WeightHeading)
			case BParagraph:
				add(b.Text, w)
			case BQuote:
				walk(b.Children, WeightQuote)
			case BList:
				for _, it := range b.Items {
					add(it.Text, w)
					walk(it.Sub, w)
				}
			case BTable:
				for _, h := range b.Header {
					add(h, w)
				}
				for _, r := range b.Rows {
					for _, c := range r {
						add(c, w)
					}
				}
			case BEmbed:
				if ref, ok := parseTarget(b.Target); ok && ref.Kind == RefDoc && ref.Doc != "" {
					out = append(out, LinkRef{Doc: ref.Doc, Weight: w})
				}
			}
		}
	}
	walk(d.Blocks, WeightBody)
	return out
}

// NormalizeNewlines 는 CRLF·CR 줄바꿈을 LF 로 바꾼다. 브라우저는 textarea 를 CRLF 로 보내므로, 저장 전에
// 반드시 거쳐야 제목 줄 끝의 \r 뒤에 단락 ID 가 붙는 일이 없다.
func NormalizeNewlines(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// SplitSections 는 원문을 단락 ID → 그 단락의 원문으로 나눈다(코드 펜스 안의 '#' 줄은 제목이 아님).
// 첫 제목 이전 부분은 "" 키. 단락별 쓰기 권한 검사에 쓴다.
func SplitSections(src string) map[string]string {
	out := map[string]string{}
	eachSectionLine(src, func(sec, line string) { out[sec] += line + "\n" })
	return out
}

// FilterSections 는 visible 이 거짓인 단락의 줄을 뺀 원문을 돌려준다(권한별 비교·검색용).
func FilterSections(src string, visible func(sec string) bool) string {
	var b strings.Builder
	eachSectionLine(src, func(sec, line string) {
		if visible(sec) {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	})
	return b.String()
}

// eachSectionLine 은 줄마다 그 줄이 속한 단락 ID 와 함께 fn 을 부른다.
func eachSectionLine(src string, fn func(sec, line string)) {
	cur, inFence := "", ""
	seen := map[string]int{}
	for _, line := range strings.Split(NormalizeNewlines(src), "\n") {
		t := strings.TrimSpace(line)
		if m := reFence.FindStringSubmatch(t); m != nil {
			if inFence == "" {
				inFence = m[1][:1]
			} else if strings.HasPrefix(t, strings.Repeat(inFence, 3)) {
				inFence = ""
			}
		} else if inFence == "" {
			if m := reHeading.FindStringSubmatch(t); m != nil {
				id := m[3]
				if id == "" {
					id = slug(m[2])
				}
				if n := seen[id]; n > 0 {
					id += "-" + itoa(n)
				}
				seen[id]++
				cur = id
			}
		}
		fn(cur, line)
	}
}
