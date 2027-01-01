package markup

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ParseYAML 은 시각화용 YAML 부분집합을 해석한다:
// 블록 매핑/시퀀스(들여쓰기), 따옴표 문자열, 일반 스칼라, 흐름 컬렉션([a, b], {k: v}),
// 블록 스칼라(| >), 주석, 문서 구분선(---). 앵커·별칭·태그·복합 키는 지원하지 않는다(별칭 폭탄 방지).
func ParseYAML(src string) (*DataNode, error) {
	var lines []yline
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		if strings.ContainsRune(raw, '\t') && strings.TrimLeft(raw, " ") != strings.TrimLeft(raw, " \t") {
			return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", i+1)
		}
		t := strings.TrimRight(raw, " ")
		trim := strings.TrimSpace(t)
		if trim == "---" || trim == "..." {
			continue
		}
		lines = append(lines, yline{no: i + 1, indent: len(t) - len(strings.TrimLeft(t, " ")), text: strings.TrimLeft(t, " "), raw: raw})
	}
	p := &yparser{lines: lines}
	p.skipBlank()
	if p.i >= len(p.lines) {
		return &DataNode{Key: "(root)", Kind: DScalar, Value: "null", Type: "null"}, nil
	}
	n, err := p.node("(root)", p.lines[p.i].indent, 0)
	if err != nil {
		return nil, err
	}
	p.skipBlank()
	if p.i < len(p.lines) {
		return nil, fmt.Errorf("line %d: unexpected content", p.lines[p.i].no)
	}
	return n, nil
}

type yline struct {
	no, indent int
	text, raw  string
}

type yparser struct {
	lines []yline
	i     int
	count int
}

func isBlankYAML(t string) bool {
	t = strings.TrimSpace(t)
	return t == "" || strings.HasPrefix(t, "#")
}

func (p *yparser) skipBlank() {
	for p.i < len(p.lines) && isBlankYAML(p.lines[p.i].text) {
		p.i++
	}
}

func (p *yparser) node(key string, indent, depth int) (*DataNode, error) {
	p.count++
	if depth > 64 || p.count > maxDataNodes {
		return nil, errTooBig
	}
	p.skipBlank()
	if p.i >= len(p.lines) {
		return &DataNode{Key: key, Kind: DScalar, Value: "null", Type: "null"}, nil
	}
	l := p.lines[p.i]
	if l.indent < indent {
		return &DataNode{Key: key, Kind: DScalar, Value: "null", Type: "null"}, nil
	}
	if l.text == "-" || strings.HasPrefix(l.text, "- ") {
		return p.seq(key, l.indent, depth)
	}
	if _, _, ok := splitKey(l.text); ok {
		return p.mapping(key, l.indent, depth)
	}
	p.i++
	return yScalar(key, stripComment(l.text))
}

func (p *yparser) seq(key string, indent, depth int) (*DataNode, error) {
	n := &DataNode{Key: key, Kind: DArray}
	for {
		p.skipBlank()
		if p.i >= len(p.lines) {
			break
		}
		l := p.lines[p.i]
		if l.indent != indent || !(l.text == "-" || strings.HasPrefix(l.text, "- ")) {
			if l.indent > indent {
				return nil, fmt.Errorf("line %d: bad indentation", l.no)
			}
			break
		}
		idx := "[" + strconv.Itoa(len(n.Children)) + "]"
		rest := strings.TrimSpace(strings.TrimPrefix(l.text, "-"))
		if rest == "" || strings.HasPrefix(rest, "#") {
			p.i++
			c, err := p.node(idx, indent+1, depth+1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, c)
			continue
		}
		// "- key: value" 처럼 같은 줄에 매핑이 시작되는 경우: 줄을 가상으로 다시 들여쓴다.
		childIndent := indent + (len(l.text) - len(strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")))
		p.lines[p.i] = yline{no: l.no, indent: childIndent, text: rest, raw: l.raw}
		c, err := p.node(idx, childIndent, depth+1)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, c)
	}
	return n, nil
}

func (p *yparser) mapping(key string, indent, depth int) (*DataNode, error) {
	n := &DataNode{Key: key, Kind: DObject}
	seen := map[string]bool{}
	for {
		p.skipBlank()
		if p.i >= len(p.lines) {
			break
		}
		l := p.lines[p.i]
		if l.indent != indent {
			if l.indent > indent {
				return nil, fmt.Errorf("line %d: bad indentation", l.no)
			}
			break
		}
		k, v, ok := splitKey(l.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected 'key: value'", l.no)
		}
		if seen[k] {
			return nil, fmt.Errorf("line %d: duplicate key %q", l.no, k)
		}
		seen[k] = true
		p.i++
		v = stripComment(v)
		switch {
		case v == "":
			// 다음 줄들이 값 (더 깊은 들여쓰기, 또는 같은 들여쓰기의 시퀀스)
			p.skipBlank()
			if p.i < len(p.lines) && (p.lines[p.i].indent > indent || (p.lines[p.i].indent == indent && strings.HasPrefix(p.lines[p.i].text, "- "))) {
				c, err := p.node(k, p.lines[p.i].indent, depth+1)
				if err != nil {
					return nil, err
				}
				n.Children = append(n.Children, c)
			} else {
				n.Children = append(n.Children, &DataNode{Key: k, Kind: DScalar, Value: "null", Type: "null"})
			}
		case v == "|" || v == ">" || v == "|-" || v == ">-":
			var parts []string
			for p.i < len(p.lines) && (p.lines[p.i].indent > indent || strings.TrimSpace(p.lines[p.i].text) == "") {
				parts = append(parts, strings.TrimSpace(p.lines[p.i].raw))
				p.i++
			}
			sep := "\n"
			if v[0] == '>' {
				sep = " "
			}
			n.Children = append(n.Children, &DataNode{Key: k, Kind: DScalar, Value: strings.TrimSpace(strings.Join(parts, sep)), Type: "string"})
		default:
			c, err := yScalar(k, v)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", l.no, err)
			}
			n.Children = append(n.Children, c)
		}
	}
	return n, nil
}

// splitKey 는 "key: value" 를 나눈다(따옴표 키 지원).
func splitKey(t string) (string, string, bool) {
	if strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		return "", "", false
	}
	if t[0] == '"' || t[0] == '\'' {
		end := strings.IndexByte(t[1:], t[0])
		if end < 0 || !strings.HasPrefix(t[2+end:], ":") {
			return "", "", false
		}
		return t[1 : 1+end], strings.TrimSpace(t[3+end:]), true
	}
	for i := 0; i < len(t); i++ {
		if t[i] == ':' && (i+1 == len(t) || t[i+1] == ' ') {
			k := strings.TrimSpace(t[:i])
			if k == "" || strings.ContainsAny(k, "#\"'") {
				return "", "", false
			}
			return k, strings.TrimSpace(t[i+1:]), true
		}
		if t[i] == '#' && i > 0 && t[i-1] == ' ' {
			return "", "", false
		}
	}
	return "", "", false
}

func stripComment(v string) string {
	inQ := byte(0)
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case inQ != 0:
			if c == inQ {
				inQ = 0
			}
		case c == '"' || c == '\'':
			inQ = c
		case c == '#' && (i == 0 || v[i-1] == ' '):
			return strings.TrimSpace(v[:i])
		}
	}
	return strings.TrimSpace(v)
}

func yScalar(key, v string) (*DataNode, error) {
	if v == "" {
		return &DataNode{Key: key, Kind: DScalar, Value: "null", Type: "null"}, nil
	}
	switch v[0] {
	case '&', '*', '!':
		return nil, errors.New("anchors, aliases and tags are not supported")
	case '[', '{':
		f := &flow{s: v}
		n, err := f.value(key, 0)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.s[f.i:]) != "" {
			return nil, errors.New("trailing characters after flow collection")
		}
		return n, nil
	case '"':
		s, err := strconv.Unquote(v)
		if err != nil {
			return nil, fmt.Errorf("bad double-quoted string")
		}
		return &DataNode{Key: key, Kind: DScalar, Value: s, Type: "string"}, nil
	case '\'':
		if len(v) < 2 || v[len(v)-1] != '\'' {
			return nil, fmt.Errorf("bad single-quoted string")
		}
		return &DataNode{Key: key, Kind: DScalar, Value: strings.ReplaceAll(v[1:len(v)-1], "''", "'"), Type: "string"}, nil
	}
	return plainScalar(key, v), nil
}

func plainScalar(key, v string) *DataNode {
	n := &DataNode{Key: key, Kind: DScalar, Value: v, Type: "string"}
	switch strings.ToLower(v) {
	case "null", "~":
		n.Type, n.Value = "null", "null"
	case "true", "false", "yes", "no", "on", "off":
		n.Type = "bool"
	default:
		if _, err := strconv.ParseFloat(strings.ReplaceAll(v, "_", ""), 64); err == nil {
			n.Type = "number"
		}
	}
	return n
}

// flow 는 YAML 흐름 컬렉션 / TOML 배열·인라인 테이블 공용 미니 파서.
type flow struct {
	s     string
	i     int
	toml  bool
	count int
}

func (f *flow) ws() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t' || f.s[f.i] == '\n') {
		f.i++
	}
}

func (f *flow) value(key string, depth int) (*DataNode, error) {
	f.count++
	if depth > 64 || f.count > maxDataNodes {
		return nil, errTooBig
	}
	f.ws()
	if f.i >= len(f.s) {
		return nil, errors.New("unexpected end of value")
	}
	switch f.s[f.i] {
	case '[':
		f.i++
		n := &DataNode{Key: key, Kind: DArray}
		for {
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return n, nil
			}
			c, err := f.value("["+strconv.Itoa(len(n.Children))+"]", depth+1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, c)
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
				continue
			}
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return n, nil
			}
			return nil, errors.New("expected ',' or ']'")
		}
	case '{':
		f.i++
		n := &DataNode{Key: key, Kind: DObject}
		sep := byte(':')
		if f.toml {
			sep = '='
		}
		for {
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return n, nil
			}
			end := strings.IndexByte(f.s[f.i:], sep)
			if end < 0 {
				return nil, errors.New("expected key")
			}
			k := strings.Trim(strings.TrimSpace(f.s[f.i:f.i+end]), `"'`)
			f.i += end + 1
			c, err := f.value(k, depth+1)
			if err != nil {
				return nil, err
			}
			n.Children = append(n.Children, c)
			f.ws()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
				continue
			}
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return n, nil
			}
			return nil, errors.New("expected ',' or '}'")
		}
	case '"', '\'':
		q := f.s[f.i]
		j := f.i + 1
		for j < len(f.s) && f.s[j] != q {
			if f.s[j] == '\\' && q == '"' {
				j++
			}
			j++
		}
		if j >= len(f.s) {
			return nil, errors.New("unterminated string")
		}
		raw := f.s[f.i : j+1]
		f.i = j + 1
		if q == '"' {
			s, err := strconv.Unquote(raw)
			if err != nil {
				return nil, errors.New("bad string escape")
			}
			return &DataNode{Key: key, Kind: DScalar, Value: s, Type: "string"}, nil
		}
		return &DataNode{Key: key, Kind: DScalar, Value: raw[1 : len(raw)-1], Type: "string"}, nil
	}
	j := f.i
	for j < len(f.s) && !strings.ContainsRune(",]}", rune(f.s[j])) {
		j++
	}
	v := strings.TrimSpace(f.s[f.i:j])
	f.i = j
	if v == "" {
		return nil, errors.New("empty value")
	}
	return plainScalar(key, v), nil
}
