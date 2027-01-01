package markup

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ParseTOML 은 시각화용 TOML 부분집합을 해석한다: 주석, key = value(점 키 포함), [table], [[array of tables]],
// 문자열(기본·리터럴·여러 줄 """ ”'), 정수, 실수, 불리언, 날짜/시각(문자열로 보존), 배열, 인라인 테이블.
func ParseTOML(src string) (*DataNode, error) {
	root := &DataNode{Key: "(root)", Kind: DObject}
	cur := root
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	count := 0
	for i := 0; i < len(lines); i++ {
		count++
		if count > maxDataNodes {
			return nil, errTooBig
		}
		no := i + 1
		line := strings.TrimSpace(tomlStripComment(lines[i]))
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "[["):
			if !strings.HasSuffix(line, "]]") {
				return nil, fmt.Errorf("line %d: bad array table header", no)
			}
			path, err := tomlKeyPath(line[2 : len(line)-2])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			parent, err := tomlWalk(root, path[:len(path)-1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			arr := child(parent, path[len(path)-1])
			if arr == nil {
				arr = &DataNode{Key: path[len(path)-1], Kind: DArray}
				parent.Children = append(parent.Children, arr)
			} else if arr.Kind != DArray {
				return nil, fmt.Errorf("line %d: %q is not an array of tables", no, arr.Key)
			}
			cur = &DataNode{Key: "[" + strconv.Itoa(len(arr.Children)) + "]", Kind: DObject}
			arr.Children = append(arr.Children, cur)
		case strings.HasPrefix(line, "["):
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: bad table header", no)
			}
			path, err := tomlKeyPath(line[1 : len(line)-1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			if cur, err = tomlWalk(root, path); err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
		default:
			eq := tomlFindEq(line)
			if eq < 0 {
				return nil, fmt.Errorf("line %d: expected key = value", no)
			}
			path, err := tomlKeyPath(line[:eq])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			val := strings.TrimSpace(line[eq+1:])
			// 여러 줄 문자열 / 여러 줄 배열
			for _, q := range []string{`"""`, `'''`} {
				if strings.HasPrefix(val, q) && (len(val) < 6 || !strings.HasSuffix(val, q)) {
					var parts []string
					parts = append(parts, strings.TrimPrefix(val, q))
					for i++; i < len(lines); i++ {
						if idx := strings.Index(lines[i], q); idx >= 0 {
							parts = append(parts, lines[i][:idx])
							break
						}
						parts = append(parts, lines[i])
					}
					val = q + strings.TrimPrefix(strings.Join(parts, "\n"), "\n") + q
				}
			}
			for strings.HasPrefix(val, "[") && strings.Count(val, "[")-strings.Count(val, "]") > 0 && i+1 < len(lines) {
				i++
				val += "\n" + tomlStripComment(lines[i])
			}
			parent, err := tomlWalk(cur, path[:len(path)-1])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			k := path[len(path)-1]
			if child(parent, k) != nil {
				return nil, fmt.Errorf("line %d: duplicate key %q", no, k)
			}
			n, err := tomlValue(k, val)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", no, err)
			}
			parent.Children = append(parent.Children, n)
		}
	}
	return root, nil
}

func child(n *DataNode, k string) *DataNode {
	for _, c := range n.Children {
		if c.Key == k {
			return c
		}
	}
	return nil
}

// tomlWalk 는 경로의 테이블을 찾거나 만든다. 배열 테이블이면 마지막 원소로 들어간다.
func tomlWalk(n *DataNode, path []string) (*DataNode, error) {
	for _, k := range path {
		c := child(n, k)
		if c == nil {
			c = &DataNode{Key: k, Kind: DObject}
			n.Children = append(n.Children, c)
		}
		if c.Kind == DArray && len(c.Children) > 0 && c.Children[len(c.Children)-1].Kind == DObject {
			c = c.Children[len(c.Children)-1]
		}
		if c.Kind != DObject {
			return nil, fmt.Errorf("%q is not a table", k)
		}
		n = c
	}
	return n, nil
}

func tomlKeyPath(s string) ([]string, error) {
	var out []string
	s = strings.TrimSpace(s)
	for s != "" {
		var k string
		if s[0] == '"' || s[0] == '\'' {
			end := strings.IndexByte(s[1:], s[0])
			if end < 0 {
				return nil, errors.New("unterminated quoted key")
			}
			k, s = s[1:1+end], strings.TrimSpace(s[2+end:])
		} else {
			end := strings.IndexByte(s, '.')
			if end < 0 {
				end = len(s)
			}
			k, s = strings.TrimSpace(s[:end]), s[end:]
			for _, r := range k {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
					return nil, fmt.Errorf("invalid bare key %q", k)
				}
			}
		}
		if k == "" && len(out) == 0 && s == "" {
			return nil, errors.New("empty key")
		}
		out = append(out, k)
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, ".") {
			s = strings.TrimSpace(s[1:])
		} else if s != "" {
			return nil, fmt.Errorf("unexpected %q in key", s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty key")
	}
	return out, nil
}

func tomlFindEq(s string) int {
	inQ := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQ != 0:
			if c == inQ {
				inQ = 0
			}
		case c == '"' || c == '\'':
			inQ = c
		case c == '=':
			return i
		}
	}
	return -1
}

func tomlStripComment(s string) string {
	inQ := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQ != 0:
			if c == '\\' && inQ == '"' {
				i++
			} else if c == inQ {
				inQ = 0
			}
		case c == '"' || c == '\'':
			inQ = c
		case c == '#':
			return s[:i]
		}
	}
	return s
}

func tomlValue(key, v string) (*DataNode, error) {
	switch {
	case strings.HasPrefix(v, `"""`) || strings.HasPrefix(v, `'''`):
		return &DataNode{Key: key, Kind: DScalar, Value: v[3 : len(v)-3], Type: "string"}, nil
	case strings.HasPrefix(v, "[") || strings.HasPrefix(v, "{") || strings.HasPrefix(v, `"`) || strings.HasPrefix(v, "'"):
		f := &flow{s: v, toml: true}
		n, err := f.value(key, 0)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.s[f.i:]) != "" {
			return nil, errors.New("trailing characters after value")
		}
		return n, nil
	case v == "true" || v == "false":
		return &DataNode{Key: key, Kind: DScalar, Value: v, Type: "bool"}, nil
	}
	clean := strings.ReplaceAll(v, "_", "")
	if _, err := strconv.ParseInt(clean, 0, 64); err == nil {
		return &DataNode{Key: key, Kind: DScalar, Value: v, Type: "number"}, nil
	}
	if _, err := strconv.ParseFloat(clean, 64); err == nil || clean == "inf" || clean == "nan" || clean == "+inf" || clean == "-inf" {
		return &DataNode{Key: key, Kind: DScalar, Value: v, Type: "number"}, nil
	}
	if len(v) >= 8 && v[0] >= '0' && v[0] <= '9' && strings.ContainsAny(v, "-:") && !strings.ContainsAny(v, " \t") || (len(v) > 10 && v[10] == ' ') {
		return &DataNode{Key: key, Kind: DScalar, Value: v, Type: "datetime"}, nil
	}
	return nil, fmt.Errorf("invalid value %q", v)
}
