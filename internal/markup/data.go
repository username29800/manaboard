package markup

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"strconv"
	"strings"
)

// DataKind 는 데이터 노드 종류.
type DataKind uint8

const (
	DObject DataKind = iota + 1
	DArray
	DScalar
)

// DataNode 는 구조화 데이터(JSON/XML/YAML/TOML)의 공통 트리. 키 순서를 보존한다.
type DataNode struct {
	Key      string
	Kind     DataKind
	Value    string // 스칼라 값(문자열 표현)
	Type     string // string|number|bool|null|element|attr|text …
	Children []*DataNode
}

const maxDataNodes = 5000

var errTooBig = errors.New("데이터가 너무 큽니다")

func countNodes(n *DataNode) int {
	c := 1
	for _, ch := range n.Children {
		c += countNodes(ch)
	}
	return c
}

// ParseData 는 kind(json|xml|yaml|toml) 원문을 트리로 해석한다.
func ParseData(kind, src string) (*DataNode, error) {
	var n *DataNode
	var err error
	switch kind {
	case "json":
		n, err = parseJSON(src)
	case "xml":
		n, err = parseXML(src)
	case "yaml":
		n, err = ParseYAML(src)
	case "toml":
		n, err = ParseTOML(src)
	default:
		return nil, fmt.Errorf("unknown data kind %q", kind)
	}
	if err != nil {
		return nil, err
	}
	if countNodes(n) > maxDataNodes {
		return nil, errTooBig
	}
	return n, nil
}

func parseJSON(src string) (*DataNode, error) {
	dec := json.NewDecoder(strings.NewReader(src))
	dec.UseNumber()
	count := 0
	var val func(key string, depth int) (*DataNode, error)
	val = func(key string, depth int) (*DataNode, error) {
		count++
		if count > maxDataNodes || depth > 64 {
			return nil, errTooBig
		}
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case json.Delim:
			n := &DataNode{Key: key}
			if t == '{' {
				n.Kind = DObject
				for dec.More() {
					kt, err := dec.Token()
					if err != nil {
						return nil, err
					}
					k, _ := kt.(string)
					c, err := val(k, depth+1)
					if err != nil {
						return nil, err
					}
					n.Children = append(n.Children, c)
				}
			} else {
				n.Kind = DArray
				for i := 0; dec.More(); i++ {
					c, err := val("["+strconv.Itoa(i)+"]", depth+1)
					if err != nil {
						return nil, err
					}
					n.Children = append(n.Children, c)
				}
			}
			if _, err := dec.Token(); err != nil { // 닫는 괄호
				return nil, err
			}
			return n, nil
		case string:
			return &DataNode{Key: key, Kind: DScalar, Value: t, Type: "string"}, nil
		case json.Number:
			return &DataNode{Key: key, Kind: DScalar, Value: t.String(), Type: "number"}, nil
		case bool:
			return &DataNode{Key: key, Kind: DScalar, Value: strconv.FormatBool(t), Type: "bool"}, nil
		case nil:
			return &DataNode{Key: key, Kind: DScalar, Value: "null", Type: "null"}, nil
		}
		return nil, errors.New("unexpected token")
	}
	n, err := val("(root)", 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return n, nil
}

func parseXML(src string) (*DataNode, error) {
	dec := xml.NewDecoder(strings.NewReader(src))
	dec.Strict = true
	dec.Entity = map[string]string{} // 외부/사용자 정의 엔티티 확장 없음 (XXE·billion laughs 방지)
	root := &DataNode{Key: "(document)", Kind: DObject}
	stack := []*DataNode{root}
	count := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		count++
		if count > maxDataNodes || len(stack) > 64 {
			return nil, errTooBig
		}
		top := stack[len(stack)-1]
		switch t := tok.(type) {
		case xml.StartElement:
			n := &DataNode{Key: "<" + t.Name.Local + ">", Kind: DObject, Type: "element"}
			for _, a := range t.Attr {
				n.Children = append(n.Children, &DataNode{Key: "@" + a.Name.Local, Kind: DScalar, Value: a.Value, Type: "attr"})
			}
			top.Children = append(top.Children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); s != "" {
				top.Children = append(top.Children, &DataNode{Key: "#text", Kind: DScalar, Value: s, Type: "text"})
			}
		case xml.Directive:
			if bytes.Contains(bytes.ToUpper(t), []byte("ENTITY")) {
				return nil, errors.New("XML entity declarations are not allowed")
			}
		}
	}
	if len(root.Children) == 1 {
		return root.Children[0], nil
	}
	return root, nil
}

// TreeHTML 은 접을 수 있는 트리(details/summary)로 렌더링한다. 스크립트 없이 동작한다.
func TreeHTML(n *DataNode) string {
	var sb strings.Builder
	sb.WriteString(`<div class="mb-tree">`)
	var walk func(n *DataNode, depth int)
	walk = func(n *DataNode, depth int) {
		key := html.EscapeString(n.Key)
		if n.Kind == DScalar {
			sb.WriteString(`<li><span class="mb-k">` + key + `</span>: <span class="mb-v mb-t-` + html.EscapeString(n.Type) + `">` + html.EscapeString(n.Value) + `</span></li>`)
			return
		}
		open := ""
		if depth < 3 {
			open = " open"
		}
		badge := "{" + strconv.Itoa(len(n.Children)) + "}"
		if n.Kind == DArray {
			badge = "[" + strconv.Itoa(len(n.Children)) + "]"
		}
		sb.WriteString(`<li><details` + open + `><summary><span class="mb-k">` + key + `</span> <span class="mb-badge">` + badge + `</span></summary><ul>`)
		for _, c := range n.Children {
			walk(c, depth+1)
		}
		sb.WriteString(`</ul></details></li>`)
	}
	sb.WriteString("<ul>")
	walk(n, 0)
	sb.WriteString("</ul></div>")
	return sb.String()
}
