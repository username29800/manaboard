package markup

import (
	"errors"
	"fmt"
	"html"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 서버 측 SVG 렌더링. 스크립트·외부 참조·style 속성 없이 프레젠테이션 속성과 클래스만 쓴다
// (CSP style-src 'self' 와 호환, 색은 app.css 의 클래스가 테마별로 정한다).

const fontSize = 13

func textWidth(s string) float64 {
	w := 0.0
	for _, r := range s {
		if r < 0x1100 {
			w += 7.2
		} else {
			w += 13
		}
	}
	return w
}

func esc(s string) string { return html.EscapeString(s) }

func f(x float64) string { return strconv.FormatFloat(math.Round(x*10)/10, 'f', -1, 64) }

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

type svgBuilder struct {
	sb   strings.Builder
	w, h float64
}

func (b *svgBuilder) open(w, h float64, label string) {
	b.w, b.h = w, h
	b.sb.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" class="mb-svg" viewBox="0 0 ` + f(w) + " " + f(h) + `" width="` + f(w) + `" role="img" aria-label="` + esc(label) + `">`)
	b.sb.WriteString(`<defs><marker id="mb-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" class="mb-s-arrow"/></marker></defs>`)
}

func (b *svgBuilder) close() string { b.sb.WriteString("</svg>"); return b.sb.String() }

func (b *svgBuilder) text(x, y float64, s, anchor, cls string) {
	b.sb.WriteString(`<text x="` + f(x) + `" y="` + f(y) + `" text-anchor="` + anchor + `" font-size="` + strconv.Itoa(fontSize) + `" class="` + cls + `">` + esc(s) + `</text>`)
}

func (b *svgBuilder) line(x1, y1, x2, y2 float64, cls string, arrow bool) {
	m := ""
	if arrow {
		m = ` marker-end="url(#mb-arrow)"`
	}
	b.sb.WriteString(`<line x1="` + f(x1) + `" y1="` + f(y1) + `" x2="` + f(x2) + `" y2="` + f(y2) + `" class="` + cls + `"` + m + `/>`)
}

func (b *svgBuilder) rect(x, y, w, h, r float64, cls string) {
	b.sb.WriteString(`<rect x="` + f(x) + `" y="` + f(y) + `" width="` + f(w) + `" height="` + f(h) + `" rx="` + f(r) + `" class="` + cls + `"/>`)
}

// --- 데이터 트리 → 노드 네트워크 ---

// TreeSVG 는 데이터 트리를 왼쪽→오른쪽 노드 네트워크로 그린다.
func TreeSVG(root *DataNode) string {
	type pos struct{ x, y, w float64 }
	const rowH, colGap, maxNodes = 26.0, 40.0, 400
	var leaves float64
	nodes := 0
	pp := map[*DataNode]pos{}
	label := func(n *DataNode) string {
		if n.Kind == DScalar {
			return truncate(n.Key+": "+n.Value, 40)
		}
		return truncate(n.Key, 40)
	}
	// 깊이별 최대 폭
	widths := map[int]float64{}
	var measure func(n *DataNode, d int)
	measure = func(n *DataNode, d int) {
		widths[d] = math.Max(widths[d], textWidth(label(n))+16)
		for _, c := range n.Children {
			measure(c, d+1)
		}
	}
	measure(root, 0)
	xs := map[int]float64{0: 10}
	for d := 1; d < len(widths); d++ {
		xs[d] = xs[d-1] + widths[d-1] + colGap
	}
	var place func(n *DataNode, d int) float64
	place = func(n *DataNode, d int) float64 {
		nodes++
		if len(n.Children) == 0 || nodes > maxNodes {
			y := 10 + leaves*rowH
			leaves++
			pp[n] = pos{xs[d], y, textWidth(label(n)) + 16}
			return y
		}
		var sum float64
		cnt := 0
		for _, c := range n.Children {
			if nodes > maxNodes {
				break
			}
			sum += place(c, d+1)
			cnt++
		}
		y := sum / float64(max(cnt, 1))
		pp[n] = pos{xs[d], y, textWidth(label(n)) + 16}
		return y
	}
	place(root, 0)
	maxX := 0.0
	for _, p := range pp {
		maxX = math.Max(maxX, p.x+p.w)
	}
	var b svgBuilder
	b.open(maxX+10, leaves*rowH+20, "데이터 구조 그래프")
	var edges func(n *DataNode)
	edges = func(n *DataNode) {
		p, ok := pp[n]
		if !ok {
			return
		}
		for _, c := range n.Children {
			if q, ok := pp[c]; ok {
				b.sb.WriteString(`<path d="M` + f(p.x+p.w) + "," + f(p.y+10) + " C" + f(p.x+p.w+colGap/2) + "," + f(p.y+10) + " " + f(q.x-colGap/2) + "," + f(q.y+10) + " " + f(q.x) + "," + f(q.y+10) + `" class="mb-s-edge" fill="none"/>`)
				edges(c)
			}
		}
	}
	edges(root)
	for n, p := range pp {
		cls := "mb-s-node"
		if n.Kind == DScalar {
			cls = "mb-s-leaf"
		}
		b.rect(p.x, p.y, p.w, 20, 4, cls)
		b.text(p.x+8, p.y+14, label(n), "start", "mb-s-text")
	}
	if nodes > maxNodes {
		b.text(10, leaves*rowH+15, "(노드가 많아 일부만 표시)", "start", "mb-s-muted")
	}
	return b.close()
}

// --- 차트 ---

type series struct {
	name string
	vals []float64
}

func parseChart(src string) (typ, title string, labels []string, ss []series, err error) {
	typ = "bar"
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return "", "", nil, nil, fmt.Errorf("expected 'key: value': %q", line)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "type":
			typ = strings.ToLower(v)
		case "title":
			title = v
		case "labels":
			for _, l := range strings.Split(v, ",") {
				labels = append(labels, strings.TrimSpace(l))
			}
		case "series":
			name, data, ok := strings.Cut(v, "=")
			if !ok {
				return "", "", nil, nil, errors.New("series must be 'name = v1, v2, …'")
			}
			s := series{name: strings.TrimSpace(name)}
			for _, x := range strings.Split(data, ",") {
				fv, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
				if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
					return "", "", nil, nil, fmt.Errorf("bad number %q", strings.TrimSpace(x))
				}
				s.vals = append(s.vals, fv)
			}
			ss = append(ss, s)
		default:
			return "", "", nil, nil, fmt.Errorf("unknown key %q", k)
		}
	}
	if len(ss) == 0 {
		return "", "", nil, nil, errors.New("no series")
	}
	if len(ss) > 12 || len(labels) > 200 {
		return "", "", nil, nil, errors.New("too many series or labels")
	}
	n := len(labels)
	for _, s := range ss {
		n = max(n, len(s.vals))
	}
	for len(labels) < n {
		labels = append(labels, strconv.Itoa(len(labels)+1))
	}
	if typ != "bar" && typ != "line" && typ != "pie" {
		return "", "", nil, nil, fmt.Errorf("unknown chart type %q (bar|line|pie)", typ)
	}
	return typ, title, labels, ss, nil
}

func niceStep(span float64) float64 {
	if span <= 0 {
		return 1
	}
	raw := span / 5
	mag := math.Pow(10, math.Floor(math.Log10(raw)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if raw <= m*mag {
			return m * mag
		}
	}
	return 10 * mag
}

// ChartSVG 는 막대·선·원 그래프를 그린다.
func ChartSVG(src string) (string, error) {
	typ, title, labels, ss, err := parseChart(src)
	if err != nil {
		return "", err
	}
	var b svgBuilder
	if typ == "pie" {
		s := ss[0]
		total := 0.0
		for _, v := range s.vals {
			if v < 0 {
				return "", errors.New("pie values must be non-negative")
			}
			total += v
		}
		if total == 0 {
			return "", errors.New("pie total is zero")
		}
		b.open(520, 300, title)
		if title != "" {
			b.text(260, 20, title, "middle", "mb-s-title")
		}
		cx, cy, r := 150.0, 160.0, 110.0
		a0 := -math.Pi / 2
		for i, v := range s.vals {
			a1 := a0 + v/total*2*math.Pi
			large := "0"
			if a1-a0 > math.Pi {
				large = "1"
			}
			x0, y0 := cx+r*math.Cos(a0), cy+r*math.Sin(a0)
			x1, y1 := cx+r*math.Cos(a1), cy+r*math.Sin(a1)
			if v == total {
				b.sb.WriteString(`<circle cx="` + f(cx) + `" cy="` + f(cy) + `" r="` + f(r) + `" class="mb-c` + strconv.Itoa(i%8) + `"/>`)
			} else if v > 0 {
				b.sb.WriteString(`<path d="M` + f(cx) + "," + f(cy) + " L" + f(x0) + "," + f(y0) + " A" + f(r) + "," + f(r) + " 0 " + large + ",1 " + f(x1) + "," + f(y1) + `Z" class="mb-c` + strconv.Itoa(i%8) + `"/>`)
			}
			ly := 60 + float64(i)*20
			b.rect(300, ly-11, 12, 12, 2, "mb-c"+strconv.Itoa(i%8))
			b.text(318, ly, truncate(fmt.Sprintf("%s (%.1f%%)", labels[i], v/total*100), 26), "start", "mb-s-text")
			a0 = a1
		}
		return b.close(), nil
	}
	lo, hi := 0.0, 0.0
	for _, s := range ss {
		for _, v := range s.vals {
			lo, hi = math.Min(lo, v), math.Max(hi, v)
		}
	}
	step := niceStep(hi - lo)
	lo, hi = math.Floor(lo/step)*step, math.Ceil(hi/step)*step
	if hi == lo {
		hi = lo + step
	}
	const left, top, plotH = 60.0, 40.0, 220.0
	plotW := math.Max(300, float64(len(labels))*float64(max(len(ss), 1))*18+40)
	b.open(left+plotW+20, top+plotH+70, title)
	if title != "" {
		b.text((left+plotW)/2, 22, title, "middle", "mb-s-title")
	}
	yOf := func(v float64) float64 { return top + plotH - (v-lo)/(hi-lo)*plotH }
	for v := lo; v <= hi+step/2; v += step {
		y := yOf(v)
		b.line(left, y, left+plotW, y, "mb-s-grid", false)
		b.text(left-6, y+4, strconv.FormatFloat(v, 'g', 6, 64), "end", "mb-s-muted")
	}
	b.line(left, yOf(0), left+plotW, yOf(0), "mb-s-axis", false)
	band := plotW / float64(len(labels))
	for i, l := range labels {
		b.text(left+band*(float64(i)+0.5), top+plotH+18, truncate(l, 12), "middle", "mb-s-text")
	}
	for si, s := range ss {
		cls := "mb-c" + strconv.Itoa(si%8)
		if typ == "bar" {
			bw := band * 0.8 / float64(len(ss))
			for i, v := range s.vals {
				x := left + band*float64(i) + band*0.1 + bw*float64(si)
				y0, y1 := yOf(0), yOf(v)
				b.rect(x, math.Min(y0, y1), bw, math.Abs(y1-y0), 1, cls)
			}
		} else {
			var pts []string
			for i, v := range s.vals {
				pts = append(pts, f(left+band*(float64(i)+0.5))+","+f(yOf(v)))
			}
			b.sb.WriteString(`<polyline points="` + strings.Join(pts, " ") + `" fill="none" class="` + cls + `-line"/>`)
			for _, p := range pts {
				x, y, _ := strings.Cut(p, ",")
				b.sb.WriteString(`<circle cx="` + x + `" cy="` + y + `" r="3" class="` + cls + `"/>`)
			}
		}
		lx := left + float64(si)*110
		b.rect(lx, top+plotH+36, 12, 12, 2, cls)
		b.text(lx+16, top+plotH+46, truncate(s.name, 12), "start", "mb-s-text")
	}
	return b.close(), nil
}

// --- 순서도 ---

type flowNode struct {
	id, label, shape string
	layer, order     int
	x, y, w, h       float64
}

type flowEdge struct {
	from, to, label string
}

func parseFlowNode(tok string) (id, label, shape string, err error) {
	tok = strings.TrimSpace(tok)
	i := strings.IndexAny(tok, "[({")
	if i < 0 {
		return tok, "", "", validID(tok)
	}
	id = strings.TrimSpace(tok[:i])
	rest := tok[i:]
	switch {
	case strings.HasPrefix(rest, "((") && strings.HasSuffix(rest, "))"):
		return id, rest[2 : len(rest)-2], "circle", validID(id)
	case strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]"):
		return id, rest[1 : len(rest)-1], "rect", validID(id)
	case strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")"):
		return id, rest[1 : len(rest)-1], "round", validID(id)
	case strings.HasPrefix(rest, "{") && strings.HasSuffix(rest, "}"):
		return id, rest[1 : len(rest)-1], "diamond", validID(id)
	}
	return "", "", "", fmt.Errorf("bad node %q", tok)
}

func validID(id string) error {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, " \t-[](){}") {
		return fmt.Errorf("bad node id %q", id)
	}
	return nil
}

// FlowSVG 는 순서도를 계층형 배치로 그린다.
//
//	A[시작] --> B{조건?}
//	B -- 예 --> C[처리]
//	B -- 아니오 --> D((끝))
func FlowSVG(src string) (string, error) {
	nodes := map[string]*flowNode{}
	var order []string
	var edges []flowEdge
	get := func(tok string) (string, error) {
		id, label, shape, err := parseFlowNode(tok)
		if err != nil {
			return "", err
		}
		n, ok := nodes[id]
		if !ok {
			if len(nodes) >= 200 {
				return "", errors.New("too many nodes")
			}
			n = &flowNode{id: id, label: id, shape: "rect"}
			nodes[id] = n
			order = append(order, id)
		}
		if label != "" {
			n.label, n.shape = label, shape
		}
		return id, nil
	}
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "%%") || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "-->")
		if len(parts) == 1 {
			if _, err := get(line); err != nil {
				return "", err
			}
			continue
		}
		// "B -- 예 --> C" : "-->" 로 나눈 각 조각 끝의 "-- 라벨" 은 다음 노드로 가는 간선의 라벨이다.
		prev, pending := "", ""
		for i, p := range parts {
			label := ""
			if i < len(parts)-1 {
				if j := strings.Index(p, "--"); j >= 0 {
					label = strings.TrimSpace(p[j+2:])
					p = p[:j]
				}
			}
			id, err := get(p)
			if err != nil {
				return "", err
			}
			if prev != "" {
				edges = append(edges, flowEdge{from: prev, to: id, label: pending})
			}
			prev, pending = id, label
		}
	}
	if len(nodes) == 0 {
		return "", errors.New("empty flowchart")
	}
	if len(edges) > 400 {
		return "", errors.New("too many edges")
	}
	// 계층 배정: DFS 로 역방향 간선(순환)을 제외한 최장 경로
	out := map[string][]string{}
	for _, e := range edges {
		out[e.from] = append(out[e.from], e.to)
	}
	state := map[string]int{}
	back := map[[2]string]bool{}
	var topo []string
	var dfs func(id string)
	dfs = func(id string) {
		state[id] = 1
		for _, t := range out[id] {
			switch state[t] {
			case 0:
				dfs(t)
			case 1:
				back[[2]string{id, t}] = true
			}
		}
		state[id] = 2
		topo = append(topo, id)
	}
	for _, id := range order {
		if state[id] == 0 {
			dfs(id)
		}
	}
	for i := len(topo) - 1; i >= 0; i-- {
		id := topo[i]
		for _, t := range out[id] {
			if !back[[2]string{id, t}] && nodes[t].layer < nodes[id].layer+1 {
				nodes[t].layer = nodes[id].layer + 1
			}
		}
	}
	layers := map[int][]*flowNode{}
	maxLayer := 0
	for _, id := range order {
		n := nodes[id]
		layers[n.layer] = append(layers[n.layer], n)
		maxLayer = max(maxLayer, n.layer)
	}
	// 무게중심 정렬 한 번
	for l := 1; l <= maxLayer; l++ {
		bary := map[*flowNode]float64{}
		for _, n := range layers[l] {
			sum, cnt := 0.0, 0
			for _, e := range edges {
				if e.to == n.id && nodes[e.from].layer == l-1 {
					sum += float64(nodes[e.from].order)
					cnt++
				}
			}
			bary[n] = float64(n.order)
			if cnt > 0 {
				bary[n] = sum / float64(cnt)
			}
		}
		sort.SliceStable(layers[l], func(i, j int) bool { return bary[layers[l][i]] < bary[layers[l][j]] })
		for i, n := range layers[l] {
			n.order = i
		}
	}
	for i, n := range layers[0] {
		n.order = i
	}
	const gapX, gapY = 30.0, 60.0
	width := 0.0
	for l := 0; l <= maxLayer; l++ {
		row := 0.0
		for _, n := range layers[l] {
			n.w = math.Max(80, textWidth(truncate(n.label, 30))+28)
			n.h = 36
			if n.shape == "diamond" {
				n.w, n.h = n.w*1.3, 56
			}
			if n.shape == "circle" {
				n.w = math.Max(n.w, 60)
				n.h = n.w * 0.6
			}
			row += n.w + gapX
		}
		width = math.Max(width, row)
	}
	y := 20.0
	for l := 0; l <= maxLayer; l++ {
		row := 0.0
		hmax := 0.0
		for _, n := range layers[l] {
			row += n.w + gapX
			hmax = math.Max(hmax, n.h)
		}
		x := (width-row)/2 + gapX/2 + 10
		for _, n := range layers[l] {
			n.x, n.y = x, y+(hmax-n.h)/2
			x += n.w + gapX
		}
		y += hmax + gapY
	}
	var b svgBuilder
	b.open(width+20, y-gapY+30, "순서도")
	for _, e := range edges {
		a, c := nodes[e.from], nodes[e.to]
		x1, y1 := a.x+a.w/2, a.y+a.h
		x2, y2 := c.x+c.w/2, c.y
		if c.layer <= a.layer { // 역방향/같은 층: 옆으로 돌아가는 곡선
			x1, y1 = a.x+a.w, a.y+a.h/2
			x2, y2 = c.x+c.w, c.y+c.h/2
			b.sb.WriteString(`<path d="M` + f(x1) + "," + f(y1) + " C" + f(x1+60) + "," + f(y1) + " " + f(x2+60) + "," + f(y2) + " " + f(x2) + "," + f(y2) + `" fill="none" class="mb-s-edge" marker-end="url(#mb-arrow)"/>`)
		} else {
			b.line(x1, y1, x2, y2, "mb-s-edge", true)
		}
		if e.label != "" {
			mx, my := (x1+x2)/2, (y1+y2)/2
			tw := textWidth(e.label) + 8
			b.rect(mx-tw/2, my-10, tw, 16, 3, "mb-s-label")
			b.text(mx, my+2, truncate(e.label, 20), "middle", "mb-s-text")
		}
	}
	for _, id := range order {
		n := nodes[id]
		cx, cy := n.x+n.w/2, n.y+n.h/2
		switch n.shape {
		case "diamond":
			b.sb.WriteString(`<polygon points="` + f(cx) + "," + f(n.y) + " " + f(n.x+n.w) + "," + f(cy) + " " + f(cx) + "," + f(n.y+n.h) + " " + f(n.x) + "," + f(cy) + `" class="mb-s-node"/>`)
		case "circle":
			b.sb.WriteString(`<ellipse cx="` + f(cx) + `" cy="` + f(cy) + `" rx="` + f(n.w/2) + `" ry="` + f(n.h/2) + `" class="mb-s-node"/>`)
		case "round":
			b.rect(n.x, n.y, n.w, n.h, n.h/2, "mb-s-node")
		default:
			b.rect(n.x, n.y, n.w, n.h, 3, "mb-s-node")
		}
		b.text(cx, cy+4, truncate(n.label, 30), "middle", "mb-s-text")
	}
	return b.close(), nil
}

// --- 벤 다이어그램(집합형) ---

// VennSVG 는 2~3개 집합의 벤 다이어그램을 그린다. 각 줄: "이름: 원소1, 원소2, …"
func VennSVG(src string) (string, error) {
	var names []string
	sets := map[string]map[string]bool{}
	var items []string
	seenItem := map[string]bool{}
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, v, ok := strings.Cut(line, ":")
		if !ok {
			return "", fmt.Errorf("expected 'set: a, b': %q", line)
		}
		n = strings.TrimSpace(n)
		if sets[n] != nil {
			return "", fmt.Errorf("duplicate set %q", n)
		}
		names = append(names, n)
		sets[n] = map[string]bool{}
		for _, it := range strings.Split(v, ",") {
			if it = strings.TrimSpace(it); it != "" {
				sets[n][it] = true
				if !seenItem[it] {
					seenItem[it] = true
					items = append(items, it)
				}
			}
		}
	}
	if len(names) < 2 || len(names) > 3 {
		return "", errors.New("venn needs 2 or 3 sets")
	}
	if len(items) > 120 {
		return "", errors.New("too many items")
	}
	type circle struct{ x, y float64 }
	var cs []circle
	var regionPos map[int][2]float64
	const r = 110.0
	if len(names) == 2 {
		cs = []circle{{170, 160}, {310, 160}}
		regionPos = map[int][2]float64{1: {120, 160}, 2: {360, 160}, 3: {240, 160}}
	} else {
		cs = []circle{{190, 150}, {310, 150}, {250, 250}}
		regionPos = map[int][2]float64{1: {150, 120}, 2: {350, 120}, 4: {250, 310}, 3: {250, 115}, 5: {185, 230}, 6: {315, 230}, 7: {250, 185}}
	}
	region := map[int][]string{}
	for _, it := range items {
		mask := 0
		for i, n := range names {
			if sets[n][it] {
				mask |= 1 << i
			}
		}
		region[mask] = append(region[mask], it)
	}
	var b svgBuilder
	b.open(500, 380, "벤 다이어그램")
	for i, c := range cs {
		b.sb.WriteString(`<circle cx="` + f(c.x) + `" cy="` + f(c.y) + `" r="` + f(r) + `" class="mb-venn mb-c` + strconv.Itoa(i) + `"/>`)
	}
	labelPos := [][2]float64{{cs[0].x - 70, cs[0].y - r - 8}, {cs[1].x + 70, cs[1].y - r - 8}}
	if len(names) == 3 {
		labelPos = append(labelPos, [2]float64{cs[2].x, cs[2].y + r + 20})
	}
	for i, n := range names {
		b.text(labelPos[i][0], labelPos[i][1], truncate(n, 20), "middle", "mb-s-title")
	}
	masks := make([]int, 0, len(region))
	for m := range region {
		masks = append(masks, m)
	}
	sort.Ints(masks)
	for _, m := range masks {
		p, ok := regionPos[m]
		its := region[m]
		if !ok {
			continue
		}
		show := its
		if len(show) > 6 {
			show = append(append([]string(nil), its[:5]...), fmt.Sprintf("외 %d개", len(its)-5))
		}
		y := p[1] - float64(len(show)-1)*8
		for _, it := range show {
			b.text(p[0], y, truncate(it, 14), "middle", "mb-s-text")
			y += 16
		}
	}
	return b.close(), nil
}

// --- ER(관계형) 다이어그램 ---

type erEntity struct {
	name       string
	attrs      []string
	x, y, w, h float64
}

// ERSVG 는 개체-관계 다이어그램을 그린다.
//
//	entity 사용자 { id PK, 이름 }
//	entity 글 { id PK, 작성자 FK }
//	사용자 1--* 글 : 작성
func ERSVG(src string) (string, error) {
	var ents []*erEntity
	byName := map[string]*erEntity{}
	type rel struct{ a, b, ca, cb, label string }
	var rels []rel
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "entity ") {
			body := strings.TrimSpace(strings.TrimPrefix(line, "entity "))
			name, rest, _ := strings.Cut(body, "{")
			name = strings.TrimSpace(name)
			if name == "" || byName[name] != nil {
				return "", fmt.Errorf("bad or duplicate entity %q", name)
			}
			e := &erEntity{name: name}
			rest = strings.TrimSuffix(strings.TrimSpace(rest), "}")
			for _, a := range strings.Split(rest, ",") {
				if a = strings.TrimSpace(a); a != "" {
					e.attrs = append(e.attrs, a)
				}
			}
			if len(e.attrs) > 40 || len(ents) >= 60 {
				return "", errors.New("too many entities or attributes")
			}
			ents = append(ents, e)
			byName[name] = e
			continue
		}
		lhs, label, _ := strings.Cut(line, ":")
		f := strings.Fields(lhs)
		if len(f) != 3 || !strings.Contains(f[1], "--") {
			return "", fmt.Errorf("expected 'A 1--* B : label': %q", line)
		}
		ca, cb, _ := strings.Cut(f[1], "--")
		rels = append(rels, rel{f[0], f[2], ca, cb, strings.TrimSpace(label)})
	}
	for _, r := range rels {
		for _, n := range []string{r.a, r.b} {
			if byName[n] == nil {
				e := &erEntity{name: n}
				ents = append(ents, e)
				byName[n] = e
			}
		}
	}
	if len(ents) == 0 {
		return "", errors.New("no entities")
	}
	cols := int(math.Ceil(math.Sqrt(float64(len(ents)))))
	const gap = 70.0
	colW := make([]float64, cols)
	rowH := make([]float64, (len(ents)+cols-1)/cols)
	for i, e := range ents {
		e.w = textWidth(e.name) + 30
		for _, a := range e.attrs {
			e.w = math.Max(e.w, textWidth(truncate(a, 30))+20)
		}
		e.h = 28 + float64(len(e.attrs))*18 + 6
		colW[i%cols] = math.Max(colW[i%cols], e.w)
		rowH[i/cols] = math.Max(rowH[i/cols], e.h)
	}
	x0 := []float64{20}
	for c := 1; c < cols; c++ {
		x0 = append(x0, x0[c-1]+colW[c-1]+gap)
	}
	y0 := []float64{20}
	for r := 1; r < len(rowH); r++ {
		y0 = append(y0, y0[r-1]+rowH[r-1]+gap)
	}
	for i, e := range ents {
		e.x, e.y = x0[i%cols]+(colW[i%cols]-e.w)/2, y0[i/cols]
	}
	W := x0[cols-1] + colW[cols-1] + 20
	H := y0[len(y0)-1] + rowH[len(rowH)-1] + 20
	var b svgBuilder
	b.open(W, H, "관계형 다이어그램")
	clip := func(e *erEntity, tx, ty float64) (float64, float64) {
		cx, cy := e.x+e.w/2, e.y+e.h/2
		dx, dy := tx-cx, ty-cy
		if dx == 0 && dy == 0 {
			return cx, cy
		}
		s := math.Min(math.Abs((e.w/2)/dx), math.Abs((e.h/2)/dy))
		if math.IsInf(s, 0) || math.IsNaN(s) {
			s = 1
		}
		return cx + dx*s, cy + dy*s
	}
	for _, r := range rels {
		a, c := byName[r.a], byName[r.b]
		ax, ay := clip(a, c.x+c.w/2, c.y+c.h/2)
		cx, cy := clip(c, a.x+a.w/2, a.y+a.h/2)
		b.line(ax, ay, cx, cy, "mb-s-edge", false)
		b.text(ax+(cx-ax)*0.15, ay+(cy-ay)*0.15-4, r.ca, "middle", "mb-s-card")
		b.text(cx+(ax-cx)*0.15, cy+(ay-cy)*0.15-4, r.cb, "middle", "mb-s-card")
		if r.label != "" {
			mx, my := (ax+cx)/2, (ay+cy)/2
			tw := textWidth(r.label) + 8
			b.rect(mx-tw/2, my-10, tw, 16, 3, "mb-s-label")
			b.text(mx, my+2, truncate(r.label, 20), "middle", "mb-s-text")
		}
	}
	for _, e := range ents {
		b.rect(e.x, e.y, e.w, e.h, 4, "mb-s-node")
		b.rect(e.x, e.y, e.w, 26, 4, "mb-s-head")
		b.text(e.x+e.w/2, e.y+18, truncate(e.name, 30), "middle", "mb-s-title")
		for i, a := range e.attrs {
			b.text(e.x+10, e.y+44+float64(i)*18, truncate(a, 30), "start", "mb-s-text")
		}
	}
	return b.close(), nil
}

// GraphNode 는 가중 링크 그래프의 이웃 노드.
type GraphNode struct {
	Label  string
	Href   string // 비어 있으면 링크 없음
	Weight float64
	Out    bool
}

// GraphSVG 는 문서를 중심으로 이웃 문서를 가중치에 비례한 굵기의 선으로 잇는 방사형 그래프를 그린다.
func GraphSVG(center string, nodes []GraphNode) string {
	const W, H, R = 420.0, 300.0, 115.0
	cx, cy := W/2, H/2
	var b svgBuilder
	b.open(W, H, "링크 그래프: "+center)
	maxW := 0.0
	for _, n := range nodes {
		maxW = math.Max(maxW, n.Weight)
	}
	for i, n := range nodes {
		a := 2*math.Pi*float64(i)/float64(len(nodes)) - math.Pi/2
		x, y := cx+R*math.Cos(a), cy+R*math.Sin(a)
		sw := 1 + 4*n.Weight/math.Max(maxW, 1e-9)
		b.sb.WriteString(`<line x1="` + f(cx) + `" y1="` + f(cy) + `" x2="` + f(x) + `" y2="` + f(y) + `" stroke-width="` + f(sw) + `" class="mb-s-edge"/>`)
		label := truncate(n.Label, 14)
		tw := textWidth(label) + 12
		if n.Href != "" {
			b.sb.WriteString(`<a href="` + esc(n.Href) + `">`)
		}
		b.rect(x-tw/2, y-11, tw, 22, 11, "mb-s-leaf")
		b.text(x, y+4, label, "middle", "mb-s-text")
		if n.Href != "" {
			b.sb.WriteString(`</a>`)
		}
	}
	label := truncate(center, 16)
	tw := textWidth(label) + 16
	b.rect(cx-tw/2, cy-13, tw, 26, 13, "mb-s-head")
	b.text(cx, cy+5, label, "middle", "mb-s-title")
	return b.close()
}
