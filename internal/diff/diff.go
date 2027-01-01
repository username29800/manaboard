// Package diff 는 줄 단위 차이(LCS)를 계산한다. 입력 크기에 상한을 두어 비용이 폭주하지 않게 한다.
package diff

import "strings"

// Op 는 줄의 변화 종류.
type Op uint8

const (
	Same Op = iota
	Del
	Add
)

// Line 은 결과 한 줄. A, B 는 1부터 시작하는 줄 번호(없으면 0).
type Line struct {
	Op   Op
	A, B int
	Text string
}

// MaxLines 는 한쪽 입력의 최대 줄 수. 넘으면 Lines 는 nil, false 를 돌려준다.
const MaxLines = 20000

// maxCells 는 공통 앞뒤를 잘라낸 뒤 가운데 부분 LCS 표의 최대 칸 수(메모리 상한 약 64MiB).
const maxCells = 16_000_000

// Lines 는 a → b 의 줄 단위 차이를 계산한다. 너무 크면 ok=false.
func Lines(a, b string) (out []Line, ok bool) {
	as, bs := split(a), split(b)
	if len(as) > MaxLines || len(bs) > MaxLines {
		return nil, false
	}
	// 공통 앞부분·뒷부분은 LCS 없이 처리한다(대부분의 편집은 일부만 바꾼다).
	pre := 0
	for pre < len(as) && pre < len(bs) && as[pre] == bs[pre] {
		pre++
	}
	suf := 0
	for suf < len(as)-pre && suf < len(bs)-pre && as[len(as)-1-suf] == bs[len(bs)-1-suf] {
		suf++
	}
	ma, mb := as[pre:len(as)-suf], bs[pre:len(bs)-suf]
	if len(ma)*len(mb) > maxCells {
		return nil, false
	}
	for i := 0; i < pre; i++ {
		out = append(out, Line{Op: Same, A: i + 1, B: i + 1, Text: as[i]})
	}
	// LCS 길이 표(뒤에서부터)
	n, m := len(ma), len(mb)
	dp := make([]int32, (n+1)*(m+1))
	at := func(i, j int) int32 { return dp[i*(m+1)+j] }
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			v := at(i+1, j)
			if w := at(i, j+1); w > v {
				v = w
			}
			if ma[i] == mb[j] {
				if w := at(i+1, j+1) + 1; w > v {
					v = w
				}
			}
			dp[i*(m+1)+j] = v
		}
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && ma[i] == mb[j] && at(i, j) == at(i+1, j+1)+1:
			out = append(out, Line{Op: Same, A: pre + i + 1, B: pre + j + 1, Text: ma[i]})
			i++
			j++
		case j < m && (i == n || at(i, j+1) >= at(i+1, j)):
			out = append(out, Line{Op: Add, B: pre + j + 1, Text: mb[j]})
			j++
		default:
			out = append(out, Line{Op: Del, A: pre + i + 1, Text: ma[i]})
			i++
		}
	}
	for k := 0; k < suf; k++ {
		out = append(out, Line{Op: Same, A: len(as) - suf + k + 1, B: len(bs) - suf + k + 1, Text: as[len(as)-suf+k]})
	}
	return out, true
}

func split(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// Hunk 는 바뀐 줄과 그 앞뒤 문맥 묶음.
type Hunk []Line

// Hunks 는 바뀐 곳 주변 context 줄만 남겨 묶는다.
func Hunks(lines []Line, context int) []Hunk {
	keep := make([]bool, len(lines))
	for i, l := range lines {
		if l.Op != Same {
			for k := max(0, i-context); k <= min(len(lines)-1, i+context); k++ {
				keep[k] = true
			}
		}
	}
	var out []Hunk
	var cur Hunk
	for i, l := range lines {
		if keep[i] {
			cur = append(cur, l)
		} else if cur != nil {
			out = append(out, cur)
			cur = nil
		}
	}
	if cur != nil {
		out = append(out, cur)
	}
	return out
}

// Stats 는 추가·삭제 줄 수.
func Stats(lines []Line) (added, deleted int) {
	for _, l := range lines {
		switch l.Op {
		case Add:
			added++
		case Del:
			deleted++
		}
	}
	return
}
