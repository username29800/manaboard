package diff

import (
	"strings"
	"testing"
)

// apply 는 diff 결과로 a 에서 b 를 다시 만든다(정확성 검사).
func rebuild(lines []Line) (a, b string) {
	var as, bs []string
	for _, l := range lines {
		if l.Op != Add {
			as = append(as, l.Text)
		}
		if l.Op != Del {
			bs = append(bs, l.Text)
		}
	}
	return strings.Join(as, "\n"), strings.Join(bs, "\n")
}

func TestLines(t *testing.T) {
	cases := [][2]string{
		{"", ""},
		{"a\nb\nc", "a\nb\nc"},
		{"a\nb\nc", "a\nx\nc"},
		{"", "a\nb"},
		{"a\nb", ""},
		{"a\nb\nc\nd", "b\nd\ne"},
		{"x\r\ny\n", "x\ny\nz\n"},
	}
	for _, c := range cases {
		out, ok := Lines(c[0], c[1])
		if !ok {
			t.Fatal("too large")
		}
		a, b := rebuild(out)
		if a != strings.TrimSuffix(strings.ReplaceAll(c[0], "\r\n", "\n"), "\n") || b != strings.TrimSuffix(strings.ReplaceAll(c[1], "\r\n", "\n"), "\n") {
			t.Fatalf("%q→%q rebuilt %q→%q", c[0], c[1], a, b)
		}
	}
	out, _ := Lines("a\nb\nc", "a\nx\nc")
	if ad, del := Stats(out); ad != 1 || del != 1 {
		t.Fatalf("stats %d %d", ad, del)
	}
	if h := Hunks(out, 0); len(h) != 1 || len(h[0]) != 2 {
		t.Fatalf("hunks %v", h)
	}
}

func TestLimits(t *testing.T) {
	big := strings.Repeat("x\n", MaxLines+1)
	if _, ok := Lines(big, "y"); ok {
		t.Fatal("limit not enforced")
	}
	// 가운데가 전부 다른 큰 입력은 표 크기 상한으로 거부
	var a, b strings.Builder
	for i := range 5000 {
		a.WriteString("a" + string(rune('0'+i%10)) + "\n")
		b.WriteString("b" + string(rune('0'+i%10)) + "\n")
	}
	if _, ok := Lines(a.String(), b.String()); ok {
		t.Fatal("cell limit not enforced")
	}
}

func FuzzLines(f *testing.F) {
	f.Add("a\nb\nc", "a\nc\nd")
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 4000 || len(b) > 4000 {
			return
		}
		out, ok := Lines(a, b)
		if !ok {
			return
		}
		ra, rb := rebuild(out)
		if ra != strings.TrimSuffix(strings.ReplaceAll(a, "\r\n", "\n"), "\n") || rb != strings.TrimSuffix(strings.ReplaceAll(b, "\r\n", "\n"), "\n") {
			t.Fatalf("rebuild mismatch")
		}
	})
}
