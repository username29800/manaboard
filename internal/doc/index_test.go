package doc

import "testing"

func TestParseIndexRoundTrip(t *testing.T) {
	cases := map[string]Index{
		"<<#0>>":                 {Kind: IndexNormal, N: 0},
		"<<#42>>":                {Kind: IndexNormal, N: 42},
		"<Re<#3>#1>":             {Kind: IndexReply, N: 3, Seq: 1},
		"<Re<#main:3>#2>":        {Kind: IndexReply, Org: "main", N: 3, Seq: 2},
		"<Ed<#7>#1>":             {Kind: IndexEdit, N: 7, Seq: 1},
		"<Th:me-too#<Ref-5>#0>":  {Kind: IndexSubthread, Subthread: "me-too", N: 5},
		"<Th:q2#<Ref-main:5>#3>": {Kind: IndexSubthread, Subthread: "q2", Org: "main", N: 5, Seq: 3},
	}
	for s, want := range cases {
		got, err := ParseIndex(s)
		if err != nil || got != want {
			t.Errorf("ParseIndex(%q) = %+v, %v; want %+v", s, got, err, want)
			continue
		}
		if got.String() != s {
			t.Errorf("String() = %q, want %q", got.String(), s)
		}
	}
	if x, _ := ParseIndex("<<#0>>"); !x.IsHead() {
		t.Error("#0 must be head")
	}
}

func TestParseIndexRejects(t *testing.T) {
	for _, s := range []string{"", "<#1>", "<<#-1>>", "<<#1>", "<Re<#1>>", "<Th:x#<Ref-1>#0", "<Re<#a b:1>#1>", "<<#1234567890123456789>>"} {
		if _, err := ParseIndex(s); err == nil {
			t.Errorf("ParseIndex(%q) accepted", s)
		}
	}
}

func FuzzParseIndex(f *testing.F) {
	for _, s := range []string{"<<#0>>", "<Re<#main:3>#2>", "<Ed<#7>#1>", "<Th:q2#<Ref-main:5>#3>", "<<#", "<Th:"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		idx, err := ParseIndex(s)
		if err != nil {
			return
		}
		// 해석에 성공하면 정규 표기로 왕복해야 한다.
		again, err := ParseIndex(idx.String())
		if err != nil || again != idx {
			t.Fatalf("round trip failed for %q: %+v vs %+v (%v)", s, idx, again, err)
		}
	})
}
