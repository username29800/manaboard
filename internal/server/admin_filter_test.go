package server

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/doc"
)

func TestDocFilter(t *testing.T) {
	day := func(s string) time.Time {
		x, err := time.ParseInLocation(dateLayout, s, time.Local)
		must(t, err)
		return x
	}
	a := doc.Info{ID: "설계/개요", Type: doc.TypeReference, Creator: "alice", Editor: "bob",
		Created: day("2026-12-01").Add(10 * time.Hour), Updated: day("2026-12-20").Add(23 * time.Hour)}
	b := doc.Info{ID: "잡담", Type: doc.TypeForum, Creator: "carol", Editor: "carol",
		Created: day("2026-11-01"), Updated: day("2026-11-02")}
	cases := []struct {
		q    string
		want []bool // a, b
	}{
		{"", []bool{true, true}},
		{"dtype=1", []bool{true, false}},
		{"dtype=2", []bool{false, true}},
		{"dtype=9", []bool{true, true}}, // 없는 형식은 무시
		{"dby=BOB", []bool{true, false}},
		{"dby=carol", []bool{false, true}},
		{"dfrom=2026-12-20", []bool{true, false}},
		{"dto=2026-12-20", []bool{true, true}}, // 그 날 하루가 포함된다
		{"dto=2026-12-19", []bool{false, true}},
		{"dfield=created&dfrom=2026-12-01&dto=2026-12-01", []bool{true, false}},
		{"dfrom=2026-13-40", []bool{true, true}}, // 잘못된 날짜는 무시
		{"dq=설계&dtype=1&dby=alice", []bool{true, false}},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.q)
		f := parseDocFilter(q)
		if got := []bool{f.match(a), f.match(b)}; got[0] != c.want[0] || got[1] != c.want[1] {
			t.Errorf("%q: got %v want %v", c.q, got, c.want)
		}
	}
	if f := parseDocFilter(url.Values{"dfrom": {"bad"}}); f.From != "" || f.Active() {
		t.Errorf("bad date kept: %+v", f)
	}
}

func TestGrantFilter(t *testing.T) {
	gs := []acl.RuleEntry{
		{Subject: acl.UserSubject("alice"), Obj: acl.Object{Doc: "system:acl"}, Bits: acl.Bits{Allow: acl.Read | acl.Write}},
		{Subject: acl.UserSubject("bob"), Obj: acl.Object{Doc: "설계/개요", Section: "h-secret"}, Bits: acl.Bits{Allow: acl.Ref, Deny: acl.Write}},
		{Subject: acl.Subject{Kind: acl.SubPreset, ID: "readers"}, Obj: acl.Object{Doc: "설계/부록"}, Bits: acl.Bits{Allow: acl.Read}, Source: "preset"},
		{Subject: acl.Subject{Kind: acl.SubUserGroup, ID: acl.AllUsers}, Obj: acl.Object{Doc: "안내"}, Bits: acl.Bits{Allow: acl.Read | acl.Ref}},
	}
	cases := []struct {
		q    string
		want string // 맞는 항목 번호
	}{
		{"", "0123"},
		{"gobj=system:acl", "0"},
		{"gobj=설계*", "12"},
		{"gobj=설계/개요%23h-secret", "1"},
		{"gobj=%23h-secret", "1"},
		{"gwho=user:", "01"},
		{"gwho=preset:", "2"},
		{"gwho=preset:readers", "2"},
		{"gwho=user:readers", ""},
		{"gwho=ugroup:all", "3"},
		{"gwho=user:*", "3"},
		{"gwho=ALICE", "0"},
		{"gscope=section", "1"},
		{"gscope=doc", "023"},
		{"gsrc=direct", "013"},
		{"gsrc=rendered", "2"},
		{"gr=1", "023"},
		{"gr=1&gw=1", "0"},
		{"gx=1", "13"},
		{"gd=1", "1"},
		{"gq=부록", "2"},
		{"gwho=user:&gr=1", "0"},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.q)
		f := parseGrantFilter(q)
		var got strings.Builder
		for i, g := range gs {
			if f.match(g) {
				got.WriteByte(byte('0' + i))
			}
		}
		if got.String() != c.want {
			t.Errorf("%q: got %q want %q", c.q, got.String(), c.want)
		}
	}
}

// FuzzAdminFilters: 어떤 입력에도 멈추지 않고, 잘린 값도 올바른 UTF-8 이다.
func FuzzAdminFilters(f *testing.F) {
	f.Add("dq=x&dtype=1&dfrom=2026-01-01", "gobj=a*%23b&gwho=user:&gr=1")
	f.Add("dto=9999-99-99", "gwho=:::")
	f.Fuzz(func(t *testing.T, dq, gq string) {
		d, _ := url.ParseQuery(dq)
		g, _ := url.ParseQuery(gq)
		df, gf := parseDocFilter(d), parseGrantFilter(g)
		for _, s := range []string{df.Q, df.By, gf.Q, gf.Obj, gf.Who} {
			if len(s) > maxFilterLen {
				t.Fatalf("too long: %d", len(s))
			}
		}
		df.match(doc.Info{ID: dq, Creator: gq})
		gf.match(acl.RuleEntry{Subject: acl.UserSubject(dq), Obj: acl.Object{Doc: gq, Section: dq}})
	})
}

func TestAdminFilterPage(t *testing.T) {
	h := newHarness(t)
	h.post(h.admin, "/new", url.Values{"id": {"필터/위키"}, "type": {"1"}, "title": {"위키"}, "content": {"x"}}, 200)
	h.post(h.admin, "/new", url.Values{"id": {"필터/포럼"}, "type": {"2"}, "title": {"포럼"}, "content": {"x"}}, 200)
	h.grant("user:admin", "필터/위키#h-a", "r")

	body := h.get(h.admin, "/w/system:acl?dtype=2&dq="+url.QueryEscape("필터"), 200, "필터/포럼", "조건 지우기")
	if strings.Contains(body, ">필터/위키</a>") {
		t.Fatal("type filter did not hide the wiki page")
	}
	h.get(h.admin, "/w/system:acl?dtype=1&dfrom=2999-01-01", 200, "조건에 맞는 항목이 없습니다.")

	body = h.get(h.admin, "/w/system:acl?gscope=section&gobj="+url.QueryEscape("필터*"), 200, "h-a")
	if n := strings.Count(body, "<td>필터/위키</td>"); n != 1 {
		t.Fatalf("grant filter rows = %d", n)
	}
	// 만든 사람에게 붙는 문서 전체 rwx 만 남고, 단락에 건 r 전용 부여는 빠진다.
	body = h.get(h.admin, "/w/system:acl?gw=1&gobj="+url.QueryEscape("필터*"), 200, "<td>필터/포럼</td>")
	if strings.Contains(body, "<td>h-a</td>") {
		t.Fatal("perm filter kept an r-only grant")
	}
}
