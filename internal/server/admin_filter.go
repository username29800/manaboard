package server

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/doc"
)

// 관리 화면(ACL 시스템 데이터)의 문서·권한 목록 항목 필터.
// 필터는 이미 읽을 수 있는 단락 안에서 보이는 줄만 줄인다. 권한 판단과는 무관하다.

// maxFilterLen 은 필터 입력 하나의 최대 길이(바이트). 넘는 부분은 버린다.
const maxFilterLen = 256

const dateLayout = "2006-01-02"

func filterValue(q url.Values, key string) string {
	v := strings.TrimSpace(q.Get(key))
	if len(v) > maxFilterLen {
		v = strings.ToValidUTF8(v[:maxFilterLen], "")
	}
	return v
}

// docFilter 는 문서 목록 필터.
type docFilter struct {
	Q        string       // 문서 ID·제목·만든 사람 부분 일치
	Type     doc.TypeCode // 0 = 전체
	By       string       // 만든 사람 또는 최근 수정자(정확히)
	Field    string       // 날짜 기준: "updated"(기본) | "created"
	From, To string       // YYYY-MM-DD, 화면에 되돌려 줄 값(잘못된 값은 비운다)
	from, to time.Time    // [from, to) — to 는 그 날 다음 날 0시
}

func parseDocFilter(q url.Values) docFilter {
	f := docFilter{Q: filterValue(q, "dq"), By: filterValue(q, "dby"), Field: "updated"}
	if n, err := strconv.Atoi(filterValue(q, "dtype")); err == nil && doc.TypeCode(n).Valid() {
		f.Type = doc.TypeCode(n)
	}
	if filterValue(q, "dfield") == "created" {
		f.Field = "created"
	}
	if t, err := time.ParseInLocation(dateLayout, filterValue(q, "dfrom"), time.Local); err == nil {
		f.From, f.from = t.Format(dateLayout), t
	}
	if t, err := time.ParseInLocation(dateLayout, filterValue(q, "dto"), time.Local); err == nil {
		f.To, f.to = t.Format(dateLayout), t.AddDate(0, 0, 1)
	}
	return f
}

// Active 는 검색어 밖의 조건이 하나라도 걸렸는지(화면에서 초기화 링크를 보인다).
func (f docFilter) Active() bool {
	return f.Q != "" || f.Type != 0 || f.By != "" || f.From != "" || f.To != ""
}

func (f docFilter) match(x doc.Info) bool {
	if f.Q != "" && !containsFold(x.ID, f.Q) && !containsFold(x.Meta.Title, f.Q) && !containsFold(x.Creator, f.Q) {
		return false
	}
	if f.Type != 0 && x.Type != f.Type {
		return false
	}
	if f.By != "" && !strings.EqualFold(x.Creator, f.By) && !strings.EqualFold(x.Editor, f.By) {
		return false
	}
	t := x.Updated
	if f.Field == "created" {
		t = x.Created
	}
	if !f.from.IsZero() && t.Before(f.from) {
		return false
	}
	if !f.to.IsZero() && !t.Before(f.to) {
		return false
	}
	return true
}

// grantFilter 는 권한 목록 필터.
type grantFilter struct {
	Q       string // 객체·단락·주체 부분 일치
	Obj     string // 객체: 문서 ID(끝에 * 이면 접두어), "#단락" 을 붙이면 그 단락만
	Who     string // 주체: user:아이디, ugroup:그룹, pgroup:그룹, preset:프리셋, docmanagers, 종류만(user: 등), 또는 ID
	Scope   string // "" 전체 | "doc" 문서 전체에 건 것 | "section" 단락에 건 것
	Source  string // "" 전체 | "direct" 직접 설정 | "rendered" 렌더링(프리셋·권한 그룹 범위)
	R, W, X bool   // 고른 비트를 모두 허용하는 항목만
	Deny    bool   // 차단 비트가 있는 항목만
}

func parseGrantFilter(q url.Values) grantFilter {
	f := grantFilter{Q: filterValue(q, "gq"), Obj: filterValue(q, "gobj"), Who: filterValue(q, "gwho")}
	switch s := filterValue(q, "gscope"); s {
	case "doc", "section":
		f.Scope = s
	}
	switch s := filterValue(q, "gsrc"); s {
	case "direct", "rendered":
		f.Source = s
	}
	f.R, f.W, f.X, f.Deny = q.Get("gr") == "1", q.Get("gw") == "1", q.Get("gx") == "1", q.Get("gd") == "1"
	return f
}

func (f grantFilter) Active() bool {
	return f.Q != "" || f.Obj != "" || f.Who != "" || f.Scope != "" || f.Source != "" || f.R || f.W || f.X || f.Deny
}

func (f grantFilter) perm() acl.Perm {
	var p acl.Perm
	if f.R {
		p |= acl.Read
	}
	if f.W {
		p |= acl.Write
	}
	if f.X {
		p |= acl.Ref
	}
	return p
}

func (f grantFilter) match(g acl.RuleEntry) bool {
	if f.Q != "" && !containsFold(g.Obj.Doc, f.Q) && !containsFold(g.Subject.String(), f.Q) && !containsFold(g.Obj.Section, f.Q) {
		return false
	}
	switch f.Scope {
	case "doc":
		if g.Obj.Section != "" {
			return false
		}
	case "section":
		if g.Obj.Section == "" {
			return false
		}
	}
	switch f.Source {
	case "direct":
		if g.Source != "" {
			return false
		}
	case "rendered":
		if g.Source == "" {
			return false
		}
	}
	if !g.Bits.Allow.Has(f.perm()) || (f.Deny && g.Bits.Deny == 0) {
		return false
	}
	return matchObject(g.Obj, f.Obj) && matchSubject(g.Subject, f.Who)
}

// matchObject: "문서", "접두어*", "문서#단락", "#단락"(어느 문서든 그 단락).
func matchObject(o acl.Object, pat string) bool {
	if pat == "" {
		return true
	}
	d, sec, hasSec := strings.Cut(pat, "#")
	if hasSec && sec != "" && !strings.EqualFold(o.Section, sec) {
		return false
	}
	switch {
	case d == "":
		return true
	case strings.HasSuffix(d, "*"):
		return strings.HasPrefix(strings.ToLower(o.Doc), strings.ToLower(strings.TrimSuffix(d, "*")))
	default:
		return strings.EqualFold(o.Doc, d)
	}
}

// matchSubject: "user:아이디"처럼 종류와 ID, "user:"처럼 종류만, 종류 없는 ID.
func matchSubject(s acl.Subject, pat string) bool {
	if pat == "" {
		return true
	}
	if strings.EqualFold(pat, "docmanagers") {
		return s.Kind == acl.SubDocManagers
	}
	kind, id, ok := strings.Cut(pat, ":")
	if !ok {
		return strings.EqualFold(s.ID, pat)
	}
	want := map[string]acl.SubjectKind{"user": acl.SubUser, "ugroup": acl.SubUserGroup, "pgroup": acl.SubPermGroup, "preset": acl.SubPreset}
	k, known := want[strings.ToLower(kind)]
	if !known {
		return strings.EqualFold(s.ID, pat)
	}
	if id == "*" { // 예전 표기 user:* = 모든 사용자 그룹
		return s == acl.Subject{Kind: acl.SubUserGroup, ID: acl.AllUsers}
	}
	return s.Kind == k && (id == "" || strings.EqualFold(s.ID, id))
}
