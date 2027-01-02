package acl

import (
	"sort"
	"strings"
	"sync"

	"manaboard/internal/event"
)

// docACL 은 한 문서(또는 가상 문서)의 직접 설정한 규칙.
type docACL struct {
	Inherit bool                        // 그룹형 문서(주 분류·게시판): 소속 문서가 이 문서의 규칙을 물려받는다
	Rules   map[string]map[Subject]Bits // 단락("" = 문서 전체) → 주체 → 비트
}

// Policy 는 권한 상태(설정)와 렌더링 결과.
type Policy struct {
	mu     sync.RWMutex
	admins map[string]bool
	sink   event.Sink // nil 이면 메모리 전용(테스트)

	// 설정(영속화)
	docs    map[string]*docACL
	users   map[string]*UserAttrs
	ugroups map[string]*UserGroup
	dgroups map[string]*DocGroup
	presets map[string]*Preset

	// 렌더링 결과(설정에서 다시 만든다)
	rendered    map[string]map[string]map[Subject]Bits // 문서 → 단락 → 프리셋·권한 그룹 주체 → 비트
	renderedAll map[Subject]Bits                       // 모든 문서(문서 그룹 all)에 걸린 프리셋
	principals  map[string]map[Subject]bool            // 특성이 있는 사용자 → 해당하는 주체
	base        map[Subject]bool                       // 특성이 없는 사용자가 해당하는 주체(자기 자신 제외)

	// parents 는 문서가 속한 그룹형 문서(주 분류·게시판) 목록. app 이 문서 저장소를 연결한다.
	parents func(doc string) []string
}

// NewPolicy 는 관리자 목록으로 빈 정책을 만든다. 관리자 지정은 기동 설정(-admin)에서 오며 영속화하지 않는다.
// 저장소 재생이 끝난 뒤 AttachSink 로 연결한다.
func NewPolicy(admins ...string) *Policy {
	p := &Policy{admins: map[string]bool{}, docs: map[string]*docACL{}, users: map[string]*UserAttrs{},
		ugroups: map[string]*UserGroup{}, dgroups: map[string]*DocGroup{}, presets: map[string]*Preset{}}
	for _, a := range admins {
		if a != "" {
			p.admins[a] = true
		}
	}
	p.renderLocked()
	return p
}

// AttachParents 는 문서의 그룹형 상위 문서를 알려 주는 함수를 연결한다(권한 상속).
// 함수는 acl 을 부르지 않아야 한다(잠금 순서).
func (p *Policy) AttachParents(f func(doc string) []string) {
	p.mu.Lock()
	p.parents = f
	p.mu.Unlock()
}

// AttachSink 는 영속화 대상을 연결한다.
func (p *Policy) AttachSink(s event.Sink) {
	p.mu.Lock()
	p.sink = s
	p.mu.Unlock()
}

// IsAdmin 은 관리자 여부.
func (p *Policy) IsAdmin(user string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.admins[user]
}

// Admins 는 관리자 목록.
func (p *Policy) Admins() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []string
	for a := range p.admins {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// --- 판단 ---

// Effective 는 사용자의 객체에 대한 실효 권한. 관리자는 모든 권한.
func (p *Policy) Effective(user string, obj Object) Perm {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.effectiveLocked(user, obj)
}

// Own 은 관리자 덮어쓰기를 뺀, 계정 자신의 규칙만으로 본 실효 권한(관리 화면 표시용).
func (p *Policy) Own(user string, obj Object) Perm {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.ownLocked(user, obj)
}

func (p *Policy) effectiveLocked(user string, obj Object) Perm {
	if user == "" {
		return None
	}
	if p.admins[user] {
		return All
	}
	return p.ownLocked(user, obj)
}

// subjectsLocked 는 사용자가 해당하는 주체 집합을 돌려준다(읽기 전용으로 쓴다).
func (p *Policy) subjectsLocked(user string) (map[Subject]bool, Subject) {
	self := UserSubject(user)
	if s, ok := p.principals[user]; ok {
		return s, self
	}
	return p.base, self
}

func matches(subs map[Subject]bool, self, s Subject) bool { return s == self || subs[s] }

func (p *Policy) ownLocked(user string, obj Object) Perm {
	subs, self := p.subjectsLocked(user)
	if obj.Doc == VirtualDoc {
		// 가상 문서의 단락은 서로 독립된 객체다(문서 전체 권한으로 마스킹하지 않는다). "종류:*" 규칙도 본다.
		var b Bits
		p.collect(&b, subs, self, p.docs[VirtualDoc], obj.Section)
		if k, id, ok := strings.Cut(obj.Section, ":"); ok && id != Wildcard {
			p.collect(&b, subs, self, p.docs[VirtualDoc], k+":"+Wildcard)
		}
		return b.Allow &^ b.Deny
	}
	docPerm := p.docLevelLocked(subs, self, obj.Doc)
	if obj.Section == "" {
		return docPerm
	}
	var b Bits
	hit := p.collect(&b, subs, self, p.docs[obj.Doc], obj.Section)
	if r := p.rendered[obj.Doc]; r != nil {
		hit = collectMap(&b, subs, self, r[obj.Section]) || hit
	}
	if !hit {
		return docPerm // 단락 규칙이 없으면 문서 전체 권한을 따른다
	}
	return (b.Allow &^ b.Deny) & docPerm // 단락 권한은 문서 전체 권한을 넘을 수 없다
}

// docLevelLocked 는 문서 전체 권한: 직접 규칙 + 렌더링된 프리셋 + 모든 문서 프리셋 + 상속.
func (p *Policy) docLevelLocked(subs map[Subject]bool, self Subject, doc string) Perm {
	var b Bits
	p.collect(&b, subs, self, p.docs[doc], "")
	if r := p.rendered[doc]; r != nil {
		collectMap(&b, subs, self, r[""])
	}
	collectMap(&b, subs, self, p.renderedAll)
	p.inherited(&b, subs, self, doc, map[string]bool{doc: true}, 0)
	return b.Allow &^ b.Deny
}

const maxInheritDepth = 8

// inherited 는 상속을 켠 그룹형 상위 문서의 문서 전체 규칙을 더한다(상위의 상속도 따라간다).
func (p *Policy) inherited(b *Bits, subs map[Subject]bool, self Subject, doc string, seen map[string]bool, depth int) {
	if p.parents == nil || depth >= maxInheritDepth {
		return
	}
	for _, parent := range p.parents(doc) {
		if seen[parent] {
			continue
		}
		seen[parent] = true
		d := p.docs[parent]
		if d == nil || !d.Inherit {
			continue
		}
		p.collect(b, subs, self, d, "")
		if r := p.rendered[parent]; r != nil {
			collectMap(b, subs, self, r[""])
		}
		p.inherited(b, subs, self, parent, seen, depth+1)
	}
}

func (p *Policy) collect(b *Bits, subs map[Subject]bool, self Subject, d *docACL, sec string) bool {
	if d == nil {
		return false
	}
	return collectMap(b, subs, self, d.Rules[sec])
}

func collectMap(b *Bits, subs map[Subject]bool, self Subject, rules map[Subject]Bits) bool {
	hit := false
	for s, bits := range rules {
		if matches(subs, self, s) {
			b.Allow |= bits.Allow
			b.Deny |= bits.Deny
			hit = true
		}
	}
	return hit
}

// Matches 는 사용자가 주체에 해당하는지(권한 그룹 소속 확인 등).
func (p *Policy) Matches(user string, s Subject) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	subs, self := p.subjectsLocked(user)
	return matches(subs, self, s)
}

// UserSubjects 는 사용자가 해당하는 주체 목록(자기 자신 포함, 정렬).
func (p *Policy) UserSubjects(user string) []Subject {
	p.mu.RLock()
	defer p.mu.RUnlock()
	subs, self := p.subjectsLocked(user)
	out := []Subject{self}
	for s := range subs {
		out = append(out, s)
	}
	sortSubjects(out)
	return out
}

func sortSubjects(s []Subject) {
	sort.Slice(s, func(i, j int) bool {
		if s[i].Kind != s[j].Kind {
			return s[i].Kind < s[j].Kind
		}
		return s[i].ID < s[j].ID
	})
}

// --- 렌더링 ---

// renderLocked 는 설정에서 렌더링 결과를 다시 만든다. 모든 변경 뒤에 부른다.
func (p *Policy) renderLocked() {
	p.rendered = map[string]map[string]map[Subject]Bits{}
	p.renderedAll = map[Subject]Bits{}
	for _, pr := range p.presets {
		if pr.Allow == 0 && pr.Deny == 0 {
			continue
		}
		sub, bits := pr.Subject(), Bits{Allow: pr.Allow, Deny: pr.Deny}
		targets := map[string]bool{}
		for _, d := range pr.Docs {
			targets[d] = true
		}
		all := false
		for _, g := range pr.DocGroups {
			all = p.expandDocGroup(g, targets, map[string]bool{}) || all
		}
		if all {
			mergeBits(p.renderedAll, sub, bits)
		}
		for t := range targets {
			o, _ := ParseObject(t)
			secs := p.rendered[o.Doc]
			if secs == nil {
				secs = map[string]map[Subject]Bits{}
				p.rendered[o.Doc] = secs
			}
			m := secs[o.Section]
			if m == nil {
				m = map[Subject]Bits{}
				secs[o.Section] = m
			}
			mergeBits(m, sub, bits)
		}
	}
	// 사용자 → 주체: 사용자 그룹(포함 관계 전개), 권한 그룹·프리셋, 문서 관리자.
	includedBy := map[string][]string{} // g 를 포함하는 그룹들
	for _, g := range p.ugroups {
		for _, inc := range g.Includes {
			includedBy[inc] = append(includedBy[inc], g.ID)
		}
	}
	memberGroups := func(direct []string) map[string]bool {
		seen := map[string]bool{}
		queue := append([]string{AllUsers}, direct...)
		for len(queue) > 0 {
			g := queue[0]
			queue = queue[1:]
			if seen[g] {
				continue
			}
			seen[g] = true
			queue = append(queue, includedBy[g]...)
		}
		return seen
	}
	subjectsFor := func(a *UserAttrs) map[Subject]bool {
		var direct []string
		if a != nil {
			direct = a.UserGroups
		}
		groups := memberGroups(direct)
		out := map[Subject]bool{}
		for g := range groups {
			out[Subject{SubUserGroup, g}] = true
		}
		for _, pr := range p.presets {
			hit := false
			for _, g := range pr.UserGroups {
				if groups[g] {
					hit = true
					break
				}
			}
			if !hit && !pr.PermGroup && a != nil && contains(a.Presets, pr.ID) {
				hit = true
			}
			if hit {
				out[pr.Subject()] = true
			}
		}
		if a != nil && a.DocManager {
			out[DocManagers] = true
		}
		return out
	}
	p.base = subjectsFor(nil)
	p.principals = map[string]map[Subject]bool{}
	for u, a := range p.users {
		p.principals[u] = subjectsFor(a)
	}
}

// expandDocGroup 은 문서 그룹의 문서를 targets 에 모은다. 모든 문서 그룹(all)이 들어 있으면 true.
func (p *Policy) expandDocGroup(id string, targets, seen map[string]bool) bool {
	if id == AllDocs {
		return true
	}
	if seen[id] {
		return false
	}
	seen[id] = true
	g := p.dgroups[id]
	if g == nil {
		return false
	}
	for _, d := range g.Docs {
		targets[d] = true
	}
	all := false
	for _, inc := range g.Includes {
		all = p.expandDocGroup(inc, targets, seen) || all
	}
	return all
}

// DocGroupDocs 는 문서 그룹에 든 문서·단락(포함 그룹 전개). all 이면 true 와 빈 목록.
func (p *Policy) DocGroupDocs(id string) ([]string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	t := map[string]bool{}
	all := p.expandDocGroup(id, t, map[string]bool{})
	out := make([]string, 0, len(t))
	for d := range t {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, all
}

func mergeBits(m map[Subject]Bits, s Subject, b Bits) {
	cur := m[s]
	cur.Allow |= b.Allow
	cur.Deny |= b.Deny
	m[s] = cur
}

// --- 조회(관리 화면) ---

// RuleEntry 는 문서 권한 목록의 한 줄.
type RuleEntry struct {
	Obj     Object
	Subject Subject
	Bits    Bits
	Source  string // "" 직접 설정 | "preset"(렌더링) | "all"(모든 문서 프리셋)
}

// DocRules 는 한 문서의 직접 규칙과 렌더링된 규칙(단락 포함), 상속 여부.
func (p *Policy) DocRules(doc string) ([]RuleEntry, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []RuleEntry
	inherit := false
	if d := p.docs[doc]; d != nil {
		inherit = d.Inherit
		for sec, m := range d.Rules {
			for s, b := range m {
				out = append(out, RuleEntry{Object{doc, sec}, s, b, ""})
			}
		}
	}
	for sec, m := range p.rendered[doc] {
		for s, b := range m {
			out = append(out, RuleEntry{Object{doc, sec}, s, b, "preset"})
		}
	}
	if doc != VirtualDoc {
		for s, b := range p.renderedAll {
			out = append(out, RuleEntry{Object{doc, ""}, s, b, "all"})
		}
	}
	sortRules(out)
	return out, inherit
}

// AllRules 는 모든 문서의 직접 규칙과 렌더링된 규칙(모든 문서 프리셋은 문서 "*" 한 줄로).
func (p *Policy) AllRules() []RuleEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []RuleEntry
	for doc, d := range p.docs {
		for sec, m := range d.Rules {
			for s, b := range m {
				out = append(out, RuleEntry{Object{doc, sec}, s, b, ""})
			}
		}
	}
	for doc, secs := range p.rendered {
		for sec, m := range secs {
			for s, b := range m {
				out = append(out, RuleEntry{Object{doc, sec}, s, b, "preset"})
			}
		}
	}
	for s, b := range p.renderedAll {
		out = append(out, RuleEntry{Object{"*", ""}, s, b, "all"})
	}
	sortRules(out)
	return out
}

func sortRules(out []RuleEntry) {
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Obj.Doc != b.Obj.Doc {
			return a.Obj.Doc < b.Obj.Doc
		}
		if a.Obj.Section != b.Obj.Section {
			return a.Obj.Section < b.Obj.Section
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Subject.Kind != b.Subject.Kind {
			return a.Subject.Kind < b.Subject.Kind
		}
		return a.Subject.ID < b.Subject.ID
	})
}

// Rule 은 직접 설정한 규칙 하나(없으면 0).
func (p *Policy) Rule(obj Object, s Subject) Bits {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if d := p.docs[obj.Doc]; d != nil {
		return d.Rules[obj.Section][s]
	}
	return Bits{}
}

// Inherits 는 그룹형 문서의 상속 설정.
func (p *Policy) Inherits(doc string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	d := p.docs[doc]
	return d != nil && d.Inherit
}

// InheritingDocs 는 상속을 켠 문서 목록.
func (p *Policy) InheritingDocs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []string
	for id, d := range p.docs {
		if d.Inherit {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// User 는 사용자 특성 사본.
func (p *Policy) User(id string) UserAttrs {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if a := p.users[id]; a != nil {
		return cloneAttrs(*a)
	}
	return UserAttrs{}
}

// Users 는 특성이 있는 사용자 목록.
func (p *Policy) Users() map[string]UserAttrs {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := map[string]UserAttrs{}
	for id, a := range p.users {
		out[id] = cloneAttrs(*a)
	}
	return out
}

// UserGroups, DocGroups, Presets 는 정의 목록(ID 순).
func (p *Policy) UserGroups() []UserGroup {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]UserGroup, 0, len(p.ugroups))
	for _, g := range p.ugroups {
		c := *g
		c.Includes = append([]string(nil), g.Includes...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (p *Policy) DocGroups() []DocGroup {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]DocGroup, 0, len(p.dgroups))
	for _, g := range p.dgroups {
		c := *g
		c.Docs = append([]string(nil), g.Docs...)
		c.Includes = append([]string(nil), g.Includes...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (p *Policy) Presets() []Preset {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Preset, 0, len(p.presets))
	for _, pr := range p.presets {
		out = append(out, clonePreset(*pr))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetPreset, GetUserGroup, GetDocGroup 은 정의 하나.
func (p *Policy) GetPreset(id string) (Preset, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if pr := p.presets[id]; pr != nil {
		return clonePreset(*pr), true
	}
	return Preset{}, false
}

func (p *Policy) GetUserGroup(id string) (UserGroup, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if g := p.ugroups[id]; g != nil {
		c := *g
		c.Includes = append([]string(nil), g.Includes...)
		return c, true
	}
	return UserGroup{}, id == AllUsers
}

func (p *Policy) GetDocGroup(id string) (DocGroup, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if g := p.dgroups[id]; g != nil {
		c := *g
		c.Docs = append([]string(nil), g.Docs...)
		c.Includes = append([]string(nil), g.Includes...)
		return c, true
	}
	return DocGroup{}, id == AllDocs
}

// PresetsFor 는 사용자 그룹 g 를 (포함 관계를 거쳐) 대상으로 삼는 프리셋·권한 그룹 ID.
// 사용자 그룹 소속을 바꿀 때 그 효과를 확인하는 데 쓴다.
func (p *Policy) PresetsFor(groups []string) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	includedBy := map[string][]string{}
	for _, g := range p.ugroups {
		for _, inc := range g.Includes {
			includedBy[inc] = append(includedBy[inc], g.ID)
		}
	}
	seen := map[string]bool{}
	queue := append([]string(nil), groups...)
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		if seen[g] {
			continue
		}
		seen[g] = true
		queue = append(queue, includedBy[g]...)
	}
	var out []string
	for _, pr := range p.presets {
		for _, g := range pr.UserGroups {
			if seen[g] {
				out = append(out, pr.ID)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// PresetsUsingDocGroup 은 문서 그룹 g 를 (포함 관계를 거쳐) 범위로 쓰는 프리셋 ID.
func (p *Policy) PresetsUsingDocGroup(g string) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []string
	for _, pr := range p.presets {
		for _, dg := range pr.DocGroups {
			if dg == g || p.docGroupIncludes(dg, g, map[string]bool{}) {
				out = append(out, pr.ID)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func (p *Policy) docGroupIncludes(from, target string, seen map[string]bool) bool {
	if seen[from] {
		return false
	}
	seen[from] = true
	g := p.dgroups[from]
	if g == nil {
		return false
	}
	for _, inc := range g.Includes {
		if inc == target || p.docGroupIncludes(inc, target, seen) {
			return true
		}
	}
	return false
}

func cloneAttrs(a UserAttrs) UserAttrs {
	a.UserGroups = append([]string(nil), a.UserGroups...)
	a.Presets = append([]string(nil), a.Presets...)
	return a
}

func clonePreset(p Preset) Preset {
	p.UserGroups = append([]string(nil), p.UserGroups...)
	p.Docs = append([]string(nil), p.Docs...)
	p.DocGroups = append([]string(nil), p.DocGroups...)
	return p
}
