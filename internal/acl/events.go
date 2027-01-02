package acl

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"manaboard/internal/event"
	"manaboard/internal/store"
)

// 이벤트 페이로드. 필드를 바꿀 때는 새 이벤트 종류를 만든다.
type (
	evRule struct {
		By      string      `json:"by"`
		Doc     string      `json:"doc"`
		Section string      `json:"sec,omitempty"`
		Kind    SubjectKind `json:"kind"`
		ID      string      `json:"id,omitempty"`
		Allow   Perm        `json:"allow,omitempty"`
		Deny    Perm        `json:"deny,omitempty"`
	}
	evInherit struct {
		By  string `json:"by"`
		Doc string `json:"doc"`
		On  bool   `json:"on"`
	}
	evUser struct {
		By    string     `json:"by"`
		User  string     `json:"user"`
		Attrs *UserAttrs `json:"attrs,omitempty"` // nil = 특성 지움
	}
	evUserGroup struct {
		By    string     `json:"by"`
		ID    string     `json:"id"`
		Group *UserGroup `json:"group,omitempty"` // nil = 삭제
	}
	evDocGroup struct {
		By    string    `json:"by"`
		ID    string    `json:"id"`
		Group *DocGroup `json:"group,omitempty"`
	}
	evPreset struct {
		By     string  `json:"by"`
		ID     string  `json:"id"`
		Preset *Preset `json:"preset,omitempty"`
	}
	evDocRename struct {
		By   string `json:"by"`
		From string `json:"from"`
		To   string `json:"to"`
	}
	evForget struct {
		By string `json:"by"`
		ID string `json:"id"`
	}
	// evLegacySet 은 예전 사용자 기준 부여(event.ACLSet). kind 1 = 사용자, 2 = 문서(주체로서의 문서, 새 모델에는 없다).
	evLegacySet struct {
		Granter string `json:"by"`
		Kind    uint8  `json:"kind"`
		ID      string `json:"id"`
		Doc     string `json:"doc"`
		Section string `json:"sec,omitempty"`
		Perm    Perm   `json:"perm"`
	}
)

// commitLocked 는 이벤트를 기록하고 반영한다(잠금 안에서).
func (p *Policy) commitLocked(kind store.Kind, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	apply := func() error { return p.applyLocked(kind, payload) }
	if p.sink == nil {
		return apply()
	}
	return p.sink.Commit(kind, payload, apply)
}

// --- 변경(검사 없음: 누가 무엇을 바꿀 수 있는지는 app 이 판단한다) ---

// SetRule 은 객체·주체의 규칙을 설정한다. 허용·차단이 모두 0 이면 규칙을 지운다.
func (p *Policy) SetRule(by string, obj Object, s Subject, b Bits) error {
	if !validObject(obj) || !validSubject(s) || s.Kind == SubPreset || b.Allow&^All != 0 || b.Deny&^All != 0 {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLRule, evRule{By: by, Doc: obj.Doc, Section: obj.Section, Kind: s.Kind, ID: s.ID, Allow: b.Allow, Deny: b.Deny})
}

// SetInherit 은 그룹형 문서의 권한 상속을 켜고 끈다.
func (p *Policy) SetInherit(by, doc string, on bool) error {
	if !validObject(Object{Doc: doc}) || doc == VirtualDoc {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLInherit, evInherit{By: by, Doc: doc, On: on})
}

// SetUser 는 사용자 특성을 통째로 바꾼다(빈 특성이면 지운다).
func (p *Policy) SetUser(by, id string, a UserAttrs) error {
	if !userIDPattern.MatchString(id) || !a.valid() {
		return ErrInvalid
	}
	a = normAttrs(a)
	ev := evUser{By: by, User: id}
	if !a.empty() {
		ev.Attrs = &a
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLUserAttrs, ev)
}

// PutUserGroup 은 사용자 그룹을 만들거나 바꾼다.
func (p *Policy) PutUserGroup(by string, g UserGroup) error {
	if !g.valid() {
		return ErrInvalid
	}
	g.Includes = sortedCopy(g.Includes)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLUserGroup, evUserGroup{By: by, ID: g.ID, Group: &g})
}

// DeleteUserGroup 은 사용자 그룹을 지운다(사용자 특성·다른 그룹·프리셋의 참조도 지운다).
func (p *Policy) DeleteUserGroup(by, id string) error {
	if !ValidGroupID(id) || id == AllUsers {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLUserGroup, evUserGroup{By: by, ID: id})
}

// PutDocGroup 은 문서 그룹을 만들거나 바꾼다.
func (p *Policy) PutDocGroup(by string, g DocGroup) error {
	if !g.valid() {
		return ErrInvalid
	}
	g.Docs, g.Includes = sortedCopy(g.Docs), sortedCopy(g.Includes)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLDocGroup, evDocGroup{By: by, ID: g.ID, Group: &g})
}

// DeleteDocGroup 은 문서 그룹을 지운다.
func (p *Policy) DeleteDocGroup(by, id string) error {
	if !ValidGroupID(id) || id == AllDocs {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLDocGroup, evDocGroup{By: by, ID: id})
}

// PutPreset 은 권한 프리셋·권한 그룹을 만들거나 바꾼다.
func (p *Policy) PutPreset(by string, pr Preset) error {
	if !pr.valid() {
		return ErrInvalid
	}
	pr.UserGroups, pr.Docs, pr.DocGroups = sortedCopy(pr.UserGroups), sortedCopy(pr.Docs), sortedCopy(pr.DocGroups)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLPreset, evPreset{By: by, ID: pr.ID, Preset: &pr})
}

// DeletePreset 은 프리셋·권한 그룹을 지운다(사용자 특성의 참조와 그 권한 그룹을 주체로 한 규칙도 지운다).
func (p *Policy) DeletePreset(by, id string) error {
	if !ValidGroupID(id) {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLPreset, evPreset{By: by, ID: id})
}

// RenameDoc 은 문서 이름이 바뀔 때 규칙·상속·문서 그룹·프리셋 범위를 새 이름으로 옮긴다.
func (p *Policy) RenameDoc(by, from, to string) error {
	if from == "" || to == "" || from == VirtualDoc || to == VirtualDoc {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLDocRenamed, evDocRename{By: by, From: from, To: to})
}

// ForgetDoc 은 파기한 문서의 규칙과 그룹·범위 안의 참조를 지운다(같은 ID 로 새 문서를 만들어도 되살아나지 않게).
func (p *Policy) ForgetDoc(by, doc string) error {
	if doc == "" || doc == VirtualDoc {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLDocForgotten, evForget{By: by, ID: doc})
}

// ForgetUser 는 삭제한 계정의 특성, 그 사용자를 주체로 한 규칙, 사용자 객체 단락의 규칙을 지운다.
func (p *Policy) ForgetUser(by, id string) error {
	if !userIDPattern.MatchString(id) {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitLocked(event.ACLUserForgotten, evForget{By: by, ID: id})
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func normAttrs(a UserAttrs) UserAttrs {
	a.UserGroups, a.Presets = sortedCopy(a.UserGroups), sortedCopy(a.Presets)
	if len(a.UserGroups) == 0 {
		a.UserGroups = nil
	}
	if len(a.Presets) == 0 {
		a.Presets = nil
	}
	return a
}

// --- 재생 (event.Applier) ---

// ApplyEvent 는 기동 시 재생용.
func (p *Policy) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	switch kind {
	case event.ACLSet, event.ACLRule, event.ACLInherit, event.ACLUserAttrs, event.ACLUserGroup, event.ACLDocGroup,
		event.ACLPreset, event.ACLDocRenamed, event.ACLDocForgotten, event.ACLUserForgotten:
	default:
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return true, p.applyLocked(kind, payload)
}

func decode(payload []byte, v any) error {
	if err := json.Unmarshal(payload, v); err != nil {
		return fmt.Errorf("acl: bad event payload: %w", err)
	}
	return nil
}

// applyLocked 는 실시간 변경과 재생이 함께 쓰는 반영 함수. 반영 뒤 다시 렌더링한다.
func (p *Policy) applyLocked(kind store.Kind, payload []byte) error {
	var err error
	switch kind {
	case event.ACLSet:
		var e evLegacySet
		if err = decode(payload, &e); err == nil {
			err = p.applyLegacyLocked(e)
		}
	case event.ACLRule:
		var e evRule
		if err = decode(payload, &e); err == nil {
			s, obj := Subject{e.Kind, e.ID}, Object{e.Doc, e.Section}
			if !validObject(obj) || !validSubject(s) || e.Allow&^All != 0 || e.Deny&^All != 0 {
				return ErrInvalid
			}
			p.setRuleLocked(obj, s, Bits{e.Allow, e.Deny})
		}
	case event.ACLInherit:
		var e evInherit
		if err = decode(payload, &e); err == nil {
			if e.Doc == "" || e.Doc == VirtualDoc {
				return ErrInvalid
			}
			if e.On {
				p.docLocked(e.Doc).Inherit = true
			} else if d := p.docs[e.Doc]; d != nil {
				d.Inherit = false
				p.pruneDocLocked(e.Doc)
			}
		}
	case event.ACLUserAttrs:
		var e evUser
		if err = decode(payload, &e); err == nil {
			if !userIDPattern.MatchString(e.User) || (e.Attrs != nil && !e.Attrs.valid()) {
				return ErrInvalid
			}
			if e.Attrs == nil || e.Attrs.empty() {
				delete(p.users, e.User)
			} else {
				a := normAttrs(*e.Attrs)
				p.users[e.User] = &a
			}
		}
	case event.ACLUserGroup:
		var e evUserGroup
		if err = decode(payload, &e); err == nil {
			if e.Group != nil {
				if !e.Group.valid() || e.Group.ID != e.ID {
					return ErrInvalid
				}
				g := *e.Group
				p.ugroups[e.ID] = &g
			} else {
				if !ValidGroupID(e.ID) || e.ID == AllUsers {
					return ErrInvalid
				}
				p.deleteUserGroupLocked(e.ID)
			}
		}
	case event.ACLDocGroup:
		var e evDocGroup
		if err = decode(payload, &e); err == nil {
			if e.Group != nil {
				if !e.Group.valid() || e.Group.ID != e.ID {
					return ErrInvalid
				}
				g := *e.Group
				p.dgroups[e.ID] = &g
			} else {
				if !ValidGroupID(e.ID) || e.ID == AllDocs {
					return ErrInvalid
				}
				p.deleteDocGroupLocked(e.ID)
			}
		}
	case event.ACLPreset:
		var e evPreset
		if err = decode(payload, &e); err == nil {
			if e.Preset != nil {
				if !e.Preset.valid() || e.Preset.ID != e.ID {
					return ErrInvalid
				}
				pr := *e.Preset
				if old := p.presets[e.ID]; old != nil && old.PermGroup && !pr.PermGroup {
					p.dropSubjectLocked(Subject{SubPermGroup, e.ID}) // 권한 그룹이 프리셋으로 바뀌면 그 주체 규칙은 의미를 잃는다
				}
				if pr.PermGroup {
					for _, a := range p.users { // 권한 그룹은 개별 사용자를 받지 않는다
						a.Presets = remove(a.Presets, e.ID)
					}
					p.pruneUsersLocked()
				}
				p.presets[e.ID] = &pr
			} else {
				if !ValidGroupID(e.ID) {
					return ErrInvalid
				}
				p.deletePresetLocked(e.ID)
			}
		}
	case event.ACLDocRenamed:
		var e evDocRename
		if err = decode(payload, &e); err == nil {
			if e.From == "" || e.To == "" || e.From == VirtualDoc || e.To == VirtualDoc {
				return ErrInvalid
			}
			p.renameDocLocked(e.From, e.To)
		}
	case event.ACLDocForgotten:
		var e evForget
		if err = decode(payload, &e); err == nil {
			if e.ID == "" || e.ID == VirtualDoc {
				return ErrInvalid
			}
			p.forgetDocLocked(e.ID)
		}
	case event.ACLUserForgotten:
		var e evForget
		if err = decode(payload, &e); err == nil {
			if !userIDPattern.MatchString(e.ID) {
				return ErrInvalid
			}
			delete(p.users, e.ID)
			p.dropSubjectLocked(UserSubject(e.ID))
			if d := p.docs[VirtualDoc]; d != nil {
				delete(d.Rules, KindUser+":"+e.ID)
			}
		}
	default:
		return fmt.Errorf("acl: unexpected event %#04x", uint16(kind))
	}
	if err != nil {
		return err
	}
	p.renderLocked()
	return nil
}

func (p *Policy) docLocked(doc string) *docACL {
	d := p.docs[doc]
	if d == nil {
		d = &docACL{Rules: map[string]map[Subject]Bits{}}
		p.docs[doc] = d
	}
	return d
}

func (p *Policy) setRuleLocked(obj Object, s Subject, b Bits) {
	if b.zero() {
		if d := p.docs[obj.Doc]; d != nil {
			if m := d.Rules[obj.Section]; m != nil {
				delete(m, s)
				if len(m) == 0 {
					delete(d.Rules, obj.Section)
				}
			}
			p.pruneDocLocked(obj.Doc)
		}
		return
	}
	d := p.docLocked(obj.Doc)
	m := d.Rules[obj.Section]
	if m == nil {
		m = map[Subject]Bits{}
		d.Rules[obj.Section] = m
	}
	m[s] = b
}

func (p *Policy) pruneDocLocked(doc string) {
	if d := p.docs[doc]; d != nil && !d.Inherit && len(d.Rules) == 0 {
		delete(p.docs, doc)
	}
}

func (p *Policy) pruneUsersLocked() {
	for id, a := range p.users {
		if a.empty() {
			delete(p.users, id)
		}
	}
}

// dropSubjectLocked 는 주체가 들어간 모든 직접 규칙을 지운다.
func (p *Policy) dropSubjectLocked(s Subject) {
	for doc, d := range p.docs {
		for sec, m := range d.Rules {
			delete(m, s)
			if len(m) == 0 {
				delete(d.Rules, sec)
			}
		}
		p.pruneDocLocked(doc)
	}
}

func remove(list []string, s string) []string {
	out := list[:0:0]
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (p *Policy) deleteUserGroupLocked(id string) {
	delete(p.ugroups, id)
	for _, g := range p.ugroups {
		g.Includes = remove(g.Includes, id)
	}
	for _, a := range p.users {
		a.UserGroups = remove(a.UserGroups, id)
	}
	p.pruneUsersLocked()
	for _, pr := range p.presets {
		pr.UserGroups = remove(pr.UserGroups, id)
	}
	p.dropSubjectLocked(Subject{SubUserGroup, id})
}

func (p *Policy) deleteDocGroupLocked(id string) {
	delete(p.dgroups, id)
	for _, g := range p.dgroups {
		g.Includes = remove(g.Includes, id)
	}
	for _, pr := range p.presets {
		pr.DocGroups = remove(pr.DocGroups, id)
	}
}

func (p *Policy) deletePresetLocked(id string) {
	delete(p.presets, id)
	for _, a := range p.users {
		a.Presets = remove(a.Presets, id)
	}
	p.pruneUsersLocked()
	p.dropSubjectLocked(Subject{SubPermGroup, id})
}

// renameScope 는 범위 항목("문서" 또는 "문서#단락")의 문서 이름을 바꾼다.
func renameScope(list []string, from, to string) []string {
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, s := range list {
		d, sec, hasSec := strings.Cut(s, "#")
		if d == from {
			s = to
			if hasSec {
				s += "#" + sec
			}
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func dropScope(list []string, doc string) []string {
	var out []string
	for _, s := range list {
		if d, _, _ := strings.Cut(s, "#"); d != doc {
			out = append(out, s)
		}
	}
	return out
}

func (p *Policy) renameDocLocked(from, to string) {
	if d := p.docs[from]; d != nil {
		delete(p.docs, from)
		p.docs[to] = d // 새 이름에 남아 있던 규칙은 덮어쓴다(새 이름은 비어 있어야 이름을 바꿀 수 있다)
	}
	for _, g := range p.dgroups {
		g.Docs = renameScope(g.Docs, from, to)
	}
	for _, pr := range p.presets {
		pr.Docs = renameScope(pr.Docs, from, to)
	}
}

func (p *Policy) forgetDocLocked(doc string) {
	delete(p.docs, doc)
	for _, g := range p.dgroups {
		g.Docs = dropScope(g.Docs, doc)
	}
	for _, pr := range p.presets {
		pr.Docs = dropScope(pr.Docs, doc)
	}
}

// --- 예전 모델 변환 ---

// LegacyPresetID 는 예전 "모든 문서(*)" 부여를 옮긴 프리셋 ID.
func LegacyPresetID(perm Perm) string {
	return "legacy-" + strings.ReplaceAll(perm.String(), "-", "_")
}

// applyLegacyLocked 는 예전 사용자 기준 부여 하나를 문서 기준 모델에 반영한다. 예전 부여는 (주체, 객체)의
// 최종 값을 기록하므로 같은 자리의 규칙을 그 값으로 바꾸면 된다.
//   - 문서가 주체인 부여(임베딩 허용 범위)는 새 모델에 없으므로 버린다. 임베딩은 열람자 권한만으로 판단한다.
//   - 주체 "*"(모든 사용자)는 기본 사용자 그룹 all 로 바꾼다.
//   - system:create, system:create-board, user:ID 객체는 가상 문서의 단락으로 옮긴다.
//   - 객체 "*"(모든 문서)는 사용자 기준 범위라 문서 규칙으로 바꿀 수 없으므로, 모든 문서 범위의 프리셋
//     (legacy-권한)으로 옮기고 사용자 특성(또는 그룹 all)에 적용한다.
func (p *Policy) applyLegacyLocked(e evLegacySet) error {
	if e.Perm&^All != 0 || e.Doc == "" {
		return ErrInvalid
	}
	switch e.Kind {
	case 2:
		return nil
	case 1:
	default:
		return ErrInvalid
	}
	sub := UserSubject(e.ID)
	if e.ID == Wildcard {
		sub = Subject{SubUserGroup, AllUsers}
	} else if !validSubject(sub) {
		return ErrInvalid
	}
	if e.Doc == Wildcard {
		if e.Section != "" {
			return nil
		}
		// 이 주체가 가진 예전 전체 문서 프리셋을 빼고, 새 값의 프리셋에 넣는다.
		for id, pr := range p.presets {
			if !strings.HasPrefix(id, "legacy-") {
				continue
			}
			if sub.Kind == SubUserGroup {
				pr.UserGroups = remove(pr.UserGroups, AllUsers)
			} else if a := p.users[e.ID]; a != nil {
				a.Presets = remove(a.Presets, id)
			}
		}
		p.pruneUsersLocked()
		if e.Perm != None {
			id := LegacyPresetID(e.Perm)
			pr := p.presets[id]
			if pr == nil {
				pr = &Preset{ID: id, Title: "이전 전체 문서 권한 " + e.Perm.String(), DocGroups: []string{AllDocs}, Allow: e.Perm}
				p.presets[id] = pr
			}
			if sub.Kind == SubUserGroup {
				pr.UserGroups = sortedCopy(append(remove(pr.UserGroups, AllUsers), AllUsers))
			} else {
				a := p.users[e.ID]
				if a == nil {
					a = &UserAttrs{}
					p.users[e.ID] = a
				}
				a.Presets = sortedCopy(append(remove(a.Presets, id), id))
			}
		}
		return nil
	}
	obj := normalizeLegacy(Object{Doc: e.Doc, Section: e.Section})
	if !validObject(obj) {
		return ErrInvalid
	}
	p.setRuleLocked(obj, sub, Bits{Allow: e.Perm})
	return nil
}

// --- 스냅샷 (event.Component) ---

type snapRule struct {
	Section string      `json:"sec,omitempty"`
	Kind    SubjectKind `json:"kind"`
	ID      string      `json:"id,omitempty"`
	Allow   Perm        `json:"allow,omitempty"`
	Deny    Perm        `json:"deny,omitempty"`
}

type snapDoc struct {
	ID      string     `json:"id"`
	Inherit bool       `json:"inherit,omitempty"`
	Rules   []snapRule `json:"rules,omitempty"`
}

type snapshotV2 struct {
	V       int                  `json:"v"`
	Docs    []snapDoc            `json:"docs"`
	Users   map[string]UserAttrs `json:"users"`
	UGroups []UserGroup          `json:"ugroups"`
	DGroups []DocGroup           `json:"dgroups"`
	Presets []Preset             `json:"presets"`
}

func (p *Policy) SnapshotName() string { return "acl" }
func (p *Policy) SnapshotLock()        { p.mu.Lock() }
func (p *Policy) SnapshotUnlock()      { p.mu.Unlock() }

// Snapshot 은 설정만 직렬화한다(렌더링 결과는 복원할 때 다시 만든다).
func (p *Policy) Snapshot() ([]byte, error) {
	s := snapshotV2{V: 2, Users: map[string]UserAttrs{}}
	ids := make([]string, 0, len(p.docs))
	for id := range p.docs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d := p.docs[id]
		sd := snapDoc{ID: id, Inherit: d.Inherit}
		for sec, m := range d.Rules {
			for sub, b := range m {
				sd.Rules = append(sd.Rules, snapRule{sec, sub.Kind, sub.ID, b.Allow, b.Deny})
			}
		}
		sort.Slice(sd.Rules, func(i, j int) bool {
			a, b := sd.Rules[i], sd.Rules[j]
			return fmt.Sprint(a.Section, "\x00", a.Kind, "\x00", a.ID) < fmt.Sprint(b.Section, "\x00", b.Kind, "\x00", b.ID)
		})
		s.Docs = append(s.Docs, sd)
	}
	for id, a := range p.users {
		s.Users[id] = *a
	}
	for _, g := range p.ugroups {
		s.UGroups = append(s.UGroups, *g)
	}
	for _, g := range p.dgroups {
		s.DGroups = append(s.DGroups, *g)
	}
	for _, pr := range p.presets {
		s.Presets = append(s.Presets, *pr)
	}
	sort.Slice(s.UGroups, func(i, j int) bool { return s.UGroups[i].ID < s.UGroups[j].ID })
	sort.Slice(s.DGroups, func(i, j int) bool { return s.DGroups[i].ID < s.DGroups[j].ID })
	sort.Slice(s.Presets, func(i, j int) bool { return s.Presets[i].ID < s.Presets[j].ID })
	return json.Marshal(s)
}

// Restore 는 빈 정책에 스냅샷을 적용한다. 예전(사용자 기준) 스냅샷은 부여 목록 배열이므로 변환해 읽는다.
func (p *Policy) Restore(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := strings.TrimSpace(string(b)); strings.HasPrefix(t, "[") || t == "null" {
		var in []evLegacySet
		if err := json.Unmarshal(b, &in); err != nil {
			return err
		}
		for _, g := range in {
			if err := p.applyLegacyLocked(g); err != nil {
				return err
			}
		}
		p.renderLocked()
		return nil
	}
	var s snapshotV2
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s.V != 2 {
		return fmt.Errorf("acl: unknown snapshot version %d", s.V)
	}
	for _, d := range s.Docs {
		if d.ID == "" {
			return ErrInvalid
		}
		if d.Inherit {
			if d.ID == VirtualDoc {
				return ErrInvalid
			}
			p.docLocked(d.ID).Inherit = true
		}
		for _, r := range d.Rules {
			obj, sub := Object{d.ID, r.Section}, Subject{r.Kind, r.ID}
			if !validObject(obj) || !validSubject(sub) || r.Allow&^All != 0 || r.Deny&^All != 0 {
				return ErrInvalid
			}
			p.setRuleLocked(obj, sub, Bits{r.Allow, r.Deny})
		}
	}
	for id, a := range s.Users {
		if !userIDPattern.MatchString(id) || !a.valid() {
			return ErrInvalid
		}
		if !a.empty() {
			a := normAttrs(a)
			p.users[id] = &a
		}
	}
	for _, g := range s.UGroups {
		if !g.valid() {
			return ErrInvalid
		}
		g := g
		p.ugroups[g.ID] = &g
	}
	for _, g := range s.DGroups {
		if !g.valid() {
			return ErrInvalid
		}
		g := g
		p.dgroups[g.ID] = &g
	}
	for _, pr := range s.Presets {
		if !pr.valid() {
			return ErrInvalid
		}
		pr := pr
		p.presets[pr.ID] = &pr
	}
	p.renderLocked()
	return nil
}
