// Package acl 은 type code 5(ACL 시스템 데이터) 문서가 표현하는 권한 모델을 구현한다.
//
// 규칙:
//   - 권한은 읽기(R)/쓰기(W)/참조(X) 세 비트. 기본값은 전부 거부.
//   - 주체(Principal)는 사용자 또는 문서다. 문서도 다른 문서에 대한 권한을 가진다
//     (예: 문서 A 가 문서 B 를 임베딩하려면 A 가 B 에 대한 R 이 필요).
//   - 객체(Object)는 문서 전체 또는 문서의 단락(section)이다. 단락 권한은 해당 단락에
//     명시적 부여가 있으면 그것을, 없으면 문서 전체 권한을 따르되, 항상 문서 전체
//     권한으로 상한이 걸린다(문서를 못 여는데 단락만 열리는 상황 방지).
//   - 문서 안에서의 실효 권한 = (컨테이너 문서의 권한) & (사용자 권한).
//   - 누구도 자신이 가진 권한을 넘어서는 권한을 부여할 수 없다.
//   - 읽기 없음: 열기/임베딩 불가. 쓰기 없음: 수정 불가. 참조 없음: 링크 문법이 일반 텍스트로 렌더링.
package acl

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"manaboard/internal/event"
	"manaboard/internal/store"
)

// Perm 은 권한 비트 집합.
type Perm uint8

const (
	Read Perm = 1 << iota
	Write
	Ref
	None Perm = 0
	All       = Read | Write | Ref
)

// Has 는 p 가 q 의 모든 비트를 포함하는지 반환한다.
func (p Perm) Has(q Perm) bool { return p&q == q }

func (p Perm) String() string {
	s := []byte("---")
	if p.Has(Read) {
		s[0] = 'r'
	}
	if p.Has(Write) {
		s[1] = 'w'
	}
	if p.Has(Ref) {
		s[2] = 'x'
	}
	return string(s)
}

// PrincipalKind 는 주체 종류.
type PrincipalKind uint8

const (
	UserPrincipal PrincipalKind = iota + 1
	DocPrincipal
)

// Principal 은 권한 주체.
type Principal struct {
	Kind PrincipalKind
	ID   string
}

func User(id string) Principal { return Principal{UserPrincipal, id} }
func Doc(id string) Principal  { return Principal{DocPrincipal, id} }

// Object 는 권한 대상. Section 이 비어 있으면 문서 전체.
type Object struct {
	Doc     string
	Section string
}

// SystemACLDoc 은 ACL 시스템 데이터 문서의 ID. 이 문서에 대한 W 가 권한 부여 자격이다.
const SystemACLDoc = "system:acl"

var (
	ErrDenied  = errors.New("acl: permission denied")
	ErrInvalid = errors.New("acl: invalid grant")
)

// Policy 는 권한 테이블.
type Policy struct {
	mu     sync.RWMutex
	grants map[Principal]map[Object]Perm
	admins map[string]bool
	sink   event.Sink // nil 이면 메모리 전용(테스트)
}

// NewPolicy 는 관리자 목록으로 정책을 만든다. 관리자 지정은 기동 설정(-admin)에서 오며 영속화하지 않는다.
// 저장소 재생이 끝난 뒤 AttachSink 로 연결한다.
func NewPolicy(admins ...string) *Policy {
	p := &Policy{grants: map[Principal]map[Object]Perm{}, admins: map[string]bool{}}
	for _, a := range admins {
		if a == "" {
			continue
		}
		p.admins[a] = true
	}
	return p
}

// IsAdmin 은 관리자 여부.
func (p *Policy) IsAdmin(user string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.admins[user]
}

// Effective 는 주체의 객체에 대한 실효 권한.
func (p *Policy) Effective(who Principal, obj Object) Perm {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.effectiveLocked(who, obj)
}

// Wildcard 는 "모든 주체" 또는 "모든 객체"를 뜻하는 ID.
const Wildcard = "*"

// wildcardFor 는 객체 ID 에 적용되는 와일드카드 객체 ID. 시스템 객체(system:*)에는 와일드카드가 없다
// (실수로 "모두에게 모든 문서 읽기"를 줘도 ACL 시스템 문서는 열리지 않게).
func wildcardFor(doc string) string {
	switch {
	case strings.HasPrefix(doc, "system:"):
		return ""
	case strings.HasPrefix(doc, "user:"):
		return "user:*"
	}
	return Wildcard
}

func (p *Policy) effectiveLocked(who Principal, obj Object) Perm {
	if who.Kind == UserPrincipal && p.admins[who.ID] {
		return All
	}
	whos := []Principal{who}
	if who.ID != Wildcard {
		whos = append(whos, Principal{who.Kind, Wildcard})
	}
	docs := []Object{{Doc: obj.Doc}}
	if w := wildcardFor(obj.Doc); w != "" && w != obj.Doc {
		docs = append(docs, Object{Doc: w})
	}
	var docPerm Perm
	for _, w := range whos {
		for _, o := range docs {
			docPerm |= p.grants[w][o]
		}
	}
	if obj.Section == "" {
		return docPerm
	}
	var sec Perm
	found := false
	for _, w := range whos {
		if sp, ok := p.grants[w][obj]; ok {
			sec |= sp
			found = true
		}
	}
	if found {
		return sec & docPerm // 단락 권한은 문서 전체 권한을 넘을 수 없다
	}
	return docPerm
}

// SystemSet 은 권한 검사 없이 값을 설정한다. 문서 생성자 소유권 부여, 초기 기본값 같은
// 시스템 자동 처리에만 쓴다(by 는 "system:..." 로 감사 기록에 남는다).
func (p *Policy) SystemSet(by string, who Principal, obj Object, perm Perm) error {
	if !strings.HasPrefix(by, "system:") || perm&^All != 0 || !validPrincipal(who) || obj.Doc == "" {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.setLocked(by, who, obj, perm)
}

func (p *Policy) setLocked(by string, who Principal, obj Object, perm Perm) error {
	payload, err := json.Marshal(evSet{Granter: by, Kind: who.Kind, ID: who.ID, Doc: obj.Doc, Section: obj.Section, Perm: perm})
	if err != nil {
		return err
	}
	apply := func() error { return p.applyLocked(event.ACLSet, payload) }
	if p.sink == nil {
		return apply()
	}
	return p.sink.Commit(event.ACLSet, payload, apply)
}

// HasAnyGrants 는 정책이 비어 있지 않은지(첫 기동 기본값 설정 판단용).
func (p *Policy) HasAnyGrants() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.grants) > 0
}

// InDocument 는 사용자가 container 문서 안에서 target 을 다룰 때의 실효 권한:
// 문서 권한을 먼저 적용한 뒤 사용자 권한으로 마스킹한다.
func (p *Policy) InDocument(user string, container string, target Object) Perm {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.effectiveLocked(Doc(container), target) & p.effectiveLocked(User(user), target)
}

// Grant 는 granter 가 target 에게 obj 에 대한 권한을 perm 으로 설정한다.
// granter 가 보유한 비트만 변경할 수 있다(부여·회수 모두). 보유하지 않은 비트를 요청하면 거부.
// 결과 값(최종 권한)이 이벤트로 기록되므로, 재생 시 권한 검사 없이 같은 상태가 복원된다.
func (p *Policy) Grant(granter string, target Principal, obj Object, perm Perm) error {
	if perm&^All != 0 || !validPrincipal(target) || obj.Doc == "" {
		return ErrInvalid
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	g := User(granter)
	if !p.effectiveLocked(g, Object{Doc: SystemACLDoc}).Has(Write) {
		return ErrDenied
	}
	mine := p.effectiveLocked(g, obj)
	if perm&^mine != 0 {
		return ErrDenied
	}
	final := (p.grants[target][obj] &^ mine) | perm
	ev := evSet{Granter: granter, Kind: target.Kind, ID: target.ID, Doc: obj.Doc, Section: obj.Section, Perm: final}
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	apply := func() error { return p.applyLocked(event.ACLSet, payload) }
	if p.sink == nil {
		return apply()
	}
	return p.sink.Commit(event.ACLSet, payload, apply)
}

// evSet 은 ACL 변경 이벤트. Granter 는 감사용이며 재생 시 권한 검사에 쓰지 않는다.
type evSet struct {
	Granter string        `json:"by"`
	Kind    PrincipalKind `json:"kind"`
	ID      string        `json:"id"`
	Doc     string        `json:"doc"`
	Section string        `json:"sec,omitempty"`
	Perm    Perm          `json:"perm"`
}

func validPrincipal(p Principal) bool {
	return (p.Kind == UserPrincipal || p.Kind == DocPrincipal) && p.ID != ""
}

// AttachSink 는 이후의 모든 변경을 s 에 기록하도록 한다. 재생 완료 후 한 번 호출한다.
func (p *Policy) AttachSink(s event.Sink) {
	p.mu.Lock()
	p.sink = s
	p.mu.Unlock()
}

// ApplyEvent 는 event.Applier 구현(기동 시 재생용).
func (p *Policy) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	if kind != event.ACLSet {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return true, p.applyLocked(kind, payload)
}

func (p *Policy) applyLocked(_ store.Kind, payload []byte) error {
	var e evSet
	if err := json.Unmarshal(payload, &e); err != nil {
		return fmt.Errorf("acl: bad event payload: %w", err)
	}
	target := Principal{Kind: e.Kind, ID: e.ID}
	if e.Perm&^All != 0 || !validPrincipal(target) || e.Doc == "" {
		return ErrInvalid
	}
	obj := Object{Doc: e.Doc, Section: e.Section}
	m := p.grants[target]
	if m == nil {
		m = map[Object]Perm{}
		p.grants[target] = m
	}
	if e.Perm == None {
		delete(m, obj)
	} else {
		m[obj] = e.Perm
	}
	return nil
}

// --- 스냅샷 (event.Component) ---

type snapGrant struct {
	Kind    PrincipalKind `json:"kind"`
	ID      string        `json:"id"`
	Doc     string        `json:"doc"`
	Section string        `json:"sec,omitempty"`
	Perm    Perm          `json:"perm"`
}

func (p *Policy) SnapshotName() string { return "acl" }
func (p *Policy) SnapshotLock()        { p.mu.Lock() }
func (p *Policy) SnapshotUnlock()      { p.mu.Unlock() }

func (p *Policy) Snapshot() ([]byte, error) {
	var out []snapGrant
	for who, m := range p.grants {
		for obj, perm := range m {
			out = append(out, snapGrant{Kind: who.Kind, ID: who.ID, Doc: obj.Doc, Section: obj.Section, Perm: perm})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return fmt.Sprint(a.Kind, a.ID, a.Doc, a.Section) < fmt.Sprint(b.Kind, b.ID, b.Doc, b.Section)
	})
	return json.Marshal(out)
}

func (p *Policy) Restore(b []byte) error {
	var in []snapGrant
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range in {
		who := Principal{Kind: g.Kind, ID: g.ID}
		if g.Perm&^All != 0 || !validPrincipal(who) || g.Doc == "" {
			return ErrInvalid
		}
		m := p.grants[who]
		if m == nil {
			m = map[Object]Perm{}
			p.grants[who] = m
		}
		m[Object{Doc: g.Doc, Section: g.Section}] = g.Perm
	}
	return nil
}

// Grants 는 주체의 모든 명시적 부여를 반환한다(관리 화면용).
func (p *Policy) Grants(who Principal) map[Object]Perm {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := map[Object]Perm{}
	for o, v := range p.grants[who] {
		out[o] = v
	}
	return out
}

// GrantEntry 는 관리 화면용 부여 항목.
type GrantEntry struct {
	Who  Principal
	Obj  Object
	Perm Perm
}

// AllGrants 는 전체 부여 목록을 정렬해 반환한다.
func (p *Policy) AllGrants() []GrantEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []GrantEntry
	for who, m := range p.grants {
		for obj, perm := range m {
			out = append(out, GrantEntry{who, obj, perm})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Obj.Doc != b.Obj.Doc {
			return a.Obj.Doc < b.Obj.Doc
		}
		if a.Obj.Section != b.Obj.Section {
			return a.Obj.Section < b.Obj.Section
		}
		if a.Who.Kind != b.Who.Kind {
			return a.Who.Kind < b.Who.Kind
		}
		return a.Who.ID < b.Who.ID
	})
	return out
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

// RevokeAllFor 는 주체의 모든 권한을 제거한다(계정·문서 삭제 시). 권한 검사는 호출자 책임.
func (p *Policy) RevokeAllFor(by string, who Principal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for obj := range p.grants[who] {
		ev := evSet{Granter: by, Kind: who.Kind, ID: who.ID, Doc: obj.Doc, Section: obj.Section, Perm: None}
		payload, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		apply := func() error { return p.applyLocked(event.ACLSet, payload) }
		if p.sink == nil {
			err = apply()
		} else {
			err = p.sink.Commit(event.ACLSet, payload, apply)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// RevokeObject 는 객체(문서 전체와 그 단락)에 대한 모든 부여를 제거한다(문서 파기 시: 같은 ID 로
// 새 문서가 만들어졌을 때 예전 권한이 되살아나지 않게). 권한 검사는 호출자 책임.
func (p *Policy) RevokeObject(by, doc string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	type pair struct {
		who Principal
		obj Object
	}
	var todo []pair
	for who, m := range p.grants {
		for obj := range m {
			if obj.Doc == doc {
				todo = append(todo, pair{who, obj})
			}
		}
	}
	for _, t := range todo {
		if err := p.setLocked(by, t.who, t.obj, None); err != nil {
			return err
		}
	}
	return nil
}

// RenameDoc 은 문서 이름이 바뀔 때 그 문서를 대상으로 한 권한과 그 문서가 주체인 권한을 새 이름으로 옮긴다.
// 시스템 작업이다(호출자가 문서 쓰기 권한을 먼저 확인). 옮긴 뒤 옛 이름의 권한은 없다.
func (p *Policy) RenameDoc(by, from, to string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	type move struct {
		who, nwho Principal
		obj, nobj Object
		perm      Perm
	}
	var todo []move
	for who, m := range p.grants {
		for obj, perm := range m {
			nwho, nobj := who, obj
			if who.Kind == DocPrincipal && who.ID == from {
				nwho.ID = to
			}
			if obj.Doc == from {
				nobj.Doc = to
			}
			if nwho != who || nobj != obj {
				todo = append(todo, move{who, nwho, obj, nobj, perm})
			}
		}
	}
	for _, t := range todo {
		if err := p.setLocked(by, t.who, t.obj, None); err != nil {
			return err
		}
	}
	for _, t := range todo {
		if err := p.setLocked(by, t.nwho, t.nobj, t.perm); err != nil {
			return err
		}
	}
	return nil
}
