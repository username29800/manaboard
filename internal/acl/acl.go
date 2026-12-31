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

func (p *Policy) effectiveLocked(who Principal, obj Object) Perm {
	if who.Kind == UserPrincipal && p.admins[who.ID] {
		return All
	}
	g := p.grants[who]
	docPerm := g[Object{Doc: obj.Doc}]
	if obj.Section == "" {
		return docPerm
	}
	if sp, ok := g[obj]; ok {
		return sp & docPerm
	}
	return docPerm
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
	if p.sink != nil {
		if _, err := p.sink.Append(event.ACLSet, payload); err != nil {
			return fmt.Errorf("acl: persist: %w", err)
		}
	}
	return p.applyLocked(event.ACLSet, payload)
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
