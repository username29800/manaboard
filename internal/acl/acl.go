// Package acl 은 manaboard 의 권한 모델이다.
//
// 문서 중심 모델:
//   - 사용자마다 접근 범위를 적지 않는다. 문서(와 각 단락)가 "누가 나에게 무엇을 할 수 있는지"를 규칙으로 가진다.
//     규칙 = 주체(사용자, 사용자 그룹, 권한 그룹, 문서 관리자) + 허용 비트 + 차단 비트. 차단이 허용보다 우선한다.
//   - 문서가 아닌 객체(문서 만들기, 게시판 만들기, 사용자, 사용자 그룹, 문서 그룹, 권한 프리셋·그룹)는 하나뿐인
//     가상 문서(VirtualDoc, 형식 코드 0)의 단락으로 다룬다. 각 단락의 규칙이 그 객체에 대한 권한이다.
//   - 사용자 기준의 설정(사용자 그룹 소속, 적용된 프리셋, 문서 관리자 특성)은 사용자 객체(가상 문서의
//     user:ID 단락)의 특성(attribute)으로 둔다. "권한 렌더링"이 이 특성과 프리셋·권한 그룹의 범위를 읽어 문서별
//     규칙과 사용자별 주체 집합으로 바꾼다. 입력이 바뀔 때마다 자동으로 다시 렌더링한다.
//   - 관리자(-admin)는 서버 설정에서 온다. 저장하지 않으며, 계정 자신의 규칙은 그대로 둔 채 모든 객체에 대해
//     모든 권한으로 덮어쓴다.
//
// 권한 판단(누가 무엇을 바꿀 수 있는지)은 app 이 한다. 이 패키지의 변경 함수는 검사 없이 적용한다.
package acl

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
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

// ParsePerm 은 "rwx", "r-x", "rx", "-", "" 같은 권한 문자열을 읽는다.
func ParsePerm(s string) (Perm, bool) {
	if len(s) > 3 {
		return 0, false
	}
	var p Perm
	for _, c := range s {
		switch c {
		case 'r':
			p |= Read
		case 'w':
			p |= Write
		case 'x':
			p |= Ref
		case '-':
		default:
			return 0, false
		}
	}
	return p, true
}

// Object 는 권한 대상: 문서(또는 가상 문서)와 단락. Section 이 비어 있으면 문서 전체.
type Object struct {
	Doc     string
	Section string
}

func (o Object) String() string {
	if o.Section == "" {
		return o.Doc
	}
	return o.Doc + "#" + o.Section
}

const (
	// SystemACLDoc 은 ACL 시스템 데이터 문서(관리 화면)의 ID.
	SystemACLDoc = "system:acl"
	// VirtualDoc 은 문서가 아닌 객체를 단락으로 담는 가상 문서(형식 코드 0)의 ID. 하나뿐이다.
	VirtualDoc = "system:virtual"
)

// 가상 문서의 단락.
const (
	SecCreate      = "create"       // 새 문서 만들기(W)
	SecCreateBoard = "create-board" // 게시판 만들기(W, 사용자 한 사람씩)
)

// 가상 문서 단락 종류(접두사). "종류:*" 단락의 규칙은 그 종류의 모든 객체에 적용된다.
const (
	KindUser      = "user"
	KindUserGroup = "ugroup"
	KindDocGroup  = "dgroup"
	KindPreset    = "preset" // 권한 프리셋과 권한 그룹
)

// Virtual 은 가상 문서의 단락 객체.
func Virtual(sec string) Object { return Object{Doc: VirtualDoc, Section: sec} }

// UserObject 는 사용자 객체(가상 문서의 user:ID 단락).
func UserObject(id string) Object { return Virtual(KindUser + ":" + id) }

// KindObject 는 종류별 객체(가상 문서의 종류:ID 단락).
func KindObject(kind, id string) Object { return Virtual(kind + ":" + id) }

// Wildcard 는 "그 종류의 모든 객체"를 뜻하는 ID.
const Wildcard = "*"

// 기본 제공 그룹. 정의를 바꾸거나 지울 수 없다.
const (
	AllUsers = "all" // 사용자 그룹: 모든 사용자
	AllDocs  = "all" // 문서 그룹: 모든 문서
)

var (
	ErrDenied  = errors.New("acl: permission denied")
	ErrInvalid = errors.New("acl: invalid rule")
)

// SubjectKind 는 규칙의 주체 종류.
type SubjectKind uint8

const (
	SubUser        SubjectKind = 1 // 개별 사용자
	SubUserGroup   SubjectKind = 2 // 사용자 그룹(포함 그룹 전개)
	SubPermGroup   SubjectKind = 3 // 권한 그룹(결합한 사용자 그룹의 구성원)
	SubPreset      SubjectKind = 4 // 권한 프리셋(렌더링 결과로만 생긴다)
	SubDocManagers SubjectKind = 5 // 문서 관리자 특성을 가진 사용자(새 문서에 붙는다)
)

// Subject 는 규칙의 주체.
type Subject struct {
	Kind SubjectKind
	ID   string
}

func UserSubject(id string) Subject { return Subject{SubUser, id} }

// DocManagers 는 문서 관리자 주체.
var DocManagers = Subject{Kind: SubDocManagers}

func (s Subject) String() string {
	switch s.Kind {
	case SubUser:
		return "user:" + s.ID
	case SubUserGroup:
		return "ugroup:" + s.ID
	case SubPermGroup:
		return "pgroup:" + s.ID
	case SubPreset:
		return "preset:" + s.ID
	case SubDocManagers:
		return "docmanagers"
	}
	return "?"
}

// ParseSubject 는 "user:alice", "ugroup:dev", "pgroup:editors", "docmanagers" 를 읽는다.
// 예전 표기 "user:*"(모든 사용자)는 ugroup:all 로 읽는다. preset: 주체는 렌더링만 만든다(직접 쓸 수 없다).
func ParseSubject(s string) (Subject, bool) {
	s = strings.TrimSpace(s)
	if s == "docmanagers" {
		return DocManagers, true
	}
	k, id, ok := strings.Cut(s, ":")
	if !ok {
		return Subject{}, false
	}
	var sub Subject
	switch k {
	case "user":
		if id == Wildcard {
			return Subject{SubUserGroup, AllUsers}, true
		}
		sub = Subject{SubUser, id}
	case "ugroup":
		sub = Subject{SubUserGroup, id}
	case "pgroup":
		sub = Subject{SubPermGroup, id}
	default:
		return Subject{}, false
	}
	return sub, validSubject(sub)
}

var (
	userIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)
	groupIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// ValidGroupID 는 그룹·프리셋 ID 규칙.
func ValidGroupID(id string) bool { return groupIDPattern.MatchString(id) }

func validSubject(s Subject) bool {
	switch s.Kind {
	case SubUser:
		return userIDPattern.MatchString(s.ID)
	case SubUserGroup, SubPermGroup, SubPreset:
		return groupIDPattern.MatchString(s.ID)
	case SubDocManagers:
		return s.ID == ""
	}
	return false
}

// ParseObject 는 "문서ID", "문서ID#단락" 을 읽는다. 예전 객체 이름은 가상 문서 단락으로 옮긴다:
// system:create → system:virtual#create, system:create-board → #create-board, user:ID → #user:ID.
func ParseObject(s string) (Object, bool) {
	s = strings.TrimSpace(s)
	d, sec, _ := strings.Cut(s, "#")
	if d == "" {
		return Object{}, false
	}
	o := normalizeLegacy(Object{Doc: d, Section: sec})
	return o, validObject(o)
}

// normalizeLegacy 는 예전 모델의 객체 이름을 새 이름으로 바꾼다.
func normalizeLegacy(o Object) Object {
	switch {
	case o.Doc == "system:create" && o.Section == "":
		return Virtual(SecCreate)
	case o.Doc == "system:create-board" && o.Section == "":
		return Virtual(SecCreateBoard)
	case strings.HasPrefix(o.Doc, "user:") && o.Section == "":
		return Virtual(o.Doc)
	}
	return o
}

func validObject(o Object) bool {
	if o.Doc == "" || len(o.Doc) > 200 || len(o.Section) > 200 || strings.ContainsAny(o.Doc+o.Section, "\n\r") {
		return false
	}
	if o.Doc == VirtualDoc {
		return validVirtualSection(o.Section)
	}
	return true
}

func validVirtualSection(sec string) bool {
	switch sec {
	case SecCreate, SecCreateBoard:
		return true
	}
	k, id, ok := strings.Cut(sec, ":")
	if !ok {
		return false
	}
	switch k {
	case KindUser:
		return id == Wildcard || userIDPattern.MatchString(id)
	case KindUserGroup, KindDocGroup, KindPreset:
		return id == Wildcard || groupIDPattern.MatchString(id)
	}
	return false
}

// Bits 는 한 규칙의 허용·차단 비트.
type Bits struct {
	Allow Perm `json:"allow,omitempty"`
	Deny  Perm `json:"deny,omitempty"`
}

func (b Bits) zero() bool { return b.Allow == 0 && b.Deny == 0 }

func (b Bits) String() string {
	if b.Deny == 0 {
		return b.Allow.String()
	}
	return fmt.Sprintf("%s !%s", b.Allow, b.Deny)
}

// UserAttrs 는 사용자 객체의 특성.
type UserAttrs struct {
	DocManager bool     `json:"doc_manager,omitempty"` // 새로 만드는 모든 문서에 rwx
	UserGroups []string `json:"ugroups,omitempty"`     // 직접 속한 사용자 그룹
	Presets    []string `json:"presets,omitempty"`     // 직접 적용된 권한 프리셋(권한 그룹은 사용자를 직접 받지 않는다)
}

func (u UserAttrs) empty() bool {
	return !u.DocManager && len(u.UserGroups) == 0 && len(u.Presets) == 0
}

// UserGroup 은 사용자 그룹. Includes 에 적은 그룹의 구성원도 이 그룹의 구성원이다.
type UserGroup struct {
	ID       string   `json:"id"`
	Title    string   `json:"title,omitempty"`
	Includes []string `json:"includes,omitempty"`
}

// DocGroup 은 문서 그룹. Docs 는 "문서ID" 또는 "문서ID#단락", Includes 는 포함하는 다른 문서 그룹.
type DocGroup struct {
	ID       string   `json:"id"`
	Title    string   `json:"title,omitempty"`
	Docs     []string `json:"docs,omitempty"`
	Includes []string `json:"includes,omitempty"`
}

// Preset 은 권한 프리셋: 적용 대상(사용자는 사용자 특성 Presets 로, 사용자 그룹은 UserGroups 로),
// 권한 범위(문서와 문서 그룹), 명시적으로 허용·차단할 비트. PermGroup 이면 권한 그룹이다: 개별 사용자를
// 받지 않고(사용자 필드가 빈 프리셋) 사용자 그룹과 결합해 쓴다. 문서 규칙의 주체(pgroup:ID)로도 쓸 수 있다.
type Preset struct {
	ID         string   `json:"id"`
	Title      string   `json:"title,omitempty"`
	PermGroup  bool     `json:"perm_group,omitempty"`
	UserGroups []string `json:"ugroups,omitempty"`
	Docs       []string `json:"docs,omitempty"`
	DocGroups  []string `json:"dgroups,omitempty"`
	Allow      Perm     `json:"allow,omitempty"`
	Deny       Perm     `json:"deny,omitempty"`
}

// Subject 는 프리셋이 문서 규칙에 나타날 때의 주체.
func (p Preset) Subject() Subject {
	if p.PermGroup {
		return Subject{SubPermGroup, p.ID}
	}
	return Subject{SubPreset, p.ID}
}

const maxTitle = 100
const maxListLen = 1000

func validTitle(t string) bool {
	return len(t) <= maxTitle && !strings.ContainsAny(t, "\n\r")
}

func validIDs(ids []string, ok func(string) bool) bool {
	if len(ids) > maxListLen {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !ok(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func validScopeItem(s string) bool {
	o, ok := ParseObject(s)
	return ok && o.Doc != VirtualDoc && o.String() == s
}

func (g UserGroup) valid() bool {
	return ValidGroupID(g.ID) && g.ID != AllUsers && validTitle(g.Title) && validIDs(g.Includes, ValidGroupID) && !contains(g.Includes, g.ID)
}

func (g DocGroup) valid() bool {
	return ValidGroupID(g.ID) && g.ID != AllDocs && validTitle(g.Title) && validIDs(g.Docs, validScopeItem) &&
		validIDs(g.Includes, ValidGroupID) && !contains(g.Includes, g.ID)
}

func (p Preset) valid() bool {
	return ValidGroupID(p.ID) && validTitle(p.Title) && validIDs(p.UserGroups, ValidGroupID) && validIDs(p.Docs, validScopeItem) &&
		validIDs(p.DocGroups, ValidGroupID) && p.Allow&^All == 0 && p.Deny&^All == 0
}

func (u UserAttrs) valid() bool {
	return validIDs(u.UserGroups, ValidGroupID) && validIDs(u.Presets, ValidGroupID) && !contains(u.UserGroups, AllUsers)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
