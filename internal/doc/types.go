// Package doc 은 위키 문서 모델(type code 1~6)과 문서 저장소를 구현한다.
package doc

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// TypeCode 는 문서 형식 코드.
type TypeCode uint8

const (
	TypeVirtual   TypeCode = 0 // 가상 문서(system:virtual): 권한 전용 객체. 문서 저장소에 만들 수 없다(Valid 가 아니다)
	TypeReference TypeCode = 1 // 참고자료: 위키 문서 (TOC + 페이지 헤더 자동)
	TypeForum     TypeCode = 2 // 포럼: 인덱스 기반 스레드, 서브스레드
	TypeWorkspace TypeCode = 3 // 워크스페이스: 역방향 스택 포럼 + 태그 기반 파일 저장소
	TypeCategory  TypeCode = 4 // 주 분류: 분류 소속 변경 로그 스레드 + 자동 헤드
	TypeACL       TypeCode = 5 // ACL 시스템 데이터: 권한·문서·사용자 관리 UI 겸 데이터
	TypeBoard     TypeCode = 6 // 게시판: 게시판형 분류 문서. 소속 문서(type 1~3)가 게시판의 글이 된다
)

func (t TypeCode) String() string {
	switch t {
	case TypeReference:
		return "reference"
	case TypeForum:
		return "forum"
	case TypeWorkspace:
		return "workspace"
	case TypeCategory:
		return "category"
	case TypeACL:
		return "acl"
	case TypeBoard:
		return "board"
	case TypeVirtual:
		return "virtual"
	}
	return "unknown"
}

// Korean 은 화면 표시용 이름.
func (t TypeCode) Korean() string {
	switch t {
	case TypeReference:
		return "참고자료"
	case TypeForum:
		return "포럼"
	case TypeWorkspace:
		return "워크스페이스"
	case TypeCategory:
		return "주 분류"
	case TypeACL:
		return "ACL 시스템 데이터"
	case TypeBoard:
		return "게시판"
	case TypeVirtual:
		return "가상 문서"
	}
	return "알 수 없음"
}

// Valid 는 정의된 코드인지 검사한다.
func (t TypeCode) Valid() bool { return t >= TypeReference && t <= TypeBoard }

// IsACL, IsCategory, IsWorkspace, IsBoard 는 템플릿용 형식 판별.
func (t TypeCode) IsACL() bool       { return t == TypeACL }
func (t TypeCode) IsCategory() bool  { return t == TypeCategory }
func (t TypeCode) IsWorkspace() bool { return t == TypeWorkspace }
func (t TypeCode) IsBoard() bool     { return t == TypeBoard }

// Groups 는 다른 문서를 소속으로 모으는(주 분류 자리에 올 수 있는) 형식인지.
func (t TypeCode) Groups() bool { return t == TypeCategory || t == TypeBoard }

// BoardPostable 은 게시판의 글이 될 수 있는 형식인지(참고자료·포럼·워크스페이스).
func (t TypeCode) BoardPostable() bool {
	return t == TypeReference || t == TypeForum || t == TypeWorkspace
}

// IsThread 는 포럼 계열(글 목록을 가지는) 형식인지.
func (t TypeCode) IsThread() bool { return t == TypeForum || t == TypeWorkspace || t == TypeCategory }

// Reversed 는 역방향(최신 글이 위, 헤드는 항상 맨 위) 스택형인지.
func (t TypeCode) Reversed() bool { return t == TypeWorkspace || t == TypeCategory }

// ShowTOCByDefault 는 TOC 기본 표시 여부 (포럼 계열은 숨김).
func (t TypeCode) ShowTOCByDefault() bool { return !t.IsThread() && t != TypeBoard }

// Meta 는 리비전의 메타데이터(페이지 헤더의 원천).
type Meta struct {
	Title        string   `json:"title"`
	Tags         []string `json:"tags,omitempty"`
	MainCategory string   `json:"main,omitempty"` // 주 분류(type 4) 또는 게시판(type 6) 문서 ID
	Categories   []string `json:"cats,omitempty"` // 일반 분류 문서들(헤더에 역링크로 표시)
	ShowTOC      *bool    `json:"toc,omitempty"`  // nil 이면 형식 기본값
	// Intro 는 이 화면에 임베딩할 소개 문서 ID. 게시판(type 6)과, 메인 페이지 설정을 담는 ACL 시스템 문서만 쓴다.
	// 문서 고치기로는 바뀌지 않고 app.SetIntro 로만 정한다.
	Intro string `json:"intro,omitempty"`
	// Pinned 는 게시판(type 6) 글 목록 위에 늘 고정할 글 ID(고정한 순서, 최근이 앞). app.PinPost 로만 바꾼다.
	Pinned []string `json:"pinned,omitempty"`
}

// Revision 은 문서 본문의 한 판. 본문은 문서 데이터 키로 봉인되어 있다.
type Revision struct {
	Rev     int       `json:"rev"`
	Author  string    `json:"by"`
	Time    time.Time `json:"at"`
	Meta    Meta      `json:"meta"`
	Comment string    `json:"comment,omitempty"`
	Sealed  []byte    `json:"sealed"`
}

// Article 은 스레드 안의 글. 헤드(#0)의 본문은 문서 리비전이 담는다.
type Article struct {
	Seq       int       `json:"seq"` // 게시 순서(앵커용)
	Index     Index     `json:"-"`
	IndexText string    `json:"index"`
	Subthread string    `json:"sub,omitempty"`
	Author    string    `json:"by"`
	Time      time.Time `json:"at"`
	Sealed    []byte    `json:"sealed,omitempty"`
	System    bool      `json:"sys,omitempty"`  // 시스템이 만든 글(주 분류 로그 등)
	Text      string    `json:"text,omitempty"` // 시스템 글의 평문(개인정보 없음)
}

// FileVersion 은 워크스페이스 파일의 한 상태.
type FileVersion struct {
	Blob   string    `json:"blob"`   // blob 파일 ID
	SHA256 string    `json:"sha256"` // 평문 해시(무결성 재확인용)
	Size   int64     `json:"size"`
	MIME   string    `json:"mime"`
	Author string    `json:"by"`
	Time   time.Time `json:"at"`
}

// TagRequest 는 사용자 정의 태그 생성 요청.
type TagRequest struct {
	Tag      string    `json:"tag"`
	By       string    `json:"by"`
	Time     time.Time `json:"at"`
	Decided  bool      `json:"decided,omitempty"`
	Approved bool      `json:"approved,omitempty"`
	Decider  string    `json:"decider,omitempty"`
}

// CatEvent 는 주 분류 소속 변경 기록.
type CatEvent struct {
	Doc   string    `json:"doc"`
	Added bool      `json:"added"`
	By    string    `json:"by"`
	Time  time.Time `json:"at"`
}

// Header 는 모든 문서에 자동으로 붙는 페이지 헤더(렌더링 시 열람자 권한으로 걸러 채운다).
type Header struct {
	MainCategory string
	Categories   []string
	Title        string
	TOC          string // TOC 임베딩 필드(HTML)
	Tags         []string
	Graph        []WeightedEdge
}

// WeightedEdge 는 링크 그래프의 간선.
type WeightedEdge struct {
	Other  string
	Weight float64
	Out    bool // true: 이 문서 → Other, false: Other → 이 문서
}

var (
	ErrDocID    = errors.New("doc: invalid document id")
	ErrFileName = errors.New("doc: invalid file name")
)

// 혼동·우회용 보이지 않는 문자와 양방향 제어 문자.
func invisible(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0xFEFF, r == 0x00AD:
		return true
	}
	return unicode.IsControl(r)
}

// ValidDocID 는 문서 ID(=제목 경로) 규칙을 검사한다.
// 유니코드 제목을 허용하되 제어·보이지 않는 문자, 문법 기호, 앞뒤 공백, 예약 접두사를 막는다.
func ValidDocID(id string) error {
	if id == "" || len(id) > 200 || !utf8.ValidString(id) || strings.TrimSpace(id) != id {
		return ErrDocID
	}
	if strings.ContainsAny(id, "#|[]{}<>?\\\"`") || strings.Contains(id, "::") || strings.Contains(id, "//") ||
		strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") || strings.HasPrefix(id, ".") || strings.Contains(id, "/.") {
		return ErrDocID
	}
	for _, r := range id {
		if invisible(r) {
			return ErrDocID
		}
	}
	lower := strings.ToLower(id)
	for _, p := range []string{"user:", "system:", "api:", "static:"} {
		if strings.HasPrefix(lower, p) {
			return ErrDocID
		}
	}
	return nil
}

// ValidFileName 은 워크스페이스 파일 이름 규칙.
func ValidFileName(n string) error {
	if n == "" || len(n) > 128 || !utf8.ValidString(n) || strings.TrimSpace(n) != n || strings.HasPrefix(n, ".") ||
		strings.ContainsAny(n, "/\\:*?\"<>|#") {
		return ErrFileName
	}
	for _, r := range n {
		if invisible(r) {
			return ErrFileName
		}
	}
	return nil
}
