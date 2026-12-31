// Package doc 은 위키 문서 모델(type code 1~5)을 정의한다.
package doc

import "time"

// TypeCode 는 문서 형식 코드.
type TypeCode uint8

const (
	TypeReference TypeCode = 1 // 참고자료: 위키 문서 (TOC + 페이지 헤더 자동)
	TypeForum     TypeCode = 2 // 포럼: 인덱스 기반 스레드, 서브스레드
	TypeWorkspace TypeCode = 3 // 워크스페이스: 역방향 스택 포럼 + 태그 기반 파일 저장소
	TypeCategory  TypeCode = 4 // 주 분류: 분류 소속 변경 로그 스레드 + 자동 헤드
	TypeACL       TypeCode = 5 // ACL 시스템 데이터: 권한·문서·사용자 관리 UI 겸 데이터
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
	}
	return "unknown"
}

// Valid 는 정의된 코드인지 검사한다.
func (t TypeCode) Valid() bool { return t >= TypeReference && t <= TypeACL }

// ShowTOCByDefault 는 TOC 기본 표시 여부 (포럼 계열은 숨김).
func (t TypeCode) ShowTOCByDefault() bool { return t == TypeReference || t == TypeACL }

// Header 는 모든 문서에 자동으로 붙는 페이지 헤더.
type Header struct {
	MainCategory string         // 주 분류 (type 4 문서 ID)
	Backlinks    []string       // 일반 분류 문서 역링크
	Title        string         //
	TOC          []TOCEntry     // TOC 임베딩 필드
	Tags         []string       //
	LinkGraph    []WeightedEdge // weighted links graph (주변 문서와의 가중 링크)
}

// TOCEntry 는 목차 항목.
type TOCEntry struct {
	Level  int
	Anchor string
	Text   string
}

// WeightedEdge 는 링크 그래프의 간선. Weight 계산식은 docs/ARCHITECTURE.md 참고.
type WeightedEdge struct {
	From, To string
	Weight   float64
}

// Document 는 저장 단위. 포럼 계열은 서브스레드까지 한 Document 로 저장된다.
type Document struct {
	ID       string
	Type     TypeCode
	Header   Header
	Revision uint64
	Updated  time.Time
	// Sections 는 단락 단위 본문. ACL 은 단락 ID 단위로 적용된다.
	Sections []Section
	// Articles 는 포럼 계열(type 2~4)의 글 목록.
	Articles []Article
}

// Section 은 문서 단락.
type Section struct {
	ID     string // 안정적인 단락 ID (편집 후에도 유지)
	Source string // 자체 문법 원문
}

// Article 은 스레드 내부의 글.
type Article struct {
	Index     Index
	Subthread string // 비어 있으면 원본(소스) 스레드
	Author    string
	Source    string
	Created   time.Time
}
