package doc

import (
	"errors"
	"regexp"
	"strconv"
)

// IndexKind 는 포럼 글 인덱스 체계.
type IndexKind uint8

const (
	IndexNormal    IndexKind = iota + 1 // <<#N>>
	IndexReply                          // <Re<#Org:N>#i>
	IndexEdit                           // <Ed<#Org:N>#e>
	IndexSubthread                      // <Th:<subthread>#<Ref-Org:N>#i>
)

// Index 는 글의 고유 인덱스.
//
// 해석(가정 — docs/ARCHITECTURE.md "포럼 인덱스" 절에서 확정 필요):
//   - Org 는 대상 글이 속한 스레드(원본 또는 서브스레드) 식별자. 비우면 현재 스레드.
//   - N 은 대상 글의 일반 인덱스 번호, Seq 는 답장(i)/편집(e) 순번.
//   - 서브스레드 헤드 표기는 명세에 닫는 '>' 가 없으나 대칭성을 위해 필수로 둔다.
type Index struct {
	Kind      IndexKind
	Org       string
	N         uint64
	Seq       uint64
	Subthread string
}

var (
	reNormal = regexp.MustCompile(`^<<#(\d{1,18})>>$`)
	reReply  = regexp.MustCompile(`^<Re<#(?:([A-Za-z0-9_.-]{1,64}):)?(\d{1,18})>#(\d{1,18})>$`)
	reEdit   = regexp.MustCompile(`^<Ed<#(?:([A-Za-z0-9_.-]{1,64}):)?(\d{1,18})>#(\d{1,18})>$`)
	reSub    = regexp.MustCompile(`^<Th:([A-Za-z0-9_.-]{1,64})#<Ref-(?:([A-Za-z0-9_.-]{1,64}):)?(\d{1,18})>#(\d{1,18})>$`)

	ErrIndexSyntax = errors.New("doc: invalid forum index")
)

// ParseIndex 는 인덱스 문자열을 해석한다. (stdlib regexp 는 RE2 이므로 ReDoS 불가)
func ParseIndex(s string) (Index, error) {
	num := func(x string) uint64 { n, _ := strconv.ParseUint(x, 10, 64); return n }
	if m := reNormal.FindStringSubmatch(s); m != nil {
		return Index{Kind: IndexNormal, N: num(m[1])}, nil
	}
	if m := reReply.FindStringSubmatch(s); m != nil {
		return Index{Kind: IndexReply, Org: m[1], N: num(m[2]), Seq: num(m[3])}, nil
	}
	if m := reEdit.FindStringSubmatch(s); m != nil {
		return Index{Kind: IndexEdit, Org: m[1], N: num(m[2]), Seq: num(m[3])}, nil
	}
	if m := reSub.FindStringSubmatch(s); m != nil {
		return Index{Kind: IndexSubthread, Subthread: m[1], Org: m[2], N: num(m[3]), Seq: num(m[4])}, nil
	}
	return Index{}, ErrIndexSyntax
}

// String 은 정규 표기를 반환한다. ParseIndex(x.String()) == x.
func (x Index) String() string {
	ref := strconv.FormatUint(x.N, 10)
	if x.Org != "" {
		ref = x.Org + ":" + ref
	}
	seq := strconv.FormatUint(x.Seq, 10)
	switch x.Kind {
	case IndexNormal:
		return "<<#" + strconv.FormatUint(x.N, 10) + ">>"
	case IndexReply:
		return "<Re<#" + ref + ">#" + seq + ">"
	case IndexEdit:
		return "<Ed<#" + ref + ">#" + seq + ">"
	case IndexSubthread:
		return "<Th:" + x.Subthread + "#<Ref-" + ref + ">#" + seq + ">"
	}
	return ""
}

// IsHead 는 스레드 헤드(일반 인덱스 #0)인지. 스레드 참조 = 헤드 참조.
func (x Index) IsHead() bool { return x.Kind == IndexNormal && x.N == 0 }
