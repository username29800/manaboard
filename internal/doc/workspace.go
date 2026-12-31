package doc

import (
	"errors"
	"regexp"
)

// 워크스페이스(type 3) 파일 저장소의 태그 규칙.
const (
	TagBase   = "base"   // 최초 상태. 직접 수정 불가, Rebase 로만 latest 로 덮어쓸 수 있음.
	TagLatest = "latest" // 최신 상태.
)

var (
	ErrTagImmutable     = errors.New("doc: base tag is immutable (use rebase)")
	ErrTagNeedsApproval = errors.New("doc: custom tags require admin approval")
	ErrTagName          = errors.New("doc: invalid tag name")
	reTag               = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// TagOp 는 태그에 대한 연산.
type TagOp uint8

const (
	TagWrite  TagOp = iota + 1 // 태그가 가리키는 상태를 새 업로드로 갱신
	TagCreate                  // 새 태그 생성
	TagRebase                  // base ← latest
)

// CheckTagOp 는 태그 연산이 규칙상 허용되는지 검사한다(ACL 검사는 별도).
func CheckTagOp(op TagOp, tag string, adminApproved bool) error {
	if !reTag.MatchString(tag) {
		return ErrTagName
	}
	switch op {
	case TagWrite:
		if tag == TagBase {
			return ErrTagImmutable
		}
	case TagCreate:
		if tag == TagBase || tag == TagLatest {
			return ErrTagName
		}
		if !adminApproved {
			return ErrTagNeedsApproval
		}
	case TagRebase:
		if tag != TagBase {
			return ErrTagName
		}
	default:
		return ErrTagName
	}
	return nil
}
