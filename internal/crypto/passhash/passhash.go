// Package passhash 는 백업 비밀번호 저장용 해시를 담당한다.
//
// 표준 라이브러리에는 메모리 하드 KDF(Argon2id, scrypt)가 없다. 외부 의존성 금지
// 조건 때문에 PBKDF2-HMAC-SHA512(높은 반복 수) + 서버 페퍼(HMAC)를 사용한다.
// 페퍼는 저장소와 분리된 서버 키링에서 유도되므로, DB 파일만 유출되면 오프라인
// 대입 공격 자체가 불가능하다.
//
// 백업 비밀번호의 권한은 "마이페이지에서 키 파일 관리"로 제한된다(auth.ScopeEnrollment).
// 비밀번호가 뚫려도 위키 데이터에는 바로 접근할 수 없도록 설계했다.
package passhash

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	DefaultIterations = 600_000
	saltLen           = 32
	hashLen           = 64
	// MinLength/MaxLength 는 NIST SP 800-63B-4 의 "단일 인자 비밀번호" 권고(15자 이상)를 따른다.
	MinLength = 15
	MaxLength = 1024
	scheme    = "pbkdf2-sha512-hmacpepper"
)

var (
	ErrMismatch = errors.New("passhash: password mismatch")
	ErrPolicy   = errors.New("passhash: password does not meet policy")
	ErrFormat   = errors.New("passhash: malformed hash")
)

// Hasher 는 서버 페퍼를 가진 해셔.
type Hasher struct {
	pepper     []byte
	Iterations int
}

// New 는 32바이트 이상의 페퍼로 Hasher 를 만든다.
func New(pepper []byte) (*Hasher, error) {
	if len(pepper) < 32 {
		return nil, errors.New("passhash: pepper too short")
	}
	return &Hasher{pepper: append([]byte(nil), pepper...), Iterations: DefaultIterations}, nil
}

// CheckPolicy 는 길이만 검사한다(구성 규칙 강제는 NIST 가 비권장). 금지어 목록은 상위 계층에서.
func CheckPolicy(pw string) error {
	if !utf8.ValidString(pw) {
		return ErrPolicy
	}
	n := utf8.RuneCountInString(pw)
	if n < MinLength || len(pw) > MaxLength {
		return ErrPolicy
	}
	return nil
}

func (h *Hasher) derive(pw string, salt []byte, iter int) ([]byte, error) {
	m := hmac.New(sha512.New, h.pepper)
	m.Write([]byte(pw))
	pre := base64.RawStdEncoding.EncodeToString(m.Sum(nil))
	return pbkdf2.Key(sha512.New, pre, salt, iter, hashLen)
}

// Hash 는 "scheme$iter$salt$hash" 형식의 문자열을 반환한다.
func (h *Hasher) Hash(pw string) (string, error) {
	if err := CheckPolicy(pw); err != nil {
		return "", err
	}
	salt := make([]byte, saltLen)
	rand.Read(salt)
	dk, err := h.derive(pw, salt, h.Iterations)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%s$%d$%s$%s", scheme, h.Iterations, enc.EncodeToString(salt), enc.EncodeToString(dk)), nil
}

// Verify 는 상수 시간 비교로 검증한다. needsRehash 는 반복 수가 현재 설정보다 낮을 때 true.
func (h *Hasher) Verify(pw, encoded string) (needsRehash bool, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return false, ErrFormat
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 100_000 || iter > 50_000_000 {
		return false, ErrFormat
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) != saltLen || len(want) != hashLen {
		return false, ErrFormat
	}
	if len(pw) > MaxLength {
		return false, ErrMismatch
	}
	got, err := h.derive(pw, salt, iter)
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, ErrMismatch
	}
	return iter < h.Iterations, nil
}
