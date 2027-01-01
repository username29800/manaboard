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

// CheckPolicy 는 길이와 "추측하기 쉬운 형태"를 검사한다. 문자 종류 조합 강제는 하지 않는다
// (NIST SP 800-63B-4 는 구성 규칙 강제를 비권장하고, 알려진 취약 값 차단을 요구한다).
func CheckPolicy(pw string) error { return CheckPolicyFor("", pw) }

// CheckPolicyFor 는 CheckPolicy 에 더해 사용자 ID 포함 여부를 검사한다.
func CheckPolicyFor(userID, pw string) error {
	if !utf8.ValidString(pw) {
		return ErrPolicy
	}
	n := utf8.RuneCountInString(pw)
	if n < MinLength || len(pw) > MaxLength {
		return ErrPolicy
	}
	lower := strings.ToLower(pw)
	if userID != "" && strings.Contains(lower, strings.ToLower(userID)) {
		return ErrPolicy
	}
	if weak(lower) {
		return ErrPolicy
	}
	return nil
}

// 알려진 취약 패턴의 핵심 조각. 비밀번호가 이 조각과 반복/순차 문자만으로 이뤄지면 거부한다.
var weakWords = []string{
	"password", "passw0rd", "qwerty", "asdfgh", "zxcvbn", "letmein", "welcome", "admin",
	"iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball",
	"manaboard", "changeme", "secret", "default", "master", "login", "abc", "qazwsx",
}

var keyboardRows = []string{"1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"}

func keyboardAdjacent(a, b rune) bool {
	for _, row := range keyboardRows {
		i, j := strings.IndexRune(row, a), strings.IndexRune(row, b)
		if i >= 0 && j >= 0 && (i-j == 1 || j-i == 1) {
			return true
		}
	}
	return false
}

func weak(s string) bool {
	rs := []rune(s)
	distinct := map[rune]bool{}
	for _, r := range rs {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return true
	}
	// 짧은 단위의 반복 (예: "abcabcabcabcabc")
	for unit := 1; unit <= len(rs)/2; unit++ {
		if len(rs)%unit == 0 && strings.Repeat(string(rs[:unit]), len(rs)/unit) == s {
			return true
		}
	}
	// 키보드/숫자/알파벳 연속 (오름·내림차순 1 간격)이 전체의 대부분
	seq := 0
	for i := 1; i < len(rs); i++ {
		if d := rs[i] - rs[i-1]; d == 1 || d == -1 || keyboardAdjacent(rs[i-1], rs[i]) {
			seq++
		}
	}
	if seq*10 >= (len(rs)-1)*8 {
		return true
	}
	// 취약 단어를 제거하고 나면 숫자·기호만 남는 경우 (예: "password12345678")
	rest := s
	for _, w := range weakWords {
		rest = strings.ReplaceAll(rest, w, "")
	}
	if rest != s && strings.Trim(rest, "0123456789!@#$%^&*()-_=+.,? ") == "" {
		return true
	}
	return false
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
