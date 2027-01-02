package setup

import (
	"crypto/rand"
	_ "embed"
	"math/big"
	"strings"
)

// words.txt 는 웹 UI 접속 패스프레이즈에 쓰는 영어 단어 목록(한 줄에 하나, 소문자, 중복 없음).
//
//go:embed words.txt
var wordsText string

// Words 는 단어 목록.
var Words = strings.Fields(wordsText)

// PassphraseWords 는 접속 패스프레이즈의 단어 수. 596 단어 중 8개면 약 73.8비트.
const PassphraseWords = 8

// NewPassphrase 는 단어 n 개를 균일하게 골라 하이픈으로 잇는다.
func NewPassphrase(n int) string {
	out := make([]string, n)
	max := big.NewInt(int64(len(Words)))
	for i := range out {
		k, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err) // crypto/rand 는 실패하지 않는다(Go 1.24+)
		}
		out[i] = Words[k.Int64()]
	}
	return strings.Join(out, "-")
}

// NormalizePassphrase 는 입력한 패스프레이즈를 비교용으로 고친다: 소문자, 앞뒤 공백 제거,
// 단어 사이의 공백·하이픈 묶음은 하이픈 하나로.
func NormalizePassphrase(s string) string {
	f := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	return strings.Join(f, "-")
}
