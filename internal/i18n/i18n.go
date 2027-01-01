// Package i18n 은 화면 문구 목록(한국어 기본, 영어)을 제공한다.
//
// 화면 계층은 언어마다 템플릿 묶음을 따로 만들고 거기에 그 언어의 T 를 "t" 함수로 넣는다.
// 목록에 없는 키는 한국어 문구로, 그것도 없으면 키 자체로 보인다(빠진 번역이 화면을 깨뜨리지 않게).
// 인자는 fmt 형식(%s, %d)으로 넣는다. 문구에 HTML 을 넣지 않는다(템플릿이 이스케이프한다).
package i18n

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Default 는 기본 언어.
const Default = "ko"

// Languages 는 지원 언어(표시 순서).
var Languages = []string{"ko", "en"}

// Names 는 언어 선택 메뉴에 보일 이름.
var Names = map[string]string{"ko": "한국어", "en": "English"}

// Supported 는 지원 언어인지.
func Supported(lang string) bool { _, ok := catalogs[lang]; return ok }

// T 는 lang 의 문구를 돌려준다.
func T(lang, key string, args ...any) string {
	msg, ok := catalogs[lang][key]
	if !ok {
		if msg, ok = catalogs[Default][key]; !ok {
			msg = key
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

// Prefix 는 lang 에서 prefix 로 시작하는 키의 문구 전체(자바스크립트로 넘길 문구 묶음용).
func Prefix(lang, prefix string) map[string]string {
	out := map[string]string{}
	for k, v := range catalogs[Default] {
		if strings.HasPrefix(k, prefix) {
			out[strings.TrimPrefix(k, prefix)] = v
		}
	}
	for k, v := range catalogs[lang] {
		if strings.HasPrefix(k, prefix) {
			out[strings.TrimPrefix(k, prefix)] = v
		}
	}
	return out
}

// CookieName 은 언어 선택 쿠키.
const CookieName = "__Host-mb_lang"

// FromRequest 는 쿠키 → Accept-Language → 기본값 순으로 언어를 고른다.
func FromRequest(r *http.Request) string {
	if c, err := r.Cookie(CookieName); err == nil && Supported(c.Value) {
		return c.Value
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if Supported(base) {
			return base
		}
	}
	return Default
}

// MissingKeys 는 기본 언어에 있는데 lang 에 없는 키(번역 누락 점검용, 테스트에서 쓴다).
func MissingKeys(lang string) []string {
	var out []string
	for k := range catalogs[Default] {
		if _, ok := catalogs[lang][k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var catalogs = map[string]map[string]string{"ko": ko, "en": en}
