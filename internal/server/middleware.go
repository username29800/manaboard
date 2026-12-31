package server

import (
	"log/slog"
	"net"
	"net/http"
	"time"
)

// securityHeaders 는 모든 응답에 보안 헤더를 붙인다.
//
// CSP: 자체 출처의 정적 스크립트와 WASM 만 허용. 인라인 스크립트/스타일, eval, 외부 출처 전면 금지.
// 사용자 HTML 은 서버에서 sanitize 되지만, CSP 가 2차 방어선이 된다.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'none'; " +
		"script-src 'self' 'wasm-unsafe-eval'; " +
		"style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
		"worker-src 'self'; manifest-src 'self'; " +
		"base-uri 'none'; form-action 'self'; frame-ancestors 'none'; " +
		"require-trusted-types-for 'script'; trusted-types manaboard; " +
		"upgrade-insecure-requests"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin 은 상태 변경 요청에 대해 교차 출처 요청을 차단한다(CSRF 방어).
// Go 1.25+ net/http.CrossOriginProtection(Sec-Fetch-Site/Origin 기반) 사용. 쿠키도 SameSite=Strict.
func sameOrigin(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	return cop.Handler(next)
}

// limitBody 는 요청 본문 크기를 제한한다.
func limitBody(n int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}

// accessLog 는 최소한의 접근 로그. 쿼리스트링·쿠키·본문은 기록하지 않는다(개인정보 최소화).
func accessLog(l *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(sw, r)
		l.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.code, "dur_ms", time.Since(start).Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

func clientIP(r *http.Request) string {
	// 리버스 프록시 뒤에 둘 경우 신뢰 프록시 목록 기반 처리를 추가할 것. 기본은 X-Forwarded-For 무시.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
