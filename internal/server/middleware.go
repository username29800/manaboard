package server

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// securityHeaders 는 모든 응답에 보안 헤더를 붙인다.
//
// CSP: 자체 출처의 정적 스크립트(SRI 고정)와 WASM 만 허용. 인라인 스크립트/스타일, eval, 외부 출처 전면 금지.
// Trusted Types 로 DOM XSS 싱크를 막는다(편집기 미리보기는 서버가 sanitize 한 HTML 만 "manaboard" 정책으로 넣는다).
func securityHeaders(dev, plainHTTP bool, next http.Handler) http.Handler {
	csp := "default-src 'none'; " +
		"script-src 'self' 'wasm-unsafe-eval'; " +
		"style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
		"worker-src 'self'; manifest-src 'self'; " +
		"base-uri 'none'; form-action 'self'; frame-ancestors 'none'; " +
		"require-trusted-types-for 'script'; trusted-types manaboard"
	if !plainHTTP {
		csp += "; upgrade-insecure-requests"
	}
	hsts := "max-age=63072000; includeSubDomains; preload"
	if dev {
		// 개발용 localhost 에 긴 HSTS·preload 를 걸면 같은 브라우저의 다른 로컬 프로젝트까지 HTTPS 로 강제된다.
		hsts = "max-age=300"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		if !plainHTTP {
			h.Set("Strict-Transport-Security", hsts)
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), interest-cohort=(), browsing-topics=()")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin 은 상태 변경 요청에 대해 교차 출처 요청을 차단한다(CSRF 방어).
// Go 1.25+ net/http.CrossOriginProtection(Sec-Fetch-Site/Origin 기반). 쿠키도 SameSite=Strict.
func sameOrigin(next http.Handler) http.Handler {
	return http.NewCrossOriginProtection().Handler(next)
}

// limitBody 는 요청 본문 크기를 제한한다(파일 올리기만 크게).
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(4 << 20)
		if r.URL.Query().Get("action") == "upload" {
			limit = 70 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// accessLog 는 최소한의 접근 로그. 쿼리스트링·쿠키·본문·IP 는 기록하지 않는다(개인정보 최소화;
// 보안상 필요한 접속 기록은 가명 처리된 네트워크 대역과 함께 감사 로그에 남는다).
func accessLog(l *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(sw, r)
		path := r.URL.Path
		if strings.HasPrefix(path, "/w/") {
			path = "/w/…" // 문서 제목도 민감할 수 있다
		}
		l.Info("http", "method", r.Method, "path", path, "status", sw.code, "dur_ms", time.Since(start).Milliseconds())
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }

// clientIP 는 요청자의 IP 를 구한다. 직접 연결한 쪽이 신뢰 프록시일 때만 X-Forwarded-For 를 본다.
// 오른쪽(가장 가까운 홉)부터 신뢰 프록시를 건너뛰고 처음 만나는 신뢰하지 않는 주소를 쓴다.
// 왼쪽 값은 클라이언트가 마음대로 넣을 수 있으므로 쓰지 않는다.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !inPrefixes(addr.Unmap(), trusted) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		a, err := netip.ParseAddr(h)
		if err != nil {
			return host // 형식이 깨졌으면 프록시 주소로 취급(위조 값 신뢰 금지)
		}
		if !inPrefixes(a.Unmap(), trusted) {
			return a.Unmap().String()
		}
	}
	return host
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}
