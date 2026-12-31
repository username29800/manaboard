// Package server 는 HTTPS 서버와 라우팅을 담당한다.
package server

import (
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
)

const sessionCookie = "__Host-mb_session"

// Deps 는 서버가 사용하는 구성 요소.
type Deps struct {
	Logger   *slog.Logger
	Accounts *auth.Registry
	Authn    *auth.Authenticator
	Sessions *auth.SessionStore
	Policy   *acl.Policy
	Static   fs.FS
}

// Handler 는 전체 HTTP 핸들러를 만든다.
func Handler(d Deps) http.Handler {
	mux := http.NewServeMux()
	loginLimit := auth.NewRateLimiter(10, 5)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(d.Static)))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, d.Static, "index.html")
	})

	// --- 인증 API ---
	mux.HandleFunc("POST /api/auth/challenge", func(w http.ResponseWriter, r *http.Request) {
		if !loginLimit.Allow(clientIP(r)) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		var req struct{ User, KeyID string }
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		c, err := d.Authn.Issue(req.User, req.KeyID)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]any{
			"id":      c.ID,
			"message": base64.StdEncoding.EncodeToString(c.Message()),
			"expires": c.Expires,
		})
	})

	mux.HandleFunc("POST /api/auth/verify", func(w http.ResponseWriter, r *http.Request) {
		if !loginLimit.Allow(clientIP(r)) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		var req struct {
			ID        string
			Signature string
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sig, err := base64.StdEncoding.DecodeString(req.Signature)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		user, kid, err := d.Authn.Verify(req.ID, sig)
		if err != nil {
			d.Logger.Warn("login failed", "ip", clientIP(r))
			http.Error(w, "authentication failed", http.StatusUnauthorized)
			return
		}
		setSession(w, d.Sessions.Create(user, kid, auth.ScopeFull))
		d.Logger.Info("login", "user", user, "kid", kid)
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookie); err == nil {
			d.Sessions.Delete(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w.WriteHeader(http.StatusNoContent)
	})

	// --- 인증 필요 API (예시) ---
	mux.Handle("GET /api/me", requireScope(d.Sessions, auth.ScopeFull, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		writeJSON(w, map[string]any{"user": s.UserID, "kid": s.KeyID})
	}))

	var h http.Handler = mux
	h = limitBody(1<<20, h)
	h = sameOrigin(h)
	h = securityHeaders(h)
	h = accessLog(d.Logger, h)
	return h
}

// NewHTTPServer 는 타임아웃이 설정된 http.Server 를 만든다(Slowloris 등 방어).
func NewHTTPServer(addr string, h http.Handler, requirePQ bool) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         TLSConfig(requirePQ),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

func requireScope(s *auth.SessionStore, scope auth.Scope, f func(http.ResponseWriter, *http.Request, auth.Session)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ss, ok := s.Get(c.Value)
		if !ok || ss.Scope != scope {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f(w, r, ss)
	})
}

func setSession(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		// MaxAge 미지정: 브라우저 종료 시 삭제되는 세션 쿠키. 서버 측 만료가 기준.
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
