// Package server 는 HTTPS 서버, 라우팅, 화면 렌더링을 담당한다. 권한 판단은 app 패키지가 한다.
package server

import (
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/doc"
)

const sessionCookie = "__Host-mb_session"

// Config 는 HTTP 계층 설정.
type Config struct {
	Dev       bool // 개발 모드: HSTS 를 짧게, includeSubDomains/preload 없이
	Static    fs.FS
	Templates fs.FS
	Logger    *slog.Logger
}

// Server 는 HTTP 핸들러 묶음.
type Server struct {
	a     *app.App
	cfg   Config
	tmpl  *template.Template
	sri   map[string]string
	pages sync.Map // 화면 이름 → content 블록이 묶인 템플릿
}

// page 는 layout 의 content 블록을 화면 name 으로 묶은 템플릿을 (한 번만 만들어) 반환한다.
func (s *Server) page(name string) (*template.Template, error) {
	if t, ok := s.pages.Load(name); ok {
		return t.(*template.Template), nil
	}
	t, err := s.tmpl.Clone()
	if err != nil {
		return nil, err
	}
	if _, err := t.New("content-binding").Parse(`{{define "content"}}{{template "` + name + `" .}}{{end}}`); err != nil {
		return nil, err
	}
	s.pages.Store(name, t)
	return t, nil
}

// New 는 서버를 만든다. 정적 파일의 SRI 해시를 미리 계산한다.
func New(a *app.App, cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{a: a, cfg: cfg, sri: map[string]string{}}
	err := fs.WalkDir(cfg.Static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(cfg.Static, p)
		if err != nil {
			return err
		}
		sum := sha512.Sum384(b)
		s.sri[p] = "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		return nil, err
	}
	funcs := template.FuncMap{
		"sri":      func(name string) string { return s.sri[name] },
		"safe":     func(h string) template.HTML { return template.HTML(h) }, // markup 렌더러·sanitizer 출력 전용
		"dochref":  app.DocHref,
		"filehref": app.FileHref,
		"fmtTime":  func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
		"shortID": func(s string) string {
			if len(s) > 12 {
				return s[:12] + "…"
			}
			return s
		},
		"b64":       func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) },
		"bytes":     humanBytes,
		"join":      strings.Join,
		"pair":      func(a, b any) any { return struct{ A, B any }{a, b} },
		"principal": principalString,
	}
	s.tmpl, err = template.New("").Funcs(funcs).ParseFS(cfg.Templates, "*.html")
	if err != nil {
		return nil, err
	}
	return s, nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MiB"
	case n >= 1<<10:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KiB"
	}
	return strconv.FormatInt(n, 10) + " B"
}

func principalString(p acl.Principal) string {
	if p.Kind == acl.DocPrincipal {
		return "doc:" + p.ID
	}
	return "user:" + p.ID
}

// Handler 는 전체 HTTP 핸들러를 만든다.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("GET /static/", http.StripPrefix("/static/", noDirListing(http.FileServerFS(s.cfg.Static))))

	// 공개(로그인 전)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /signup", s.signupPage)
	mux.HandleFunc("POST /signup", s.signup)
	mux.HandleFunc("GET /recover", s.recoverPage)
	mux.HandleFunc("POST /recover", s.recover)
	mux.HandleFunc("GET /2fa", s.twofaPage)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /api/auth/challenge", s.apiChallenge)
	mux.HandleFunc("POST /api/auth/verify", s.apiVerify)
	mux.HandleFunc("GET /api/auth/webauthn", s.apiWALoginBegin)
	mux.HandleFunc("POST /api/auth/webauthn", s.apiWALoginFinish)
	mux.HandleFunc("GET /api/transparency", s.apiTransparency)

	// 마이페이지 (키 파일 또는 백업 비밀번호 세션)
	mux.HandleFunc("GET /me", s.me(s.mePage))
	mux.HandleFunc("POST /me/password", s.me(s.mePassword))
	mux.HandleFunc("POST /me/keys/revoke", s.me(s.meRevokeKey))
	mux.HandleFunc("POST /me/webauthn/remove", s.me(s.meRemoveWA))
	mux.HandleFunc("POST /me/delete", s.me(s.meDelete))
	mux.HandleFunc("POST /api/me/keys", s.me(s.apiAddKey))
	mux.HandleFunc("GET /api/me/webauthn", s.me(s.apiWARegisterBegin))
	mux.HandleFunc("POST /api/me/webauthn", s.me(s.apiWARegisterFinish))

	// 서비스 (키 파일 세션만)
	mux.HandleFunc("GET /{$}", s.full(s.home))
	mux.HandleFunc("GET /search", s.full(s.search))
	mux.HandleFunc("GET /new", s.full(s.newPage))
	mux.HandleFunc("POST /new", s.full(s.create))
	mux.HandleFunc("GET /w/{id...}", s.full(s.docGet))
	mux.HandleFunc("POST /w/{id...}", s.full(s.docPost))
	mux.HandleFunc("GET /files", s.full(s.fileGet))
	mux.HandleFunc("GET /u/{id}", s.full(s.userPage))
	mux.HandleFunc("POST /api/preview", s.full(s.apiPreview))
	mux.HandleFunc("POST /admin/account", s.full(s.adminAccount))
	mux.HandleFunc("POST /admin/grant", s.full(s.adminGrant))
	mux.HandleFunc("POST /admin/tag", s.full(s.adminTag))

	var h http.Handler = mux
	h = limitBody(h)
	h = sameOrigin(h)
	h = securityHeaders(s.cfg.Dev, h)
	h = accessLog(s.cfg.Logger, h)
	return h
}

// noDirListing 은 디렉터리 목록 노출을 막는다.
func noDirListing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- 세션 ---

type reqCtx struct {
	token string
	sess  auth.Session
	c     app.Client
}

func (s *Server) session(r *http.Request) (string, auth.Session, bool) {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", auth.Session{}, false
	}
	ss, ok := s.a.Sessions.Get(ck.Value)
	return ck.Value, ss, ok
}

func setSession(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

type handler func(http.ResponseWriter, *http.Request, reqCtx)

// full 은 키 파일(Full) 세션을 요구한다. 없으면 로그인 화면으로.
func (s *Server) full(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ss, ok := s.session(r)
		if !ok || ss.Scope != auth.ScopeFull {
			if ok && ss.Scope == auth.ScopePending2FA {
				http.Redirect(w, r, "/2fa", http.StatusSeeOther)
				return
			}
			if ok && ss.Scope == auth.ScopeEnrollment {
				http.Redirect(w, r, "/me", http.StatusSeeOther)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, reqCtx{tok, ss, app.Client{IP: clientIP(r)}})
	}
}

// me 는 마이페이지 세션(Full 또는 Enrollment)을 요구한다.
func (s *Server) me(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ss, ok := s.session(r)
		if !ok || (ss.Scope != auth.ScopeFull && ss.Scope != auth.ScopeEnrollment) {
			if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, reqCtx{tok, ss, app.Client{IP: clientIP(r)}})
	}
}

// --- 렌더링 ---

type view struct {
	Title     string
	Page      string
	Scripts   []string
	User      string
	Full      bool
	CanCreate bool
	CanAdmin  bool
	Flash     string
	Error     string
	Query     string
	Data      any
	Admin     any
}

// 리다이렉트 후 표시할 메시지(코드 → 문구). 질의 문자열의 임의 문구를 그대로 반영하지 않는다.
var flashes = map[string]string{
	"signup":     "가입 신청이 접수되었습니다. 관리자 승인 후 백업 비밀번호로 로그인해 키 파일을 받으세요.",
	"saved":      "저장했습니다.",
	"posted":     "게시했습니다.",
	"uploaded":   "파일을 올렸습니다.",
	"rebased":    "base 를 latest 로 덮어썼습니다.",
	"requested":  "태그를 요청했습니다. 관리자 승인을 기다립니다.",
	"password":   "백업 비밀번호를 바꿨습니다. 다른 기기의 로그인은 모두 끊겼습니다.",
	"revoked":    "키 파일을 폐기했습니다. 그 키로 로그인한 세션도 끊겼습니다.",
	"key-added":  "키 파일을 등록했습니다.",
	"wa-added":   "보안 키를 등록했습니다.",
	"wa-removed": "보안 키를 삭제했습니다.",
	"done":       "처리했습니다.",
	"purged":     "문서를 파기했습니다.",
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	if _, ss, ok := s.session(r); ok && ss.Scope != auth.ScopePending2FA {
		v.User = ss.UserID
		v.Full = ss.Scope == auth.ScopeFull
		if v.Full {
			v.CanCreate = s.a.CanCreate(ss.UserID)
			v.CanAdmin = s.a.CanAdmin(ss.UserID)
		}
	}
	if v.Flash == "" {
		v.Flash = flashes[r.URL.Query().Get("ok")]
	}
	if v.Page == "" {
		v.Page = name
	}
	v.Scripts = append([]string{"app.js"}, v.Scripts...)
	page, err := s.page(name)
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.ExecuteTemplate(w, "layout", v); err != nil {
		s.cfg.Logger.Error("render", "template", name, "err", err)
	}
}

// fail 은 오류를 화면으로 바꾼다. 내부 오류 문구는 노출하지 않는다.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := http.StatusInternalServerError, "요청을 처리하지 못했습니다."
	switch {
	case errors.Is(err, app.ErrDenied):
		status, msg = http.StatusForbidden, "이 작업을 할 권한이 없습니다."
	case errors.Is(err, doc.ErrNotFound), errors.Is(err, auth.ErrNotFound):
		status, msg = http.StatusNotFound, "찾을 수 없습니다."
	case errors.Is(err, app.ErrRateLimited):
		status, msg = http.StatusTooManyRequests, "시도가 너무 많습니다. 잠시 후 다시 시도하세요."
	case errors.Is(err, auth.ErrAuthFailed):
		status, msg = http.StatusUnauthorized, "인증에 실패했습니다."
	case errors.Is(err, doc.ErrConflict):
		status, msg = http.StatusConflict, "다른 사람이 먼저 문서를 고쳤습니다. 새로 고친 뒤 다시 편집하세요."
	case errors.Is(err, doc.ErrPurged):
		status, msg = http.StatusGone, "파기된 문서입니다."
	default:
		var userErr bool
		for _, e := range []error{app.ErrBadRequest, doc.ErrExists, doc.ErrDocID, doc.ErrFileName, doc.ErrTooLarge, doc.ErrWrongType,
			doc.ErrBadTarget, doc.ErrBadTag, doc.ErrNotAuthor, doc.ErrBadSubject, doc.ErrTagImmutable, doc.ErrTagName, auth.ErrUserIDInvalid,
			auth.ErrExists, auth.ErrTooManyKeys, auth.ErrBadState, auth.ErrKeyNotFound} {
			userErr = userErr || errors.Is(err, e)
		}
		if userErr || strings.HasPrefix(err.Error(), "app: ") || strings.HasPrefix(err.Error(), "doc: ") || strings.HasPrefix(err.Error(), "passhash: ") {
			status, msg = http.StatusBadRequest, friendly(err)
		} else {
			s.cfg.Logger.Error("request failed", "path", r.URL.Path, "err", err)
		}
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	s.render(w, r, status, "error", view{Title: http.StatusText(status), Data: msg})
}

// friendly 는 사용자 입력 오류를 한국어 문구로 바꾼다.
func friendly(err error) string {
	switch {
	case errors.Is(err, doc.ErrExists), errors.Is(err, auth.ErrExists):
		return "이미 있습니다."
	case errors.Is(err, doc.ErrDocID):
		return "문서 ID 에 쓸 수 없는 문자가 있습니다(# | [ ] { } < > ? 등, 앞뒤 공백, user:/system: 접두사)."
	case errors.Is(err, doc.ErrFileName):
		return "파일 이름에 쓸 수 없는 문자가 있습니다."
	case errors.Is(err, doc.ErrTooLarge):
		return "내용이 너무 큽니다."
	case errors.Is(err, auth.ErrUserIDInvalid):
		return "사용자 ID 는 영문 소문자·숫자·_·- 로 3~32자여야 합니다."
	case errors.Is(err, auth.ErrTooManyKeys):
		return "등록 가능한 개수를 넘었습니다."
	case strings.HasPrefix(err.Error(), "passhash: "):
		return "비밀번호가 정책에 맞지 않습니다: 15자 이상, 아이디 포함 금지, 반복·연속 문자나 흔한 단어 위주 금지."
	}
	msg := err.Error()
	for _, p := range []string{"app: ", "doc: "} {
		msg = strings.TrimPrefix(msg, p)
	}
	return msg
}

func redirect(w http.ResponseWriter, r *http.Request, to, flash string) {
	if flash != "" {
		sep := "?"
		if strings.Contains(to, "?") {
			sep = "&"
		}
		if i := strings.IndexByte(to, '#'); i >= 0 {
			to = to[:i] + sep + "ok=" + url.QueryEscape(flash) + to[i:]
		} else {
			to += sep + "ok=" + url.QueryEscape(flash)
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}
