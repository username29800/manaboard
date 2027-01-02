// Package server 는 HTTPS 서버, 라우팅, 화면 렌더링을 담당한다. 권한 판단은 app 패키지가 한다.
package server

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"

	"manaboard/internal/i18n"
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
	// PlainHTTP 는 개발 전용 루프백 http 제공(HSTS·upgrade-insecure-requests 를 빼야 화면이 뜬다).
	PlainHTTP bool
	// TrustedProxies 는 X-Forwarded-For 를 믿을 직접 연결 주소 대역.
	TrustedProxies []netip.Prefix
}

// Server 는 HTTP 핸들러 묶음.
type Server struct {
	a     *app.App
	cfg   Config
	tmpls map[string]*template.Template // 언어 → 템플릿 묶음("t" 함수가 그 언어 문구를 낸다)
	sri   map[string]string
	pages sync.Map          // "언어/화면" → content 블록이 묶인 템플릿
	jsMsg map[string]string // 언어 → 자바스크립트 문구(JSON)
}

// page 는 layout 의 content 블록을 화면 name 으로 묶은 템플릿을 (언어마다 한 번만 만들어) 반환한다.
func (s *Server) page(lang, name string) (*template.Template, error) {
	key := lang + "/" + name
	if t, ok := s.pages.Load(key); ok {
		return t.(*template.Template), nil
	}
	t, err := s.tmpls[lang].Clone()
	if err != nil {
		return nil, err
	}
	if _, err := t.New("content-binding").Parse(`{{define "content"}}{{template "` + name + `" .}}{{end}}`); err != nil {
		return nil, err
	}
	s.pages.Store(key, t)
	return t, nil
}

// New 는 서버를 만든다. 정적 파일의 SRI 해시를 미리 계산한다.
func New(a *app.App, cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{a: a, cfg: cfg, sri: map[string]string{}, tmpls: map[string]*template.Template{}, jsMsg: map[string]string{}}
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
		"b64":   func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) },
		"bytes": humanBytes,
		"limit": func(n any, unlimited string) string {
			switch v := n.(type) {
			case int:
				if v < 0 {
					return unlimited
				}
				return strconv.Itoa(v)
			case int64:
				if v < 0 {
					return unlimited
				}
				return humanBytes(v)
			}
			return ""
		},
		"join":    strings.Join,
		"pair":    func(a, b any) any { return struct{ A, B any }{a, b} },
		"subject": app.SubjectLabel,
		"add":     func(a, b int) int { return a + b },
		"sub":     func(a, b int) int { return a - b },
	}
	for _, lang := range i18n.Languages {
		funcs["t"] = func(key string, args ...any) string { return i18n.T(lang, key, args...) }
		funcs["lang"] = func() string { return lang }
		t, err := template.New("").Funcs(funcs).ParseFS(cfg.Templates, "*.html")
		if err != nil {
			return nil, err
		}
		s.tmpls[lang] = t
		b, _ := json.Marshal(i18n.Prefix(lang, "js."))
		s.jsMsg[lang] = string(b)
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
	mux.HandleFunc("POST /recover/code", s.recoverCode)
	mux.HandleFunc("GET /2fa", s.twofaPage)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /lang", s.setLang)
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
	mux.HandleFunc("POST /me/sessions", s.me(s.meSessions))
	mux.HandleFunc("POST /me/temp-login", s.me(s.meTempLogin))
	mux.HandleFunc("POST /api/me/keys", s.me(s.apiAddKey))
	mux.HandleFunc("GET /api/me/webauthn", s.me(s.apiWARegisterBegin))
	mux.HandleFunc("POST /api/me/webauthn", s.me(s.apiWARegisterFinish))

	// 서비스 (키 파일 세션만)
	mux.HandleFunc("GET /{$}", s.read(s.home))
	mux.HandleFunc("GET /search", s.read(s.search))
	mux.HandleFunc("GET /boards", s.read(s.boardsPage))
	s.routeAPI(mux)
	s.routeAdminAPI(mux)
	mux.HandleFunc("GET /categories", s.read(s.categoriesPage))
	mux.HandleFunc("GET /new", s.full(s.newPage))
	mux.HandleFunc("POST /new", s.full(s.create))
	mux.HandleFunc("GET /w/{id...}", s.read(s.docGet))
	mux.HandleFunc("POST /w/{id...}", s.full(s.docPost))
	mux.HandleFunc("GET /files", s.read(s.fileGet))
	mux.HandleFunc("GET /u/{id}", s.read(s.userPage))
	mux.HandleFunc("POST /api/preview", s.full(s.apiPreview))
	mux.HandleFunc("POST /admin/account", s.full(s.adminAccount))
	mux.HandleFunc("POST /admin/grant", s.full(s.adminGrant))
	mux.HandleFunc("POST /admin/inherit", s.full(s.adminInherit))
	mux.HandleFunc("POST /admin/structure", s.full(s.adminStructure))
	mux.HandleFunc("POST /admin/tag", s.full(s.adminTag))
	mux.HandleFunc("POST /admin/recovery", s.full(s.adminRecovery))
	mux.HandleFunc("POST /admin/invite", s.full(s.adminInvite))
	mux.HandleFunc("GET /inbox", s.read(s.inboxPage))
	mux.HandleFunc("POST /inbox/read", s.full(s.inboxRead))

	var h http.Handler = mux
	h = limitBody(h)
	h = sameOrigin(h)
	h = securityHeaders(s.cfg.Dev, s.cfg.PlainHTTP, h)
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
func (s *Server) full(h handler) http.HandlerFunc { return s.scoped(true, h) }

// read 는 읽기 요청: 키 파일 세션과 읽기 전용 임시 세션을 받는다.
func (s *Server) read(h handler) http.HandlerFunc { return s.scoped(false, h) }

// scoped 는 세션 범위가 요청 종류(write)를 허용하는지 app.SessionMay 로 묻고 나서 h 를 부른다.
func (s *Server) scoped(write bool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ss, ok := s.session(r)
		if !ok || !app.SessionMay(ss, write) {
			if ok && ss.Scope == auth.ScopeReadOnly {
				s.fail(w, r, app.ErrReadOnly)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/v1/") {
				apiUnauthorized(w, r, ss.Scope, ok)
				return
			}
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
		h(w, r, reqCtx{tok, ss, s.client(r)})
	}
}

// me 는 마이페이지 세션(Full 또는 Enrollment)을 요구한다.
func (s *Server) me(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ss, ok := s.session(r)
		if !ok || (ss.Scope != auth.ScopeFull && ss.Scope != auth.ScopeEnrollment) {
			if ok && ss.Scope == auth.ScopeReadOnly && r.Method == http.MethodGet {
				http.Redirect(w, r, "/", http.StatusSeeOther) // 임시 세션은 마이페이지를 쓰지 않는다
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, reqCtx{tok, ss, s.client(r)})
	}
}

// --- 렌더링 ---

type view struct {
	Title     string
	Page      string
	Scripts   []string
	User      string
	Full      bool
	ReadOnly  bool      // 읽기 전용 임시 로그인
	Browse    bool      // 문서를 볼 수 있는 세션(Full 또는 ReadOnly)
	Until     time.Time // 임시 로그인이 끝나는 시각
	CanCreate bool
	CanAdmin  bool
	Unread    int
	Flash     string
	Error     string
	Query     string
	Data      any
	Admin     any
	Lang      string
	Languages []string
	LangNames map[string]string
	JSMsg     string // 자바스크립트 문구(JSON, data 속성으로 넘긴다)
	Path      string // 언어 바꾼 뒤 돌아올 경로
}

// 리다이렉트 후 표시할 메시지 코드. 질의 문자열의 임의 문구를 그대로 반영하지 않고, 아는 코드만 문구 목록에서 찾는다.
var flashes = map[string]bool{"signup": true, "saved": true, "posted": true, "uploaded": true, "rebased": true, "requested": true,
	"password": true, "revoked": true, "key-added": true, "wa-added": true, "wa-removed": true, "done": true, "purged": true,
	"recovered": true, "watching": true, "unwatched": true, "sessions": true, "reverted": true, "renamed": true, "trashed": true,
	"restored": true, "requested-recovery": true, "temp": true}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	if _, ss, ok := s.session(r); ok && ss.Scope != auth.ScopePending2FA {
		v.User = ss.UserID
		v.Full = ss.Scope == auth.ScopeFull
		v.ReadOnly = ss.Scope == auth.ScopeReadOnly
		v.Browse = app.SessionMay(ss, false)
		if v.Browse {
			who := app.WhoOf(ss)
			v.CanCreate = s.a.CanCreateAs(who)
			v.CanAdmin = s.a.CanAdmin(ss.UserID)
			v.Unread = s.a.Notify.Unread(ss.UserID)
		}
		if v.ReadOnly {
			v.Until = auth.ExpiresAt(ss)
		}
	}
	lang := i18n.FromRequest(r)
	v.Lang, v.Languages, v.LangNames, v.JSMsg = lang, i18n.Languages, i18n.Names, s.jsMsg[lang]
	v.Path = r.URL.Path
	if code := r.URL.Query().Get("ok"); v.Flash == "" && flashes[code] {
		v.Flash = i18n.T(lang, "flash."+code)
	}
	if v.Page == "" {
		v.Page = name
	}
	v.Scripts = append([]string{"app.js"}, v.Scripts...)
	page, err := s.page(lang, name)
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
	lang := i18n.FromRequest(r)
	status, key := http.StatusInternalServerError, "err.generic"
	msg := ""
	switch {
	case errors.Is(err, app.ErrDenied):
		status, key = http.StatusForbidden, "err.denied"
	case errors.Is(err, doc.ErrNotFound), errors.Is(err, auth.ErrNotFound):
		status, key = http.StatusNotFound, "err.notfound"
	case errors.Is(err, app.ErrRateLimited):
		status, key = http.StatusTooManyRequests, "err.ratelimited"
	case errors.Is(err, auth.ErrAuthFailed):
		status, key = http.StatusUnauthorized, "err.authfailed"
	case errors.Is(err, doc.ErrConflict):
		status, key = http.StatusConflict, "err.conflict"
	case errors.Is(err, doc.ErrPurged):
		status, key = http.StatusGone, "err.purged"
	case errors.Is(err, doc.ErrTrashed):
		status, key = http.StatusConflict, "err.trashed"
	case errors.Is(err, app.ErrQuota):
		status, key = http.StatusInsufficientStorage, "err.quota"
	case errors.Is(err, app.ErrReadOnly):
		status, key = http.StatusForbidden, "err.readonly"
	case errors.Is(err, app.ErrTempLoginOff):
		status, key = http.StatusForbidden, "err.templogin"
	default:
		var userErr bool
		for _, e := range []error{app.ErrBadRequest, doc.ErrExists, doc.ErrDocID, doc.ErrFileName, doc.ErrTooLarge, doc.ErrWrongType,
			doc.ErrBadTarget, doc.ErrBadTag, doc.ErrNotAuthor, doc.ErrBadSubject, doc.ErrTagImmutable, doc.ErrTagName, auth.ErrUserIDInvalid,
			auth.ErrExists, auth.ErrTooManyKeys, auth.ErrBadState, auth.ErrKeyNotFound, auth.ErrSameAdmin, auth.ErrNoRequest, doc.ErrNotTrashed, acl.ErrInvalid,
			app.ErrOwnerRule, app.ErrScope, app.ErrNotGroupDoc, app.ErrUnknownGroup, app.ErrBoardGrant} {
			userErr = userErr || errors.Is(err, e)
		}
		if userErr || strings.HasPrefix(err.Error(), "app: ") || strings.HasPrefix(err.Error(), "doc: ") || strings.HasPrefix(err.Error(), "passhash: ") {
			status, msg = http.StatusBadRequest, friendly(lang, err)
		} else {
			s.cfg.Logger.Error("request failed", "path", r.URL.Path, "err", err)
		}
	}
	if msg == "" {
		msg = i18n.T(lang, key)
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	s.render(w, r, status, "error", view{Title: http.StatusText(status), Data: msg})
}

// friendly 는 사용자 입력 오류를 그 언어 문구로 바꾼다. 문구 목록에 없는 오류는 내부 문구(접두사 제외)를 쓴다.
func friendly(lang string, err error) string {
	key := ""
	switch {
	case errors.Is(err, doc.ErrExists), errors.Is(err, auth.ErrExists):
		key = "err.exists"
	case errors.Is(err, doc.ErrDocID):
		key = "err.docid"
	case errors.Is(err, doc.ErrFileName):
		key = "err.filename"
	case errors.Is(err, doc.ErrTooLarge):
		key = "err.toolarge"
	case errors.Is(err, auth.ErrUserIDInvalid):
		key = "err.userid"
	case errors.Is(err, auth.ErrTooManyKeys):
		key = "err.toomany"
	case errors.Is(err, auth.ErrSameAdmin):
		key = "err.sameadmin"
	case errors.Is(err, auth.ErrNoRequest):
		key = "err.norequest"
	case errors.Is(err, auth.ErrBadState):
		key = "err.badstate"
	case errors.Is(err, app.ErrBoardGrant):
		key = "err.boardgrant"
	case errors.Is(err, app.ErrOwnerRule):
		key = "err.ownerrule"
	case errors.Is(err, app.ErrScope):
		key = "err.scope"
	case errors.Is(err, app.ErrNotGroupDoc):
		key = "err.notgroupdoc"
	case errors.Is(err, app.ErrUnknownGroup):
		key = "err.unknowngroup"
	case errors.Is(err, acl.ErrInvalid):
		key = "err.invalidrule"
	case errors.Is(err, app.ErrIntro):
		key = "err.intro"
	case errors.Is(err, app.ErrPinLimit):
		key = "err.pinlimit"
	case strings.HasPrefix(err.Error(), "passhash: "):
		key = "err.policy"
	}
	if key != "" {
		return i18n.T(lang, key)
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

func (s *Server) ip(r *http.Request) string { return clientIP(r, s.cfg.TrustedProxies) }

func (s *Server) client(r *http.Request) app.Client {
	return app.Client{IP: s.ip(r), Agent: agentFamily(r.UserAgent())}
}

// agentFamily 는 User-Agent 에서 브라우저·OS 계열만 뽑는다(세부 버전·기기 정보는 버린다).
func agentFamily(ua string) string {
	browser := "기타 브라우저"
	for _, b := range []struct{ key, name string }{{"manacli/", "manacli(명령행)"}, {"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}} {
		if strings.Contains(ua, b.key) {
			browser = b.name
			break
		}
	}
	os := "기타 OS"
	for _, o := range []struct{ key, name string }{{"Windows", "Windows"}, {"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Mac OS X", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}} {
		if strings.Contains(ua, o.key) {
			os = o.name
			break
		}
	}
	if ua == "" {
		return ""
	}
	return browser + " · " + os
}

// setLang 은 언어 쿠키를 설정하고 원래 화면으로 돌아간다(같은 사이트 안의 경로만).
func (s *Server) setLang(w http.ResponseWriter, r *http.Request) {
	lang := r.FormValue("lang")
	if !i18n.Supported(lang) {
		http.Error(w, "bad language", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: i18n.CookieName, Value: lang, Path: "/", MaxAge: 365 * 24 * 3600, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.HasPrefix(back, "/\\") {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}
