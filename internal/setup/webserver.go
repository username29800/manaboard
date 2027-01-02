package setup

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 설치 마법사 웹 UI.
//
//   - 루프백 주소에만 연다(ListenLoopback). 원격 서버라면 SSH 로컬 터널(ssh -L)로만 닿는다.
//   - Host 가 루프백 이름(127.0.0.1, localhost, ::1)이 아니면 거절한다(DNS 리바인딩 방지).
//   - 시작할 때 만든 단어 8개 패스프레이즈를 표준 출력에만 보여 주고, 그것을 입력해야 세션 쿠키를 준다.
//     틀릴 때마다 1초씩 늦추고, MaxLoginFailures 번 틀리면 더 받지 않는다(다시 시작해 새 패스프레이즈를 만든다).
//   - 상태를 바꾸는 요청(POST)은 같은 출처만 받고(Origin·Sec-Fetch-Site), 세션마다 CSRF 토큰을 확인한다.
//   - 스크립트를 쓰지 않고 CSP 로 막는다. 작업 중에는 meta refresh 로 화면을 새로 고친다.

// MaxLoginFailures 는 잠그기 전까지 허용하는 패스프레이즈 오입력 수.
const MaxLoginFailures = 10

const (
	cookieName  = "manasetup_session"
	maxFormBody = 64 << 10
)

// ListenLoopback 은 루프백 주소에서만 수신한다. localhost 는 127.0.0.1 로 연다.
func ListenLoopback(addr string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("setup: -web-addr %q: %w", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("setup: the web UI listens on loopback only (127.0.0.1 or ::1), not %q — use an SSH tunnel for remote access", host)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); !ok || !ta.IP.IsLoopback() {
		ln.Close()
		return nil, errors.New("setup: listener is not on a loopback address")
	}
	return ln, nil
}

// WebServer 는 마법사 웹 UI 의 HTTP 처리기.
type WebServer struct {
	ui   *WebUI
	pass [32]byte // 패스프레이즈 해시(비교용)
	log  io.Writer
	// Settle 은 화면을 그리기 전에 작업이 끝나길 기다리는 최대 시간.
	Settle time.Duration
	// Delay 는 패스프레이즈 오입력마다 늦추는 시간(시험에서 줄인다).
	Delay time.Duration

	mu       sync.Mutex
	sessions map[string]string // 세션 토큰 → CSRF 토큰
	failures int
	loginMu  sync.Mutex // 패스프레이즈 확인을 한 번에 하나씩(오입력 지연이 병렬로 우회되지 않게)
	quit     chan struct{}
	quitOnce sync.Once
}

// NewWebServer 는 passphrase 로 인증하는 웹 서버를 만든다. log 에는 인증 성공·실패를 남긴다.
func NewWebServer(ui *WebUI, passphrase string, log io.Writer) *WebServer {
	return &WebServer{ui: ui, pass: sha256.Sum256([]byte(NormalizePassphrase(passphrase))), log: log,
		Settle: 15 * time.Second, Delay: time.Second, sessions: map[string]string{}, quit: make(chan struct{})}
}

// Quit 은 사용자가 화면에서 "마법사 끝내기"를 누르면 닫힌다.
func (s *WebServer) Quit() <-chan struct{} { return s.quit }

// NewHTTPServer 는 시간 제한을 건 http.Server 를 만든다.
func (s *WebServer) NewHTTPServer() *http.Server {
	return &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
}

func (s *WebServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, styleCSS)
	})
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /{$}", s.auth(s.page))
	mux.HandleFunc("POST /answer", s.auth(s.answer))
	mux.HandleFunc("POST /logout", s.auth(s.logout))
	mux.HandleFunc("POST /quit", s.auth(s.quitWizard))
	return s.guard(mux)
}

// LoopbackHost 는 Host 헤더가 루프백 이름인지 본다(포트는 SSH 터널의 로컬 포트일 수 있으므로 따지지 않는다).
func LoopbackHost(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// guard 는 모든 요청에 Host 검사, 보안 헤더, 본문 상한, POST 의 출처 검사를 건다.
func (s *WebServer) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// no-referrer 이면 브라우저가 폼 POST 의 Origin 을 "null" 로 보내 같은 출처 검사가 실패한다.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !LoopbackHost(r.Host) {
			http.Error(w, "this wizard only answers to 127.0.0.1, localhost or [::1]", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// auth 는 세션 쿠키를 확인하고, POST 면 CSRF 토큰도 확인한다.
func (s *WebServer) auth(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		s.mu.Lock()
		csrf, ok := "", false
		if err == nil {
			csrf, ok = s.sessions[c.Value]
		}
		s.mu.Unlock()
		if !ok {
			if r.Method == http.MethodPost {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(csrf)) != 1 {
			http.Error(w, "bad CSRF token", http.StatusForbidden)
			return
		}
		next(w, r, csrf)
	}
}

func (s *WebServer) locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures >= MaxLoginFailures
}

func (s *WebServer) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "login", map[string]any{"Locked": s.locked(), "Failed": r.URL.Query().Get("e") == "1"})
}

func (s *WebServer) login(w http.ResponseWriter, r *http.Request) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.locked() {
		s.render(w, http.StatusForbidden, "login", map[string]any{"Locked": true})
		return
	}
	got := sha256.Sum256([]byte(NormalizePassphrase(r.PostFormValue("passphrase"))))
	if subtle.ConstantTimeCompare(got[:], s.pass[:]) != 1 {
		s.mu.Lock()
		s.failures++
		n := s.failures
		s.mu.Unlock()
		fmt.Fprintf(s.log, "manasetup web: wrong passphrase (%d/%d) from %s\n", n, MaxLoginFailures, r.RemoteAddr)
		if n >= MaxLoginFailures {
			fmt.Fprintln(s.log, "manasetup web: too many wrong passphrases — login is locked. Restart manasetup for a new passphrase.")
		}
		time.Sleep(s.Delay)
		http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
		return
	}
	tok, csrf := randomToken(), randomToken()
	s.mu.Lock()
	s.sessions[tok] = csrf
	s.mu.Unlock()
	fmt.Fprintf(s.log, "manasetup web: signed in from %s\n", r.RemoteAddr)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *WebServer) logout(w http.ResponseWriter, r *http.Request, _ string) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *WebServer) page(w http.ResponseWriter, r *http.Request, csrf string) {
	s.ui.Settle(s.Settle)
	snap := s.ui.Snapshot()
	s.render(w, http.StatusOK, "wizard", map[string]any{"S": snap, "CSRF": csrf, "Working": snap.Q == nil && !snap.Done})
}

func (s *WebServer) answer(w http.ResponseWriter, r *http.Request, _ string) {
	id, _ := strconv.Atoi(r.PostFormValue("q"))
	v := r.PostFormValue("v")
	if err := s.ui.Answer(id, v); err != nil && !errors.Is(err, ErrStale) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// 지나간 질문(다른 탭·두 번 누름)이면 지금 화면으로 돌아간다.
	http.Redirect(w, r, "/#now", http.StatusSeeOther)
}

func (s *WebServer) quitWizard(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.ui.Snapshot().Done {
		http.Error(w, "the wizard is still running", http.StatusConflict)
		return
	}
	s.render(w, http.StatusOK, "bye", nil)
	s.quitOnce.Do(func() { close(s.quit) })
}

func (s *WebServer) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		fmt.Fprintf(s.log, "manasetup web: render %s: %v\n", name, err)
	}
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"inc": func(i int) int { return i + 1 },
	"is":  func(a string, b int) bool { return a == strconv.Itoa(b) },
}).Parse(pagesHTML))

const pagesHTML = `
{{define "head"}}<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{{if .}}<meta http-equiv="refresh" content="2">{{end}}
<title>manaboard 설치 마법사</title><link rel="stylesheet" href="/style.css"></head><body>
<header><strong>manaboard</strong> 설치 마법사</header><main>{{end}}

{{define "foot"}}</main></body></html>{{end}}

{{define "login"}}{{template "head" false}}
<section class="card">
<h1>접속 확인</h1>
{{if .Locked}}<p class="err">패스프레이즈를 너무 여러 번 틀려 잠겼습니다. 터미널에서 manasetup 을 다시 시작해 새 패스프레이즈를 받으세요.</p>
{{else}}
<p>manasetup 을 실행한 터미널에 표시된 패스프레이즈(하이픈으로 이은 영어 단어 8개)를 입력하세요.</p>
{{if .Failed}}<p class="err">패스프레이즈가 맞지 않습니다.</p>{{end}}
<form method="post" action="/login">
<label>패스프레이즈 <input name="passphrase" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required autofocus></label>
<button type="submit">확인</button>
</form>
{{end}}
</section>
{{template "foot"}}{{end}}

{{define "wizard"}}{{template "head" .Working}}
<ol class="log">
{{range .S.Log}}{{if eq .Kind "section"}}<li class="sec"><h2>{{.Text}}</h2></li>{{else if eq .Kind "answer"}}<li class="ans"><span>{{.Text}}</span> <b>{{.Answer}}</b></li>{{else}}<li class="say">{{.Text}}</li>{{end}}
{{end}}
</ol>
<section class="card now" id="now">
{{if .S.Done}}
  {{if .S.Err}}<p class="err">마법사가 오류로 멈췄습니다: {{.S.Err}}</p><p>원인을 고친 뒤 manasetup 을 다시 실행하면 만든 것은 건너뛰고 이어 갑니다.</p>
  {{else}}<p class="ok">설치 마법사를 마쳤습니다. 위의 "다음 할 일"을 따라 주세요.</p>{{end}}
  <form method="post" action="/quit"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">마법사 끝내기</button></form>
{{else if .S.Q}}{{with .S.Q}}
  <form method="post" action="/answer">
  <input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="q" value="{{.ID}}">
  {{if .Error}}<p class="err">{{.Error}}</p>{{end}}
  {{if eq .Kind "ask"}}
    <label>{{.Label}} <input name="v" value="{{.Default}}" autocomplete="off" spellcheck="false" autofocus></label>
    <button type="submit">다음</button>
  {{else if eq .Kind "secret"}}
    <label>{{.Label}} <input name="v" type="password" autocomplete="new-password" autofocus></label>
    <button type="submit">다음</button>
  {{else if eq .Kind "confirm"}}
    <p class="q">{{.Label}}</p>
    <button type="submit" name="v" value="yes"{{if eq .Default "yes"}} class="primary"{{end}}>예</button>
    <button type="submit" name="v" value="no"{{if eq .Default "no"}} class="primary"{{end}}>아니요</button>
  {{else if eq .Kind "choose"}}
    <fieldset><legend>{{.Label}}</legend>
    {{$d := .Default}}{{range $i, $o := .Options}}<label class="opt"><input type="radio" name="v" value="{{inc $i}}"{{if is $d (inc $i)}} checked{{end}}> {{$o}}</label>{{end}}
    </fieldset>
    <button type="submit">다음</button>
  {{else}}
    <p class="q">{{.Label}}</p>
    <button type="submit" name="v" value="" class="primary">계속</button>
  {{end}}
  </form>
{{end}}{{else}}
  <p class="busy">작업 중입니다… 화면이 저절로 새로 고쳐집니다.</p>
{{end}}
</section>
<form method="post" action="/logout" class="logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">로그아웃</button></form>
{{template "foot"}}{{end}}

{{define "bye"}}{{template "head" false}}
<section class="card"><p>마법사를 끝냈습니다. 이 창을 닫아도 됩니다.</p></section>
{{template "foot"}}{{end}}
`

const styleCSS = `
:root { color-scheme: light dark; --bg:#0f1024; --fg:#e8e8f4; --muted:#a3a3c2; --card:#1b1c3a; --line:#34366a; --accent:#7c5cff; --err:#ff6b81; --ok:#4fd1a5; }
@media (prefers-color-scheme: light) { :root { --bg:#f6f6fb; --fg:#1d1d33; --muted:#5b5b7a; --card:#fff; --line:#d6d6ea; --accent:#5b3df5; --err:#c0263d; --ok:#137a55; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font: 15px/1.6 system-ui, "Segoe UI", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif; }
header { padding:.8rem 1.2rem; border-bottom:1px solid var(--line); }
main { max-width: 52rem; margin: 0 auto; padding: 1rem 1.2rem 3rem; }
h1 { font-size:1.3rem; margin:0 0 .6rem; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:1rem 1.2rem; margin:1rem 0; }
.log { list-style:none; padding:0; margin:0; }
.log li { margin:.15rem 0; white-space:pre-wrap; overflow-wrap:anywhere; }
.log .sec h2 { font-size:1.05rem; margin:1.1rem 0 .3rem; padding-bottom:.2rem; border-bottom:1px solid var(--line); }
.log .say { color:var(--muted); }
.log .ans span { color:var(--muted); }
label { display:block; margin:.4rem 0; }
input[type=text], input:not([type]), input[type=password] { display:block; width:100%; margin-top:.3rem; padding:.5rem .6rem; border:1px solid var(--line); border-radius:6px; background:transparent; color:inherit; font:inherit; }
fieldset { border:1px solid var(--line); border-radius:8px; padding:.5rem .8rem; }
legend { padding:0 .3rem; }
.opt { display:flex; gap:.5rem; align-items:flex-start; }
.q { font-weight:600; }
button { margin-top:.5rem; padding:.45rem 1rem; border-radius:6px; border:1px solid var(--line); background:transparent; color:inherit; font:inherit; cursor:pointer; }
button.primary, form > button[type=submit]:only-of-type { background:var(--accent); border-color:var(--accent); color:#fff; }
.err { color:var(--err); } .ok { color:var(--ok); } .busy { color:var(--muted); }
.logout { text-align:right; } .logout button { font-size:.85rem; background:transparent; border-color:var(--line); color:inherit; }
`
