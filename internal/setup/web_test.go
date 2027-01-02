package setup

import (
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestWordsAndPassphrase(t *testing.T) {
	if len(Words) < 512 {
		t.Fatalf("only %d words", len(Words))
	}
	seen := map[string]bool{}
	word := regexp.MustCompile(`^[a-z]{2,10}$`)
	for _, w := range Words {
		if seen[w] || !word.MatchString(w) {
			t.Fatalf("bad or duplicate word %q", w)
		}
		seen[w] = true
	}
	p := NewPassphrase(PassphraseWords)
	parts := strings.Split(p, "-")
	if len(parts) != PassphraseWords {
		t.Fatalf("passphrase %q", p)
	}
	for _, w := range parts {
		if !seen[w] {
			t.Fatalf("word %q not in the list", w)
		}
	}
	if NewPassphrase(PassphraseWords) == p {
		t.Fatal("two passphrases are equal")
	}
	if NormalizePassphrase("  Apple  BERRY-\tcake--dune ") != "apple-berry-cake-dune" {
		t.Fatal(NormalizePassphrase("  Apple  BERRY-\tcake--dune "))
	}
}

func TestListenLoopback(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "192.0.2.1:0", "example.com:0", ":0", "nope"} {
		if ln, err := ListenLoopback(bad); err == nil {
			ln.Close()
			t.Errorf("%s accepted", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := ListenLoopback(good)
		if err != nil {
			t.Fatalf("%s: %v", good, err)
		}
		ln.Close()
	}
}

// webClient 는 시험용 브라우저: 쿠키를 기억하고 리다이렉트를 따라가지 않는다.
type webClient struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newWebClient(t *testing.T, srv *httptest.Server) *webClient {
	jar, _ := cookiejar.New(nil)
	return &webClient{t: t, base: srv.URL, hc: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (c *webClient) do(method, path string, form url.Values, hdr map[string]string) (int, string, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, c.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

var (
	reCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	reQ    = regexp.MustCompile(`name="q" value="(\d+)"`)
)

func TestWebServerAuth(t *testing.T) {
	ui := NewWebUI()
	pass := "apple-berry-cake-dune-echo-fable-gate-harp"
	var log strings.Builder
	ws := NewWebServer(ui, pass, &log)
	ws.Delay, ws.Settle = 0, 10*time.Millisecond
	srv := httptest.NewServer(ws.Handler())
	defer srv.Close()
	c := newWebClient(t, srv)

	// 루프백이 아닌 Host(DNS 리바인딩)는 거절
	if st, _, _ := c.do("GET", "/login", nil, map[string]string{"Host": "evil.example:7990"}); st != http.StatusMisdirectedRequest {
		t.Fatalf("foreign host: %d", st)
	}
	if st, _, _ := c.do("GET", "/login", nil, map[string]string{"Host": "localhost:9000"}); st != 200 {
		t.Fatalf("tunnel port on localhost: %d", st)
	}
	// Origin 이 실리도록 Referrer-Policy 는 no-referrer 가 아니어야 한다
	if r, _ := http.Get(srv.URL + "/login"); r.Header.Get("Referrer-Policy") != "same-origin" {
		t.Fatal("referrer policy")
	}
	// 로그인 전에는 마법사 화면으로 못 간다
	if st, loc, _ := c.do("GET", "/", nil, nil); st != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("unauthenticated: %d %s", st, loc)
	}
	if st, _, _ := c.do("POST", "/answer", url.Values{"q": {"1"}, "v": {"x"}}, nil); st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated answer: %d", st)
	}
	// 다른 출처에서 온 로그인은 거절
	if st, _, _ := c.do("POST", "/login", url.Values{"passphrase": {pass}}, map[string]string{"Origin": "http://evil.example"}); st != http.StatusForbidden {
		t.Fatalf("cross-origin login: %d", st)
	}
	if st, _, _ := c.do("POST", "/login", url.Values{"passphrase": {pass}}, map[string]string{"Sec-Fetch-Site": "cross-site"}); st != http.StatusForbidden {
		t.Fatalf("cross-site login: %d", st)
	}
	// 틀린 패스프레이즈
	if _, loc, _ := c.do("POST", "/login", url.Values{"passphrase": {"apple-berry"}}, nil); loc != "/login?e=1" {
		t.Fatalf("wrong passphrase: %s", loc)
	}
	// 맞는 패스프레이즈(대소문자·공백은 관대하게). 브라우저처럼 Origin·Sec-Fetch-Site 를 붙인다.
	browser := map[string]string{"Origin": srv.URL, "Sec-Fetch-Site": "same-origin"}
	if _, loc, _ := c.do("POST", "/login", url.Values{"passphrase": {" Apple berry cake dune echo fable gate HARP "}}, browser); loc != "/" {
		t.Fatalf("login: %s", loc)
	}
	go func() {
		ui.Say("hello <b>")
		ui.Ask("이름", "기본", nil)
	}()
	_, _, body := c.do("GET", "/", nil, nil)
	if !strings.Contains(body, "hello &lt;b&gt;") || !strings.Contains(body, `value="기본"`) {
		t.Fatalf("page:\n%s", body)
	}
	csrf, q := reCSRF.FindStringSubmatch(body)[1], reQ.FindStringSubmatch(body)[1]
	// CSRF 토큰 없는 답은 거절
	if st, _, _ := c.do("POST", "/answer", url.Values{"q": {q}, "v": {"x"}}, nil); st != http.StatusForbidden {
		t.Fatalf("answer without csrf: %d", st)
	}
	if st, _, _ := c.do("POST", "/answer", url.Values{"q": {q}, "v": {"x"}, "csrf": {csrf}}, map[string]string{"Origin": "http://evil.example"}); st != http.StatusForbidden {
		t.Fatalf("cross-origin answer: %d", st)
	}
	if st, _, _ := c.do("POST", "/answer", url.Values{"q": {q}, "v": {"앨리스"}, "csrf": {csrf}}, map[string]string{"Origin": srv.URL}); st != http.StatusSeeOther {
		t.Fatalf("answer: %d", st)
	}
	// 같은 질문에 두 번 답하면 무시된다(지나간 질문)
	if st, _, _ := c.do("POST", "/answer", url.Values{"q": {q}, "v": {"다시"}, "csrf": {csrf}}, nil); st != http.StatusSeeOther {
		t.Fatalf("stale answer: %d", st)
	}
	ui.Finish(nil)
	if _, _, body = c.do("GET", "/", nil, nil); !strings.Contains(body, "앨리스") || strings.Contains(body, "다시") {
		t.Fatalf("log:\n%s", body)
	}
	// 끝낸 뒤 끝내기 단추
	if st, _, _ := c.do("POST", "/quit", url.Values{"csrf": {csrf}}, nil); st != 200 {
		t.Fatalf("quit: %d", st)
	}
	select {
	case <-ws.Quit():
	default:
		t.Fatal("quit channel not closed")
	}
	// 로그아웃하면 세션이 끝난다
	c.do("POST", "/logout", url.Values{"csrf": {csrf}}, nil)
	if st, _, _ := c.do("GET", "/", nil, nil); st != http.StatusSeeOther {
		t.Fatalf("after logout: %d", st)
	}
	if !strings.Contains(log.String(), "wrong passphrase (1/10)") || strings.Contains(log.String(), pass) {
		t.Fatalf("log:\n%s", log.String())
	}
}

func TestWebServerLockout(t *testing.T) {
	ws := NewWebServer(NewWebUI(), "a-b-c-d-e-f-g-h", io.Discard)
	ws.Delay = 0
	srv := httptest.NewServer(ws.Handler())
	defer srv.Close()
	c := newWebClient(t, srv)
	for i := 0; i < MaxLoginFailures; i++ {
		c.do("POST", "/login", url.Values{"passphrase": {"wrong"}}, nil)
	}
	// 잠긴 뒤에는 맞는 패스프레이즈도 받지 않는다
	if st, _, body := c.do("POST", "/login", url.Values{"passphrase": {"a-b-c-d-e-f-g-h"}}, nil); st != http.StatusForbidden || !strings.Contains(body, "잠겼습니다") {
		t.Fatalf("locked login: %d", st)
	}
}

// TestWebWizard 는 마법사 전체를 웹 UI 로 진행한다(도구는 가짜).
func TestWebWizard(t *testing.T) {
	root := t.TempDir()
	ui := NewWebUI()
	ws := NewWebServer(ui, "a-b-c-d-e-f-g-h", io.Discard)
	ws.Delay = 0
	srv := httptest.NewServer(ws.Handler())
	defer srv.Close()
	c := newWebClient(t, srv)
	c.do("POST", "/login", url.Values{"passphrase": {"a-b-c-d-e-f-g-h"}}, nil)

	f := newFake(t)
	done := make(chan error, 1)
	go func() {
		w := &Wizard{P: ui, R: f, GOOS: "linux"}
		err := w.Run()
		ui.Finish(err)
		done <- err
	}()
	answers := []string{
		"2", "2", // 개발, HTTP
		filepath.Join(root, "data"), "",
		"2", "short", "a keyring passphrase long enough", // 직접 입력(웹은 가린 칸), 짧으면 다시
		"", "",
		"1",
		"alice", "1", "1", "",
		"yes", // 실행 스크립트
		"no",  // 서버 띄우지 않음
	}
	for i, a := range answers {
		_, _, body := c.do("GET", "/", nil, nil)
		m := reQ.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("answer %d: no question\n%s", i, body)
		}
		if a == "short" && !strings.Contains(body, `type="password"`) {
			t.Fatal("secret question is not a password field")
		}
		if i == 6 && !strings.Contains(body, "바이트 이상이어야 합니다") {
			t.Fatalf("retry error not shown:\n%s", body)
		}
		csrf := reCSRF.FindStringSubmatch(body)[1]
		c.do("POST", "/answer", url.Values{"q": {m[1]}, "v": {a}, "csrf": {csrf}}, nil)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wizard did not finish")
	}
	_, _, body := c.do("GET", "/", nil, nil)
	if !strings.Contains(body, "설치 마법사를 마쳤습니다") || strings.Contains(body, "a keyring passphrase long enough") {
		t.Fatalf("final page:\n%s", body)
	}
	if len(calls(f, "manactl add-account")) != 1 {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestWebUIAbort(t *testing.T) {
	ui := NewWebUI()
	got := make(chan error, 1)
	go func() {
		_, err := ui.Ask("x", "", nil)
		got <- err
	}()
	ui.Settle(time.Second)
	ui.Abort()
	if err := <-got; !errors.Is(err, ErrAborted) {
		t.Fatal(err)
	}
	if err := ui.Answer(99, "x"); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
}
