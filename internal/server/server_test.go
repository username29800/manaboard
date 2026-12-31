package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/crypto/seal"
)

func TestLoginFlowOverTLS(t *testing.T) {
	h, _ := passhash.New(bytes.Repeat([]byte{1}, 32))
	h.Iterations = 100_000
	reg, _ := auth.NewRegistry(h)
	reg.Register("alice", "backup password long enough")
	reg.Approve("alice")
	k, _ := hybridsig.Generate()
	kid, _ := reg.AddKey("alice", k.Public(), "test")

	d := Deps{
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Accounts: reg,
		Sessions: auth.NewSessionStore(seal.NewKey()),
		Policy:   acl.NewPolicy("root"),
		Static:   fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}},
	}
	srv := httptest.NewUnstartedServer(Handler(d))
	srv.TLS = TLSConfig(true)
	srv.StartTLS()
	defer srv.Close()
	d.Authn = auth.NewAuthenticator("srv", srv.URL, reg)
	srv.Config.Handler = Handler(d)

	c := srv.Client()
	post := func(path, body string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := post("/api/auth/challenge", `{"User":"alice","KeyID":"`+kid+`"}`)
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}
	var ch struct{ ID, Message string }
	json.NewDecoder(resp.Body).Decode(&ch)
	msg, _ := base64.StdEncoding.DecodeString(ch.Message)
	sig, _ := k.Sign(auth.SignPurpose, msg)
	body, _ := json.Marshal(map[string]string{"ID": ch.ID, "Signature": base64.StdEncoding.EncodeToString(sig)})
	resp = post("/api/auth/verify", string(body))
	if resp.StatusCode != 200 {
		t.Fatalf("verify status %d", resp.StatusCode)
	}
	var cookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie flags wrong: %+v", cookie)
	}

	req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
	req.AddCookie(cookie)
	resp, _ = c.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("/api/me status %d", resp.StatusCode)
	}

	// 교차 출처 POST 는 차단되어야 한다.
	req, _ = http.NewRequest("POST", srv.URL+"/api/auth/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, _ = c.Do(req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST status %d, want 403", resp.StatusCode)
	}
}
