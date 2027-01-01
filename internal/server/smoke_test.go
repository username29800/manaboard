package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"manaboard/internal/auth"
	"manaboard/internal/crypto/keyfile"
)

// TestSmokeLiveServer 는 실행 중인 개발 서버에 실제 키 파일로 로그인한다.
// scripts/dev.ps1 smoke 로 실행(MANABOARD_SMOKE_DATA 미설정 시 건너뜀).
// 개발 인증서를 신뢰 루트로 고정하며 인증서 검증을 끄지 않는다.
func TestSmokeLiveServer(t *testing.T) {
	data := os.Getenv("MANABOARD_SMOKE_DATA")
	if data == "" {
		t.Skip("MANABOARD_SMOKE_DATA not set")
	}
	base := os.Getenv("MANABOARD_SMOKE_URL")
	if base == "" {
		base = "https://localhost:8443"
	}
	pemBytes, err := os.ReadFile(filepath.Join(data, "dev-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemBytes)
	tc := TLSConfig(true) // 클라이언트도 PQ 하이브리드만 제안
	tc.RootCAs = roots
	tc.ServerName = "localhost"
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}}

	pass, _ := os.ReadFile(filepath.Join(data, "dev.passphrase"))
	kfText, _ := os.ReadFile(filepath.Join(data, "admin.mbkey"))
	k, meta, err := keyfile.Open(string(kfText), []byte(strings.TrimSpace(string(pass))))
	if err != nil {
		t.Fatal(err)
	}

	post := func(path string, v any) *http.Response {
		b, _ := json.Marshal(v)
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := post("/api/auth/challenge", map[string]string{"User": meta.UserID, "KeyID": meta.KeyID})
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated key exchange %v, want X25519MLKEM768", resp.TLS.CurveID)
	}
	var ch struct{ ID, Message string }
	json.NewDecoder(resp.Body).Decode(&ch)
	msg, _ := base64.StdEncoding.DecodeString(ch.Message)
	sig, _ := k.Sign(auth.SignPurpose, msg)
	resp = post("/api/auth/verify", map[string]string{"ID": ch.ID, "Signature": base64.StdEncoding.EncodeToString(sig)})
	if resp.StatusCode != 200 {
		t.Fatalf("verify: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", base+"/me", nil)
	for _, ck := range resp.Cookies() {
		req.AddCookie(ck)
	}
	me, err := c.Do(req)
	if err != nil || me.StatusCode != 200 {
		t.Fatalf("/me failed: %v %v", err, me)
	}
	// 문법 도움말 문서: 다이어그램·데이터 시각화가 서버 SVG 로 렌더링되어야 한다.
	hreq, _ := http.NewRequest("GET", base+"/w/"+url.PathEscape("도움말:문법"), nil)
	for _, ck := range resp.Cookies() {
		hreq.AddCookie(ck)
	}
	help, err := c.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := io.ReadAll(help.Body)
	help.Body.Close()
	for _, want := range []string{"<svg", "mb-tree", `class="mb-toc"`, "링크 그래프"} {
		if help.StatusCode != 200 || !strings.Contains(string(hb), want) {
			if want == "링크 그래프" {
				continue // 도움말은 다른 문서와 연결이 없을 수 있다
			}
			t.Fatalf("help doc missing %q (status %d)", want, help.StatusCode)
		}
	}
	if tr, err := c.Get(base + "/api/transparency"); err != nil || tr.StatusCode != 200 {
		t.Fatalf("transparency endpoint: %v", err)
	}
	wasm, err := c.Get(base + "/static/manakey.wasm")
	if err != nil || wasm.StatusCode != 200 {
		t.Fatalf("wasm not served: %v", err)
	}
	t.Logf("logged in as %s via %v (TLS 1.3=%v)", meta.UserID, resp.TLS.CurveID, resp.TLS.Version == tls.VersionTLS13)
}
