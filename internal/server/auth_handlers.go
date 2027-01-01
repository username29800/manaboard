package server

import (
	"encoding/base64"
	"net/http"
	"time"

	"manaboard/internal/app"
	"manaboard/internal/auth"
)

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, 200, "login", view{Title: "로그인", Scripts: []string{"wasm_exec.js"}})
}

func (s *Server) signupPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, 200, "signup", view{Title: "가입 신청"})
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	user, pw, pw2 := r.FormValue("user"), r.FormValue("password"), r.FormValue("password2")
	if pw != pw2 {
		s.render(w, r, 400, "signup", view{Title: "가입 신청", Error: "비밀번호 확인이 일치하지 않습니다."})
		return
	}
	if err := s.a.Register(app.Client{IP: clientIP(r)}, user, pw); err != nil {
		msg := "가입 신청을 처리하지 못했습니다."
		switch {
		case err == app.ErrRateLimited:
			msg = "시도가 너무 많습니다. 잠시 후 다시 시도하세요."
		case err == auth.ErrExists:
			// 계정 존재 여부를 드러내지 않기 위해 성공과 같은 응답을 준다.
			redirect(w, r, "/login", "signup")
			return
		default:
			msg = friendly(err)
		}
		s.render(w, r, 400, "signup", view{Title: "가입 신청", Error: msg})
		return
	}
	redirect(w, r, "/login", "signup")
}

func (s *Server) recoverPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, 200, "recover", view{Title: "백업 비밀번호 로그인"})
}

func (s *Server) recover(w http.ResponseWriter, r *http.Request) {
	l, err := s.a.BackupLogin(app.Client{IP: clientIP(r)}, r.FormValue("user"), r.FormValue("password"))
	if err != nil {
		msg := "인증에 실패했습니다."
		if err == app.ErrRateLimited {
			msg = "시도가 너무 많습니다. 잠시 후 다시 시도하세요."
		}
		s.render(w, r, 401, "recover", view{Title: "백업 비밀번호 로그인", Error: msg})
		return
	}
	s.replaceSession(w, r, l.Token)
	if l.Need2FA {
		http.Redirect(w, r, "/2fa", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

// replaceSession 은 기존 세션을 끝내고 새 토큰을 심는다(세션 고정 방지).
func (s *Server) replaceSession(w http.ResponseWriter, r *http.Request, tok string) {
	if old, _, ok := s.session(r); ok {
		s.a.Logout(old)
	}
	setSession(w, tok)
}

func (s *Server) twofaPage(w http.ResponseWriter, r *http.Request) {
	if _, ss, ok := s.session(r); !ok || ss.Scope != auth.ScopePending2FA {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, 200, "twofa", view{Title: "2차 인증"})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if tok, _, ok := s.session(r); ok {
		s.a.Logout(tok)
	}
	clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) apiChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct{ User, KeyID string }
	if !readJSON(r, &req) {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	c, err := s.a.KeyChallenge(app.Client{IP: clientIP(r)}, req.User, req.KeyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": c.ID, "message": base64.StdEncoding.EncodeToString(c.Message()), "expires": c.Expires})
}

func (s *Server) apiVerify(w http.ResponseWriter, r *http.Request) {
	var req struct{ ID, Signature string }
	if !readJSON(r, &req) {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	l, err := s.a.KeyLogin(app.Client{IP: clientIP(r)}, req.ID, sig)
	if err != nil {
		s.fail(w, r, auth.ErrAuthFailed)
		return
	}
	s.replaceSession(w, r, l.Token)
	next := "/"
	if l.Need2FA {
		next = "/2fa"
	}
	writeJSON(w, 200, map[string]any{"ok": true, "next": next})
}

func (s *Server) apiWALoginBegin(w http.ResponseWriter, r *http.Request) {
	tok, _, ok := s.session(r)
	if !ok {
		s.fail(w, r, auth.ErrAuthFailed)
		return
	}
	o, err := s.a.WebAuthnLoginBegin(tok)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, o)
}

type waAssertionJSON struct {
	ID                string `json:"id"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

func b64url(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func (s *Server) apiWALoginFinish(w http.ResponseWriter, r *http.Request) {
	tok, ss, ok := s.session(r)
	var req waAssertionJSON
	if !ok || !readJSON(r, &req) {
		s.fail(w, r, auth.ErrAuthFailed)
		return
	}
	nt, err := s.a.WebAuthnLoginFinish(app.Client{IP: clientIP(r)}, tok, app.WAAssertion{
		CredentialID: b64url(req.ID), ClientDataJSON: b64url(req.ClientDataJSON),
		AuthenticatorData: b64url(req.AuthenticatorData), Signature: b64url(req.Signature)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setSession(w, nt)
	next := "/"
	if ss.Next == auth.ScopeEnrollment {
		next = "/me"
	}
	writeJSON(w, 200, map[string]any{"ok": true, "next": next})
}

// apiTransparency 는 최신 서명 체크포인트와 서버 공개키를 공개한다(로그인 불필요).
// 브라우저는 공개키를 처음 본 값으로 고정하고 seq 가 줄면 경고한다(운영자 롤백 탐지).
func (s *Server) apiTransparency(w http.ResponseWriter, r *http.Request) {
	cp, err := s.a.LatestCheckpoint()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"checkpoint": cp,
		"publicKey":  base64.StdEncoding.EncodeToString(s.a.Signer.Public().Bytes()),
		"time":       time.Now().UTC(),
	})
}

// --- 마이페이지 ---

type meView struct {
	Account   auth.AccountInfo
	ScopeName string
	Full      bool
	MaxKeys   int
	ServerID  string
}

func (s *Server) mePage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	acct, ok := s.a.Me(rc.sess)
	if !ok {
		s.fail(w, r, auth.ErrNotFound)
		return
	}
	scope := "키 파일 로그인"
	if rc.sess.Scope == auth.ScopeEnrollment {
		scope = "백업 비밀번호 로그인(마이페이지 전용)"
	}
	s.render(w, r, 200, "me", view{Title: "마이페이지", Scripts: []string{"wasm_exec.js"},
		Data: meView{Account: acct, ScopeName: scope, Full: rc.sess.Scope == auth.ScopeFull, MaxKeys: auth.MaxKeysPerAccount, ServerID: s.a.KR.ServerID}})
}

func (s *Server) mePassword(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	next := r.FormValue("next")
	if next != r.FormValue("next2") {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	nt, err := s.a.ChangePassword(rc.c, rc.token, rc.sess, r.FormValue("current"), next)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setSession(w, nt)
	redirect(w, r, "/me", "password")
}

func (s *Server) meRevokeKey(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if err := s.a.RevokeKey(rc.c, rc.sess, r.FormValue("kid")); err != nil {
		s.fail(w, r, err)
		return
	}
	if r.FormValue("kid") == rc.sess.KeyID { // 지금 쓰는 키를 폐기하면 이 세션도 끊긴다
		clearSession(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	redirect(w, r, "/me", "revoked")
}

func (s *Server) meRemoveWA(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if err := s.a.RemoveWebAuthn(rc.c, rc.sess, b64url(r.FormValue("id"))); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/me", "wa-removed")
}

func (s *Server) meDelete(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if r.FormValue("confirm") != "yes" {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	if err := s.a.DeleteSelf(rc.c, rc.sess, r.FormValue("password")); err != nil {
		s.fail(w, r, err)
		return
	}
	clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) apiAddKey(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req struct{ PublicKey, Label string }
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	kid, err := s.a.AddKey(rc.c, rc.sess, pub, req.Label)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]string{"kid": kid})
}

func (s *Server) apiWARegisterBegin(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	o, err := s.a.WebAuthnRegisterBegin(rc.token, rc.sess)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, o)
}

func (s *Server) apiWARegisterFinish(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
		Label             string `json:"label"`
	}
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	if err := s.a.WebAuthnRegisterFinish(rc.c, rc.token, rc.sess, b64url(req.ClientDataJSON), b64url(req.AttestationObject), req.Label); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
