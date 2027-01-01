package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"sync"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/crypto/hybridsig"
)

// ACL 시스템 문서의 단락 ID.
const (
	SecNewAccounts = "new-accounts"
	SecUsers       = "users"
	SecDocuments   = "documents"
	SecGrants      = "grants"
	SecAudit       = "audit"
	SecTags        = "tag-requests"
)

// Sec 은 ACL 시스템 문서 단락 객체.
func Sec(id string) acl.Object { return acl.Object{Doc: acl.SystemACLDoc, Section: id} }

// UserObject 는 사용자를 권한 대상으로 다룰 때의 객체("user:<id>").
func UserObject(id string) acl.Object { return acl.Object{Doc: "user:" + id} }

var (
	ErrRateLimited  = errors.New("app: too many attempts, try again later")
	ErrBadRequest   = errors.New("app: bad request")
	ErrSignupClosed = errors.New("app: signup is closed")
	ErrQuota        = errors.New("app: quota exceeded")
)

// 가입 방식
const (
	SignupOpen   = "open"   // 누구나 신청(관리자 승인 필요)
	SignupInvite = "invite" // 관리자가 발급한 초대 코드가 있어야 신청
	SignupClosed = "closed" // 신청 받지 않음
)

// Client 는 요청자 정보.
type Client struct {
	IP    string
	Agent string // 브라우저·OS 계열만(예: "Chrome · Windows"). 전체 User-Agent 는 남기지 않는다.
}

func (c Client) net() string { return audit.Pseudonymize(c.IP) }

// Login 은 로그인 결과. Need2FA 면 Token 은 2차 인증 대기 세션이다.
type Login struct {
	Token   string
	Need2FA bool
}

func (a *App) limited(c Client, user string) bool {
	return !a.ipLimit.Allow("ip:"+c.IP) || (user != "" && !a.userLimit.Allow("user:"+user))
}

// Register 는 가입 신청을 받는다. invite 는 초대 방식일 때만 쓴다.
func (a *App) Register(c Client, id, password, invite string) error {
	if a.Cfg.SignupMode == SignupClosed {
		return ErrSignupClosed
	}
	if a.limited(c, "") {
		return ErrRateLimited
	}
	err := a.Accounts.Register(id, password, invite)
	a.audit(audit.Entry{Actor: id, Action: "account.register", Result: result(err), Net: c.net()})
	return err
}

func result(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, ErrDenied) {
		return "denied"
	}
	return "failed"
}

func (a *App) startSession(c Client, user, kid string, scope auth.Scope) Login {
	var l Login
	if creds, _ := a.Accounts.WebAuthnCredentials(user); len(creds) > 0 {
		l = Login{Token: a.Sessions.CreatePending(user, kid, scope), Need2FA: true}
	} else {
		l = Login{Token: a.Sessions.Create(user, kid, scope)}
	}
	a.Sessions.Annotate(l.Token, c.net(), c.Agent)
	return l
}

// MySessions 는 내 로그인 기기 목록.
func (a *App) MySessions(s auth.Session, token string) []auth.SessionInfo {
	return a.Sessions.List(s.UserID, token)
}

// EndSession 은 내 세션 하나(handle) 또는 지금 것을 뺀 전부(handle == "")를 끝낸다.
func (a *App) EndSession(c Client, s auth.Session, token, handle string) error {
	if handle == "" {
		n := a.Sessions.RevokeOthers(s.UserID, token)
		a.audit(audit.Entry{Actor: s.UserID, Action: "session.revoke-others", Detail: strconv.Itoa(n), Result: "ok", Net: c.net()})
		return nil
	}
	if !a.Sessions.RevokeHandle(s.UserID, handle) {
		return auth.ErrNotFound
	}
	a.audit(audit.Entry{Actor: s.UserID, Action: "session.revoke", Result: "ok", Net: c.net()})
	return nil
}

// BackupLogin 은 백업 비밀번호 로그인(마이페이지 전용 세션).
func (a *App) BackupLogin(c Client, id, password string) (Login, error) {
	if a.limited(c, id) {
		a.audit(audit.Entry{Actor: id, Action: "login.backup", Result: "rate-limited", Net: c.net()})
		return Login{}, ErrRateLimited
	}
	err := a.Accounts.CheckBackupPassword(id, password)
	a.audit(audit.Entry{Actor: id, Action: "login.backup", Result: result(err), Net: c.net()})
	if err != nil {
		return Login{}, auth.ErrAuthFailed
	}
	return a.startSession(c, id, "", auth.ScopeEnrollment), nil
}

// KeyChallenge 는 키 파일 로그인 챌린지를 발급한다.
func (a *App) KeyChallenge(c Client, id, kid string) (*auth.Challenge, error) {
	if a.limited(c, id) {
		return nil, ErrRateLimited
	}
	return a.Authn.Issue(id, kid)
}

// KeyLogin 은 챌린지 서명을 검증한다.
func (a *App) KeyLogin(c Client, challengeID string, sig []byte) (Login, error) {
	user, kid, err := a.Authn.Verify(challengeID, sig)
	a.audit(audit.Entry{Actor: user, Action: "login.keyfile", Target: kid, Result: result(err), Net: c.net()})
	if err != nil {
		return Login{}, auth.ErrAuthFailed
	}
	return a.startSession(c, user, kid, auth.ScopeFull), nil
}

// Logout 은 세션을 끝낸다.
func (a *App) Logout(token string) { a.Sessions.Delete(token) }

// --- WebAuthn ---

type waChallenge struct {
	user, purpose string
	challenge     []byte
	expires       time.Time
}

type waPending struct {
	mu sync.Mutex
	m  map[string]waChallenge
}

func newWAPending() *waPending { return &waPending{m: map[string]waChallenge{}} }

func (p *waPending) put(key string, c waChallenge) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.m) > 50_000 {
		return
	}
	p.m[key] = c
}

func (p *waPending) take(key, purpose string) (waChallenge, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.m[key]
	delete(p.m, key)
	if !ok || c.purpose != purpose || time.Now().After(c.expires) {
		return waChallenge{}, false
	}
	return c, true
}

func (p *waPending) gc() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, c := range p.m {
		if now.After(c.expires) {
			delete(p.m, k)
		}
	}
}

func tokenKey(tok string) string { h := sha256.Sum256([]byte(tok)); return string(h[:]) }

// WAOptions 는 브라우저에 넘길 WebAuthn 옵션(JSON 직렬화용).
type WAOptions struct {
	Challenge string   `json:"challenge"`
	RPID      string   `json:"rpId"`
	RPName    string   `json:"rpName"`
	UserID    string   `json:"userId,omitempty"`
	UserName  string   `json:"userName,omitempty"`
	Creds     []string `json:"credentials"`
	Timeout   int      `json:"timeout"`
}

func (a *App) userHandle(user string) string {
	m := hmac.New(sha256.New, a.KR.Key("webauthn-user-handle").Bytes())
	m.Write([]byte(user))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16]) // 사용자 ID 를 인증기에 넘기지 않는다
}

func (a *App) waBegin(token, user, purpose string) WAOptions {
	ch := make([]byte, 32)
	rand.Read(ch)
	a.wa.put(tokenKey(token), waChallenge{user: user, purpose: purpose, challenge: ch, expires: time.Now().Add(3 * time.Minute)})
	creds, _ := a.Accounts.WebAuthnCredentials(user)
	o := WAOptions{Challenge: base64.RawURLEncoding.EncodeToString(ch), RPID: a.RP.ID, RPName: "manaboard", Timeout: 120000}
	for _, c := range creds {
		o.Creds = append(o.Creds, base64.RawURLEncoding.EncodeToString(c.ID))
	}
	if purpose == "register" {
		o.UserID, o.UserName = a.userHandle(user), user
	}
	return o
}

// WebAuthnLoginBegin 은 2차 인증 옵션을 만든다(대기 세션 필요).
func (a *App) WebAuthnLoginBegin(token string) (WAOptions, error) {
	s, ok := a.Sessions.Get(token)
	if !ok || s.Scope != auth.ScopePending2FA {
		return WAOptions{}, auth.ErrAuthFailed
	}
	return a.waBegin(token, s.UserID, "login"), nil
}

// WAAssertion 은 navigator.credentials.get() 결과.
type WAAssertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// WebAuthnLoginFinish 는 2차 인증을 검증하고 정식 세션 토큰을 새로 발급한다.
func (a *App) WebAuthnLoginFinish(c Client, token string, as WAAssertion) (string, error) {
	s, ok := a.Sessions.Get(token)
	if !ok || s.Scope != auth.ScopePending2FA {
		return "", auth.ErrAuthFailed
	}
	pend, ok := a.wa.take(tokenKey(token), "login")
	fail := func(err error) (string, error) {
		a.audit(audit.Entry{Actor: s.UserID, Action: "login.webauthn", Result: "failed", Net: c.net(), Detail: err.Error()})
		return "", auth.ErrAuthFailed
	}
	if !ok || pend.user != s.UserID {
		return fail(errors.New("no pending challenge"))
	}
	creds, _ := a.Accounts.WebAuthnCredentials(s.UserID)
	for _, cr := range creds {
		if hmac.Equal(cr.ID, as.CredentialID) {
			n, err := a.RP.VerifyAssertion(pend.challenge, cr.Alg, cr.PublicKey, as.ClientDataJSON, as.AuthenticatorData, as.Signature)
			if err != nil {
				return fail(err)
			}
			if err := a.Accounts.UpdateWebAuthnCounter(s.UserID, cr.ID, n); err != nil {
				return fail(err)
			}
			nt, _, ok := a.Sessions.Upgrade(token)
			if !ok {
				return fail(errors.New("session expired"))
			}
			a.audit(audit.Entry{Actor: s.UserID, Action: "login.webauthn", Result: "ok", Net: c.net()})
			return nt, nil
		}
	}
	return fail(errors.New("unknown credential"))
}

// --- 마이페이지 ---

// Me 는 세션 사용자의 계정 정보.
func (a *App) Me(s auth.Session) (auth.AccountInfo, bool) { return a.Accounts.Get(s.UserID) }

// meAllowed 는 마이페이지 작업 가능한 세션인지(Full 또는 Enrollment).
func meAllowed(s auth.Session) bool {
	return s.Scope == auth.ScopeFull || s.Scope == auth.ScopeEnrollment
}

// AddKey 는 클라이언트에서 생성한 공개키를 등록한다.
func (a *App) AddKey(c Client, s auth.Session, pubBytes []byte, label string) (string, error) {
	if !meAllowed(s) {
		return "", ErrDenied
	}
	pub, err := hybridsig.ParsePublicKey(pubBytes)
	if err != nil {
		return "", ErrBadRequest
	}
	kid, err := a.Accounts.AddKey(s.UserID, pub, label)
	a.audit(audit.Entry{Actor: s.UserID, Action: "key.add", Target: kid, Result: result(err), Net: c.net()})
	return kid, err
}

// RevokeKey 는 키를 폐기하고 그 키로 만든 세션을 끊는다.
func (a *App) RevokeKey(c Client, s auth.Session, kid string) error {
	if !meAllowed(s) {
		return ErrDenied
	}
	err := a.Accounts.RevokeKey(s.UserID, kid)
	if err == nil {
		a.Sessions.RevokeKey(s.UserID, kid)
	}
	a.audit(audit.Entry{Actor: s.UserID, Action: "key.revoke", Target: kid, Result: result(err), Net: c.net()})
	return err
}

// ChangePassword 는 현재 비밀번호를 확인한 뒤 백업 비밀번호를 바꾸고 다른 세션을 모두 끊는다.
// 반환되는 토큰으로 현재 세션을 대체한다.
func (a *App) ChangePassword(c Client, token string, s auth.Session, current, next string) (string, error) {
	if !meAllowed(s) {
		return "", ErrDenied
	}
	if a.limited(c, s.UserID) {
		return "", ErrRateLimited
	}
	if err := a.Accounts.CheckBackupPassword(s.UserID, current); err != nil {
		a.audit(audit.Entry{Actor: s.UserID, Action: "password.change", Result: "failed", Net: c.net()})
		return "", auth.ErrAuthFailed
	}
	err := a.Accounts.ChangeBackupPassword(s.UserID, next)
	a.audit(audit.Entry{Actor: s.UserID, Action: "password.change", Result: result(err), Net: c.net()})
	if err != nil {
		return "", err
	}
	a.Sessions.RevokeUser(s.UserID)
	tok := a.Sessions.Create(s.UserID, s.KeyID, s.Scope)
	a.Sessions.Annotate(tok, c.net(), c.Agent)
	return tok, nil
}

// WebAuthnRegisterBegin 은 2차 인증 등록 옵션을 만든다. 키 파일로 로그인한 세션만 허용한다
// (백업 비밀번호만 아는 공격자가 자기 인증기를 등록하지 못하게).
func (a *App) WebAuthnRegisterBegin(token string, s auth.Session) (WAOptions, error) {
	if s.Scope != auth.ScopeFull {
		return WAOptions{}, ErrDenied
	}
	return a.waBegin(token, s.UserID, "register"), nil
}

// WebAuthnRegisterFinish 는 등록 응답을 검증해 저장한다.
func (a *App) WebAuthnRegisterFinish(c Client, token string, s auth.Session, clientDataJSON, attestationObject []byte, label string) error {
	if s.Scope != auth.ScopeFull {
		return ErrDenied
	}
	pend, ok := a.wa.take(tokenKey(token), "register")
	if !ok || pend.user != s.UserID {
		return ErrBadRequest
	}
	reg, err := a.RP.VerifyRegistration(pend.challenge, clientDataJSON, attestationObject)
	if err == nil {
		if len(label) > 64 {
			label = label[:64]
		}
		err = a.Accounts.AddWebAuthn(s.UserID, auth.Credential{ID: reg.CredentialID, Alg: reg.Alg, PublicKey: reg.PublicKey, Label: label, Created: time.Now().UTC()})
		if err == nil && reg.SignCount > 0 {
			err = a.Accounts.UpdateWebAuthnCounter(s.UserID, reg.CredentialID, reg.SignCount)
		}
	}
	a.audit(audit.Entry{Actor: s.UserID, Action: "webauthn.add", Result: result(err), Net: c.net()})
	return err
}

// RemoveWebAuthn 은 2차 인증 자격 증명을 삭제한다(키 파일 세션만).
func (a *App) RemoveWebAuthn(c Client, s auth.Session, credID []byte) error {
	if s.Scope != auth.ScopeFull {
		return ErrDenied
	}
	err := a.Accounts.RemoveWebAuthn(s.UserID, credID)
	a.audit(audit.Entry{Actor: s.UserID, Action: "webauthn.remove", Result: result(err), Net: c.net()})
	return err
}

// DeleteSelf 는 본인 계정을 삭제한다(파기권). 키 파일 세션 + 백업 비밀번호 재확인 필요.
func (a *App) DeleteSelf(c Client, s auth.Session, password string) error {
	if s.Scope != auth.ScopeFull {
		return ErrDenied
	}
	if err := a.Accounts.CheckBackupPassword(s.UserID, password); err != nil {
		return auth.ErrAuthFailed
	}
	return a.deleteAccount(c, s.UserID, s.UserID)
}

func (a *App) deleteAccount(c Client, actor, id string) error {
	err := a.Accounts.Delete(id, actor)
	if err == nil {
		a.Sessions.RevokeUser(id)
		err = errors.Join(a.Policy.RevokeAllFor(actor, acl.User(id)), a.Notify.DeleteUser(id))
	}
	a.audit(audit.Entry{Actor: actor, Action: "account.delete", Target: id, Result: result(err), Net: c.net()})
	return err
}

// --- 관리 (ACL 시스템 문서 단락 권한으로 통제) ---

// PendingAccounts 는 승인 대기 목록(신규 계정 단락 읽기 권한 필요).
func (a *App) PendingAccounts(actor string) ([]auth.AccountInfo, error) {
	if !a.can(actor, Sec(SecNewAccounts), acl.Read) {
		return nil, ErrDenied
	}
	return a.Accounts.List(auth.StatusPending), nil
}

// AllAccounts 는 사용자 목록(사용자 단락 읽기 권한 필요). 각 사용자 객체의 R 이 없으면 숨긴다.
func (a *App) AllAccounts(actor string) ([]auth.AccountInfo, error) {
	if !a.can(actor, Sec(SecUsers), acl.Read) {
		return nil, ErrDenied
	}
	var out []auth.AccountInfo
	for _, u := range a.Accounts.List(0) {
		if a.can(actor, UserObject(u.ID), acl.Read) || a.Policy.IsAdmin(actor) {
			out = append(out, u)
		}
	}
	return out, nil
}

// AdminAccount 는 계정 관리 작업(approve|reject|suspend|reinstate|delete)을 수행한다.
func (a *App) AdminAccount(c Client, actor, op, id string) error {
	sec := SecUsers
	if op == "approve" || op == "reject" {
		sec = SecNewAccounts
	}
	if !a.can(actor, Sec(sec), acl.Write) || (sec == SecUsers && !a.can(actor, UserObject(id), acl.Write)) {
		a.audit(audit.Entry{Actor: actor, Action: "account." + op, Target: id, Result: "denied", Net: c.net()})
		return ErrDenied
	}
	if id == actor && op != "approve" {
		return ErrBadRequest // 자기 자신 정지·삭제는 마이페이지에서
	}
	var err error
	switch op {
	case "approve":
		if err = a.Accounts.Approve(id, actor); err == nil {
			a.notify(id, "account.approved", "", "가입이 승인되었습니다. 마이페이지에서 키 파일을 만드세요.")
		}
	case "reject":
		err = a.Accounts.Reject(id, actor)
	case "suspend":
		if err = a.Accounts.Suspend(id, actor); err == nil {
			a.Sessions.RevokeUser(id)
		}
	case "reinstate":
		err = a.Accounts.Reinstate(id, actor)
	case "delete":
		return a.deleteAccount(c, actor, id)
	default:
		return ErrBadRequest
	}
	a.audit(audit.Entry{Actor: actor, Action: "account." + op, Target: id, Result: result(err), Net: c.net()})
	return err
}

// Grant 는 권한을 설정한다(권한 부여 단락 쓰기 + 자기 권한 범위 내).
func (a *App) Grant(c Client, actor string, who acl.Principal, obj acl.Object, perm acl.Perm) error {
	if !a.can(actor, Sec(SecGrants), acl.Write) {
		return ErrDenied
	}
	if obj.Doc == BoardCreateObject.Doc && (obj.Section != "" || who.Kind != acl.UserPrincipal || who.ID == acl.Wildcard) {
		return ErrBoardGrant // 게시판 생성 권한은 사용자에게 하나씩만 준다
	}
	err := a.Policy.Grant(actor, who, obj, perm)
	a.audit(audit.Entry{Actor: actor, Action: "acl.set", Target: who.ID + "→" + obj.Doc + "#" + obj.Section, Detail: perm.String(), Result: result(err), Net: c.net()})
	return err
}

// Grants 는 권한 목록(권한 부여 단락 읽기 필요).
func (a *App) Grants(actor string) ([]acl.GrantEntry, error) {
	if !a.can(actor, Sec(SecGrants), acl.Read) {
		return nil, ErrDenied
	}
	return a.Policy.AllGrants(), nil
}

// AuditQuery 는 감사 기록 조회(감사 단락 읽기 필요). 조회 행위 자체도 기록한다.
func (a *App) AuditQuery(c Client, actor string, months, limit int, filter func(audit.Entry) bool) ([]audit.Entry, error) {
	if !a.can(actor, Sec(SecAudit), acl.Read) {
		return nil, ErrDenied
	}
	a.audit(audit.Entry{Actor: actor, Action: "audit.read", Result: "ok", Net: c.net()})
	return a.Audit.Query(months, limit, filter)
}

// --- 계정 복구(두 관리자 규칙)와 초대 코드 ---

// RequestRecovery 는 사용자 계정의 복구를 요청한다(사용자 단락 W + 대상 사용자 W). 다른 관리자가 승인해야 한다.
func (a *App) RequestRecovery(c Client, actor, id string) error {
	err := a.recoveryAllowed(actor, id)
	if err == nil {
		err = a.Accounts.RequestRecovery(id, actor)
	}
	a.audit(audit.Entry{Actor: actor, Action: "account.recovery.request", Target: id, Result: result(err), Net: c.net()})
	return err
}

// ApproveRecovery 는 다른 관리자의 복구 요청을 승인하고 일회용 코드를 반환한다. 코드는 화면에 한 번만 보인다.
func (a *App) ApproveRecovery(c Client, actor, id string) (string, error) {
	err := a.recoveryAllowed(actor, id)
	var code string
	if err == nil {
		code, err = a.Accounts.IssueRecovery(id, actor)
	}
	a.audit(audit.Entry{Actor: actor, Action: "account.recovery.issue", Target: id, Result: result(err), Net: c.net()})
	return code, err
}

// CancelRecovery 는 복구 요청이나 쓰지 않은 코드를 취소한다.
func (a *App) CancelRecovery(c Client, actor, id string) error {
	err := a.recoveryAllowed(actor, id)
	if err == nil {
		err = a.Accounts.CancelRecovery(id, actor)
	}
	a.audit(audit.Entry{Actor: actor, Action: "account.recovery.cancel", Target: id, Result: result(err), Net: c.net()})
	return err
}

func (a *App) recoveryAllowed(actor, id string) error {
	if !a.can(actor, Sec(SecUsers), acl.Write) || !a.can(actor, UserObject(id), acl.Write) {
		return ErrDenied
	}
	return nil
}

// RecoverWithCode 는 복구 코드로 새 백업 비밀번호를 정한다. 기존 키 파일·보안 키·세션은 모두 폐기되고,
// 마이페이지 전용 세션으로 들어가 새 키 파일을 만든다.
func (a *App) RecoverWithCode(c Client, id, code, newPW string) (Login, error) {
	if a.limited(c, id) {
		a.audit(audit.Entry{Actor: id, Action: "account.recovery.use", Result: "rate-limited", Net: c.net()})
		return Login{}, ErrRateLimited
	}
	err := a.Accounts.UseRecovery(id, code, newPW)
	a.audit(audit.Entry{Actor: id, Action: "account.recovery.use", Result: result(err), Net: c.net()})
	if err != nil {
		return Login{}, err
	}
	a.Sessions.RevokeUser(id)
	a.notify(id, "account.recovered", "", "계정이 복구 코드로 복구되었습니다. 기존 키 파일과 보안 키는 모두 폐기되었습니다.")
	tok := a.Sessions.Create(id, "", auth.ScopeEnrollment)
	a.Sessions.Annotate(tok, c.net(), c.Agent)
	return Login{Token: tok}, nil
}

// IssueInvite 는 가입 초대 코드를 발급한다(신규 계정 단락 W).
func (a *App) IssueInvite(c Client, actor string) (string, error) {
	if !a.can(actor, Sec(SecNewAccounts), acl.Write) {
		return "", ErrDenied
	}
	code, err := a.Accounts.IssueInvite(actor)
	a.audit(audit.Entry{Actor: actor, Action: "account.invite", Result: result(err), Net: c.net()})
	return code, err
}

// AddAccountOffline 은 운영자가 서버를 멈춘 상태에서(manactl add-account) 활성 계정을 바로 만든다.
// 첫 관리자처럼 승인해 줄 사람이 아직 없을 때 쓴다. 공개키는 운영자가 manactl keygen 으로 만든 것이다.
// 권한은 주지 않는다 — 관리자로 쓰려면 서버를 -admin 아이디 로 띄운다.
func (a *App) AddAccountOffline(id, backupPassword string, pub *hybridsig.PublicKey, label string) (string, error) {
	if err := a.Accounts.RegisterTrusted(id, backupPassword); err != nil {
		return "", err
	}
	if err := a.Accounts.Approve(id, "system:manactl"); err != nil {
		return "", err
	}
	kid, err := a.Accounts.AddKey(id, pub, label)
	a.audit(audit.Entry{Actor: "system:manactl", Action: "account.offline-add", Target: id, Result: result(err)})
	return kid, err
}
