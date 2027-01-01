package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"strings"

	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/store"
)

// 계정 복구
//
// 키 파일을 모두 잃고 백업 비밀번호도 잊은 사용자를 위한 경로다. 관리자가 남의 계정을 가로채는 통로가 되지
// 않도록 다음을 강제한다.
//   - 두 사람 규칙: 관리자 A 가 요청하고, 다른 관리자 B 가 승인해야 코드가 발급된다(SingleAdminRecovery 예외).
//   - 자기 자신의 계정은 요청·승인할 수 없다.
//   - 코드는 일회용, 24시간 유효, 서버에는 해시만 남는다. 코드는 승인한 관리자 화면에 한 번만 보인다.
//   - 복구하면 기존 키 파일·보안 키가 모두 폐기된다. 관리자가 몰래 복구해 들어가도 본인은 다음 로그인 때
//     키가 사라진 것을 알게 된다(조용한 병행 접근 불가). 모든 단계는 이벤트와 감사 로그에 남는다.

var codeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newCode 는 160비트 무작위 코드를 XXXX-XXXX-… 형태로 만든다.
func newCode() string {
	b := make([]byte, 20)
	rand.Read(b)
	s := codeEncoding.EncodeToString(b) // 32자
	var parts []string
	for i := 0; i < len(s); i += 4 {
		parts = append(parts, s[i:i+4])
	}
	return strings.Join(parts, "-")
}

// codeHash 는 입력 코드를 정규화(대소문자·하이픈·공백 무시)해 해시한다.
func codeHash(code string) string {
	c := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	sum := sha256.Sum256([]byte("manaboard/code/v1\x00" + c))
	return hex.EncodeToString(sum[:])
}

// RequestRecovery 는 복구 요청을 남긴다(다른 관리자의 승인 대기).
func (r *Registry) RequestRecovery(id, by string) error {
	if id == by {
		return ErrSameAdmin
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	if a.Status != StatusActive || a.shredded {
		return ErrBadState
	}
	return r.commitLocked(event.RecoveryRequested, evRecoveryReq{ID: id, By: by, At: r.now().UTC()})
}

// CancelRecovery 는 대기 중인 요청이나 발급됐지만 쓰지 않은 코드를 취소한다.
func (r *Registry) CancelRecovery(id, by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	if a.secret != nil && a.secret.Recovery != nil {
		return r.updateSecretByLocked(a, event.RecoveryUsed, by, func(s *secrets) { s.Recovery = nil })
	}
	if a.recReq == nil {
		return ErrNoRequest
	}
	return r.commitLocked(event.RecoveryCancelled, evID{ID: id, By: by})
}

// IssueRecovery 는 대기 중인 요청을 승인하고 일회용 복구 코드를 반환한다(호출자는 화면에 한 번만 보여 준다).
func (r *Registry) IssueRecovery(id, by string) (string, error) {
	if id == by {
		return "", ErrSameAdmin
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return "", ErrNotFound
	}
	if a.Status != StatusActive || a.shredded {
		return "", ErrBadState
	}
	if a.recReq == nil {
		return "", ErrNoRequest
	}
	if a.recReq.By == by && !r.SingleAdminRecovery {
		return "", ErrSameAdmin
	}
	code := newCode()
	g := &recoveryGrant{Hash: codeHash(code), Expires: r.now().Add(RecoveryTTL).UTC(), Requested: a.recReq.By, ApprovedBy: by}
	if err := r.updateSecretByLocked(a, event.RecoveryIssued, by, func(s *secrets) { s.Recovery = g }); err != nil {
		return "", err
	}
	return code, nil
}

// UseRecovery 는 복구 코드로 새 백업 비밀번호를 정하고, 기존 키 파일·보안 키를 모두 폐기한다.
// 실패 사유는 항상 ErrAuthFailed(정책 위반 제외). 호출자는 이후 모든 세션을 폐기해야 한다.
func (r *Registry) UseRecovery(id, code, newPW string) error {
	h := codeHash(code)
	r.mu.RLock()
	a, ok := r.accounts[id]
	valid := ok && a.Status == StatusActive && a.secret != nil && a.secret.Recovery != nil &&
		subtle.ConstantTimeCompare([]byte(a.secret.Recovery.Hash), []byte(h)) == 1 &&
		r.now().Before(a.secret.Recovery.Expires)
	r.mu.RUnlock()
	if !valid {
		return ErrAuthFailed
	}
	if err := passhash.CheckPolicyFor(id, newPW); err != nil {
		return err
	}
	ph, err := r.hasher.Hash(newPW)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok = r.accounts[id]
	// 잠금을 놓은 사이 다른 요청이 같은 코드를 썼을 수 있으므로 다시 확인한다(일회용 보장).
	if !ok || a.secret == nil || a.secret.Recovery == nil || a.secret.Recovery.Hash != h {
		return ErrAuthFailed
	}
	return r.updateSecretByLocked(a, event.RecoveryUsed, id, func(s *secrets) {
		s.BackupHash, s.Keys, s.WebAuthn, s.Recovery = ph, nil, nil, nil
	})
}

func (r *Registry) updateSecretByLocked(a *Account, kind store.Kind, by string, mutate func(s *secrets)) error {
	if a.shredded {
		return ErrShredded
	}
	next := *a.secret
	next.Keys = append([]keyRecord(nil), a.secret.Keys...)
	next.WebAuthn = append([]Credential(nil), a.secret.WebAuthn...)
	mutate(&next)
	sealed, err := r.seal(a.dek, &next)
	if err != nil {
		return err
	}
	return r.commitLocked(kind, evSecretBy{ID: a.ID, Secret: sealed, By: by})
}

// IssueInvite 는 일회용 가입 초대 코드를 만든다(7일 유효).
func (r *Registry) IssueInvite(by string) (string, error) {
	code := newCode()
	r.mu.Lock()
	defer r.mu.Unlock()
	// 만료된 코드는 발급할 때 함께 정리한다.
	now := r.now()
	for h, inv := range r.invites {
		if !now.Before(inv.Expires) {
			if err := r.commitLocked(event.InviteConsumed, evInvite{Hash: h}); err != nil {
				return "", err
			}
		}
	}
	if err := r.commitLocked(event.InviteIssued, evInvite{Hash: codeHash(code), By: by, Expires: now.Add(InviteTTL).UTC()}); err != nil {
		return "", err
	}
	return code, nil
}

// OpenInvites 는 아직 쓰지 않은 유효한 초대 코드 수.
func (r *Registry) OpenInvites() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, inv := range r.invites {
		if r.now().Before(inv.Expires) {
			n++
		}
	}
	return n
}
