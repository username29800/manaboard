// Package auth 는 계정, 키 파일 챌린지-응답 인증, WebAuthn 2차 인증, 세션을 담당한다.
//
// 가입/로그인 흐름:
//  1. 가입 신청: 사용자 ID + 백업 비밀번호 → StatusPending.
//  2. 관리자 승인/거절: ACL 시스템 문서(type 5)의 "신규 계정" 단락에서 → StatusActive / 삭제.
//  3. 백업 비밀번호 로그인 → ScopeEnrollment 세션(마이페이지 키 관리만 가능).
//  4. 클라이언트가 키 파일 생성(개인키는 클라이언트에만), 공개키만 서버에 등록(최대 4개).
//  5. 키 파일 로그인: 챌린지에 하이브리드 서명 → (WebAuthn 등록 시 2차 인증) → ScopeFull 세션.
//
// 영속화와 파기:
//   - 계정 변경은 event 패키지의 이벤트로 기록된 뒤 메모리에 반영된다.
//   - 민감 정보(백업 비밀번호 해시, 공개키, WebAuthn 자격 증명)는 계정별 데이터 키(keystore)로
//     봉인한 "비밀 상태 전체"를 매 이벤트에 담는다. 계정 삭제 시 데이터 키를 파기하면 로그·백업·
//     스냅샷에 남은 이전 기록까지 모두 복호화 불가능해진다(암호학적 파기).
//   - 로그인 ID 자체는 다른 문서의 작성자 표기 등에 쓰이는 가명으로 평문(암호화된 로그 내부)에 남는다.
//   - 세션과 챌린지는 의도적으로 영속화하지 않는다(재시작 = 전원 로그아웃).
package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/keystore"
	"manaboard/internal/store"
)

// MaxKeysPerAccount 는 계정당 유지 가능한 키 파일 수.
const MaxKeysPerAccount = 4

// MaxWebAuthnPerAccount 는 계정당 WebAuthn 자격 증명 수.
const MaxWebAuthnPerAccount = 8

type Status uint8

const (
	StatusPending Status = iota + 1
	StatusActive
	StatusSuspended
)

func (s Status) String() string {
	switch s {
	case StatusPending:
		return "pending"
	case StatusActive:
		return "active"
	case StatusSuspended:
		return "suspended"
	}
	return "unknown"
}

var (
	ErrUserIDInvalid  = errors.New("auth: invalid user id")
	ErrExists         = errors.New("auth: account exists")
	ErrNotFound       = errors.New("auth: account not found")
	ErrNotActive      = errors.New("auth: account not active")
	ErrBadState       = errors.New("auth: operation not allowed in current account state")
	ErrTooManyKeys    = errors.New("auth: key limit reached")
	ErrKeyNotFound    = errors.New("auth: key not found")
	ErrShredded       = errors.New("auth: account data destroyed")
	ErrTooManyPending = errors.New("auth: too many pending signups")
	ErrInvite         = errors.New("auth: invalid or expired invite code")
	ErrSameAdmin      = errors.New("auth: a second administrator must approve")
	ErrNoRequest      = errors.New("auth: no pending recovery request")
	// ErrAuthFailed 는 외부로 노출되는 유일한 인증 실패 오류(계정 존재 여부 비노출).
	ErrAuthFailed = errors.New("auth: authentication failed")
)

// 유니코드 정규화(NFKC)는 표준 라이브러리에 없으므로 ID 는 ASCII 로 제한해 혼동 문자 공격을 원천 차단.
var userIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)

// 예약된 ID (시스템 계정·경로와 혼동 방지).
var reservedIDs = map[string]bool{"admin-system": true, "system": true, "root-system": true, "anonymous": true, "nobody": true}

// ValidUserID 는 사용자 ID 형식을 검사한다.
func ValidUserID(id string) bool { return userIDPattern.MatchString(id) && !reservedIDs[id] }

// RegisteredKey 는 서버에 등록된 키 파일의 공개키.
type RegisteredKey struct {
	KeyID   string
	Public  *hybridsig.PublicKey
	Label   string
	Created time.Time
}

// Credential 은 WebAuthn 자격 증명(공개키).
type Credential struct {
	ID        []byte    `json:"id"`
	Alg       int       `json:"alg"` // COSE 알고리즘: -7(ES256), -8(EdDSA)
	PublicKey []byte    `json:"pub"` // ES256: 비압축 P-256 점(65B), EdDSA: 32B
	Label     string    `json:"label"`
	Created   time.Time `json:"at"`
}

// secrets 는 계정의 민감 상태. 통째로 봉인되어 이벤트에 실린다.
type secrets struct {
	BackupHash string         `json:"hash"`
	Keys       []keyRecord    `json:"keys"`
	WebAuthn   []Credential   `json:"webauthn"`
	Recovery   *recoveryGrant `json:"recovery,omitempty"`
}

// recoveryGrant 는 관리자가 발급한 일회용 복구 코드(해시만 보관).
type recoveryGrant struct {
	Hash       string    `json:"hash"` // SHA-256(코드) — 코드는 160비트 무작위라 느린 해시가 필요 없다
	Expires    time.Time `json:"exp"`
	Requested  string    `json:"req"` // 요청한 관리자
	ApprovedBy string    `json:"by"`  // 발급(승인)한 관리자
}

// RecoveryRequest 는 승인 대기 중인 복구 요청.
type RecoveryRequest struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// RecoveryTTL 은 복구 코드 유효 시간.
const RecoveryTTL = 24 * time.Hour

// InviteTTL 은 초대 코드 유효 시간.
const InviteTTL = 7 * 24 * time.Hour

type invite struct {
	By      string    `json:"by"`
	Expires time.Time `json:"exp"`
}

type keyRecord struct {
	KeyID   string    `json:"kid"`
	Public  []byte    `json:"pub"`
	Label   string    `json:"label"`
	Created time.Time `json:"at"`
}

// Account 는 사용자 계정의 메모리 상태.
type Account struct {
	ID       string
	Status   Status
	Created  time.Time
	dek      string // 데이터 키 ID
	sealed   []byte // 최신 봉인 비밀 상태(스냅샷용)
	secret   *secrets
	keys     []RegisteredKey
	counters map[string]uint32 // WebAuthn 서명 카운터 (자격 증명 ID base64 → 값)
	shredded bool
	recReq   *RecoveryRequest
}

// AccountInfo 는 관리 화면용 읽기 전용 요약.
type AccountInfo struct {
	ID              string
	Status          Status
	Created         time.Time
	Keys            []RegisteredKey
	WebAuthn        []Credential
	RecoveryRequest *RecoveryRequest // 승인 대기 중인 복구 요청
	RecoveryIssued  time.Time        // 발급된(아직 쓰지 않은) 복구 코드의 만료 시각
}

// 이벤트 페이로드 (JSON). 필드를 바꿀 때는 새 이벤트 종류를 만든다.
type (
	evRegistered struct {
		ID      string    `json:"id"`
		DEK     string    `json:"dek"`
		Secret  []byte    `json:"secret"`
		Created time.Time `json:"at"`
	}
	evID struct {
		ID string `json:"id"`
		By string `json:"by,omitempty"` // 감사용(관리 작업 수행자)
	}
	evSecret struct {
		ID     string `json:"id"`
		Secret []byte `json:"secret"`
	}
	evSecretBy struct {
		ID     string `json:"id"`
		Secret []byte `json:"secret"`
		By     string `json:"by,omitempty"`
	}
	evRecoveryReq struct {
		ID string    `json:"id"`
		By string    `json:"by"`
		At time.Time `json:"at"`
	}
	evInvite struct {
		Hash    string    `json:"hash"`
		By      string    `json:"by,omitempty"`
		Expires time.Time `json:"exp,omitempty"`
	}
	evCounter struct {
		ID    string `json:"id"`
		Cred  string `json:"cred"`
		Count uint32 `json:"n"`
	}
)

// Registry 는 계정 상태의 메모리 인덱스. event.Component 를 구현한다.
type Registry struct {
	mu       sync.RWMutex
	accounts map[string]*Account
	gens     map[string]int // ID 별 삭제 횟수 → 재가입 시 새 데이터 키 ID
	hasher   *passhash.Hasher
	keys     *keystore.Store   // nil 이면 봉인하지 않음(테스트 전용)
	sink     event.Sink        // nil 이면 메모리 전용(테스트)
	invites  map[string]invite // SHA-256(초대 코드) → 발급 정보
	// MaxPending 은 승인 대기 계정 수 상한(0 = 제한 없음). 가입 신청 폭주로 관리자 화면을 덮는 것을 막는다.
	MaxPending int
	// RequireInvite 가 참이면 가입에 유효한 초대 코드가 필요하다.
	RequireInvite bool
	// SingleAdminRecovery 가 참이면 복구 요청자와 승인자가 같아도 된다(관리자가 한 명뿐인 소규모 설치용).
	SingleAdminRecovery bool
	now                 func() time.Time
	// dummyHash 는 존재하지 않는 계정에 대해서도 같은 비용의 검증을 수행하기 위한 값(타이밍 기반 계정 열거 방지).
	dummyHash string
}

// NewRegistry 는 빈 레지스트리를 만든다. 저장소 재생이 끝난 뒤 AttachSink 로 연결한다.
// keys 가 nil 이면 민감 정보를 데이터 키로 봉인하지 않는다(테스트 전용).
func NewRegistry(h *passhash.Hasher, keys *keystore.Store) (*Registry, error) {
	d, err := h.Hash("dummy-passphrase-for-timing-equalization")
	if err != nil {
		return nil, err
	}
	return &Registry{accounts: map[string]*Account{}, gens: map[string]int{}, invites: map[string]invite{}, hasher: h, keys: keys, dummyHash: d, now: time.Now}, nil
}

// AttachSink 는 이후의 모든 변경을 s 에 기록하도록 한다. 재생 완료 후 한 번 호출한다.
func (r *Registry) AttachSink(s event.Sink) {
	r.mu.Lock()
	r.sink = s
	r.mu.Unlock()
}

// commitLocked 는 이벤트를 기록(fsync)한 뒤 메모리에 반영한다. r.mu 를 쥔 상태에서 호출.
// 불변식: 호출자는 같은 잠금 안에서 applyLocked 의 모든 실패 조건을 미리 검사한다.
func (r *Registry) commitLocked(kind store.Kind, ev any) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	apply := func() error { return r.applyLocked(kind, payload) }
	if r.sink == nil {
		return apply()
	}
	return r.sink.Commit(kind, payload, apply)
}

func (r *Registry) seal(dek string, s *secrets) ([]byte, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if r.keys == nil {
		return b, nil
	}
	defer clear(b)
	k, err := r.keys.Get(dek)
	if err != nil {
		return nil, err
	}
	return k.Seal("account/secrets", []byte(dek), b)
}

func (r *Registry) open(dek string, sealed []byte) (*secrets, error) {
	b := sealed
	if r.keys != nil {
		k, err := r.keys.Get(dek)
		if err != nil {
			return nil, ErrShredded
		}
		if b, err = k.Open("account/secrets", []byte(dek), sealed); err != nil {
			return nil, fmt.Errorf("auth: secrets authentication failed: %w", err)
		}
		defer clear(b)
	}
	var s secrets
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// setSecret 은 봉인된 비밀 상태를 계정에 반영한다. 데이터 키가 파기됐으면 파기 상태로 둔다.
func (r *Registry) setSecret(a *Account, sealed []byte) error {
	s, err := r.open(a.dek, sealed)
	if errors.Is(err, ErrShredded) {
		a.secret, a.keys, a.sealed, a.shredded = &secrets{}, nil, nil, true
		return nil
	}
	if err != nil {
		return err
	}
	keys := make([]RegisteredKey, 0, len(s.Keys))
	for _, k := range s.Keys {
		pub, err := hybridsig.ParsePublicKey(k.Public)
		if err != nil {
			return err
		}
		if keyfile.KeyID(pub) != k.KeyID {
			return errors.New("auth: key id does not match public key")
		}
		keys = append(keys, RegisteredKey{KeyID: k.KeyID, Public: pub, Label: k.Label, Created: k.Created})
	}
	a.secret, a.keys, a.sealed = s, keys, sealed
	return nil
}

// ApplyEvent 는 event.Applier 구현(기동 시 재생용).
func (r *Registry) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	if kind>>8 != 0x01 {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return true, r.applyLocked(kind, payload)
}

func (r *Registry) applyLocked(kind store.Kind, payload []byte) error {
	dec := func(v any) error {
		if err := json.Unmarshal(payload, v); err != nil {
			return fmt.Errorf("auth: bad event payload: %w", err)
		}
		return nil
	}
	if kind == event.AccountRegistered {
		var e evRegistered
		if err := dec(&e); err != nil {
			return err
		}
		if !ValidUserID(e.ID) {
			return ErrUserIDInvalid
		}
		if _, ok := r.accounts[e.ID]; ok {
			return ErrExists
		}
		a := &Account{ID: e.ID, Status: StatusPending, Created: e.Created, dek: e.DEK, counters: map[string]uint32{}}
		if err := r.setSecret(a, e.Secret); err != nil {
			return err
		}
		r.accounts[e.ID] = a
		return nil
	}
	switch kind {
	case event.InviteIssued:
		var e evInvite
		if err := dec(&e); err != nil {
			return err
		}
		r.invites[e.Hash] = invite{By: e.By, Expires: e.Expires}
		return nil
	case event.InviteConsumed:
		var e evInvite
		if err := dec(&e); err != nil {
			return err
		}
		delete(r.invites, e.Hash)
		return nil
	}
	var head evID
	if err := dec(&head); err != nil {
		return err
	}
	a, ok := r.accounts[head.ID]
	if !ok {
		return ErrNotFound
	}
	switch kind {
	case event.AccountApproved, event.AccountReinstated:
		a.Status = StatusActive
	case event.AccountSuspended:
		a.Status = StatusSuspended
	case event.AccountRejected, event.AccountDeleted:
		delete(r.accounts, a.ID)
		r.gens[a.ID]++
	case event.BackupPasswordChanged, event.KeyAdded, event.KeyRevoked, event.WebAuthnAdded, event.WebAuthnRemoved:
		var e evSecret
		if err := dec(&e); err != nil {
			return err
		}
		return r.setSecret(a, e.Secret)
	case event.RecoveryIssued, event.RecoveryUsed:
		var e evSecretBy
		if err := dec(&e); err != nil {
			return err
		}
		a.recReq = nil
		return r.setSecret(a, e.Secret)
	case event.RecoveryRequested:
		var e evRecoveryReq
		if err := dec(&e); err != nil {
			return err
		}
		a.recReq = &RecoveryRequest{By: e.By, At: e.At}
	case event.RecoveryCancelled:
		a.recReq = nil
	case event.WebAuthnCounter:
		var e evCounter
		if err := dec(&e); err != nil {
			return err
		}
		a.counters[e.Cred] = e.Count
	default:
		return fmt.Errorf("auth: unknown event kind %#04x", uint16(kind))
	}
	return nil
}

// updateSecretLocked 는 비밀 상태를 바꿔 봉인하고 kind 이벤트로 기록한다.
func (r *Registry) updateSecretLocked(a *Account, kind store.Kind, mutate func(s *secrets)) error {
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
	return r.commitLocked(kind, evSecret{ID: a.ID, Secret: sealed})
}

// Exists 는 계정 존재 여부(관리 작업용. 로그인 경로에서 쓰지 말 것 — 열거 방지).
func (r *Registry) Exists(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.accounts[id]
	return ok
}

// Get 은 계정 요약을 반환한다.
func (r *Registry) Get(id string) (AccountInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.accounts[id]
	if !ok {
		return AccountInfo{}, false
	}
	return a.info(), true
}

func (a *Account) info() AccountInfo {
	info := AccountInfo{ID: a.ID, Status: a.Status, Created: a.Created, Keys: append([]RegisteredKey(nil), a.keys...)}
	if a.secret != nil {
		info.WebAuthn = append([]Credential(nil), a.secret.WebAuthn...)
		if a.secret.Recovery != nil {
			info.RecoveryIssued = a.secret.Recovery.Expires
		}
	}
	if a.recReq != nil {
		r := *a.recReq
		info.RecoveryRequest = &r
	}
	return info
}

// List 는 상태가 st 인 계정(0 이면 전체)을 ID 순으로 반환한다.
func (r *Registry) List(st Status) []AccountInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []AccountInfo
	for _, a := range r.accounts {
		if st == 0 || a.Status == st {
			out = append(out, a.info())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Register 는 가입 신청을 만든다(승인 대기). inviteCode 는 RequireInvite 일 때만 필요하다.
func (r *Registry) Register(id, backupPassword, inviteCode string) error {
	return r.register(id, backupPassword, inviteCode, false)
}

// RegisterTrusted 는 운영자 도구(개발용 부트스트랩 등)가 초대·대기 상한 없이 가입 신청을 만든다.
func (r *Registry) RegisterTrusted(id, backupPassword string) error {
	return r.register(id, backupPassword, "", true)
}

func (r *Registry) register(id, backupPassword, inviteCode string, trusted bool) error {
	if !ValidUserID(id) {
		return ErrUserIDInvalid
	}
	if err := passhash.CheckPolicyFor(id, backupPassword); err != nil {
		return err
	}
	h, err := r.hasher.Hash(backupPassword) // 느린 연산은 잠금 밖에서
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.accounts[id]; ok {
		return ErrExists
	}
	var inviteHash string
	if r.RequireInvite && !trusted {
		inviteHash = codeHash(inviteCode)
		inv, ok := r.invites[inviteHash]
		if !ok || !r.now().Before(inv.Expires) {
			return ErrInvite
		}
	}
	if r.MaxPending > 0 && !trusted {
		n := 0
		for _, a := range r.accounts {
			if a.Status == StatusPending {
				n++
			}
		}
		if n >= r.MaxPending {
			return ErrTooManyPending
		}
	}
	if inviteHash != "" {
		// 초대 코드를 먼저 소비한다. 이후 단계가 실패해도 코드는 재사용되지 않는다(안전한 쪽).
		if err := r.commitLocked(event.InviteConsumed, evInvite{Hash: inviteHash}); err != nil {
			return err
		}
	}
	dek := "account:" + id + "#" + strconv.Itoa(r.gens[id])
	if r.keys != nil {
		if _, err := r.keys.Create(dek); err != nil {
			return err
		}
	}
	sealed, err := r.seal(dek, &secrets{BackupHash: h})
	if err != nil {
		return err
	}
	return r.commitLocked(event.AccountRegistered, evRegistered{ID: id, DEK: dek, Secret: sealed, Created: time.Now().UTC()})
}

func (r *Registry) transition(id, by string, kind store.Kind, from ...Status) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	allowed := false
	for _, s := range from {
		allowed = allowed || a.Status == s
	}
	if !allowed {
		return ErrBadState
	}
	return r.commitLocked(kind, evID{ID: id, By: by})
}

// Approve 는 대기 중인 계정을 활성화한다. 호출자는 ACL 에서 승인 권한을 먼저 확인해야 한다.
func (r *Registry) Approve(id, by string) error {
	return r.transition(id, by, event.AccountApproved, StatusPending)
}

// Suspend 는 활성 계정을 정지한다. 호출자는 세션도 폐기해야 한다.
func (r *Registry) Suspend(id, by string) error {
	return r.transition(id, by, event.AccountSuspended, StatusActive)
}

// Reinstate 는 정지된 계정을 복구한다.
func (r *Registry) Reinstate(id, by string) error {
	return r.transition(id, by, event.AccountReinstated, StatusSuspended)
}

// Reject 는 가입 신청을 거절하고, 신청 시 받은 정보의 데이터 키를 파기한다.
func (r *Registry) Reject(id, by string) error {
	return r.remove(id, by, event.AccountRejected, StatusPending)
}

// Delete 는 계정을 삭제하고 데이터 키를 파기한다(되돌릴 수 없음). 호출자는 세션도 폐기해야 한다.
func (r *Registry) Delete(id, by string) error {
	return r.remove(id, by, event.AccountDeleted, StatusActive, StatusSuspended, StatusPending)
}

func (r *Registry) remove(id, by string, kind store.Kind, from ...Status) error {
	r.mu.Lock()
	a, ok := r.accounts[id]
	if !ok {
		r.mu.Unlock()
		return ErrNotFound
	}
	dek := a.dek
	r.mu.Unlock()
	if err := r.transition(id, by, kind, from...); err != nil {
		return err
	}
	if r.keys != nil {
		// 이벤트가 먼저 기록됐으므로, 여기서 실패해도 다음 기동 때 keystore.Reconcile 이 아닌
		// 운영자 조치가 필요하다(키가 살아 있음). 오류를 그대로 알린다.
		if err := r.keys.Destroy(dek); err != nil {
			return fmt.Errorf("auth: account removed but data key destruction failed: %w", err)
		}
	}
	return nil
}

// CheckBackupPassword 는 백업 비밀번호를 검증한다. 실패 사유는 항상 ErrAuthFailed.
func (r *Registry) CheckBackupPassword(id, pw string) error {
	r.mu.RLock()
	a, ok := r.accounts[id]
	hash := r.dummyHash
	if ok && a.secret != nil && a.secret.BackupHash != "" {
		hash = a.secret.BackupHash
	}
	active := ok && a.Status == StatusActive
	r.mu.RUnlock()
	needsRehash, err := r.hasher.Verify(pw, hash)
	if err != nil || !active {
		return ErrAuthFailed
	}
	if needsRehash {
		// 반복 수 상향 후 첫 로그인 때 새 설정으로 다시 해시한다. 실패해도 로그인은 막지 않는다.
		if h, err := r.hasher.Hash(pw); err == nil {
			r.mu.Lock()
			if a, ok := r.accounts[id]; ok && a.secret.BackupHash == hash {
				_ = r.updateSecretLocked(a, event.BackupPasswordChanged, func(s *secrets) { s.BackupHash = h })
			}
			r.mu.Unlock()
		}
	}
	return nil
}

// ChangeBackupPassword 는 백업 비밀번호를 바꾼다(현재 비밀번호 또는 세션 확인은 호출자 책임).
// 호출자는 이후 SessionStore.RevokeUser 로 기존 세션을 폐기해야 한다.
func (r *Registry) ChangeBackupPassword(id, newPW string) error {
	if err := passhash.CheckPolicyFor(id, newPW); err != nil {
		return err
	}
	h, err := r.hasher.Hash(newPW)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	return r.updateSecretLocked(a, event.BackupPasswordChanged, func(s *secrets) { s.BackupHash = h })
}

// AddKey 는 공개키를 등록한다.
func (r *Registry) AddKey(id string, pub *hybridsig.PublicKey, label string) (string, error) {
	if len(label) > 64 {
		label = label[:64]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return "", ErrNotFound
	}
	if a.Status != StatusActive {
		return "", ErrNotActive
	}
	if len(a.keys) >= MaxKeysPerAccount {
		return "", ErrTooManyKeys
	}
	kid := keyfile.KeyID(pub)
	for _, k := range a.keys {
		if k.KeyID == kid {
			return "", ErrExists
		}
	}
	rec := keyRecord{KeyID: kid, Public: pub.Bytes(), Label: label, Created: time.Now().UTC()}
	if err := r.updateSecretLocked(a, event.KeyAdded, func(s *secrets) { s.Keys = append(s.Keys, rec) }); err != nil {
		return "", err
	}
	return kid, nil
}

// RevokeKey 는 등록된 키를 폐기한다. 해당 키로 만든 세션의 폐기는 SessionStore.RevokeKey 로.
func (r *Registry) RevokeKey(id, kid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	idx := -1
	for i, k := range a.secret.Keys {
		if k.KeyID == kid {
			idx = i
		}
	}
	if idx < 0 {
		return ErrKeyNotFound
	}
	return r.updateSecretLocked(a, event.KeyRevoked, func(s *secrets) { s.Keys = append(s.Keys[:idx], s.Keys[idx+1:]...) })
}

// AddWebAuthn 은 WebAuthn 자격 증명을 등록한다.
func (r *Registry) AddWebAuthn(id string, c Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	if a.Status != StatusActive {
		return ErrNotActive
	}
	if len(a.secret.WebAuthn) >= MaxWebAuthnPerAccount {
		return ErrTooManyKeys
	}
	for _, x := range a.secret.WebAuthn {
		if string(x.ID) == string(c.ID) {
			return ErrExists
		}
	}
	return r.updateSecretLocked(a, event.WebAuthnAdded, func(s *secrets) { s.WebAuthn = append(s.WebAuthn, c) })
}

// RemoveWebAuthn 은 자격 증명을 삭제한다.
func (r *Registry) RemoveWebAuthn(id string, credID []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	idx := -1
	for i, x := range a.secret.WebAuthn {
		if string(x.ID) == string(credID) {
			idx = i
		}
	}
	if idx < 0 {
		return ErrKeyNotFound
	}
	return r.updateSecretLocked(a, event.WebAuthnRemoved, func(s *secrets) { s.WebAuthn = append(s.WebAuthn[:idx], s.WebAuthn[idx+1:]...) })
}

// WebAuthnCredentials 는 활성 계정의 자격 증명과 현재 서명 카운터를 반환한다.
func (r *Registry) WebAuthnCredentials(id string) ([]Credential, map[string]uint32) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.accounts[id]
	if !ok || a.Status != StatusActive || a.secret == nil {
		return nil, nil
	}
	cs := make(map[string]uint32, len(a.counters))
	for k, v := range a.counters {
		cs[k] = v
	}
	return append([]Credential(nil), a.secret.WebAuthn...), cs
}

// UpdateWebAuthnCounter 는 서명 카운터를 기록한다(복제된 인증기 검출용). n 이 증가하지 않으면 오류.
func (r *Registry) UpdateWebAuthnCounter(id string, credID []byte, n uint32) error {
	key := base64.RawURLEncoding.EncodeToString(credID)
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	prev := a.counters[key]
	if n == 0 && prev == 0 {
		return nil // 카운터를 지원하지 않는 인증기
	}
	if n <= prev {
		return errors.New("auth: webauthn signature counter did not increase (cloned authenticator?)")
	}
	return r.commitLocked(event.WebAuthnCounter, evCounter{ID: id, Cred: key, Count: n})
}

// lookupKey 는 활성 계정의 공개키를 찾는다.
func (r *Registry) lookupKey(id, kid string) (*hybridsig.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.accounts[id]
	if !ok || a.Status != StatusActive {
		return nil, false
	}
	for _, k := range a.keys {
		if k.KeyID == kid {
			return k.Public, true
		}
	}
	return nil, false
}

// --- 스냅샷 (event.Component) ---

type snapAccount struct {
	ID       string            `json:"id"`
	Status   Status            `json:"status"`
	Created  time.Time         `json:"at"`
	DEK      string            `json:"dek"`
	Secret   []byte            `json:"secret"` // 봉인된 상태 그대로 → 스냅샷도 파기 대상
	Counters map[string]uint32 `json:"counters,omitempty"`
	RecReq   *RecoveryRequest  `json:"recovery_request,omitempty"`
}

type snapRegistry struct {
	Accounts []snapAccount     `json:"accounts"`
	Gens     map[string]int    `json:"gens,omitempty"`
	Invites  map[string]invite `json:"invites,omitempty"`
}

func (r *Registry) SnapshotName() string { return "auth" }
func (r *Registry) SnapshotLock()        { r.mu.Lock() }
func (r *Registry) SnapshotUnlock()      { r.mu.Unlock() }

func (r *Registry) Snapshot() ([]byte, error) {
	sn := snapRegistry{Gens: r.gens, Invites: r.invites}
	for _, a := range r.accounts {
		sn.Accounts = append(sn.Accounts, snapAccount{ID: a.ID, Status: a.Status, Created: a.Created, DEK: a.dek, Secret: a.sealed, Counters: a.counters, RecReq: a.recReq})
	}
	sort.Slice(sn.Accounts, func(i, j int) bool { return sn.Accounts[i].ID < sn.Accounts[j].ID })
	return json.Marshal(sn)
}

func (r *Registry) Restore(b []byte) error {
	var sn snapRegistry
	if err := json.Unmarshal(b, &sn); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, g := range sn.Gens {
		r.gens[id] = g
	}
	for h, inv := range sn.Invites {
		r.invites[h] = inv
	}
	for _, s := range sn.Accounts {
		a := &Account{ID: s.ID, Status: s.Status, Created: s.Created, dek: s.DEK, counters: s.Counters, recReq: s.RecReq}
		if a.counters == nil {
			a.counters = map[string]uint32{}
		}
		if s.Secret == nil {
			a.secret, a.shredded = &secrets{}, true
		} else if err := r.setSecret(a, s.Secret); err != nil {
			return err
		}
		r.accounts[a.ID] = a
	}
	return nil
}
