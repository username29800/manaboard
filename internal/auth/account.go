// Package auth 는 계정, 키 파일 챌린지-응답 인증, 세션을 담당한다.
//
// 가입/로그인 흐름:
//  1. 가입 신청: 사용자 ID + 백업 비밀번호 → StatusPending.
//  2. 관리자 승인: ACL 시스템 문서(type 5)의 "신규 계정" 단락에서 승인 → StatusActive.
//  3. 백업 비밀번호 로그인 → ScopeEnrollment 세션(마이페이지 키 관리만 가능).
//  4. 클라이언트가 키 파일 생성(개인키는 클라이언트에만), 공개키만 서버에 등록(최대 4개).
//  5. 키 파일 로그인: 챌린지에 하이브리드 서명 → ScopeFull 세션. 모든 서비스는 이 세션 필요.
//
// 영속화: 계정 변경은 모두 event 패키지의 이벤트로 저장소에 기록된 뒤 메모리에 반영된다.
// 세션과 챌린지는 의도적으로 영속화하지 않는다(재시작 = 전원 로그아웃).
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/store"
)

// MaxKeysPerAccount 는 계정당 유지 가능한 키 파일 수.
const MaxKeysPerAccount = 4

type Status uint8

const (
	StatusPending Status = iota + 1
	StatusActive
	StatusSuspended
)

var (
	ErrUserIDInvalid = errors.New("auth: invalid user id")
	ErrExists        = errors.New("auth: account exists")
	ErrNotFound      = errors.New("auth: account not found")
	ErrNotActive     = errors.New("auth: account not active")
	ErrTooManyKeys   = errors.New("auth: key limit reached")
	ErrKeyNotFound   = errors.New("auth: key not found")
	// ErrAuthFailed 는 외부로 노출되는 유일한 인증 실패 오류(계정 존재 여부 비노출).
	ErrAuthFailed = errors.New("auth: authentication failed")
)

// 유니코드 정규화(NFKC)는 표준 라이브러리에 없으므로 ID 는 ASCII 로 제한해 혼동 문자 공격을 원천 차단.
var userIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,31}$`)

// ValidUserID 는 사용자 ID 형식을 검사한다.
func ValidUserID(id string) bool { return userIDPattern.MatchString(id) }

// RegisteredKey 는 서버에 등록된 키 파일의 공개키.
type RegisteredKey struct {
	KeyID   string
	Public  *hybridsig.PublicKey
	Label   string
	Created time.Time
}

// Account 는 사용자 계정.
type Account struct {
	ID         string
	Status     Status
	BackupHash string
	Keys       []RegisteredKey
	Created    time.Time
}

// 이벤트 페이로드 (JSON). 필드를 바꿀 때는 새 이벤트 종류를 만든다.
type (
	evRegistered struct {
		ID         string    `json:"id"`
		BackupHash string    `json:"hash"`
		Created    time.Time `json:"at"`
	}
	evApproved struct {
		ID string `json:"id"`
	}
	evPasswordChanged struct {
		ID         string `json:"id"`
		BackupHash string `json:"hash"`
	}
	evKeyAdded struct {
		ID      string    `json:"id"`
		KeyID   string    `json:"kid"`
		Public  []byte    `json:"pub"`
		Label   string    `json:"label"`
		Created time.Time `json:"at"`
	}
	evKeyRevoked struct {
		ID    string `json:"id"`
		KeyID string `json:"kid"`
	}
)

// Registry 는 계정 상태의 메모리 인덱스.
type Registry struct {
	mu       sync.RWMutex
	accounts map[string]*Account
	hasher   *passhash.Hasher
	sink     event.Sink // nil 이면 메모리 전용(테스트)
	// dummyHash 는 존재하지 않는 계정에 대해서도 같은 비용의 검증을 수행하기 위한 값(타이밍 기반 계정 열거 방지).
	dummyHash string
}

// NewRegistry 는 빈 레지스트리를 만든다. 저장소 재생이 끝난 뒤 AttachSink 로 연결한다.
func NewRegistry(h *passhash.Hasher) (*Registry, error) {
	d, err := h.Hash("dummy-password-for-timing-equalization")
	if err != nil {
		return nil, err
	}
	return &Registry{accounts: map[string]*Account{}, hasher: h, dummyHash: d}, nil
}

// AttachSink 는 이후의 모든 변경을 s 에 기록하도록 한다. 재생 완료 후 한 번 호출한다.
func (r *Registry) AttachSink(s event.Sink) {
	r.mu.Lock()
	r.sink = s
	r.mu.Unlock()
}

// commitLocked 는 이벤트를 기록(fsync)한 뒤 메모리에 반영한다. r.mu 를 쥔 상태에서 호출.
// 실시간 변경과 재생이 모두 applyLocked 를 거치므로 두 경로의 결과가 같다.
func (r *Registry) commitLocked(kind store.Kind, ev any) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	// 불변식: 호출자는 같은 잠금 안에서 applyLocked 의 모든 실패 조건을 미리 검사한다.
	// 기록된 이벤트의 적용이 실패하면 재생도 실패해 서버가 기동하지 않으므로(fail closed),
	// 이 불변식이 깨지면 안 된다. registry_test 가 재생 일치를 검증한다.
	if r.sink != nil {
		if _, err := r.sink.Append(kind, payload); err != nil {
			return fmt.Errorf("auth: persist: %w", err)
		}
	}
	return r.applyLocked(kind, payload)
}

// ApplyEvent 는 event.Applier 구현(기동 시 재생용).
func (r *Registry) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	switch kind {
	case event.AccountRegistered, event.AccountApproved, event.BackupPasswordChanged, event.KeyAdded, event.KeyRevoked:
	default:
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
	switch kind {
	case event.AccountRegistered:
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
		r.accounts[e.ID] = &Account{ID: e.ID, Status: StatusPending, BackupHash: e.BackupHash, Created: e.Created}
	case event.AccountApproved:
		var e evApproved
		if err := dec(&e); err != nil {
			return err
		}
		a, ok := r.accounts[e.ID]
		if !ok {
			return ErrNotFound
		}
		a.Status = StatusActive
	case event.BackupPasswordChanged:
		var e evPasswordChanged
		if err := dec(&e); err != nil {
			return err
		}
		a, ok := r.accounts[e.ID]
		if !ok {
			return ErrNotFound
		}
		a.BackupHash = e.BackupHash
	case event.KeyAdded:
		var e evKeyAdded
		if err := dec(&e); err != nil {
			return err
		}
		a, ok := r.accounts[e.ID]
		if !ok {
			return ErrNotFound
		}
		pub, err := hybridsig.ParsePublicKey(e.Public)
		if err != nil {
			return err
		}
		if keyfile.KeyID(pub) != e.KeyID {
			return errors.New("auth: key id does not match public key")
		}
		if len(a.Keys) >= MaxKeysPerAccount {
			return ErrTooManyKeys
		}
		a.Keys = append(a.Keys, RegisteredKey{KeyID: e.KeyID, Public: pub, Label: e.Label, Created: e.Created})
	case event.KeyRevoked:
		var e evKeyRevoked
		if err := dec(&e); err != nil {
			return err
		}
		a, ok := r.accounts[e.ID]
		if !ok {
			return ErrNotFound
		}
		for i, k := range a.Keys {
			if k.KeyID == e.KeyID {
				a.Keys = append(a.Keys[:i], a.Keys[i+1:]...)
				return nil
			}
		}
		return ErrKeyNotFound
	default:
		return fmt.Errorf("auth: unknown event kind %#04x", uint16(kind))
	}
	return nil
}

// Exists 는 계정 존재 여부(관리 작업용. 로그인 경로에서 쓰지 말 것 — 열거 방지).
func (r *Registry) Exists(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.accounts[id]
	return ok
}

// Register 는 가입 신청을 만든다(승인 대기).
func (r *Registry) Register(id, backupPassword string) error {
	if !ValidUserID(id) {
		return ErrUserIDInvalid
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
	return r.commitLocked(event.AccountRegistered, evRegistered{ID: id, BackupHash: h, Created: time.Now().UTC()})
}

// Approve 는 대기 중인 계정을 활성화한다. 호출자는 ACL 에서 승인 권한을 먼저 확인해야 한다.
func (r *Registry) Approve(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return ErrNotFound
	}
	if a.Status != StatusPending {
		return ErrNotActive
	}
	return r.commitLocked(event.AccountApproved, evApproved{ID: id})
}

// CheckBackupPassword 는 백업 비밀번호를 검증한다. 실패 사유는 항상 ErrAuthFailed.
func (r *Registry) CheckBackupPassword(id, pw string) error {
	r.mu.RLock()
	a, ok := r.accounts[id]
	hash := r.dummyHash
	if ok {
		hash = a.BackupHash
	}
	active := ok && a.Status == StatusActive
	r.mu.RUnlock()
	_, err := r.hasher.Verify(pw, hash)
	if err != nil || !active {
		return ErrAuthFailed
	}
	return nil
}

// ChangeBackupPassword 는 백업 비밀번호를 바꾼다(현재 비밀번호 또는 Full 세션 확인은 호출자 책임).
// 호출자는 이후 SessionStore.RevokeUser 로 기존 세션을 폐기해야 한다.
func (r *Registry) ChangeBackupPassword(id, newPW string) error {
	h, err := r.hasher.Hash(newPW)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.accounts[id]; !ok {
		return ErrNotFound
	}
	return r.commitLocked(event.BackupPasswordChanged, evPasswordChanged{ID: id, BackupHash: h})
}

// AddKey 는 공개키를 등록한다.
func (r *Registry) AddKey(id string, pub *hybridsig.PublicKey, label string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return "", ErrNotFound
	}
	if a.Status != StatusActive {
		return "", ErrNotActive
	}
	if len(a.Keys) >= MaxKeysPerAccount {
		return "", ErrTooManyKeys
	}
	kid := keyfile.KeyID(pub)
	for _, k := range a.Keys {
		if k.KeyID == kid {
			return "", ErrExists
		}
	}
	ev := evKeyAdded{ID: id, KeyID: kid, Public: pub.Bytes(), Label: label, Created: time.Now().UTC()}
	if err := r.commitLocked(event.KeyAdded, ev); err != nil {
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
	for _, k := range a.Keys {
		if k.KeyID == kid {
			return r.commitLocked(event.KeyRevoked, evKeyRevoked{ID: id, KeyID: kid})
		}
	}
	return ErrKeyNotFound
}

// lookupKey 는 활성 계정의 공개키를 찾는다.
func (r *Registry) lookupKey(id, kid string) (*hybridsig.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.accounts[id]
	if !ok || a.Status != StatusActive {
		return nil, false
	}
	for _, k := range a.Keys {
		if k.KeyID == kid {
			return k.Public, true
		}
	}
	return nil, false
}
