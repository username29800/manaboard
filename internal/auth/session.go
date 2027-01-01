package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"

	"manaboard/internal/crypto/seal"
)

// Scope 는 세션 권한 범위.
type Scope uint8

const (
	// ScopeEnrollment: 백업 비밀번호 로그인. 마이페이지(키 발급/폐기, 비밀번호 변경)만 허용.
	ScopeEnrollment Scope = iota + 1
	// ScopeFull: 키 파일 로그인. 모든 서비스 이용 가능.
	ScopeFull
	// ScopePending2FA: 1차 인증은 끝났고 WebAuthn 2차 인증을 기다리는 상태. Next 가 통과 후 범위.
	ScopePending2FA
)

// PendingTimeout 은 2차 인증 대기 세션 수명.
var PendingTimeout = 3 * time.Minute

// 세션 수명 정책.
var (
	IdleTimeout       = 30 * time.Minute
	AbsoluteTimeout   = 12 * time.Hour
	EnrollmentTimeout = 10 * time.Minute
)

// Session 은 서버 측 세션 상태. 토큰 원문은 저장하지 않는다.
type Session struct {
	UserID   string
	KeyID    string
	Scope    Scope
	Next     Scope // ScopePending2FA 일 때 2차 인증 후 부여할 범위
	Created  time.Time
	LastSeen time.Time
}

// SessionStore 는 세션 저장소. 키는 HMAC(sessionKey, token) 이므로
// 메모리 덤프/저장소가 유출되어도 토큰 원문을 복원할 수 없다.
type SessionStore struct {
	mu  sync.Mutex
	key []byte
	m   map[[32]byte]*Session
	now func() time.Time
}

// NewSessionStore 를 만든다.
func NewSessionStore(k *seal.Key) *SessionStore {
	return &SessionStore{key: k.Bytes(), m: map[[32]byte]*Session{}, now: time.Now}
}

func (s *SessionStore) id(token string) [32]byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(token))
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

// Create 는 새 세션을 만들고 쿠키에 넣을 토큰(256비트)을 반환한다.
func (s *SessionStore) Create(userID, keyID string, scope Scope) string {
	var raw [32]byte
	rand.Read(raw[:])
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.now()
	s.mu.Lock()
	s.m[s.id(tok)] = &Session{UserID: userID, KeyID: keyID, Scope: scope, Created: now, LastSeen: now}
	s.mu.Unlock()
	return tok
}

// CreatePending 은 2차 인증 대기 세션을 만든다.
func (s *SessionStore) CreatePending(userID, keyID string, next Scope) string {
	tok := s.Create(userID, keyID, ScopePending2FA)
	s.mu.Lock()
	s.m[s.id(tok)].Next = next
	s.mu.Unlock()
	return tok
}

// Upgrade 는 2차 인증을 통과한 대기 세션을 폐기하고 새 토큰으로 정식 세션을 만든다(세션 고정 방지).
func (s *SessionStore) Upgrade(token string) (string, Session, bool) {
	ss, ok := s.Get(token)
	if !ok || ss.Scope != ScopePending2FA {
		return "", Session{}, false
	}
	s.Delete(token)
	nt := s.Create(ss.UserID, ss.KeyID, ss.Next)
	ns, _ := s.Get(nt)
	return nt, ns, true
}

// Get 은 유효한 세션을 반환하고 LastSeen 을 갱신한다.
func (s *SessionStore) Get(token string) (Session, bool) {
	if len(token) != 43 {
		return Session{}, false
	}
	id := s.id(token)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.m[id]
	if !ok {
		return Session{}, false
	}
	if s.expired(ss, now) {
		delete(s.m, id)
		return Session{}, false
	}
	ss.LastSeen = now
	return *ss, true
}

func (s *SessionStore) expired(ss *Session, now time.Time) bool {
	limit := AbsoluteTimeout
	switch ss.Scope {
	case ScopeEnrollment:
		limit = EnrollmentTimeout
	case ScopePending2FA:
		limit = PendingTimeout
	}
	return now.Sub(ss.LastSeen) > IdleTimeout || now.Sub(ss.Created) > limit
}

// GC 는 만료된 세션을 지운다. 서버의 주기 작업에서 호출한다.
func (s *SessionStore) GC() {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ss := range s.m {
		if s.expired(ss, now) {
			delete(s.m, id)
		}
	}
}

// Len 은 현재 세션 수(모니터링용).
func (s *SessionStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Delete 는 로그아웃.
func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	delete(s.m, s.id(token))
	s.mu.Unlock()
}

// RevokeKey 는 특정 키로 만들어진 모든 세션을 폐기한다(키 파일 폐기 시 호출).
func (s *SessionStore) RevokeKey(userID, keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ss := range s.m {
		if ss.UserID == userID && ss.KeyID == keyID {
			delete(s.m, id)
		}
	}
}

// RevokeUser 는 사용자의 모든 세션을 폐기한다(비밀번호 변경, 계정 정지 시).
func (s *SessionStore) RevokeUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ss := range s.m {
		if ss.UserID == userID {
			delete(s.m, id)
		}
	}
}
