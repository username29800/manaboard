package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"manaboard/internal/crypto/hybridsig"
)

const (
	// SignPurpose 는 로그인 챌린지 서명의 도메인 분리 문자열.
	SignPurpose  = "auth/login"
	challengeTTL = 60 * time.Second
	maxPending   = 100_000
)

// Challenge 는 1회용 로그인 챌린지.
type Challenge struct {
	ID      string    `json:"id"`
	UserID  string    `json:"user"`
	KeyID   string    `json:"kid"`
	Origin  string    `json:"origin"`
	Server  string    `json:"server"`
	Expires time.Time `json:"expires"`
	nonce   [32]byte
}

// Message 는 클라이언트가 서명할 정규화된 바이트열.
// 모든 필드를 길이 접두사로 연결해 필드 경계 모호성을 없앤다.
func (c *Challenge) Message() []byte {
	var b []byte
	put := func(s []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	put([]byte("manaboard-login-v1"))
	put([]byte(c.Server))
	put([]byte(c.Origin))
	put([]byte(c.UserID))
	put([]byte(c.KeyID))
	put(c.nonce[:])
	b = binary.BigEndian.AppendUint64(b, uint64(c.Expires.Unix()))
	return b
}

// Authenticator 는 챌린지 발급과 검증을 담당한다.
type Authenticator struct {
	ServerID string
	Origin   string // 예: https://wiki.example.com — 서명 메시지에 포함
	reg      *Registry
	mu       sync.Mutex
	pending  map[string]*Challenge
	now      func() time.Time
}

// NewAuthenticator 를 만든다.
func NewAuthenticator(serverID, origin string, reg *Registry) *Authenticator {
	return &Authenticator{ServerID: serverID, Origin: origin, reg: reg, pending: map[string]*Challenge{}, now: time.Now}
}

// Issue 는 챌린지를 발급한다. 계정/키 존재 여부와 무관하게 항상 발급한다(열거 방지).
func (a *Authenticator) Issue(userID, keyID string) (*Challenge, error) {
	c := &Challenge{UserID: userID, KeyID: keyID, Origin: a.Origin, Server: a.ServerID, Expires: a.now().Add(challengeTTL).Truncate(time.Second)}
	rand.Read(c.nonce[:])
	c.ID = base64.RawURLEncoding.EncodeToString(c.nonce[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	// 정리는 주기적 GC 가 담당한다(발급마다 전체를 훑지 않음). 가득 차면 거부.
	if len(a.pending) >= maxPending {
		return nil, ErrAuthFailed
	}
	a.pending[c.ID] = c
	return c, nil
}

// Verify 는 서명을 검증하고 성공 시 사용자 ID 와 키 ID 를 반환한다.
// 챌린지는 성공/실패와 무관하게 즉시 소모된다(재전송 공격 방지).
func (a *Authenticator) Verify(challengeID string, sig []byte) (userID, keyID string, err error) {
	a.mu.Lock()
	c, ok := a.pending[challengeID]
	delete(a.pending, challengeID)
	a.mu.Unlock()
	if !ok || a.now().After(c.Expires) {
		return "", "", ErrAuthFailed
	}
	pub, found := a.reg.lookupKey(c.UserID, c.KeyID)
	if !found {
		// 존재하지 않는 키에도 검증 비용을 지불해 타이밍 차이를 줄인다.
		pub = dummyPublicKey()
	}
	if hybridsig.Verify(pub, SignPurpose, c.Message(), sig) != nil || !found {
		return "", "", ErrAuthFailed
	}
	return c.UserID, c.KeyID, nil
}

// GC 는 만료된 챌린지를 지운다. 서버의 주기 작업에서 호출한다.
func (a *Authenticator) GC() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for id, c := range a.pending {
		if now.After(c.Expires) {
			delete(a.pending, id)
		}
	}
}

var (
	dummyOnce sync.Once
	dummyPub  *hybridsig.PublicKey
)

func dummyPublicKey() *hybridsig.PublicKey {
	dummyOnce.Do(func() {
		k, err := hybridsig.Generate()
		if err != nil {
			panic(err)
		}
		dummyPub = k.Public()
	})
	return dummyPub
}

// ChallengeFields 는 서명할 챌린지 메시지를 풀어 본 내용. 클라이언트(manacli)가 서명 전에 서버·출처·사용자·키가
// 자기가 의도한 것과 같은지 확인하는 데 쓴다.
type ChallengeFields struct {
	Server  string
	Origin  string
	UserID  string
	KeyID   string
	Expires time.Time
}

// ErrBadChallenge 는 챌린지 메시지 형식이 맞지 않을 때.
var ErrBadChallenge = errors.New("auth: malformed challenge message")

// maxChallengeMessage 는 챌린지 메시지의 최대 길이(서버가 보내는 값이지만 상한을 둔다).
const maxChallengeMessage = 4096

// ParseChallengeMessage 는 Message 가 만든 바이트열을 푼다. 형식이 다르면 ErrBadChallenge.
func ParseChallengeMessage(b []byte) (ChallengeFields, error) {
	var f ChallengeFields
	if len(b) > maxChallengeMessage {
		return f, ErrBadChallenge
	}
	next := func() ([]byte, bool) {
		if len(b) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(b)
		if uint64(n) > uint64(len(b)-4) {
			return nil, false
		}
		v := b[4 : 4+n]
		b = b[4+n:]
		return v, true
	}
	var parts [6][]byte
	for i := range parts {
		v, ok := next()
		if !ok {
			return f, ErrBadChallenge
		}
		parts[i] = v
	}
	if string(parts[0]) != "manaboard-login-v1" || len(parts[5]) != 32 || len(b) != 8 {
		return f, ErrBadChallenge
	}
	f.Server, f.Origin, f.UserID, f.KeyID = string(parts[1]), string(parts[2]), string(parts[3]), string(parts[4])
	f.Expires = time.Unix(int64(binary.BigEndian.Uint64(b)), 0)
	return f, nil
}
