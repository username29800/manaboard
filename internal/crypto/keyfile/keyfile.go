// Package keyfile 은 사용자 키 파일(.mbkey)의 형식을 정의한다.
//
// 키 파일 = 하이브리드 서명 개인키 시드 + 메타데이터를, 사용자가 정한 키 파일
// 패스프레이즈로 봉인(PBKDF2-SHA512 + AES-256-GCM)한 텍스트 파일.
// 메타데이터(사용자 ID, 키 ID, 서버 ID)는 AAD 로 묶여 다른 계정/서버용으로 바꿔치기할 수 없다.
//
// 생성 위치: 개인키는 클라이언트(브라우저의 Go→WASM 모듈 또는 manactl)에서 생성하고,
// 서버에는 공개키만 전송한다. 서버가 개인키를 한 번도 보지 않으므로, 서버가
// 침해되거나 악의적이어도 기존 키 파일로 사용자를 사칭할 수 없다.
package keyfile

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/crypto/seal"
)

const (
	header = "-----BEGIN MANABOARD KEY FILE-----"
	footer = "-----END MANABOARD KEY FILE-----"
	// Version 은 키 파일 형식 버전.
	Version = 1
)

var ErrFormat = errors.New("keyfile: malformed key file")

// Meta 는 키 파일의 평문 메타데이터(무결성 보호됨, 기밀 아님).
type Meta struct {
	Version   int       `json:"v"`
	ServerID  string    `json:"server"` // 서버 인스턴스 식별자 (다른 서버로의 재사용 방지)
	UserID    string    `json:"user"`
	KeyID     string    `json:"kid"` // 공개키 지문 base64url
	CreatedAt time.Time `json:"created"`
}

type envelope struct {
	Meta   Meta   `json:"meta"`
	Sealed []byte `json:"sealed"`
}

// KeyID 는 공개키에서 키 ID 를 계산한다.
func KeyID(pub *hybridsig.PublicKey) string {
	fp := pub.Fingerprint()
	return base64.RawURLEncoding.EncodeToString(fp[:])
}

func aad(m Meta) []byte {
	b, _ := json.Marshal(m)
	return b
}

// Create 는 새 키 쌍을 만들고 (키 파일 텍스트, 공개키)를 반환한다.
func Create(serverID, userID string, passphrase []byte) (string, *hybridsig.PublicKey, error) {
	// 키 파일이 유출되면 패스프레이즈만이 오프라인 대입 공격을 막는다. 백업 비밀번호와 같은 정책을 적용한다.
	if err := passhash.CheckPolicyFor(userID, string(passphrase)); err != nil {
		return "", nil, fmt.Errorf("keyfile: passphrase too weak: %w", err)
	}
	k, err := hybridsig.Generate()
	if err != nil {
		return "", nil, err
	}
	pub := k.Public()
	m := Meta{Version: Version, ServerID: serverID, UserID: userID, KeyID: KeyID(pub), CreatedAt: time.Now().UTC().Truncate(time.Second)}
	seed := k.Seed()
	defer clear(seed)
	sealed, err := seal.SealWithPassphrase(passphrase, "keyfile", aad(m), seed)
	if err != nil {
		return "", nil, err
	}
	body, err := json.Marshal(envelope{Meta: m, Sealed: sealed})
	if err != nil {
		return "", nil, err
	}
	return armor(body), pub, nil
}

// Open 은 키 파일을 해제해 개인키와 메타데이터를 반환한다.
func Open(text string, passphrase []byte) (*hybridsig.PrivateKey, Meta, error) {
	body, err := dearmor(text)
	if err != nil {
		return nil, Meta{}, err
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil || env.Meta.Version != Version {
		return nil, Meta{}, ErrFormat
	}
	seed, err := seal.OpenWithPassphrase(passphrase, "keyfile", aad(env.Meta), env.Sealed)
	if err != nil {
		return nil, Meta{}, err
	}
	defer clear(seed)
	k, err := hybridsig.ParseSeed(seed)
	if err != nil {
		return nil, Meta{}, err
	}
	if KeyID(k.Public()) != env.Meta.KeyID {
		return nil, Meta{}, fmt.Errorf("%w: key id mismatch", ErrFormat)
	}
	return k, env.Meta, nil
}

func armor(body []byte) string {
	enc := base64.StdEncoding.EncodeToString(body)
	var sb strings.Builder
	sb.WriteString(header + "\n")
	for len(enc) > 64 {
		sb.WriteString(enc[:64] + "\n")
		enc = enc[64:]
	}
	sb.WriteString(enc + "\n" + footer + "\n")
	return sb.String()
}

func dearmor(text string) ([]byte, error) {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	// 길이 검사를 먼저: 머리말과 꼬리말이 겹치는 입력에서 범위 초과가 나지 않게(퍼징으로 발견).
	if len(text) < len(header)+len(footer) || len(text) > 64<<10 || !strings.HasPrefix(text, header) || !strings.HasSuffix(text, footer) {
		return nil, ErrFormat
	}
	inner := strings.Join(strings.Fields(text[len(header):len(text)-len(footer)]), "")
	b, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return nil, ErrFormat
	}
	return b, nil
}
