// Package keyfile 은 사용자 키 파일(.mbkey)의 형식을 정의한다.
//
// 키 파일 = 하이브리드 서명 개인키 시드 + 메타데이터를, 사용자가 정한 키 파일
// 패스프레이즈로 봉인(PBKDF2-SHA512 + AES-256-GCM)한 텍스트 파일.
// 메타데이터(사용자 ID, 키 ID, 서버 ID)는 AAD 로 묶여 다른 계정/서버용으로 바꿔치기할 수 없다.
//
// 잠금 해제 방식은 두 가지다.
//   - 패스프레이즈(기본): 사용자가 외운 패스프레이즈로 PBKDF2 를 거쳐 봉인한다.
//   - 잠금 파일: 무작위 256비트 비밀을 담은 두 번째 파일(.mbunlock)로 봉인한다. 비밀이 충분히 길어
//     늘이기(KDF)가 필요 없으므로 HKDF 로 바로 키를 만든다. 잠금 파일은 서버에 등록되지 않는 "패스프레이즈"이며,
//     로그인 키가 아니다(공개키가 없다).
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
	// Unlock 은 잠금 해제 방식. 비어 있으면 패스프레이즈, UnlockFile 이면 잠금 파일. AAD 에 묶인다.
	Unlock string `json:"unlock,omitempty"`
}

// UnlockFile 은 잠금 파일로 여는 키 파일의 Meta.Unlock 값.
const UnlockFile = "file"

const (
	unlockHeader = "-----BEGIN MANABOARD UNLOCK FILE-----"
	unlockFooter = "-----END MANABOARD UNLOCK FILE-----"
	// 잠금 파일 비밀로 키 파일을 봉인할 때의 용도 문자열(패스프레이즈 봉인 "keyfile" 과 구분).
	unlockPurpose = "keyfile/unlock-file/v1"
)

var (
	// ErrNeedUnlockFile 은 잠금 파일로 여는 키 파일을 패스프레이즈로 열려고 한 경우.
	ErrNeedUnlockFile = errors.New("keyfile: this key file is opened with an unlock file")
	// ErrNeedPassphrase 는 패스프레이즈로 여는 키 파일에 잠금 파일을 준 경우.
	ErrNeedPassphrase = errors.New("keyfile: this key file is opened with a passphrase")
	// ErrUnlockMismatch 는 잠금 파일이 다른 키 파일의 것인 경우.
	ErrUnlockMismatch = errors.New("keyfile: unlock file belongs to a different key file")
)

// unlockBody 는 잠금 파일 내용. 비밀 외의 필드는 짝이 맞는지 알려 주려는 것이고, 실제 결속은 키 파일의 AAD 가 한다.
type unlockBody struct {
	Version  int    `json:"v"`
	ServerID string `json:"server"`
	UserID   string `json:"user"`
	KeyID    string `json:"kid"`
	Secret   []byte `json:"secret"`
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

// CreatePair 는 잠금 파일로 여는 키 파일을 만든다: (키 파일, 잠금 파일, 공개키).
// 두 파일이 함께 있어야 로그인할 수 있다. 서버에는 공개키만 등록하므로 잠금 파일은 키 개수에 들지 않는다.
func CreatePair(serverID, userID string) (string, string, *hybridsig.PublicKey, error) {
	k, err := hybridsig.Generate()
	if err != nil {
		return "", "", nil, err
	}
	pub := k.Public()
	m := Meta{Version: Version, ServerID: serverID, UserID: userID, KeyID: KeyID(pub),
		CreatedAt: time.Now().UTC().Truncate(time.Second), Unlock: UnlockFile}
	sk := seal.NewKey()
	defer sk.Wipe()
	seed := k.Seed()
	defer clear(seed)
	sealed, err := sk.Seal(unlockPurpose, aad(m), seed)
	if err != nil {
		return "", "", nil, err
	}
	body, err := json.Marshal(envelope{Meta: m, Sealed: sealed})
	if err != nil {
		return "", "", nil, err
	}
	secret := sk.Bytes()
	defer clear(secret)
	ub, err := json.Marshal(unlockBody{Version: Version, ServerID: serverID, UserID: userID, KeyID: m.KeyID, Secret: secret})
	if err != nil {
		return "", "", nil, err
	}
	defer clear(ub)
	return armorWith(header, footer, body), armorWith(unlockHeader, unlockFooter, ub), pub, nil
}

// Inspect 는 키 파일의 평문 메타데이터만 읽는다(무결성은 열 때 검증된다).
func Inspect(text string) (Meta, error) {
	env, err := parseEnvelope(text)
	return env.Meta, err
}

func parseEnvelope(text string) (envelope, error) {
	body, err := dearmor(text)
	if err != nil {
		return envelope{}, err
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil || env.Meta.Version != Version {
		return envelope{}, ErrFormat
	}
	if env.Meta.Unlock != "" && env.Meta.Unlock != UnlockFile {
		return envelope{}, ErrFormat
	}
	return env, nil
}

// Open 은 패스프레이즈로 키 파일을 해제해 개인키와 메타데이터를 반환한다.
func Open(text string, passphrase []byte) (*hybridsig.PrivateKey, Meta, error) {
	env, err := parseEnvelope(text)
	if err != nil {
		return nil, Meta{}, err
	}
	if env.Meta.Unlock == UnlockFile {
		return nil, Meta{}, ErrNeedUnlockFile
	}
	seed, err := seal.OpenWithPassphrase(passphrase, "keyfile", aad(env.Meta), env.Sealed)
	if err != nil {
		return nil, Meta{}, err
	}
	return finish(env, seed)
}

// OpenPair 는 잠금 파일로 키 파일을 해제한다.
func OpenPair(text, unlockText string) (*hybridsig.PrivateKey, Meta, error) {
	env, err := parseEnvelope(text)
	if err != nil {
		return nil, Meta{}, err
	}
	if env.Meta.Unlock != UnlockFile {
		return nil, Meta{}, ErrNeedPassphrase
	}
	raw, err := dearmorWith(unlockHeader, unlockFooter, unlockText)
	if err != nil {
		return nil, Meta{}, err
	}
	defer clear(raw)
	var ub unlockBody
	if err := json.Unmarshal(raw, &ub); err != nil || ub.Version != Version {
		return nil, Meta{}, ErrFormat
	}
	defer clear(ub.Secret)
	if ub.KeyID != env.Meta.KeyID || ub.UserID != env.Meta.UserID || ub.ServerID != env.Meta.ServerID {
		return nil, Meta{}, ErrUnlockMismatch
	}
	sk, err := seal.KeyFromBytes(ub.Secret)
	if err != nil {
		return nil, Meta{}, ErrFormat
	}
	defer sk.Wipe()
	seed, err := sk.Open(unlockPurpose, aad(env.Meta), env.Sealed)
	if err != nil {
		return nil, Meta{}, err
	}
	return finish(env, seed)
}

func finish(env envelope, seed []byte) (*hybridsig.PrivateKey, Meta, error) {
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

func armor(body []byte) string { return armorWith(header, footer, body) }

func armorWith(header, footer string, body []byte) string {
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

func dearmor(text string) ([]byte, error) { return dearmorWith(header, footer, text) }

func dearmorWith(header, footer, text string) ([]byte, error) {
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
