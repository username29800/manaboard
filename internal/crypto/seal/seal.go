// Package seal 은 저장 데이터 암호화(기밀성 + 무결성)의 단일 진입점이다.
//
// 설계:
//   - 루트 키(32바이트)에서 메시지마다 무작위 32바이트 솔트로 HKDF-SHA512 서브키를
//     유도하고, 그 서브키로 AES-256-GCM 암호화한다. 메시지마다 키가 다르므로
//     GCM 의 nonce 재사용/메시지 수 한계 문제가 사실상 사라진다.
//   - purpose 문자열이 HKDF info 에 들어가 용도 간 암호문 교환을 막는다.
//   - aad(추가 인증 데이터)로 레코드 헤더 등 위치 정보를 묶어 바꿔치기를 막는다.
//
// 암호 프리미티브를 직접 구현하지 않는다. 모두 표준 라이브러리를 사용한다.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	KeySize   = 32
	saltSize  = 32
	nonceSize = 12
	version   = byte(1)

	// Overhead 는 Seal 이 평문에 더하는 바이트 수.
	Overhead = 1 + saltSize + nonceSize + 16

	// PassphraseIterations 는 PBKDF2-HMAC-SHA512 기본 반복 횟수.
	// (표준 라이브러리에 Argon2/scrypt 가 없으므로 PBKDF2 를 높은 비용으로 사용.
	//  OWASP 2023 권고치 210,000 의 약 5배.)
	PassphraseIterations = 1_000_000
	minIterations        = 600_000
	maxIterations        = 50_000_000
)

var ErrOpen = errors.New("seal: message authentication failed")

// Key 는 루트 키. 값 복사를 줄이기 위해 포인터로 다룬다.
type Key struct{ b [KeySize]byte }

// NewKey 는 CSPRNG 로 새 루트 키를 만든다.
func NewKey() *Key {
	var k Key
	rand.Read(k.b[:]) // Go 1.24+: crypto/rand.Read 는 실패하지 않는다(실패 시 프로세스 중단).
	return &k
}

// KeyFromBytes 는 32바이트에서 키를 만든다.
func KeyFromBytes(b []byte) (*Key, error) {
	if len(b) != KeySize {
		return nil, fmt.Errorf("seal: key must be %d bytes", KeySize)
	}
	var k Key
	copy(k.b[:], b)
	return &k, nil
}

// Bytes 는 키 원문을 반환한다. 키를 봉인(wrap)할 때만 쓸 것.
func (k *Key) Bytes() []byte { return append([]byte(nil), k.b[:]...) }

// Wipe 는 키 메모리를 0으로 덮는다. (GC/복사본까지 보장하지는 못함 — docs/SECURITY.md 참고)
func (k *Key) Wipe() { clear(k.b[:]) }

// Derive 는 용도별 하위 루트 키를 유도한다 (예: 저장소 암호화 키와 MAC 키 분리).
func (k *Key) Derive(purpose string) *Key {
	b, err := hkdf.Key(sha512.New, k.b[:], nil, "manaboard/derive/v1/"+purpose, KeySize)
	if err != nil {
		panic(err) // 고정 길이 입력이므로 발생 불가
	}
	nk, _ := KeyFromBytes(b)
	clear(b)
	return nk
}

func (k *Key) aead(salt []byte, purpose string) (cipher.AEAD, error) {
	sub, err := hkdf.Key(sha512.New, k.b[:], salt, "manaboard/seal/v1/"+purpose, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(sub)
	blk, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Seal 은 plaintext 를 암호화·인증한다. 형식: ver | salt(32) | nonce(12) | ct+tag.
func (k *Key) Seal(purpose string, aad, plaintext []byte) ([]byte, error) {
	out := make([]byte, 1+saltSize+nonceSize, Overhead+len(plaintext))
	out[0] = version
	rand.Read(out[1 : 1+saltSize+nonceSize])
	g, err := k.aead(out[1:1+saltSize], purpose)
	if err != nil {
		return nil, err
	}
	return g.Seal(out, out[1+saltSize:1+saltSize+nonceSize], plaintext, bindAAD(out[:1], aad)), nil
}

// Open 은 Seal 의 역연산. 위변조/키 불일치/용도 불일치 시 ErrOpen.
func (k *Key) Open(purpose string, aad, sealed []byte) ([]byte, error) {
	if len(sealed) < Overhead || sealed[0] != version {
		return nil, ErrOpen
	}
	g, err := k.aead(sealed[1:1+saltSize], purpose)
	if err != nil {
		return nil, ErrOpen
	}
	pt, err := g.Open(nil, sealed[1+saltSize:1+saltSize+nonceSize], sealed[1+saltSize+nonceSize:], bindAAD(sealed[:1], aad))
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// bindAAD 는 버전 바이트와 호출자 AAD 를 길이 접두사로 결합한다.
func bindAAD(ver, aad []byte) []byte {
	b := make([]byte, 0, 1+8+len(aad))
	b = append(b, ver...)
	b = binary.BigEndian.AppendUint64(b, uint64(len(aad)))
	return append(b, aad...)
}

// SealWithPassphrase 는 패스프레이즈로 데이터를 봉인한다 (키 파일, 서버 키링에 사용).
// 형식: "MBPW" | iter(u32) | kdfSalt(32) | Seal(...)
func SealWithPassphrase(passphrase []byte, purpose string, aad, plaintext []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("seal: empty passphrase")
	}
	head := make([]byte, 4+4+saltSize)
	copy(head, "MBPW")
	binary.BigEndian.PutUint32(head[4:], PassphraseIterations)
	rand.Read(head[8:])
	k, err := passKey(passphrase, head[8:], PassphraseIterations)
	if err != nil {
		return nil, err
	}
	defer k.Wipe()
	body, err := k.Seal("passphrase/"+purpose, append(head[:len(head):len(head)], aad...), plaintext)
	if err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// OpenWithPassphrase 는 SealWithPassphrase 의 역연산.
func OpenWithPassphrase(passphrase []byte, purpose string, aad, sealed []byte) ([]byte, error) {
	if len(sealed) < 8+saltSize+Overhead || string(sealed[:4]) != "MBPW" {
		return nil, ErrOpen
	}
	iter := binary.BigEndian.Uint32(sealed[4:8])
	if iter < minIterations || iter > maxIterations { // 공격자가 반복 수를 낮추거나 DoS 를 유발하지 못하게
		return nil, ErrOpen
	}
	head := sealed[:8+saltSize]
	k, err := passKey(passphrase, head[8:], int(iter))
	if err != nil {
		return nil, ErrOpen
	}
	defer k.Wipe()
	return k.Open("passphrase/"+purpose, append(head[:len(head):len(head)], aad...), sealed[len(head):])
}

func passKey(passphrase, salt []byte, iter int) (*Key, error) {
	b, err := pbkdf2.Key(sha512.New, string(passphrase), salt, iter, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return KeyFromBytes(b)
}
