// Package hybridsig 는 키 파일 인증에 쓰는 하이브리드 서명을 구현한다.
//
// 서명은 ML-DSA-87(FIPS 204, 양자내성)과 Ed25519ctx(RFC 8032, 고전) 두 개를
// 같은 메시지에 대해 만들고, 검증 시 둘 다 통과해야 한다. 어느 한 알고리즘이
// 깨지더라도(양자 컴퓨터, 또는 신규 PQC 알고리즘의 구현/설계 결함) 나머지 하나가
// 위조를 막는다.
//
// 모든 서명은 용도(purpose) 문자열로 도메인 분리된다. 같은 키로 만든 "로그인
// 챌린지" 서명을 "글 작성" 서명으로 재사용하는 공격을 막기 위함이다.
// 구성 요소 서명은 "hybrid" 라벨이 들어간 컨텍스트로 만들어지므로 단독 서명으로
// 떼어내 재사용할 수 없다.
//
// 표준 라이브러리(crypto/mldsa, crypto/ed25519)만 사용한다.
package hybridsig

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	formatVersion byte = 1
	contextPrefix      = "manaboard/hybridsig/v1/"

	// SeedSize 는 직렬화된 개인키(시드) 길이: 버전 1 + ML-DSA 시드 32 + Ed25519 시드 32.
	SeedSize = 1 + mldsa.PrivateKeySize + ed25519.SeedSize
	// PublicKeySize 는 직렬화된 공개키 길이.
	PublicKeySize = 1 + mldsa.MLDSA87PublicKeySize + ed25519.PublicKeySize
	// SignatureSize 는 직렬화된 서명 길이.
	SignatureSize = 1 + mldsa.MLDSA87SignatureSize + ed25519.SignatureSize
	// MaxPurposeLen 은 용도 문자열 최대 길이 (컨텍스트 255바이트 제한에서 유도).
	MaxPurposeLen = 255 - len(contextPrefix)
)

var (
	ErrInvalidKey       = errors.New("hybridsig: invalid key encoding")
	ErrInvalidSignature = errors.New("hybridsig: invalid signature")
	ErrInvalidPurpose   = errors.New("hybridsig: invalid purpose")
)

// PrivateKey 는 하이브리드 개인키. 서버에는 절대 저장하지 않는다.
type PrivateKey struct {
	pq *mldsa.PrivateKey
	ec ed25519.PrivateKey
}

// PublicKey 는 하이브리드 공개키. 서버의 계정 레코드에 저장된다.
type PublicKey struct {
	pq *mldsa.PublicKey
	ec ed25519.PublicKey
}

// Generate 는 OS CSPRNG 로 새 키 쌍을 만든다.
func Generate() (*PrivateKey, error) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("hybridsig: ml-dsa keygen: %w", err)
	}
	_, ec, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("hybridsig: ed25519 keygen: %w", err)
	}
	return &PrivateKey{pq: pq, ec: ec}, nil
}

// Seed 는 개인키를 시드 형태로 직렬화한다. 반환값은 반드시 암호화해서 보관할 것.
func (k *PrivateKey) Seed() []byte {
	out := make([]byte, 0, SeedSize)
	out = append(out, formatVersion)
	out = append(out, k.pq.Bytes()...)
	out = append(out, k.ec.Seed()...)
	return out
}

// ParseSeed 는 Seed 의 역연산.
func ParseSeed(b []byte) (*PrivateKey, error) {
	if len(b) != SeedSize || b[0] != formatVersion {
		return nil, ErrInvalidKey
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), b[1:1+mldsa.PrivateKeySize])
	if err != nil {
		return nil, ErrInvalidKey
	}
	ec := ed25519.NewKeyFromSeed(b[1+mldsa.PrivateKeySize:])
	return &PrivateKey{pq: pq, ec: ec}, nil
}

// Public 은 대응하는 공개키를 반환한다.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{pq: k.pq.PublicKey(), ec: k.ec.Public().(ed25519.PublicKey)}
}

// Bytes 는 공개키를 직렬화한다.
func (p *PublicKey) Bytes() []byte {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, formatVersion)
	out = append(out, p.pq.Bytes()...)
	out = append(out, p.ec...)
	return out
}

// ParsePublicKey 는 Bytes 의 역연산.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize || b[0] != formatVersion {
		return nil, ErrInvalidKey
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), b[1:1+mldsa.MLDSA87PublicKeySize])
	if err != nil {
		return nil, ErrInvalidKey
	}
	ec := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(ec, b[1+mldsa.MLDSA87PublicKeySize:])
	return &PublicKey{pq: pq, ec: ec}, nil
}

// Fingerprint 는 공개키 지문(SHA3-256). 키 ID 표시/조회에 쓴다.
func (p *PublicKey) Fingerprint() [32]byte {
	return sha3.Sum256(p.Bytes())
}

// Equal 은 두 공개키가 같은지 비교한다.
func (p *PublicKey) Equal(q *PublicKey) bool {
	return q != nil && p.pq.Equal(q.pq) && p.ec.Equal(q.ec)
}

func context(purpose string) (string, error) {
	if purpose == "" || len(purpose) > MaxPurposeLen {
		return "", ErrInvalidPurpose
	}
	return contextPrefix + purpose, nil
}

// Sign 은 msg 에 대한 하이브리드 서명을 만든다. ML-DSA 는 헤지드(randomized) 서명을 쓴다.
func (k *PrivateKey) Sign(purpose string, msg []byte) ([]byte, error) {
	ctx, err := context(purpose)
	if err != nil {
		return nil, err
	}
	pqSig, err := k.pq.Sign(rand.Reader, msg, &mldsa.Options{Context: ctx})
	if err != nil {
		return nil, fmt.Errorf("hybridsig: ml-dsa sign: %w", err)
	}
	ecSig, err := k.ec.Sign(nil, msg, &ed25519.Options{Context: ctx})
	if err != nil {
		return nil, fmt.Errorf("hybridsig: ed25519 sign: %w", err)
	}
	out := make([]byte, 0, SignatureSize)
	out = append(out, formatVersion)
	out = append(out, pqSig...)
	out = append(out, ecSig...)
	return out, nil
}

// Verify 는 두 구성 요소 서명이 모두 유효할 때만 nil 을 반환한다.
// 실패 원인은 구분하지 않는다(오라클 방지).
func Verify(pub *PublicKey, purpose string, msg, sig []byte) error {
	ctx, err := context(purpose)
	if err != nil {
		return err
	}
	if pub == nil || len(sig) != SignatureSize || sig[0] != formatVersion {
		return ErrInvalidSignature
	}
	pqSig := sig[1 : 1+mldsa.MLDSA87SignatureSize]
	ecSig := sig[1+mldsa.MLDSA87SignatureSize:]
	// 두 검증을 모두 수행해 타이밍으로 어느 쪽이 실패했는지 드러내지 않는다.
	pqErr := mldsa.Verify(pub.pq, msg, pqSig, &mldsa.Options{Context: ctx})
	ecErr := ed25519.VerifyWithOptions(pub.ec, msg, ecSig, &ed25519.Options{Context: ctx})
	if pqErr != nil || ecErr != nil {
		return ErrInvalidSignature
	}
	return nil
}
