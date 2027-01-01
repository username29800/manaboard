// Package webauthn 은 WebAuthn(Level 2) 등록·인증 응답의 서버 측 검증을 구현한다(표준 라이브러리만).
//
// 키 파일 인증만으로는 실시간 중계형 피싱을 막을 수 없다(브라우저가 TLS 채널 정보를 JS 에 주지 않음).
// WebAuthn 은 브라우저가 출처(origin)를 서명 데이터에 강제로 넣으므로, 가짜 사이트에서 받은 서명은
// 진짜 서버에서 거부된다. 이 서비스에서는 키 파일(또는 백업 비밀번호) 다음의 2차 인증으로 쓴다.
//
// 지원: ES256(P-256, COSE -7), EdDSA(Ed25519, COSE -8). 사용자 검증(UV) 필수.
// 증명(attestation)은 검증하지 않는다("none"과 동일하게 취급): 인증기 제조사 신뢰 체인을 운영하지 않는 대신
// 등록은 이미 인증된 세션에서만 허용한다.
package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	AlgES256 = -7
	AlgEdDSA = -8

	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

var ErrVerify = errors.New("webauthn: verification failed")

// RP 는 신뢰 당사자(이 서버) 설정.
type RP struct {
	ID     string // 예: "wiki.example.com" (origin 의 호스트)
	Origin string // 예: "https://wiki.example.com"
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClientData(raw []byte, typ string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("%w: client data", ErrVerify)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || cd.Type != typ || cd.Origin != rp.Origin || cd.CrossOrigin ||
		subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fmt.Errorf("%w: client data mismatch (type/challenge/origin)", ErrVerify)
	}
	return nil
}

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	credID    []byte
	coseKey   map[any]any
}

func parseAuthData(b []byte, wantCred bool) (*authData, error) {
	if len(b) < 37 {
		return nil, fmt.Errorf("%w: short authenticator data", ErrVerify)
	}
	ad := &authData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, fmt.Errorf("%w: short attested credential data", ErrVerify)
		}
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n < 16 || n > 1023 || len(rest) < n {
			return nil, fmt.Errorf("%w: bad credential id", ErrVerify)
		}
		ad.credID, rest = append([]byte(nil), rest[:n]...), rest[n:]
		k, tail, err := decodeCBOR(rest)
		if err != nil {
			return nil, err
		}
		m, ok := k.(map[any]any)
		if !ok {
			return nil, fmt.Errorf("%w: COSE key", ErrVerify)
		}
		ad.coseKey, rest = m, tail
	} else if wantCred {
		return nil, fmt.Errorf("%w: no attested credential", ErrVerify)
	}
	_ = rest // 확장(ED) 데이터는 사용하지 않음
	return ad, nil
}

func (rp RP) checkAuthData(ad *authData) error {
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad.rpIDHash, want[:]) != 1 {
		return fmt.Errorf("%w: rpId hash", ErrVerify)
	}
	if ad.flags&flagUP == 0 || ad.flags&flagUV == 0 {
		return fmt.Errorf("%w: user presence and verification required", ErrVerify)
	}
	return nil
}

func intKey(m map[any]any, k int64) (int64, bool) {
	v, ok := m[k].(int64)
	return v, ok
}

func bytesKey(m map[any]any, k int64) ([]byte, bool) {
	v, ok := m[k].([]byte)
	return v, ok
}

// parseCOSE 는 COSE 키를 (알고리즘, 공개키 바이트)로 변환한다.
func parseCOSE(m map[any]any) (alg int, pub []byte, err error) {
	kty, _ := intKey(m, 1)
	a, _ := intKey(m, 3)
	crv, _ := intKey(m, -1)
	x, okx := bytesKey(m, -2)
	switch {
	case kty == 2 && a == AlgES256 && crv == 1 && okx: // EC2, P-256
		y, oky := bytesKey(m, -3)
		if !oky || len(x) != 32 || len(y) != 32 {
			break
		}
		pt := append(append([]byte{4}, x...), y...)
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt); err != nil {
			return 0, nil, fmt.Errorf("%w: invalid P-256 point", ErrVerify)
		}
		return AlgES256, pt, nil
	case kty == 1 && a == AlgEdDSA && crv == 6 && okx && len(x) == ed25519.PublicKeySize: // OKP, Ed25519
		return AlgEdDSA, append([]byte(nil), x...), nil
	}
	return 0, nil, fmt.Errorf("%w: unsupported credential key (ES256 or Ed25519 required)", ErrVerify)
}

// Registration 은 등록 결과.
type Registration struct {
	CredentialID []byte
	Alg          int
	PublicKey    []byte
	SignCount    uint32
}

// VerifyRegistration 은 navigator.credentials.create() 응답을 검증한다.
func (rp RP) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte) (*Registration, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, _, err := decodeCBOR(attestationObject)
	if err != nil {
		return nil, err
	}
	att, ok := v.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("%w: attestation object", ErrVerify)
	}
	raw, ok := att["authData"].([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: authData", ErrVerify)
	}
	ad, err := parseAuthData(raw, true)
	if err != nil {
		return nil, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return nil, err
	}
	alg, pub, err := parseCOSE(ad.coseKey)
	if err != nil {
		return nil, err
	}
	return &Registration{CredentialID: ad.credID, Alg: alg, PublicKey: pub, SignCount: ad.signCount}, nil
}

// VerifyAssertion 은 navigator.credentials.get() 응답을 검증하고 서명 카운터를 반환한다.
func (rp RP) VerifyAssertion(challenge []byte, alg int, pub, clientDataJSON, authenticatorData, signature []byte) (uint32, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	ad, err := parseAuthData(authenticatorData, false)
	if err != nil {
		return 0, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return 0, err
	}
	cdh := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authenticatorData...), cdh[:]...)
	switch alg {
	case AlgES256:
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
		if err != nil {
			return 0, ErrVerify
		}
		h := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(k, h[:], signature) {
			return 0, ErrVerify
		}
	case AlgEdDSA:
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, signed, signature) {
			return 0, ErrVerify
		}
	default:
		return 0, ErrVerify
	}
	return ad.signCount, nil
}
