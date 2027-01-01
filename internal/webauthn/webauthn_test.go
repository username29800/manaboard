package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"sort"
	"testing"
)

// --- 테스트용 최소 CBOR 인코더 ---

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
}

func enc(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return cborHead(0, uint64(x))
		}
		return cborHead(1, uint64(-1-x))
	case []byte:
		return append(cborHead(2, uint64(len(x))), x...)
	case string:
		return append(cborHead(3, uint64(len(x))), x...)
	case map[any]any:
		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return string(enc(keys[i])) < string(enc(keys[j])) })
		out := cborHead(5, uint64(len(x)))
		for _, k := range keys {
			out = append(out, enc(k)...)
			out = append(out, enc(x[k])...)
		}
		return out
	}
	panic("unsupported")
}

// --- 가상 인증기 ---

type authenticator struct {
	rp     RP
	credID []byte
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	count  uint32
}

func (a *authenticator) coseKey() map[any]any {
	if a.ed != nil {
		return map[any]any{1: 1, 3: AlgEdDSA, -1: 6, -2: []byte(a.ed.Public().(ed25519.PublicKey))}
	}
	b, _ := a.ec.PublicKey.Bytes()
	return map[any]any{1: 2, 3: AlgES256, -1: 1, -2: b[1:33], -3: b[33:]}
}

func (a *authenticator) authData(flags byte, withCred bool) []byte {
	h := sha256.Sum256([]byte(a.rp.ID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if withCred {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(out, a.credID...)
		out = append(out, enc(a.coseKey())...)
	}
	return out
}

func clientDataJSON(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin, "crossOrigin": false})
	return b
}

func (a *authenticator) sign(msg []byte) []byte {
	if a.ed != nil {
		return ed25519.Sign(a.ed, msg)
	}
	h := sha256.Sum256(msg)
	s, _ := ecdsa.SignASN1(rand.Reader, a.ec, h[:])
	return s
}

func newAuth(rp RP, ed bool) *authenticator {
	a := &authenticator{rp: rp, credID: make([]byte, 32)}
	rand.Read(a.credID)
	if ed {
		_, a.ed, _ = ed25519.GenerateKey(rand.Reader)
	} else {
		a.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return a
}

func TestRegisterAndAssert(t *testing.T) {
	rp := RP{ID: "wiki.test", Origin: "https://wiki.test"}
	for _, ed := range []bool{false, true} {
		a := newAuth(rp, ed)
		ch := make([]byte, 32)
		rand.Read(ch)
		att := enc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": a.authData(flagUP|flagUV|flagAT, true)})
		reg, err := rp.VerifyRegistration(ch, clientDataJSON("webauthn.create", ch, rp.Origin), att)
		if err != nil {
			t.Fatalf("ed=%v register: %v", ed, err)
		}
		if string(reg.CredentialID) != string(a.credID) {
			t.Fatal("credential id mismatch")
		}

		assert := func(origin string, flags byte, tamper bool) error {
			ch := make([]byte, 32)
			rand.Read(ch)
			a.count++
			ad := a.authData(flags, false)
			cd := clientDataJSON("webauthn.get", ch, origin)
			h := sha256.Sum256(cd)
			sig := a.sign(append(append([]byte(nil), ad...), h[:]...))
			if tamper {
				sig[len(sig)-1] ^= 1
			}
			n, err := rp.VerifyAssertion(ch, reg.Alg, reg.PublicKey, cd, ad, sig)
			if err == nil && n != a.count {
				t.Fatalf("counter = %d", n)
			}
			return err
		}
		if err := assert(rp.Origin, flagUP|flagUV, false); err != nil {
			t.Fatalf("ed=%v valid assertion rejected: %v", ed, err)
		}
		if assert("https://phish.test", flagUP|flagUV, false) == nil {
			t.Fatal("assertion from another origin accepted (phishing)")
		}
		if assert(rp.Origin, flagUP, false) == nil {
			t.Fatal("assertion without user verification accepted")
		}
		if assert(rp.Origin, flagUP|flagUV, true) == nil {
			t.Fatal("tampered signature accepted")
		}
	}
}

func TestRegistrationRejects(t *testing.T) {
	rp := RP{ID: "wiki.test", Origin: "https://wiki.test"}
	a := newAuth(rp, false)
	ch := []byte("0123456789abcdef0123456789abcdef")
	good := a.authData(flagUP|flagUV|flagAT, true)
	att := func(ad []byte) []byte {
		return enc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": ad})
	}
	if _, err := rp.VerifyRegistration([]byte("other challenge value 0123456789"), clientDataJSON("webauthn.create", ch, rp.Origin), att(good)); err == nil {
		t.Error("wrong challenge accepted")
	}
	if _, err := rp.VerifyRegistration(ch, clientDataJSON("webauthn.get", ch, rp.Origin), att(good)); err == nil {
		t.Error("wrong type accepted")
	}
	other := RP{ID: "evil.test", Origin: rp.Origin}
	if _, err := other.VerifyRegistration(ch, clientDataJSON("webauthn.create", ch, rp.Origin), att(good)); err == nil {
		t.Error("wrong rpId accepted")
	}
	if _, err := rp.VerifyRegistration(ch, clientDataJSON("webauthn.create", ch, rp.Origin), att(good[:40])); err == nil {
		t.Error("truncated authData accepted")
	}
}

func FuzzCBOR(f *testing.F) {
	f.Add(enc(map[any]any{"fmt": "none", 1: []byte{1, 2}, -3: "x"}))
	f.Add([]byte{0x9f, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		decodeCBOR(b) // 패닉·무한 루프가 없어야 한다
	})
}

func FuzzAuthData(f *testing.F) {
	rp := RP{ID: "wiki.test", Origin: "https://wiki.test"}
	f.Add(newAuth(rp, true).authData(flagUP|flagUV|flagAT, true))
	f.Fuzz(func(t *testing.T, b []byte) {
		if ad, err := parseAuthData(b, true); err == nil {
			parseCOSE(ad.coseKey)
		}
	})
}
