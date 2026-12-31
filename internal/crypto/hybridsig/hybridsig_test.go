package hybridsig

import (
	"bytes"
	"testing"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("challenge")
	sig, err := k.Sign("auth", msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), "auth", msg, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if Verify(k.Public(), "post", msg, sig) == nil {
		t.Fatal("signature accepted under a different purpose")
	}
	if Verify(k.Public(), "auth", []byte("other"), sig) == nil {
		t.Fatal("signature accepted for a different message")
	}
	// 각 구성 요소를 하나씩 훼손해도 거부되어야 한다.
	for _, i := range []int{1, SignatureSize - 1} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if Verify(k.Public(), "auth", msg, bad) == nil {
			t.Fatalf("tampered signature (byte %d) accepted", i)
		}
	}
}

func TestSerialization(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParseSeed(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(k2.Public()) {
		t.Fatal("seed round trip changed public key")
	}
	p, err := ParsePublicKey(k.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !p.Equal(k.Public()) || p.Fingerprint() != k.Public().Fingerprint() {
		t.Fatal("public key round trip mismatch")
	}
	if _, err := ParsePublicKey(k.Public().Bytes()[1:]); err == nil {
		t.Fatal("truncated public key accepted")
	}
}

func TestPurposeLimits(t *testing.T) {
	k, _ := Generate()
	if _, err := k.Sign("", nil); err == nil {
		t.Fatal("empty purpose accepted")
	}
	if _, err := k.Sign(string(make([]byte, MaxPurposeLen+1)), nil); err == nil {
		t.Fatal("over-long purpose accepted")
	}
}
