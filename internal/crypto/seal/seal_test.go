package seal

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k := NewKey()
	ct, err := k.Seal("doc", []byte("hdr"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.Open("doc", []byte("hdr"), ct)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("round trip failed: %q %v", pt, err)
	}
	cases := map[string]func() error{
		"wrong purpose": func() error { _, e := k.Open("other", []byte("hdr"), ct); return e },
		"wrong aad":     func() error { _, e := k.Open("doc", []byte("hdX"), ct); return e },
		"wrong key":     func() error { _, e := NewKey().Open("doc", []byte("hdr"), ct); return e },
		"tampered": func() error {
			b := bytes.Clone(ct)
			b[len(b)-1] ^= 1
			_, e := k.Open("doc", []byte("hdr"), b)
			return e
		},
		"truncated": func() error { _, e := k.Open("doc", []byte("hdr"), ct[:Overhead-1]); return e },
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s: expected failure", name)
		}
	}
}

func TestSealIsRandomized(t *testing.T) {
	k := NewKey()
	a, _ := k.Seal("p", nil, []byte("x"))
	b, _ := k.Seal("p", nil, []byte("x"))
	if bytes.Equal(a, b) {
		t.Fatal("identical ciphertexts for identical plaintexts")
	}
}

func TestDeriveSeparatesKeys(t *testing.T) {
	k := NewKey()
	if bytes.Equal(k.Derive("a").Bytes(), k.Derive("b").Bytes()) {
		t.Fatal("derived keys collide")
	}
	if !bytes.Equal(k.Derive("a").Bytes(), k.Derive("a").Bytes()) {
		t.Fatal("derive is not deterministic")
	}
}

func TestPassphrase(t *testing.T) {
	if testing.Short() {
		t.Skip("PBKDF2 1M iterations")
	}
	ct, err := SealWithPassphrase([]byte("correct horse"), "keyfile", []byte("uid"), []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := OpenWithPassphrase([]byte("correct horse"), "keyfile", []byte("uid"), ct)
	if err != nil || string(pt) != "seed" {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := OpenWithPassphrase([]byte("wrong"), "keyfile", []byte("uid"), ct); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// 반복 횟수 하향 조작 거부
	b := bytes.Clone(ct)
	b[4], b[5], b[6], b[7] = 0, 0, 0, 1
	if _, err := OpenWithPassphrase([]byte("correct horse"), "keyfile", []byte("uid"), b); err == nil {
		t.Fatal("downgraded iteration count accepted")
	}
}
