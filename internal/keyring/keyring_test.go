package keyring

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestCreateRotateDrop(t *testing.T) {
	if testing.Short() {
		t.Skip("PBKDF2 1M iterations per key")
	}
	path := filepath.Join(t.TempDir(), "keyring.mbk")
	pass := []byte("operator passphrase for tests")
	kr, err := Create(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	pepper := kr.Key("passhash").Bytes()
	sk1, _ := kr.SigningKey()
	e1enc, _, _ := kr.DataKeys("store").Keys(1)

	if _, err := Open(path, []byte("wrong passphrase value!!")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	e, err := Rotate(path, pass)
	if err != nil || e != 2 {
		t.Fatalf("rotate: %d %v", e, err)
	}
	kr2, err := Open(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	if kr2.CurrentEpoch() != 2 || !bytes.Equal(kr2.Key("passhash").Bytes(), pepper) {
		t.Fatal("rotation must keep base keys and switch the current epoch")
	}
	sk2, _ := kr2.SigningKey()
	if !sk1.Public().Equal(sk2.Public()) {
		t.Fatal("server signing identity changed on rotation")
	}
	if k, _, ok := kr2.DataKeys("store").Keys(1); !ok || !bytes.Equal(k.Bytes(), e1enc.Bytes()) {
		t.Fatal("old epoch must stay readable until dropped")
	}
	if err := Drop(path, pass, 1, map[uint32]bool{1: true}); err == nil {
		t.Fatal("dropped an epoch still in use")
	}
	if err := Drop(path, pass, 2, nil); err == nil {
		t.Fatal("dropped the current epoch")
	}
	if err := Drop(path, pass, 1, map[uint32]bool{2: true}); err != nil {
		t.Fatal(err)
	}
	kr3, _ := Open(path, pass)
	if _, _, ok := kr3.DataKeys("store").Keys(1); ok {
		t.Fatal("dropped epoch still present")
	}
}
