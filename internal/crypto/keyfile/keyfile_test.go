package keyfile

import (
	"strings"
	"testing"
)

func TestCreateOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("PBKDF2 1M iterations")
	}
	text, pub, err := Create("srv-1", "alice", []byte("key file passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	k, meta, err := Open(text, []byte("key file passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(pub) || meta.UserID != "alice" || meta.ServerID != "srv-1" {
		t.Fatal("opened key file does not match")
	}
	if _, _, err := Open(text, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// 메타데이터(사용자 ID) 바꿔치기 시 열리면 안 된다.
	forged := strings.Replace(text, "a", "b", 1)
	if _, _, err := Open(forged, []byte("key file passphrase")); err == nil {
		t.Fatal("tampered key file accepted")
	}
}

func FuzzDearmor(f *testing.F) {
	f.Add(header + "\neyJtZXRhIjp7fX0=\n" + footer)
	f.Add("garbage")
	f.Fuzz(func(t *testing.T, s string) {
		dearmor(s) // 패닉이 없어야 한다
	})
}

func TestCreatePair(t *testing.T) {
	kt, ut, pub, err := CreatePair("srv-1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	k, meta, err := OpenPair(kt, ut)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(pub) || meta.UserID != "alice" || meta.Unlock != UnlockFile {
		t.Fatal("opened pair does not match")
	}
	if m, err := Inspect(kt); err != nil || m.Unlock != UnlockFile || m.KeyID != KeyID(pub) {
		t.Fatalf("inspect: %+v %v", m, err)
	}
	// 잠금 파일로 여는 키는 패스프레이즈로 열 수 없다(빈 문자열·임의 값 모두)
	if _, _, err := Open(kt, []byte("")); err != ErrNeedUnlockFile {
		t.Fatalf("passphrase open: %v", err)
	}
	// 다른 키 파일의 잠금 파일은 거부된다
	_, ut2, _, _ := CreatePair("srv-1", "alice")
	if _, _, err := OpenPair(kt, ut2); err != ErrUnlockMismatch {
		t.Fatalf("other unlock file: %v", err)
	}
	// 짝 정보를 맞춰 위조해도 비밀이 다르면 열리지 않는다
	raw, _ := dearmorWith(unlockHeader, unlockFooter, ut2)
	forged := strings.Replace(string(raw), keyIDOf(t, ut2), meta.KeyID, 1)
	if _, _, err := OpenPair(kt, armorWith(unlockHeader, unlockFooter, []byte(forged))); err == nil {
		t.Fatal("forged unlock file opened the key")
	}
	// 메타데이터에서 잠금 방식을 지우면(패스프레이즈 키로 위장) 열리지 않는다
	body, _ := dearmor(kt)
	plain := strings.Replace(string(body), `,"unlock":"file"`, "", 1)
	if _, _, err := OpenPair(armor([]byte(plain)), ut); err != ErrNeedPassphrase {
		t.Fatalf("stripped unlock mode: %v", err)
	}
	// 키 파일을 잠금 파일 자리에, 잠금 파일을 키 파일 자리에 주면 형식 오류
	if _, _, err := OpenPair(ut, kt); err == nil {
		t.Fatal("swapped files accepted")
	}
}

func keyIDOf(t *testing.T, unlockText string) string {
	t.Helper()
	raw, err := dearmorWith(unlockHeader, unlockFooter, unlockText)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(raw), `"kid":"`)
	rest := string(raw)[i+7:]
	return rest[:strings.IndexByte(rest, '"')]
}

func TestPassphraseKeyRejectsUnlockFile(t *testing.T) {
	if testing.Short() {
		t.Skip("PBKDF2 1M iterations")
	}
	kt, _, _ := Create("srv-1", "bob", []byte("key file passphrase"))
	_, ut, _, _ := CreatePair("srv-1", "bob")
	if _, _, err := OpenPair(kt, ut); err != ErrNeedPassphrase {
		t.Fatalf("got %v", err)
	}
}

func FuzzOpenPair(f *testing.F) {
	kt, ut, _, _ := CreatePair("srv", "fuzz")
	f.Add(kt, ut)
	f.Add(header+"\n"+footer, unlockHeader+"\n"+unlockFooter)
	f.Add("garbage", "garbage")
	f.Fuzz(func(t *testing.T, k, u string) {
		Inspect(k)     // 패닉이 없어야 한다
		OpenPair(k, u) // 패닉이 없어야 한다(패스프레이즈 키는 PBKDF2 전에 거부)
	})
}
