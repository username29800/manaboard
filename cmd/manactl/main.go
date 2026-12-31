// manactl 은 운영/개발용 관리 도구다.
//
//	manactl init    -data DIR [-passphrase-file F]   서버 키링 생성
//	manactl devcert -data DIR                        개발용 localhost TLS 인증서 생성
//	manactl keygen  -data DIR -user ID -out F [-passphrase-file F]
//	                                                 키 파일(.mbkey) + 공개키(.pub) 생성 (클라이언트 측 생성과 동일)
//	manactl verify  -data DIR [-passphrase-file F]   저장소 무결성(HMAC 체인) + 이벤트 재생 전체 검증
//	manactl repair  -data DIR [-passphrase-file F]   끊긴 마지막 레코드의 바이트만 잘라냄(변조는 복구하지 않음)
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
	"manaboard/internal/cli"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/keyring"
	"manaboard/internal/server"
	"manaboard/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	data := fs.String("data", "data", "데이터 디렉터리")
	passFile := fs.String("passphrase-file", "", "패스프레이즈 파일 (없으면 표준 입력)")
	user := fs.String("user", "", "사용자 ID (keygen)")
	out := fs.String("out", "", "출력 파일 경로 (keygen)")
	fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(*data, *passFile)
	case "devcert":
		err = server.WriteDevCert(filepath.Join(*data, "dev-cert.pem"), filepath.Join(*data, "dev-key.pem"))
	case "keygen":
		err = cmdKeygen(*data, *user, *out, *passFile)
	case "verify":
		err = cmdVerify(*data, *passFile)
	case "repair":
		err = cmdRepair(*data, *passFile)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: manactl {init|devcert|keygen|verify|repair} [flags]")
	os.Exit(2)
}

func cmdInit(data, passFile string) error {
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	p, err := cli.ReadPassphrase(passFile, "새 키링 패스프레이즈(20바이트 이상)")
	if err != nil {
		return err
	}
	defer clear(p)
	kr, err := keyring.Create(filepath.Join(data, "keyring.mbk"), p)
	if err != nil {
		return err
	}
	defer kr.Close()
	fmt.Println("keyring created; server id:", kr.ServerID)
	return nil
}

// serverID 는 키링 파일의 평문 server_id 를 읽는다(패스프레이즈 불필요).
func serverID(data string) (string, error) {
	b, err := os.ReadFile(filepath.Join(data, "keyring.mbk"))
	if err != nil {
		return "", err
	}
	var f struct {
		ServerID string `json:"server_id"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.ServerID == "" {
		return "", fmt.Errorf("malformed keyring")
	}
	return f.ServerID, nil
}

func cmdKeygen(data, user, out, passFile string) error {
	if user == "" || out == "" {
		return fmt.Errorf("-user and -out are required")
	}
	sid, err := serverID(data)
	if err != nil {
		return err
	}
	p, err := cli.ReadPassphrase(passFile, "키 파일 패스프레이즈")
	if err != nil {
		return err
	}
	defer clear(p)
	text, pub, err := keyfile.Create(sid, user, p)
	if err != nil {
		return err
	}
	if err := writeNew(out, []byte(text)); err != nil {
		return err
	}
	pubPath := out + ".pub"
	if err := writeNew(pubPath, []byte(base64.StdEncoding.EncodeToString(pub.Bytes())+"\n")); err != nil {
		return err
	}
	fmt.Println("key file:", out)
	fmt.Println("public key:", pubPath)
	fmt.Println("key id:", keyfile.KeyID(pub))
	return nil
}

func openKeyring(data, passFile string) (*keyring.Keyring, error) {
	p, err := cli.ReadPassphrase(passFile, "키링 패스프레이즈")
	if err != nil {
		return nil, err
	}
	defer clear(p)
	return keyring.Open(filepath.Join(data, "keyring.mbk"), p)
}

func cmdVerify(data, passFile string) error {
	kr, err := openKeyring(data, passFile)
	if err != nil {
		return err
	}
	defer kr.Close()
	// 서버 기동과 같은 재생 경로를 거쳐, 체인뿐 아니라 이벤트 내용까지 검증한다.
	hasher, err := passhash.New(kr.Key("passhash").Bytes())
	if err != nil {
		return err
	}
	reg, err := auth.NewRegistry(hasher)
	if err != nil {
		return err
	}
	apply := event.Replay(reg, acl.NewPolicy())
	kinds := map[store.Kind]int{}
	l, err := store.Open(filepath.Join(data, "store.mbs"), kr.Key("store/enc"), kr.Key("store/mac"), func(r store.Record) error {
		kinds[r.Kind]++
		return apply(r)
	})
	if err != nil {
		return err
	}
	defer l.Close()
	seq, head := l.Head()
	fmt.Printf("ok: %d records, head seq=%d mac=%x\n", seq, seq, head[:16])
	for k, n := range kinds {
		fmt.Printf("  kind %#04x: %d\n", uint16(k), n)
	}
	return nil
}

func cmdRepair(data, passFile string) error {
	kr, err := openKeyring(data, passFile)
	if err != nil {
		return err
	}
	defer kr.Close()
	n, err := store.RepairTornTail(filepath.Join(data, "store.mbs"), kr.Key("store/enc"), kr.Key("store/mac"))
	if err != nil {
		return err
	}
	if n == 0 {
		fmt.Println("nothing to repair")
	} else {
		fmt.Printf("removed %d bytes of a torn final record\n", n)
	}
	return nil
}
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
