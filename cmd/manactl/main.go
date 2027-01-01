// manactl 은 운영/개발용 관리 도구다. 서버가 멈춘 상태에서 실행한다.
//
//	manactl init        -data DIR                       서버 키링 생성
//	manactl devcert     -data DIR                       개발용 localhost TLS 인증서 생성
//	manactl keygen      -data DIR -user ID -out F       키 파일(.mbkey) + 공개키(.pub) 생성 (클라이언트 측 생성과 동일)
//	manactl verify      -data DIR [-checkpoint-dir D]   체크포인트·MAC 체인·이벤트 재생·데이터 키 정합 전체 검증(읽기 전용)
//	manactl repair      -data DIR                       끊긴 마지막 레코드의 바이트만 잘라냄(변조는 복구하지 않음)
//	manactl snapshot    -data DIR                       상태 스냅샷 기록(기동 시간 단축)
//	manactl rotate      -data DIR                       새 키 epoch 로 순환 + 저장소·감사 로그·데이터 키 파일 전체 재암호화
//	manactl drop-epoch  -data DIR -epoch N              더 이상 쓰이지 않는 epoch 키 영구 폐기(이전 백업의 암호학적 파기)
//	manactl audit-prune -data DIR -keep-months N        보존 기간이 지난 월별 감사 로그 파일 삭제
//
// 패스프레이즈는 -passphrase-file 또는 표준 입력으로 받는다.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/checkpoint"
	"manaboard/internal/cli"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/doc"
	"manaboard/internal/event"
	"manaboard/internal/keyring"
	"manaboard/internal/keystore"
	"manaboard/internal/server"
	"manaboard/internal/store"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

var (
	data     *string
	passFile *string
	cpDirs   listFlag
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	data = fs.String("data", "data", "데이터 디렉터리")
	passFile = fs.String("passphrase-file", "", "패스프레이즈 파일 (없으면 표준 입력)")
	fs.Var(&cpDirs, "checkpoint-dir", "추가 체크포인트 위치")
	user := fs.String("user", "", "사용자 ID (keygen)")
	out := fs.String("out", "", "출력 파일 경로 (keygen)")
	epoch := fs.Uint("epoch", 0, "폐기할 epoch (drop-epoch)")
	keep := fs.Int("keep-months", 24, "감사 로그 보존 개월 수 (audit-prune)")
	fs.Parse(os.Args[2:])

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit()
	case "devcert":
		err = server.WriteDevCert(filepath.Join(*data, "dev-cert.pem"), filepath.Join(*data, "dev-key.pem"))
	case "keygen":
		err = cmdKeygen(*user, *out)
	case "verify":
		err = cmdVerify()
	case "repair":
		err = withKeyring(func(kr *keyring.Keyring, _ []byte) error {
			n, err := store.RepairTornTail(filepath.Join(*data, "store.mbs"), kr.DataKeys("store"))
			if err == nil {
				fmt.Printf("removed %d bytes of a torn final record\n", n)
			}
			return err
		})
	case "snapshot":
		err = cmdSnapshot()
	case "rotate":
		err = cmdRotate()
	case "drop-epoch":
		err = cmdDropEpoch(uint32(*epoch))
	case "audit-prune":
		var removed []string
		removed, err = audit.Prune(filepath.Join(*data, "audit"), *keep, time.Now())
		for _, r := range removed {
			fmt.Println("removed", r)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: manactl {init|devcert|keygen|verify|repair|snapshot|rotate|drop-epoch|audit-prune} [flags]")
	os.Exit(2)
}

func passphrase(prompt string) ([]byte, error) { return cli.ReadPassphrase(*passFile, prompt) }

func withKeyring(fn func(kr *keyring.Keyring, pass []byte) error) error {
	p, err := passphrase("키링 패스프레이즈")
	if err != nil {
		return err
	}
	defer clear(p)
	kr, err := keyring.Open(filepath.Join(*data, "keyring.mbk"), p)
	if err != nil {
		return err
	}
	defer kr.Close()
	return fn(kr, p)
}

func cmdInit() error {
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	p, err := passphrase("새 키링 패스프레이즈(20바이트 이상)")
	if err != nil {
		return err
	}
	defer clear(p)
	kr, err := keyring.Create(filepath.Join(*data, "keyring.mbk"), p)
	if err != nil {
		return err
	}
	defer kr.Close()
	fmt.Println("keyring created; server id:", kr.ServerID)
	return nil
}

func serverID() (string, error) {
	b, err := os.ReadFile(filepath.Join(*data, "keyring.mbk"))
	if err != nil {
		return "", err
	}
	var f struct {
		ServerID string `json:"server_id"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.ServerID == "" {
		return "", errors.New("malformed keyring")
	}
	return f.ServerID, nil
}

func cmdKeygen(user, out string) error {
	if user == "" || out == "" {
		return errors.New("-user and -out are required")
	}
	sid, err := serverID()
	if err != nil {
		return err
	}
	p, err := passphrase("키 파일 패스프레이즈")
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
	if err := writeNew(out+".pub", []byte(base64.StdEncoding.EncodeToString(pub.Bytes())+"\n")); err != nil {
		return err
	}
	fmt.Println("key file:", out)
	fmt.Println("public key:", out+".pub")
	fmt.Println("key id:", keyfile.KeyID(pub))
	return nil
}

// cmdVerify 는 서버 기동과 같은 검증을 쓰기 없이 수행한다.
func cmdVerify() error {
	return withKeyring(func(kr *keyring.Keyring, _ []byte) error {
		sk, err := kr.SigningKey()
		if err != nil {
			return err
		}
		dirs := append([]string{*data}, cpDirs...)
		cps, err := checkpoint.Load(dirs, sk.Public(), kr.ServerID)
		if err != nil {
			return err
		}
		ver, err := checkpoint.NewVerifier(cps)
		if err != nil {
			return err
		}
		kinds := map[store.Kind]int{}
		l, err := store.Open(filepath.Join(*data, "store.mbs"), kr.DataKeys("store"), func(r store.Record) error {
			kinds[r.Kind]++
			return ver.Check(r)
		})
		if err != nil {
			return err
		}
		defer l.Close()
		seq, head := l.Head()
		if err := ver.Finish(seq); err != nil {
			return err
		}
		ks, err := keystore.Open(filepath.Join(*data, "keys.mbk"), kr.KeystoreSealer())
		if err != nil {
			return err
		}
		h, err := passhash.New(kr.Key("passhash").Bytes())
		if err != nil {
			return err
		}
		reg, err := auth.NewRegistry(h, ks)
		if err != nil {
			return err
		}
		if _, err := event.Load(l, []event.Component{doc.NewStore(ks, filepath.Join(*data, "blobs")), reg, acl.NewPolicy(), ks}); err != nil {
			return err
		}
		fmt.Printf("ok: %d records, head seq=%d mac=%x…, %d checkpoints matched, last snapshot seq=%d\n", seq, seq, head[:8], ver.Matched(), l.LastSnapshot())
		for k, n := range kinds {
			fmt.Printf("  kind %#04x: %d\n", uint16(k), n)
		}
		fmt.Printf("  key epochs in use: %v (current %d)\n", keys(l.Epochs()), kr.CurrentEpoch())
		return nil
	})
}

func keys(m map[uint32]bool) []uint32 {
	var out []uint32
	for k := range m {
		out = append(out, k)
	}
	return out
}

func openApp() (*app.App, error) {
	p, err := passphrase("키링 패스프레이즈")
	if err != nil {
		return nil, err
	}
	defer clear(p)
	return app.Open(app.Config{DataDir: *data, CheckpointDirs: cpDirs, Origin: "https://localhost", Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))}, p)
}

func cmdSnapshot() error {
	a, err := openApp()
	if err != nil {
		return err
	}
	defer a.Close()
	seq, err := a.Journal.Snapshot()
	if err == nil {
		fmt.Println("snapshot written at seq", seq)
	}
	return err
}

// cmdRotate 는 새 epoch 를 만들고 모든 암호화 데이터를 새 키로 다시 쓴다. 이전 파일은 *.pre-rotate-<시각> 으로 남는다
// (검증 후 운영자가 지우고 drop-epoch 로 이전 키를 폐기한다).
func cmdRotate() error {
	p, err := passphrase("키링 패스프레이즈")
	if err != nil {
		return err
	}
	defer clear(p)
	krPath := filepath.Join(*data, "keyring.mbk")
	e, err := keyring.Rotate(krPath, p)
	if err != nil {
		return err
	}
	kr, err := keyring.Open(krPath, p)
	if err != nil {
		return err
	}
	defer kr.Close()
	stamp := time.Now().UTC().Format("20060102T150405Z")

	// 1) 데이터 키 파일을 새 epoch 로 다시 봉인
	ks, err := keystore.Open(filepath.Join(*data, "keys.mbk"), kr.KeystoreSealer())
	if err != nil {
		return err
	}
	if err := ks.Resave(); err != nil {
		return err
	}
	// 2) 저장소 전체 재암호화 + rebase 체크포인트
	rewrite := func(path string, ks store.KeySource) ([64]byte, [64]byte, uint64, error) {
		tmp := path + ".rotating"
		oldH, newH, n, err := store.Rewrite(path, tmp, ks)
		if err != nil {
			os.Remove(tmp)
			return oldH, newH, 0, err
		}
		if err := os.Rename(path, path+".pre-rotate-"+stamp); err != nil {
			return oldH, newH, 0, err
		}
		return oldH, newH, n, os.Rename(tmp, path)
	}
	storePath := filepath.Join(*data, "store.mbs")
	if _, err := os.Stat(storePath); err == nil {
		oldH, newH, n, err := rewrite(storePath, kr.DataKeys("store"))
		if err != nil {
			return err
		}
		sk, err := kr.SigningKey()
		if err != nil {
			return err
		}
		cp, err := checkpoint.Sign(sk, checkpoint.Body{Server: kr.ServerID, Seq: n, Head: checkpoint.HeadHex(newH), Time: time.Now().UTC(),
			RebaseFromSeq: n, RebaseFromHead: checkpoint.HeadHex(oldH)})
		if err != nil {
			return err
		}
		if err := checkpoint.Append(append([]string{*data}, cpDirs...), cp); err != nil {
			return err
		}
		fmt.Printf("store re-encrypted: %d records\n", n)
	}
	// 3) 감사 로그 파일들
	matches, _ := filepath.Glob(filepath.Join(*data, "audit", "audit-*.mbs"))
	for _, m := range matches {
		if _, _, n, err := rewrite(m, kr.DataKeys("audit")); err != nil {
			return fmt.Errorf("%s: %w", m, err)
		} else {
			fmt.Printf("%s re-encrypted: %d records\n", filepath.Base(m), n)
		}
	}
	fmt.Printf("rotated to epoch %d. Verify with `manactl verify`, delete *.pre-rotate-%s files and backups made with the old epoch, then run `manactl drop-epoch -epoch %d`.\n", e, stamp, e-1)
	return nil
}

func cmdDropEpoch(epoch uint32) error {
	if epoch == 0 {
		return errors.New("-epoch is required")
	}
	return withKeyring(func(kr *keyring.Keyring, p []byte) error {
		inUse := map[uint32]bool{}
		files := []struct {
			path string
			ks   store.KeySource
		}{{filepath.Join(*data, "store.mbs"), kr.DataKeys("store")}}
		matches, _ := filepath.Glob(filepath.Join(*data, "audit", "audit-*.mbs"))
		for _, m := range matches {
			files = append(files, struct {
				path string
				ks   store.KeySource
			}{m, kr.DataKeys("audit")})
		}
		for _, f := range files {
			if _, err := os.Stat(f.path); err != nil {
				continue
			}
			l, err := store.Open(f.path, f.ks, nil)
			if err != nil {
				return err
			}
			for e := range l.Epochs() {
				inUse[e] = true
			}
			l.Close()
		}
		var kf struct {
			Epoch uint32 `json:"epoch"`
		}
		if b, err := os.ReadFile(filepath.Join(*data, "keys.mbk")); err == nil && json.Unmarshal(b, &kf) == nil {
			inUse[kf.Epoch] = true
		}
		if err := keyring.Drop(filepath.Join(*data, "keyring.mbk"), p, epoch, inUse); err != nil {
			return err
		}
		fmt.Printf("epoch %d destroyed\n", epoch)
		return nil
	})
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
