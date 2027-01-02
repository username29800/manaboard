// manactl 은 운영/개발용 관리 도구다. 서버가 멈춘 상태에서 실행한다.
//
//	manactl init        -data DIR                       서버 키링 생성
//	manactl devcert     -data DIR                       개발용 localhost TLS 인증서 생성
//	manactl keygen      -data DIR -user ID -out F [-pair]  키 파일(.mbkey) + 공개키(.pub) 생성 (클라이언트 측 생성과 동일)
//	                                                    -pair: 패스프레이즈 대신 잠금 파일(F 의 .mbunlock)로 여는 키
//	manactl add-account -data DIR -user ID [-pub F] [-password-file P]  승인 없이 활성 계정 + 공개키 등록(첫 관리자용)
//	manactl launch-script -data DIR [-config F] [-passphrase-file P] [-exe M] [-format sh|ps1] [-force]
//	                                                    DIR 에 이 데이터 폴더용 실행 스크립트(start-manaboard.sh 또는 .ps1) 작성
//	manactl verify      -data DIR [-checkpoint-dir D]   체크포인트·MAC 체인·이벤트 재생·데이터 키 정합 전체 검증(읽기 전용)
//	manactl repair      -data DIR                       끊긴 마지막 레코드의 바이트만 잘라냄(변조는 복구하지 않음)
//	manactl snapshot    -data DIR                       상태 스냅샷 기록(기동 시간 단축)
//	manactl rotate      -data DIR                       새 키 epoch 로 순환 + 저장소·감사 로그·데이터 키 파일 전체 재암호화
//	manactl drop-epoch  -data DIR -epoch N              더 이상 쓰이지 않는 epoch 키 영구 폐기(이전 백업의 암호학적 파기)
//	manactl audit-prune -data DIR -keep-months N        보존 기간이 지난 월별 감사 로그 파일 삭제
//	manactl backup      -data DIR -out B                서명된 백업 생성(키링 제외, 서버 중지 상태) — 실행 중이면 서버의 -backup-dir 사용
//	manactl verify-backup -from B -keyring K            백업 목록 서명·해시 + 내용(MAC 체인·재생) 전체 검증
//	manactl restore     -from B -data DIR [-keyring K]  검증된 백업을 빈 데이터 디렉터리로 복원(키링은 별도 매체에서 복사)
//	manactl gc-blobs    -data DIR                       전체 검증 후 어떤 문서도 가리키지 않는 첨부 파일 삭제
//	manactl migrate     -data DIR                       데이터 형식 버전 확인·올리기(필요하면 먼저 백업할 것)
//
// 파일로 받는 값(-passphrase-file, -pub, -password-file)은 파일을 주지 않으면 표준 입력에서 한 줄씩 읽는다.
// 여러 값을 파이프로 넣을 때는 명령이 묻는 순서대로 줄마다 하나씩 준다(add-account: 공개키, 백업 비밀번호,
// 키링 패스프레이즈). 표준 입력으로 준 값은 화면에 보이므로 비밀 값은 운영에서 권한 0600 파일로 준다.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/checkpoint"
	"manaboard/internal/cli"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/doc"
	"manaboard/internal/event"
	"manaboard/internal/fsutil"
	"manaboard/internal/keyring"
	"manaboard/internal/keystore"
	"manaboard/internal/notify"
	"manaboard/internal/server"
	"manaboard/internal/setup"
	"manaboard/internal/store"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

var (
	data     *string
	passFile *string
	cpDirs   listFlag
	krPath   *string
)

// keyringFile 은 -keyring 이 있으면 그것을, 없으면 DATA/keyring.mbk 를 쓴다.
func keyringFile() string {
	if *krPath != "" {
		return *krPath
	}
	return filepath.Join(*data, "keyring.mbk")
}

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
	krPath = fs.String("keyring", "", "키링 파일 경로 (기본: DATA/keyring.mbk)")
	from := fs.String("from", "", "백업 디렉터리 (verify-backup, restore)")
	pubFile := fs.String("pub", "", "공개키 파일 (add-account, keygen 이 만든 .pub; 없으면 표준 입력)")
	pwFile := fs.String("password-file", "", "새 계정의 백업 비밀번호 파일 (add-account; 없으면 표준 입력)")
	pair := fs.Bool("pair", false, "패스프레이즈 대신 잠금 파일(.mbunlock)로 여는 키 파일을 만든다 (keygen)")
	config := fs.String("config", "", "스크립트가 넘길 manaboard 설정 파일 (launch-script)")
	exePath := fs.String("exe", "", "manaboard 실행 파일 (launch-script; 기본: manactl 과 같은 폴더, 없으면 PATH)")
	format := fs.String("format", "", "스크립트 형식 sh | ps1 (launch-script; 기본: 이 OS 에 맞게)")
	force := fs.Bool("force", false, "이미 있는 스크립트를 덮어쓴다 (launch-script)")
	fs.Parse(os.Args[2:])

	var err error
	// 데이터를 읽거나 바꾸는 명령은 서버와 동시에 돌지 않도록 데이터 디렉터리를 잠근다(openApp 을 쓰는 명령은 app.Open 이 잠근다).
	switch os.Args[1] {
	case "verify", "repair", "rotate", "drop-epoch", "audit-prune", "gc-blobs", "migrate", "restore":
		if err := os.MkdirAll(*data, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		l, err := fsutil.LockDir(*data)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err, "— stop the server first")
			os.Exit(1)
		}
		defer l.Unlock()
	}
	switch os.Args[1] {
	case "init":
		err = cmdInit()
	case "devcert":
		err = server.WriteDevCert(filepath.Join(*data, "dev-cert.pem"), filepath.Join(*data, "dev-key.pem"))
	case "keygen":
		err = cmdKeygen(*user, *out, *pair)
	case "add-account":
		err = cmdAddAccount(*user, *pubFile, *pwFile)
	case "launch-script":
		err = cmdLaunchScript(*config, *exePath, *format, *force)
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
	case "backup":
		err = cmdBackup(*out)
	case "verify-backup":
		err = cmdVerifyBackup(*from)
	case "restore":
		err = cmdRestore(*from)
	case "gc-blobs":
		err = cmdGCBlobs()
	case "migrate":
		err = cmdMigrate()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: manactl {init|devcert|keygen|add-account|launch-script|verify|repair|snapshot|rotate|drop-epoch|audit-prune|backup|verify-backup|restore|gc-blobs|migrate} [flags]")
	os.Exit(2)
}

func passphrase(prompt string) ([]byte, error) { return cli.ReadPassphrase(*passFile, prompt) }

func withKeyring(fn func(kr *keyring.Keyring, pass []byte) error) error {
	p, err := passphrase("키링 패스프레이즈")
	if err != nil {
		return err
	}
	defer clear(p)
	kr, err := keyring.Open(keyringFile(), p)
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
	b, err := os.ReadFile(keyringFile())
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

func cmdKeygen(user, out string, pair bool) error {
	if user == "" || out == "" {
		return errors.New("-user and -out are required")
	}
	sid, err := serverID()
	if err != nil {
		return err
	}
	if pair {
		kt, ut, pub, err := keyfile.CreatePair(sid, user)
		if err != nil {
			return err
		}
		unlock := strings.TrimSuffix(out, ".mbkey") + ".mbunlock"
		if err := writeNew(out, []byte(kt)); err != nil {
			return err
		}
		if err := writeNew(unlock, []byte(ut)); err != nil {
			return err
		}
		if err := writeNew(out+".pub", []byte(base64.StdEncoding.EncodeToString(pub.Bytes())+"\n")); err != nil {
			return err
		}
		fmt.Println("key file:", out)
		fmt.Println("unlock file:", unlock, "(keep it apart from the key file)")
		fmt.Println("public key:", out+".pub")
		fmt.Println("key id:", keyfile.KeyID(pub))
		return nil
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

// cmdAddAccount 는 승인해 줄 관리자가 아직 없는 첫 설치에서 활성 계정을 만든다.
func cmdAddAccount(user, pubPath, pwPath string) error {
	if user == "" {
		return errors.New("-user is required")
	}
	// 파일을 주지 않은 값은 표준 입력에서 차례로 한 줄씩 읽는다: 공개키, 백업 비밀번호, (openApp 의) 키링 패스프레이즈.
	b, err := cli.ReadValue(pubPath, "공개키(keygen 이 만든 .pub 파일의 내용, base64 한 줄)", false)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("public key file: %w", err)
	}
	pub, err := hybridsig.ParsePublicKey(raw)
	if err != nil {
		return err
	}
	pw, err := cli.ReadValue(pwPath, "새 계정의 백업 비밀번호(15자 이상)", true)
	if err != nil {
		return err
	}
	defer clear(pw)
	a, err := openApp()
	if err != nil {
		return err
	}
	defer a.Close()
	kid, err := a.AddAccountOffline(user, string(pw), pub, "manactl")
	if err != nil {
		return err
	}
	fmt.Println("active account:", user)
	fmt.Println("key id:", kid)
	fmt.Println("grant admin rights by starting the server with -admin", user)
	return nil
}

// cmdVerify 는 서버 기동과 같은 검증을 쓰기 없이 수행한다.
func cmdVerify() error {
	return withKeyring(func(kr *keyring.Keyring, _ []byte) error { return verifyData(kr) })
}

func verifyData(kr *keyring.Keyring) error {
	if f, ok, err := app.ReadFormat(*data); err != nil {
		return err
	} else if ok && f != app.CurrentFormat {
		return fmt.Errorf("data format %+v differs from this binary (%+v)", f, app.CurrentFormat)
	}
	{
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
		docs := doc.NewStore(ks, filepath.Join(*data, "blobs"))
		if _, err := event.Load(l, []event.Component{docs, reg, acl.NewPolicy(), notify.New(ks), ks}); err != nil {
			return err
		}
		orphans, err := app.OrphanBlobs(filepath.Join(*data, "blobs"), docs.Blobs())
		if err != nil {
			return err
		}
		lastOrphans = orphans
		if len(orphans) > 0 {
			fmt.Printf("  warning: %d orphan blob files (not referenced by any document; `manactl gc-blobs` removes them)\n", len(orphans))
		}
		fmt.Printf("ok: %d records, head seq=%d mac=%x…, %d checkpoints matched, last snapshot seq=%d\n", seq, seq, head[:8], ver.Matched(), l.LastSnapshot())
		for k, n := range kinds {
			fmt.Printf("  kind %#04x: %d\n", uint16(k), n)
		}
		fmt.Printf("  key epochs in use: %v (current %d)\n", keys(l.Epochs()), kr.CurrentEpoch())
		return nil
	}
}

// lastOrphans 는 마지막 verifyData 가 찾은 고아 blob(gc-blobs 가 쓴다).
var lastOrphans []string

// cmdGCBlobs 는 전체 검증을 통과한 뒤 어떤 문서도 가리키지 않는 blob 파일을 지운다(서버 중지 상태).
// 고아 blob 은 업로드 중 실패나 파기 후 삭제 실패로 남는다. 내용은 이미 봉인되어 있어 읽을 수 없지만 공간을 차지한다.
func cmdGCBlobs() error {
	return withKeyring(func(kr *keyring.Keyring, _ []byte) error {
		if err := verifyData(kr); err != nil {
			return err
		}
		for _, name := range lastOrphans {
			if err := os.Remove(filepath.Join(*data, "blobs", name)); err != nil {
				return err
			}
			fmt.Println("removed", name)
		}
		fmt.Printf("%d orphan blobs removed\n", len(lastOrphans))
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
		return oldH, newH, n, fsutil.Replace(tmp, path)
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

// cmdBackup 은 멈춘 서버의 데이터로 서명된 백업을 만든다.
func cmdBackup(out string) error {
	if out == "" {
		return errors.New("-out is required")
	}
	a, err := openApp()
	if err != nil {
		return err
	}
	defer a.Close()
	m, err := a.Backup(out)
	if err != nil {
		return err
	}
	fmt.Printf("backup written to %s: seq=%d, %d files. The keyring is NOT included; store it on separate media.\n", out, m.Body.Seq, len(m.Body.Files))
	return nil
}

// cmdVerifyBackup 은 백업 목록의 서명·해시를 확인한 뒤, 백업 디렉터리를 데이터 디렉터리로 보고 전체 검증한다.
func cmdVerifyBackup(from string) error {
	if from == "" || *krPath == "" {
		return errors.New("-from and -keyring are required")
	}
	return withKeyring(func(kr *keyring.Keyring, _ []byte) error {
		sk, err := kr.SigningKey()
		if err != nil {
			return err
		}
		m, err := app.VerifyBackup(from, sk.Public())
		if err != nil {
			return err
		}
		fmt.Printf("manifest ok: created %s, seq=%d, %d files\n", m.Body.Created.Format(time.RFC3339), m.Body.Seq, len(m.Body.Files))
		*data = from
		return verifyData(kr)
	})
}

// cmdRestore 는 검증된 백업을 빈 데이터 디렉터리로 복사한다.
func cmdRestore(from string) error {
	if from == "" {
		return errors.New("-from is required")
	}
	return withKeyring(func(kr *keyring.Keyring, _ []byte) error {
		sk, err := kr.SigningKey()
		if err != nil {
			return err
		}
		m, err := app.RestoreBackup(from, *data, sk, kr.ServerID, cpDirs)
		if err != nil {
			return err
		}
		fmt.Printf("restored seq=%d (%d files) into %s\n", m.Body.Seq, len(m.Body.Files), *data)
		if *krPath != "" && *krPath != filepath.Join(*data, "keyring.mbk") {
			fmt.Printf("copy the keyring into place before starting: %s -> %s\n", *krPath, filepath.Join(*data, "keyring.mbk"))
		}
		fmt.Println("run `manactl verify` before starting the server.")
		return nil
	})
}

// cmdMigrate 는 데이터 형식 버전을 확인하고 필요한 변환을 적용한다(서버 중지 상태, 먼저 백업할 것).
func cmdMigrate() error {
	f, ok, err := app.ReadFormat(*data)
	if err != nil {
		return err
	}
	if ok {
		fmt.Printf("data format: %+v\nbinary format: %+v\n", f, app.CurrentFormat)
	}
	p, err := passphrase("키링 패스프레이즈")
	if err != nil {
		return err
	}
	defer clear(p)
	steps, err := app.Migrate(*data, p)
	for _, s := range steps {
		fmt.Println("applied:", s)
	}
	if err == nil && len(steps) == 0 {
		fmt.Println("already current")
	}
	return err
}

// cmdLaunchScript 는 데이터 폴더에 그 폴더를 띄우는 실행 스크립트를 쓴다. 스크립트에는 비밀 값이 없고
// (패스프레이즈 파일은 경로만), 백업·검증은 정해진 파일만 다루므로 데이터 폴더에 두어도 된다.
func cmdLaunchScript(config, exe, format string, force bool) error {
	dir, err := filepath.Abs(*data)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "keyring.mbk")); err != nil {
		return fmt.Errorf("%s is not a manaboard data directory (no keyring.mbk; run manactl init first)", dir)
	}
	spec := setup.LaunchSpec{Data: dir}
	if config != "" {
		if spec.Config, err = existingAbs(config); err != nil {
			return fmt.Errorf("-config: %w", err)
		}
	}
	if *passFile != "" {
		if spec.Passphrase, err = existingAbs(*passFile); err != nil {
			return fmt.Errorf("-passphrase-file: %w", err)
		}
		if rel, err := filepath.Rel(dir, spec.Passphrase); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("-passphrase-file must be outside the data directory")
		}
	}
	if exe == "" {
		exe, err = findManaboard()
		if err != nil {
			return err
		}
	}
	if spec.Exe, err = existingAbs(exe); err != nil {
		return fmt.Errorf("-exe: %w", err)
	}
	goos := runtime.GOOS
	switch format {
	case "":
	case "sh":
		goos = "linux"
	case "ps1":
		goos = "windows"
	default:
		return errors.New("-format must be sh or ps1")
	}
	name, text, mode := setup.LaunchScript(goos, spec)
	out := filepath.Join(dir, name)
	if _, err := os.Stat(out); err == nil && !force {
		return fmt.Errorf("%s exists (use -force to overwrite)", out)
	}
	if err := fsutil.WriteAtomic(out, []byte(text), mode); err != nil {
		return err
	}
	fmt.Println("launch script:", out)
	if spec.Passphrase == "" {
		fmt.Println("no -passphrase-file: the script uses MANABOARD_PASSPHRASE_FILE, or manaboard asks on standard input")
	}
	return nil
}

func existingAbs(p string) (string, error) {
	a, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(a); err != nil {
		return "", err
	}
	return a, nil
}

// findManaboard 는 manactl 과 같은 폴더, 그다음 PATH 에서 manaboard 를 찾는다.
func findManaboard() (string, error) {
	name := "manaboard"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	p, err := exec.LookPath("manaboard")
	if err != nil {
		return "", errors.New("manaboard not found next to manactl or in PATH (use -exe)")
	}
	return p, nil
}
