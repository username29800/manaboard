// manaboard 는 위키 서버 본체다.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/auth"
	"manaboard/internal/cli"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/event"
	"manaboard/internal/keyring"
	"manaboard/internal/server"
	"manaboard/internal/store"
	"manaboard/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	data := flag.String("data", "data", "데이터 디렉터리")
	addr := flag.String("addr", "127.0.0.1:8443", "수신 주소")
	origin := flag.String("origin", "https://localhost:8443", "공개 출처(서명 메시지에 포함)")
	cert := flag.String("cert", "", "TLS 인증서 (기본: DATA/dev-cert.pem)")
	key := flag.String("key", "", "TLS 개인키 (기본: DATA/dev-key.pem)")
	passFile := flag.String("passphrase-file", "", "키링 패스프레이즈 파일")
	admin := flag.String("admin", "", "초기 관리자 사용자 ID")
	devBootstrap := flag.String("dev-bootstrap", "", "개발 전용: USER=PUBFILE 형태로 활성 계정+공개키를 미리 등록")
	allowClassical := flag.Bool("allow-classical-kex", false, "PQ 하이브리드가 아닌 TLS 키 교환도 허용 (비권장)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	p, err := cli.ReadPassphrase(*passFile, "키링 패스프레이즈")
	if err != nil {
		return err
	}
	kr, err := keyring.Open(filepath.Join(*data, "keyring.mbk"), p)
	clear(p)
	if err != nil {
		return err
	}
	defer kr.Close()

	hasher, err := passhash.New(kr.Key("passhash").Bytes())
	if err != nil {
		return err
	}
	reg, err := auth.NewRegistry(hasher)
	if err != nil {
		return err
	}
	policy := acl.NewPolicy(*admin)

	// 빈 상태 → 저장소 전체 검증·재생 → 이후 변경은 저장소에 먼저 기록.
	// 변조, 끊긴 꼬리, 알 수 없는 이벤트 중 하나라도 있으면 기동하지 않는다(fail closed).
	log, err := store.Open(filepath.Join(*data, "store.mbs"), kr.Key("store/enc"), kr.Key("store/mac"), event.Replay(reg, policy))
	if err != nil {
		if errors.Is(err, store.ErrTornTail) {
			return fmt.Errorf("%w\n마지막 기록이 중간에 끊겼습니다. 확인 후 `manactl repair -data %s` 로 끊긴 바이트만 잘라낼 수 있습니다", err, *data)
		}
		return fmt.Errorf("store: %w", err)
	}
	defer log.Close()
	reg.AttachSink(log)
	policy.AttachSink(log)
	seq, _ := log.Head()
	logger.Info("store replayed", "records", seq)

	if *devBootstrap != "" {
		if err := bootstrap(reg, *devBootstrap); err != nil {
			return fmt.Errorf("dev-bootstrap: %w", err)
		}
		logger.Warn("DEV BOOTSTRAP ACTIVE — 운영 환경에서 사용 금지")
	}

	d := server.Deps{
		Logger:   logger,
		Accounts: reg,
		Authn:    auth.NewAuthenticator(kr.ServerID, *origin, reg),
		Sessions: auth.NewSessionStore(kr.Key("session")),
		Policy:   policy,
		Static:   web.Static(),
	}
	if *cert == "" {
		*cert = filepath.Join(*data, "dev-cert.pem")
	}
	if *key == "" {
		*key = filepath.Join(*data, "dev-key.pem")
	}
	srv := server.NewHTTPServer(*addr, server.Handler(d), !*allowClassical)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	logger.Info("listening", "addr", *addr, "server_id", kr.ServerID, "pq_required", !*allowClassical)
	if err := srv.ListenAndServeTLS(*cert, *key); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func bootstrap(reg *auth.Registry, spec string) error {
	user, file, ok := strings.Cut(spec, "=")
	if !ok {
		return errors.New("format is USER=PUBFILE")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	pub, err := hybridsig.ParsePublicKey(raw)
	if err != nil {
		return err
	}
	// 이미 저장소에 있는 계정이면(두 번째 기동부터) 아무것도 하지 않는다.
	if reg.Exists(user) {
		return nil
	}
	// 백업 비밀번호는 무작위(아무도 모름) — 키 파일로만 로그인 가능.
	rnd := make([]byte, 32)
	rand.Read(rnd)
	if err := reg.Register(user, base64.RawURLEncoding.EncodeToString(rnd)); err != nil {
		return err
	}
	if err := reg.Approve(user); err != nil {
		return err
	}
	_, err = reg.AddKey(user, pub, "dev-bootstrap")
	return err
}
