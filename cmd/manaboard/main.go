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
	"syscall"
	"time"

	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/cli"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/server"
	"manaboard/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func run() error {
	data := flag.String("data", "data", "데이터 디렉터리")
	addr := flag.String("addr", "127.0.0.1:8443", "수신 주소")
	origin := flag.String("origin", "", "공개 출처 (기본: https://localhost:<포트>)")
	cert := flag.String("cert", "", "TLS 인증서 (기본: DATA/dev-cert.pem)")
	key := flag.String("key", "", "TLS 개인키 (기본: DATA/dev-key.pem)")
	passFile := flag.String("passphrase-file", "", "키링 패스프레이즈 파일")
	var admins, cpDirs listFlag
	flag.Var(&admins, "admin", "관리자 사용자 ID (여러 번 지정 가능)")
	flag.Var(&cpDirs, "checkpoint-dir", "추가 체크포인트 위치 (다른 매체 권장, 여러 번 지정 가능)")
	devBootstrap := flag.String("dev-bootstrap", "", "개발 전용: USER=PUBFILE 형태로 활성 계정+공개키를 미리 등록")
	dev := flag.Bool("dev", false, "개발 모드 (짧은 HSTS)")
	allowClassical := flag.Bool("allow-classical-kex", false, "PQ 하이브리드가 아닌 TLS 키 교환도 허용 (비권장)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *origin == "" {
		_, port, _ := strings.Cut(*addr, ":")
		*origin = "https://localhost:" + port
	}
	p, err := cli.ReadPassphrase(*passFile, "키링 패스프레이즈")
	if err != nil {
		return err
	}
	a, err := app.Open(app.Config{DataDir: *data, CheckpointDirs: cpDirs, Origin: *origin, Admins: admins, Logger: logger}, p)
	clear(p)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := a.SeedHelp(web.SyntaxHelp()); err != nil {
		return err
	}

	if *devBootstrap != "" {
		if err := bootstrap(a.Accounts, *devBootstrap); err != nil {
			return fmt.Errorf("dev-bootstrap: %w", err)
		}
		logger.Warn("DEV BOOTSTRAP ACTIVE — 운영 환경에서 사용 금지")
	}

	srv, err := server.New(a, server.Config{Dev: *dev, Static: web.Static(), Templates: web.Templates(), Logger: logger})
	if err != nil {
		return err
	}
	if *cert == "" {
		*cert = filepath.Join(*data, "dev-cert.pem")
	}
	if *key == "" {
		*key = filepath.Join(*data, "dev-key.pem")
	}
	hs := server.NewHTTPServer(*addr, srv.Handler(), !*allowClassical)
	a.Start()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	logger.Info("listening", "addr", *addr, "origin", *origin, "server_id", a.KR.ServerID, "pq_required", !*allowClassical)
	if err := hs.ListenAndServeTLS(*cert, *key); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// bootstrap 은 개발용 활성 계정을 만들고 공개키가 없으면 추가한다.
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
	if !reg.Exists(user) {
		// 백업 비밀번호는 무작위(아무도 모름) — 키 파일로만 로그인 가능.
		rnd := make([]byte, 32)
		rand.Read(rnd)
		if err := reg.Register(user, base64.RawURLEncoding.EncodeToString(rnd)); err != nil {
			return err
		}
		if err := reg.Approve(user, "system:dev-bootstrap"); err != nil {
			return err
		}
	}
	if _, err := reg.AddKey(user, pub, "dev-bootstrap"); err != nil && !errors.Is(err, auth.ErrExists) {
		return err
	}
	return nil
}
