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
	"net"
	"net/http"
	"net/netip"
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
	devHTTP := flag.Bool("dev-http", false, "개발 전용: 루프백 주소에서 TLS 없이 제공 (-dev 필요, 브라우저 화면 확인용)")
	backupDir := flag.String("backup-dir", "", "자동 백업 위치 (다른 매체 권장, 키링은 포함되지 않음)")
	backupEvery := flag.Duration("backup-every", 24*time.Hour, "자동 백업 주기")
	backupKeep := flag.Int("backup-keep", 7, "남길 자동 백업 개수")
	metricsAddr := flag.String("metrics-addr", "", "모니터링 수치(Prometheus 형식)를 내보낼 루프백 주소 (예: 127.0.0.1:9464)")
	quotaDocs := flag.Int("quota-docs", 1000, "사용자당 만들 수 있는 문서 수 (-1 = 제한 없음, 관리자 제외)")
	quotaFiles := flag.Int64("quota-file-bytes", 2<<30, "사용자당 올릴 수 있는 첨부 총량 바이트 (-1 = 제한 없음, 관리자 제외)")
	configFile := flag.String("config", "", "설정 파일 (이름 = 값 줄. 명령줄에 준 값이 우선)")
	signup := flag.String("signup", "open", "가입 방식: open | invite | closed")
	maxPending := flag.Int("max-pending", 50, "승인 대기 가입 신청 상한 (-1 = 제한 없음)")
	tempLogin := flag.Bool("temp-login", true, "백업 비밀번호로 로그인한 마이페이지에서 읽기 전용 임시 로그인(1시간)을 허용")
	singleAdminRecovery := flag.Bool("single-admin-recovery", false, "계정 복구를 관리자 한 명이 요청·승인하도록 허용 (비권장)")
	var proxies listFlag
	flag.Var(&proxies, "trusted-proxy", "X-Forwarded-For 를 믿을 리버스 프록시 주소 대역 (CIDR, 여러 번 지정 가능)")
	flag.Parse()
	if *configFile != "" {
		if err := cli.ApplyConfigFile(flag.CommandLine, *configFile); err != nil {
			return err
		}
	}

	var trusted []netip.Prefix
	for _, p := range proxies {
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("-trusted-proxy %q: %w", p, err)
		}
		trusted = append(trusted, pf.Masked())
	}
	if *devHTTP {
		host, _, err := net.SplitHostPort(*addr)
		if !*dev || err != nil || !app.IsLoopbackHost(host) {
			return errors.New("-dev-http requires -dev and a loopback -addr such as 127.0.0.1:8080")
		}
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *origin == "" {
		_, port, _ := strings.Cut(*addr, ":")
		scheme := "https"
		if *devHTTP {
			scheme = "http"
		}
		*origin = scheme + "://localhost:" + port
	}
	p, err := cli.ReadPassphrase(*passFile, "키링 패스프레이즈")
	if err != nil {
		return err
	}
	a, err := app.Open(app.Config{DataDir: *data, CheckpointDirs: cpDirs, Origin: *origin, Admins: admins, Logger: logger, DevLoopbackHTTP: *devHTTP,
		BackupDir: *backupDir, BackupEvery: *backupEvery, BackupKeep: *backupKeep,
		SignupMode: *signup, MaxPending: *maxPending, SingleAdminRecovery: *singleAdminRecovery, NoTempLogin: !*tempLogin,
		QuotaDocs: *quotaDocs, QuotaFileBytes: *quotaFiles}, p)
	clear(p)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := a.SeedHelp(web.SyntaxHelp()); err != nil {
		return err
	}
	if err := a.SeedGuides(web.UserGuide(), web.AdminManual()); err != nil {
		return err
	}

	if *devBootstrap != "" {
		if err := bootstrap(a.Accounts, *devBootstrap); err != nil {
			return fmt.Errorf("dev-bootstrap: %w", err)
		}
		logger.Warn("DEV BOOTSTRAP ACTIVE — 운영 환경에서 사용 금지")
	}

	srv, err := server.New(a, server.Config{Dev: *dev, Static: web.Static(), Templates: web.Templates(), Logger: logger, PlainHTTP: *devHTTP, TrustedProxies: trusted})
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
	var ms *http.Server
	if *metricsAddr != "" {
		host, _, err := net.SplitHostPort(*metricsAddr)
		if err != nil || !app.IsLoopbackHost(host) {
			return errors.New("-metrics-addr must be a loopback address such as 127.0.0.1:9464 (put a reverse proxy with authentication in front if it must be remote)")
		}
		ms = server.NewMetricsServer(*metricsAddr, a)
		go func() {
			if err := ms.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server stopped", "err", err)
			}
		}()
	}
	a.Start()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if ms != nil {
			ms.Shutdown(sctx)
		}
		hs.Shutdown(sctx)
	}()
	logger.Info("listening", "addr", *addr, "origin", *origin, "server_id", a.KR.ServerID, "pq_required", !*allowClassical)
	if *devHTTP {
		logger.Warn("DEV HTTP ACTIVE — 루프백 전용, TLS 없음. 운영 환경에서 사용 금지")
		err = hs.ListenAndServe()
	} else {
		err = hs.ListenAndServeTLS(*cert, *key)
	}
	if !errors.Is(err, http.ErrServerClosed) {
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
		if err := reg.RegisterTrusted(user, base64.RawURLEncoding.EncodeToString(rnd)); err != nil {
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
