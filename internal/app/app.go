// Package app 은 서비스의 모든 구성 요소를 조립하고, 권한 검사가 포함된 업무 기능을 제공한다.
// HTTP 계층(server)은 이 패키지만 호출하며, 권한 판단을 스스로 하지 않는다.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/checkpoint"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/passhash"
	"manaboard/internal/doc"
	"manaboard/internal/event"
	"manaboard/internal/fsutil"
	"manaboard/internal/keyring"
	"manaboard/internal/keystore"
	"manaboard/internal/notify"
	"manaboard/internal/store"
	"manaboard/internal/webauthn"
)

// Config 는 기동 설정.
type Config struct {
	DataDir         string
	CheckpointDirs  []string // 데이터 디렉터리 외 추가 체크포인트 위치(다른 매체 권장)
	Origin          string   // 예: https://wiki.example.com
	Admins          []string
	SnapshotEvery   uint64        // 이 개수만큼 이벤트가 쌓이면 스냅샷 (0 = 10000)
	CheckpointEvery time.Duration // 체크포인트 주기 (0 = 5분)
	Logger          *slog.Logger
	// DevLoopbackHTTP 는 개발 전용: origin 이 http://localhost 같은 루프백일 때만 http 를 허용한다.
	// 자체 서명 인증서를 신뢰하지 않는 브라우저로 화면을 확인하기 위한 것이다.
	DevLoopbackHTTP bool
	// BackupDir 가 있으면 BackupEvery 마다 그 아래 backup-<시각> 디렉터리로 서명된 백업을 만들고 BackupKeep 개만 남긴다.
	BackupDir   string
	BackupEvery time.Duration // 0 = 24시간
	BackupKeep  int           // 0 = 7
	// SignupMode 는 open(기본) | invite | closed.
	SignupMode string
	// MaxPending 은 승인 대기 가입 신청 상한(0 = 50, 음수 = 제한 없음).
	MaxPending int
	// SingleAdminRecovery 는 복구 요청자와 승인자가 같은 관리자여도 허용한다(관리자 1명 설치용, 비권장).
	SingleAdminRecovery bool
	// NoTempLogin 은 백업 비밀번호 세션의 읽기 전용 임시 로그인을 끈다.
	NoTempLogin bool
	// 사용자별 한도(관리자는 제외). 0 이면 기본값, 음수면 제한 없음.
	QuotaDocs      int   // 만들 수 있는 문서 수 (기본 1000)
	QuotaFileBytes int64 // 올린 첨부 총량 (기본 2GiB)
}

// App 은 실행 중인 서비스.
type App struct {
	Cfg      Config
	KR       *keyring.Keyring
	Log      *store.Log
	Journal  *event.Journal
	Keys     *keystore.Store
	Accounts *auth.Registry
	Policy   *acl.Policy
	Docs     *doc.Store
	Notify   *notify.Store
	Audit    *audit.Log
	Authn    *auth.Authenticator
	Sessions *auth.SessionStore
	Signer   *hybridsig.PrivateKey
	RP       webauthn.RP
	logger   *slog.Logger

	ipLimit     *auth.RateLimiter
	userLimit   *auth.RateLimiter
	searchLimit *auth.RateLimiter
	wa          *waPending

	met        metrics
	lock       *fsutil.DirLock
	sinceSnap  atomic.Uint64
	snapMu     sync.Mutex
	cpMu       sync.Mutex
	lastCPSeq  uint64
	closeOnce  sync.Once
	cancelLoop context.CancelFunc
	loopDone   chan struct{}
}

// Paths
func (c Config) keyringPath() string         { return filepath.Join(c.DataDir, "keyring.mbk") }
func (c Config) storePath() string           { return filepath.Join(c.DataDir, "store.mbs") }
func (c Config) keysPath() string            { return filepath.Join(c.DataDir, "keys.mbk") }
func (c Config) blobDir() string             { return filepath.Join(c.DataDir, "blobs") }
func (c Config) auditDir() string            { return filepath.Join(c.DataDir, "audit") }
func (c Config) cpDirs() []string            { return append([]string{c.DataDir}, c.CheckpointDirs...) }
func (c Config) StorePath() string           { return c.storePath() }
func (c Config) KeyringPath() string         { return c.keyringPath() }
func (c Config) KeysPath() string            { return c.keysPath() }
func (c Config) CheckpointDirsAll() []string { return c.cpDirs() }

// Open 은 전체 기동 순서를 수행한다:
// 키링 → 데이터 키 파일 → 체크포인트 검증하며 저장소 전체 검증 → 스냅샷 복원 + 재생 → 데이터 키 정합 → 싱크 연결.
// 어느 단계든 무결성 문제가 있으면 기동하지 않는다.
func Open(cfg Config, passphrase []byte) (*App, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.SnapshotEvery == 0 {
		cfg.SnapshotEvery = 10_000
	}
	if cfg.CheckpointEvery == 0 {
		cfg.CheckpointEvery = 5 * time.Minute
	}
	if cfg.BackupEvery == 0 {
		cfg.BackupEvery = 24 * time.Hour
	}
	if cfg.BackupKeep == 0 {
		cfg.BackupKeep = 7
	}
	switch cfg.SignupMode {
	case "":
		cfg.SignupMode = SignupOpen
	case SignupOpen, SignupInvite, SignupClosed:
	default:
		return nil, fmt.Errorf("app: unknown signup mode %q", cfg.SignupMode)
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = 50
	}
	if cfg.QuotaDocs == 0 {
		cfg.QuotaDocs = 1000
	}
	if cfg.QuotaFileBytes == 0 {
		cfg.QuotaFileBytes = 2 << 30
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Host == "" || !(u.Scheme == "https" || (u.Scheme == "http" && cfg.DevLoopbackHTTP && IsLoopbackHost(u.Hostname()))) {
		return nil, errors.New("app: origin must be an https URL (http only for loopback in dev mode)")
	}
	for _, d := range []string{cfg.blobDir(), cfg.auditDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	// 두 프로세스가 같은 저장소에 쓰면 서로의 레코드를 덮어써 체인이 갈라진다. 가장 먼저 배타 잠금을 잡는다.
	lock, err := fsutil.LockDir(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if err := CheckFormat(cfg.DataDir); err != nil {
		lock.Unlock()
		return nil, err
	}

	kr, err := keyring.Open(cfg.keyringPath(), passphrase)
	if err != nil {
		lock.Unlock()
		return nil, err
	}
	a := &App{lock: lock, Cfg: cfg, KR: kr, logger: cfg.Logger, RP: webauthn.RP{ID: u.Hostname(), Origin: cfg.Origin}}
	a.met.started = time.Now()
	ok := false
	defer func() {
		if !ok {
			a.closeAll()
		}
	}()

	if a.Signer, err = kr.SigningKey(); err != nil {
		return nil, err
	}
	if a.Keys, err = keystore.Open(cfg.keysPath(), kr.KeystoreSealer()); err != nil {
		return nil, err
	}
	hasher, err := passhash.New(kr.Key("passhash").Bytes())
	if err != nil {
		return nil, err
	}
	if a.Accounts, err = auth.NewRegistry(hasher, a.Keys); err != nil {
		return nil, err
	}
	a.Accounts.MaxPending = max(cfg.MaxPending, 0)
	a.Accounts.RequireInvite = cfg.SignupMode == SignupInvite
	a.Accounts.SingleAdminRecovery = cfg.SingleAdminRecovery
	a.Policy = acl.NewPolicy(cfg.Admins...)
	a.Docs = doc.NewStore(a.Keys, cfg.blobDir())
	a.Notify = notify.New(a.Keys)

	// 1) 체크포인트와 대조하며 저장소 전체(MAC 체인·복호화)를 검증
	cps, err := checkpoint.Load(cfg.cpDirs(), a.Signer.Public(), kr.ServerID)
	if err != nil {
		return nil, err
	}
	ver, err := checkpoint.NewVerifier(cps)
	if err != nil {
		return nil, err
	}
	if a.Log, err = store.Open(cfg.storePath(), kr.DataKeys("store"), ver.Check); err != nil {
		if errors.Is(err, store.ErrTornTail) {
			return nil, fmt.Errorf("%w\n마지막 기록이 중간에 끊겼습니다. 확인 후 `manactl repair -data %s` 로 끊긴 바이트만 잘라낼 수 있습니다", err, cfg.DataDir)
		}
		return nil, fmt.Errorf("store: %w", err)
	}
	seq, _ := a.Log.Head()
	if err := ver.Finish(seq); err != nil {
		return nil, err
	}
	a.lastCPSeq = seq

	// 2) 스냅샷 복원 + 재생. 순서: 의존하는 쪽 → 의존 대상(keystore 는 마지막).
	if a.Journal, err = event.Load(a.Log, []event.Component{a.Docs, a.Accounts, a.Policy, a.Notify, a.Keys}); err != nil {
		return nil, err
	}
	if n, err := a.Keys.Reconcile(); err != nil {
		return nil, err
	} else if n > 0 {
		cfg.Logger.Warn("keystore reconciled", "removed_keys", n)
	}
	a.Accounts.AttachSink(a.Journal)
	a.Policy.AttachSink(a.Journal)
	a.Policy.AttachParents(a.parentsOf) // 그룹형 문서의 권한 상속
	a.Keys.AttachSink(a.Journal)
	a.Docs.AttachSink(a.Journal)
	a.Notify.AttachSink(a.Journal)
	a.Journal.OnCommit = a.onCommit

	if a.Audit, err = audit.Open(cfg.auditDir(), kr.DataKeys("audit")); err != nil {
		return nil, err
	}
	a.Sessions = auth.NewSessionStore(kr.Key("session"))
	a.Authn = auth.NewAuthenticator(kr.ServerID, cfg.Origin, a.Accounts)
	a.ipLimit = auth.NewRateLimiter(30, 15)
	a.searchLimit = auth.NewRateLimiter(20, 10) // 전문 검색은 복호화 비용이 커서 사용자별로 제한
	a.userLimit = auth.NewRateLimiter(1, 6)     // 계정당 분당 1회, 순간 6회 — 분산 IP 대입 방어
	a.wa = newWAPending()

	if err := a.EnsureDefaults(); err != nil {
		return nil, err
	}
	if err := a.Docs.EnsureSystemDocs("system"); err != nil {
		return nil, err
	}
	cfg.Logger.Info("store verified", "records", seq, "checkpoints_matched", ver.Matched(), "snapshot", a.Log.LastSnapshot())
	ok = true
	return a, nil
}

// Start 는 주기 작업(세션 정리, 체크포인트, 스냅샷)을 시작한다.
func (a *App) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	a.cancelLoop, a.loopDone = cancel, make(chan struct{})
	go func() {
		defer close(a.loopDone)
		gc := time.NewTicker(time.Minute)
		cp := time.NewTicker(a.Cfg.CheckpointEvery)
		defer gc.Stop()
		defer cp.Stop()
		var backup <-chan time.Time
		if a.Cfg.BackupDir != "" {
			t := time.NewTicker(a.Cfg.BackupEvery)
			defer t.Stop()
			backup = t.C
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-backup:
				if _, err := a.ScheduledBackup(); err != nil {
					a.logger.Error("scheduled backup failed", "err", err)
				}
			case <-gc.C:
				a.Sessions.GC()
				a.Authn.GC()
				a.wa.gc()
			case <-cp.C:
				if err := a.WriteCheckpoint(); err != nil {
					a.logger.Error("checkpoint failed", "err", err)
				}
			}
		}
	}()
}

func (a *App) onCommit(uint64) {
	if a.sinceSnap.Add(1) >= a.Cfg.SnapshotEvery {
		go a.TakeSnapshot()
	}
}

// TakeSnapshot 은 상태 스냅샷을 기록한다(동시에 하나만).
func (a *App) TakeSnapshot() error {
	if !a.snapMu.TryLock() {
		return nil
	}
	defer a.snapMu.Unlock()
	a.sinceSnap.Store(0)
	seq, err := a.Journal.Snapshot()
	if err != nil {
		a.logger.Error("snapshot failed", "err", err)
		return err
	}
	a.logger.Info("snapshot written", "seq", seq)
	return nil
}

// WriteCheckpoint 는 현재 머리에 서명한 체크포인트를 모든 위치에 추가한다(변화가 있을 때만).
func (a *App) WriteCheckpoint() error {
	a.cpMu.Lock()
	defer a.cpMu.Unlock()
	seq, head := a.Log.Head()
	if seq == a.lastCPSeq && seq != 0 {
		return nil
	}
	b := checkpoint.Body{Server: a.KR.ServerID, Seq: seq, Head: checkpoint.HeadHex(head), Time: time.Now().UTC()}
	if as, ah := a.Audit.Head(); as > 0 {
		b.AuditSeq, b.AuditHead = as, checkpoint.HeadHex(ah)
	}
	s, err := checkpoint.Sign(a.Signer, b)
	if err != nil {
		return err
	}
	if err := checkpoint.Append(a.Cfg.cpDirs(), s); err != nil {
		return err
	}
	a.lastCPSeq = seq
	a.met.lastCheckpoint.Store(time.Now().Unix())
	return nil
}

// LatestCheckpoint 는 공개용 최신 서명 체크포인트를 새로 만들어 반환한다(파일에도 기록).
func (a *App) LatestCheckpoint() (checkpoint.Signed, error) {
	if err := a.WriteCheckpoint(); err != nil {
		return checkpoint.Signed{}, err
	}
	cps, err := checkpoint.Load([]string{a.Cfg.DataDir}, a.Signer.Public(), a.KR.ServerID)
	if err != nil || len(cps) == 0 {
		return checkpoint.Signed{}, errors.New("app: no checkpoint")
	}
	latest := cps[0]
	for _, c := range cps {
		if c.Body.Seq >= latest.Body.Seq {
			latest = c
		}
	}
	return latest, nil
}

// Close 는 마지막 체크포인트를 남기고 모든 자원을 닫는다.
func (a *App) Close() {
	a.closeOnce.Do(func() {
		if a.cancelLoop != nil {
			a.cancelLoop()
			<-a.loopDone
		}
		if a.Log != nil && a.Audit != nil {
			if err := a.WriteCheckpoint(); err != nil {
				a.logger.Error("final checkpoint failed", "err", err)
			}
		}
		a.closeAll()
	})
}

func (a *App) closeAll() {
	if a.Audit != nil {
		a.Audit.Close()
	}
	if a.Log != nil {
		a.Log.Close()
	}
	if a.KR != nil {
		a.KR.Close()
	}
	a.lock.Unlock()
}

// audit 은 감사 기록 실패를 로그로 남긴다(보안상 필수인 경우 호출자가 recordStrict 사용).
func (a *App) audit(e audit.Entry) {
	a.met.observe(e)
	if err := a.Audit.Record(e); err != nil {
		a.met.auditFail.Add(1)
		a.logger.Error("audit write failed", "err", err, "action", e.Action)
	}
}

// can 은 사용자의 객체 권한.
func (a *App) can(user string, obj acl.Object, p acl.Perm) bool {
	return user != "" && a.Policy.Effective(user, obj).Has(p)
}

// ErrDenied 는 권한 없음.
var ErrDenied = acl.ErrDenied

// IsLoopbackHost 는 호스트 이름이 이 기기 자신을 가리키는지 확인한다.
func IsLoopbackHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// notify 는 알림을 보낸다. 알림 실패는 본 작업을 되돌리지 않는다(로그만 남김).
func (a *App) notify(user, kind, doc, text string) {
	a.notifyItem(user, notify.Item{Kind: kind, Doc: doc, Text: text})
}

func (a *App) notifyItem(user string, it notify.Item) {
	if user == "" || !a.Accounts.Exists(user) {
		return
	}
	if it.Doc != "" && it.Href == "" {
		it.Href = DocHref(it.Doc)
	}
	if err := a.Notify.Add(user, it); err != nil {
		a.logger.Error("notify failed", "err", err, "kind", it.Kind)
	}
}
