package app

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"manaboard/internal/audit"
	"manaboard/internal/auth"
)

// 모니터링 수치(Prometheus 텍스트 형식). 사용자 ID·문서 이름 같은 식별 정보는 넣지 않는다.
// 서버는 이 수치를 루프백 전용 주소(-metrics-addr)에서만 내보낸다.

type metrics struct {
	loginOK, loginFail, rateLimited, denied atomic.Uint64
	auditFail, backupFail                   atomic.Uint64
	lastCheckpoint, lastBackup              atomic.Int64
	started                                 time.Time
}

func (m *metrics) observe(e audit.Entry) {
	switch {
	case e.Result == "rate-limited":
		m.rateLimited.Add(1)
	case e.Result == "denied":
		m.denied.Add(1)
	}
	if strings.HasPrefix(e.Action, "login.") {
		if e.Result == "ok" {
			m.loginOK.Add(1)
		} else if e.Result == "failed" {
			m.loginFail.Add(1)
		}
	}
}

// Metrics 는 현재 수치를 Prometheus 텍스트 형식으로 돌려준다.
func (a *App) Metrics() string {
	var b strings.Builder
	g := func(name, help string, v any) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, v)
	}
	c := func(name, help string, v uint64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	seq, _ := a.Log.Head()
	g("manaboard_store_seq", "Last committed event sequence number.", seq)
	g("manaboard_store_snapshot_seq", "Sequence number of the latest snapshot.", a.Log.LastSnapshot())
	g("manaboard_store_bytes", "Size of the event store file.", fileSize(a.Cfg.storePath()))
	g("manaboard_blob_bytes", "Total size of sealed attachment files on disk.", dirSize(a.Cfg.blobDir()))
	g("manaboard_audit_bytes", "Total size of audit log files.", dirSize(a.Cfg.auditDir()))
	g("manaboard_keyring_epoch", "Current data key epoch.", a.KR.CurrentEpoch())
	now := time.Now().Unix()
	age := func(t int64) int64 {
		if t == 0 {
			return -1
		}
		return now - t
	}
	g("manaboard_checkpoint_age_seconds", "Seconds since the last signed checkpoint was written (-1 = none since start).", age(a.met.lastCheckpoint.Load()))
	if a.Cfg.BackupDir != "" {
		g("manaboard_backup_age_seconds", "Seconds since the last successful scheduled backup (-1 = none since start).", age(a.met.lastBackup.Load()))
	}
	all, full := a.Sessions.CountActive()
	g("manaboard_sessions", "Active sessions.", all)
	g("manaboard_sessions_full", "Active key-file sessions.", full)
	byStatus := map[string]int{}
	for _, u := range a.Accounts.List(0) {
		byStatus[u.Status.String()]++
	}
	fmt.Fprintf(&b, "# HELP manaboard_accounts Accounts by status.\n# TYPE manaboard_accounts gauge\n")
	for _, st := range []auth.Status{auth.StatusPending, auth.StatusActive, auth.StatusSuspended} {
		fmt.Fprintf(&b, "manaboard_accounts{status=%q} %d\n", st.String(), byStatus[st.String()])
	}
	ds := a.Docs.Stats()
	g("manaboard_documents", "Documents (including trashed).", ds.Docs)
	g("manaboard_documents_trashed", "Documents in the trash.", ds.Trashed)
	g("manaboard_articles", "Forum/workspace articles.", ds.Articles)
	g("manaboard_attachments", "Attachments referenced by any tag.", ds.Files)
	c("manaboard_logins_total", "Successful logins since start.", a.met.loginOK.Load())
	c("manaboard_login_failures_total", "Failed logins since start.", a.met.loginFail.Load())
	c("manaboard_rate_limited_total", "Requests refused by rate limiting since start.", a.met.rateLimited.Load())
	c("manaboard_denied_total", "Requests refused by access control since start.", a.met.denied.Load())
	c("manaboard_audit_write_failures_total", "Audit records that could not be written since start.", a.met.auditFail.Load())
	c("manaboard_backup_failures_total", "Scheduled backups that failed since start.", a.met.backupFail.Load())
	g("manaboard_uptime_seconds", "Seconds since the server started.", int64(time.Since(a.met.started).Seconds()))
	return b.String()
}

func fileSize(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

func dirSize(root string) int64 {
	var n int64
	filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// OrphanBlobs 는 어떤 문서도 가리키지 않는 blob 파일 이름(업로드 도중 실패 등으로 남은 것).
func OrphanBlobs(blobDir string, referenced map[string]bool) ([]string, error) {
	ents, err := os.ReadDir(blobDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		id, ok := strings.CutSuffix(name, ".blob")
		if e.IsDir() || !ok || !referenced[id] {
			if !e.IsDir() {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
