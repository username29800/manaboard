// Package audit 는 접근·보안 이벤트 감사 로그를 기록한다.
//
//   - 저장: 월별 파일(audit-YYYYMM.mbs). 본 저장소와 같은 형식(암호화 + MAC 체인)이며 키는 "audit" 도메인.
//   - 기록 대상: 로그인 성공/실패, 가입·승인·거절, 권한 변경, 문서 열람(개인정보 접근 기록), 수정, 파일 다운로드, 파기.
//   - 가명 처리: IP 는 IPv4 /24, IPv6 /48 로 잘라 기록한다.
//   - 보존: 월 단위 파일을 통째로 삭제하는 방식(manactl audit-prune). 개인정보 안전성 확보조치 기준의
//     접속기록 보관 기간(1년 이상, 대규모 처리자 2년 이상)을 운영 정책으로 정해 적용한다.
//   - 무결성: 현재 월 파일의 머리는 본 저장소 체크포인트에 함께 서명된다.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"manaboard/internal/store"
)

const entryKind store.Kind = 0x0501

// Entry 는 감사 기록 한 건.
type Entry struct {
	Time   time.Time `json:"t"`
	Actor  string    `json:"actor,omitempty"` // 사용자 ID (미인증이면 빈 값)
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Result string    `json:"result"` // ok | denied | failed
	Net    string    `json:"net,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Log 는 감사 로그.
type Log struct {
	dir string
	ks  store.KeySource

	mu    sync.Mutex
	month string
	cur   *store.Log
	now   func() time.Time
}

// Open 은 dir 에 감사 로그를 연다. 현재 월 파일은 열 때 전체 검증된다.
func Open(dir string, ks store.KeySource) (*Log, error) {
	l := &Log{dir: dir, ks: ks, now: time.Now}
	if err := l.rotateLocked(); err != nil {
		return nil, err
	}
	return l, nil
}

func monthOf(t time.Time) string { return t.UTC().Format("200601") }

func (l *Log) fileFor(month string) string { return filepath.Join(l.dir, "audit-"+month+".mbs") }

func (l *Log) rotateLocked() error {
	m := monthOf(l.now())
	if m == l.month && l.cur != nil {
		return nil
	}
	if l.cur != nil {
		l.cur.Close()
	}
	cur, err := store.Open(l.fileFor(m), l.ks, nil)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	l.cur, l.month = cur, m
	return nil
}

// Pseudonymize 는 IP 주소를 잘라 가명화한다.
func Pseudonymize(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	bits := 48
	if a.Is4() || a.Is4In6() {
		a, bits = a.Unmap(), 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// Record 는 감사 기록을 추가한다(fsync). 실패는 반환되며, 호출자는 보안상 중요한 작업이면 실패로 처리해야 한다.
func (l *Log) Record(e Entry) error {
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	if err := l.rotateLocked(); err != nil {
		l.mu.Unlock()
		return err
	}
	cur := l.cur
	l.mu.Unlock()
	_, err = cur.Append(entryKind, b)
	return err
}

// Head 는 현재 월 파일의 머리(체크포인트용).
func (l *Log) Head() (uint64, [64]byte) {
	l.mu.Lock()
	cur := l.cur
	l.mu.Unlock()
	return cur.Head()
}

// Query 는 최근 months 개월 기록 중 filter 를 통과한 것을 최신순으로 최대 limit 개 반환한다.
func (l *Log) Query(months, limit int, filter func(Entry) bool) ([]Entry, error) {
	var out []Entry
	t := l.now()
	for i := 0; i < months; i++ {
		m := monthOf(t.AddDate(0, -i, 0))
		path := l.fileFor(m)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		var lg *store.Log
		l.mu.Lock()
		if m == l.month {
			lg = l.cur
		}
		l.mu.Unlock()
		if lg == nil {
			var err error
			if lg, err = store.Open(path, l.ks, nil); err != nil {
				return nil, err
			}
			defer lg.Close()
		}
		var month []Entry
		err := lg.ReplayFrom(1, func(r store.Record) error {
			var e Entry
			if err := json.Unmarshal(r.Payload, &e); err != nil {
				return err
			}
			if filter == nil || filter(e) {
				month = append(month, e)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		out = append(out, month...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Prune 은 keepMonths 개월보다 오래된 월 파일을 삭제한다. 삭제한 파일 목록을 반환한다.
func Prune(dir string, keepMonths int, now time.Time) ([]string, error) {
	if keepMonths < 1 {
		return nil, errors.New("audit: keepMonths must be >= 1")
	}
	cutoff := monthOf(now.AddDate(0, -(keepMonths - 1), 0))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "audit-") || !strings.HasSuffix(name, ".mbs") {
			continue
		}
		m := strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".mbs")
		if len(m) == 6 && m < cutoff {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return removed, err
			}
			removed = append(removed, name)
		}
	}
	return removed, nil
}

// Close 는 현재 파일을 닫는다.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur == nil {
		return nil
	}
	return l.cur.Close()
}

// CopyTo 는 감사 로그 전체를 dir 에 복사한다(온라인 백업용). 현재 월 파일은 fsync 된 앞부분만 복사한다.
// 반환값은 복사한 파일 이름 목록.
func (l *Log) CopyTo(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := filepath.Base(l.fileFor(l.month))
	ents, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "audit-") || !strings.HasSuffix(n, ".mbs") {
			continue
		}
		dst := filepath.Join(dir, n)
		if n == cur {
			if _, _, err := l.cur.CopyTo(dst); err != nil {
				return nil, err
			}
		} else if err := copyFile(filepath.Join(l.dir, n), dst); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
