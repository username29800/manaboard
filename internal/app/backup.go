package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"manaboard/internal/checkpoint"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/fsutil"
)

// 백업 형식
//
//	DIR/store.mbs          저장소(그 시점까지 fsync 된 앞부분)
//	DIR/keys.mbk           데이터 키 파일(파기된 키는 없다)
//	DIR/checkpoints.jsonl  서명 체크포인트(백업 직전에 한 줄 추가)
//	DIR/blobs/*.blob       첨부(봉인 상태)
//	DIR/audit/*.mbs        감사 로그
//	DIR/MANIFEST.json      위 파일의 크기·SHA-256 을 서버 신원 키로 서명한 목록
//
// 키링(keyring.mbk)은 넣지 않는다. 키링과 데이터를 같은 매체에 두면 백업 하나를 훔친 사람이 패스프레이즈만
// 알아내면 전부 복호화할 수 있다. 키링은 별도 매체에 따로 보관한다.

// BackupManifestName 은 백업 목록 파일 이름.
const BackupManifestName = "MANIFEST.json"

const backupSignPurpose = "backup-manifest/v1"

// BackupFile 은 백업에 들어간 파일 하나.
type BackupFile struct {
	Path   string `json:"path"` // 백업 디렉터리 기준, 슬래시 구분
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BackupBody 는 서명 대상.
type BackupBody struct {
	Version int          `json:"version"`
	Server  string       `json:"server"`
	Created time.Time    `json:"created"`
	Seq     uint64       `json:"seq"`
	Head    string       `json:"head"`
	Files   []BackupFile `json:"files"`
}

// BackupManifest 는 서명된 목록.
type BackupManifest struct {
	Body BackupBody `json:"body"`
	Sig  string     `json:"sig"`
}

// Backup 은 실행 중인 서버의 일관된 백업을 dst(없거나 빈 디렉터리)에 만든다.
// 모든 구성 요소를 잠근 채 저장소·데이터 키·첨부를 복사하므로 그 사이의 변경은 기다린다.
func (a *App) Backup(dst string) (BackupManifest, error) {
	if err := prepareEmptyDir(dst); err != nil {
		return BackupManifest{}, err
	}
	var body BackupBody
	err := a.Journal.Freeze(func() error {
		seq, head, err := a.Log.CopyTo(filepath.Join(dst, "store.mbs"))
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		body.Seq, body.Head = seq, checkpoint.HeadHex(head)
		if err := copyPlain(a.Cfg.keysPath(), filepath.Join(dst, "keys.mbk")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("keys: %w", err)
		}
		if err := copyTree(a.Cfg.blobDir(), filepath.Join(dst, "blobs")); err != nil {
			return fmt.Errorf("blobs: %w", err)
		}
		if err := copyPlain(filepath.Join(a.Cfg.DataDir, FormatFileName), filepath.Join(dst, FormatFileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("format: %w", err)
		}
		// 잠근 상태에서는 로그가 자라지 않으므로, 여기서 남긴 체크포인트가 백업 시점의 머리와 같고
		// 복사한 체크포인트 파일에는 백업보다 앞선 것만 있다(그대로 manactl verify 를 통과한다).
		if err := a.WriteCheckpoint(); err != nil {
			return err
		}
		if err := copyPlain(filepath.Join(a.Cfg.DataDir, checkpoint.FileName), filepath.Join(dst, checkpoint.FileName)); err != nil {
			return fmt.Errorf("checkpoints: %w", err)
		}
		return nil
	})
	if err != nil {
		return BackupManifest{}, err
	}
	if _, err := a.Audit.CopyTo(filepath.Join(dst, "audit")); err != nil {
		return BackupManifest{}, fmt.Errorf("audit: %w", err)
	}
	body.Version, body.Server, body.Created = 1, a.KR.ServerID, time.Now().UTC()
	if body.Files, err = hashTree(dst); err != nil {
		return BackupManifest{}, err
	}
	m, err := signManifest(a.Signer, body)
	if err != nil {
		return BackupManifest{}, err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := writeSynced(filepath.Join(dst, BackupManifestName), b); err != nil {
		return BackupManifest{}, err
	}
	a.logger.Info("backup written", "seq", body.Seq, "files", len(body.Files))
	return m, nil
}

// ScheduledBackup 은 Cfg.BackupDir 아래 새 백업을 만들고 오래된 것을 지운다. 만든 디렉터리를 반환한다.
func (a *App) ScheduledBackup() (string, error) {
	if a.Cfg.BackupDir == "" {
		return "", errors.New("app: no backup directory configured")
	}
	if err := os.MkdirAll(a.Cfg.BackupDir, 0o700); err != nil {
		return "", err
	}
	dir := filepath.Join(a.Cfg.BackupDir, "backup-"+time.Now().UTC().Format("20060102T150405.000Z"))
	if _, err := a.Backup(dir); err != nil {
		os.RemoveAll(dir) // 반쯤 만든 백업은 남기지 않는다
		a.met.backupFail.Add(1)
		return "", err
	}
	a.met.lastBackup.Store(time.Now().Unix())
	ents, err := os.ReadDir(a.Cfg.BackupDir)
	if err != nil {
		return dir, err
	}
	var done []string
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), "backup-") {
			if _, err := os.Stat(filepath.Join(a.Cfg.BackupDir, e.Name(), BackupManifestName)); err == nil {
				done = append(done, e.Name())
			}
		}
	}
	sort.Strings(done) // 이름이 UTC 시각이므로 사전순 = 시간순
	for len(done) > a.Cfg.BackupKeep {
		if err := os.RemoveAll(filepath.Join(a.Cfg.BackupDir, done[0])); err != nil {
			return dir, err
		}
		done = done[1:]
	}
	return dir, nil
}

func signManifest(k *hybridsig.PrivateKey, b BackupBody) (BackupManifest, error) {
	msg, _ := json.Marshal(b)
	sig, err := k.Sign(backupSignPurpose, msg)
	if err != nil {
		return BackupManifest{}, err
	}
	return BackupManifest{Body: b, Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// VerifyBackup 은 백업 목록의 서명과 모든 파일의 크기·해시를 확인한다. 목록에 없는 파일이 있어도 실패한다.
// 내용(MAC 체인·복호화) 검증은 키링이 필요하므로 manactl verify 로 따로 한다.
func VerifyBackup(dir string, pub *hybridsig.PublicKey) (BackupManifest, error) {
	var m BackupManifest
	b, err := os.ReadFile(filepath.Join(dir, BackupManifestName))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("backup: manifest: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil {
		return m, fmt.Errorf("backup: manifest signature: %w", err)
	}
	msg, _ := json.Marshal(m.Body)
	if err := hybridsig.Verify(pub, backupSignPurpose, msg, sig); err != nil {
		return m, fmt.Errorf("backup: manifest signature: %w", err)
	}
	got, err := hashTree(dir)
	if err != nil {
		return m, err
	}
	want := map[string]BackupFile{}
	for _, f := range m.Body.Files {
		want[f.Path] = f
	}
	for _, f := range got {
		w, ok := want[f.Path]
		if !ok {
			return m, fmt.Errorf("backup: unexpected file %s", f.Path)
		}
		if w != f {
			return m, fmt.Errorf("backup: %s does not match the manifest", f.Path)
		}
		delete(want, f.Path)
	}
	for p := range want {
		return m, fmt.Errorf("backup: %s is missing", p)
	}
	return m, nil
}

// RestoreBackup 은 검증된 백업을 빈 데이터 디렉터리로 복사한다. 키링은 따로 가져다 놓아야 한다.
//
// 백업으로 되돌리는 것은 정의상 롤백이다. 다른 위치(extraCPDirs)의 체크포인트가 더 나중 상태를 가리키면
// 서버는 기동을 거부하므로, 서버 신원 키로 서명한 rebase 체크포인트를 모든 위치에 남겨 "운영자가 의도적으로
// 이 시점으로 되돌렸다"는 사실을 기록한다. 브라우저는 seq 가 줄어든 것을 보고 사용자에게 경고한다(숨길 수 없다).
func RestoreBackup(src, dataDir string, signer *hybridsig.PrivateKey, serverID string, extraCPDirs []string) (BackupManifest, error) {
	m, err := VerifyBackup(src, signer.Public())
	if err != nil {
		return m, err
	}
	if m.Body.Server != serverID {
		return m, errors.New("app: backup belongs to a different server")
	}
	// 되돌리기 전의 마지막 상태(다른 위치 기준)
	prev, err := checkpoint.Load(extraCPDirs, signer.Public(), serverID)
	if err != nil {
		return m, err
	}
	if err := prepareEmptyDirExcept(dataDir, append([]string{"keyring.mbk", fsutil.LockFileName}, LaunchScriptNames...)...); err != nil {
		return m, err
	}
	for _, f := range m.Body.Files {
		to := filepath.Join(dataDir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return m, err
		}
		if err := copyPlain(filepath.Join(src, filepath.FromSlash(f.Path)), to); err != nil {
			return m, err
		}
	}
	fromSeq, fromHead := m.Body.Seq, m.Body.Head
	for _, c := range prev {
		if c.Body.Seq > fromSeq {
			fromSeq, fromHead = c.Body.Seq, c.Body.Head
		}
	}
	cp, err := checkpoint.Sign(signer, checkpoint.Body{Server: serverID, Seq: m.Body.Seq, Head: m.Body.Head, Time: time.Now().UTC(),
		RebaseFromSeq: fromSeq, RebaseFromHead: fromHead})
	if err != nil {
		return m, err
	}
	return m, checkpoint.Append(append([]string{dataDir}, extraCPDirs...), cp)
}

// LaunchScriptNames 는 데이터 폴더에 둘 수 있는 실행 스크립트(manactl launch-script) 이름.
// 비밀 값이 없고 백업·검증은 정해진 파일만 다루므로, 복원할 때 데이터 폴더에 있어도 된다.
var LaunchScriptNames = []string{"start-manaboard.sh", "start-manaboard.ps1"}

func prepareEmptyDir(dir string) error { return prepareEmptyDirExcept(dir) }

func prepareEmptyDirExcept(dir string, allowed ...string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !slices.Contains(allowed, e.Name()) {
			return fmt.Errorf("app: %s is not empty", dir)
		}
	}
	return nil
}

func hashTree(root string) ([]BackupFile, error) {
	var out []BackupFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == BackupManifestName {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		out = append(out, BackupFile{Path: rel, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func copyTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range ents {
		// 쓰는 중인 임시 파일은 건너뛴다(커밋되지 않은 첨부).
		if e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if err := copyPlain(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyPlain(src, dst string) error {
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
	if err != nil {
		os.Remove(dst)
	}
	return err
}

func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
