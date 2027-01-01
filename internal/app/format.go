package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"manaboard/internal/fsutil"
	"manaboard/internal/keyring"
	"manaboard/internal/store"
)

// 데이터 형식 버전
//
// 데이터 디렉터리의 FORMAT.json 에 저장소·키링·이벤트 스키마 버전을 적어 둔다.
//   - 이 바이너리보다 새 형식이면 기동을 거부한다(옛 바이너리로 되돌려 새 데이터를 망가뜨리는 것을 막음).
//   - 옛 형식이면 `manactl migrate` 를 먼저 돌리라고 안내한다(자동 변환하지 않는다 — 변환 전 백업이 필요).
//   - 이벤트 페이로드를 바꿀 때는 새 이벤트 종류를 만드는 것이 원칙이라 EventSchema 는 거의 오르지 않는다.
//     재생으로 해결되지 않는 변화(예: 봉인 방식 변경)가 생길 때만 올리고 Migrations 에 변환 단계를 추가한다.

// FormatFileName 은 형식 버전 파일.
const FormatFileName = "FORMAT.json"

// Format 은 데이터 디렉터리의 형식 버전.
type Format struct {
	Store       int `json:"store"`
	Keyring     int `json:"keyring"`
	EventSchema int `json:"event_schema"`
}

// CurrentFormat 은 이 바이너리가 쓰는 형식.
var CurrentFormat = Format{Store: store.FormatVersion, Keyring: keyring.FormatVersion, EventSchema: 1}

var (
	ErrFormatNewer = errors.New("app: data was written by a newer manaboard; refusing to start")
	ErrFormatOlder = errors.New("app: data format is older than this manaboard; run `manactl migrate` (after a backup)")
)

// Migration 은 형식 한 단계 변환.
type Migration struct {
	From, To Format
	Describe string
	Apply    func(dataDir string, passphrase []byte) error
}

// Migrations 는 알려진 변환 단계(오래된 것부터). 지금은 없다(v2 가 첫 공개 형식).
var Migrations []Migration

// ReadFormat 은 형식 파일을 읽는다. 없으면 ok=false.
func ReadFormat(dataDir string) (f Format, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dataDir, FormatFileName))
	if errors.Is(err, os.ErrNotExist) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, false, fmt.Errorf("app: %s: %w", FormatFileName, err)
	}
	return f, true, nil
}

// WriteFormat 은 형식 파일을 원자적으로 쓴다.
func WriteFormat(dataDir string, f Format) error {
	b, _ := json.MarshalIndent(f, "", "  ")
	return fsutil.WriteAtomic(filepath.Join(dataDir, FormatFileName), append(b, '\n'), 0o600)
}

// CheckFormat 은 데이터 디렉터리 형식이 이 바이너리와 맞는지 확인한다. 형식 파일이 없으면 현재 형식으로 만든다
// (새 설치이거나, 형식 파일이 생기기 전의 v2 데이터).
func CheckFormat(dataDir string) error {
	f, ok, err := ReadFormat(dataDir)
	if err != nil {
		return err
	}
	if !ok {
		return WriteFormat(dataDir, CurrentFormat)
	}
	return compareFormat(f)
}

func compareFormat(f Format) error {
	switch {
	case f.Store > CurrentFormat.Store || f.Keyring > CurrentFormat.Keyring || f.EventSchema > CurrentFormat.EventSchema:
		return fmt.Errorf("%w (data %+v, binary %+v)", ErrFormatNewer, f, CurrentFormat)
	case f != CurrentFormat:
		return fmt.Errorf("%w (data %+v, binary %+v)", ErrFormatOlder, f, CurrentFormat)
	}
	return nil
}

// Migrate 는 형식이 현재가 될 때까지 알려진 변환을 차례로 적용한다. 적용한 단계 설명을 돌려준다.
func Migrate(dataDir string, passphrase []byte) ([]string, error) {
	f, ok, err := ReadFormat(dataDir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []string{"wrote " + FormatFileName}, WriteFormat(dataDir, CurrentFormat)
	}
	var done []string
	for f != CurrentFormat {
		if err := compareFormat(f); errors.Is(err, ErrFormatNewer) {
			return done, err
		}
		var step *Migration
		for i := range Migrations {
			if Migrations[i].From == f {
				step = &Migrations[i]
				break
			}
		}
		if step == nil {
			return done, fmt.Errorf("app: no migration from %+v", f)
		}
		if err := step.Apply(dataDir, passphrase); err != nil {
			return done, fmt.Errorf("app: migration %q: %w", step.Describe, err)
		}
		f = step.To
		if err := WriteFormat(dataDir, f); err != nil {
			return done, err
		}
		done = append(done, step.Describe)
	}
	return done, nil
}
