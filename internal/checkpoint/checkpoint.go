// Package checkpoint 는 저장소 체인 머리에 대한 서버 서명 체크포인트를 관리한다.
//
// MAC 체인은 "중간" 변조를 막지만, 마지막 레코드들을 통째로 지우는 꼬리 절단이나 저장소 전체를
// 예전 백업으로 되돌리는 롤백은 체인만으로 검출할 수 없다. 체크포인트는 (seq, 머리 MAC)을
// 서버 신원 키(하이브리드 ML-DSA-87 + Ed25519)로 서명한 기록이다.
//
//   - 서버는 체크포인트를 데이터 디렉터리와 별도 위치(-checkpoint-dir, 다른 매체 권장)에 추가한다.
//   - 기동 시 가장 최근 체크포인트보다 로그가 짧거나, 같은 seq 의 머리가 다르면 기동을 거부한다.
//   - 최신 체크포인트는 /api/transparency/checkpoint 로 공개된다. 브라우저는 서버 공개키를 처음
//     접속 때 고정(TOFU)하고 seq 가 줄어들면 경고한다 → 운영자가 몰래 롤백해도 사용자가 알아챈다.
//   - 키 순환으로 저장소를 다시 암호화하면 머리 값이 바뀌므로, 이전 머리와 새 머리를 함께 서명한
//     "rebase" 체크포인트를 남긴다. 검증은 마지막 rebase 이후의 체크포인트만 대상으로 한다.
package checkpoint

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/store"
)

// SignPurpose 는 체크포인트 서명 도메인.
const SignPurpose = "checkpoint/v1"

// FileName 은 체크포인트 파일 이름.
const FileName = "checkpoints.jsonl"

// Body 는 서명 대상.
type Body struct {
	Server    string    `json:"server"`
	Seq       uint64    `json:"seq"`
	Head      string    `json:"head"` // 머리 MAC (hex)
	AuditSeq  uint64    `json:"audit_seq,omitempty"`
	AuditHead string    `json:"audit_head,omitempty"`
	Time      time.Time `json:"time"`
	// Rebase 가 있으면 저장소가 다시 암호화되었음을 뜻한다(이전 체인의 마지막 머리).
	RebaseFromSeq  uint64 `json:"rebase_from_seq,omitempty"`
	RebaseFromHead string `json:"rebase_from_head,omitempty"`
}

// Signed 는 서명된 체크포인트(한 줄 JSON).
type Signed struct {
	Body Body   `json:"body"`
	Sig  string `json:"sig"`
}

func canonical(b Body) []byte {
	out, _ := json.Marshal(b) // 구조체 필드 순서가 고정이므로 결정적
	return out
}

// Sign 은 체크포인트에 서명한다.
func Sign(k *hybridsig.PrivateKey, b Body) (Signed, error) {
	sig, err := k.Sign(SignPurpose, canonical(b))
	if err != nil {
		return Signed{}, err
	}
	return Signed{Body: b, Sig: base64.StdEncoding.EncodeToString(sig)}, nil
}

// Verify 는 서명을 검증한다.
func (s Signed) Verify(pub *hybridsig.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil {
		return err
	}
	return hybridsig.Verify(pub, SignPurpose, canonical(s.Body), sig)
}

// HeadHex 는 MAC 을 hex 로.
func HeadHex(h [64]byte) string { return hex.EncodeToString(h[:]) }

// Append 는 체크포인트를 dirs 의 모든 위치에 추가한다(fsync). 하나라도 실패하면 오류.
func Append(dirs []string, s Signed) error {
	line, err := json.Marshal(s)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	var errs []error
	for _, d := range dirs {
		f, err := os.OpenFile(filepath.Join(d, FileName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := f.Write(line); err != nil {
			errs = append(errs, err)
		} else if err := f.Sync(); err != nil {
			errs = append(errs, err)
		}
		f.Close()
	}
	return errors.Join(errs...)
}

// Load 는 dirs 의 모든 체크포인트를 읽어 서명을 검증하고, 마지막 rebase 이후의 것만 반환한다.
// 서명이 틀린 줄이 있으면 오류(위조 시도). 위치 간 내용이 달라도 합집합을 쓴다(한쪽 삭제 대비).
func Load(dirs []string, pub *hybridsig.PublicKey, serverID string) ([]Signed, error) {
	var all []Signed
	for _, d := range dirs {
		f, err := os.Open(filepath.Join(d, FileName))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		var lines [][]byte
		for sc.Scan() {
			lines = append(lines, append([]byte(nil), sc.Bytes()...))
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
		for i, line := range lines {
			if len(line) == 0 {
				continue
			}
			var s Signed
			if err := json.Unmarshal(line, &s); err != nil {
				if i == len(lines)-1 {
					break // 쓰다 끊긴 마지막 줄만 허용
				}
				return nil, fmt.Errorf("checkpoint: %s line %d malformed", d, i+1)
			}
			if s.Body.Server != serverID || s.Verify(pub) != nil {
				return nil, fmt.Errorf("checkpoint: %s line %d has an invalid signature", d, i+1)
			}
			all = append(all, s)
		}
	} // 마지막 rebase(시각 기준) 이후만
	var lastRebase time.Time
	for _, s := range all {
		if s.Body.RebaseFromHead != "" && s.Body.Time.After(lastRebase) {
			lastRebase = s.Body.Time
		}
	}
	var out []Signed
	for _, s := range all {
		if !s.Body.Time.Before(lastRebase) {
			out = append(out, s)
		}
	}
	return out, nil
}

// Verifier 는 store.Open 콜백으로 레코드 MAC 을 체크포인트와 대조한다.
type Verifier struct {
	want    map[uint64]string
	maxSeq  uint64
	matched int
}

// NewVerifier 는 체크포인트 목록으로 검증기를 만든다.
func NewVerifier(cps []Signed) (*Verifier, error) {
	v := &Verifier{want: map[uint64]string{}}
	for _, c := range cps {
		if prev, ok := v.want[c.Body.Seq]; ok && prev != c.Body.Head {
			return nil, fmt.Errorf("checkpoint: conflicting signed heads for seq %d (fork)", c.Body.Seq)
		}
		v.want[c.Body.Seq] = c.Body.Head
		v.maxSeq = max(v.maxSeq, c.Body.Seq)
	}
	return v, nil
}

// Check 는 레코드마다 호출된다.
func (v *Verifier) Check(r store.Record) error {
	if h, ok := v.want[r.Seq]; ok {
		if HeadHex(r.MAC) != h {
			return fmt.Errorf("checkpoint: log head at seq %d differs from signed checkpoint (rollback or fork)", r.Seq)
		}
		v.matched++
	}
	return nil
}

// Finish 는 로그 끝에서 호출된다. 서명된 체크포인트보다 로그가 짧으면 꼬리 절단이다.
func (v *Verifier) Finish(lastSeq uint64) error {
	if lastSeq < v.maxSeq {
		return fmt.Errorf("checkpoint: log ends at seq %d but a signed checkpoint covers seq %d (records deleted from the end)", lastSeq, v.maxSeq)
	}
	return nil
}

// Matched 는 대조에 성공한 체크포인트 수.
func (v *Verifier) Matched() int { return v.matched }
