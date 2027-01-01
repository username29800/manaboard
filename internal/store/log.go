// Package store 는 외부 DB 없이 동작하는 추가 전용(append-only) 암호화 로그 저장소다.
//
// 디스크 형식 v2 (레코드 하나):
//
//	len(u32) | header | sealed body | mac(64)
//	header = ver(1)=2 | epoch(u32) | seq(u64) | prevMAC(64)
//	body   = kind(u16) | time(i64 unix nano) | plen(u32) | payload | 0 패딩 (PADMÉ 길이)
//	sealed = seal.Key.Seal("store/record", aad=header, body)        — epoch 의 암호화 키
//	mac    = HMAC-SHA512(macKey[epoch], header || sealed)
//
// 보장 범위:
//   - 기밀성: 레코드마다 다른 HKDF 서브키로 AES-256-GCM 암호화. 이벤트 종류와 시각도
//     암호문 안에 있고 길이는 PADMÉ 로 채워, 디스크만 본 사람은 활동 종류를 알 수 없다
//     (기록 횟수와 대략적인 크기, 파일 수정 시각은 여전히 드러난다).
//   - 무결성: MAC 체인으로 삭제·재배열·삽입·이식을 검출. 꼬리 절단은 서명 체크포인트(checkpoint 패키지)로 검출.
//   - 키 순환: 레코드마다 키 epoch 를 기록한다. 새 epoch 로 순환한 뒤 Rewrite 로 전체를 다시
//     암호화하면 이전 epoch 키를 폐기할 수 있다(이전 백업의 암호학적 파기).
//
// 문서/ACL/계정 등 모든 상태는 이 로그의 이벤트를 재생해 메모리 인덱스로 만든다(event 패키지).
package store

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"sync"
	"time"

	"manaboard/internal/crypto/seal"
)

const (
	recVersion  = FormatVersion
	macSize     = sha512.Size
	headerSize  = 1 + 4 + 8 + macSize
	bodyFixed   = 2 + 8 + 4
	minRecord   = headerSize + seal.Overhead + bodyFixed + macSize
	maxRecord   = 64 << 20 // 레코드 최대 64MiB (대용량 파일은 blob 저장소 사용)
	sealPurpose = "store/record"
)

// Kind 는 레코드 종류. 상위 계층(event 패키지)이 값을 정의한다.
type Kind uint16

// SnapshotKind 는 상태 스냅샷 레코드용으로 예약된 종류.
const SnapshotKind Kind = 0x0001

// Record 는 복호화된 레코드.
type Record struct {
	Seq     uint64
	Epoch   uint32
	Kind    Kind
	Time    time.Time
	Payload []byte
	MAC     [macSize]byte // 이 레코드까지의 체인 머리 (체크포인트 대조용)
}

// KeySource 는 epoch 별 키를 제공한다. keyring.DataKeys 가 구현한다.
type KeySource interface {
	// Current 는 새 레코드에 쓸 epoch.
	Current() uint32
	// Keys 는 epoch 의 (암호화 키, MAC 키). 폐기된 epoch 면 ok=false.
	Keys(epoch uint32) (enc, mac *seal.Key, ok bool)
}

var (
	// ErrCorrupt 는 변조·손상(MAC/체인/복호화 실패)을 뜻한다. 자동 복구하지 않는다.
	ErrCorrupt = errors.New("store: integrity check failed")
	// ErrTornTail 은 마지막 레코드가 중간에 끊긴 상태(쓰기 도중 전원 차단 등)를 뜻한다.
	ErrTornTail = errors.New("store: torn record at end of log")
	// ErrPoisoned 는 fsync 실패 등으로 디스크 상태를 신뢰할 수 없어 쓰기를 중단한 상태.
	ErrPoisoned = errors.New("store: log poisoned by earlier write failure; restart required")
	// ErrUnknownEpoch 는 키가 없는(폐기된) epoch 의 레코드를 만났음을 뜻한다.
	ErrUnknownEpoch = errors.New("store: record uses an unknown or destroyed key epoch")
)

// Log 는 열린 저장소.
type Log struct {
	path string
	ks   KeySource

	mu      sync.Mutex // 파일 쓰기와 체인 상태
	f       *os.File
	seq     uint64
	head    [macSize]byte
	size    int64
	failed  error
	written uint64 // 파일에 쓴 마지막 seq (fsync 전일 수 있음)

	syncMu sync.Mutex // 그룹 커밋: 여러 Append 가 fsync 한 번을 공유
	synced uint64

	snapshots []uint64        // SnapshotKind 레코드의 seq
	epochs    map[uint32]bool // 로그에 등장한 epoch
}

// Open 은 path 의 로그를 열고(없으면 생성) 전체 체인을 검증·복호화한다.
// fn 이 nil 이 아니면 모든 레코드를 순서대로 전달한다. fn 이 오류를 반환하면 Open 도 실패한다.
// 스냅샷부터 재생하려면 fn 을 nil 로 열고 LastSnapshot / ReplayFrom 을 쓴다.
func Open(path string, ks KeySource, fn func(Record) error) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{path: path, ks: ks, f: f, epochs: map[uint32]bool{}}
	if err := l.scan(fn); err != nil {
		f.Close()
		return nil, err
	}
	l.written, l.synced = l.seq, l.seq
	return l, nil
}

// RepairTornTail 은 끊긴 마지막 레코드의 바이트만 잘라낸다. 변조(ErrCorrupt)는 복구하지 않는다.
func RepairTornTail(path string, ks KeySource) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	l := &Log{path: path, ks: ks, f: f, epochs: map[uint32]bool{}}
	err = l.scan(nil)
	if err == nil {
		return 0, nil
	}
	if !errors.Is(err, ErrTornTail) {
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := f.Truncate(l.size); err != nil {
		return 0, err
	}
	return st.Size() - l.size, f.Sync()
}

// reader 는 파일 앞에서부터 레코드를 검증하며 읽는다. scan 과 ReplayFrom 이 공유한다.
type reader struct {
	ks   KeySource
	r    *bufio.Reader
	seq  uint64
	head [macSize]byte
	size int64
}

func (rd *reader) macKey(epoch uint32) ([]byte, *seal.Key, error) {
	enc, mac, ok := rd.ks.Keys(epoch)
	if !ok {
		return nil, nil, fmt.Errorf("%w: epoch %d at seq %d", ErrUnknownEpoch, epoch, rd.seq+1)
	}
	return mac.Bytes(), enc, nil
}

// next 는 다음 레코드를 반환한다. 파일 끝이면 io.EOF.
func (rd *reader) next() (Record, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(rd.r, lenBuf[:]); err != nil {
		if err == io.EOF {
			return Record{}, io.EOF
		}
		return Record{}, fmt.Errorf("%w: incomplete length at seq %d (offset %d)", ErrTornTail, rd.seq+1, rd.size)
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n < minRecord || n > maxRecord {
		return Record{}, fmt.Errorf("%w: bad length at seq %d", ErrCorrupt, rd.seq+1)
	}
	buf := make([]byte, n)
	if got, err := io.ReadFull(rd.r, buf); err != nil {
		// 길이 필드만 키워 정상 레코드를 "끊긴 꼬리"로 위장하는 변조를 구분한다:
		// 남은 바이트가 그 자체로 MAC 검증을 통과하는 완전한 레코드라면 변조다.
		if got >= minRecord && buf[0] == recVersion {
			if mk, _, kerr := rd.macKey(binary.BigEndian.Uint32(buf[1:5])); kerr == nil {
				m := hmac.New(sha512.New, mk)
				m.Write(buf[:got-macSize])
				if hmac.Equal(m.Sum(nil), buf[got-macSize:got]) {
					return Record{}, fmt.Errorf("%w: length field tampered at seq %d", ErrCorrupt, rd.seq+1)
				}
			}
		}
		return Record{}, fmt.Errorf("%w: incomplete record at seq %d (offset %d)", ErrTornTail, rd.seq+1, rd.size)
	}
	body, tag := buf[:n-macSize], buf[n-macSize:]
	h := body[:headerSize]
	if h[0] != recVersion {
		return Record{}, fmt.Errorf("%w: unsupported record version %d at seq %d", ErrCorrupt, h[0], rd.seq+1)
	}
	epoch := binary.BigEndian.Uint32(h[1:5])
	mk, enc, err := rd.macKey(epoch)
	if err != nil {
		return Record{}, err
	}
	m := hmac.New(sha512.New, mk)
	m.Write(body)
	ok := hmac.Equal(m.Sum(nil), tag)
	clear(mk)
	if !ok {
		return Record{}, fmt.Errorf("%w: bad MAC at seq %d", ErrCorrupt, rd.seq+1)
	}
	seq := binary.BigEndian.Uint64(h[5:13])
	if seq != rd.seq+1 || !hmac.Equal(h[13:13+macSize], rd.head[:]) {
		return Record{}, fmt.Errorf("%w: chain broken at seq %d", ErrCorrupt, rd.seq+1)
	}
	pt, err := enc.Open(sealPurpose, h, body[headerSize:])
	if err != nil || len(pt) < bodyFixed {
		return Record{}, fmt.Errorf("%w: decrypt failed at seq %d", ErrCorrupt, seq)
	}
	plen := binary.BigEndian.Uint32(pt[10:14])
	if int(plen) > len(pt)-bodyFixed {
		return Record{}, fmt.Errorf("%w: bad payload length at seq %d", ErrCorrupt, seq)
	}
	rd.seq = seq
	copy(rd.head[:], tag)
	rd.size += 4 + int64(n)
	rec := Record{
		Seq:     seq,
		Epoch:   epoch,
		Kind:    Kind(binary.BigEndian.Uint16(pt[0:2])),
		Time:    time.Unix(0, int64(binary.BigEndian.Uint64(pt[2:10]))).UTC(),
		Payload: pt[bodyFixed : bodyFixed+int(plen)],
	}
	copy(rec.MAC[:], tag)
	return rec, nil
}

func (l *Log) scan(fn func(Record) error) error {
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	rd := &reader{ks: l.ks, r: bufio.NewReaderSize(l.f, 1<<16)}
	defer func() { l.seq, l.head, l.size = rd.seq, rd.head, rd.size }()
	for {
		rec, err := rd.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		l.epochs[rec.Epoch] = true
		if rec.Kind == SnapshotKind {
			l.snapshots = append(l.snapshots, rec.Seq)
		}
		if fn != nil {
			if err := fn(rec); err != nil {
				return err
			}
		}
	}
	_, err := l.f.Seek(rd.size, io.SeekStart)
	return err
}

// LastSnapshot 은 마지막 스냅샷 레코드의 seq (없으면 0).
func (l *Log) LastSnapshot() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.snapshots) == 0 {
		return 0
	}
	return l.snapshots[len(l.snapshots)-1]
}

// Epochs 는 로그에 등장하는 키 epoch 목록 (키 폐기 가능 여부 판단용).
func (l *Log) Epochs() map[uint32]bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[uint32]bool{}
	for e := range l.epochs {
		out[e] = true
	}
	return out
}

// ReplayFrom 은 seq >= from 인 레코드를 fn 에 전달한다(읽기 전용, 체인 재검증 포함).
func (l *Log) ReplayFrom(from uint64, fn func(Record) error) error {
	f, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer f.Close()
	l.mu.Lock()
	limit := l.written
	l.mu.Unlock()
	rd := &reader{ks: l.ks, r: bufio.NewReaderSize(f, 1<<16)}
	for rd.seq < limit {
		rec, err := rd.next()
		if err != nil {
			return err
		}
		if rec.Seq >= from {
			if err := fn(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// padme 는 PADMÉ 패딩 길이(최대 약 12% 오버헤드)로 L 을 올림한다.
func padme(L int) int {
	if L < 256 {
		return 256
	}
	e := bits.Len(uint(L)) - 1
	s := bits.Len(uint(e))
	z := e - s
	mask := (1 << z) - 1
	return (L + mask) &^ mask
}

// Append 는 레코드를 암호화해 추가하고 fsync 가 끝난 뒤 시퀀스 번호를 반환한다.
// 동시에 들어온 Append 들은 fsync 한 번을 공유한다(그룹 커밋).
// 오류가 나면 레코드는 기록되지 않은 것으로 취급해야 한다(호출자는 메모리 상태를 바꾸지 말 것).
func (l *Log) Append(kind Kind, payload []byte) (uint64, error) {
	seq, err := l.write(kind, payload, time.Now())
	if err != nil {
		return 0, err
	}
	if err := l.sync(seq); err != nil {
		return 0, err
	}
	return seq, nil
}

func (l *Log) write(kind Kind, payload []byte, at time.Time) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, errors.New("store: closed")
	}
	if l.failed != nil {
		return 0, l.failed
	}
	epoch := l.ks.Current()
	enc, mac, ok := l.ks.Keys(epoch)
	if !ok {
		return 0, ErrUnknownEpoch
	}
	if len(payload) > maxRecord-minRecord-1024 {
		return 0, errors.New("store: record too large")
	}
	seq := l.seq + 1
	h := make([]byte, headerSize)
	h[0] = recVersion
	binary.BigEndian.PutUint32(h[1:5], epoch)
	binary.BigEndian.PutUint64(h[5:13], seq)
	copy(h[13:], l.head[:])
	body := make([]byte, bodyFixed, padme(bodyFixed+len(payload)))
	binary.BigEndian.PutUint16(body[0:2], uint16(kind))
	binary.BigEndian.PutUint64(body[2:10], uint64(at.UnixNano()))
	binary.BigEndian.PutUint32(body[10:14], uint32(len(payload)))
	body = append(body, payload...)
	body = body[:cap(body)] // 나머지는 0 패딩
	sealed, err := enc.Seal(sealPurpose, h, body)
	if err != nil {
		return 0, err
	}
	rec := append(h, sealed...)
	mk := mac.Bytes()
	m := hmac.New(sha512.New, mk)
	clear(mk)
	m.Write(rec)
	tag := m.Sum(nil)
	total := len(rec) + macSize
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+total), uint32(total))
	out = append(append(out, rec...), tag...)
	if _, err := l.f.Write(out); err != nil {
		// 일부만 써졌을 수 있으므로 마지막 정상 오프셋으로 되돌린다. 되돌리기도 실패하면 쓰기 중단.
		if terr := l.rollback(); terr != nil {
			l.failed = fmt.Errorf("%w: %v (rollback: %v)", ErrPoisoned, err, terr)
		}
		return 0, err
	}
	l.seq = seq
	l.written = seq
	l.size += int64(len(out))
	copy(l.head[:], tag)
	l.epochs[epoch] = true
	if kind == SnapshotKind {
		l.snapshots = append(l.snapshots, seq)
	}
	return seq, nil
}

func (l *Log) sync(seq uint64) error {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	if l.synced >= seq {
		return nil // 다른 Append 의 fsync 가 이미 이 레코드까지 디스크에 내렸다
	}
	l.mu.Lock()
	target, f, failed := l.written, l.f, l.failed
	l.mu.Unlock()
	if failed != nil {
		return failed
	}
	if f == nil {
		return errors.New("store: closed")
	}
	if err := f.Sync(); err != nil {
		// fsync 실패 후의 페이지 캐시 상태는 신뢰할 수 없다(fsyncgate). 재시작해 디스크에서 다시 검증할 것.
		l.mu.Lock()
		l.failed = fmt.Errorf("%w: fsync: %v", ErrPoisoned, err)
		failed = l.failed
		l.mu.Unlock()
		return failed
	}
	l.synced = target
	return nil
}

func (l *Log) rollback() error {
	if err := l.f.Truncate(l.size); err != nil {
		return err
	}
	_, err := l.f.Seek(l.size, io.SeekStart)
	return err
}

// Head 는 현재 시퀀스와 체인 머리 MAC 을 반환한다(디스크에 fsync 된 것만).
func (l *Log) Head() (uint64, [macSize]byte) {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.synced == l.seq {
		return l.seq, l.head
	}
	// 아직 fsync 되지 않은 레코드가 있으면 그 이전 상태를 알 수 없으므로, 호출자가 다시 시도하도록 동기화한다.
	if l.f != nil && l.failed == nil && l.f.Sync() == nil {
		l.synced = l.seq
	}
	return l.seq, l.head
}

// Close 는 파일을 닫는다.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Rewrite 는 src 의 모든 레코드를 현재 epoch 키로 다시 암호화해 dst 에 쓴다(키 순환 후 압축).
// 레코드 종류·시각·순서는 보존되며 새 MAC 체인이 만들어진다. dst 는 존재하지 않아야 한다.
// 반환값은 (이전 머리, 새 머리, 레코드 수).
func Rewrite(src, dst string, ks KeySource) (oldHead, newHead [macSize]byte, n uint64, err error) {
	if _, err := os.Stat(dst); err == nil {
		return oldHead, newHead, 0, fmt.Errorf("store: %s already exists", dst)
	}
	in, err := Open(src, ks, nil)
	if err != nil {
		return oldHead, newHead, 0, err
	}
	defer in.Close()
	out, err := Open(dst, ks, nil)
	if err != nil {
		return oldHead, newHead, 0, err
	}
	defer out.Close()
	err = in.ReplayFrom(1, func(r Record) error {
		_, err := out.writeAt(r)
		return err
	})
	if err != nil {
		return oldHead, newHead, 0, err
	}
	if err := out.f.Sync(); err != nil {
		return oldHead, newHead, 0, err
	}
	n, oldHead = in.seq, in.head
	_, newHead = out.seq, out.head
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		d.Sync() // 디렉터리 엔트리까지 내린다(지원되는 OS 에서)
		d.Close()
	}
	return oldHead, newHead, n, nil
}

// writeAt 은 원래 시각을 유지한 채 레코드를 다시 쓴다(Rewrite 전용, fsync 없음).
func (l *Log) writeAt(r Record) (uint64, error) {
	return l.write(r.Kind, r.Payload, r.Time)
}

// CopyTo 는 지금까지 fsync 된 레코드를 dst 에 복사한다(온라인 백업용). 복사하는 동안 쓰기는 기다린다.
// 복사본은 그 시점 로그의 온전한 앞부분이므로 그대로 Open 할 수 있다. dst 는 존재하지 않아야 한다.
func (l *Log) CopyTo(dst string) (seq uint64, head [macSize]byte, err error) {
	l.syncMu.Lock()
	defer l.syncMu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, head, errors.New("store: closed")
	}
	if l.failed != nil {
		return 0, head, l.failed
	}
	if err := l.f.Sync(); err != nil {
		return 0, head, err
	}
	l.synced = l.seq
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, head, err
	}
	if _, err = io.Copy(out, io.NewSectionReader(l.f, 0, l.size)); err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return 0, head, err
	}
	return l.seq, l.head, nil
}

// FormatVersion 은 레코드 형식 버전(헤더 첫 바이트).
const FormatVersion = 2
