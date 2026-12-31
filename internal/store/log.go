// Package store 는 외부 DB 없이 동작하는 추가 전용(append-only) 암호화 로그 저장소다.
//
// 디스크 형식 (레코드 하나):
//
//	len(u32) | header | sealed payload | mac(64)
//	header = ver(1) | seq(u64) | kind(u16) | time(i64 unix nano) | prevMAC(64)
//	sealed = seal.Key.Seal("store/record", aad=header, payload)
//	mac    = HMAC-SHA512(macKey, header || sealed)
//
// 보장 범위:
//   - 기밀성: 페이로드는 레코드마다 다른 HKDF 서브키로 AES-256-GCM 암호화.
//   - 무결성: 각 레코드의 MAC 이 직전 레코드 MAC 을 포함하므로(해시 체인),
//     중간 레코드 삭제·순서 변경·삽입·다른 저장소 레코드 이식이 모두 검출된다.
//   - 꼬리 절단(마지막 N개 삭제)은 체인만으로는 검출할 수 없으므로 Head() 값을
//     외부(감사 로그, 별도 매체, 서명된 체크포인트)에 주기적으로 기록해야 한다.
//
// 문서/ACL/계정 등 모든 상태는 이 로그의 이벤트를 재생(replay)해 메모리 인덱스로 만든다.
package store

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"manaboard/internal/crypto/seal"
)

const (
	recVersion  = 1
	macSize     = sha512.Size
	headerSize  = 1 + 8 + 2 + 8 + macSize
	maxRecord   = 64 << 20 // 레코드 최대 64MiB (대용량 파일은 청크로 분할)
	sealPurpose = "store/record"
)

// Kind 는 레코드 종류. 상위 계층(doc, acl, auth)이 값을 정의한다.
type Kind uint16

// Record 는 복호화된 레코드.
type Record struct {
	Seq     uint64
	Kind    Kind
	Time    time.Time
	Payload []byte
}

var (
	// ErrCorrupt 는 변조·손상(MAC/체인/복호화 실패)을 뜻한다. 자동 복구하지 않는다.
	ErrCorrupt = errors.New("store: integrity check failed")
	// ErrTornTail 은 마지막 레코드가 중간에 끊긴 상태(쓰기 도중 전원 차단 등)를 뜻한다.
	// 완전한 레코드는 모두 정상이며, RepairTornTail 로 끊긴 바이트만 잘라낼 수 있다.
	ErrTornTail = errors.New("store: torn record at end of log")
	// ErrPoisoned 는 fsync 실패 등으로 디스크 상태를 신뢰할 수 없어 쓰기를 중단한 상태.
	ErrPoisoned = errors.New("store: log poisoned by earlier write failure; restart required")
)

// Log 는 열린 저장소.
type Log struct {
	mu     sync.Mutex
	f      *os.File
	enc    *seal.Key
	macKey []byte
	seq    uint64
	head   [macSize]byte
	size   int64 // 마지막으로 검증·기록된 레코드의 끝 오프셋
	failed error
}

// Open 은 path 의 로그를 열고(없으면 생성) 전체 체인을 검증한다.
// fn 이 nil 이 아니면 검증하며 각 레코드를 순서대로 전달한다(인덱스 재구성용).
// fn 이 오류를 반환하면 Open 도 실패한다.
func Open(path string, enc, mac *seal.Key, fn func(Record) error) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f, enc: enc, macKey: mac.Bytes()}
	if err := l.replay(fn); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// RepairTornTail 은 끊긴 마지막 레코드의 바이트만 잘라낸다. 완전한 레코드는 건드리지 않으며,
// 변조(ErrCorrupt)는 복구하지 않는다. 잘라낸 바이트 수를 반환한다.
// 운영자가 명시적으로 실행하는 작업이며, 잘린 내용은 되살릴 수 없다.
func RepairTornTail(path string, enc, mac *seal.Key) (int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	l := &Log{f: f, enc: enc, macKey: mac.Bytes()}
	defer l.Close()
	err = l.replay(nil)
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

func (l *Log) replay(fn func(Record) error) error {
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(l.f)
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("%w: incomplete length at seq %d (offset %d)", ErrTornTail, l.seq+1, l.size)
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n < headerSize+seal.Overhead+macSize || n > maxRecord {
			return fmt.Errorf("%w: bad length at seq %d", ErrCorrupt, l.seq+1)
		}
		buf := make([]byte, n)
		if got, err := io.ReadFull(r, buf); err != nil {
			// 길이 필드만 키워 정상 레코드를 "끊긴 꼬리"로 위장하는 변조를 구분한다:
			// 남은 바이트가 그 자체로 MAC 검증을 통과하는 완전한 레코드라면 쓰기 중단이 아니라 변조다.
			if got >= headerSize+seal.Overhead+macSize {
				tail := buf[:got]
				m := hmac.New(sha512.New, l.macKey)
				m.Write(tail[:got-macSize])
				if hmac.Equal(m.Sum(nil), tail[got-macSize:]) {
					return fmt.Errorf("%w: length field tampered at seq %d", ErrCorrupt, l.seq+1)
				}
			}
			return fmt.Errorf("%w: incomplete record at seq %d (offset %d)", ErrTornTail, l.seq+1, l.size)
		}
		rec, err := l.verify(buf)
		if err != nil {
			return err
		}
		l.size += 4 + int64(n)
		if fn != nil {
			if err := fn(rec); err != nil {
				return err
			}
		}
	}
	_, err := l.f.Seek(l.size, io.SeekStart)
	return err
}

func (l *Log) verify(buf []byte) (Record, error) {
	body, tag := buf[:len(buf)-macSize], buf[len(buf)-macSize:]
	m := hmac.New(sha512.New, l.macKey)
	m.Write(body)
	if !hmac.Equal(m.Sum(nil), tag) {
		return Record{}, fmt.Errorf("%w: bad MAC at seq %d", ErrCorrupt, l.seq+1)
	}
	h := body[:headerSize]
	seq := binary.BigEndian.Uint64(h[1:9])
	if h[0] != recVersion || seq != l.seq+1 || !hmac.Equal(h[19:19+macSize], l.head[:]) {
		return Record{}, fmt.Errorf("%w: chain broken at seq %d", ErrCorrupt, l.seq+1)
	}
	pt, err := l.enc.Open(sealPurpose, h, body[headerSize:])
	if err != nil {
		return Record{}, fmt.Errorf("%w: decrypt failed at seq %d", ErrCorrupt, seq)
	}
	l.seq = seq
	copy(l.head[:], tag)
	return Record{
		Seq:     seq,
		Kind:    Kind(binary.BigEndian.Uint16(h[9:11])),
		Time:    time.Unix(0, int64(binary.BigEndian.Uint64(h[11:19]))).UTC(),
		Payload: pt,
	}, nil
}

// Append 는 레코드를 암호화해 추가하고 fsync 한 뒤 시퀀스 번호를 반환한다.
// 오류가 나면 레코드는 기록되지 않은 것으로 취급해야 한다(호출자는 메모리 상태를 바꾸지 말 것).
func (l *Log) Append(kind Kind, payload []byte) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, errors.New("store: closed")
	}
	if l.failed != nil {
		return 0, l.failed
	}
	seq := l.seq + 1
	h := make([]byte, headerSize)
	h[0] = recVersion
	binary.BigEndian.PutUint64(h[1:9], seq)
	binary.BigEndian.PutUint16(h[9:11], uint16(kind))
	binary.BigEndian.PutUint64(h[11:19], uint64(time.Now().UnixNano()))
	copy(h[19:], l.head[:])
	sealed, err := l.enc.Seal(sealPurpose, h, payload)
	if err != nil {
		return 0, err
	}
	body := append(h, sealed...)
	m := hmac.New(sha512.New, l.macKey)
	m.Write(body)
	tag := m.Sum(nil)
	total := len(body) + macSize
	if total > maxRecord {
		return 0, errors.New("store: record too large")
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+total), uint32(total))
	out = append(append(out, body...), tag...)
	if _, err := l.f.Write(out); err != nil {
		// 일부만 써졌을 수 있으므로 마지막 정상 오프셋으로 되돌린다. 되돌리기도 실패하면 쓰기 중단.
		if terr := l.rollback(); terr != nil {
			l.failed = fmt.Errorf("%w: %v (rollback: %v)", ErrPoisoned, err, terr)
		}
		return 0, err
	}
	if err := l.f.Sync(); err != nil {
		// fsync 실패 후의 페이지 캐시 상태는 신뢰할 수 없다(fsyncgate). 재시작해 디스크에서 다시 검증할 것.
		l.failed = fmt.Errorf("%w: fsync: %v", ErrPoisoned, err)
		return 0, l.failed
	}
	l.seq = seq
	l.size += int64(len(out))
	copy(l.head[:], tag)
	return seq, nil
}

func (l *Log) rollback() error {
	if err := l.f.Truncate(l.size); err != nil {
		return err
	}
	_, err := l.f.Seek(l.size, io.SeekStart)
	return err
}

// Head 는 현재 시퀀스와 체인 머리 MAC 을 반환한다. 외부 체크포인트에 기록할 것.
func (l *Log) Head() (uint64, [macSize]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

// Close 는 파일을 닫고 MAC 키를 지운다.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	clear(l.macKey)
	return err
}
