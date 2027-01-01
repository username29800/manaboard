// Package keystore 는 암호학적 파기(crypto-shredding)를 위한 데이터 키 저장소다.
//
// 추가 전용 로그에서는 데이터를 지울 수 없다. 그래서 파기 대상이 될 수 있는 데이터(문서 본문,
// 첨부 파일, 계정 비밀 정보)는 대상별 데이터 키(DEK)로 한 번 더 암호화해 로그에 기록하고,
// DEK 는 로그 밖의 이 가변 파일(keys.mbk)에만 둔다. 파기 = DEK 삭제 → 로그와 백업에 남은
// 암호문은 영구히 복호화 불가능해진다.
//
// 일관성 규칙 (로그 이벤트 ↔ 키 파일):
//   - 생성: 키 파일에 먼저 쓰고(fsync) → DataKeyCreated 기록. 중간에 죽으면 고아 키만 남고 기동 시 정리된다.
//   - 파기: DataKeyDestroyed 먼저 기록 → 키 파일에서 삭제. 중간에 죽으면 기동 시 다시 삭제한다.
//   - 키 파일을 예전 백업으로 되돌려 파기된 키를 되살리는 공격: 로그가 파기를 기억하므로 기동 시 다시 삭제된다.
//   - 로그에 살아 있어야 할 키가 키 파일에 없으면 데이터 손실이므로 기동을 거부한다.
//
// 한계: SSD 웨어 레벨링, 파일시스템 스냅샷, 키 파일 백업에 지운 키가 남을 수 있다.
// 키 파일 자체는 epoch 키로 봉인되므로, 키 파일 백업과 키링을 함께 가진 경우에만 해당한다.
package keystore

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"manaboard/internal/crypto/seal"
	"manaboard/internal/event"
	"manaboard/internal/store"
)

var (
	ErrNotFound  = errors.New("keystore: data key not found (destroyed?)")
	ErrDestroyed = errors.New("keystore: data key destroyed")
)

// Sealer 는 키 파일을 봉인할 키를 제공한다(keyring 의 현재 epoch "keystore" 키).
type Sealer interface {
	Current() (epoch uint32, k *seal.Key)
	Epoch(epoch uint32) (*seal.Key, bool)
}

type fileFormat struct {
	Epoch  uint32 `json:"epoch"`
	Sealed []byte `json:"sealed"`
}

type evKey struct {
	ID string `json:"id"`
}

// Store 는 데이터 키 저장소. event.Component 를 구현한다.
type Store struct {
	path   string
	sealer Sealer
	sink   event.Sink

	mu        sync.Mutex
	keys      map[string][]byte // 키 파일 내용
	live      map[string]bool   // 로그 기준 살아 있는 키
	destroyed map[string]bool   // 로그 기준 파기된 키
}

// Open 은 키 파일을 읽는다(없으면 빈 저장소). 로그 재생 전에 호출하고, 재생 후 Reconcile 을 호출한다.
func Open(path string, s Sealer) (*Store, error) {
	st := &Store{path: path, sealer: s, keys: map[string][]byte{}, live: map[string]bool{}, destroyed: map[string]bool{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil {
		return nil, errors.New("keystore: malformed key file")
	}
	k, ok := s.Epoch(ff.Epoch)
	if !ok {
		return nil, fmt.Errorf("keystore: key file sealed with unknown epoch %d", ff.Epoch)
	}
	pt, err := k.Open("keystore", []byte(filepath.Base(path)), ff.Sealed)
	if err != nil {
		return nil, errors.New("keystore: key file authentication failed")
	}
	defer clear(pt)
	var m map[string]string
	if err := json.Unmarshal(pt, &m); err != nil {
		return nil, errors.New("keystore: malformed key file contents")
	}
	for id, v := range m {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(raw) != seal.KeySize {
			return nil, errors.New("keystore: malformed data key")
		}
		st.keys[id] = raw
	}
	return st, nil
}

// AttachSink 는 재생 완료 후 호출한다.
func (s *Store) AttachSink(sink event.Sink) {
	s.mu.Lock()
	s.sink = sink
	s.mu.Unlock()
}

// Reconcile 은 재생 직후 키 파일을 로그 상태에 맞춘다(고아 키 정리, 되살아난 키 재파기).
// 살아 있어야 할 키가 없으면 오류.
func (s *Store) Reconcile() (removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var missing []string
	for id := range s.live {
		if _, ok := s.keys[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return 0, fmt.Errorf("keystore: %d live data keys missing from key file (data loss): %v", len(missing), missing)
	}
	for id, k := range s.keys {
		if !s.live[id] {
			clear(k)
			delete(s.keys, id)
			removed++
		}
	}
	if removed > 0 {
		return removed, s.saveLocked()
	}
	return 0, nil
}

func (s *Store) saveLocked() error {
	m := make(map[string]string, len(s.keys))
	for id, k := range s.keys {
		m[id] = base64.StdEncoding.EncodeToString(k)
	}
	pt, err := json.Marshal(m)
	if err != nil {
		return err
	}
	defer clear(pt)
	epoch, k := s.sealer.Current()
	sealed, err := k.Seal("keystore", []byte(filepath.Base(s.path)), pt)
	if err != nil {
		return err
	}
	b, err := json.Marshal(fileFormat{Epoch: epoch, Sealed: sealed})
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(s.path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Create 는 id 용 새 데이터 키를 만든다. id 는 "doc:<id>", "account:<id>" 처럼 대상을 나타낸다.
// 같은 id 의 키가 파기된 적 있으면 새 세대 id 를 쓸 것(호출자 책임: 예 "doc:<id>#<n>").
func (s *Store) Create(id string) (*seal.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live[id] || s.destroyed[id] {
		return nil, fmt.Errorf("keystore: data key %q already used", id)
	}
	k := seal.NewKey()
	s.keys[id] = k.Bytes()
	if err := s.saveLocked(); err != nil { // 1) 키 파일 먼저
		delete(s.keys, id)
		return nil, err
	}
	payload, _ := json.Marshal(evKey{ID: id})
	err := s.commit(event.DataKeyCreated, payload) // 2) 로그
	if err != nil {
		return nil, err // 고아 키는 다음 기동 때 Reconcile 이 정리
	}
	return k, nil
}

// Get 은 살아 있는 데이터 키를 반환한다.
func (s *Store) Get(id string) (*seal.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destroyed[id] {
		return nil, ErrDestroyed
	}
	b, ok := s.keys[id]
	if !ok || !s.live[id] {
		return nil, ErrNotFound
	}
	return seal.KeyFromBytes(b)
}

// Destroy 는 데이터 키를 영구 파기한다. 되돌릴 수 없다.
func (s *Store) Destroy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live[id] {
		return ErrNotFound
	}
	payload, _ := json.Marshal(evKey{ID: id})
	if err := s.commit(event.DataKeyDestroyed, payload); err != nil { // 1) 로그 먼저
		return err
	}
	if k, ok := s.keys[id]; ok { // 2) 키 파일
		clear(k)
		delete(s.keys, id)
	}
	return s.saveLocked()
}

// Resave 는 현재 epoch 키로 키 파일을 다시 봉인한다(키 순환 후).
func (s *Store) Resave() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) commit(kind store.Kind, payload []byte) error {
	apply := func() error { return s.applyLocked(kind, payload) }
	if s.sink == nil {
		return apply()
	}
	return s.sink.Commit(kind, payload, apply)
}

func (s *Store) applyLocked(kind store.Kind, payload []byte) error {
	var e evKey
	if err := json.Unmarshal(payload, &e); err != nil || e.ID == "" {
		return errors.New("keystore: bad event payload")
	}
	switch kind {
	case event.DataKeyCreated:
		if s.live[e.ID] || s.destroyed[e.ID] {
			return fmt.Errorf("keystore: duplicate data key %q", e.ID)
		}
		s.live[e.ID] = true
	case event.DataKeyDestroyed:
		if !s.live[e.ID] {
			return fmt.Errorf("keystore: destroying unknown data key %q", e.ID)
		}
		delete(s.live, e.ID)
		s.destroyed[e.ID] = true
	}
	return nil
}

// ApplyEvent 는 event.Applier 구현.
func (s *Store) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	if kind != event.DataKeyCreated && kind != event.DataKeyDestroyed {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return true, s.applyLocked(kind, payload)
}

type snapshot struct {
	Live      []string `json:"live"`
	Destroyed []string `json:"destroyed"`
}

func (s *Store) SnapshotName() string { return "keystore" }
func (s *Store) SnapshotLock()        { s.mu.Lock() }
func (s *Store) SnapshotUnlock()      { s.mu.Unlock() }

func (s *Store) Snapshot() ([]byte, error) {
	var sn snapshot
	for id := range s.live {
		sn.Live = append(sn.Live, id)
	}
	for id := range s.destroyed {
		sn.Destroyed = append(sn.Destroyed, id)
	}
	sort.Strings(sn.Live)
	sort.Strings(sn.Destroyed)
	return json.Marshal(sn)
}

func (s *Store) Restore(b []byte) error {
	var sn snapshot
	if err := json.Unmarshal(b, &sn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range sn.Live {
		s.live[id] = true
	}
	for _, id := range sn.Destroyed {
		s.destroyed[id] = true
	}
	return nil
}
