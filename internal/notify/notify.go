// Package notify 는 사용자별 알림함과 문서 주시 목록을 관리한다.
//
// 알림 내용과 주시 목록(어떤 문서를 보는지)도 민감한 메타데이터이므로 사용자별 데이터 키
// "inbox:<user>#<세대>" 로 봉인해 이벤트에 싣는다. 계정을 삭제하면 그 키를 파기해 로그·백업·스냅샷에 남은
// 알림까지 복호화할 수 없게 만든다(암호학적 파기).
//
// 알림은 사용자당 최근 MaxItems 개만 남긴다(오래된 것부터 버림).
package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"manaboard/internal/event"
	"manaboard/internal/keystore"
	"manaboard/internal/store"
)

// MaxItems 는 사용자당 보관하는 알림 수.
const MaxItems = 200

// MaxWatches 는 사용자당 주시할 수 있는 문서 수.
const MaxWatches = 500

// Item 은 알림 하나.
type Item struct {
	ID   uint64    `json:"id"`
	Kind string    `json:"kind"` // doc.edit, doc.post, thread.reply, account.approved, account.recovered, tag.decided …
	Doc  string    `json:"doc,omitempty"`
	Href string    `json:"href,omitempty"`
	Text string    `json:"text"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at"`
}

type inbox struct {
	dek      string
	items    []Item
	readUpTo uint64
	watches  map[string]bool
	sealed   []byte // 마지막 봉인 상태(스냅샷용)
	shredded bool
}

// state 는 봉인되는 사용자별 상태 전체.
type state struct {
	Items    []Item   `json:"items"`
	ReadUpTo uint64   `json:"read"`
	Watches  []string `json:"watches"`
	NextID   uint64   `json:"next"`
}

type (
	evOpen struct {
		User string `json:"user"`
		DEK  string `json:"dek"`
	}
	evState struct {
		User   string `json:"user"`
		Sealed []byte `json:"sealed"`
	}
	evUser struct {
		User string `json:"user"`
	}
)

// Store 는 알림 상태. event.Component 를 구현한다.
type Store struct {
	mu    sync.Mutex
	boxes map[string]*inbox
	next  map[string]uint64
	gens  map[string]int
	keys  *keystore.Store // nil 이면 봉인하지 않음(테스트)
	sink  event.Sink
	now   func() time.Time
}

// New 는 빈 저장소를 만든다.
func New(keys *keystore.Store) *Store {
	return &Store{boxes: map[string]*inbox{}, next: map[string]uint64{}, gens: map[string]int{}, keys: keys, now: time.Now}
}

// AttachSink 는 재생이 끝난 뒤 한 번 호출한다.
func (s *Store) AttachSink(sink event.Sink) {
	s.mu.Lock()
	s.sink = sink
	s.mu.Unlock()
}

func (s *Store) commitLocked(kind store.Kind, ev any) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	apply := func() error { return s.applyLocked(kind, payload) }
	if s.sink == nil {
		return apply()
	}
	return s.sink.Commit(kind, payload, apply)
}

func (s *Store) seal(dek string, st *state) ([]byte, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	if s.keys == nil {
		return b, nil
	}
	defer clear(b)
	k, err := s.keys.Get(dek)
	if err != nil {
		return nil, err
	}
	return k.Seal("notify/state", []byte(dek), b)
}

func (s *Store) open(dek string, sealed []byte) (*state, error) {
	b := sealed
	if s.keys != nil {
		k, err := s.keys.Get(dek)
		if err != nil {
			return nil, errShredded
		}
		if b, err = k.Open("notify/state", []byte(dek), sealed); err != nil {
			return nil, fmt.Errorf("notify: state authentication failed: %w", err)
		}
		defer clear(b)
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

var errShredded = errors.New("notify: inbox destroyed")

func (s *Store) setState(b *inbox, user string, sealed []byte) error {
	st, err := s.open(b.dek, sealed)
	if errors.Is(err, errShredded) {
		b.items, b.watches, b.sealed, b.shredded = nil, map[string]bool{}, nil, true
		return nil
	}
	if err != nil {
		return err
	}
	b.items, b.readUpTo, b.sealed = st.Items, st.ReadUpTo, sealed
	b.watches = map[string]bool{}
	for _, w := range st.Watches {
		b.watches[w] = true
	}
	s.next[user] = st.NextID
	return nil
}

// ApplyEvent 는 event.Applier 구현.
func (s *Store) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	if kind>>8 != 0x05 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return true, s.applyLocked(kind, payload)
}

func (s *Store) applyLocked(kind store.Kind, payload []byte) error {
	switch kind {
	case event.InboxOpened:
		var e evOpen
		if err := json.Unmarshal(payload, &e); err != nil {
			return err
		}
		if _, ok := s.boxes[e.User]; ok {
			return fmt.Errorf("notify: inbox for %q exists", e.User)
		}
		s.boxes[e.User] = &inbox{dek: e.DEK, watches: map[string]bool{}}
		return nil
	case event.InboxItem, event.InboxRead, event.InboxWatch:
		var e evState
		if err := json.Unmarshal(payload, &e); err != nil {
			return err
		}
		b, ok := s.boxes[e.User]
		if !ok {
			return fmt.Errorf("notify: no inbox for %q", e.User)
		}
		return s.setState(b, e.User, e.Sealed)
	case event.InboxDeleted:
		var e evUser
		if err := json.Unmarshal(payload, &e); err != nil {
			return err
		}
		delete(s.boxes, e.User)
		delete(s.next, e.User)
		s.gens[e.User]++
		return nil
	}
	return fmt.Errorf("notify: unknown event kind %#04x", uint16(kind))
}

// boxLocked 는 사용자의 알림함을 (없으면 만들어) 반환한다.
func (s *Store) boxLocked(user string) (*inbox, error) {
	if b, ok := s.boxes[user]; ok {
		if b.shredded {
			return nil, errShredded
		}
		return b, nil
	}
	dek := "inbox:" + user + "#" + strconv.Itoa(s.gens[user])
	if s.keys != nil {
		if _, err := s.keys.Create(dek); err != nil {
			return nil, err
		}
	}
	if err := s.commitLocked(event.InboxOpened, evOpen{User: user, DEK: dek}); err != nil {
		return nil, err
	}
	return s.boxes[user], nil
}

func (s *Store) currentState(user string, b *inbox) *state {
	st := &state{Items: append([]Item(nil), b.items...), ReadUpTo: b.readUpTo, NextID: s.next[user]}
	for w := range b.watches {
		st.Watches = append(st.Watches, w)
	}
	sort.Strings(st.Watches)
	return st
}

func (s *Store) saveLocked(kind store.Kind, user string, b *inbox, st *state) error {
	sealed, err := s.seal(b.dek, st)
	if err != nil {
		return err
	}
	return s.commitLocked(kind, evState{User: user, Sealed: sealed})
}

// Add 는 user 에게 알림을 보낸다.
func (s *Store) Add(user string, it Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.boxLocked(user)
	if err != nil {
		return err
	}
	st := s.currentState(user, b)
	st.NextID++
	it.ID = st.NextID
	if it.At.IsZero() {
		it.At = s.now().UTC()
	}
	if len(it.Text) > 500 {
		it.Text = it.Text[:500]
	}
	st.Items = append(st.Items, it)
	if len(st.Items) > MaxItems {
		st.Items = st.Items[len(st.Items)-MaxItems:]
	}
	return s.saveLocked(event.InboxItem, user, b, st)
}

// List 는 최신순 알림과 읽지 않은 수를 반환한다.
func (s *Store) List(user string) (items []Item, unread int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.boxes[user]
	if !ok {
		return nil, 0
	}
	for i := len(b.items) - 1; i >= 0; i-- {
		items = append(items, b.items[i])
		if b.items[i].ID > b.readUpTo {
			unread++
		}
	}
	return items, unread
}

// Unread 는 읽지 않은 알림 수.
func (s *Store) Unread(user string) int {
	_, n := s.List(user)
	return n
}

// ReadUpTo 는 읽은 위치를 기록한다(잠금 안에서만 상태를 바꾸므로 순서 역전 없음).
func (s *Store) MarkRead(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.boxes[user]
	if !ok || b.shredded {
		return nil
	}
	st := s.currentState(user, b)
	if st.ReadUpTo == st.NextID {
		return nil
	}
	st.ReadUpTo = st.NextID
	return s.saveLocked(event.InboxRead, user, b, st)
}

// SetWatch 는 문서 주시를 켜거나 끈다.
func (s *Store) SetWatch(user, doc string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.boxLocked(user)
	if err != nil {
		return err
	}
	if b.watches[doc] == on {
		return nil
	}
	if on && len(b.watches) >= MaxWatches {
		return errors.New("notify: too many watched documents")
	}
	st := s.currentState(user, b)
	if on {
		st.Watches = append(st.Watches, doc)
	} else {
		st.Watches = removeString(st.Watches, doc)
	}
	return s.saveLocked(event.InboxWatch, user, b, st)
}

func removeString(xs []string, x string) []string {
	out := xs[:0]
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

// Watching 은 user 가 doc 을 주시하는지.
func (s *Store) Watching(user, doc string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.boxes[user]
	return ok && b.watches[doc]
}

// Watchers 는 doc 을 주시하는 사용자 목록.
func (s *Store) Watchers(doc string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for u, b := range s.boxes {
		if b.watches[doc] {
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// RenameDoc 은 문서 이름이 바뀌었을 때 주시 목록을 옮긴다.
func (s *Store) RenameDoc(from, to string) error {
	for _, u := range s.Watchers(from) {
		if err := s.SetWatch(u, from, false); err != nil {
			return err
		}
		if err := s.SetWatch(u, to, true); err != nil {
			return err
		}
	}
	return nil
}

// DeleteUser 는 사용자의 알림함을 지우고 데이터 키를 파기한다(계정 삭제 시).
func (s *Store) DeleteUser(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.boxes[user]
	if !ok {
		return nil
	}
	dek := b.dek
	if err := s.commitLocked(event.InboxDeleted, evUser{User: user}); err != nil {
		return err
	}
	if s.keys != nil {
		if err := s.keys.Destroy(dek); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return fmt.Errorf("notify: inbox removed but data key destruction failed: %w", err)
		}
	}
	return nil
}

// --- 스냅샷 ---

type snapBox struct {
	User   string `json:"user"`
	DEK    string `json:"dek"`
	Sealed []byte `json:"sealed,omitempty"`
}

type snapStore struct {
	Boxes []snapBox      `json:"boxes"`
	Gens  map[string]int `json:"gens,omitempty"`
}

func (s *Store) SnapshotName() string { return "notify" }
func (s *Store) SnapshotLock()        { s.mu.Lock() }
func (s *Store) SnapshotUnlock()      { s.mu.Unlock() }

func (s *Store) Snapshot() ([]byte, error) {
	sn := snapStore{Gens: s.gens}
	for u, b := range s.boxes {
		sn.Boxes = append(sn.Boxes, snapBox{User: u, DEK: b.dek, Sealed: b.sealed})
	}
	sort.Slice(sn.Boxes, func(i, j int) bool { return sn.Boxes[i].User < sn.Boxes[j].User })
	return json.Marshal(sn)
}

func (s *Store) Restore(b []byte) error {
	var sn snapStore
	if err := json.Unmarshal(b, &sn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for u, g := range sn.Gens {
		s.gens[u] = g
	}
	for _, x := range sn.Boxes {
		box := &inbox{dek: x.DEK, watches: map[string]bool{}}
		if x.Sealed != nil {
			if err := s.setState(box, x.User, x.Sealed); err != nil {
				return err
			}
		}
		s.boxes[x.User] = box
	}
	return nil
}
