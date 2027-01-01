package doc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"manaboard/internal/crypto/seal"
	"manaboard/internal/event"
	"manaboard/internal/keystore"
	"manaboard/internal/markup"
	"manaboard/internal/store"
)

// 문서 저장소. event.Component 를 구현한다.
//
// 본문(리비전), 글, 첨부 파일은 문서별 데이터 키(keystore "doc:<id>#<세대>")로 봉인된다.
// 메모리에도 봉인된 상태로 보관하고 읽을 때 복호화한다. 문서 파기 = 데이터 키 파기.
// ACL 판단은 이 패키지가 하지 않는다(app 계층 책임).

var (
	ErrNotFound   = errors.New("doc: not found")
	ErrExists     = errors.New("doc: already exists")
	ErrConflict   = errors.New("doc: edit conflict (document changed since you opened it)")
	ErrWrongType  = errors.New("doc: operation not supported for this document type")
	ErrBadTarget  = errors.New("doc: referenced article does not exist")
	ErrTooLarge   = errors.New("doc: content too large")
	ErrPurged     = errors.New("doc: document data destroyed")
	ErrBadTag     = errors.New("doc: unknown tag")
	ErrNotAuthor  = errors.New("doc: only the author may edit this article")
	ErrBadSubject = errors.New("doc: invalid subthread id")
	ErrTrashed    = errors.New("doc: document is in the trash")
	ErrNotTrashed = errors.New("doc: document is not in the trash")
)

// 크기 상한.
const (
	MaxContent  = 2 << 20  // 본문·글 2MiB
	MaxFileSize = 64 << 20 // 첨부 64MiB
	MaxFiles    = 1000
	MaxPinned   = 10 // 게시판 하나에 고정할 수 있는 글 수
)

var (
	reSubthread = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reMIME      = regexp.MustCompile(`^[a-z0-9.+-]+/[a-z0-9.+-]+$`)
)

// Document 는 문서의 메모리 상태.
type Document struct {
	ID       string
	Type     TypeCode
	Created  time.Time
	Creator  string
	DEK      string
	Revs     []Revision
	Articles []*Article
	NextN    uint64                            // 다음 일반 인덱스 번호(헤드 #0 이후 1부터)
	Files    map[string]map[string]FileVersion // 파일 이름 → 태그 → 상태
	Tags     []string                          // 이 워크스페이스에서 쓸 수 있는 태그(base, latest + 승인된 것)
	TagReqs  []TagRequest
	CatLog   []CatEvent
	// SealID 는 봉인 AAD 로 쓰는 고정 ID(처음 만든 ID). 이름을 바꿔도 기존 봉인을 그대로 열 수 있게 한다.
	SealID  string
	Trashed *Trash
	links   map[string]float64 // 최신 리비전의 나가는 링크 → 가중치
}

// Trash 는 휴지통에 넣은 기록.
type Trash struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

func (d *Document) sealID() string {
	if d.SealID != "" {
		return d.SealID
	}
	return d.ID
}

// Latest 는 최신 리비전.
func (d *Document) Latest() *Revision {
	if len(d.Revs) == 0 {
		return nil
	}
	return &d.Revs[len(d.Revs)-1]
}

// Store 는 문서 저장소.
type Store struct {
	mu        sync.RWMutex
	docs      map[string]*Document
	gens      map[string]int
	keys      *keystore.Store // nil 이면 봉인하지 않음(테스트)
	blobDir   string
	sink      event.Sink
	backlinks map[string]map[string]float64 // 대상 → 출처 → 가중치
	members   map[string]map[string]bool    // 주 분류 → 소속 문서
	redirects map[string]string             // 바뀌기 전 ID → 지금 ID
}

// NewStore 는 빈 저장소를 만든다.
func NewStore(keys *keystore.Store, blobDir string) *Store {
	return &Store{docs: map[string]*Document{}, gens: map[string]int{}, keys: keys, blobDir: blobDir,
		backlinks: map[string]map[string]float64{}, members: map[string]map[string]bool{}, redirects: map[string]string{}}
}

// AttachSink 는 재생 후 호출한다.
func (s *Store) AttachSink(sink event.Sink) {
	s.mu.Lock()
	s.sink = sink
	s.mu.Unlock()
}

// --- 이벤트 ---

type (
	evCreated struct {
		ID   string    `json:"id"`
		Type TypeCode  `json:"type"`
		By   string    `json:"by"`
		At   time.Time `json:"at"`
		DEK  string    `json:"dek"`
	}
	evRevised struct {
		ID  string   `json:"id"`
		Rev Revision `json:"rev"`
	}
	evPurged struct {
		ID string    `json:"id"`
		By string    `json:"by"`
		At time.Time `json:"at"`
	}
	evArticle struct {
		Doc     string  `json:"doc"`
		Article Article `json:"article"`
	}
	evFileTag struct {
		Doc  string      `json:"doc"`
		Name string      `json:"name"`
		Tag  string      `json:"tag"`
		File FileVersion `json:"file"`
	}
	evRebase struct {
		Doc  string    `json:"doc"`
		Name string    `json:"name"`
		By   string    `json:"by"`
		At   time.Time `json:"at"`
	}
	evTagReq struct {
		Doc string     `json:"doc"`
		Req TagRequest `json:"req"`
	}
	evRenamed struct {
		From string    `json:"from"`
		To   string    `json:"to"`
		By   string    `json:"by"`
		At   time.Time `json:"at"`
	}
)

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

// ApplyEvent 는 event.Applier 구현.
func (s *Store) ApplyEvent(kind store.Kind, payload []byte) (bool, error) {
	if kind>>8 != 0x03 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return true, s.applyLocked(kind, payload)
}

func (s *Store) applyLocked(kind store.Kind, payload []byte) error {
	dec := func(v any) error {
		if err := json.Unmarshal(payload, v); err != nil {
			return fmt.Errorf("doc: bad event payload: %w", err)
		}
		return nil
	}
	switch kind {
	case event.DocCreated:
		var e evCreated
		if err := dec(&e); err != nil {
			return err
		}
		if _, ok := s.docs[e.ID]; ok {
			return ErrExists
		}
		d := &Document{ID: e.ID, Type: e.Type, Created: e.At, Creator: e.By, DEK: e.DEK, NextN: 1, links: map[string]float64{}}
		delete(s.redirects, e.ID) // 같은 이름으로 새 문서를 만들면 옛 넘겨주기는 사라진다
		if e.Type == TypeWorkspace {
			d.Files = map[string]map[string]FileVersion{}
			d.Tags = []string{TagBase, TagLatest}
		}
		s.docs[e.ID] = d
	case event.DocRevised:
		var e evRevised
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.ID]
		if !ok {
			return ErrNotFound
		}
		var prevMain string
		if l := d.Latest(); l != nil {
			prevMain = l.Meta.MainCategory
		}
		d.Revs = append(d.Revs, e.Rev)
		s.reindexLocked(d)
		if m := e.Rev.Meta.MainCategory; m != prevMain {
			s.catChangeLocked(d.ID, prevMain, m, e.Rev.Author, e.Rev.Time)
		}
	case event.DocPurged:
		var e evPurged
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.ID]
		if !ok {
			return ErrNotFound
		}
		if l := d.Latest(); l != nil && l.Meta.MainCategory != "" {
			s.catChangeLocked(d.ID, l.Meta.MainCategory, "", e.By, e.At)
		}
		s.unindexLocked(d)
		delete(s.docs, e.ID)
		s.gens[e.ID]++
	case event.ArticlePosted:
		var e evArticle
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.Doc]
		if !ok {
			return ErrNotFound
		}
		a := e.Article
		idx, err := ParseIndex(a.IndexText)
		if err != nil {
			return err
		}
		a.Index = idx
		a.Seq = len(d.Articles) + 1
		if idx.Kind == IndexNormal && idx.N >= d.NextN {
			d.NextN = idx.N + 1
		}
		d.Articles = append(d.Articles, &a)
	case event.FileTagSet:
		var e evFileTag
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.Doc]
		if !ok || d.Files == nil {
			return ErrNotFound
		}
		if d.Files[e.Name] == nil {
			d.Files[e.Name] = map[string]FileVersion{}
		}
		d.Files[e.Name][e.Tag] = e.File
	case event.FileRebased:
		var e evRebase
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.Doc]
		if !ok || d.Files == nil || d.Files[e.Name] == nil {
			return ErrNotFound
		}
		if v, ok := d.Files[e.Name][TagLatest]; ok {
			d.Files[e.Name][TagBase] = v
		}
	case event.TagRequested, event.TagApproved:
		var e evTagReq
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.Doc]
		if !ok {
			return ErrNotFound
		}
		if kind == event.TagRequested {
			d.TagReqs = append(d.TagReqs, e.Req)
			return nil
		}
		for i := range d.TagReqs {
			r := &d.TagReqs[i]
			if r.Tag == e.Req.Tag && !r.Decided {
				r.Decided, r.Approved, r.Decider = true, e.Req.Approved, e.Req.Decider
				if r.Approved {
					d.Tags = append(d.Tags, r.Tag)
				}
				return nil
			}
		}
		return ErrBadTag
	case event.DocRenamed:
		var e evRenamed
		if err := dec(&e); err != nil {
			return err
		}
		return s.applyRename(e)
	case event.DocTrashed, event.DocRestored:
		var e evPurged
		if err := dec(&e); err != nil {
			return err
		}
		d, ok := s.docs[e.ID]
		if !ok {
			return ErrNotFound
		}
		if kind == event.DocTrashed {
			d.Trashed = &Trash{By: e.By, At: e.At}
		} else {
			d.Trashed = nil
		}
	default:
		return fmt.Errorf("doc: unknown event kind %#04x", uint16(kind))
	}
	return nil
}

// catChangeLocked 는 주 분류 소속 변경을 해당 type 4 문서의 로그에 남긴다(재생 시에도 결정적으로 재현됨).
func (s *Store) catChangeLocked(docID, from, to, by string, at time.Time) {
	if from != "" {
		if m := s.members[from]; m != nil {
			delete(m, docID)
		}
		if c, ok := s.docs[from]; ok && c.Type == TypeCategory {
			c.CatLog = append(c.CatLog, CatEvent{Doc: docID, Added: false, By: by, Time: at})
		}
	}
	if to != "" {
		if s.members[to] == nil {
			s.members[to] = map[string]bool{}
		}
		s.members[to][docID] = true
		if c, ok := s.docs[to]; ok && c.Type == TypeCategory {
			c.CatLog = append(c.CatLog, CatEvent{Doc: docID, Added: true, By: by, Time: at})
		}
	}
}

// reindexLocked 는 최신 리비전의 링크로 역링크 색인을 갱신한다(본문 복호화 필요).
func (s *Store) reindexLocked(d *Document) {
	s.unindexLocked(d)
	d.links = map[string]float64{}
	src, err := s.openLocked(d, d.Latest().Sealed, "rev")
	if err != nil {
		return // 파기된 문서: 링크 없음
	}
	for _, l := range markup.ExtractLinks(src) {
		if l.Doc != d.ID {
			d.links[l.Doc] += l.Weight
		}
	}
	for to, w := range d.links {
		if s.backlinks[to] == nil {
			s.backlinks[to] = map[string]float64{}
		}
		s.backlinks[to][d.ID] = w
	}
}

func (s *Store) unindexLocked(d *Document) {
	for to := range d.links {
		delete(s.backlinks[to], d.ID)
	}
}

// --- 봉인 ---

func (s *Store) key(d *Document) (*seal.Key, error) {
	if s.keys == nil {
		return nil, nil
	}
	k, err := s.keys.Get(d.DEK)
	if err != nil {
		return nil, ErrPurged
	}
	return k, nil
}

func (s *Store) sealLocked(d *Document, purpose string, plaintext []byte) ([]byte, error) {
	k, err := s.key(d)
	if err != nil || k == nil {
		return append([]byte(nil), plaintext...), err
	}
	return k.Seal("doc/"+purpose, []byte(d.sealID()), plaintext)
}

func (s *Store) openLocked(d *Document, sealed []byte, purpose string) (string, error) {
	k, err := s.key(d)
	if err != nil {
		return "", err
	}
	if k == nil {
		return string(sealed), nil
	}
	pt, err := k.Open("doc/"+purpose, []byte(d.sealID()), sealed)
	if err != nil {
		return "", fmt.Errorf("doc: content authentication failed: %w", err)
	}
	return string(pt), nil
}

// --- 조회 ---

// Info 는 문서 요약(본문 제외).
type Info struct {
	ID       string
	Type     TypeCode
	Created  time.Time
	Creator  string
	Rev      int
	Updated  time.Time
	Editor   string
	Meta     Meta
	Articles int
	Trashed  *Trash
}

func (d *Document) info() Info {
	in := Info{ID: d.ID, Type: d.Type, Created: d.Created, Creator: d.Creator, Articles: len(d.Articles), Trashed: d.Trashed}
	if l := d.Latest(); l != nil {
		in.Rev, in.Updated, in.Editor, in.Meta = l.Rev, l.Time, l.Author, l.Meta
	}
	return in
}

// Get 은 문서 요약을 반환한다.
func (s *Store) Get(id string) (Info, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[id]
	if !ok {
		return Info{}, false
	}
	return d.info(), true
}

// Exists 는 문서 존재 여부.
func (s *Store) Exists(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.docs[id]
	return ok
}

// Content 는 rev 판(0 이면 최신)의 본문과 메타데이터를 반환한다.
func (s *Store) Content(id string, rev int) (string, Revision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[id]
	if !ok || len(d.Revs) == 0 {
		return "", Revision{}, ErrNotFound
	}
	r := d.Latest()
	if rev > 0 {
		if rev > len(d.Revs) {
			return "", Revision{}, ErrNotFound
		}
		r = &d.Revs[rev-1]
	}
	src, err := s.openLocked(d, r.Sealed, "rev")
	out := *r
	out.Sealed = nil
	return src, out, err
}

// History 는 리비전 목록(본문 제외, 최신순).
func (s *Store) History(id string) ([]Revision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[id]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]Revision, len(d.Revs))
	for i, r := range d.Revs {
		r.Sealed = nil
		out[len(d.Revs)-1-i] = r
	}
	return out, nil
}

// List 는 모든 문서 요약(ID 순).
func (s *Store) List() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Info, 0, len(s.docs))
	for _, d := range s.docs {
		if d.Trashed == nil {
			out = append(out, d.info())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Recent 는 최근 수정된 문서(최신순, n 개).
func (s *Store) Recent(n int) []Info {
	all := s.List()
	sort.Slice(all, func(i, j int) bool { return all[i].Updated.After(all[j].Updated) })
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// Search 는 제목·태그에 q 가 들어간 문서(본문은 검색하지 않음 — 대량 복호화 회피).
func (s *Store) Search(q string, n int) []Info {
	q = strings.ToLower(strings.TrimSpace(q))
	var out []Info
	for _, in := range s.List() {
		hit := strings.Contains(strings.ToLower(in.ID), q) || strings.Contains(strings.ToLower(in.Meta.Title), q)
		for _, t := range in.Meta.Tags {
			hit = hit || strings.EqualFold(t, q)
		}
		if hit {
			out = append(out, in)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}

// Graph 는 문서의 가중 링크 그래프 이웃을 가중치 내림차순으로 반환한다.
// w(A,B) = 나가는 가중치 + 들어오는 가중치, 양방향이면 +0.5, 같은 주 분류면 ×1.2.
func (s *Store) Graph(id string, n int) []WeightedEdge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[id]
	if !ok {
		return nil
	}
	score := map[string]float64{}
	out := map[string]bool{}
	for to, w := range d.links {
		score[to] += w
		out[to] = true
	}
	in := map[string]bool{}
	for from, w := range s.backlinks[id] {
		score[from] += w
		in[from] = true
	}
	main := ""
	if l := d.Latest(); l != nil {
		main = l.Meta.MainCategory
	}
	var edges []WeightedEdge
	for other, w := range score {
		if out[other] && in[other] {
			w += 0.5
		}
		if o, ok := s.docs[other]; ok && main != "" {
			if l := o.Latest(); l != nil && l.Meta.MainCategory == main {
				w *= 1.2
			}
		}
		edges = append(edges, WeightedEdge{Other: other, Weight: w, Out: out[other]})
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Weight != edges[j].Weight {
			return edges[i].Weight > edges[j].Weight
		}
		return edges[i].Other < edges[j].Other
	})
	if len(edges) > n {
		edges = edges[:n]
	}
	return edges
}

// Backlinks 는 이 문서를 링크하는 문서 목록.
func (s *Store) Backlinks(id string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	add := func(m map[string]float64) {
		for from := range m {
			if x, ok := s.docs[from]; ok && x.Trashed == nil && !seen[from] {
				seen[from] = true
				out = append(out, from)
			}
		}
	}
	add(s.backlinks[id])
	for old, to := range s.redirects { // 옛 이름으로 건 링크도 이 문서로 온다
		if to == id {
			add(s.backlinks[old])
		}
	}
	sort.Strings(out)
	return out
}

// Members 는 주 분류에 속한 문서 목록.
func (s *Store) Members(category string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for d := range s.members[category] {
		if x, ok := s.docs[d]; ok && x.Trashed == nil {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// BoardPosts 는 게시판의 글(휴지통 제외)을 만든 시각 최신순으로 돌려준다.
func (s *Store) BoardPosts(board string) []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Info
	for id := range s.members[board] {
		if d, ok := s.docs[id]; ok && d.Trashed == nil {
			out = append(out, d.info())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.After(out[j].Created)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// NextPostID 는 게시판 글에 붙일 다음 ID("<게시판>/<번호>")를 제안한다. 지금 있는 문서, 휴지통의 문서,
// 옛 이름(넘겨주기), 파기된 문서의 ID 를 모두 피해서 번호를 다시 쓰지 않는다. 동시에 두 글이 같은 번호를
// 받으면 Create 가 ErrExists 를 돌려주므로 호출자가 다시 묻는다.
func (s *Store) NextPostID(board string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := board + "/"
	var hi uint64
	see := func(id string) {
		rest, ok := strings.CutPrefix(id, prefix)
		if !ok || rest == "" || len(rest) > 18 || strings.TrimLeft(rest, "0123456789") != "" {
			return
		}
		if n, err := strconv.ParseUint(rest, 10, 64); err == nil && n > hi {
			hi = n
		}
	}
	for id := range s.docs {
		see(id)
	}
	for id := range s.redirects {
		see(id)
	}
	for id := range s.gens {
		see(id)
	}
	return prefix + strconv.FormatUint(hi+1, 10)
}

// CategoryLog 는 주 분류 문서의 소속 변경 로그(최신순).
func (s *Store) CategoryLog(id string) []CatEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[id]
	if !ok {
		return nil
	}
	out := make([]CatEvent, len(d.CatLog))
	for i, e := range d.CatLog {
		out[len(d.CatLog)-1-i] = e
	}
	return out
}

// --- 변경 ---

func (s *Store) newDEKLocked(id string) (string, error) {
	dek := "doc:" + id + "#" + strconv.Itoa(s.gens[id])
	if s.keys != nil {
		if _, err := s.keys.Create(dek); err != nil {
			return "", err
		}
	}
	return dek, nil
}

func cleanMeta(m Meta, id string) Meta {
	m.Title = strings.TrimSpace(m.Title)
	if m.Title == "" {
		m.Title = id
	}
	if len(m.Title) > 200 {
		m.Title = m.Title[:200]
	}
	var tags []string
	seen := map[string]bool{}
	for _, t := range m.Tags {
		t = strings.TrimSpace(t)
		if t != "" && len(t) <= 64 && !seen[t] && len(tags) < 32 {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	m.Tags = tags
	var cats []string
	for _, c := range m.Categories {
		if c = strings.TrimSpace(c); c != "" && ValidDocID(c) == nil && len(cats) < 32 {
			cats = append(cats, c)
		}
	}
	m.Categories = cats
	m.MainCategory = strings.TrimSpace(m.MainCategory)
	if m.Intro = strings.TrimSpace(m.Intro); m.Intro != "" && (ValidDocID(m.Intro) != nil || m.Intro == id) {
		m.Intro = ""
	}
	var pinned []string
	for _, p := range m.Pinned {
		if p = strings.TrimSpace(p); p != "" && p != id && ValidDocID(p) == nil && !slices.Contains(pinned, p) && len(pinned) < MaxPinned {
			pinned = append(pinned, p)
		}
	}
	m.Pinned = pinned
	return m
}

// Create 는 문서를 만든다. 포럼 계열은 content 가 헤드(#0) 본문이 된다.
func (s *Store) Create(id string, typ TypeCode, by string, content string, meta Meta) error {
	if err := ValidDocID(id); err != nil && !(typ == TypeACL && id == SystemACL) {
		return err
	}
	if !typ.Valid() || (typ == TypeACL && id != SystemACL) {
		return ErrWrongType
	}
	if len(content) > MaxContent {
		return ErrTooLarge
	}
	content = markup.AssignSectionIDs(content)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.docs[id]; ok {
		return ErrExists
	}
	meta = cleanMeta(meta, id)
	if err := s.checkCategoryLocked(meta.MainCategory, id, typ); err != nil {
		return err
	}
	dek, err := s.newDEKLocked(id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := s.commitLocked(event.DocCreated, evCreated{ID: id, Type: typ, By: by, At: now, DEK: dek}); err != nil {
		return err
	}
	d := s.docs[id]
	sealed, err := s.sealLocked(d, "rev", []byte(content))
	if err != nil {
		return err
	}
	return s.commitLocked(event.DocRevised, evRevised{ID: id, Rev: Revision{Rev: 1, Author: by, Time: now, Meta: meta, Comment: "생성", Sealed: sealed}})
}

// ErrNotPostable 은 게시판에 올릴 수 없는 형식(type 1~3 이 아님)의 문서를 게시판에 넣으려 할 때.
var ErrNotPostable = errors.New("doc: only reference, forum and workspace documents can be board posts")

// checkCategoryLocked 는 주 분류 자리의 문서를 검사한다: 있는 주 분류(type 4) 또는 게시판(type 6)이어야 하고,
// 게시판이면 소속 문서(typ)가 type 1~3 이어야 한다.
func (s *Store) checkCategoryLocked(cat, self string, typ TypeCode) error {
	if cat == "" {
		return nil
	}
	c, ok := s.docs[cat]
	if !ok || !c.Type.Groups() || cat == self {
		return fmt.Errorf("doc: main category %q must be an existing category (type 4) or board (type 6) document", cat)
	}
	if c.Type == TypeBoard && !typ.BoardPostable() {
		return ErrNotPostable
	}
	return nil
}

// Revise 는 새 리비전을 저장한다. baseRev 가 최신이 아니면 ErrConflict(낙관적 동시성).
func (s *Store) Revise(id, by string, baseRev int, content string, meta Meta, comment string) (int, error) {
	if len(content) > MaxContent {
		return 0, ErrTooLarge
	}
	if len(comment) > 200 {
		comment = comment[:200]
	}
	content = markup.AssignSectionIDs(content)
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[id]
	if !ok {
		return 0, ErrNotFound
	}
	if d.Trashed != nil {
		return 0, ErrTrashed
	}
	if baseRev != len(d.Revs) {
		return 0, ErrConflict
	}
	meta = cleanMeta(meta, id)
	if err := s.checkCategoryLocked(meta.MainCategory, id, d.Type); err != nil {
		return 0, err
	}
	sealed, err := s.sealLocked(d, "rev", []byte(content))
	if err != nil {
		return 0, err
	}
	rev := len(d.Revs) + 1
	return rev, s.commitLocked(event.DocRevised, evRevised{ID: id, Rev: Revision{Rev: rev, Author: by, Time: time.Now().UTC(), Meta: meta, Comment: comment, Sealed: sealed}})
}

// Purge 는 문서를 삭제하고 데이터 키를 파기한다(본문·글·첨부 모두 복호화 불가). 되돌릴 수 없다.
func (s *Store) Purge(id, by string) error {
	s.mu.Lock()
	d, ok := s.docs[id]
	if !ok {
		s.mu.Unlock()
		return ErrNotFound
	}
	if d.Type == TypeACL {
		s.mu.Unlock()
		return ErrWrongType
	}
	dek := d.DEK
	var blobs []string
	for _, tags := range d.Files {
		for _, v := range tags {
			blobs = append(blobs, v.Blob)
		}
	}
	err := s.commitLocked(event.DocPurged, evPurged{ID: id, By: by, At: time.Now().UTC()})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if s.keys != nil {
		if err := s.keys.Destroy(dek); err != nil {
			return fmt.Errorf("doc: purged but data key destruction failed: %w", err)
		}
	}
	for _, b := range blobs {
		os.Remove(s.blobPath(b)) // 키가 파기되어 이미 복호화 불가. 공간 회수용
	}
	return nil
}

// --- 스레드 ---

// PostKind 는 글 작성 방식.
type PostKind uint8

const (
	PostNormal    PostKind = iota + 1 // 일반 글 <<#N>>
	PostReply                         // 답장 <Re<#Org:N>#i>
	PostEdit                          // 편집 <Ed<#Org:N>#e>
	PostSubthread                     // 서브스레드 시작 <Th:SUB#<Ref-Org:N>#i>
)

// PostRequest 는 글 작성 요청.
type PostRequest struct {
	Kind      PostKind
	Subthread string // PostNormal: 글을 올릴 서브스레드("" = 원본 스레드), PostSubthread: 새 서브스레드 ID
	TargetN   uint64 // 답장·편집·서브스레드 대상 글 번호
	Content   string
}

func (d *Document) findNormal(n uint64) *Article {
	for _, a := range d.Articles {
		if a.Index.Kind == IndexNormal && a.Index.N == n {
			return a
		}
	}
	return nil
}

func (d *Document) subthreadExists(sub string) bool {
	for _, a := range d.Articles {
		if a.Index.Kind == IndexSubthread && a.Index.Subthread == sub {
			return true
		}
	}
	return false
}

// Post 는 글을 올리고 부여된 인덱스를 반환한다.
func (s *Store) Post(docID, by string, req PostRequest) (Index, error) {
	if len(req.Content) > MaxContent {
		return Index{}, ErrTooLarge
	}
	if strings.TrimSpace(req.Content) == "" {
		return Index{}, errors.New("doc: empty article")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[docID]
	if !ok {
		return Index{}, ErrNotFound
	}
	if d.Type != TypeForum && d.Type != TypeWorkspace {
		return Index{}, ErrWrongType // 주 분류 로그는 시스템만 쓴다
	}
	if d.Trashed != nil {
		return Index{}, ErrTrashed
	}
	var idx Index
	sub := ""
	switch req.Kind {
	case PostNormal:
		if req.Subthread != "" && !d.subthreadExists(req.Subthread) {
			return Index{}, ErrBadSubject
		}
		idx, sub = Index{Kind: IndexNormal, N: d.NextN}, req.Subthread
	case PostReply, PostEdit:
		var t *Article
		if req.TargetN == 0 && req.Kind == PostEdit {
			return Index{}, errors.New("doc: the head is edited by revising the document")
		}
		if req.TargetN == 0 {
			t = &Article{Index: Index{Kind: IndexNormal}, Author: d.Creator} // 헤드
		} else if t = d.findNormal(req.TargetN); t == nil {
			return Index{}, ErrBadTarget
		}
		org := t.Subthread
		cnt := uint64(0)
		kind := IndexReply
		if req.Kind == PostEdit {
			kind = IndexEdit
			if t.Author != by {
				return Index{}, ErrNotAuthor
			}
		}
		for _, a := range d.Articles {
			if a.Index.Kind == kind && a.Index.N == req.TargetN && a.Index.Org == org {
				cnt++
			}
		}
		idx, sub = Index{Kind: kind, Org: org, N: req.TargetN, Seq: cnt + 1}, org
	case PostSubthread:
		if !reSubthread.MatchString(req.Subthread) || d.subthreadExists(req.Subthread) || req.Subthread == "main" {
			return Index{}, ErrBadSubject
		}
		org := ""
		if req.TargetN != 0 {
			t := d.findNormal(req.TargetN)
			if t == nil {
				return Index{}, ErrBadTarget
			}
			org = t.Subthread
		}
		cnt := uint64(0)
		for _, a := range d.Articles {
			if a.Index.Kind == IndexSubthread && a.Index.N == req.TargetN && a.Index.Org == org {
				cnt++
			}
		}
		idx, sub = Index{Kind: IndexSubthread, Subthread: req.Subthread, Org: org, N: req.TargetN, Seq: cnt + 1}, req.Subthread
	default:
		return Index{}, errors.New("doc: bad post kind")
	}
	sealed, err := s.sealLocked(d, "article", []byte(markup.AssignSectionIDs(req.Content)))
	if err != nil {
		return Index{}, err
	}
	a := Article{IndexText: idx.String(), Subthread: sub, Author: by, Time: time.Now().UTC(), Sealed: sealed}
	return idx, s.commitLocked(event.ArticlePosted, evArticle{Doc: docID, Article: a})
}

// Usage 는 사용자가 만든 문서 수와, 지금 어떤 태그로든 가리켜지는 첨부 중 그 사용자가 올린 것의 총 크기.
// (같은 blob 을 여러 태그가 가리키면 한 번만 센다. 휴지통의 문서도 센다 — 되살릴 수 있으므로.)
func (s *Store) Usage(user string) (docs int, fileBytes int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.docs {
		if d.Creator == user {
			docs++
		}
		seen := map[string]bool{}
		for _, tags := range d.Files {
			for _, v := range tags {
				if v.Author == user && !seen[v.Blob] {
					seen[v.Blob] = true
					fileBytes += v.Size
				}
			}
		}
	}
	return
}

// Stats 는 모니터링용 전체 수치.
type Stats struct {
	Docs, Trashed, Articles, Files int
	FileBytes                      int64
}

// Stats 는 전체 문서·글·첨부 수를 센다.
func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var st Stats
	for _, d := range s.docs {
		st.Docs++
		if d.Trashed != nil {
			st.Trashed++
		}
		st.Articles += len(d.Articles)
		seen := map[string]bool{}
		for _, tags := range d.Files {
			for _, v := range tags {
				if !seen[v.Blob] {
					seen[v.Blob] = true
					st.Files++
					st.FileBytes += v.Size
				}
			}
		}
	}
	return st
}

// Blobs 는 지금 어떤 문서·태그가 가리키는 blob ID 전체(고아 blob 점검용).
func (s *Store) Blobs() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]bool{}
	for _, d := range s.docs {
		for _, tags := range d.Files {
			for _, v := range tags {
				out[v.Blob] = true
			}
		}
	}
	return out
}

// ArticleText 는 검색용으로 복호화한 글.
type ArticleText struct {
	Seq       int
	Index     string
	Subthread string
	Author    string
	Text      string
}

// ArticleTexts 는 문서의 모든 사용자 글을 복호화해 돌려준다(전문 검색용, 잠금은 복호화 전후로만 짧게).
func (s *Store) ArticleTexts(docID string) ([]ArticleText, error) {
	s.mu.RLock()
	d, ok := s.docs[docID]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrNotFound
	}
	type item struct {
		a      Article
		sealed []byte
	}
	var items []item
	for _, a := range d.Articles {
		if !a.System {
			items = append(items, item{*a, a.Sealed})
		}
	}
	s.mu.RUnlock()
	out := make([]ArticleText, 0, len(items))
	for _, it := range items {
		s.mu.RLock()
		txt, err := s.openLocked(d, it.sealed, "article")
		s.mu.RUnlock()
		if err != nil {
			return nil, err
		}
		out = append(out, ArticleText{Seq: it.a.Seq, Index: it.a.IndexText, Subthread: it.a.Subthread, Author: it.a.Author, Text: txt})
	}
	return out, nil
}

// TargetAuthor 는 일반 인덱스 n(0 = 헤드) 글의 작성자(답장 알림용).
func (s *Store) TargetAuthor(docID string, n uint64) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[docID]
	if !ok {
		return "", false
	}
	if n == 0 {
		return d.Creator, true
	}
	if t := d.findNormal(n); t != nil {
		return t.Author, true
	}
	return "", false
}

// ArticleView 는 화면용 글.
type ArticleView struct {
	Seq       int
	Index     Index
	Subthread string
	Author    string
	Time      time.Time
	Content   string
	System    bool
	Edits     int // 이 글에 대한 편집 글 수
	Replies   int
	Children  []string // 이 글에서 시작된 서브스레드 ID
}

// Thread 는 sub("" = 원본) 스레드에 보이는 글 목록을 게시 순서대로 반환한다.
// 원본 스레드에서는 서브스레드의 글이 숨겨지고(서브스레드 헤드는 보임), 서브스레드에서는 그 글만 보인다.
func (s *Store) Thread(docID, sub string) ([]ArticleView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[docID]
	if !ok {
		return nil, ErrNotFound
	}
	if sub != "" && !d.subthreadExists(sub) {
		return nil, ErrBadSubject
	}
	edits, replies, children := map[uint64]int{}, map[uint64]int{}, map[uint64][]string{}
	for _, a := range d.Articles {
		switch a.Index.Kind {
		case IndexEdit:
			edits[a.Index.N]++
		case IndexReply:
			replies[a.Index.N]++
		case IndexSubthread:
			if a.Index.Org == sub {
				children[a.Index.N] = append(children[a.Index.N], a.Index.Subthread)
			}
		}
	}
	var out []ArticleView
	for _, a := range d.Articles {
		visible := a.Subthread == sub
		if a.Index.Kind == IndexSubthread {
			visible = a.Index.Subthread == sub // 서브스레드 헤드는 그 서브스레드의 첫 글
		}
		if !visible {
			continue
		}
		v := ArticleView{Seq: a.Seq, Index: a.Index, Subthread: a.Subthread, Author: a.Author, Time: a.Time, System: a.System}
		if a.System {
			v.Content = a.Text
		} else if c, err := s.openLocked(d, a.Sealed, "article"); err == nil {
			v.Content = c
		} else {
			v.Content = "(복호화할 수 없는 글)"
		}
		if a.Index.Kind == IndexNormal {
			v.Edits, v.Replies, v.Children = edits[a.Index.N], replies[a.Index.N], children[a.Index.N]
		}
		out = append(out, v)
	}
	return out, nil
}

// HeadChildren 은 헤드(#0)에서 시작된 서브스레드 목록.
func (s *Store) HeadChildren(docID, sub string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[docID]
	if !ok {
		return nil
	}
	var out []string
	for _, a := range d.Articles {
		if a.Index.Kind == IndexSubthread && a.Index.N == 0 && a.Index.Org == sub {
			out = append(out, a.Index.Subthread)
		}
	}
	return out
}

// FindArticle 은 인덱스 문자열로 글의 위치(서브스레드, 앵커 순번)를 찾는다.
func (s *Store) FindArticle(docID, index string) (sub string, seq int, ok bool) {
	idx, err := ParseIndex(index)
	if err != nil {
		return "", 0, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, found := s.docs[docID]
	if !found {
		return "", 0, false
	}
	if idx.IsHead() {
		return "", 0, true
	}
	canon := idx.String()
	for _, a := range d.Articles {
		if a.IndexText == canon {
			return a.Subthread, a.Seq, true
		}
	}
	return "", 0, false
}

// --- 워크스페이스 파일 ---

func (s *Store) blobPath(id string) string { return filepath.Join(s.blobDir, id+".blob") }

// PutFile 은 파일을 tag 상태로 저장한다. base 는 워크스페이스 생성 직후(파일이 처음 올라올 때)만 쓸 수 있다.
func (s *Store) PutFile(docID, name, tag, by, mime string, data []byte) error {
	if err := ValidFileName(name); err != nil {
		return err
	}
	if len(data) > MaxFileSize {
		return ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[docID]
	if !ok {
		return ErrNotFound
	}
	if d.Type != TypeWorkspace {
		return ErrWrongType
	}
	if d.Trashed != nil {
		return ErrTrashed
	}
	known := false
	for _, t := range d.Tags {
		known = known || t == tag
	}
	if !known {
		return ErrBadTag
	}
	if tag == TagBase {
		if _, exists := d.Files[name][TagBase]; exists {
			return ErrTagImmutable
		}
	} else if err := CheckTagOp(TagWrite, tag, true); err != nil {
		return err
	}
	if d.Files[name] == nil && len(d.Files) >= MaxFiles {
		return ErrTooLarge
	}
	var rb [16]byte
	rand.Read(rb[:])
	blob := hex.EncodeToString(rb[:])
	sum := sha256.Sum256(data)
	sealed, err := s.sealLocked(d, "blob:"+blob, data)
	if err != nil {
		return err
	}
	if err := writeFileSync(s.blobPath(blob), sealed); err != nil { // 1) blob 먼저
		return err
	}
	fv := FileVersion{Blob: blob, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), MIME: sanitizeMIME(mime), Author: by, Time: time.Now().UTC()}
	if err := s.commitLocked(event.FileTagSet, evFileTag{Doc: docID, Name: name, Tag: tag, File: fv}); err != nil {
		os.Remove(s.blobPath(blob))
		return err
	}
	// 새 파일의 첫 업로드는 base 와 latest 를 함께 정한다(base = 최초 상태, latest = 최신 상태).
	other := map[string]string{TagLatest: TagBase, TagBase: TagLatest}[tag]
	if other != "" {
		if _, ok := d.Files[name][other]; !ok {
			return s.commitLocked(event.FileTagSet, evFileTag{Doc: docID, Name: name, Tag: other, File: fv})
		}
	}
	return nil
}

func sanitizeMIME(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if i := strings.IndexByte(m, ';'); i >= 0 {
		m = m[:i]
	}
	if len(m) > 100 || !reMIME.MatchString(m) {
		return "application/octet-stream"
	}
	return m
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	return f.Close()
}

// GetFile 은 파일 내용을 복호화해 반환한다.
func (s *Store) GetFile(docID, name, tag string) ([]byte, FileVersion, error) {
	s.mu.RLock()
	d, ok := s.docs[docID]
	if !ok || d.Files == nil {
		s.mu.RUnlock()
		return nil, FileVersion{}, ErrNotFound
	}
	fv, ok := d.Files[name][tag]
	s.mu.RUnlock()
	if !ok {
		return nil, FileVersion{}, ErrNotFound
	}
	sealed, err := os.ReadFile(s.blobPath(fv.Blob))
	if err != nil {
		return nil, FileVersion{}, fmt.Errorf("doc: blob missing: %w", err)
	}
	s.mu.RLock()
	pt, err := s.openLocked(d, sealed, "blob:"+fv.Blob)
	s.mu.RUnlock()
	if err != nil {
		return nil, FileVersion{}, err
	}
	sum := sha256.Sum256([]byte(pt))
	if hex.EncodeToString(sum[:]) != fv.SHA256 {
		return nil, FileVersion{}, errors.New("doc: blob hash mismatch")
	}
	return []byte(pt), fv, nil
}

// FileEntry 는 파일 목록 항목.
type FileEntry struct {
	Name string
	Tags map[string]FileVersion
}

// Files 는 워크스페이스 파일 목록과 사용 가능한 태그.
func (s *Store) Files(docID string) ([]FileEntry, []string, []TagRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[docID]
	if !ok || d.Type != TypeWorkspace {
		return nil, nil, nil, ErrWrongType
	}
	var out []FileEntry
	for n, tags := range d.Files {
		cp := map[string]FileVersion{}
		for t, v := range tags {
			cp[t] = v
		}
		out = append(out, FileEntry{Name: n, Tags: cp})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, append([]string(nil), d.Tags...), append([]TagRequest(nil), d.TagReqs...), nil
}

// Rebase 는 base 를 latest 로 덮어쓴다.
func (s *Store) Rebase(docID, name, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[docID]
	if !ok || d.Type != TypeWorkspace {
		return ErrWrongType
	}
	if _, ok := d.Files[name][TagLatest]; !ok {
		return ErrNotFound
	}
	return s.commitLocked(event.FileRebased, evRebase{Doc: docID, Name: name, By: by, At: time.Now().UTC()})
}

// RequestTag 는 사용자 정의 태그 생성을 요청한다(관리자 승인 필요).
func (s *Store) RequestTag(docID, tag, by string) error {
	if err := CheckTagOp(TagCreate, tag, true); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[docID]
	if !ok || d.Type != TypeWorkspace {
		return ErrWrongType
	}
	for _, t := range d.Tags {
		if t == tag {
			return ErrExists
		}
	}
	for _, r := range d.TagReqs {
		if r.Tag == tag && !r.Decided {
			return ErrExists
		}
	}
	return s.commitLocked(event.TagRequested, evTagReq{Doc: docID, Req: TagRequest{Tag: tag, By: by, Time: time.Now().UTC()}})
}

// DecideTag 는 태그 요청을 승인/거절한다(호출자는 관리 권한을 확인할 것).
func (s *Store) DecideTag(docID, tag, by string, approve bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[docID]
	if !ok {
		return ErrNotFound
	}
	pending := false
	for _, r := range d.TagReqs {
		pending = pending || (r.Tag == tag && !r.Decided)
	}
	if !pending {
		return ErrBadTag
	}
	return s.commitLocked(event.TagApproved, evTagReq{Doc: docID, Req: TagRequest{Tag: tag, Decider: by, Approved: approve, Time: time.Now().UTC()}})
}

// PendingTagRequests 는 모든 워크스페이스의 미결 태그 요청.
func (s *Store) PendingTagRequests() map[string][]TagRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string][]TagRequest{}
	for id, d := range s.docs {
		for _, r := range d.TagReqs {
			if !r.Decided {
				out[id] = append(out[id], r)
			}
		}
	}
	return out
}

// --- 시스템 문서 ---

// SystemACL 은 ACL 시스템 데이터 문서 ID (acl.SystemACLDoc 과 같다).
const SystemACL = "system:acl"

// EnsureSystemDocs 는 ACL 시스템 문서가 없으면 만든다(첫 기동).
func (s *Store) EnsureSystemDocs(by string) error {
	if s.Exists(SystemACL) {
		return nil
	}
	body := "# 신규 계정 {#new-accounts}\n\n# 사용자 {#users}\n\n# 문서 {#documents}\n\n# 권한 {#grants}\n\n# 태그 요청 {#tag-requests}\n\n# 감사 기록 {#audit}\n"
	return s.Create(SystemACL, TypeACL, by, body, Meta{Title: "ACL 시스템 데이터"})
}

// --- 스냅샷 (event.Component) ---

type snapDoc struct {
	ID       string                            `json:"id"`
	Type     TypeCode                          `json:"type"`
	Created  time.Time                         `json:"at"`
	Creator  string                            `json:"by"`
	DEK      string                            `json:"dek"`
	Revs     []Revision                        `json:"revs"`
	Articles []*Article                        `json:"articles,omitempty"`
	NextN    uint64                            `json:"next"`
	Files    map[string]map[string]FileVersion `json:"files,omitempty"`
	Tags     []string                          `json:"tags,omitempty"`
	TagReqs  []TagRequest                      `json:"tagreqs,omitempty"`
	CatLog   []CatEvent                        `json:"catlog,omitempty"`
	SealID   string                            `json:"seal_id,omitempty"`
	Trashed  *Trash                            `json:"trashed,omitempty"`
}

type snapStore struct {
	Docs      []snapDoc                  `json:"docs"`
	Gens      map[string]int             `json:"gens,omitempty"`
	Members   map[string]map[string]bool `json:"members,omitempty"`
	Redirects map[string]string          `json:"redirects,omitempty"`
}

func (s *Store) SnapshotName() string { return "doc" }
func (s *Store) SnapshotLock()        { s.mu.Lock() }
func (s *Store) SnapshotUnlock()      { s.mu.Unlock() }

func (s *Store) Snapshot() ([]byte, error) {
	sn := snapStore{Gens: s.gens, Members: s.members, Redirects: s.redirects}
	for _, d := range s.docs {
		sn.Docs = append(sn.Docs, snapDoc{ID: d.ID, Type: d.Type, Created: d.Created, Creator: d.Creator, DEK: d.DEK, Revs: d.Revs,
			Articles: d.Articles, NextN: d.NextN, Files: d.Files, Tags: d.Tags, TagReqs: d.TagReqs, CatLog: d.CatLog, SealID: d.SealID, Trashed: d.Trashed})
	}
	sort.Slice(sn.Docs, func(i, j int) bool { return sn.Docs[i].ID < sn.Docs[j].ID })
	return json.Marshal(sn)
}

func (s *Store) Restore(b []byte) error {
	var sn snapStore
	if err := json.Unmarshal(b, &sn); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range sn.Gens {
		s.gens[k] = v
	}
	for k, v := range sn.Members {
		s.members[k] = v
	}
	for k, v := range sn.Redirects {
		s.redirects[k] = v
	}
	for _, x := range sn.Docs {
		d := &Document{ID: x.ID, Type: x.Type, Created: x.Created, Creator: x.Creator, DEK: x.DEK, Revs: x.Revs,
			Articles: x.Articles, NextN: x.NextN, Files: x.Files, Tags: x.Tags, TagReqs: x.TagReqs, CatLog: x.CatLog, SealID: x.SealID, Trashed: x.Trashed, links: map[string]float64{}}
		for _, a := range d.Articles {
			idx, err := ParseIndex(a.IndexText)
			if err != nil {
				return err
			}
			a.Index = idx
		}
		s.docs[d.ID] = d
	}
	for _, d := range s.docs {
		if len(d.Revs) > 0 {
			s.reindexLocked(d)
		}
	}
	return nil
}
