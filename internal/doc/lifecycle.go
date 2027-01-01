package doc

import (
	"sort"
	"time"

	"manaboard/internal/event"
)

// 이름 바꾸기, 휴지통, 되살리기.
//
//   - 이름 바꾸기: 봉인 AAD 는 처음 ID(SealID)를 계속 쓰므로 다시 암호화하지 않는다. 옛 이름은 새 이름으로
//     넘겨준다(redirect). 옛 이름으로 새 문서를 만들면 넘겨주기는 사라진다. 주 분류(type 4)·게시판(type 6) 문서와
//     시스템 문서는 바꿀 수 없다(소속 문서들의 메타데이터가 옛 이름을 가리키게 되므로).
//   - 휴지통: 목록·검색·분류 소속에서 빠지고 수정·게시·올리기가 막힌다. 내용은 그대로 남으며 되살릴 수 있다.
//     영구 삭제는 Purge(데이터 키 파기)로만 한다.

// Resolve 는 넘겨주기를 따라간 현재 ID 를 돌려준다(없으면 그대로).
func (s *Store) Resolve(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.docs[id]; ok {
		return id, false
	}
	if to, ok := s.redirects[id]; ok {
		return to, true
	}
	return id, false
}

// Rename 은 문서 ID 를 바꾼다.
func (s *Store) Rename(from, to, by string) error {
	if err := ValidDocID(to); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[from]
	if !ok {
		return ErrNotFound
	}
	if d.Type == TypeACL || d.Type.Groups() {
		return ErrWrongType
	}
	if d.Trashed != nil {
		return ErrTrashed
	}
	if _, ok := s.docs[to]; ok || from == to {
		return ErrExists
	}
	return s.commitLocked(event.DocRenamed, evRenamed{From: from, To: to, By: by, At: time.Now().UTC()})
}

func (s *Store) applyRename(e evRenamed) error {
	d, ok := s.docs[e.From]
	if !ok {
		return ErrNotFound
	}
	if _, ok := s.docs[e.To]; ok {
		return ErrExists
	}
	s.unindexLocked(d)
	if d.SealID == "" {
		d.SealID = d.ID
	}
	delete(s.docs, e.From)
	d.ID = e.To
	s.docs[e.To] = d
	// 옛 이름으로 새 문서를 만들 때 데이터 키 ID 가 겹치지 않도록 세대를 올린다.
	s.gens[e.From]++
	for old, cur := range s.redirects {
		if cur == e.From {
			s.redirects[old] = e.To
		}
	}
	delete(s.redirects, e.To)
	s.redirects[e.From] = e.To
	if l := d.Latest(); l != nil {
		if m := l.Meta.MainCategory; m != "" && s.members[m] != nil {
			delete(s.members[m], e.From)
			s.members[m][e.To] = true
		}
		s.reindexLocked(d)
	}
	// 다른 문서의 역링크 색인에서 출처 이름도 바꾼다.
	for _, m := range s.backlinks {
		if w, ok := m[e.From]; ok {
			delete(m, e.From)
			m[e.To] = w
		}
	}
	return nil
}

// TrashDoc 은 문서를 휴지통에 넣는다.
func (s *Store) TrashDoc(id, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[id]
	if !ok {
		return ErrNotFound
	}
	if d.Type == TypeACL {
		return ErrWrongType
	}
	if d.Trashed != nil {
		return ErrTrashed
	}
	return s.commitLocked(event.DocTrashed, evPurged{ID: id, By: by, At: time.Now().UTC()})
}

// RestoreDoc 은 휴지통의 문서를 되살린다.
func (s *Store) RestoreDoc(id, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[id]
	if !ok {
		return ErrNotFound
	}
	if d.Trashed == nil {
		return ErrNotTrashed
	}
	return s.commitLocked(event.DocRestored, evPurged{ID: id, By: by, At: time.Now().UTC()})
}

// ListTrashed 는 휴지통의 문서(넣은 시각 최신순).
func (s *Store) ListTrashed() []Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Info
	for _, d := range s.docs {
		if d.Trashed != nil {
			out = append(out, d.info())
		}
	}
	sortByTrashTime(out)
	return out
}

func sortByTrashTime(in []Info) {
	sort.Slice(in, func(i, j int) bool { return in[i].Trashed.At.After(in[j].Trashed.At) })
}
