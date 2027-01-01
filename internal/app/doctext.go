package app

import (
	"strconv"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/doc"
	"manaboard/internal/markup"
)

// 문서를 원문(마크업)으로 읽고 쓰는 경로. 명령행 도구(manacli)·에이전트용 JSON API 가 쓴다.
// 화면과 같은 권한 규칙을 따른다: 읽기는 R(열람자가 읽을 수 없는 단락은 뺀다, 비교 화면과 같다),
// 편집용 원문은 W(편집 화면과 같다), 만들기·고치기·글쓰기는 CreateDoc·EditDoc·PostArticle·PostToBoard 를 그대로 부른다.

// DocSummary 는 목록 한 줄.
type DocSummary struct {
	ID      string    `json:"id"`
	Type    int       `json:"type"`
	Title   string    `json:"title"`
	Rev     int       `json:"rev"`
	Updated time.Time `json:"updated"`
}

// Summarize 는 문서 요약을 목록 한 줄로 바꾼다.
func Summarize(in doc.Info) DocSummary {
	return DocSummary{ID: in.ID, Type: int(in.Type), Title: in.Meta.Title, Rev: in.Rev, Updated: in.Updated}
}

// DocText 는 원문으로 읽은 문서.
type DocText struct {
	ID       string        `json:"id"`
	Type     int           `json:"type"`
	TypeName string        `json:"type_name"`
	Title    string        `json:"title"`
	Tags     []string      `json:"tags,omitempty"`
	Main     string        `json:"main,omitempty"`
	Cats     []string      `json:"cats,omitempty"`
	Rev      int           `json:"rev"`    // 이 원문의 판
	Latest   int           `json:"latest"` // 지금 판(고치기의 base 로 쓴다)
	Author   string        `json:"author"`
	Time     time.Time     `json:"time"`
	Source   string        `json:"source"`
	Partial  bool          `json:"partial,omitempty"` // 읽을 수 없는 단락을 뺐다
	Full     bool          `json:"full,omitempty"`    // 편집용 전체 원문(W)
	Trashed  bool          `json:"trashed,omitempty"`
	CanEdit  bool          `json:"can_edit"`
	CanPost  bool          `json:"can_post"`
	Sub      string        `json:"sub,omitempty"`
	Articles []ArticleText `json:"articles,omitempty"`
	Members  []string      `json:"members,omitempty"` // 주 분류: 참조할 수 있는 소속 문서
}

// ArticleText 는 스레드 글의 원문.
type ArticleText struct {
	Seq        int       `json:"seq"`
	Index      string    `json:"index"`
	Author     string    `json:"author"`
	Time       time.Time `json:"time"`
	System     bool      `json:"system,omitempty"`
	Content    string    `json:"content"`
	Subthreads []string  `json:"subthreads,omitempty"`
	Replies    int       `json:"replies,omitempty"`
	Edits      int       `json:"edits,omitempty"`
}

// ReadDocText 는 문서를 원문으로 읽는다. full 이면 편집용 전체 원문(지금 판, W 필요)을, 아니면 rev 판(0 = 지금)을
// 열람자가 읽을 수 있는 단락만 남겨 돌려준다(R 필요). 열람은 감사 기록에 남는다.
func (a *App) ReadDocText(c Client, w Who, id string, rev int, sub string, full bool) (*DocText, error) {
	info, ok := a.Docs.Get(id)
	if !ok || a.hiddenFrom(w, id) {
		return nil, doc.ErrNotFound
	}
	obj := acl.Object{Doc: id}
	if !a.Permits(w, obj, acl.Read) {
		a.audit(audit.Entry{Actor: w.User, Action: "doc.read", Target: id, Result: "denied", Net: c.net()})
		return nil, ErrDenied
	}
	canWrite := a.Permits(w, obj, acl.Write)
	if info.Trashed != nil && !canWrite {
		return nil, doc.ErrNotFound // 휴지통의 문서는 되살릴 수 있는 사람만 본다
	}
	if full {
		if w.ReadOnly {
			return nil, ErrReadOnly
		}
		if !canWrite || info.Type == doc.TypeACL {
			return nil, ErrDenied
		}
		rev = 0
	}
	src, r, err := a.Docs.Content(id, rev)
	if err != nil {
		return nil, err
	}
	res := &resolver{a: a, viewer: w.User, container: id, seen: map[string]bool{}}
	t := &DocText{ID: id, Type: int(info.Type), TypeName: info.Type.String(), Title: r.Meta.Title, Tags: r.Meta.Tags, Main: r.Meta.MainCategory,
		Cats: r.Meta.Categories, Rev: r.Rev, Latest: info.Rev, Author: r.Author, Time: r.Time, Source: src, Full: full,
		Trashed: info.Trashed != nil, Sub: sub}
	if !full {
		t.Source = markup.FilterSections(src, res.SectionVisible)
		t.Partial = t.Source != src
	}
	t.CanEdit = canWrite && info.Trashed == nil && info.Type != doc.TypeACL
	t.CanPost = t.CanEdit && (info.Type.IsThread() || info.Type == doc.TypeBoard)
	detail := "rev " + strconv.Itoa(r.Rev) + " text"
	if full {
		detail = "rev " + strconv.Itoa(r.Rev) + " source"
	}
	a.audit(audit.Entry{Actor: w.User, Action: "doc.read", Target: id, Detail: detail, Result: "ok", Net: c.net()})

	if info.Type.IsThread() {
		arts, err := a.Docs.Thread(id, sub)
		if err != nil {
			return nil, err
		}
		for _, art := range arts {
			t.Articles = append(t.Articles, ArticleText{Seq: art.Seq, Index: art.Index.String(), Author: art.Author, Time: art.Time,
				System: art.System, Content: art.Content, Subthreads: art.Children, Replies: art.Replies, Edits: art.Edits})
		}
	}
	if info.Type == doc.TypeCategory {
		for _, m := range a.Docs.Members(id) {
			if a.Permits(w, acl.Object{Doc: m}, acl.Ref) {
				t.Members = append(t.Members, m)
			}
		}
	}
	return t, nil
}
