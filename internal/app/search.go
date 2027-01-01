package app

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"manaboard/internal/audit"
	"manaboard/internal/doc"
	"manaboard/internal/markup"
)

// 전문 검색
//
// 본문은 메모리에서도 봉인 상태이므로 평문 색인을 따로 두지 않는다(색인 자체가 평문 사본이 된다).
// 대신 검색할 때 열람자가 읽을 수 있는 문서만 복호화해 찾고, 읽을 수 없는 단락은 빼고 찾는다.
// 비용이 문서 양에 비례하므로 사용자별 속도 제한과 한 번에 복호화하는 양·시간 상한을 둔다.
// 상한에 걸리면 Truncated 로 알린다. 검색어는 감사 기록에 남기지 않는다(검색어 자체가 민감할 수 있다).

// 검색 상한.
const (
	SearchMaxQuery    = 100
	SearchBudgetBytes = 256 << 20
	SearchBudgetTime  = 3 * time.Second
	SearchMaxHits     = 1000
)

// ErrQuery 는 검색어가 너무 짧거나 길다.
var ErrQuery = errors.New("app: search query must be 2–100 bytes")

// SearchHit 은 검색 결과 하나.
type SearchHit struct {
	Info    doc.Info
	Href    string
	Where   string // "제목", "본문", 글 인덱스
	Before  string
	Match   string
	After   string
	score   int
	updated time.Time
}

// SearchResult 는 한 쪽의 결과.
type SearchResult struct {
	Query     string
	Hits      []SearchHit
	Total     int
	Page      int
	Pages     int
	Truncated bool
}

// SearchPageSize 는 검색 결과 한 쪽의 크기.
const SearchPageSize = 20

// Search 는 제목·태그·본문·글에서 q 를 찾는다(대소문자 무시). page 는 1부터.
func (a *App) Search(c Client, viewer, q string, page int) (*SearchResult, error) {
	q = strings.TrimSpace(q)
	if len(q) < 2 || len(q) > SearchMaxQuery || !utf8.ValidString(q) {
		return nil, ErrQuery
	}
	if !a.searchLimit.Allow("search:" + viewer) {
		return nil, ErrRateLimited
	}
	lq := strings.ToLower(q)
	res := &SearchResult{Query: q}
	deadline := time.Now().Add(SearchBudgetTime)
	budget := SearchBudgetBytes
	var hits []SearchHit
	for _, info := range a.Visible(viewer, a.Docs.List()) {
		if len(hits) >= SearchMaxHits {
			res.Truncated = true
			break
		}
		if budget <= 0 || time.Now().After(deadline) {
			res.Truncated = true
			break
		}
		titleHit := strings.Contains(strings.ToLower(info.ID), lq) || strings.Contains(strings.ToLower(info.Meta.Title), lq)
		for _, t := range info.Meta.Tags {
			titleHit = titleHit || strings.EqualFold(t, q)
		}
		if titleHit {
			hits = append(hits, SearchHit{Info: info, Href: DocHref(info.ID), Where: "제목", Match: info.Meta.Title, score: 3, updated: info.Updated})
		}
		rv := &resolver{a: a, viewer: viewer, container: info.ID, seen: map[string]bool{}}
		src, _, err := a.Docs.Content(info.ID, 0)
		if err != nil {
			continue // 파기 중인 문서 등
		}
		budget -= len(src)
		if !titleHit {
			if h, ok := findSnippet(markup.FilterSections(src, rv.SectionVisible), lq); ok {
				h.Info, h.Href, h.Where, h.score, h.updated = info, DocHref(info.ID), "본문", 2, info.Updated
				hits = append(hits, h)
			}
		}
		if info.Type.IsThread() && info.Articles > 0 {
			arts, err := a.Docs.ArticleTexts(info.ID)
			if err != nil {
				continue
			}
			for _, at := range arts {
				budget -= len(at.Text)
				if h, ok := findSnippet(markup.FilterSections(at.Text, rv.SectionVisible), lq); ok {
					h.Info, h.Href, h.Where, h.score, h.updated = info, articleHref(info.ID, at.Subthread, at.Seq), at.Index, 1, info.Updated
					hits = append(hits, h)
					if len(hits) >= SearchMaxHits {
						break
					}
				}
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].updated.After(hits[j].updated)
	})
	res.Total = len(hits)
	res.Pages = max(1, (len(hits)+SearchPageSize-1)/SearchPageSize)
	res.Page = min(max(page, 1), res.Pages)
	from := (res.Page - 1) * SearchPageSize
	res.Hits = hits[from:min(from+SearchPageSize, len(hits))]
	a.audit(audit.Entry{Actor: viewer, Action: "doc.search", Detail: strconv.Itoa(res.Total) + " hits", Result: "ok", Net: c.net()})
	return res, nil
}

// findSnippet 은 lq(소문자 검색어)가 처음 나오는 곳 주변을 잘라 낸다.
func findSnippet(src, lq string) (SearchHit, bool) {
	lower := strings.ToLower(src)
	i := strings.Index(lower, lq)
	if i < 0 {
		return SearchHit{}, false
	}
	// 소문자 변환으로 바이트 길이가 바뀌는 입력(일부 문자·깨진 UTF-8)은 소문자 본을 그대로 보여 준다.
	text := src
	if len(lower) != len(src) {
		text = lower
	}
	const ctx = 60
	start, end := max(0, i-ctx), min(len(text), i+len(lq)+ctx)
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	clean := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	h := SearchHit{Before: clean(text[start:i]), Match: text[i : i+len(lq)], After: clean(text[i+len(lq) : end])}
	if start > 0 {
		h.Before = "…" + h.Before
	}
	if end < len(text) {
		h.After += "…"
	}
	return h, true
}

// Paged 는 목록 한 쪽.
type Paged[T any] struct {
	Items []T
	Page  int
	Pages int
	Total int
}

// Paginate 는 items 를 size 개씩 나눈 page 번째 쪽(1부터)을 돌려준다.
func Paginate[T any](items []T, page, size int) Paged[T] {
	p := Paged[T]{Total: len(items), Pages: max(1, (len(items)+size-1)/size)}
	p.Page = min(max(page, 1), p.Pages)
	from := (p.Page - 1) * size
	p.Items = items[from:min(from+size, len(items))]
	return p
}

// RecentVisible 은 열람자가 읽을 수 있는 문서를 최근 수정 순으로 page 쪽만 돌려준다.
func (a *App) RecentVisible(viewer string, page, size int) Paged[doc.Info] {
	all := a.Docs.List()
	sort.Slice(all, func(i, j int) bool { return all[i].Updated.After(all[j].Updated) })
	return Paginate(a.Visible(viewer, all), page, size)
}
