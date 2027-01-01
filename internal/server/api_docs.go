package server

import (
	"net/http"
	"strconv"
	"strings"

	"manaboard/internal/app"
	"manaboard/internal/auth"
	"manaboard/internal/doc"
)

// 문서 JSON API(/api/v1/...). 명령행 도구 manacli 와 그것을 쓰는 에이전트용 인터페이스다.
// 인증은 화면과 같은 키 파일 로그인(/api/auth/challenge → /api/auth/verify)으로 받은 세션 쿠키이고,
// 권한 판단은 모두 app 이 한다. 읽기는 읽기 전용 세션에도 열려 있고, 쓰기는 Full 세션만 된다.

func (s *Server) routeAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/whoami", s.read(s.apiWhoami))
	mux.HandleFunc("GET /api/v1/docs", s.read(s.apiRecent))
	mux.HandleFunc("POST /api/v1/docs", s.full(s.apiCreate))
	mux.HandleFunc("GET /api/v1/search", s.read(s.apiSearch))
	mux.HandleFunc("GET /api/v1/boards", s.read(s.apiBoards))
	mux.HandleFunc("GET /api/v1/board/{id...}", s.read(s.apiBoard))
	mux.HandleFunc("GET /api/v1/doc/{id...}", s.read(s.apiDocGet))
	mux.HandleFunc("POST /api/v1/doc/{id...}", s.full(s.apiDocPost))
}

// apiPageSize 는 목록 API 한 쪽의 크기.
const apiPageSize = 50

type apiPage[T any] struct {
	Items []T `json:"items"`
	Page  int `json:"page"`
	Pages int `json:"pages"`
	Total int `json:"total"`
}

func pageOf[T, U any](p app.Paged[T], f func(T) U) apiPage[U] {
	out := apiPage[U]{Items: make([]U, 0, len(p.Items)), Page: p.Page, Pages: p.Pages, Total: p.Total}
	for _, it := range p.Items {
		out.Items = append(out.Items, f(it))
	}
	return out
}

func (s *Server) apiWhoami(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	who := app.WhoOf(rc.sess)
	writeJSON(w, 200, map[string]any{"user": who.User, "read_only": who.ReadOnly, "can_create": s.a.CanCreateAs(who),
		"can_create_board": s.a.CanCreateBoardAs(who), "since": rc.sess.Created})
}

func (s *Server) apiRecent(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	pg := s.a.RecentVisible(rc.sess.UserID, pageParam(r), apiPageSize)
	writeJSON(w, 200, pageOf(pg, app.Summarize))
}

type apiHit struct {
	app.DocSummary
	Where   string `json:"where"`
	Snippet string `json:"snippet"`
}

func (s *Server) apiSearch(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	res, err := s.a.Search(rc.c, rc.sess.UserID, r.URL.Query().Get("q"), pageParam(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apiPage[apiHit]{Items: []apiHit{}, Page: res.Page, Pages: res.Pages, Total: res.Total}
	for _, h := range res.Hits {
		out.Items = append(out.Items, apiHit{DocSummary: app.Summarize(h.Info), Where: h.Where, Snippet: h.Before + h.Match + h.After})
	}
	writeJSON(w, 200, out)
}

type apiDirEntry struct {
	app.DocSummary
	Posts   int  `json:"posts"`
	CanPost bool `json:"can_post"`
}

func (s *Server) apiBoards(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	out := []apiDirEntry{}
	for _, e := range s.a.BoardsAs(app.WhoOf(rc.sess)) {
		out = append(out, apiDirEntry{DocSummary: app.Summarize(e.Info), Posts: e.Count, CanPost: e.CanPost})
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

type apiBoardPost struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Type    int    `json:"type"`
	Author  string `json:"author"`
	Created string `json:"created"`
	Rev     int    `json:"rev"`
	Posts   int    `json:"posts,omitempty"`
	Pinned  bool   `json:"pinned,omitempty"`
}

func (s *Server) apiBoard(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	bv, err := s.a.BoardAs(app.WhoOf(rc.sess), r.PathValue("id"), pageParam(r), n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	conv := func(p app.BoardPost) apiBoardPost {
		return apiBoardPost{ID: p.ID, Title: p.Title, Type: int(p.Type), Author: p.Author.Text, Created: p.Created.Format("2006-01-02T15:04:05Z07:00"),
			Rev: p.Rev, Posts: p.Posts, Pinned: p.Pinned}
	}
	pinned := []apiBoardPost{}
	for _, p := range bv.Pinned {
		pinned = append(pinned, conv(p))
	}
	writeJSON(w, 200, map[string]any{"pinned": pinned, "posts": pageOf(bv.Paged, conv), "count": bv.Count, "size": bv.Size})
}

func (s *Server) apiDocGet(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	q := r.URL.Query()
	rev, _ := strconv.Atoi(q.Get("rev"))
	t, err := s.a.ReadDocText(rc.c, app.WhoOf(rc.sess), r.PathValue("id"), rev, q.Get("sub"), q.Get("full") == "1")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, t)
}

type apiCreateReq struct {
	ID      string   `json:"id"`
	Type    int      `json:"type"`
	Title   string   `json:"title"`
	Tags    []string `json:"tags"`
	Main    string   `json:"main"`
	Cats    []string `json:"cats"`
	TOC     *bool    `json:"toc"`
	Content string   `json:"content"`
}

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req apiCreateReq
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	id, t := strings.TrimSpace(req.ID), doc.TypeCode(req.Type)
	if t == doc.TypeACL || !t.Valid() {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	meta := doc.Meta{Title: req.Title, Tags: req.Tags, MainCategory: strings.TrimSpace(req.Main), Categories: req.Cats, ShowTOC: req.TOC}
	if err := s.a.CreateDoc(rc.c, rc.sess.UserID, id, t, req.Content, meta); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "rev": 1, "href": app.DocHref(id)})
}

// apiEditReq 는 고치기 요청. 비운 칸(null)은 지금 판의 값을 그대로 둔다. base 는 고치기 전에 읽은 판으로,
// 그 사이 다른 사람이 고쳤으면 충돌(409)로 거절된다.
type apiEditReq struct {
	Base    int       `json:"base"`
	Content *string   `json:"content"`
	Title   *string   `json:"title"`
	Tags    *[]string `json:"tags"`
	Main    *string   `json:"main"`
	Cats    *[]string `json:"cats"`
	TOC     *bool     `json:"toc"`
	Comment string    `json:"comment"`
}

type apiPostReq struct {
	Kind    string `json:"kind"` // normal(기본) | reply | edit | subthread
	Target  uint64 `json:"target"`
	Sub     string `json:"sub"`
	SubID   string `json:"subid"`
	Content string `json:"content"`
}

type apiWriteReq struct {
	Type    int      `json:"type"`
	Title   string   `json:"title"`
	Tags    []string `json:"tags"`
	Content string   `json:"content"`
}

func (s *Server) apiDocPost(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id, user := r.PathValue("id"), rc.sess.UserID
	switch r.URL.Query().Get("action") {
	case "edit":
		var req apiEditReq
		if !readJSON(r, &req) || req.Base < 1 {
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		src, cur, err := s.a.Source(user, id)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		meta := cur.Meta
		if req.Content != nil {
			src = *req.Content
		}
		if req.Title != nil {
			meta.Title = *req.Title
		}
		if req.Tags != nil {
			meta.Tags = *req.Tags
		}
		if req.Main != nil {
			meta.MainCategory = strings.TrimSpace(*req.Main)
		}
		if req.Cats != nil {
			meta.Categories = *req.Cats
		}
		if req.TOC != nil {
			meta.ShowTOC = req.TOC
		}
		rev, err := s.a.EditDoc(rc.c, user, id, req.Base, src, meta, req.Comment)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"id": id, "rev": rev})
	case "post":
		var req apiPostReq
		if !readJSON(r, &req) {
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		pr := doc.PostRequest{Content: req.Content, Subthread: req.Sub, TargetN: req.Target}
		switch req.Kind {
		case "", "normal":
			pr.Kind = doc.PostNormal
		case "reply":
			pr.Kind = doc.PostReply
		case "edit":
			pr.Kind = doc.PostEdit
		case "subthread":
			pr.Kind, pr.Subthread = doc.PostSubthread, req.SubID
		default:
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		idx, err := s.a.PostArticle(rc.c, user, id, pr)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 201, map[string]any{"id": id, "index": idx.String()})
	case "write":
		var req apiWriteReq
		if !readJSON(r, &req) {
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		newID, err := s.a.PostToBoard(rc.c, user, id, app.BoardPostRequest{Type: doc.TypeCode(req.Type), Title: req.Title, Tags: req.Tags, Content: req.Content})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 201, map[string]any{"id": newID, "rev": 1, "href": app.DocHref(newID)})
	default:
		s.fail(w, r, app.ErrBadRequest)
	}
}

// apiUnauthorized 는 API 요청에 세션이 없거나 쓸 수 없는 범위일 때의 응답.
func apiUnauthorized(w http.ResponseWriter, r *http.Request, scope auth.Scope, ok bool) {
	msg := "login required"
	if ok && scope == auth.ScopePending2FA {
		msg = "second factor (security key) required: finish login in a browser"
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": msg})
}
