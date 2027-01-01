package server

import (
	"net/http"
	"strconv"
	"strings"

	"manaboard/internal/app"
	"manaboard/internal/doc"
)

// boardSizeCookie 는 게시판 한 쪽에 보일 글 수의 선택을 기억한다(값은 app.BoardPageSizes 안에서만 받는다).
const boardSizeCookie = "__Host-mb_board_n"

// boardSize 는 질의 문자열 n(고르면 쿠키에 기억) 또는 쿠키에서 한 쪽의 글 수를 정한다.
func boardSize(w http.ResponseWriter, r *http.Request) int {
	if n, err := strconv.Atoi(r.URL.Query().Get("n")); err == nil {
		size := app.BoardPageSize(n)
		if size == n {
			http.SetCookie(w, &http.Cookie{Name: boardSizeCookie, Value: strconv.Itoa(size), Path: "/", MaxAge: 365 * 24 * 3600,
				Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}
		return size
	}
	if ck, err := r.Cookie(boardSizeCookie); err == nil {
		n, _ := strconv.Atoi(ck.Value)
		return app.BoardPageSize(n)
	}
	return app.DefaultBoardPageSize
}

// boardPage 는 게시판 문서 화면의 글 목록을 채운다.
func (s *Server) boardPage(w http.ResponseWriter, r *http.Request, rc reqCtx, p *app.Page) error {
	bv, err := s.a.BoardAs(app.WhoOf(rc.sess), p.Info.ID, pageParam(r), boardSize(w, r))
	if err != nil {
		return err
	}
	bv.Base = app.DocHref(p.Info.ID) + "?n=" + strconv.Itoa(bv.Size) + "&p="
	p.Board = bv
	p.Intro = s.a.IntroAs(app.WhoOf(rc.sess), p.Info.ID)
	return nil
}

// setIntro 는 게시판(또는 메인 페이지)의 소개 문서를 정한다.
func (s *Server) setIntro(w http.ResponseWriter, r *http.Request, rc reqCtx, host string) {
	if _, err := s.a.SetIntro(rc.c, rc.sess.UserID, host, r.FormValue("intro")); err != nil {
		s.fail(w, r, err)
		return
	}
	back := app.DocHref(host)
	if host == app.HomeIntroHost {
		back = "/"
	}
	redirect(w, r, back, "intro")
}

type boardWriteView struct {
	Board string
	Title string
}

// boardWriteForm 은 게시판 글쓰기 화면(게시판 W 필요).
func (s *Server) boardWriteForm(w http.ResponseWriter, r *http.Request, rc reqCtx, id string) {
	info, err := s.a.BoardWritable(app.WhoOf(rc.sess), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, 200, "boardwrite", view{Title: tr(r, "board.write.title", info.Meta.Title), Scripts: []string{"editor.js"},
		Data: boardWriteView{Board: id, Title: info.Meta.Title}})
}

// boardWrite 는 게시판에 새 글을 만든다.
func (s *Server) boardWrite(w http.ResponseWriter, r *http.Request, rc reqCtx, id string) {
	typ, _ := strconv.Atoi(r.FormValue("type"))
	newID, err := s.a.PostToBoard(rc.c, rc.sess.UserID, id, app.BoardPostRequest{Type: doc.TypeCode(typ), Title: r.FormValue("title"),
		Tags: splitList(r.FormValue("tags")), Content: r.FormValue("content")})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, app.DocHref(newID), "posted")
}

type dirView struct {
	Boards  bool // true: 게시판 모아보기, false: 주 분류 모아보기
	CanNew  bool // 이 목록의 새 항목(게시판 또는 주 분류)을 만들 수 있는지
	Heading string
	Items   []app.DirEntry
	Page    int
	Pages   int
	Base    string
	Total   int
}

const dirPageSize = 30

func (s *Server) boardsPage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	pg := app.Paginate(s.a.BoardsAs(app.WhoOf(rc.sess)), pageParam(r), dirPageSize)
	s.render(w, r, 200, "directory", view{Title: tr(r, "dir.boards"), Data: dirView{Boards: true, CanNew: s.a.CanCreateBoardAs(app.WhoOf(rc.sess)), Heading: tr(r, "dir.boards"),
		Items: pg.Items, Page: pg.Page, Pages: pg.Pages, Total: pg.Total, Base: "/boards?p="}})
}

func (s *Server) categoriesPage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	pg := app.Paginate(s.a.CategoriesAs(app.WhoOf(rc.sess)), pageParam(r), dirPageSize)
	s.render(w, r, 200, "directory", view{Title: tr(r, "dir.categories"), Data: dirView{CanNew: s.a.CanCreateAs(app.WhoOf(rc.sess)), Heading: tr(r, "dir.categories"),
		Items: pg.Items, Page: pg.Page, Pages: pg.Pages, Total: pg.Total, Base: "/categories?p="}})
}

// newTypePrefill 은 새 문서 화면에서 미리 고를 형식(?type=6 이면 게시판).
func newTypePrefill(r *http.Request, canBoard bool) int {
	t, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("type")))
	if tc := doc.TypeCode(t); tc.Valid() && tc != doc.TypeACL && (tc != doc.TypeBoard || canBoard) {
		return t
	}
	return int(doc.TypeReference)
}
