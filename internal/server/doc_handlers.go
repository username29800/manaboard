package server

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"manaboard/internal/acl"
	"manaboard/internal/app"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/doc"
	"manaboard/internal/notify"
)

type listView struct {
	Heading string
	Docs    []doc.Info
	Missing string
	Page    int
	Pages   int
	Base    string         // 쪽 링크의 앞부분(예: "/?p=")
	Intro   *app.IntroView // 메인 페이지의 소개 문서
}

const listPageSize = 50

func pageParam(r *http.Request) int {
	p, _ := strconv.Atoi(r.URL.Query().Get("p"))
	return max(p, 1)
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	pg := s.a.RecentVisible(rc.sess.UserID, pageParam(r), listPageSize)
	s.render(w, r, 200, "home", view{Title: tr(r, "home.title"), Data: listView{Heading: tr(r, "list.recent"), Docs: pg.Items, Page: pg.Page, Pages: pg.Pages, Base: "/?p=",
		Intro: s.a.IntroAs(app.WhoOf(rc.sess), app.HomeIntroHost)}})
}

func (s *Server) search(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	// 정확히 일치하고 읽을 수 있는 문서가 있으면 바로 이동(?all=1 이면 검색 결과를 본다)
	if r.URL.Query().Get("all") == "" && s.a.Docs.Exists(q) && s.a.CanSee(rc.sess.UserID, acl.Object{Doc: q}, acl.Read) {
		http.Redirect(w, r, app.DocHref(q), http.StatusSeeOther)
		return
	}
	res, err := s.a.Search(rc.c, rc.sess.UserID, q, pageParam(r))
	if err != nil {
		if errors.Is(err, app.ErrQuery) {
			s.render(w, r, 400, "search", view{Title: tr(r, "search.title"), Query: q, Error: tr(r, "search.badquery")})
			return
		}
		s.fail(w, r, err)
		return
	}
	sv := searchView{SearchResult: res, Base: "/search?all=1&q=" + url.QueryEscape(q) + "&p="}
	if doc.ValidDocID(q) == nil && !s.a.Docs.Exists(q) {
		sv.Missing = q
	}
	s.render(w, r, 200, "search", view{Title: tr(r, "search.title"), Query: q, Data: sv})
}

type searchView struct {
	*app.SearchResult
	Missing string
	Base    string
}

type editView struct {
	New      bool
	Type     int  // 새 문서 화면에서 미리 고른 형식
	CanBoard bool // 게시판을 만들 수 있는지(형식 카드 표시)
	ID       string
	BaseRev  int
	Meta     doc.Meta
	ShowTOC  bool
	Content  string
}

func (s *Server) newPage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if !s.a.CanCreate(rc.sess.UserID) {
		s.fail(w, r, app.ErrDenied)
		return
	}
	canBoard := s.a.CanCreateBoardAs(app.WhoOf(rc.sess))
	s.render(w, r, 200, "edit", view{Title: tr(r, "nav.new"), Scripts: []string{"editor.js"},
		Data: editView{New: true, Type: newTypePrefill(r, canBoard), CanBoard: canBoard, ID: r.URL.Query().Get("id"), ShowTOC: true}})
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func metaFromForm(r *http.Request) doc.Meta {
	toc := r.FormValue("toc") == "1"
	return doc.Meta{Title: r.FormValue("title"), Tags: splitList(r.FormValue("tags")), MainCategory: strings.TrimSpace(r.FormValue("main")),
		Categories: splitList(r.FormValue("cats")), ShowTOC: &toc}
}

func (s *Server) create(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id := strings.TrimSpace(r.FormValue("id"))
	typ, _ := strconv.Atoi(r.FormValue("type"))
	t := doc.TypeCode(typ)
	if t == doc.TypeACL || !t.Valid() {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	if err := s.a.CreateDoc(rc.c, rc.sess.UserID, id, t, r.FormValue("content"), metaFromForm(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, app.DocHref(id), "saved")
}

type historyView struct {
	ID        string
	Revs      []doc.Revision
	CanRevert bool
}

func (s *Server) docGet(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id := r.PathValue("id")
	q := r.URL.Query()
	user := rc.sess.UserID
	who := app.WhoOf(rc.sess)
	switch q.Get("action") {
	case "edit":
		if !app.SessionMay(rc.sess, true) {
			s.fail(w, r, app.ErrReadOnly)
			return
		}
		src, rev, err := s.a.Source(user, id)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		info, _ := s.a.Docs.Get(id)
		toc := info.Type.ShowTOCByDefault()
		if rev.Meta.ShowTOC != nil {
			toc = *rev.Meta.ShowTOC
		}
		s.render(w, r, 200, "edit", view{Title: "편집: " + id, Scripts: []string{"editor.js"},
			Data: editView{ID: id, BaseRev: rev.Rev, Meta: rev.Meta, ShowTOC: toc, Content: src}})
		return
	case "history":
		revs, err := s.a.HistoryAs(who, id)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, r, 200, "history", view{Title: "역사: " + id, Data: historyView{ID: id, Revs: revs,
			CanRevert: s.a.Permits(who, acl.Object{Doc: id}, acl.Write)}})
		return
	case "write":
		if !app.SessionMay(rc.sess, true) {
			s.fail(w, r, app.ErrReadOnly)
			return
		}
		s.boardWriteForm(w, r, rc, id)
		return
	case "diff":
		from, _ := strconv.Atoi(q.Get("from"))
		to, _ := strconv.Atoi(q.Get("to"))
		d, err := s.a.DiffAs(rc.c, who, id, from, to)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, r, 200, "diff", view{Title: "비교: " + id, Data: d})
		return
	}
	rev, _ := strconv.Atoi(q.Get("rev"))
	p, err := s.a.ViewDocAs(rc.c, who, id, rev, q.Get("sub"))
	if errors.Is(err, doc.ErrNotFound) {
		if to, ok := s.a.ResolveRedirect(user, id); ok {
			http.Redirect(w, r, app.DocHref(to)+"?from="+url.QueryEscape(id), http.StatusSeeOther)
			return
		}
		lv := listView{Heading: tr(r, "list.notfound")}
		if doc.ValidDocID(id) == nil {
			lv.Missing = id
		}
		s.render(w, r, 404, "list", view{Title: tr(r, "list.notfound"), Data: lv})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if p.Info.Type == doc.TypeBoard {
		if err := s.boardPage(w, r, rc, p); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	p.Watching = s.a.Notify.Watching(user, id)
	if f := q.Get("from"); f != "" && doc.ValidDocID(f) == nil {
		p.RedirectedFrom = f
	}
	v := view{Title: p.Header.Title, Data: p}
	if p.Info.Type == doc.TypeACL {
		v.Admin = s.adminView(rc, q)
	}
	s.render(w, r, 200, "doc", v)
}

func (s *Server) docPost(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id := r.PathValue("id")
	user := rc.sess.UserID
	back := app.DocHref(id)
	switch r.URL.Query().Get("action") {
	case "edit":
		base, _ := strconv.Atoi(r.FormValue("base"))
		if _, err := s.a.EditDoc(rc.c, user, id, base, r.FormValue("content"), metaFromForm(r), r.FormValue("comment")); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "saved")
	case "write":
		s.boardWrite(w, r, rc, id)
	case "intro":
		s.setIntro(w, r, rc, id)
	case "pin":
		pin := r.FormValue("pin") == "1"
		if err := s.a.PinPost(rc.c, user, id, r.FormValue("post"), pin); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, map[bool]string{true: "pinned", false: "unpinned"}[pin])
	case "post":
		req := doc.PostRequest{Content: r.FormValue("content"), Subthread: r.FormValue("sub")}
		target, _ := strconv.ParseUint(r.FormValue("target"), 10, 64)
		req.TargetN = target
		switch r.FormValue("kind") {
		case "reply":
			req.Kind = doc.PostReply
		case "edit":
			req.Kind = doc.PostEdit
		case "subthread":
			req.Kind, req.Subthread = doc.PostSubthread, r.FormValue("subid")
		default:
			req.Kind = doc.PostNormal
		}
		idx, err := s.a.PostArticle(rc.c, user, id, req)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		sub, seq, _ := s.a.Docs.FindArticle(id, idx.String())
		to := back
		if sub != "" {
			to += "?sub=" + url.QueryEscape(sub)
		}
		redirect(w, r, to+"#a"+strconv.Itoa(seq), "posted")
	case "upload":
		f, hdr, err := r.FormFile("file")
		if err != nil {
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, doc.MaxFileSize+1))
		if err != nil {
			s.fail(w, r, app.ErrBadRequest)
			return
		}
		if err := s.a.PutFile(rc.c, user, id, hdr.Filename, r.FormValue("tag"), hdr.Header.Get("Content-Type"), data); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "uploaded")
	case "rebase":
		if err := s.a.Rebase(rc.c, user, id, r.FormValue("name")); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "rebased")
	case "tag-request":
		if err := s.a.RequestTag(rc.c, user, id, r.FormValue("tag")); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "requested")
	case "revert":
		rev, _ := strconv.Atoi(r.FormValue("rev"))
		if _, err := s.a.Revert(rc.c, user, id, rev); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "reverted")
	case "rename":
		to := strings.TrimSpace(r.FormValue("to"))
		if err := s.a.RenameDoc(rc.c, user, id, to); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, app.DocHref(to), "renamed")
	case "trash":
		if err := s.a.TrashDoc(rc.c, user, id); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, "/", "trashed")
	case "restore":
		if err := s.a.RestoreDoc(rc.c, user, id); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, "restored")
	case "watch", "unwatch":
		on := r.URL.Query().Get("action") == "watch"
		if err := s.a.SetWatch(user, id, on); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, back, map[bool]string{true: "watching", false: "unwatched"}[on])
	case "purge":
		if err := s.a.PurgeDoc(rc.c, user, id); err != nil {
			s.fail(w, r, err)
			return
		}
		redirect(w, r, "/", "purged")
	default:
		s.fail(w, r, app.ErrBadRequest)
	}
}

// 브라우저에 inline 으로 보여도 안전한 이미지 형식(SVG 는 스크립트를 담을 수 있어 제외).
var inlineTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "image/avif": true}

func (s *Server) fileGet(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	q := r.URL.Query()
	data, fv, err := s.a.GetFileAs(rc.c, app.WhoOf(rc.sess), q.Get("d"), q.Get("n"), q.Get("t"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h := w.Header()
	// 업로드된 파일이 같은 출처에서 스크립트로 실행되지 않도록 샌드박스 CSP 를 건다.
	h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	ct := "application/octet-stream"
	disp := "attachment"
	if inlineTypes[fv.MIME] {
		ct, disp = fv.MIME, "inline"
	}
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": q.Get("n")}))
	w.Write(data)
}

func (s *Server) userPage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id := r.PathValue("id")
	if !s.a.Permits(app.WhoOf(rc.sess), app.UserObject(id), acl.Read) && id != rc.sess.UserID {
		s.fail(w, r, app.ErrDenied)
		return
	}
	info, ok := s.a.Accounts.Get(id)
	if !ok {
		s.fail(w, r, auth.ErrNotFound)
		return
	}
	s.render(w, r, 200, "user", view{Title: id, Data: struct {
		ID      string
		Status  string
		Created any
	}{info.ID, info.Status.String(), info.Created}})
}

func (s *Server) apiPreview(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req struct{ Doc, Content string }
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	out, err := s.a.Preview(rc.sess.UserID, req.Doc, req.Content)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]string{"html": out})
}

// --- 관리 (ACL 시스템 문서) ---

type section[T any] struct {
	Visible  bool
	Writable bool
	Items    T
}

type adminView struct {
	Pending     section[[]auth.AccountInfo]
	Users       section[[]auth.AccountInfo]
	Documents   section[[]doc.Info]
	Trash       []doc.Info
	Grants      section[[]acl.GrantEntry]
	Tags        section[map[string][]doc.TagRequest]
	Audit       section[[]audit.Entry]
	Admins      []string
	AuditActor  string
	AuditAction string
	SignupMode  string
	OpenInvites int
	// 검색어와 잘린 여부(단락마다 최대 adminListMax 개만 보인다)
	UserQ, DocQ, GrantQ         string
	UsersMore, DocsMore, GrMore int
}

const adminListMax = 200

// filterCap 은 keep 을 통과한 항목을 최대 adminListMax 개 남기고, 잘린 개수를 돌려준다.
func filterCap[T any](in []T, keep func(T) bool) ([]T, int) {
	var out []T
	more := 0
	for _, x := range in {
		if !keep(x) {
			continue
		}
		if len(out) < adminListMax {
			out = append(out, x)
		} else {
			more++
		}
	}
	return out, more
}

func containsFold(s, q string) bool {
	return q == "" || strings.Contains(strings.ToLower(s), strings.ToLower(q))
}

func (s *Server) adminView(rc reqCtx, q url.Values) *adminView {
	u := rc.sess.UserID
	who := app.WhoOf(rc.sess)
	sec := func(id string) (bool, bool) {
		return s.a.Permits(who, app.Sec(id), acl.Read), s.a.Permits(who, app.Sec(id), acl.Write)
	}
	v := &adminView{Admins: s.a.Policy.Admins(), AuditActor: q.Get("actor"), AuditAction: q.Get("action"),
		SignupMode: s.a.Cfg.SignupMode, OpenInvites: s.a.Accounts.OpenInvites(),
		UserQ: strings.TrimSpace(q.Get("uq")), DocQ: strings.TrimSpace(q.Get("dq")), GrantQ: strings.TrimSpace(q.Get("gq"))}
	if v.Pending.Visible, v.Pending.Writable = sec(app.SecNewAccounts); v.Pending.Visible {
		v.Pending.Items, _ = s.a.PendingAccounts(u)
	}
	if v.Users.Visible, v.Users.Writable = sec(app.SecUsers); v.Users.Visible {
		all, _ := s.a.AllAccounts(u)
		v.Users.Items, v.UsersMore = filterCap(all, func(x auth.AccountInfo) bool {
			return containsFold(x.ID, v.UserQ) || x.Status.String() == v.UserQ
		})
	}
	if v.Documents.Visible, v.Documents.Writable = sec(app.SecDocuments); v.Documents.Visible {
		v.Documents.Items, v.DocsMore = filterCap(s.a.Docs.List(), func(x doc.Info) bool {
			return containsFold(x.ID, v.DocQ) || containsFold(x.Meta.Title, v.DocQ) || containsFold(x.Creator, v.DocQ)
		})
		v.Trash = s.a.TrashedAs(who)
	}
	if v.Grants.Visible, v.Grants.Writable = sec(app.SecGrants); v.Grants.Visible {
		all, _ := s.a.Grants(u)
		v.Grants.Items, v.GrMore = filterCap(all, func(g acl.GrantEntry) bool {
			return containsFold(g.Obj.Doc, v.GrantQ) || containsFold(principalString(g.Who), v.GrantQ) || containsFold(g.Obj.Section, v.GrantQ)
		})
	}
	if v.Tags.Visible, v.Tags.Writable = sec(app.SecTags); v.Tags.Visible {
		v.Tags.Items = s.a.Docs.PendingTagRequests()
	}
	if v.Audit.Visible, _ = sec(app.SecAudit); v.Audit.Visible {
		actor, action := v.AuditActor, v.AuditAction
		v.Audit.Items, _ = s.a.AuditQuery(rc.c, u, 3, 200, func(e audit.Entry) bool {
			return (actor == "" || e.Actor == actor) && (action == "" || strings.HasPrefix(e.Action, action))
		})
	}
	return v
}

func (s *Server) adminAccount(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if err := s.a.AdminAccount(rc.c, rc.sess.UserID, r.FormValue("op"), r.FormValue("id")); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/w/system:acl", "done")
}

// parsePrincipal 은 "user:alice" / "doc:문서" / "user:*" 를 해석한다.
func parsePrincipal(s string) (acl.Principal, bool) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "user:"):
		id := strings.TrimPrefix(s, "user:")
		return acl.User(id), id == acl.Wildcard || auth.ValidUserID(id)
	case strings.HasPrefix(s, "doc:"):
		id := strings.TrimPrefix(s, "doc:")
		return acl.Doc(id), id == acl.Wildcard || doc.ValidDocID(id) == nil
	}
	return acl.Principal{}, false
}

func parseObject(s string) (acl.Object, bool) {
	s = strings.TrimSpace(s)
	d, sec, _ := strings.Cut(s, "#")
	if d == "" {
		return acl.Object{}, false
	}
	return acl.Object{Doc: d, Section: sec}, true
}

func (s *Server) adminGrant(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	who, ok1 := parsePrincipal(r.FormValue("who"))
	obj, ok2 := parseObject(r.FormValue("obj"))
	if !ok1 || !ok2 {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	var p acl.Perm
	if r.FormValue("r") == "1" {
		p |= acl.Read
	}
	if r.FormValue("w") == "1" {
		p |= acl.Write
	}
	if r.FormValue("x") == "1" {
		p |= acl.Ref
	}
	if err := s.a.Grant(rc.c, rc.sess.UserID, who, obj, p); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/w/system:acl#h-grants", "done")
}

func (s *Server) adminTag(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if err := s.a.DecideTag(rc.c, rc.sess.UserID, r.FormValue("doc"), r.FormValue("tag"), r.FormValue("approve") == "1"); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/w/system:acl#h-tag-requests", "done")
}

// onetimeView 는 한 번만 보여 주는 코드(복구·초대).
type onetimeView struct {
	Heading, Code, Note string
}

func (s *Server) adminRecovery(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id, actor := r.FormValue("id"), rc.sess.UserID
	var err error
	switch r.FormValue("op") {
	case "request":
		if err = s.a.RequestRecovery(rc.c, actor, id); err == nil {
			redirect(w, r, "/w/system:acl#h-users", "requested-recovery")
			return
		}
	case "approve":
		var code string
		if code, err = s.a.ApproveRecovery(rc.c, actor, id); err == nil {
			s.render(w, r, 200, "onetime", view{Title: tr(r, "onetime.recovery.title"), Data: onetimeView{Heading: tr(r, "onetime.recovery.head", id), Code: code,
				Note: tr(r, "onetime.recovery.note")}})
			return
		}
	case "cancel":
		err = s.a.CancelRecovery(rc.c, actor, id)
	default:
		err = app.ErrBadRequest
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/w/system:acl#h-users", "done")
}

func (s *Server) adminInvite(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	code, err := s.a.IssueInvite(rc.c, rc.sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, 200, "onetime", view{Title: tr(r, "onetime.invite.title"), Data: onetimeView{Heading: tr(r, "onetime.invite.head"), Code: code,
		Note: tr(r, "onetime.invite.note")}})
}

type inboxView struct {
	Items []notify.Item
}

func (s *Server) inboxPage(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	items, _ := s.a.Notify.List(rc.sess.UserID)
	v := view{Title: tr(r, "inbox.title"), Data: inboxView{Items: items}}
	s.render(w, r, 200, "inbox", v)
}

func (s *Server) inboxRead(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	if err := s.a.Notify.MarkRead(rc.sess.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/inbox", "")
}
