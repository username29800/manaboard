package app

import (
	"encoding/json"
	"errors"
	"html"
	"manaboard/internal/diff"
	"net/url"
	"strconv"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/doc"
	"manaboard/internal/markup"
	"manaboard/internal/notify"
)

// CreateObject 는 "문서를 만들 수 있는 권한"의 객체. 관리자가 사용자(또는 User("*"))에게 W 를 부여한다.
var CreateObject = acl.Object{Doc: "system:create"}

// EnsureDefaults 는 첫 기동 시 기본 정책을 설정한다: 문서는 서로 읽기·참조(임베딩·링크)할 수 있고
// 사용자를 멘션할 수 있다. 사용자 권한은 기본 없음 — 문서 안의 실효 권한은 사용자 권한으로 다시
// 마스킹되므로, 이 기본값이 열람자에게 새 권한을 주지는 않는다.
func (a *App) EnsureDefaults() error {
	if a.Policy.HasAnyGrants() {
		return nil
	}
	if err := a.Policy.SystemSet("system:init", acl.Doc(acl.Wildcard), acl.Object{Doc: acl.Wildcard}, acl.Read|acl.Ref); err != nil {
		return err
	}
	return a.Policy.SystemSet("system:init", acl.Doc(acl.Wildcard), acl.Object{Doc: "user:*"}, acl.Ref)
}

// FileHref 는 워크스페이스 파일 주소. 문서 ID 에 '/' 가 들어갈 수 있으므로 경로가 아닌 질의 문자열을 쓴다.
func FileHref(docID, name, tag string) string {
	return "/files?d=" + url.QueryEscape(docID) + "&n=" + url.QueryEscape(name) + "&t=" + url.QueryEscape(tag)
}

// DocHref 는 문서 주소.
func DocHref(id string) string { return "/w/" + pathEscape(id) }

func pathEscape(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// --- 렌더링 리졸버: 열람자 + 컨테이너 문서 기준으로 ACL 판단 ---

type resolver struct {
	a         *App
	viewer    string
	container string
	sub       string          // 스레드 렌더링 시 현재 서브스레드
	onlySec   string          // 단락 임베딩: 이 단락만 보이게
	seen      map[string]bool // 임베딩 순환 방지
}

func (r *resolver) inDoc(obj acl.Object) acl.Perm {
	return r.a.Policy.InDocument(r.viewer, r.container, obj)
}

func (r *resolver) Link(ref markup.Ref) (string, bool) {
	if ref.Kind != markup.RefUser {
		ref.Doc, _ = r.a.Docs.Resolve(ref.Doc) // 이름이 바뀐 문서는 새 이름으로(권한도 새 이름 기준)
	}
	switch ref.Kind {
	case markup.RefUser:
		id := strings.TrimPrefix(ref.Doc, "user:")
		if !r.inDoc(UserObject(id)).Has(acl.Ref) {
			return "", false
		}
		return "/u/" + url.PathEscape(id), true
	case markup.RefArticle:
		if !r.inDoc(acl.Object{Doc: ref.Doc}).Has(acl.Ref) || !r.a.Docs.Exists(ref.Doc) {
			return "", false
		}
		sub, seq, ok := r.a.Docs.FindArticle(ref.Doc, ref.Index)
		if !ok {
			return "", false
		}
		return articleHref(ref.Doc, sub, seq), true
	}
	if !r.inDoc(acl.Object{Doc: ref.Doc, Section: ref.Section}).Has(acl.Ref) {
		return "", false
	}
	h := DocHref(ref.Doc)
	if ref.Section != "" {
		h += "#h-" + url.PathEscape(ref.Section)
	}
	return h, true
}

func articleHref(docID, sub string, seq int) string {
	h := DocHref(docID)
	if sub != "" {
		h += "?sub=" + url.QueryEscape(sub)
	}
	if seq > 0 {
		h += "#a" + strconv.Itoa(seq)
	}
	return h
}

func (r *resolver) Embed(ref markup.Ref, depth int) markup.EmbedResult {
	if ref.Kind != markup.RefDoc {
		return markup.EmbedResult{}
	}
	ref.Doc, _ = r.a.Docs.Resolve(ref.Doc)
	if info, ok := r.a.Docs.Get(ref.Doc); ok && info.Trashed != nil {
		return markup.EmbedResult{Missing: true}
	}
	if !r.inDoc(acl.Object{Doc: ref.Doc, Section: ref.Section}).Has(acl.Read) {
		return markup.EmbedResult{}
	}
	if !r.a.Docs.Exists(ref.Doc) {
		return markup.EmbedResult{Missing: true}
	}
	if r.seen[ref.Doc] {
		return markup.EmbedResult{HTML: `<div class="mb-denied">순환 임베딩</div>`, Allowed: true}
	}
	src, _, err := r.a.Docs.Content(ref.Doc, 0)
	if err != nil {
		return markup.EmbedResult{Missing: true}
	}
	seen := map[string]bool{r.container: true}
	for k := range r.seen {
		seen[k] = true
	}
	// 임베딩된 문서 안의 참조·단락은 그 문서의 권한 & 열람자 권한으로 판단한다.
	sub := &resolver{a: r.a, viewer: r.viewer, container: ref.Doc, onlySec: ref.Section, seen: seen}
	return markup.EmbedResult{HTML: markup.Render(src, sub, depth).HTML, Allowed: true}
}

func (r *resolver) Image(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, "file:")
	if !ok {
		return "", false
	}
	tag := doc.TagLatest
	if base, q, ok := strings.Cut(rest, "?tag="); ok {
		rest, tag = base, q
	}
	docID, name := r.container, rest
	if i := strings.LastIndex(rest, "/"); i >= 0 {
		docID, name = rest[:i], rest[i+1:]
	}
	if doc.ValidFileName(name) != nil || !r.inDoc(acl.Object{Doc: docID}).Has(acl.Read) {
		return "", false
	}
	return FileHref(docID, name, tag), true
}

func (r *resolver) SectionVisible(sec string) bool {
	if r.onlySec != "" && sec != r.onlySec {
		return false
	}
	if sec == "" {
		return true // 문서 전체 R 은 이미 확인됨
	}
	return r.a.Policy.Effective(acl.User(r.viewer), acl.Object{Doc: r.container, Section: sec}).Has(acl.Read)
}

func (r *resolver) BareIndex(tok string) (string, bool) {
	sub, seq, ok := r.a.Docs.FindArticle(r.container, tok)
	if !ok {
		return "", false
	}
	if sub == r.sub {
		if seq == 0 {
			return "#head", true
		}
		return "#a" + strconv.Itoa(seq), true
	}
	return articleHref(r.container, sub, seq), true
}

// --- 페이지 ---

// LinkView 는 화면용 링크(href 가 비면 일반 텍스트).
type LinkView struct {
	Text string
	Href string
}

// HeaderView 는 페이지 헤더.
type HeaderView struct {
	Title        string
	TypeName     string
	MainCategory LinkView
	MainIsBoard  bool // 주 분류 자리의 문서가 게시판이면(이 문서는 게시판의 글)
	Categories   []LinkView
	Tags         []string
	TOC          string // HTML
	Graph        string // SVG
	GraphList    []GraphItem
}

// GraphItem 은 그래프 이웃 목록 항목.
type GraphItem struct {
	LinkView
	Weight string
	Dir    string
}

// ArticleHTML 은 렌더링된 글.
type ArticleHTML struct {
	Seq        int
	Index      string
	Author     LinkView
	Time       time.Time
	HTML       string
	System     bool
	Edits      int
	Replies    int
	Subthreads []LinkView
	IsEdit     bool
	TargetN    uint64
	Normal     bool
}

// Page 는 문서 화면 데이터.
type Page struct {
	Info     doc.Info
	Rev      doc.Revision
	Header   HeaderView
	BodyHTML string
	ShowTOC  bool
	Watching bool // 화면 계층이 채운다(열람자의 주시 여부)
	Sub      string
	Thread   []ArticleHTML
	HeadSubs []LinkView
	Members  []LinkView
	CatLog   []CatLogView
	Files    []doc.FileEntry
	FileTags []string
	TagReqs  []doc.TagRequest
	CanEdit  bool
	CanPost  bool
	CanPurge bool
	OldRev   bool
	// CanManage 는 이름 바꾸기·휴지통(문서 W). 휴지통의 문서는 Info.Trashed 로 표시된다.
	CanManage bool
	// RedirectedFrom 은 옛 이름으로 들어와 넘겨받았을 때 그 이름(화면 계층이 채운다).
	RedirectedFrom string
	// Board 는 게시판 문서의 글 목록 한 쪽(화면 계층이 BoardAs 로 채운다).
	Board *BoardView
	// Intro 는 게시판 위에 임베딩할 소개 문서(화면 계층이 IntroAs 로 채운다).
	Intro *IntroView
}

// CatLogView 는 주 분류 로그 항목.
type CatLogView struct {
	Doc   LinkView
	Added bool
	By    string
	Time  time.Time
}

func (a *App) userRef(viewer, user string) LinkView {
	if a.can(viewer, UserObject(user), acl.Ref) {
		return LinkView{Text: user, Href: "/u/" + url.PathEscape(user)}
	}
	return LinkView{Text: user}
}

func (a *App) docRef(viewer, id string) LinkView {
	if a.can(viewer, acl.Object{Doc: id}, acl.Ref) {
		return LinkView{Text: id, Href: DocHref(id)}
	}
	return LinkView{Text: id}
}

// ViewDoc 은 문서를 열람자 권한으로 렌더링한다(R 필요). 열람은 감사 기록에 남는다.
func (a *App) ViewDoc(c Client, viewer, id string, rev int, sub string) (*Page, error) {
	info, ok := a.Docs.Get(id)
	if !ok {
		return nil, doc.ErrNotFound
	}
	if !a.can(viewer, acl.Object{Doc: id}, acl.Read) {
		a.audit(audit.Entry{Actor: viewer, Action: "doc.read", Target: id, Result: "denied", Net: c.net()})
		return nil, ErrDenied
	}
	if info.Trashed != nil && !a.can(viewer, acl.Object{Doc: id}, acl.Write) {
		return nil, doc.ErrNotFound // 휴지통의 문서는 되살릴 수 있는 사람만 본다
	}
	src, r, err := a.Docs.Content(id, rev)
	if err != nil {
		return nil, err
	}
	a.audit(audit.Entry{Actor: viewer, Action: "doc.read", Target: id, Detail: "rev " + strconv.Itoa(r.Rev), Result: "ok", Net: c.net()})
	res := &resolver{a: a, viewer: viewer, container: id, sub: sub, seen: map[string]bool{}}
	out := markup.Render(src, res, 0)
	p := &Page{Info: info, Rev: r, BodyHTML: out.HTML, Sub: sub, OldRev: rev > 0 && rev != info.Rev,
		CanEdit:  a.can(viewer, acl.Object{Doc: id}, acl.Write) && info.Type != doc.TypeACL,
		CanPurge: a.can(viewer, acl.Object{Doc: id}, acl.Write) && a.can(viewer, Sec(SecDocuments), acl.Write) && info.Type != doc.TypeACL}
	p.CanManage = p.CanEdit
	if info.Trashed != nil {
		p.CanEdit = false
	}
	p.CanPost = p.CanEdit && (info.Type == doc.TypeForum || info.Type == doc.TypeWorkspace || info.Type == doc.TypeBoard)
	p.ShowTOC = info.Type.ShowTOCByDefault()
	if r.Meta.ShowTOC != nil {
		p.ShowTOC = *r.Meta.ShowTOC
	}
	p.Header = a.header(viewer, info, r, out.Headings, p.ShowTOC)

	if info.Type.IsThread() {
		if err := a.thread(viewer, p, res); err != nil {
			return nil, err
		}
	}
	switch info.Type {
	case doc.TypeCategory:
		for _, m := range a.Docs.Members(id) {
			if a.can(viewer, acl.Object{Doc: m}, acl.Ref) { // 목록에도 참조 권한이 있는 문서만
				p.Members = append(p.Members, LinkView{Text: m, Href: DocHref(m)})
			}
		}
		for _, e := range a.Docs.CategoryLog(id) {
			if a.can(viewer, acl.Object{Doc: e.Doc}, acl.Ref) {
				p.CatLog = append(p.CatLog, CatLogView{Doc: a.docRef(viewer, e.Doc), Added: e.Added, By: e.By, Time: e.Time})
			}
		}
	case doc.TypeWorkspace:
		p.Files, p.FileTags, p.TagReqs, _ = a.Docs.Files(id)
	}
	return p, nil
}

func (a *App) header(viewer string, info doc.Info, r doc.Revision, hs []markup.Heading, showTOC bool) HeaderView {
	h := HeaderView{Title: r.Meta.Title, TypeName: info.Type.Korean(), Tags: r.Meta.Tags}
	if r.Meta.MainCategory != "" {
		h.MainCategory = a.docRef(viewer, r.Meta.MainCategory)
		h.MainIsBoard = a.isBoard(r.Meta.MainCategory)
	}
	for _, c := range r.Meta.Categories {
		h.Categories = append(h.Categories, a.docRef(viewer, c))
	}
	if showTOC {
		h.TOC = markup.TOCHTML(hs)
	}
	var nodes []markup.GraphNode
	for _, e := range a.Docs.Graph(info.ID, 12) {
		if !a.can(viewer, acl.Object{Doc: e.Other}, acl.Ref) {
			continue // 참조 권한이 없는 이웃은 존재 자체를 드러내지 않는다
		}
		dir := "←"
		if e.Out {
			dir = "→"
		}
		lv := LinkView{Text: e.Other, Href: DocHref(e.Other)}
		h.GraphList = append(h.GraphList, GraphItem{LinkView: lv, Weight: strconv.FormatFloat(e.Weight, 'f', 2, 64), Dir: dir})
		nodes = append(nodes, markup.GraphNode{Label: e.Other, Href: lv.Href, Weight: e.Weight, Out: e.Out})
	}
	if len(nodes) > 0 {
		h.Graph = markup.GraphSVG(info.ID, nodes)
	}
	return h
}

func (a *App) thread(viewer string, p *Page, res *resolver) error {
	arts, err := a.Docs.Thread(p.Info.ID, p.Sub)
	if err != nil {
		return err
	}
	for _, s := range a.Docs.HeadChildren(p.Info.ID, p.Sub) {
		p.HeadSubs = append(p.HeadSubs, LinkView{Text: s, Href: articleHref(p.Info.ID, s, 0)})
	}
	for _, art := range arts {
		v := ArticleHTML{Seq: art.Seq, Index: art.Index.String(), Author: a.userRef(viewer, art.Author), Time: art.Time, System: art.System,
			Edits: art.Edits, Replies: art.Replies, IsEdit: art.Index.Kind == doc.IndexEdit, TargetN: art.Index.N, Normal: art.Index.Kind == doc.IndexNormal}
		if art.System {
			v.HTML = html.EscapeString(art.Content)
		} else {
			// 글에는 페이지 헤더·TOC 가 없다. 참조·임베딩 권한은 스레드 문서 기준.
			v.HTML = markup.Render(art.Content, res, 0).HTML
		}
		for _, s := range art.Children {
			v.Subthreads = append(v.Subthreads, LinkView{Text: s, Href: articleHref(p.Info.ID, s, 0)})
		}
		p.Thread = append(p.Thread, v)
	}
	if p.Info.Type.Reversed() { // 스택형: 최신 글이 위 (헤드는 템플릿에서 항상 맨 위)
		for i, j := 0, len(p.Thread)-1; i < j; i, j = i+1, j-1 {
			p.Thread[i], p.Thread[j] = p.Thread[j], p.Thread[i]
		}
	}
	return nil
}

// Preview 는 저장하지 않고 렌더링한다(편집기 미리보기). 문서 쓰기 또는 생성 권한 필요.
func (a *App) Preview(viewer, id, src string) (string, error) {
	if !(a.can(viewer, acl.Object{Doc: id}, acl.Write) || a.can(viewer, CreateObject, acl.Write)) {
		return "", ErrDenied
	}
	if len(src) > doc.MaxContent {
		return "", doc.ErrTooLarge
	}
	return markup.Render(src, &resolver{a: a, viewer: viewer, container: id, seen: map[string]bool{}}, 0).HTML, nil
}

// Source 는 원문(편집용). R 이 아니라 W 를 요구한다 — 원문에는 열람자에게 숨겨진 단락도 들어 있다.
func (a *App) Source(viewer, id string) (string, doc.Revision, error) {
	if !a.can(viewer, acl.Object{Doc: id}, acl.Write) {
		return "", doc.Revision{}, ErrDenied
	}
	return a.Docs.Content(id, 0)
}

// History 는 리비전 목록(R 필요).
func (a *App) History(viewer, id string) ([]doc.Revision, error) {
	if !a.can(viewer, acl.Object{Doc: id}, acl.Read) {
		return nil, ErrDenied
	}
	if a.trashedFor(viewer, id) {
		return nil, doc.ErrNotFound
	}
	return a.Docs.History(id)
}

// checkCategories 는 분류를 붙일 권한을 검사한다: 분류에는 참조(X)가 필요하다. 주 분류 자리에 게시판을 새로
// 적으면(prevMain 과 다르면) 게시판 W 도 필요하다 — 게시판에 글을 올리는 것이기 때문이다.
func (a *App) checkCategories(viewer string, m doc.Meta, prevMain string) error {
	for _, c := range append([]string{m.MainCategory}, m.Categories...) {
		if c != "" && !a.can(viewer, acl.Object{Doc: c}, acl.Ref) {
			return errors.New("app: no reference permission for category " + c)
		}
	}
	if main := strings.TrimSpace(m.MainCategory); main != "" && main != prevMain && a.isBoard(main) &&
		!a.can(viewer, acl.Object{Doc: main}, acl.Write) {
		return ErrDenied
	}
	return nil
}

// CreateDoc 은 문서를 만든다(생성 권한 필요). 만든 사람은 그 문서의 R|W|X 를 받는다.
func (a *App) CreateDoc(c Client, actor, id string, typ doc.TypeCode, content string, meta doc.Meta) error {
	if !a.can(actor, CreateObject, acl.Write) {
		return ErrDenied
	}
	if typ == doc.TypeBoard && !a.CanCreateBoard(actor) {
		a.audit(audit.Entry{Actor: actor, Action: "doc.create", Target: id, Detail: typ.String(), Result: "denied", Net: c.net()})
		return ErrDenied
	}
	if err := a.checkCategories(actor, meta, ""); err != nil {
		return err
	}
	meta.Intro, meta.Pinned = "", nil // 소개 문서·고정 글은 SetIntro·PinPost 로만 정한다
	if err := a.checkQuota(actor, 0); err != nil {
		a.audit(audit.Entry{Actor: actor, Action: "doc.create", Target: id, Result: "quota", Net: c.net()})
		return err
	}
	err := a.Docs.Create(id, typ, actor, content, meta)
	if err == nil {
		err = a.Policy.SystemSet("system:owner", acl.User(actor), acl.Object{Doc: id}, acl.All)
	}
	a.audit(audit.Entry{Actor: actor, Action: "doc.create", Target: id, Detail: typ.String(), Result: result(err), Net: c.net()})
	return err
}

// EditDoc 은 새 리비전을 저장한다(W 필요). 열람자에게 숨겨진 단락이 있으면 W 가 있어도 단락 쓰기 권한을
// 확인한다: 단락 W 가 없는 단락의 내용이 바뀌면 거부.
func (a *App) EditDoc(c Client, actor, id string, baseRev int, content string, meta doc.Meta, comment string) (int, error) {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return 0, ErrDenied
	}
	old, cur, err := a.Docs.Content(id, 0)
	if err != nil {
		return 0, err
	}
	if err := a.checkCategories(actor, meta, cur.Meta.MainCategory); err != nil {
		return 0, err
	}
	// 소개 문서·고정 글은 SetIntro·PinPost 로만 바꾼다(되돌리기로도 바뀌지 않는다)
	meta.Intro, meta.Pinned = cur.Meta.Intro, cur.Meta.Pinned
	if err := a.checkSectionWrites(actor, id, old, content); err != nil {
		return 0, err
	}
	rev, err := a.Docs.Revise(id, actor, baseRev, content, meta, comment)
	a.audit(audit.Entry{Actor: actor, Action: "doc.edit", Target: id, Detail: "rev " + strconv.Itoa(rev), Result: result(err), Net: c.net()})
	if err == nil {
		a.notifyWatchers(actor, id, "doc.edit", id+" 문서가 고쳐졌습니다 (r"+strconv.Itoa(rev)+")", nil)
	}
	return rev, err
}

// checkSectionWrites 는 단락별 쓰기 권한을 검사한다: 바뀐 단락마다 W 가 있어야 한다.
func (a *App) checkSectionWrites(actor, id, oldSrc, newSrc string) error {
	o, n := markup.SplitSections(oldSrc), markup.SplitSections(newSrc)
	for sec := range merge(o, n) {
		if sec == "" || o[sec] == n[sec] {
			continue
		}
		if !a.Policy.Effective(acl.User(actor), acl.Object{Doc: id, Section: sec}).Has(acl.Write) {
			return errors.New("app: no write permission for section " + sec)
		}
	}
	return nil
}

func merge(a, b map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// PostArticle 은 스레드에 글을 쓴다(W 필요).
func (a *App) PostArticle(c Client, actor, id string, req doc.PostRequest) (doc.Index, error) {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return doc.Index{}, ErrDenied
	}
	idx, err := a.Docs.Post(id, actor, req)
	a.audit(audit.Entry{Actor: actor, Action: "doc.post", Target: id, Detail: idx.String(), Result: result(err), Net: c.net()})
	if err == nil {
		skip := map[string]bool{}
		if req.Kind == doc.PostReply {
			if author, ok := a.Docs.TargetAuthor(id, req.TargetN); ok && author != actor && a.can(author, acl.Object{Doc: id}, acl.Read) {
				a.notifyItem(author, notify.Item{Kind: "thread.reply", Doc: id, By: actor, Text: id + " 에서 내 글에 답장이 달렸습니다 " + idx.String()})
				skip[author] = true
			}
		}
		a.notifyWatchers(actor, id, "doc.post", id+" 에 새 글 "+idx.String(), skip)
	}
	return idx, err
}

// PurgeDoc 은 문서를 파기한다(문서 W + 문서 관리 단락 W). 데이터 키 파기로 복구 불가.
func (a *App) PurgeDoc(c Client, actor, id string) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) || !a.can(actor, Sec(SecDocuments), acl.Write) {
		return ErrDenied
	}
	err := a.Docs.Purge(id, actor)
	if err == nil {
		if e := a.Policy.RevokeObject("system:purge", id); e != nil {
			err = e
		}
		if e := a.Policy.RevokeAllFor("system:purge", acl.Doc(id)); e != nil && err == nil {
			err = e
		}
	}
	a.audit(audit.Entry{Actor: actor, Action: "doc.purge", Target: id, Result: result(err), Net: c.net()})
	return err
}

// PutFile 은 워크스페이스 파일을 올린다(W).
func (a *App) PutFile(c Client, actor, id, name, tag, mime string, data []byte) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return ErrDenied
	}
	if err := a.checkQuota(actor, int64(len(data))); err != nil {
		a.audit(audit.Entry{Actor: actor, Action: "file.put", Target: id + "/" + name, Result: "quota", Net: c.net()})
		return err
	}
	err := a.Docs.PutFile(id, name, tag, actor, mime, data)
	a.audit(audit.Entry{Actor: actor, Action: "file.put", Target: id + "/" + name, Detail: tag, Result: result(err), Net: c.net()})
	return err
}

// GetFile 은 파일을 내려받는다(R). 다운로드는 감사 기록에 남는다.
func (a *App) GetFile(c Client, actor, id, name, tag string) ([]byte, doc.FileVersion, error) {
	if !a.can(actor, acl.Object{Doc: id}, acl.Read) {
		return nil, doc.FileVersion{}, ErrDenied
	}
	if a.trashedFor(actor, id) {
		return nil, doc.FileVersion{}, doc.ErrNotFound
	}
	b, fv, err := a.Docs.GetFile(id, name, tag)
	a.audit(audit.Entry{Actor: actor, Action: "file.get", Target: id + "/" + name, Detail: tag, Result: result(err), Net: c.net()})
	return b, fv, err
}

// Rebase 는 base ← latest (W).
func (a *App) Rebase(c Client, actor, id, name string) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return ErrDenied
	}
	err := a.Docs.Rebase(id, name, actor)
	a.audit(audit.Entry{Actor: actor, Action: "file.rebase", Target: id + "/" + name, Result: result(err), Net: c.net()})
	return err
}

// RequestTag 는 사용자 정의 태그 생성을 요청한다(W).
func (a *App) RequestTag(c Client, actor, id, tag string) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return ErrDenied
	}
	return a.Docs.RequestTag(id, tag, actor)
}

// DecideTag 는 태그 요청을 승인/거절한다(태그 요청 단락 W = 관리자 승인).
func (a *App) DecideTag(c Client, actor, id, tag string, approve bool) error {
	if !a.can(actor, Sec(SecTags), acl.Write) {
		return ErrDenied
	}
	var requester string
	for _, r := range a.Docs.PendingTagRequests()[id] {
		if r.Tag == tag {
			requester = r.By
		}
	}
	err := a.Docs.DecideTag(id, tag, actor, approve)
	a.audit(audit.Entry{Actor: actor, Action: "tag.decide", Target: id + ":" + tag, Detail: strconv.FormatBool(approve), Result: result(err), Net: c.net()})
	if err == nil && requester != "" {
		verdict := "거절"
		if approve {
			verdict = "승인"
		}
		a.notifyItem(requester, notify.Item{Kind: "tag.decided", Doc: id, By: actor, Text: id + " 의 태그 " + tag + " 요청이 " + verdict + "되었습니다"})
	}
	return err
}

// Visible 은 열람자가 읽을 수 있는 문서만 거른다.
func (a *App) Visible(viewer string, in []doc.Info) []doc.Info {
	var out []doc.Info
	for _, d := range in {
		if a.can(viewer, acl.Object{Doc: d.ID}, acl.Read) {
			out = append(out, d)
		}
	}
	return out
}

// CanCreate 는 문서 생성 권한.
func (a *App) CanCreate(viewer string) bool { return a.can(viewer, CreateObject, acl.Write) }

// CanAdmin 은 ACL 시스템 문서를 열 수 있는지.
func (a *App) CanAdmin(viewer string) bool {
	return a.can(viewer, acl.Object{Doc: acl.SystemACLDoc}, acl.Read)
}

// trashedFor 는 휴지통의 문서를 되살릴 수 없는(W 없는) 열람자에게 숨길지.
func (a *App) trashedFor(viewer, id string) bool {
	info, ok := a.Docs.Get(id)
	return ok && info.Trashed != nil && !a.can(viewer, acl.Object{Doc: id}, acl.Write)
}

// CanSee 는 객체 권한 조회(템플릿용).
func (a *App) CanSee(viewer string, obj acl.Object, p acl.Perm) bool { return a.can(viewer, obj, p) }

// notifyWatchers 는 문서를 주시하는 사용자에게 알린다. 지금 읽을 권한이 없는 사람과 작성자 자신은 뺀다
// (권한이 회수된 뒤에도 알림으로 변경 사실이 새지 않도록).
func (a *App) notifyWatchers(actor, id, kind, text string, skip map[string]bool) {
	for _, u := range a.Notify.Watchers(id) {
		if u == actor || skip[u] || !a.can(u, acl.Object{Doc: id}, acl.Read) {
			continue
		}
		a.notifyItem(u, notify.Item{Kind: kind, Doc: id, By: actor, Text: text})
	}
}

// SetWatch 는 문서 주시를 켜거나 끈다(읽기 권한 필요).
func (a *App) SetWatch(actor, id string, on bool) error {
	if on && !a.can(actor, acl.Object{Doc: id}, acl.Read) {
		return ErrDenied
	}
	if on && !a.Docs.Exists(id) {
		return doc.ErrNotFound
	}
	return a.Notify.SetWatch(actor, id, on)
}

// --- 비교·되돌리기·이름 바꾸기·휴지통 ---

// DiffView 는 두 판의 차이.
type DiffView struct {
	ID             string
	From, To       int
	Hunks          []diff.Hunk
	Added, Deleted int
	TooLarge       bool
	FromRev, ToRev doc.Revision
	MetaChanged    bool
}

// Diff 는 두 판을 비교한다(R 필요). 열람자가 읽을 수 없는 단락은 양쪽에서 빼고 비교한다.
func (a *App) Diff(c Client, viewer, id string, from, to int) (*DiffView, error) {
	if !a.can(viewer, acl.Object{Doc: id}, acl.Read) {
		return nil, ErrDenied
	}
	info, ok := a.Docs.Get(id)
	if !ok || (info.Trashed != nil && !a.can(viewer, acl.Object{Doc: id}, acl.Write)) {
		return nil, doc.ErrNotFound
	}
	if to <= 0 || to > info.Rev {
		to = info.Rev
	}
	if from <= 0 {
		from = to - 1
	}
	if from < 1 || from > info.Rev {
		return nil, ErrBadRequest
	}
	sa, ra, err := a.Docs.Content(id, from)
	if err != nil {
		return nil, err
	}
	sb, rb, err := a.Docs.Content(id, to)
	if err != nil {
		return nil, err
	}
	res := &resolver{a: a, viewer: viewer, container: id, seen: map[string]bool{}}
	sa, sb = markup.FilterSections(sa, res.SectionVisible), markup.FilterSections(sb, res.SectionVisible)
	v := &DiffView{ID: id, From: from, To: to, FromRev: ra, ToRev: rb, MetaChanged: !metaEqual(ra.Meta, rb.Meta)}
	lines, ok := diff.Lines(sa, sb)
	if !ok {
		v.TooLarge = true
	} else {
		v.Hunks = diff.Hunks(lines, 3)
		v.Added, v.Deleted = diff.Stats(lines)
	}
	a.audit(audit.Entry{Actor: viewer, Action: "doc.diff", Target: id, Detail: strconv.Itoa(from) + ".." + strconv.Itoa(to), Result: "ok", Net: c.net()})
	return v, nil
}

func metaEqual(x, y doc.Meta) bool {
	bx, _ := json.Marshal(x)
	by, _ := json.Marshal(y)
	return string(bx) == string(by)
}

// Revert 는 rev 판의 내용과 메타데이터로 새 판을 만든다(EditDoc 과 같은 권한 검사: 바뀌는 단락마다 W).
func (a *App) Revert(c Client, actor, id string, rev int) (int, error) {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return 0, ErrDenied
	}
	info, ok := a.Docs.Get(id)
	if !ok {
		return 0, doc.ErrNotFound
	}
	src, r, err := a.Docs.Content(id, rev)
	if err != nil {
		return 0, err
	}
	if rev <= 0 || rev >= info.Rev {
		return 0, ErrBadRequest
	}
	return a.EditDoc(c, actor, id, info.Rev, src, r.Meta, "r"+strconv.Itoa(rev)+" 으로 되돌림")
}

// RenameDoc 은 문서 이름을 바꾼다(문서 W + 새 이름에 문서를 만들 권한). 권한·주시 목록도 함께 옮긴다.
func (a *App) RenameDoc(c Client, actor, from, to string) error {
	to = strings.TrimSpace(to)
	if !a.can(actor, acl.Object{Doc: from}, acl.Write) || !a.can(actor, CreateObject, acl.Write) {
		return ErrDenied
	}
	err := a.Docs.Rename(from, to, actor)
	if err == nil {
		err = errors.Join(a.Policy.RenameDoc("system:rename", from, to), a.Notify.RenameDoc(from, to))
	}
	a.audit(audit.Entry{Actor: actor, Action: "doc.rename", Target: from, Detail: to, Result: result(err), Net: c.net()})
	if err == nil {
		a.notifyWatchers(actor, to, "doc.rename", from+" 문서의 이름이 "+to+" 로 바뀌었습니다", nil)
	}
	return err
}

// TrashDoc 은 문서를 휴지통에 넣는다(문서 W). 영구 삭제는 PurgeDoc.
func (a *App) TrashDoc(c Client, actor, id string) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return ErrDenied
	}
	err := a.Docs.TrashDoc(id, actor)
	a.audit(audit.Entry{Actor: actor, Action: "doc.trash", Target: id, Result: result(err), Net: c.net()})
	if err == nil {
		a.notifyWatchers(actor, id, "doc.trash", id+" 문서가 휴지통으로 옮겨졌습니다", nil)
	}
	return err
}

// RestoreDoc 은 휴지통의 문서를 되살린다(문서 W).
func (a *App) RestoreDoc(c Client, actor, id string) error {
	if !a.can(actor, acl.Object{Doc: id}, acl.Write) {
		return ErrDenied
	}
	err := a.Docs.RestoreDoc(id, actor)
	a.audit(audit.Entry{Actor: actor, Action: "doc.restore", Target: id, Result: result(err), Net: c.net()})
	return err
}

// Trashed 는 열람자가 되살릴 수 있는 휴지통 문서 목록.
func (a *App) Trashed(viewer string) []doc.Info {
	var out []doc.Info
	for _, d := range a.Docs.ListTrashed() {
		if a.can(viewer, acl.Object{Doc: d.ID}, acl.Write) {
			out = append(out, d)
		}
	}
	return out
}

// ResolveRedirect 는 바뀐 이름을 따라간다. 열람자가 새 문서를 읽을 수 있을 때만 알려 준다.
func (a *App) ResolveRedirect(viewer, id string) (string, bool) {
	to, moved := a.Docs.Resolve(id)
	if !moved || !a.can(viewer, acl.Object{Doc: to}, acl.Read) {
		return "", false
	}
	return to, true
}

// checkQuota 는 사용자 한도를 확인한다. addBytes == 0 이면 문서 수, 아니면 첨부 총량을 본다. 관리자는 제외.
func (a *App) checkQuota(user string, addBytes int64) error {
	if a.Policy.IsAdmin(user) {
		return nil
	}
	docs, bytes := a.Docs.Usage(user)
	if addBytes == 0 && a.Cfg.QuotaDocs > 0 && docs >= a.Cfg.QuotaDocs {
		return ErrQuota
	}
	if addBytes > 0 && a.Cfg.QuotaFileBytes > 0 && bytes+addBytes > a.Cfg.QuotaFileBytes {
		return ErrQuota
	}
	return nil
}

// Usage 는 사용자의 사용량과 한도(마이페이지 표시용, 음수 한도 = 제한 없음).
type Usage struct {
	Docs, DocsLimit           int
	FileBytes, FileBytesLimit int64
}

// MyUsage 는 사용자의 사용량.
func (a *App) MyUsage(user string) Usage {
	d, b := a.Docs.Usage(user)
	u := Usage{Docs: d, DocsLimit: a.Cfg.QuotaDocs, FileBytes: b, FileBytesLimit: a.Cfg.QuotaFileBytes}
	if a.Policy.IsAdmin(user) {
		u.DocsLimit, u.FileBytesLimit = -1, -1
	}
	return u
}
