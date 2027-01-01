package app

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/doc"
	"manaboard/internal/notify"
)

// 게시판(type 6)과 모아보기.
//
//   - 게시판은 게시판형 분류 문서다. 문서의 주 분류 자리에 게시판을 적으면 그 문서가 게시판의 글이 된다.
//     글은 보통 문서(type 1~3)이므로 고치기·역사·비교·휴지통·권한이 문서와 같다.
//   - 게시판에 글을 쓰려면(새 글이든, 있는 문서를 게시판으로 옮기든) 게시판 W 가 필요하다. 주 분류(type 4)는
//     참조(X)만으로 넣을 수 있지만, 게시판은 관리자가 누가 쓸 수 있는지 정하는 곳이기 때문이다.
//     게시판 글쓰기는 새 문서를 만들므로 문서 생성 권한(system:create)은 묻지 않지만 저장 용량 한도는 적용한다.
//   - 게시판을 만드는 것은 ACL 시스템 데이터처럼 관리자와 명시적으로 허용된 사용자만 한다: 문서 생성 권한에 더해
//     객체 system:create-board 에 대한 W 가 그 사용자 자신에게 직접 부여되어 있어야 한다. 와일드카드 주체(*)로 준
//     권한은 인정하지 않고, 그런 부여 자체를 거절한다(Grant). system: 객체에는 와일드카드 객체도 적용되지 않는다.
//   - 게시판 목록에는 열람자가 읽을(R) 수 있는 글만 나온다(제목·작성자를 보여 주므로 참조 권한으로는 부족).

// BoardPageSizes 는 게시판 한 쪽에 보일 수 있는 글 수. 목록 밖의 값은 BoardPageSize 가 기본값으로 바꾼다.
var BoardPageSizes = []int{10, 20, 50, 100}

// DefaultBoardPageSize 는 게시판 한 쪽의 기본 글 수.
const DefaultBoardPageSize = 20

// MaxPostTitle 은 게시판 글 제목의 최대 바이트 수.
const MaxPostTitle = 200

// BoardCreateObject 는 "게시판을 만들 수 있는 권한"의 객체. 관리자가 사용자에게 하나씩 W 를 준다.
var BoardCreateObject = acl.Object{Doc: "system:create-board"}

// ErrBoardGrant 는 게시판 생성 권한을 사용자 한 사람이 아닌 주체(*, 문서)에게 주려 할 때.
var ErrBoardGrant = errors.New("app: board creation can only be granted to individual users (user:ID)")

// CanCreateBoard 는 게시판을 만들 수 있는지: 관리자이거나, 문서 생성 권한이 있고 system:create-board 의 W 를
// 사용자 자신이 직접 받았을 때.
func (a *App) CanCreateBoard(user string) bool {
	if a.Policy.IsAdmin(user) {
		return true
	}
	return a.can(user, CreateObject, acl.Write) && a.Policy.Grants(acl.User(user))[BoardCreateObject].Has(acl.Write)
}

// CanCreateBoardAs 는 CanCreateBoard 에 세션 범위를 반영한다(읽기 전용이면 늘 거짓).
func (a *App) CanCreateBoardAs(w Who) bool { return !w.ReadOnly && a.CanCreateBoard(w.User) }

// ErrNotBoard 는 게시판이 아닌 문서에 게시판 기능을 쓰려 할 때.
var ErrNotBoard = errors.New("app: not a board")

// BoardPageSize 는 n 이 고를 수 있는 값이면 그대로, 아니면 기본값을 돌려준다.
func BoardPageSize(n int) int {
	if slices.Contains(BoardPageSizes, n) {
		return n
	}
	return DefaultBoardPageSize
}

// BoardView 는 게시판 화면의 글 목록 한 쪽.
type BoardView struct {
	Paged[BoardPost]             // 고정하지 않은 글(최신순)
	Pinned           []BoardPost // 고정한 글: 모든 쪽의 맨 위에 보인다(쪽 나누기에 들지 않는다)
	Count            int         // 열람자에게 보이는 글 수(고정 글 포함)
	CanPin           bool        // 열람자가 글을 고정·해제할 수 있는지
	Size             int
	Sizes            []int
	Base             string // 쪽 링크의 앞부분(화면 계층이 채운다)
}

// BoardPost 는 게시판 목록의 한 줄.
type BoardPost struct {
	ID      string
	Title   string
	Type    doc.TypeCode
	Author  LinkView
	Created time.Time
	Updated time.Time
	Rev     int
	Posts   int  // 포럼·워크스페이스 글의 글 수(헤드 제외)
	Pinned  bool // 게시판 위에 고정된 글
}

// BoardAs 는 게시판의 글 목록에서 page 쪽(size 개씩)을 돌려준다. 게시판 R 이 필요하고, 열람자가 읽을 수 있는
// 글만 센다.
func (a *App) BoardAs(w Who, board string, page, size int) (*BoardView, error) {
	info, ok := a.Docs.Get(board)
	if !ok || a.hiddenFrom(w, board) {
		return nil, doc.ErrNotFound
	}
	if info.Type != doc.TypeBoard {
		return nil, ErrNotBoard
	}
	if !a.Permits(w, acl.Object{Doc: board}, acl.Read) {
		return nil, ErrDenied
	}
	size = BoardPageSize(size)
	var rows []BoardPost
	pinned := map[string]BoardPost{}
	for _, p := range a.Docs.BoardPosts(board) {
		if !a.Permits(w, acl.Object{Doc: p.ID}, acl.Read) {
			continue
		}
		row := BoardPost{ID: p.ID, Title: p.Meta.Title, Type: p.Type, Author: a.userRef(w.User, p.Creator),
			Created: p.Created, Updated: p.Updated, Rev: p.Rev, Posts: p.Articles}
		if slices.Contains(info.Meta.Pinned, p.ID) {
			row.Pinned = true
			pinned[p.ID] = row
			continue
		}
		rows = append(rows, row)
	}
	v := &BoardView{Paged: Paginate(rows, page, size), Count: len(rows) + len(pinned), CanPin: a.CanPinAs(w, board), Size: size, Sizes: BoardPageSizes}
	for _, id := range info.Meta.Pinned { // 고정한 순서(최근이 앞). 게시판을 떠났거나 휴지통에 있거나 못 읽는 글은 빠진다.
		if row, ok := pinned[id]; ok {
			v.Pinned = append(v.Pinned, row)
		}
	}
	return v, nil
}

// Rows 는 이 쪽에 보일 글: 고정 글 다음에 이 쪽의 글.
func (v *BoardView) Rows() []BoardPost { return append(slices.Clone(v.Pinned), v.Items...) }

// ErrPinLimit 은 게시판에 고정한 글이 이미 doc.MaxPinned 개일 때.
var ErrPinLimit = errors.New("app: too many pinned posts on this board")

// CanPinAs 는 주체가 게시판 글을 고정·해제할 수 있는지: 게시판 생성 권한(CanCreateBoard)과 그 게시판의 W 가
// 모두 있어야 한다. 읽기 전용이면 늘 거짓.
func (a *App) CanPinAs(w Who, board string) bool { return !w.ReadOnly && a.canPin(w.User, board) }

func (a *App) canPin(user, board string) bool {
	info, ok := a.Docs.Get(board)
	return ok && info.Type == doc.TypeBoard && info.Trashed == nil && a.CanCreateBoard(user) &&
		a.can(user, acl.Object{Doc: board}, acl.Write)
}

// PinPost 는 게시판 글을 목록 맨 위에 고정하거나(pin) 해제한다. 고정할 글은 지금 그 게시판에 있고 휴지통에 없으며
// 고정하는 사람이 읽을 수 있어야 한다. 해제는 게시판을 떠난 글에도 된다. 게시판 문서의 새 판으로 남는다.
func (a *App) PinPost(c Client, actor, board, post string, pin bool) error {
	if !a.canPin(actor, board) {
		a.audit(audit.Entry{Actor: actor, Action: "board.pin", Target: board, Detail: post, Result: "denied", Net: c.net()})
		return ErrDenied
	}
	info, _ := a.Docs.Get(board)
	pinned := slices.Clone(info.Meta.Pinned)
	at := slices.Index(pinned, post)
	comment := "글 고정 해제: " + post
	switch {
	case pin && at >= 0, !pin && at < 0:
		return nil // 이미 그 상태
	case pin:
		p, ok := a.Docs.Get(post)
		if !ok || p.Trashed != nil || p.Meta.MainCategory != board || !a.can(actor, acl.Object{Doc: post}, acl.Read) {
			return ErrBadRequest
		}
		if len(pinned) >= doc.MaxPinned {
			return ErrPinLimit
		}
		pinned, comment = append([]string{post}, pinned...), "글 고정: "+post
	default:
		pinned = slices.Delete(pinned, at, at+1)
	}
	src, cur, err := a.Docs.Content(board, 0)
	if err != nil {
		return err
	}
	meta := cur.Meta
	meta.Pinned = pinned
	_, err = a.Docs.Revise(board, actor, info.Rev, src, meta, comment)
	a.audit(audit.Entry{Actor: actor, Action: "board.pin", Target: board, Detail: post + " " + strconv.FormatBool(pin), Result: result(err), Net: c.net()})
	return err
}

// BoardPostRequest 는 게시판 새 글.
type BoardPostRequest struct {
	Type    doc.TypeCode
	Title   string
	Tags    []string
	Content string
}

// PostToBoard 는 게시판에 새 글(type 1~3 문서)을 만들고 그 ID("<게시판>/<번호>")를 돌려준다.
// 게시판 W 가 필요하다. 쓴 사람은 그 글 문서의 R|W|X 를 받는다.
func (a *App) PostToBoard(c Client, actor, board string, req BoardPostRequest) (string, error) {
	info, ok := a.Docs.Get(board)
	if !ok {
		return "", doc.ErrNotFound
	}
	if info.Type != doc.TypeBoard {
		return "", ErrNotBoard
	}
	if !a.can(actor, acl.Object{Doc: board}, acl.Write) {
		a.audit(audit.Entry{Actor: actor, Action: "board.post", Target: board, Result: "denied", Net: c.net()})
		return "", ErrDenied
	}
	if info.Trashed != nil {
		return "", doc.ErrTrashed
	}
	if !req.Type.BoardPostable() {
		return "", doc.ErrNotPostable
	}
	req.Title = strings.TrimSpace(req.Title)
	if req.Title == "" || len(req.Title) > MaxPostTitle {
		return "", ErrBadRequest
	}
	if err := a.checkQuota(actor, 0); err != nil {
		a.audit(audit.Entry{Actor: actor, Action: "board.post", Target: board, Result: "quota", Net: c.net()})
		return "", err
	}
	meta := doc.Meta{Title: req.Title, Tags: req.Tags, MainCategory: board}
	var id string
	var err error
	for range 8 { // 같은 번호를 동시에 받은 글이 있으면 다음 번호로
		id = a.Docs.NextPostID(board)
		if err = a.Docs.Create(id, req.Type, actor, req.Content, meta); !errors.Is(err, doc.ErrExists) {
			break
		}
	}
	if err == nil {
		err = a.Policy.SystemSet("system:owner", acl.User(actor), acl.Object{Doc: id}, acl.All)
	}
	a.audit(audit.Entry{Actor: actor, Action: "board.post", Target: id, Detail: board + " " + req.Type.String(), Result: result(err), Net: c.net()})
	if err != nil {
		return "", err
	}
	// 게시판을 주시하는 사람 중 새 글도 읽을 수 있는 사람에게만 알린다(제목은 넣지 않는다).
	for _, u := range a.Notify.Watchers(board) {
		if u == actor || !a.can(u, acl.Object{Doc: board}, acl.Read) || !a.can(u, acl.Object{Doc: id}, acl.Read) {
			continue
		}
		a.notifyItem(u, notify.Item{Kind: "board.post", Doc: id, By: actor, Text: board + " 게시판에 새 글이 올라왔습니다: " + id})
	}
	return id, nil
}

// DirEntry 는 모아보기 목록의 한 줄(게시판 또는 주 분류).
type DirEntry struct {
	Info    doc.Info
	Count   int       // 열람자에게 보이는 소속 문서(글) 수
	Latest  time.Time // 게시판: 가장 최근 글의 작성 시각(보이는 글 기준)
	CanPost bool
}

// BoardsAs 는 열람자가 읽을 수 있는 게시판 목록(이름순).
func (a *App) BoardsAs(w Who) []DirEntry { return a.directory(w, doc.TypeBoard) }

// CategoriesAs 는 열람자가 읽을 수 있는 주 분류 목록(이름순).
func (a *App) CategoriesAs(w Who) []DirEntry { return a.directory(w, doc.TypeCategory) }

func (a *App) directory(w Who, t doc.TypeCode) []DirEntry {
	var out []DirEntry
	for _, d := range a.Docs.List() {
		if d.Type != t || !a.Permits(w, acl.Object{Doc: d.ID}, acl.Read) {
			continue
		}
		e := DirEntry{Info: d}
		if t == doc.TypeBoard {
			e.CanPost = a.Permits(w, acl.Object{Doc: d.ID}, acl.Write)
			for _, p := range a.Docs.BoardPosts(d.ID) { // 최신순
				if a.Permits(w, acl.Object{Doc: p.ID}, acl.Read) {
					if e.Count == 0 {
						e.Latest = p.Created
					}
					e.Count++
				}
			}
		} else {
			for _, m := range a.Docs.Members(d.ID) { // 분류 화면과 같이 참조 권한이 있는 문서만 센다
				if a.Permits(w, acl.Object{Doc: m}, acl.Ref) {
					e.Count++
				}
			}
		}
		out = append(out, e)
	}
	return out
}

// BoardWritable 은 주체가 게시판에 글을 쓸 수 있으면 게시판 요약을 돌려준다(글쓰기 화면용).
func (a *App) BoardWritable(w Who, board string) (doc.Info, error) {
	info, ok := a.Docs.Get(board)
	if !ok || a.hiddenFrom(w, board) {
		return doc.Info{}, doc.ErrNotFound
	}
	if info.Type != doc.TypeBoard {
		return doc.Info{}, ErrNotBoard
	}
	if !a.Permits(w, acl.Object{Doc: board}, acl.Write) {
		if w.ReadOnly {
			return doc.Info{}, ErrReadOnly
		}
		return doc.Info{}, ErrDenied
	}
	if info.Trashed != nil {
		return doc.Info{}, doc.ErrTrashed
	}
	return info, nil
}

// isBoard 는 id 가 게시판 문서인지.
func (a *App) isBoard(id string) bool {
	info, ok := a.Docs.Get(id)
	return ok && info.Type == doc.TypeBoard
}
