package app

import (
	"errors"
	"strings"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/doc"
	"manaboard/internal/markup"
)

// 소개 문서: 게시판과 메인 페이지 위에 임베딩하는 별도의 참조 문서(type 1).
//
//   - 어느 문서를 소개로 쓸지는 게시판 문서의 메타데이터(Meta.Intro)에 적는다. 메인 페이지의 설정은 ACL 시스템
//     문서의 메타데이터에 적으므로 관리자만 바꿀 수 있다. 문서 고치기로는 바뀌지 않고 SetIntro 로만 바뀐다.
//   - 게시판의 소개는 게시판 W 가 있는 사람이 정한다. 연결할 문서는 정하는 사람이 읽을(R) 수 있는 참조 문서여야
//     한다. 없는 이름이면 새 참조 문서로 만들고(문서 생성 권한·용량 한도), 게시판이면 게시판 본문을 그 문서로 옮긴다.
//   - 소개는 그 문서 자체를 여는 것과 같은 권한으로 그린다: 열람자가 소개 문서를 읽을 수 없으면 보이지 않고,
//     숨겨진 단락은 가려진다. 게시판·메인 페이지의 권한이 소개 문서의 권한을 넓히지 않는다.

// HomeIntroHost 는 메인 페이지 소개 설정을 담는 문서(ACL 시스템 문서).
const HomeIntroHost = doc.SystemACL

// ErrIntro 는 소개로 쓸 수 없는 문서를 고를 때.
var ErrIntro = errors.New("app: the intro must be a reference document (type 1) you can read")

// IntroView 는 화면 위에 임베딩할 소개.
type IntroView struct {
	Host        string // 소개를 정하는 문서(폼의 대상)
	ID          string
	HTML        string
	Unavailable bool // 연결된 문서가 없거나 휴지통에 있거나 읽을 수 없다(설정할 수 있는 사람에게만 알린다)
	CanEdit     bool
	CanSet      bool
	Suggest     string // 아직 연결하지 않았을 때 제안할 문서 ID
}

// CanSetIntroAs 는 주체가 host(게시판 또는 HomeIntroHost)의 소개를 정할 수 있는지.
func (a *App) CanSetIntroAs(w Who, host string) bool {
	return !w.ReadOnly && a.canSetIntro(w.User, host)
}

func (a *App) canSetIntro(user, host string) bool {
	if host == HomeIntroHost {
		return a.Policy.IsAdmin(user)
	}
	info, ok := a.Docs.Get(host)
	return ok && info.Type == doc.TypeBoard && info.Trashed == nil && a.can(user, acl.Object{Doc: host}, acl.Write)
}

// SetIntro 는 host 의 소개 문서를 intro 로 정한다(빈 값이면 연결을 끊는다). 고른 문서 ID 를 돌려준다.
func (a *App) SetIntro(c Client, actor, host, intro string) (string, error) {
	if !a.canSetIntro(actor, host) {
		a.audit(audit.Entry{Actor: actor, Action: "intro.set", Target: host, Result: "denied", Net: c.net()})
		return "", ErrDenied
	}
	info, _ := a.Docs.Get(host)
	src, cur, err := a.Docs.Content(host, 0)
	if err != nil {
		return "", err
	}
	body, comment := src, "소개 문서 연결 끊음"
	if intro = strings.TrimSpace(intro); intro != "" {
		intro, _ = a.Docs.Resolve(intro)
		if intro == host {
			return "", ErrIntro
		}
		if ii, ok := a.Docs.Get(intro); ok {
			if ii.Type != doc.TypeReference || ii.Trashed != nil || !a.can(actor, acl.Object{Doc: intro}, acl.Read) {
				return "", ErrIntro
			}
		} else {
			// 없는 이름: 새 참조 문서를 만든다. 게시판이면 지금의 게시판 본문을 옮겨 담는다.
			seed := "# 소개\n\n"
			if info.Type == doc.TypeBoard && strings.TrimSpace(src) != "" {
				seed, body = src, ""
				if err := a.checkSectionWrites(actor, host, src, body); err != nil {
					return "", err
				}
			}
			title := "메인 페이지 소개"
			if host != HomeIntroHost {
				title = cur.Meta.Title + " 소개"
			}
			if err := a.CreateDoc(c, actor, intro, doc.TypeReference, seed, doc.Meta{Title: title}); err != nil {
				return "", err
			}
		}
		comment = "소개 문서: " + intro
	}
	meta := cur.Meta
	meta.Intro = intro
	_, err = a.Docs.Revise(host, actor, info.Rev, body, meta, comment)
	a.audit(audit.Entry{Actor: actor, Action: "intro.set", Target: host, Detail: intro, Result: result(err), Net: c.net()})
	return intro, err
}

// IntroAs 는 host 에 임베딩할 소개를 열람자 권한으로 그린다. 보일 것이 없으면 nil.
func (a *App) IntroAs(w Who, host string) *IntroView {
	info, ok := a.Docs.Get(host)
	if !ok {
		return nil
	}
	v := &IntroView{Host: host, CanSet: a.CanSetIntroAs(w, host)}
	id := info.Meta.Intro
	if id == "" {
		if !v.CanSet {
			return nil
		}
		v.Suggest = host + "/소개"
		if host == HomeIntroHost {
			v.Suggest = "메인 페이지 소개"
		}
		return v
	}
	id, _ = a.Docs.Resolve(id)
	v.ID = id
	ii, ok := a.Docs.Get(id)
	if !ok || ii.Trashed != nil || a.hiddenFrom(w, id) || !a.Permits(w, acl.Object{Doc: id}, acl.Read) {
		if !v.CanSet {
			return nil
		}
		v.Unavailable = true
		return v
	}
	src, _, err := a.Docs.Content(id, 0)
	if err != nil {
		return nil
	}
	res := &resolver{a: a, viewer: w.User, container: id, seen: map[string]bool{host: true}}
	v.HTML = markup.Render(src, res, 1).HTML
	v.CanEdit = a.Permits(w, acl.Object{Doc: id}, acl.Write)
	return v
}
