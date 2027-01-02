package server

import (
	"net/http"
	"net/url"
	"strings"

	"manaboard/internal/acl"
	"manaboard/internal/app"
)

// 관리 화면(ACL 시스템 데이터)의 권한 처리: 문서 규칙(개별·일괄), 권한 상속, 권한 구조(사용자 특성·사용자 그룹·
// 문서 그룹·프리셋). 누가 무엇을 바꿀 수 있는지는 app 이 판단한다.

// formBits 는 폼의 권한 체크 칸(접두사 p: "" 허용 r·w·x, "d" 차단 dr·dw·dx)을 읽는다.
func formBits(r *http.Request, prefix string) acl.Perm {
	var p acl.Perm
	if r.FormValue(prefix+"r") == "1" {
		p |= acl.Read
	}
	if r.FormValue(prefix+"w") == "1" {
		p |= acl.Write
	}
	if r.FormValue(prefix+"x") == "1" {
		p |= acl.Ref
	}
	return p
}

// adminGrant 는 규칙을 건다. obj 칸에는 여러 대상을 줄마다(또는 쉼표로) 적을 수 있다: 문서, 문서#단락,
// 접두어*, dgroup:문서그룹. op=clear 면 그 규칙을 지운다. back 이 있으면 그 문서 화면으로 돌아간다.
func (s *Server) adminGrant(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	sub, ok := acl.ParseSubject(r.FormValue("who"))
	if !ok {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	objs, err := s.a.ExpandTargets(app.SplitLines(r.FormValue("obj")))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b := acl.Bits{Allow: formBits(r, ""), Deny: formBits(r, "d")}
	if r.FormValue("op") == "clear" {
		b = acl.Bits{}
	}
	if err := s.a.SetRules(rc.c, rc.sess.UserID, objs, sub, b); err != nil {
		s.fail(w, r, err)
		return
	}
	if back := r.FormValue("back"); back != "" && s.a.Docs.Exists(back) {
		redirect(w, r, app.DocHref(back)+"?action=perms", "done")
		return
	}
	redirect(w, r, "/w/system:acl#h-grants", "done")
}

func (s *Server) adminInherit(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	id := r.FormValue("doc")
	if err := s.a.SetInherit(rc.c, rc.sess.UserID, id, r.FormValue("on") == "1"); err != nil {
		s.fail(w, r, err)
		return
	}
	if r.FormValue("back") != "" {
		redirect(w, r, app.DocHref(id)+"?action=perms", "done")
		return
	}
	redirect(w, r, "/w/system:acl#h-grants", "done")
}

// adminStructure 는 권한 구조를 바꾼다. kind = user | ugroup | dgroup | preset, op = put | delete.
func (s *Server) adminStructure(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	actor, id := rc.sess.UserID, strings.TrimSpace(r.FormValue("id"))
	list := func(k string) []string { return app.SplitList(r.FormValue(k)) }
	title := strings.TrimSpace(r.FormValue("title"))
	del := r.FormValue("op") == "delete"
	var err error
	switch r.FormValue("kind") {
	case "user":
		err = s.a.SetUserAttrs(rc.c, actor, id, acl.UserAttrs{DocManager: r.FormValue("docmanager") == "1",
			UserGroups: list("ugroups"), Presets: list("presets")})
	case "members":
		// 사용자 그룹 멤버 메뉴: 고른 사용자(u 여러 개)를 그룹에 넣거나 뺀다.
		add := r.FormValue("op") == "add"
		if err := s.a.SetGroupMembers(rc.c, actor, id, r.Form["u"], add); err != nil {
			s.fail(w, r, err)
			return
		}
		mode := "manage"
		if add {
			mode = "add"
		}
		redirect(w, r, "/w/system:acl?gm="+url.QueryEscape(id)+"&gmode="+mode+"#h-members", "done")
		return
	case "dmembers":
		// 문서 그룹 문서 메뉴: 고른 문서·단락(d 여러 개: "문서" 또는 "문서#단락")을 그룹에 넣거나 뺀다.
		add := r.FormValue("op") == "add"
		if err := s.a.SetDocGroupMembers(rc.c, actor, id, r.Form["d"], add); err != nil {
			s.fail(w, r, err)
			return
		}
		mode := "manage"
		if add {
			mode = "add"
		}
		redirect(w, r, "/w/system:acl?dm="+url.QueryEscape(id)+"&dmode="+mode+"#h-dmembers", "done")
		return
	case "ugroup":
		if del {
			err = s.a.DeleteUserGroup(rc.c, actor, id)
		} else {
			err = s.a.PutUserGroup(rc.c, actor, acl.UserGroup{ID: id, Title: title, Includes: list("includes")})
		}
	case "dgroup":
		if del {
			err = s.a.DeleteDocGroup(rc.c, actor, id)
		} else {
			err = s.a.PutDocGroup(rc.c, actor, acl.DocGroup{ID: id, Title: title, Docs: app.SplitLines(r.FormValue("docs")), Includes: list("includes")})
		}
	case "preset":
		if del {
			err = s.a.DeletePreset(rc.c, actor, id)
		} else {
			err = s.a.PutPreset(rc.c, actor, acl.Preset{ID: id, Title: title, PermGroup: r.FormValue("permgroup") == "1",
				UserGroups: list("ugroups"), Docs: app.SplitLines(r.FormValue("docs")), DocGroups: list("dgroups"), Allow: formBits(r, ""), Deny: formBits(r, "d")})
		}
	default:
		err = app.ErrBadRequest
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	redirect(w, r, "/w/system:acl#h-structure", "done")
}
