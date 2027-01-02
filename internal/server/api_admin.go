package server

import (
	"net/http"
	"strings"
	"time"

	"manaboard/internal/acl"
	"manaboard/internal/app"
)

// 관리 JSON API(/api/v1/admin/...). 관리 화면(ACL 시스템 데이터)의 가입 승인·초대·권한 부여를 명령행(manacli,
// 설치 마법사 manasetup)에서 하기 위한 것이다. 권한 판단은 관리 화면과 같은 app 함수가 한다(각 단락 권한).
// 모두 Full 세션만 된다.

func (s *Server) routeAdminAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/admin/pending", s.full(s.apiPending))
	mux.HandleFunc("POST /api/v1/admin/account", s.full(s.apiAccount))
	mux.HandleFunc("POST /api/v1/admin/invite", s.full(s.apiInvite))
	mux.HandleFunc("GET /api/v1/admin/grants", s.full(s.apiGrants))
	mux.HandleFunc("POST /api/v1/admin/grant", s.full(s.apiGrant))
}

type apiAccountInfo struct {
	ID      string    `json:"id"`
	Status  string    `json:"status"`
	Created time.Time `json:"created"`
}

func (s *Server) apiPending(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	list, err := s.a.PendingAccounts(rc.sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []apiAccountInfo{}
	for _, a := range list {
		out = append(out, apiAccountInfo{ID: a.ID, Status: a.Status.String(), Created: a.Created})
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

type apiAccountReq struct {
	Op string `json:"op"` // approve | reject | suspend | reinstate
	ID string `json:"id"`
}

func (s *Server) apiAccount(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req apiAccountReq
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	switch req.Op {
	case "approve", "reject", "suspend", "reinstate":
	default:
		// 삭제(인증 정보 파기)는 되돌릴 수 없으므로 화면에서 확인을 거쳐서만 한다.
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	if err := s.a.AdminAccount(rc.c, rc.sess.UserID, req.Op, strings.TrimSpace(req.ID)); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]string{"id": req.ID, "op": req.Op})
}

func (s *Server) apiInvite(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	code, err := s.a.IssueInvite(rc.c, rc.sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]string{"code": code})
}

type apiGrant struct {
	Obj     string `json:"obj"`
	Section string `json:"section,omitempty"`
	Subject string `json:"subject"`
	Allow   string `json:"allow"`
	Deny    string `json:"deny,omitempty"`
	Source  string `json:"source,omitempty"` // "" 직접 설정 | preset(렌더링) | all(모든 문서 프리셋)
}

func toAPIGrant(e acl.RuleEntry) apiGrant {
	g := apiGrant{Obj: e.Obj.Doc, Section: e.Obj.Section, Subject: e.Subject.String(), Allow: e.Bits.Allow.String(), Source: e.Source}
	if e.Bits.Deny != 0 {
		g.Deny = e.Bits.Deny.String()
	}
	return g
}

func (s *Server) apiGrants(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	all, err := s.a.RuleList(rc.sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := parseGrantFilter(r.URL.Query()) // 관리 화면의 권한 목록 필터와 같은 조건(gq, gobj, gwho, gscope, gsrc, gr, gw, gx, gd)
	out := []apiGrant{}
	for _, g := range all {
		if f.match(g) {
			out = append(out, toAPIGrant(g))
		}
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

type apiGrantReq struct {
	Who  string `json:"who"`  // user:아이디 | ugroup:그룹 | pgroup:권한그룹 | docmanagers (예전 user:* = ugroup:all)
	Obj  string `json:"obj"`  // 문서ID, 문서ID#단락, 접두어*, dgroup:문서그룹 (줄바꿈으로 여럿), 가상 문서 system:virtual#단락
	Perm string `json:"perm"` // 허용 비트(r, w, x 조합). 허용·차단이 모두 비면 규칙을 지운다
	Deny string `json:"deny"` // 차단 비트
}

func (s *Server) apiGrant(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req apiGrantReq
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	sub, ok1 := acl.ParseSubject(req.Who)
	allow, ok2 := acl.ParsePerm(strings.TrimSpace(req.Perm))
	deny, ok3 := acl.ParsePerm(strings.TrimSpace(req.Deny))
	if !ok1 || !ok2 || !ok3 {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	objs, err := s.a.ExpandTargets(app.SplitLines(req.Obj))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b := acl.Bits{Allow: allow, Deny: deny}
	if err := s.a.SetRules(rc.c, rc.sess.UserID, objs, sub, b); err != nil {
		s.fail(w, r, err)
		return
	}
	out := []apiGrant{}
	for _, o := range objs {
		out = append(out, toAPIGrant(acl.RuleEntry{Obj: o, Subject: sub, Bits: b}))
	}
	writeJSON(w, 200, map[string]any{"items": out})
}
