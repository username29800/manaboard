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
	Who     string `json:"who"`
	Obj     string `json:"obj"`
	Section string `json:"section,omitempty"`
	Perm    string `json:"perm"`
}

func (s *Server) apiGrants(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	all, err := s.a.Grants(rc.sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := parseGrantFilter(r.URL.Query()) // 관리 화면의 권한 목록 필터와 같은 조건(gq, gobj, gwho, gscope, gr, gw, gx)
	out := []apiGrant{}
	for _, g := range all {
		if f.match(g) {
			out = append(out, apiGrant{Who: principalString(g.Who), Obj: g.Obj.Doc, Section: g.Obj.Section, Perm: g.Perm.String()})
		}
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

type apiGrantReq struct {
	Who  string `json:"who"`  // user:아이디 | doc:문서 | user:* | doc:*
	Obj  string `json:"obj"`  // 문서ID 또는 문서ID#단락
	Perm string `json:"perm"` // r, w, x 의 조합. 빈 값이나 "-" 는 부여를 지운다
}

// parsePerm 은 "rwx", "r-x", "rx", "-", "" 같은 권한 문자열을 읽는다.
func parsePerm(s string) (acl.Perm, bool) {
	var p acl.Perm
	for _, c := range s {
		switch c {
		case 'r':
			p |= acl.Read
		case 'w':
			p |= acl.Write
		case 'x':
			p |= acl.Ref
		case '-':
		default:
			return 0, false
		}
	}
	return p, len(s) <= 3
}

func (s *Server) apiGrant(w http.ResponseWriter, r *http.Request, rc reqCtx) {
	var req apiGrantReq
	if !readJSON(r, &req) {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	who, ok1 := parsePrincipal(req.Who)
	obj, ok2 := parseObject(req.Obj)
	p, ok3 := parsePerm(strings.TrimSpace(req.Perm))
	if !ok1 || !ok2 || !ok3 {
		s.fail(w, r, app.ErrBadRequest)
		return
	}
	if err := s.a.Grant(rc.c, rc.sess.UserID, who, obj, p); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, apiGrant{Who: principalString(who), Obj: obj.Doc, Section: obj.Section, Perm: p.String()})
}
