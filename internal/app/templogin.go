package app

import (
	"errors"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/doc"
)

// 임시 로그인(읽기 전용)
//
// 백업 비밀번호로 들어온 마이페이지 세션에서 시작한다. 키 파일이 없는 기기에서 문서를 잠깐 읽어야 할 때 쓴다.
// - 실제 권한이 더 커도 읽기(r)와 읽는 데 필요한 참조(x: 링크·끼워 넣기·목록 표시)만 남기고, 쓰기와 관리 작업은 모두 막는다.
// - 읽기 권한이 없는 객체는 평소처럼 보이지 않는다. 휴지통의 문서는 되살릴 권한이 있어도 보이지 않는다.
// - 수명은 auth.TempTimeout(1시간)이며 늘어나지 않는다. 시작하면 백업 비밀번호 세션은 끝난다.
// - 시작할 때마다 감사 로그와 본인 알림을 남긴다. Config.NoTempLogin 으로 끌 수 있다.

var (
	// ErrTempLoginOff 는 운영자가 임시 로그인을 꺼 둔 경우.
	ErrTempLoginOff = errors.New("app: temporary login disabled")
	// ErrReadOnly 는 읽기 전용 세션으로 쓰기를 시도한 경우.
	ErrReadOnly = errors.New("app: read-only session")
)

// readOnlyMask 는 읽기 전용 세션에 남기는 권한 비트.
const readOnlyMask = acl.Read | acl.Ref

// Who 는 요청 주체. ReadOnly 면 실효 권한을 readOnlyMask 안으로 줄인다.
type Who struct {
	User     string
	ReadOnly bool
}

// WhoOf 는 세션의 주체를 만든다.
func WhoOf(s auth.Session) Who {
	return Who{User: s.UserID, ReadOnly: s.Scope == auth.ScopeReadOnly}
}

// SessionMay 는 세션 범위가 이 종류의 요청을 허용하는지 판단한다(라우팅 관문).
// write 는 상태를 바꾸는 요청(또는 편집 화면처럼 쓰기를 위한 화면)인지 여부.
func SessionMay(s auth.Session, write bool) bool {
	switch s.Scope {
	case auth.ScopeFull:
		return true
	case auth.ScopeReadOnly:
		return !write
	}
	return false
}

// TempLoginEnabled 는 마이페이지에 임시 로그인 버튼을 보일지.
func (a *App) TempLoginEnabled() bool { return !a.Cfg.NoTempLogin }

// StartTempLogin 은 백업 비밀번호 세션을 끝내고 읽기 전용 임시 세션을 새 토큰으로 만든다(세션 고정 방지).
// WebAuthn 을 등록한 계정은 백업 비밀번호 로그인 때 이미 2차 인증을 거쳤다.
func (a *App) StartTempLogin(c Client, token string, s auth.Session) (string, error) {
	if a.Cfg.NoTempLogin {
		a.audit(audit.Entry{Actor: s.UserID, Action: "login.temp", Result: "disabled", Net: c.net()})
		return "", ErrTempLoginOff
	}
	if s.Scope != auth.ScopeEnrollment {
		return "", auth.ErrBadState
	}
	if info, ok := a.Accounts.Get(s.UserID); !ok || info.Status != auth.StatusActive {
		return "", auth.ErrBadState
	}
	a.Sessions.Delete(token)
	nt := a.Sessions.Create(s.UserID, "", auth.ScopeReadOnly)
	a.Sessions.Annotate(nt, s.Net, s.Agent)
	a.audit(audit.Entry{Actor: s.UserID, Action: "login.temp", Detail: "read-only", Result: "ok", Net: c.net()})
	a.notify(s.UserID, "login", "", "백업 비밀번호로 읽기 전용 임시 로그인을 시작했습니다("+c.Agent+"). 본인이 아니면 바로 비밀번호를 바꾸고 관리자에게 알리세요.")
	return nt, nil
}

// Permits 는 주체가 객체에 권한 p 를 가지는지. 읽기 전용이면 readOnlyMask 밖의 비트는 늘 거부한다.
func (a *App) Permits(w Who, obj acl.Object, p acl.Perm) bool {
	if w.ReadOnly && p&^readOnlyMask != 0 {
		return false
	}
	return a.can(w.User, obj, p)
}

// CanCreateAs 는 새 문서를 만들 수 있는지.
func (a *App) CanCreateAs(w Who) bool { return a.Permits(w, CreateObject, acl.Write) }

// hiddenFrom 은 읽기 전용 주체에게 휴지통 문서를 숨긴다.
func (a *App) hiddenFrom(w Who, id string) bool {
	if !w.ReadOnly {
		return false
	}
	info, ok := a.Docs.Get(id)
	return ok && info.Trashed != nil
}

// ViewDocAs 는 ViewDoc 에 주체의 세션 범위를 반영한다. 읽기 전용이면 쓰기 관련 표시를 모두 끈다.
func (a *App) ViewDocAs(c Client, w Who, id string, rev int, sub string) (*Page, error) {
	if a.hiddenFrom(w, id) {
		return nil, doc.ErrNotFound
	}
	p, err := a.ViewDoc(c, w.User, id, rev, sub)
	if err != nil || !w.ReadOnly {
		return p, err
	}
	p.CanEdit, p.CanPost, p.CanPurge, p.CanManage, p.CanPerms = false, false, false, false, false
	return p, nil
}

// TrashedAs 는 휴지통 목록. 되살릴 수 없는 읽기 전용 주체에게는 비어 있다.
func (a *App) TrashedAs(w Who) []doc.Info {
	if w.ReadOnly {
		return nil
	}
	return a.Trashed(w.User)
}

// HistoryAs, DiffAs, GetFileAs 는 읽기 경로에 같은 규칙을 적용한다.
func (a *App) HistoryAs(w Who, id string) ([]doc.Revision, error) {
	if a.hiddenFrom(w, id) {
		return nil, doc.ErrNotFound
	}
	return a.History(w.User, id)
}

func (a *App) DiffAs(c Client, w Who, id string, from, to int) (*DiffView, error) {
	if a.hiddenFrom(w, id) {
		return nil, doc.ErrNotFound
	}
	return a.Diff(c, w.User, id, from, to)
}

func (a *App) GetFileAs(c Client, w Who, id, name, tag string) ([]byte, doc.FileVersion, error) {
	if a.hiddenFrom(w, id) {
		return nil, doc.FileVersion{}, doc.ErrNotFound
	}
	return a.GetFile(c, w.User, id, name, tag)
}
