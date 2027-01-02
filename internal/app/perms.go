package app

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"manaboard/internal/acl"
	"manaboard/internal/audit"
	"manaboard/internal/auth"
	"manaboard/internal/doc"
	"manaboard/internal/markup"
)

// 문서 중심 권한 관리(누가 무엇을 바꿀 수 있는지).
//
//   - 새 문서에는 만든 사람(user:ID)과 문서 관리자(docmanagers)에게만 rwx 를 붙인다.
//   - 만든 사람은 자기가 속한 권한 그룹 전체에게 문서 전체의 허용 비트(r·w·x 중 고름)를 주거나 거둘 수 있다.
//     개별 사용자, 사용자 그룹, 단락, 차단 비트는 관리자(권한 단락 W)를 통한다.
//   - 관리자(-admin)와 관리 화면 권한 단락(grants)에 W 가 있는 사용자는 어느 문서·가상 문서 단락의 규칙이든
//     설정할 수 있다. 단, 자기가 그 객체에 대해 가진 비트만 바꿀 수 있다(더 큰 권한을 줄 수 없다).
//   - 권한 구조(사용자 특성, 사용자 그룹, 문서 그룹, 프리셋·권한 그룹)는 가상 문서의 해당 단락 W 가 있어야 바꾼다.
//     그 변경이 누군가에게 권한을 주게 되면, 그 범위의 모든 문서에 대해 바꾸는 사람도 그 비트를 가져야 한다.
//     "모든 문서" 범위와 문서 관리자 특성은 관리자만 준다.

// CreateObject 는 "문서를 만들 수 있는 권한"의 객체(가상 문서 create 단락). W 가 있으면 만들 수 있다.
var CreateObject = acl.Virtual(acl.SecCreate)

// BoardCreateObject 는 "게시판을 만들 수 있는 권한"의 객체(가상 문서 create-board 단락). 사용자 한 사람씩 W 를 준다.
var BoardCreateObject = acl.Virtual(acl.SecCreateBoard)

var (
	// ErrBoardGrant 는 게시판 생성 권한을 사용자 한 사람이 아닌 주체에게 주려 할 때.
	ErrBoardGrant = errors.New("app: board creation can only be granted to individual users (user:ID)")
	// ErrOwnerRule 은 만든 사람이 권한 그룹 전체가 아닌 곳에 규칙을 걸려 할 때.
	ErrOwnerRule = errors.New("app: creators may only grant their own permission groups access to the whole page; ask an administrator for anything else")
	// ErrScope 는 권한 구조 변경이 바꾸는 사람이 가지지 않은 권한을 남에게 주게 될 때.
	ErrScope = errors.New("app: this change would grant permissions you do not hold")
	// ErrNotGroupDoc 은 그룹형 문서가 아닌 문서에 상속을 켜려 할 때.
	ErrNotGroupDoc = errors.New("app: only categories and boards can pass their permissions on")
	// ErrUnknownGroup 은 없는 사용자 그룹·문서 그룹·프리셋을 가리킬 때.
	ErrUnknownGroup = errors.New("app: no such group or preset")
)

// newDocRules 는 새 문서의 기본 규칙: 만든 사람과 문서 관리자에게 rwx.
func (a *App) newDocRules(actor, id string) error {
	return errors.Join(
		a.Policy.SetRule("system:owner", acl.Object{Doc: id}, acl.UserSubject(actor), acl.Bits{Allow: acl.All}),
		a.Policy.SetRule("system:owner", acl.Object{Doc: id}, acl.DocManagers, acl.Bits{Allow: acl.All}))
}

// parentsOf 는 문서가 속한 그룹형 문서(주 분류·게시판). 권한 상속에 쓴다.
func (a *App) parentsOf(id string) []string {
	info, ok := a.Docs.Get(id)
	if !ok {
		return nil
	}
	var out []string
	if m := info.Meta.MainCategory; m != "" {
		out = append(out, m)
	}
	for _, c := range info.Meta.Categories {
		if c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// isOwner 는 문서를 만든 사람인지.
func (a *App) isOwner(user, id string) bool {
	info, ok := a.Docs.Get(id)
	return ok && user != "" && info.Creator == user
}

// canEditRules 는 관리자 경로(권한 단락 W)로 규칙을 바꿀 수 있는지.
func (a *App) canEditRules(actor string) bool {
	return a.Policy.IsAdmin(actor) || a.can(actor, Sec(SecGrants), acl.Write)
}

// SetRule 은 문서(또는 가상 문서 단락)·주체의 규칙을 설정한다. 허용·차단이 모두 비면 규칙을 지운다.
func (a *App) SetRule(c Client, actor string, obj acl.Object, s acl.Subject, b acl.Bits) error {
	err := a.setRule(actor, obj, s, b)
	a.audit(audit.Entry{Actor: actor, Action: "acl.rule", Target: obj.String() + " " + s.String(), Detail: b.String(), Result: result(err), Net: c.net()})
	return err
}

func (a *App) setRule(actor string, obj acl.Object, s acl.Subject, b acl.Bits) error {
	if err := a.checkRule(actor, obj, s, b); err != nil {
		return err
	}
	return a.Policy.SetRule(actor, obj, s, b)
}

// SetRules 는 여러 객체에 같은 규칙을 한꺼번에 건다(관리 화면 일괄 설정). 하나라도 허용되지 않으면 아무것도 바꾸지 않는다.
func (a *App) SetRules(c Client, actor string, objs []acl.Object, s acl.Subject, b acl.Bits) error {
	if len(objs) == 0 {
		return ErrBadRequest
	}
	for _, o := range objs {
		if err := a.checkRule(actor, o, s, b); err != nil {
			a.audit(audit.Entry{Actor: actor, Action: "acl.rule", Target: o.String() + " " + s.String(), Detail: b.String(), Result: result(err), Net: c.net()})
			return fmt.Errorf("%s: %w", o, err)
		}
	}
	for _, o := range objs {
		if err := a.SetRule(c, actor, o, s, b); err != nil {
			return fmt.Errorf("%s: %w", o, err)
		}
	}
	return nil
}

// ExpandTargets 는 일괄 설정 대상 목록을 객체로 바꾼다: "문서", "문서#단락", "접두어*"(그 이름으로 시작하는 문서),
// "dgroup:그룹"(문서 그룹에 든 문서·단락). 예전 객체 이름(system:create 등)은 가상 문서 단락으로 바뀐다.
func (a *App) ExpandTargets(items []string) ([]acl.Object, error) {
	var out []acl.Object
	seen := map[acl.Object]bool{}
	add := func(o acl.Object) {
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	for _, it := range items {
		switch {
		case strings.HasPrefix(it, "dgroup:"):
			docs, all := a.Policy.DocGroupDocs(strings.TrimPrefix(it, "dgroup:"))
			if all {
				return nil, fmt.Errorf("%s: %w", it, ErrBadRequest) // 모든 문서에는 프리셋을 쓴다
			}
			if _, ok := a.Policy.GetDocGroup(strings.TrimPrefix(it, "dgroup:")); !ok {
				return nil, fmt.Errorf("%s: %w", it, ErrUnknownGroup)
			}
			for _, d := range docs {
				if o, ok := acl.ParseObject(d); ok {
					add(o)
				}
			}
		case strings.HasSuffix(it, "*") && !strings.Contains(it, "#") && !strings.HasPrefix(it, "system:") && !strings.HasPrefix(it, "user:"):
			prefix, n := strings.TrimSuffix(it, "*"), 0
			if prefix == "" {
				return nil, fmt.Errorf("%s: %w", it, ErrBadRequest)
			}
			for _, d := range a.Docs.List() {
				if strings.HasPrefix(d.ID, prefix) {
					add(acl.Object{Doc: d.ID})
					n++
				}
			}
			if n == 0 {
				return nil, fmt.Errorf("%s: %w", it, doc.ErrNotFound)
			}
		default:
			o, ok := acl.ParseObject(it)
			if !ok {
				return nil, fmt.Errorf("%s: %w", it, ErrBadRequest)
			}
			add(o)
		}
	}
	return out, nil
}

// checkRule 은 actor 가 규칙을 그렇게 바꿀 수 있는지 본다.
func (a *App) checkRule(actor string, obj acl.Object, s acl.Subject, b acl.Bits) error {
	if obj == BoardCreateObject && s.Kind != acl.SubUser && !(b == acl.Bits{}) {
		return ErrBoardGrant // 게시판 생성 권한은 사용자에게 하나씩만 준다
	}
	if obj.Doc != acl.VirtualDoc && obj.Doc != acl.SystemACLDoc && !a.Docs.Exists(obj.Doc) {
		return doc.ErrNotFound
	}
	old := a.Policy.Rule(obj, s)
	switch {
	case a.Policy.IsAdmin(actor):
	case a.canEditRules(actor):
		// 자기가 가진 비트만 바꾼다(허용·차단 모두).
		mine := a.Policy.Effective(actor, obj)
		if (old.Allow^b.Allow)&^mine != 0 || (old.Deny^b.Deny)&^mine != 0 {
			return ErrDenied
		}
	case a.isOwner(actor, obj.Doc):
		// 만든 사람: 자기가 속한 권한 그룹 전체에게 문서 전체의 허용 비트만.
		if obj.Section != "" || s.Kind != acl.SubPermGroup || b.Deny != 0 || old.Deny != 0 || !a.Policy.Matches(actor, s) {
			return ErrOwnerRule
		}
		if (old.Allow^b.Allow)&^a.Policy.Effective(actor, obj) != 0 {
			return ErrDenied
		}
	default:
		return ErrDenied
	}
	return nil
}

// SetInherit 은 그룹형 문서(주 분류·게시판)의 권한 상속을 켜고 끈다. 소속 문서가 이 문서의 문서 전체 규칙을
// 물려받는다. 관리자 경로만(소속 문서는 다른 사람이 만든 것일 수 있으므로).
func (a *App) SetInherit(c Client, actor, id string, on bool) error {
	err := func() error {
		info, ok := a.Docs.Get(id)
		if !ok {
			return doc.ErrNotFound
		}
		if !info.Type.Groups() {
			return ErrNotGroupDoc
		}
		if !a.canEditRules(actor) || !a.can(actor, acl.Object{Doc: id}, acl.Write) {
			return ErrDenied
		}
		return a.Policy.SetInherit(actor, id, on)
	}()
	detail := "off"
	if on {
		detail = "on"
	}
	a.audit(audit.Entry{Actor: actor, Action: "acl.inherit", Target: id, Detail: detail, Result: result(err), Net: c.net()})
	return err
}

// --- 권한 구조 ---

// coverScope 는 actor 가 범위(문서·단락 목록, 모든 문서 여부)의 모든 곳에서 bits 를 가지는지.
func (a *App) coverScope(actor string, items []string, all bool, bits acl.Perm) error {
	if bits == 0 || a.Policy.IsAdmin(actor) {
		return nil
	}
	if all {
		return ErrScope // 모든 문서 범위는 관리자만
	}
	for _, it := range items {
		o, ok := acl.ParseObject(it)
		if !ok || !a.Policy.Effective(actor, o).Has(bits) {
			return ErrScope
		}
	}
	return nil
}

// coverPreset 은 프리셋(또는 권한 그룹)이 주는 권한을 actor 도 그 범위 전체에서 가지는지.
func (a *App) coverPreset(actor string, pr acl.Preset) error {
	items := append([]string(nil), pr.Docs...)
	all := false
	for _, g := range pr.DocGroups {
		docs, isAll := a.Policy.DocGroupDocs(g)
		items = append(items, docs...)
		all = all || isAll
	}
	return a.coverScope(actor, items, all, pr.Allow|pr.Deny)
}

func (a *App) coverPresets(actor string, ids []string) error {
	for _, id := range ids {
		if pr, ok := a.Policy.GetPreset(id); ok {
			if err := a.coverPreset(actor, pr); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *App) canKind(actor, kind, id string) bool {
	return a.can(actor, acl.KindObject(kind, id), acl.Write)
}

func added(old, nw []string) []string {
	var out []string
	for _, x := range nw {
		if !slices.Contains(old, x) {
			out = append(out, x)
		}
	}
	return out
}

func (a *App) auditStructure(c Client, actor, action, target string, err error) {
	a.audit(audit.Entry{Actor: actor, Action: action, Target: target, Result: result(err), Net: c.net()})
}

// SetUserAttrs 는 사용자 특성(문서 관리자, 사용자 그룹, 프리셋)을 바꾼다. 사용자 객체 W 가 필요하다.
// 문서 관리자 특성은 관리자만 준다. 새로 넣는 그룹·프리셋이 주는 권한은 바꾸는 사람도 가져야 한다.
func (a *App) SetUserAttrs(c Client, actor, user string, attrs acl.UserAttrs) error {
	err := a.checkUserAttrs(actor, user, attrs)
	if err == nil {
		err = a.Policy.SetUser(actor, user, attrs)
	}
	a.auditStructure(c, actor, "acl.user", user, err)
	return err
}

// checkUserAttrs 는 actor 가 user 의 특성을 attrs 로 바꿀 수 있는지 본다.
func (a *App) checkUserAttrs(actor, user string, attrs acl.UserAttrs) error {
	{
		if !a.Accounts.Exists(user) {
			return auth.ErrNotFound
		}
		if !a.can(actor, UserObject(user), acl.Write) {
			return ErrDenied
		}
		old := a.Policy.User(user)
		if attrs.DocManager != old.DocManager && !a.Policy.IsAdmin(actor) {
			return ErrScope
		}
		for _, g := range attrs.UserGroups {
			if _, ok := a.Policy.GetUserGroup(g); !ok {
				return ErrUnknownGroup
			}
		}
		for _, id := range attrs.Presets {
			pr, ok := a.Policy.GetPreset(id)
			if !ok {
				return ErrUnknownGroup
			}
			if pr.PermGroup {
				return ErrBadRequest // 권한 그룹은 개별 사용자를 받지 않는다
			}
		}
		if err := a.coverPresets(actor, a.Policy.PresetsFor(added(old.UserGroups, attrs.UserGroups))); err != nil {
			return err
		}
		if err := a.coverPresets(actor, added(old.Presets, attrs.Presets)); err != nil {
			return err
		}
		return nil
	}
}

// MaxGroupBatch 는 사용자 그룹 멤버를 한 번에 바꿀 수 있는 사용자 수.
const MaxGroupBatch = 500

// SetGroupMembers 는 사용자들을 사용자 그룹에 한꺼번에 넣거나(add) 뺀다. 각 사용자의 특성(직접 소속)을 바꾸므로
// 사용자마다 SetUserAttrs 와 같은 검사를 거친다. 하나라도 허용되지 않으면 아무것도 바꾸지 않는다.
// 기본 그룹 all 은 모든 사용자이므로 멤버를 바꿀 수 없다.
func (a *App) SetGroupMembers(c Client, actor, group string, users []string, add bool) error {
	op := "remove"
	if add {
		op = "add"
	}
	err := func() error {
		if group == acl.AllUsers || len(users) == 0 || len(users) > MaxGroupBatch {
			return ErrBadRequest
		}
		if _, ok := a.Policy.GetUserGroup(group); !ok {
			return ErrUnknownGroup
		}
		next := make(map[string]acl.UserAttrs, len(users))
		for _, u := range users {
			at := a.Policy.User(u)
			if add {
				if !slices.Contains(at.UserGroups, group) {
					at.UserGroups = append(at.UserGroups, group)
				}
			} else {
				at.UserGroups = slices.DeleteFunc(at.UserGroups, func(g string) bool { return g == group })
			}
			if err := a.checkUserAttrs(actor, u, at); err != nil {
				return fmt.Errorf("%s: %w", u, err)
			}
			next[u] = at
		}
		for _, u := range users {
			err := a.Policy.SetUser(actor, u, next[u])
			a.auditStructure(c, actor, "acl.user", u, err)
			if err != nil {
				return fmt.Errorf("%s: %w", u, err)
			}
		}
		return nil
	}()
	a.audit(audit.Entry{Actor: actor, Action: "acl.ugroup.members", Target: group, Detail: fmt.Sprintf("%s %d", op, len(users)), Result: result(err), Net: c.net()})
	return err
}

// GroupMembers 는 관리 화면의 사용자 그룹 멤버 목록(체크박스 메뉴).
type GroupMembers struct {
	Group string
	Title string
	Mode  string   // "add": 직접 소속이 아닌 사용자 | "manage": 직접 소속인 사용자
	Users []string // 보여 줄 사용자(최대 max 명)
	More  int      // 잘린 수
	Via   int      // 포함한 다른 그룹을 통해서만 속한 사용자 수(manage: 여기서는 뺄 수 없다)
	Q     string   // 사용자 ID 검색어
}

// GroupMembersAs 는 사용자 그룹 멤버 메뉴의 목록을 만든다(관리 화면 structure 단락 R). 승인 대기 중인
// 신청자는 넣지 않는다. max 개까지만 돌려준다.
func (a *App) GroupMembersAs(actor, group, mode, q string, max int) (GroupMembers, error) {
	if !a.can(actor, Sec(SecStructure), acl.Read) {
		return GroupMembers{}, ErrDenied
	}
	if group == acl.AllUsers {
		return GroupMembers{}, ErrBadRequest
	}
	g, ok := a.Policy.GetUserGroup(group)
	if !ok {
		return GroupMembers{}, ErrUnknownGroup
	}
	if mode != "manage" {
		mode = "add"
	}
	v := GroupMembers{Group: group, Title: g.Title, Mode: mode, Q: q}
	sub := acl.Subject{Kind: acl.SubUserGroup, ID: group}
	for _, u := range a.Accounts.List(0) {
		if u.Status == auth.StatusPending {
			continue
		}
		direct := slices.Contains(a.Policy.User(u.ID).UserGroups, group)
		if mode == "manage" && !direct && a.Policy.Matches(u.ID, sub) {
			v.Via++
		}
		if direct != (mode == "manage") || (q != "" && !strings.Contains(strings.ToLower(u.ID), strings.ToLower(q))) {
			continue
		}
		if len(v.Users) < max {
			v.Users = append(v.Users, u.ID)
		} else {
			v.More++
		}
	}
	return v, nil
}

// PutUserGroup 은 사용자 그룹을 만들거나 바꾼다(가상 문서 ugroup:ID 단락 W).
func (a *App) PutUserGroup(c Client, actor string, g acl.UserGroup) error {
	err := func() error {
		if !a.canKind(actor, acl.KindUserGroup, g.ID) {
			return ErrDenied
		}
		for _, inc := range g.Includes {
			if _, ok := a.Policy.GetUserGroup(inc); !ok {
				return ErrUnknownGroup
			}
		}
		old, _ := a.Policy.GetUserGroup(g.ID)
		if len(added(old.Includes, g.Includes)) > 0 {
			// 포함 그룹이 늘면 이 그룹을 대상으로 한 프리셋이 더 많은 사람에게 적용된다.
			if err := a.coverPresets(actor, a.Policy.PresetsFor([]string{g.ID})); err != nil {
				return err
			}
		}
		return a.Policy.PutUserGroup(actor, g)
	}()
	a.auditStructure(c, actor, "acl.ugroup", g.ID, err)
	return err
}

// DeleteUserGroup 은 사용자 그룹을 지운다.
func (a *App) DeleteUserGroup(c Client, actor, id string) error {
	err := func() error {
		if !a.canKind(actor, acl.KindUserGroup, id) {
			return ErrDenied
		}
		return a.Policy.DeleteUserGroup(actor, id)
	}()
	a.auditStructure(c, actor, "acl.ugroup.delete", id, err)
	return err
}

// PutDocGroup 은 문서 그룹을 만들거나 바꾼다(가상 문서 dgroup:ID 단락 W). 늘어난 문서에 이 그룹을 범위로 쓰는
// 프리셋의 권한이 걸리므로, 바꾸는 사람도 그 문서들에서 그 비트를 가져야 한다.
func (a *App) PutDocGroup(c Client, actor string, g acl.DocGroup) error {
	err := func() error {
		if !a.canKind(actor, acl.KindDocGroup, g.ID) {
			return ErrDenied
		}
		for _, inc := range g.Includes {
			if _, ok := a.Policy.GetDocGroup(inc); !ok {
				return ErrUnknownGroup
			}
		}
		oldDocs, _ := a.Policy.DocGroupDocs(g.ID)
		newDocs := append([]string(nil), g.Docs...)
		all := false
		for _, inc := range g.Includes {
			d, isAll := a.Policy.DocGroupDocs(inc)
			newDocs = append(newDocs, d...)
			all = all || isAll
		}
		grow := added(oldDocs, newDocs)
		for _, id := range a.Policy.PresetsUsingDocGroup(g.ID) {
			pr, _ := a.Policy.GetPreset(id)
			if err := a.coverScope(actor, grow, all, pr.Allow|pr.Deny); err != nil {
				return err
			}
		}
		return a.Policy.PutDocGroup(actor, g)
	}()
	a.auditStructure(c, actor, "acl.dgroup", g.ID, err)
	return err
}

// DeleteDocGroup 은 문서 그룹을 지운다.
func (a *App) DeleteDocGroup(c Client, actor, id string) error {
	err := func() error {
		if !a.canKind(actor, acl.KindDocGroup, id) {
			return ErrDenied
		}
		return a.Policy.DeleteDocGroup(actor, id)
	}()
	a.auditStructure(c, actor, "acl.dgroup.delete", id, err)
	return err
}

// PutPreset 은 권한 프리셋·권한 그룹을 만들거나 바꾼다(가상 문서 preset:ID 단락 W). 바꾸는 사람은 프리셋의
// 범위 전체에서 허용·차단 비트를 가져야 한다.
func (a *App) PutPreset(c Client, actor string, pr acl.Preset) error {
	err := func() error {
		if !a.canKind(actor, acl.KindPreset, pr.ID) {
			return ErrDenied
		}
		for _, g := range pr.UserGroups {
			if _, ok := a.Policy.GetUserGroup(g); !ok {
				return ErrUnknownGroup
			}
		}
		for _, g := range pr.DocGroups {
			if _, ok := a.Policy.GetDocGroup(g); !ok {
				return ErrUnknownGroup
			}
		}
		return errors.Join(a.coverPreset(actor, pr), a.Policy.PutPreset(actor, pr))
	}()
	a.auditStructure(c, actor, "acl.preset", pr.ID, err)
	return err
}

// DeletePreset 은 프리셋·권한 그룹을 지운다.
func (a *App) DeletePreset(c Client, actor, id string) error {
	err := func() error {
		if !a.canKind(actor, acl.KindPreset, id) {
			return ErrDenied
		}
		return a.Policy.DeletePreset(actor, id)
	}()
	a.auditStructure(c, actor, "acl.preset.delete", id, err)
	return err
}

// --- 화면용 조회 ---

// RuleList 는 모든 문서·가상 문서의 규칙(관리 화면 권한 단락 R).
func (a *App) RuleList(actor string) ([]acl.RuleEntry, error) {
	if !a.can(actor, Sec(SecGrants), acl.Read) {
		return nil, ErrDenied
	}
	return a.Policy.AllRules(), nil
}

// Structure 는 권한 구조 화면.
type Structure struct {
	Users      map[string]acl.UserAttrs
	UserGroups []acl.UserGroup
	DocGroups  []acl.DocGroup
	Presets    []acl.Preset
	Inheriting []string
	Members    map[string]int // 사용자 그룹 → 직접 소속 사용자 수
}

// StructureAs 는 권한 구조(관리 화면 structure 단락 R).
func (a *App) StructureAs(actor string) (Structure, error) {
	if !a.can(actor, Sec(SecStructure), acl.Read) {
		return Structure{}, ErrDenied
	}
	st := Structure{Users: a.Policy.Users(), UserGroups: a.Policy.UserGroups(), DocGroups: a.Policy.DocGroups(),
		Presets: a.Policy.Presets(), Inheriting: a.Policy.InheritingDocs(), Members: map[string]int{}}
	for _, at := range st.Users {
		for _, g := range at.UserGroups {
			st.Members[g]++
		}
	}
	return st, nil
}

// DocPerms 는 문서 화면의 "권한" 칸.
type DocPerms struct {
	Rules      []acl.RuleEntry
	Inherit    bool
	GroupDoc   bool          // 그룹형 문서(상속 설정 가능)
	Owner      bool          // 만든 사람
	Admin      bool          // 관리자 경로로 모든 규칙을 바꿀 수 있음
	MyGroups   []acl.Subject // 만든 사람이 규칙을 걸 수 있는 자기 권한 그룹
	Mine       acl.Perm      // 열람자의 실효 권한
	Subjects   []acl.Subject // 열람자가 해당하는 주체
	GroupTitle map[string]string
}

// DocPermsAs 는 문서의 권한 설정을 본다: 그 문서를 읽을 수 있고, 만든 사람이거나 관리자 경로일 때만.
func (a *App) DocPermsAs(w Who, id string) (DocPerms, error) {
	info, ok := a.Docs.Get(id)
	if !ok {
		return DocPerms{}, doc.ErrNotFound
	}
	owner, admin := a.isOwner(w.User, id), a.canEditRules(w.User)
	if !a.Permits(w, acl.Object{Doc: id}, acl.Read) || !(owner || admin) {
		return DocPerms{}, ErrDenied
	}
	rules, inherit := a.Policy.DocRules(id)
	v := DocPerms{Rules: rules, Inherit: inherit, GroupDoc: info.Type.Groups(), Owner: owner, Admin: admin && !w.ReadOnly,
		Mine: a.Policy.Effective(w.User, acl.Object{Doc: id}), GroupTitle: map[string]string{}}
	if w.ReadOnly {
		v.Owner = false
	}
	for _, s := range a.Policy.UserSubjects(w.User) {
		v.Subjects = append(v.Subjects, s)
		if s.Kind == acl.SubPermGroup {
			v.MyGroups = append(v.MyGroups, s)
		}
	}
	for _, pr := range a.Policy.Presets() {
		if pr.Title != "" {
			v.GroupTitle[pr.ID] = pr.Title
		}
	}
	return v, nil
}

// SubjectLabel 은 화면에 보일 주체 이름.
func SubjectLabel(s acl.Subject) string {
	switch s.Kind {
	case acl.SubUserGroup:
		if s.ID == acl.AllUsers {
			return "모든 사용자"
		}
	case acl.SubDocManagers:
		return "문서 관리자"
	}
	return s.String()
}

// SplitList 는 쉼표·공백·줄바꿈으로 나눈 ID 목록(그룹·프리셋 ID 입력용).
func SplitList(s string) []string {
	return split(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' })
}

// SplitLines 는 줄마다 하나씩 적은 목록(문서 ID 에는 공백·쉼표가 들어갈 수 있다).
func SplitLines(s string) []string {
	var out []string
	for _, f := range strings.Split(s, "\n") {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func split(s string, sep func(rune) bool) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, sep) {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// --- 문서 그룹 문서 메뉴 ---

// DocSection 은 문서 그룹 메뉴에 보일 단락 하나.
type DocSection struct {
	ID    string
	Title string
	Level int
}

// DocEntry 는 문서 그룹 메뉴의 문서 항목. 펼치면 Sections 를 고를 수 있다.
type DocEntry struct {
	Doc      string
	Title    string
	Whole    bool // manage: 문서 전체가 그룹에 직접 들어 있다(문서 체크박스를 보인다)
	Sections []DocSection
}

// DocGroupMembers 는 관리 화면의 문서 그룹 문서 메뉴(체크박스 목록).
type DocGroupMembers struct {
	Group   string
	Title   string
	Mode    string // "add": 그룹에 없는 문서·단락 | "manage": 그룹에 직접 든 문서·단락
	Entries []DocEntry
	More    int // 잘린 문서 수
	Via     int // 포함한 다른 문서 그룹을 통해서만 든 항목 수(manage: 여기서는 뺄 수 없다)
	Q       string
}

// docSections 는 문서의 단락 중 actor 가 읽을 수 있는 것(제목 순서대로).
func (a *App) docSections(actor, id string) []DocSection {
	if !a.can(actor, acl.Object{Doc: id}, acl.Read) {
		return nil
	}
	src, _, err := a.Docs.Content(id, 0)
	if err != nil {
		return nil
	}
	var out []DocSection
	for _, h := range markup.Parse(src, markup.DefaultLimits).Headings {
		if h.ID != "" && a.can(actor, acl.Object{Doc: id, Section: h.ID}, acl.Read) {
			out = append(out, DocSection{ID: h.ID, Title: strings.TrimSpace(h.Text), Level: h.Level})
		}
	}
	return out
}

// DocGroupMembersAs 는 문서 그룹 문서 메뉴의 목록을 만든다(관리 화면 structure 단락 R). 문서는 actor 가 읽을 수
// 있는 것만, 단락은 actor 가 읽을 수 있는 단락만 보인다(제목이 곧 내용의 일부이므로). 휴지통 문서는 추가 목록에
// 나오지 않는다. 문서 max 개까지.
func (a *App) DocGroupMembersAs(actor, group, mode, q string, max int) (DocGroupMembers, error) {
	if !a.can(actor, Sec(SecStructure), acl.Read) {
		return DocGroupMembers{}, ErrDenied
	}
	if group == acl.AllDocs {
		return DocGroupMembers{}, ErrBadRequest
	}
	g, ok := a.Policy.GetDocGroup(group)
	if !ok {
		return DocGroupMembers{}, ErrUnknownGroup
	}
	if mode != "manage" {
		mode = "add"
	}
	v := DocGroupMembers{Group: group, Title: g.Title, Mode: mode, Q: q}
	direct := map[string]bool{}
	for _, d := range g.Docs {
		direct[d] = true
	}
	match := func(id, title string) bool {
		lq := strings.ToLower(q)
		return q == "" || strings.Contains(strings.ToLower(id), lq) || strings.Contains(strings.ToLower(title), lq)
	}
	add := func(e DocEntry) {
		if len(v.Entries) < max {
			v.Entries = append(v.Entries, e)
		} else {
			v.More++
		}
	}
	if mode == "add" {
		for _, info := range a.Docs.List() {
			if direct[info.ID] || !a.can(actor, acl.Object{Doc: info.ID}, acl.Read) || !match(info.ID, info.Meta.Title) {
				continue
			}
			e := DocEntry{Doc: info.ID, Title: info.Meta.Title}
			for _, s := range a.docSections(actor, info.ID) {
				if !direct[info.ID+"#"+s.ID] {
					e.Sections = append(e.Sections, s)
				}
			}
			add(e)
		}
		return v, nil
	}
	// manage: 직접 든 항목을 문서별로 묶는다.
	all, _ := a.Policy.DocGroupDocs(group)
	for _, d := range all {
		if !direct[d] {
			v.Via++
		}
	}
	byDoc := map[string]*DocEntry{}
	var order []string
	for _, item := range g.Docs { // 정렬되어 있다
		d, sec, _ := strings.Cut(item, "#")
		e := byDoc[d]
		if e == nil {
			e = &DocEntry{Doc: d}
			if info, ok := a.Docs.Get(d); ok && a.can(actor, acl.Object{Doc: d}, acl.Read) {
				e.Title = info.Meta.Title
			}
			byDoc[d] = e
			order = append(order, d)
		}
		if sec == "" {
			e.Whole = true
		} else {
			e.Sections = append(e.Sections, DocSection{ID: sec})
		}
	}
	for _, d := range order {
		e := byDoc[d]
		if !match(e.Doc, e.Title) {
			continue
		}
		if len(e.Sections) > 0 { // 읽을 수 있는 단락이면 제목을 붙인다
			titles := map[string]DocSection{}
			for _, s := range a.docSections(actor, d) {
				titles[s.ID] = s
			}
			for i, s := range e.Sections {
				if t, ok := titles[s.ID]; ok {
					e.Sections[i] = t
				}
			}
		}
		add(*e)
	}
	return v, nil
}

// SetDocGroupMembers 는 문서·단락(items: "문서" 또는 "문서#단락")을 문서 그룹에 한꺼번에 넣거나(add) 뺀다.
// 그룹 정의를 한 번에 바꾸므로 PutDocGroup 과 같은 검사(가상 문서 dgroup 단락 W, 늘어난 문서에 그 그룹을 범위로
// 쓰는 프리셋의 비트를 바꾸는 사람도 가질 것)를 거치고, 안 되면 아무것도 바뀌지 않는다. 기본 그룹 all 은 바꿀 수 없다.
func (a *App) SetDocGroupMembers(c Client, actor, group string, items []string, add bool) error {
	op := "remove"
	if add {
		op = "add"
	}
	err := func() error {
		if group == acl.AllDocs || len(items) == 0 || len(items) > MaxGroupBatch {
			return ErrBadRequest
		}
		g, ok := a.Policy.GetDocGroup(group)
		if !ok {
			return ErrUnknownGroup
		}
		for _, it := range items {
			o, ok := acl.ParseObject(it)
			if !ok || o.Doc == acl.VirtualDoc || o.String() != it {
				return fmt.Errorf("%s: %w", it, ErrBadRequest)
			}
			if add && !a.Docs.Exists(o.Doc) {
				return fmt.Errorf("%s: %w", it, doc.ErrNotFound)
			}
		}
		if add {
			for _, it := range items {
				if !slices.Contains(g.Docs, it) {
					g.Docs = append(g.Docs, it)
				}
			}
		} else {
			g.Docs = slices.DeleteFunc(g.Docs, func(d string) bool { return slices.Contains(items, d) })
		}
		return a.PutDocGroup(c, actor, g)
	}()
	a.audit(audit.Entry{Actor: actor, Action: "acl.dgroup.members", Target: group, Detail: fmt.Sprintf("%s %d", op, len(items)), Result: result(err), Net: c.net()})
	return err
}
