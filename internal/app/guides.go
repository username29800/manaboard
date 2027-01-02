package app

import (
	"manaboard/internal/acl"
	"manaboard/internal/doc"
)

// 기본 안내 문서. 서버가 시작할 때 없으면 만들고, 있으면(내용이 바뀌었어도) 그대로 둔다.
const (
	// HelpDoc 은 문법 도움말 문서 ID.
	HelpDoc = "도움말:문법"
	// GuideCategory 는 가이드 문서들이 속하는 주 분류.
	GuideCategory = "분류:가이드"
	// UserGuideDoc, AdminManualDoc 은 가이드 문서 ID.
	UserGuideDoc   = "가이드:위키 이용 가이드"
	AdminManualDoc = "가이드:관리자 매뉴얼"
)

// guideCategoryContent 는 가이드 분류 문서의 헤드 본문.
const guideCategoryContent = `# 가이드 {#intro}

manaboard 사용법을 모은 분류입니다. 소속 문서는 아래에 자동으로 나열됩니다.

- 처음 쓰는 분: [[가이드:위키 이용 가이드]]
- 운영·권한을 맡은 분: [[가이드:관리자 매뉴얼]]
- 글 쓰는 문법: [[도움말:문법]]
`

// seedDoc 은 기본 문서 하나를 심는 데 필요한 것.
type seedDoc struct {
	ID      string
	Type    doc.TypeCode
	Content string
	Meta    doc.Meta
}

// seedIfMissing 은 문서가 없을 때만 만들고 모든 사용자에게 읽기·참조를 준다. 만들었으면 true.
//   - 이미 있으면(휴지통 포함) 내용·메타데이터·권한 모두 건드리지 않는다. 관리자가 고치거나 권한을 좁힌 것이 유지된다.
//   - 이름이 바뀌어 옛 ID 가 넘겨주기로만 남았으면 만들지 않는다(옮긴 문서가 있으므로).
//   - 파기되어 흔적이 없으면 다시 만든다. 숨기려면 파기 대신 휴지통이나 권한을 쓴다.
func (a *App) seedIfMissing(d seedDoc) (bool, error) {
	if _, moved := a.Docs.Resolve(d.ID); moved || a.Docs.Exists(d.ID) {
		return false, nil
	}
	if err := a.Docs.Create(d.ID, d.Type, "system", d.Content, d.Meta); err != nil {
		return false, err
	}
	return true, a.Policy.SetRule("system:init", acl.Object{Doc: d.ID}, acl.Subject{Kind: acl.SubUserGroup, ID: acl.AllUsers}, acl.Bits{Allow: acl.Read | acl.Ref})
}

// SeedHelp 는 문법 도움말 문서가 없으면 만든다.
func (a *App) SeedHelp(content string) error {
	_, err := a.seedIfMissing(seedDoc{ID: HelpDoc, Type: doc.TypeReference, Content: content,
		Meta: doc.Meta{Title: "문법 도움말", Tags: []string{"도움말"}}})
	return err
}

// SeedGuides 는 주 분류 "분류:가이드"와 두 가이드 문서가 없으면 만든다.
// 분류를 먼저 만들고, 새로 만드는 가이드는 그 분류를 주 분류로 가진다(분류가 주 분류 형식일 때만).
func (a *App) SeedGuides(userGuide, adminManual string) error {
	if _, err := a.seedIfMissing(seedDoc{ID: GuideCategory, Type: doc.TypeCategory, Content: guideCategoryContent,
		Meta: doc.Meta{Title: "가이드", Tags: []string{"가이드"}}}); err != nil {
		return err
	}
	main := ""
	if info, ok := a.Docs.Get(GuideCategory); ok && info.Type == doc.TypeCategory {
		main = GuideCategory
	}
	for _, d := range []seedDoc{
		{ID: UserGuideDoc, Type: doc.TypeReference, Content: userGuide,
			Meta: doc.Meta{Title: "위키 이용 가이드", Tags: []string{"가이드", "사용자"}, MainCategory: main}},
		{ID: AdminManualDoc, Type: doc.TypeReference, Content: adminManual,
			Meta: doc.Meta{Title: "관리자 매뉴얼", Tags: []string{"가이드", "관리자"}, MainCategory: main}},
	} {
		if _, err := a.seedIfMissing(d); err != nil {
			return err
		}
	}
	return nil
}
