// Package markup 은 마크다운 기반 자체 문법의 파서와 HTML 렌더러가 들어갈 자리다.
//
// 지원 예정 블록 (type code 1 요구사항):
//   - 자체 포맷 텍스트 / 마크다운 텍스트
//   - 구조화 마크업 시각화: XML, JSON, YAML, TOML → 트리 또는 노드 네트워크
//     (encoding/xml, encoding/json 은 stdlib, YAML/TOML 은 자체 파서 필요)
//   - 이미지, 코드 블록, 인용, 표
//   - 수치 그래프, 순서도, 집합형/관계형 다이어그램 → 서버에서 SVG 로 렌더링
//   - 미리보기 없는 하이퍼링크 (외부 요청을 서버가 대신 보내지 않음 → SSRF/추적 방지)
//   - 스크립트 없는 HTML (허용 목록 기반 sanitizer)
//
// 보안 원칙:
//   - 렌더러는 AST → HTML 을 html/template 수준으로 이스케이프하며, 원문 HTML 은
//     허용 목록(태그·속성·URL 스킴)을 통과한 것만 출력한다. on* 속성, style 의
//     url()/expression, javascript:/data: URL, <script>/<iframe>/<object>/<svg> 원문은 금지.
//   - 참조/임베딩은 렌더링 시점에 acl.Policy.InDocument 로 검사:
//     X(참조) 없음 → 일반 텍스트, R(읽기) 없음 → 임베딩 불가 자리표시.
//   - 파서는 입력 크기·중첩 깊이 상한을 둬 자원 고갈을 막는다.
package markup

// Limits 는 파서 자원 상한.
type Limits struct {
	MaxSourceBytes int
	MaxDepth       int
	MaxNodes       int
}

// DefaultLimits 는 기본 상한.
var DefaultLimits = Limits{MaxSourceBytes: 4 << 20, MaxDepth: 64, MaxNodes: 200_000}
