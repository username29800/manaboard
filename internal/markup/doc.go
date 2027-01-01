// Package markup 은 마크다운 기반 자체 문법(docs/SYNTAX.md)의 파서와 HTML 렌더러다.
//
// 보안 원칙:
//   - 원문의 모든 텍스트는 이스케이프된다. 인라인 HTML 은 허용하지 않으며, 원시 HTML 은
//     ```html 펜스로만 넣을 수 있고 허용 목록 sanitizer 를 통과한 것만 출력된다(스크립트 없음).
//   - 외부 링크는 http/https/mailto 만, rel="noopener noreferrer nofollow" 로 출력하며
//     서버가 대상 주소에 접속하지 않는다(미리보기 없음 → SSRF·추적 방지).
//   - 이미지는 내부 파일 저장소의 것만 표시한다(외부 이미지 = 열람자 추적 수단이므로 링크로 대체).
//   - 문서 참조·임베딩·단락 표시는 렌더링 시점에 Resolver 가 ACL 로 판단한다:
//     참조(X) 없음 → 일반 텍스트, 읽기(R) 없음 → 임베딩/단락 대신 "권한 없음" 표시.
//   - 다이어그램·데이터 시각화는 서버가 SVG 로 만든다(스크립트 없음, 프레젠테이션 속성만 사용).
//   - 입력 크기·중첩 깊이·노드 수에 상한을 둔다.
package markup

// Limits 는 파서 자원 상한.
type Limits struct {
	MaxSourceBytes int
	MaxDepth       int
	MaxNodes       int
	MaxEmbedDepth  int
}

// DefaultLimits 는 기본 상한.
var DefaultLimits = Limits{MaxSourceBytes: 4 << 20, MaxDepth: 32, MaxNodes: 200_000, MaxEmbedDepth: 3}
