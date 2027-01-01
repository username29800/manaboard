# manaboard — 작업 규칙

- Go 1.27+, **표준 라이브러리만** 사용한다. `golang.org/x/...`를 포함해 어떤 모듈도 추가하지 않는다. `go.mod`에 `require`를 넣지 않는다.
- 검증: `./scripts/dev.ps1 check` (Linux는 `./scripts/dev.sh check`). 빠르게 돌릴 때는 `test-short`, 파서를 고쳤으면 `fuzz`.
- 권한 판단은 `internal/app`에서만 한다. `internal/server`는 app을 호출하고 화면만 그린다.
- 상태 변경은 구성 요소의 잠금 안에서 `sink.Commit(kind, payload, apply)`로 한다. 실시간 변경과 재생은 같은 `applyLocked`를 거친다. 이벤트 코드(`internal/event`)는 재사용하지 않는다.
- 새 구성 요소를 스냅샷에 넣을 때: `app.Open`의 `event.Load` 목록에서 의존하는 쪽을 앞에, keystore를 맨 뒤에 둔다(`manactl verify`의 목록도 같이 고친다).
- 파일을 통째로 바꿀 때는 `fsutil.WriteAtomic`/`fsutil.Replace`를 쓴다(Windows 일시 잠금 재시도).
- 화면 문구는 `internal/i18n`의 ko·en 목록에 키를 함께 추가하고 템플릿에서 `{{t "키"}}`로 쓴다(`TestCatalogsComplete`가 누락을 잡는다).
- 재생으로 해결되지 않는 저장 형식 변화가 생기면 `app.CurrentFormat`을 올리고 `app.Migrations`에 변환 단계를 넣는다.
- 암호 프리미티브를 직접 구현하지 않는다. 서명·봉인 용도 문자열은 용도마다 새로 만든다.
- 사용자 입력 파서(마크업, 데이터 형식, CBOR 등)에는 상한을 두고 Fuzz 테스트를 추가한다.
- 화면에 넣는 HTML은 `markup` 렌더러·sanitizer 출력만 `safe`로 표시한다. 인라인 스크립트·스타일은 CSP로 금지되어 있으니 CSS 클래스를 쓴다.
- 보안 결정과 한계는 `docs/SECURITY.md`, 구조와 미확정 명세는 `docs/ARCHITECTURE.md`에 기록한다.
- `dev-data/`, `data/`, `bin/`, `dist/`, `*.mbkey`, `*.pem`, `*.passphrase`는 커밋하지 않는다.
