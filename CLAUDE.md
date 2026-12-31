# manaboard — 작업 규칙

- Go 1.27+, **표준 라이브러리만** 사용한다. `golang.org/x/...`를 포함해 어떤 모듈도 추가하지 않는다. `go.mod`에 `require`를 넣지 않는다.
- 검증: `./scripts/dev.ps1 check`(의존성·gofmt·vet·테스트). 빠르게 돌릴 때는 `test-short`.
- 암호 연산은 `internal/crypto/*`와 `internal/store`에만 둔다. 프리미티브를 직접 구현하지 않는다.
- 서명 용도(`purpose`)와 `seal` purpose 문자열은 용도마다 새로 만들고 재사용하지 않는다.
- 인증 실패는 항상 `auth.ErrAuthFailed` 하나로 노출한다.
- 보안 결정과 한계는 `docs/SECURITY.md`, 구조와 미확정 명세는 `docs/ARCHITECTURE.md`에 기록한다.
- `dev-data/`, `data/`, `*.mbkey`, `*.pem`, `*.passphrase`는 커밋하지 않는다.
