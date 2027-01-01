# manaboard

Go 표준 라이브러리만으로 만드는 보안 중심 위키·포럼·워크스페이스 서비스.

- **외부 의존성 0**: `go.mod`에 `require`가 없고 `go.sum`도 없다. CGO를 쓰지 않는다. `devtool check-deps`가 5개 대상에서 이를 강제한다.
- **양자내성 암호**: ML-DSA-87 + Ed25519 하이브리드 키 파일 인증, ML-KEM 하이브리드 TLS 1.3 전용, WebAuthn 2차 인증.
- **무결성·파기**: 암호화 추가 전용 로그에 MAC 체인과 서버 서명 체크포인트를 둔다. 데이터는 대상별 데이터 키로 봉인해 암호학적으로 파기할 수 있다.
- **문서 형식**: 참고자료(위키), 포럼(인덱스·서브스레드), 워크스페이스(태그 파일 저장소), 주 분류, ACL 시스템 데이터.

설계는 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), 보안 모델과 한계는 [docs/SECURITY.md](docs/SECURITY.md), 문법은 [web/help/syntax.md](web/help/syntax.md)에 있다. 문법 안내는 첫 기동 때 `도움말:문법` 문서로도 만들어진다.

## 요구 사항

- Go **1.27 이상**
- 브라우저: X25519MLKEM768을 지원하는 최신 Chrome, Edge, Firefox, Safari

## 빠른 시작

Windows에서는 `scripts/dev.ps1`, Linux와 macOS에서는 `scripts/dev.sh`를 쓴다. 둘 다 `cmd/devtool`을 감싼다.

```powershell
./scripts/dev.ps1 check   # 의존성 검사 + gofmt + vet + 전체 테스트
./scripts/dev.ps1 setup   # 빌드 + dev-data/ 에 키링·개발 인증서·관리자 키 파일 생성
./scripts/dev.ps1 run     # https://localhost:8443 (관리자: admin, 키 파일 dev-data/admin.mbkey)
./scripts/dev.ps1 smoke   # 다른 터미널에서: 실행 중인 서버에 실제 키 파일로 로그인·렌더링 확인
```

브라우저에서 열려면 `dev-data/dev-cert.pem`을 이 PC의 신뢰할 수 있는 루트로 등록해야 한다(개발 PC 한정). 키 파일 패스프레이즈는 `dev-data/dev.passphrase`의 내용이다.

처음 쓸 때의 권한: 관리자는 모든 권한을 가진다. 다른 사용자에게는 관리 화면(`/w/system:acl`)의 "권한" 단락에서 권한을 부여한다. 예를 들면 다음과 같다.
- `user:*` → `system:create`에 `w`: 모두 문서 생성 가능
- `user:*` → `*`에 `rx`: 모두 모든 문서 열람

## 작업 목록

| task | 내용 |
|---|---|
| `check` | check-deps + gofmt + vet(js/wasm 포함) + test |
| `check-deps` | windows/linux/darwin/js 대상으로 전이 의존성이 모두 표준 라이브러리인지 확인 |
| `test` / `test-short` | 전체 테스트 / PBKDF2 고비용 테스트 제외 |
| `test-race` | 경쟁 상태 검출(C 컴파일러 필요, 테스트에서만 CGO 허용) |
| `fuzz [-fuzztime 30s]` | 모든 Fuzz 대상 차례로 실행 |
| `wasm` / `build` / `dist` | WASM 키 모듈 / 로컬 재현 빌드 → `bin/` / 4개 대상 배포 빌드 → `dist/` + `SHA256SUMS` |
| `setup` / `run` / `smoke` / `clean` | 개발 환경 / 서버 실행 / 실시간 확인 / 산출물 삭제 |

운영 도구는 `manactl`이다: `init`, `devcert`, `keygen`, `verify`, `repair`, `snapshot`, `rotate`, `drop-epoch`, `audit-prune`. 각 명령의 설명은 [cmd/manactl/main.go](cmd/manactl/main.go) 머리말에 있다.

CI([.github/workflows/ci.yml](.github/workflows/ci.yml))는 서드파티 액션 없이 검사, race, 퍼징을 실행하고 재현 빌드 해시를 비교한다.
