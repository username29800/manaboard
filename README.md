# manaboard

Go 표준 라이브러리만으로 만드는 보안 중심 위키·포럼·워크스페이스 서비스.

- **외부 의존성 0**: `go.mod`에 `require`가 없고 `go.sum`도 없다. CGO를 쓰지 않는다. `devtool check-deps`가 5개 대상에서 이를 강제한다.
- **양자내성 암호**: ML-DSA-87 + Ed25519 하이브리드 키 파일 인증, ML-KEM 하이브리드 TLS 1.3 전용, WebAuthn 2차 인증.
- **무결성·파기**: 암호화 추가 전용 로그에 MAC 체인과 서버 서명 체크포인트를 둔다. 데이터는 대상별 데이터 키로 봉인해 암호학적으로 파기할 수 있다.
- **문서 형식**: 참고자료(위키), 포럼(인덱스·서브스레드), 워크스페이스(태그 파일 저장소), 주 분류, ACL 시스템 데이터, 게시판(글 = 위키·포럼·워크스페이스 문서, 한 쪽 글 수 선택). 게시판과 주 분류는 `/boards`·`/categories` 에서 모아 본다. 게시판과 메인 페이지 위에는 별도 문서로 된 소개를 임베딩한다.
- **위키 기능**: 판 비교·되돌리기, 이름 바꾸기(넘겨주기), 휴지통, 권한을 지키는 전문 검색, 문서 주시·알림, 로그인 기기 관리, 한국어·영어 화면.
- **운영**: 서명된 온라인 백업·복원, 두 관리자 승인 계정 복구, 초대 가입, 사용자 한도, 모니터링 수치, 설정 파일, systemd·Windows·컨테이너 배포 예시.

설계는 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), 보안 모델과 한계는 [docs/SECURITY.md](docs/SECURITY.md), 문법은 [web/help/syntax.md](web/help/syntax.md)에 있다. 문법 안내와 두 가이드(`web/help/user-guide.md`, `web/help/admin-manual.md`)는 서버가 시작할 때 없으면 `도움말:문법`, `가이드:위키 이용 가이드`, `가이드:관리자 매뉴얼` 문서와 주 분류 `분류:가이드`로 만들어진다. 이미 있는 문서는 내용이 바뀌었어도 건드리지 않는다.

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

브라우저에서 열려면 `dev-data/dev-cert.pem`을 이 PC의 신뢰할 수 있는 루트로 등록해야 한다(개발 PC 한정). 인증서를 등록하지 않고 화면만 보려면 `./scripts/dev.ps1 run -http`로 `http://localhost:8080`에 띄운다(루프백 전용 개발 모드, TLS 없음). 키 파일 패스프레이즈는 `dev-data/dev.passphrase`의 내용이다.

처음 쓸 때의 권한: 관리자는 모든 권한을 가진다. 권한은 문서가 가진 규칙이다(문서 중심 모델). 관리 화면(`/w/system:acl`)의 "권한" 단락에서 규칙을, "권한 구조" 단락에서 사용자 그룹·문서 그룹·프리셋을 관리한다. 예를 들면 다음과 같다.
- 주체 `ugroup:all`, 대상 `system:virtual#create` 에 허용 `w`: 모두 문서 생성 가능
- 프리셋(사용자 그룹 `all`, 문서 그룹 `all`, 허용 `rx`): 모두 모든 문서 열람

## 작업 목록

| task | 내용 |
|---|---|
| `check` | check-deps + gofmt + vet(js/wasm 포함) + test |
| `check-deps` | windows/linux/darwin/js 대상으로 전이 의존성이 모두 표준 라이브러리인지 확인 |
| `test` / `test-short` | 전체 테스트 / PBKDF2 고비용 테스트 제외 |
| `test-race` | 경쟁 상태 검출(C 컴파일러 필요, 테스트에서만 CGO 허용) |
| `fuzz [-fuzztime 30s]` | 모든 Fuzz 대상 차례로 실행 |
| `wasm` / `build` / `dist` | WASM 키 모듈 / 로컬 재현 빌드 → `bin/` / 4개 대상 배포 빌드 → `dist/` + `SHA256SUMS` |
| `setup` / `run [-http]` / `smoke` / `clean` | 개발 환경 / 서버 실행(`-http`: 루프백 http) / 실시간 확인 / 산출물 삭제 |

운영 도구는 `manactl`이다: `init`, `devcert`, `keygen`, `add-account`(첫 관리자 계정), `launch-script`(데이터 폴더에 실행 스크립트), `verify`, `repair`, `snapshot`, `rotate`, `drop-epoch`, `audit-prune`, `backup`, `verify-backup`, `restore`, `gc-blobs`, `migrate`. 각 명령의 설명은 [cmd/manactl/main.go](cmd/manactl/main.go) 머리말에 있다.

문서 명령행 도구는 `manacli`다(에이전트용 인터페이스): 로그인 화면과 같은 키 파일 방식으로 `login` 한 뒤 `read`·`list`·`search`·`boards`·`board`·`create`·`edit`·`post`·`write` 를 쓴다. 출력은 JSON 이다. 사용법은 `manacli help`, 구조와 보안은 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)의 "문서 JSON API와 manacli" 절을 본다.

관리 권한이 있으면 `manacli pending`·`approve`·`invite`·`grants`·`grant` 로 가입 승인·초대·권한 부여도 할 수 있다.

새 서버는 대화형 설치 마법사 `manasetup` 으로 부트스트래핑할 수 있다: 키링·개발용 인증서·첫 관리자 키 파일과 계정·설정 파일을 만들고, 서버를 잠시 띄워 manacli 로 관리자 로그인한 뒤 웹 가입 신청을 받아 보조 관리자를 승인하고 권한을 위임한다. `manasetup -web` 이면 같은 절차를 브라우저로 진행한다(루프백 전용, 원격은 SSH 터널, 터미널에 나온 단어 8개 패스프레이즈로 인증).

처음 운영 환경에 설치하는 순서는 [BOOTSTRAP.md](BOOTSTRAP.md)를 본다. 운영 배포는 [deploy/](deploy/)의 설정 예시(`manaboard.conf.example`), systemd 유닛, Windows 작업 등록 스크립트, Containerfile을 본다. 서버 플래그는 `manaboard -h`, 설정 파일은 `-config`로 준다.

규모 측정: `MANABOARD_LOAD=2000 go test -run LoadProfile -v ./internal/app` (결과는 ARCHITECTURE.md).

CI([.github/workflows/ci.yml](.github/workflows/ci.yml))는 서드파티 액션 없이 검사, race, 퍼징을 실행하고 재현 빌드 해시를 비교한다.
