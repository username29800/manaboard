# manaboard

Go 표준 라이브러리만으로 만드는 보안 중심 위키·포럼·워크스페이스 서비스.

- **외부 의존성 0**: `go.mod`에 `require`가 없고 `go.sum`도 없다. CGO를 쓰지 않는다. 검사 스크립트가 이를 강제한다.
- **양자내성 암호**: ML-DSA-87 + Ed25519 하이브리드 키 파일 인증, ML-KEM 하이브리드 TLS 1.3 전용.
- **무결성**: 모든 데이터는 암호화된 추가 전용 로그에 기록하고 HMAC 체인으로 변조를 검출한다.

설계는 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), 보안 모델과 한계는 [docs/SECURITY.md](docs/SECURITY.md)에 있다.

## 요구 사항

- Go **1.27 이상** (`crypto/mldsa`, `crypto/hpke`, TLS ML-KEM 하이브리드 필요)
- PowerShell 7+ (`scripts/dev.ps1`)
- 브라우저: X25519MLKEM768을 지원하는 최신 Chrome, Edge, Firefox, Safari

## 빠른 시작

```powershell
./scripts/dev.ps1 check   # 의존성 검사 + gofmt + vet + 전체 테스트
./scripts/dev.ps1 setup   # 빌드, dev-data/ 에 키링·개발 인증서·관리자 키 파일 생성
./scripts/dev.ps1 run     # https://localhost:8443 (관리자: admin, 키 파일 dev-data/admin.mbkey)
./scripts/dev.ps1 smoke   # 다른 터미널에서: 실행 중인 서버에 실제 키 파일로 로그인 테스트
```

계정과 ACL은 `dev-data/store.mbs`에 이벤트로 저장되므로 재시작해도 유지된다(세션은 유지되지 않는다). 저장소 점검은 `bin/manactl verify -data dev-data -passphrase-file dev-data/dev.passphrase`로 한다. 마지막 기록이 끊겨 기동하지 않을 때만 `manactl repair`를 쓴다.

`dev-data/dev.passphrase`는 개발용으로 키링과 관리자 키 파일에 같은 패스프레이즈를 쓴다. 운영 환경에서는 반드시 분리한다.

브라우저에서 열려면 `dev-data/dev-cert.pem`을 이 PC의 신뢰할 수 있는 루트로 등록해야 한다(개발 PC 한정).

## 작업 목록 (`scripts/dev.ps1 <task>`)

| task | 내용 |
|---|---|
| `check` | check-deps + gofmt + vet(js/wasm 포함) + test |
| `check-deps` | windows/linux/js 대상으로 전이 의존성이 모두 표준 라이브러리인지 확인 |
| `test` / `test-short` | 전체 / PBKDF2 고비용 테스트 제외 |
| `wasm` | `manakey.wasm` 빌드, `wasm_exec.js`를 로컬 GOROOT에서 복사 |
| `build` | 재현 가능 빌드 → `bin/` + `bin/SHA256SUMS` |
| `setup` / `run` / `smoke` | 개발 환경 생성 / 서버 실행 / 실시간 로그인 테스트 |
| `clean` | 빌드 산출물 삭제 |

스크립트는 `GOPROXY=off`, `GOTOOLCHAIN=local`, `CGO_ENABLED=0`, `-mod=readonly -trimpath`를 설정해 네트워크에서 코드를 받아오는 경로를 모두 막는다.
