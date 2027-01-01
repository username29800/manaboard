<#
.SYNOPSIS
    manaboard 개발 작업 실행기 래퍼 (Windows). 실제 로직은 cmd/devtool (Go, 표준 라이브러리만).

.EXAMPLE
    ./scripts/dev.ps1 check     # 의존성 검사 + gofmt + vet + 테스트
    ./scripts/dev.ps1 setup     # 빌드 + dev-data/ 생성
    ./scripts/dev.ps1 run       # https://localhost:8443
    ./scripts/dev.ps1 smoke     # 실행 중인 서버에 실제 로그인
    ./scripts/dev.ps1 fuzz -fuzztime 30s
#>
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
# devtool 자체를 컴파일할 때도 네트워크/툴체인 다운로드를 막는다.
$env:GOPROXY = 'off'; $env:GOSUMDB = 'off'; $env:GOTOOLCHAIN = 'local'; $env:CGO_ENABLED = '0'
$env:GOFLAGS = '-mod=readonly -trimpath'
& go run ./cmd/devtool @args
exit $LASTEXITCODE