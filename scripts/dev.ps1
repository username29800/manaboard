<#
.SYNOPSIS
    manaboard 개발 작업 실행기 (외부 도구 없이 Go 툴체인만 사용).

.EXAMPLE
    ./scripts/dev.ps1 check      # 의존성 검사 + gofmt + vet + 테스트(-race 제외, 전체)
    ./scripts/dev.ps1 build      # 재현 가능 빌드 → bin/
    ./scripts/dev.ps1 setup      # 개발용 data 디렉터리, 키링, 인증서, 관리자 키 파일 생성
    ./scripts/dev.ps1 run        # 개발 서버 실행 (https://localhost:8443)
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('check', 'check-deps', 'fmt', 'vet', 'test', 'test-short', 'wasm', 'build', 'setup', 'run', 'smoke', 'clean')]
    [string]$Task = 'check'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

# --- 공급망 차단: 네트워크 모듈 다운로드 및 툴체인 자동 전환 금지 ---
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'          # 다운로드할 모듈 자체가 없으므로 불필요
$env:GOTOOLCHAIN = 'local'    # go.mod 의 go 지시어로 다른 툴체인을 받아오지 않음
$env:GOFLAGS = '-mod=readonly -trimpath'
$env:CGO_ENABLED = '0'        # C 의존성 금지, 정적 바이너리
$env:GOEXPERIMENT = ''

$DevData = Join-Path $Root 'dev-data'
$DevPass = Join-Path $DevData 'dev.passphrase'

function Invoke-Go {
    & go @args
    if ($LASTEXITCODE -ne 0) { throw "go $($args -join ' ') failed ($LASTEXITCODE)" }
}

function Test-Deps {
    Write-Host '== check-deps' -ForegroundColor Cyan
    $mod = Get-Content go.mod -Raw
    if ($mod -match '(?m)^\s*require\b') { throw 'go.mod 에 require 가 있습니다. 외부 의존성은 금지입니다.' }
    if (Test-Path go.sum) { throw 'go.sum 이 존재합니다. 외부 의존성은 금지입니다.' }
    # 모든 패키지의 전이 의존성이 표준 라이브러리 또는 이 모듈 내부인지 확인
    $bad = @()
    foreach ($os in @('windows', 'linux', 'js')) {
        $arch = if ($os -eq 'js') { 'wasm' } else { 'amd64' }
        $env:GOOS = $os; $env:GOARCH = $arch
        $deps = & go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...
        if ($LASTEXITCODE -ne 0) { throw 'go list failed' }
        $bad += $deps | Where-Object { $_ -and ($_ -ne 'manaboard') -and (-not $_.StartsWith('manaboard/')) }
    }
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    if ($bad) { throw "비표준 의존성 발견: $($bad | Sort-Object -Unique)" }
    Write-Host 'ok: 표준 라이브러리 외 의존성 없음'
}

function Test-Fmt {
    Write-Host '== gofmt' -ForegroundColor Cyan
    $files = & gofmt -l .
    if ($files) { throw "gofmt 필요: $files" }
}

function Build-Wasm {
    Write-Host '== wasm' -ForegroundColor Cyan
    $goroot = (& go env GOROOT).Trim()
    Copy-Item (Join-Path $goroot 'lib/wasm/wasm_exec.js') 'web/static/wasm_exec.js' -Force
    $env:GOOS = 'js'; $env:GOARCH = 'wasm'
    try { Invoke-Go build -ldflags '-s -w -buildid=' -o web/static/manakey.wasm ./cmd/manakey }
    finally { Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue }
}

function Build-All {
    Build-Wasm
    Write-Host '== build' -ForegroundColor Cyan
    New-Item -ItemType Directory -Force bin | Out-Null
    # -trimpath + -buildid= + 고정 툴체인 → 재현 가능 빌드 (같은 소스 → 같은 해시)
    Invoke-Go build -ldflags '-s -w -buildid=' -o bin/ ./cmd/manaboard ./cmd/manactl
    $sums = Get-ChildItem bin -File | Where-Object Name -ne 'SHA256SUMS' | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    }
    $sums | Set-Content -Encoding ascii bin/SHA256SUMS
    $sums
}

function Initialize-Dev {
    Build-All
    New-Item -ItemType Directory -Force $DevData | Out-Null
    if (-not (Test-Path $DevPass)) {
        $bytes = [byte[]]::new(32)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        [Convert]::ToBase64String($bytes) | Set-Content -NoNewline -Encoding ascii $DevPass
    }
    if (-not (Test-Path (Join-Path $DevData 'keyring.mbk'))) { & ./bin/manactl init -data $DevData -passphrase-file $DevPass }
    if (-not (Test-Path (Join-Path $DevData 'dev-cert.pem'))) { & ./bin/manactl devcert -data $DevData }
    $adminKey = Join-Path $DevData 'admin.mbkey'
    if (-not (Test-Path $adminKey)) { & ./bin/manactl keygen -data $DevData -user admin -out $adminKey -passphrase-file $DevPass }
    Write-Host "개발 환경 준비 완료: $DevData" -ForegroundColor Green
    Write-Host "관리자 키 파일: $adminKey (키 파일 패스프레이즈 = $DevPass 내용)"
}

switch ($Task) {
    'check-deps' { Test-Deps }
    'fmt' { Invoke-Go fmt ./... }
    'vet' { Invoke-Go vet ./... }
    'test' { Invoke-Go test -count=1 ./... }
    'test-short' { Invoke-Go test -short ./... }
    'check' {
        Test-Deps; Test-Fmt
        Write-Host '== vet' -ForegroundColor Cyan; Invoke-Go vet ./...
        $env:GOOS = 'js'; $env:GOARCH = 'wasm'
        try { Invoke-Go vet ./cmd/manakey } finally { Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue }
        Write-Host '== test' -ForegroundColor Cyan; Invoke-Go test -count=1 ./...
    }
    'wasm' { Build-Wasm }
    'build' { Build-All }
    'setup' { Initialize-Dev }
    'run' {
        if (-not (Test-Path (Join-Path $DevData 'keyring.mbk'))) { Initialize-Dev }
        & ./bin/manaboard -data $DevData -passphrase-file $DevPass -admin admin `
            -dev-bootstrap "admin=$(Join-Path $DevData 'admin.mbkey.pub')"
    }
    'smoke' {
        # 실행 중인 개발 서버(run)에 관리자 키 파일로 실제 로그인 (PQ TLS 협상 확인 포함)
        $env:MANABOARD_SMOKE_DATA = $DevData
        try { Invoke-Go test -count=1 -run TestSmokeLiveServer -v ./internal/server }
        finally { Remove-Item Env:MANABOARD_SMOKE_DATA -ErrorAction SilentlyContinue }
    }
    'clean' { Remove-Item -Recurse -Force bin, web/static/wasm_exec.js, web/static/manakey.wasm -ErrorAction SilentlyContinue }
}
