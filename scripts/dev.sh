#!/bin/sh
# manaboard 개발 작업 실행기 래퍼 (Linux/macOS). 실제 로직은 cmd/devtool (Go, 표준 라이브러리만).
#   ./scripts/dev.sh check | setup | run | smoke | fuzz -fuzztime 30s | dist ...
set -eu
cd "$(dirname "$0")/.."
# devtool 자체를 컴파일할 때도 네트워크/툴체인 다운로드를 막는다.
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOFLAGS='-mod=readonly -trimpath'
exec go run ./cmd/devtool "$@"