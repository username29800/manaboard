// Package web 은 정적 프런트엔드 파일을 바이너리에 내장한다.
// wasm_exec.js 와 manakey.wasm 은 scripts/dev.ps1 wasm 단계에서 생성된다(로컬 Go 툴체인에서 복사/컴파일 — 외부 다운로드 없음).
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var files embed.FS

// Static 은 static/ 디렉터리 내용을 반환한다.
func Static() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
