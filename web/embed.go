// Package web 은 정적 프런트엔드 파일과 HTML 템플릿을 바이너리에 내장한다.
// wasm_exec.js 와 manakey.wasm 은 devtool wasm 단계에서 생성된다(로컬 Go 툴체인에서 복사/컴파일 — 외부 다운로드 없음).
package web

import (
	"embed"
	"io/fs"
)

//go:embed static templates help
var files embed.FS

func sub(dir string) fs.FS {
	s, err := fs.Sub(files, dir)
	if err != nil {
		panic(err)
	}
	return s
}

// Static 은 static/ 디렉터리 내용을 반환한다.
func Static() fs.FS { return sub("static") }

// Templates 는 templates/ 디렉터리 내용을 반환한다.
func Templates() fs.FS { return sub("templates") }

func helpText(name string) string {
	b, err := files.ReadFile("help/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// SyntaxHelp 는 첫 기동 때 "도움말:문법" 문서로 심는 문법 안내 원문.
func SyntaxHelp() string { return helpText("syntax.md") }

// UserGuide 는 "가이드:위키 이용 가이드" 문서로 심는 원문.
func UserGuide() string { return helpText("user-guide.md") }

// AdminManual 은 "가이드:관리자 매뉴얼" 문서로 심는 원문.
func AdminManual() string { return helpText("admin-manual.md") }
