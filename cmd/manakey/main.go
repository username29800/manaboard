//go:build js && wasm

// manakey 는 브라우저에서 동작하는 키 파일 모듈이다 (GOOS=js GOARCH=wasm).
// 서버와 동일한 Go 표준 라이브러리 암호 구현을 그대로 쓰므로 JS 암호 라이브러리가 필요 없다.
//
// JS API (전역 manakey):
//
//	manakey.generate(serverID, userID, passphrase) -> { keyFile, publicKey(base64), kid }
//	manakey.inspect(keyFileText)                    -> { user, kid, server }
//	manakey.sign(keyFileText, passphrase, messageB64) -> signatureB64
//	manakey.verifyCheckpoint(checkpointJSON, serverPublicKeyB64) -> bool
package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"syscall/js"

	"manaboard/internal/auth"
	"manaboard/internal/checkpoint"
	"manaboard/internal/crypto/hybridsig"
	"manaboard/internal/crypto/keyfile"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("generate", js.FuncOf(generate))
	api.Set("inspect", js.FuncOf(inspect))
	api.Set("sign", js.FuncOf(sign))
	api.Set("verifyCheckpoint", js.FuncOf(verifyCheckpoint))
	js.Global().Set("manakey", api)
	select {}
}

func throw(msg string) any {
	panic(js.Global().Get("Error").New(msg))
}

func generate(_ js.Value, args []js.Value) any {
	if len(args) != 3 {
		return throw("generate(serverID, userID, passphrase)")
	}
	pass := []byte(args[2].String())
	defer clear(pass)
	text, pub, err := keyfile.Create(args[0].String(), args[1].String(), pass)
	if err != nil {
		return throw("key generation failed")
	}
	return map[string]any{
		"keyFile":   text,
		"publicKey": base64.StdEncoding.EncodeToString(pub.Bytes()),
		"kid":       keyfile.KeyID(pub),
	}
}

// inspect 는 키 파일의 평문 메타데이터만 읽는다(무결성은 sign 시 검증됨).
func inspect(_ js.Value, args []js.Value) any {
	if len(args) != 1 {
		return throw("inspect(keyFile)")
	}
	text := strings.TrimSpace(args[0].String())
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) < 3 {
		return throw("malformed key file")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil {
		return throw("malformed key file")
	}
	var env struct{ Meta keyfile.Meta }
	if json.Unmarshal(raw, &env) != nil {
		return throw("malformed key file")
	}
	return map[string]any{"user": env.Meta.UserID, "kid": env.Meta.KeyID, "server": env.Meta.ServerID}
}

func sign(_ js.Value, args []js.Value) any {
	if len(args) != 3 {
		return throw("sign(keyFile, passphrase, messageB64)")
	}
	pass := []byte(args[1].String())
	defer clear(pass)
	k, _, err := keyfile.Open(args[0].String(), pass)
	if err != nil {
		return throw("cannot open key file")
	}
	msg, err := base64.StdEncoding.DecodeString(args[2].String())
	if err != nil {
		return throw("bad message")
	}
	sig, err := k.Sign(auth.SignPurpose, msg)
	if err != nil {
		return throw("sign failed")
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// verifyCheckpoint 는 서버가 공개한 체크포인트의 하이브리드 서명을 검증한다.
func verifyCheckpoint(_ js.Value, args []js.Value) any {
	if len(args) != 2 {
		return throw("verifyCheckpoint(checkpointJSON, publicKeyB64)")
	}
	var cp checkpoint.Signed
	if json.Unmarshal([]byte(args[0].String()), &cp) != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(args[1].String())
	if err != nil {
		return false
	}
	pub, err := hybridsig.ParsePublicKey(raw)
	if err != nil {
		return false
	}
	return cp.Verify(pub) == nil
}
