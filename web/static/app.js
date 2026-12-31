// manaboard 프런트엔드 부트스트랩.
// - 서드파티 스크립트 없음. 암호 연산은 전부 Go(crypto/mldsa, crypto/ed25519)를 WASM 으로 컴파일한 manakey.wasm 이 수행.
// - CSP 가 Trusted Types 를 강제하므로 innerHTML 등 DOM 싱크를 쓰지 않는다(textContent 만 사용).
"use strict";

(async () => {
  const status = document.getElementById("status");
  const say = (msg) => { status.textContent = msg; };

  const go = new Go();
  try {
    const { instance } = await WebAssembly.instantiateStreaming(fetch("/static/manakey.wasm"), go.importObject);
    go.run(instance);
  } catch (e) {
    say("키 모듈을 불러오지 못했습니다. scripts/dev.ps1 wasm 을 실행했는지 확인하세요.");
    return;
  }

  const post = async (path, body) => {
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(String(r.status));
    return r.json();
  };

  document.getElementById("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const user = document.getElementById("user").value;
    const file = document.getElementById("keyfile").files[0];
    const pass = document.getElementById("passphrase");
    try {
      say("키 파일을 여는 중…");
      const keyText = await file.text();
      const info = manakey.inspect(keyText); // { user, kid, server } — 패스프레이즈 불필요
      const ch = await post("/api/auth/challenge", { User: user, KeyID: info.kid });
      say("서명하는 중…");
      const sig = manakey.sign(keyText, pass.value, ch.message); // 개인키는 WASM 메모리 밖으로 나가지 않음
      pass.value = "";
      await post("/api/auth/verify", { ID: ch.id, Signature: sig });
      say("로그인되었습니다.");
    } catch (e) {
      pass.value = "";
      say("로그인에 실패했습니다.");
    }
  });
})();
