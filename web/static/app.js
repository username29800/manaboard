// manaboard 프런트엔드. 서드파티 스크립트 없음.
// - 암호 연산(키 생성·서명·체크포인트 검증)은 Go 표준 라이브러리를 WASM 으로 컴파일한 manakey.wasm 이 수행한다.
// - CSP 가 Trusted Types 를 강제하므로 DOM 에는 textContent 만 쓴다.
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const page = document.body.dataset.page;
  const say = (id, msg) => { const el = $(id); if (el) el.textContent = msg; };
  // 화면 언어의 문구(서버가 body 의 data-i18n 에 JSON 으로 넣는다). 없으면 한국어 기본 문구.
  const MSG = (() => { try { return JSON.parse(document.body.dataset.i18n || "{}"); } catch (e) { return {}; } })();
  const M = (key, fallback, ...args) => { let s = MSG[key] || fallback; for (const a of args) s = s.replace(/%[sd]/, String(a)); return s; };
  window.mbMsg = M; // editor.js 와 공유

  async function api(path, body) {
    const r = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || String(r.status));
    return data;
  }

  // --- WASM 키 모듈 (SRI 로 고정된 해시와 일치할 때만 실행) ---
  let wasmReady = null;
  function loadWasm() {
    if (!wasmReady) {
      wasmReady = (async () => {
        const go = new Go();
        const resp = await fetch("/static/manakey.wasm", { integrity: document.body.dataset.wasmSri, credentials: "same-origin" });
        const { instance } = await WebAssembly.instantiateStreaming(resp, go.importObject);
        go.run(instance);
      })();
    }
    return wasmReady;
  }

  // --- 확인 대화상자 (data-confirm) ---
  document.addEventListener("submit", (ev) => {
    const f = ev.target;
    if (f.classList && f.classList.contains("mb-confirm") && !window.confirm(f.dataset.confirm || M("confirm", "계속할까요?"))) {
      ev.preventDefault();
    }
  }, true);

  // --- 키 파일 로그인 ---
  const loginForm = $("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pass = $("passphrase");
      try {
        say("status", M("wasm", "키 모듈을 불러오는 중…"));
        await loadWasm();
        const keyText = await $("keyfile").files[0].text();
        const info = manakey.inspect(keyText);
        const user = $("user").value;
        if (info.user !== user) throw new Error("키 파일의 사용자 ID 가 다릅니다.");
        const ch = await api("/api/auth/challenge", { User: user, KeyID: info.kid });
        say("status", M("signing", "서명하는 중…"));
        const sig = manakey.sign(keyText, pass.value, ch.message); // 개인키는 WASM 메모리 밖으로 나가지 않음
        pass.value = "";
        const res = await api("/api/auth/verify", { ID: ch.id, Signature: sig });
        location.assign(res.next || "/");
      } catch (e) {
        pass.value = "";
        say("status", M("loginfail", "로그인에 실패했습니다. ") + (e.message && e.message.length < 80 ? e.message : ""));
      }
    });
  }

  // --- 마이페이지: 브라우저 안에서 키 생성 → 키 파일 내려받기 → 공개키만 등록 ---
  const kg = $("keygen-form");
  if (kg) {
    kg.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const p1 = $("kg-pass"), p2 = $("kg-pass2");
      if (p1.value !== p2.value) { say("kg-status", M("kgmismatch", "패스프레이즈 확인이 일치하지 않습니다.")); return; }
      try {
        say("kg-status", M("kgworking", "키를 만드는 중… (수 초 걸릴 수 있습니다)"));
        await loadWasm();
        const out = manakey.generate(kg.dataset.server, kg.dataset.user, p1.value);
        p1.value = p2.value = "";
        const blob = new Blob([out.keyFile], { type: "application/octet-stream" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = kg.dataset.user + "-" + out.kid.slice(0, 8) + ".mbkey";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 10000);
        await api("/api/me/keys", { PublicKey: out.publicKey, Label: $("kg-label").value });
        say("kg-status", M("kgdone", "키 파일을 내려받고 등록했습니다. 안전한 곳에 보관하세요."));
        setTimeout(() => location.assign("/me?ok=key-added"), 1500);
      } catch (e) {
        p1.value = p2.value = "";
        say("kg-status", M("failed", "실패했습니다: ") + e.message);
      }
    });
  }

  // --- WebAuthn ---
  const b64u = {
    enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)),
  };

  const waLogin = $("wa-login");
  if (waLogin) {
    waLogin.addEventListener("click", async () => {
      try {
        const o = await api("/api/auth/webauthn");
        const cred = await navigator.credentials.get({ publicKey: {
          challenge: b64u.dec(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: "required",
          allowCredentials: (o.credentials || []).map((id) => ({ type: "public-key", id: b64u.dec(id) })),
        } });
        const res = await api("/api/auth/webauthn", {
          id: b64u.enc(cred.rawId), clientDataJSON: b64u.enc(cred.response.clientDataJSON),
          authenticatorData: b64u.enc(cred.response.authenticatorData), signature: b64u.enc(cred.response.signature),
        });
        location.assign(res.next || "/");
      } catch (e) {
        say("status", M("wa.loginfail", "보안 키 인증에 실패했습니다."));
      }
    });
  }

  const waReg = $("wa-register");
  if (waReg) {
    waReg.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const o = await api("/api/me/webauthn");
        const cred = await navigator.credentials.create({ publicKey: {
          challenge: b64u.dec(o.challenge), rp: { id: o.rpId, name: o.rpName },
          user: { id: b64u.dec(o.userId), name: o.userName, displayName: o.userName },
          pubKeyCredParams: [{ type: "public-key", alg: -8 }, { type: "public-key", alg: -7 }],
          authenticatorSelection: { userVerification: "required", residentKey: "discouraged" },
          attestation: "none", timeout: o.timeout,
          excludeCredentials: (o.credentials || []).map((id) => ({ type: "public-key", id: b64u.dec(id) })),
        } });
        await api("/api/me/webauthn", { clientDataJSON: b64u.enc(cred.response.clientDataJSON),
          attestationObject: b64u.enc(cred.response.attestationObject), label: $("wa-label").value });
        location.assign("/me?ok=wa-added");
      } catch (e) {
        say("wa-status", M("wa.regfail", "보안 키 등록에 실패했습니다."));
      }
    });
  }

  // --- 투명성: 서버 서명 체크포인트를 기억해 저장소 롤백·서버 키 교체를 알아챈다 ---
  (async () => {
    const el = $("mb-transparency");
    if (!el) return;
    let t;
    try { t = await api("/api/transparency"); } catch (e) { return; }
    const cp = t.checkpoint.body;
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem("mb.transparency") || "null"); } catch (e) { saved = null; }
    const warn = (msg) => { el.textContent = "⚠ " + msg; el.classList.add("mb-danger"); };
    if (saved && saved.pub !== t.publicKey) {
      warn(M("serverkey", "경고: 서버 서명 키가 바뀌었습니다. 관리자에게 확인하세요."));
      return;
    }
    // seq 가 줄었다 = 기록이 되돌려졌다. 운영자가 서명한 rebase(백업 복원)라도 사용자에게는 반드시 알린다.
    // 경고를 본 뒤에는 새 상태를 기억한다(같은 사건으로 매번 경고하지 않되, 숨길 수는 없다).
    let rolled = "";
    if (saved && cp.seq < saved.seq) {
      rolled = cp.rebase_from_seq
        ? M("rebased", "알림: 운영자가 서버 기록을 seq %s 에서 %s 로 되돌렸다고 서명으로 밝혔습니다(백업 복원).", cp.rebase_from_seq, cp.seq)
        : M("rollback", "경고: 서버 기록이 예전 상태로 되돌려졌습니다(seq %s → %s). 관리자에게 알리세요.", saved.seq, cp.seq);
    }
    // 서명 검증은 키 모듈이 이미 로드된 화면(로그인·마이페이지)에서만 수행한다.
    if (typeof Go !== "undefined") {
      try {
        await loadWasm();
        if (!manakey.verifyCheckpoint(JSON.stringify(t.checkpoint), t.publicKey)) { warn(M("badsig", "체크포인트 서명이 올바르지 않습니다.")); return; }
      } catch (e) { /* 키 모듈 없음 */ }
    }
    localStorage.setItem("mb.transparency", JSON.stringify({ pub: t.publicKey, seq: cp.seq, head: cp.head }));
    if (rolled) { warn(rolled); return; }
    el.textContent = M("checkpoint", "저장소 체크포인트 seq %s · 서버 키 %s", cp.seq, t.publicKey.slice(-12));
  })();

  void page;
})();
