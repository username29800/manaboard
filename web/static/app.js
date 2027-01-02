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

  // 고르면 바로 적용되는 선택 상자(게시판 한 쪽 글 수 등). 스크립트가 없으면 옆의 적용 단추로 보낸다.
  document.documentElement.classList.add("mb-js");
  for (const sel of document.querySelectorAll("select[data-autosubmit]")) {
    sel.addEventListener("change", () => sel.form && sel.form.requestSubmit());
  }

  // 체크박스 목록 메뉴(관리 화면 사용자 그룹 멤버): 전체 선택·해제 단추(data-check), 고른 수 표시(.mb-selcount),
  // 아무것도 고르지 않으면 동작 단추(data-needs-selection)를 끈다. 스크립트가 없으면 전체 선택 단추는 숨고
  // 동작 단추는 켜진 채로 둔다(서버가 빈 선택을 거절한다).
  for (const form of document.querySelectorAll("form[data-checklist]")) {
    const boxes = () => form.querySelectorAll(".mb-checklist input[type=checkbox]");
    const update = () => {
      const n = Array.from(boxes()).filter((c) => c.checked).length;
      const label = form.dataset.checklist === "docs" ? M("dmembers.selected", "%d개 선택", n) : M("members.selected", "%d명 선택", n);
      for (const el of form.querySelectorAll(".mb-selcount")) el.textContent = label;
      for (const b of form.querySelectorAll("button[data-needs-selection]")) b.disabled = n === 0;
    };
    // 모두 선택은 항목(문서·사용자)만 고른다. 펼친 단락(data-sub)은 따로 고른다. 선택 해제는 모두 푼다.
    for (const btn of form.querySelectorAll("button[data-check]")) {
      btn.addEventListener("click", () => {
        for (const c of boxes()) {
          if (btn.dataset.check === "none") c.checked = false;
          else if (!c.hasAttribute("data-sub")) c.checked = true;
        }
        update();
      });
    }
    // 항목 펼치기(문서의 단락 목록): 한쪽 끝의 삼각형 단추. 스크립트가 없으면 단락이 늘 펼쳐져 있다.
    const expandButtons = () => form.querySelectorAll("button.mb-expand");
    const setOpen = (btn, open) => {
      const target = document.getElementById(btn.getAttribute("aria-controls"));
      if (!target) return;
      btn.setAttribute("aria-expanded", open ? "true" : "false");
      target.classList.toggle("mb-open", open);
    };
    for (const btn of expandButtons()) {
      btn.addEventListener("click", () => setOpen(btn, btn.getAttribute("aria-expanded") !== "true"));
    }
    for (const btn of form.querySelectorAll("button[data-expand]")) {
      btn.addEventListener("click", () => {
        const all = Array.from(expandButtons());
        const open = all.some((b) => b.getAttribute("aria-expanded") !== "true");
        for (const b of all) setOpen(b, open);
      });
    }
    form.addEventListener("change", update);
    update();
  }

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

  // 선택한 라디오 값(name 으로 찾는다). 선택이 없으면 기본값.
  const picked = (form, name, dflt) => { const r = form.querySelector('input[name="' + name + '"]:checked'); return r ? r.value : dflt; };

  // --- 키 파일 로그인: 패스프레이즈 또는 잠금 파일(두 번째 키 파일)로 연다 ---
  const loginForm = $("login-form");
  if (loginForm) {
    const method = () => picked(loginForm, "login-method", "passphrase");
    const syncLogin = () => {
      const f = method() === "file";
      $("pass-field").classList.toggle("mb-hidden", f);
      $("passphrase").required = !f;
      $("unlock-field").classList.toggle("mb-hidden", !f);
      $("unlockfile").required = f;
    };
    loginForm.addEventListener("change", async (ev) => {
      // 키 파일을 고르면 그 파일의 잠금 방식을 읽어 자동으로 맞춘다(평문 메타데이터만 읽음).
      if (ev.target.id === "keyfile" && ev.target.files[0]) {
        try {
          await loadWasm();
          const info = manakey.inspect(await ev.target.files[0].text());
          const r = loginForm.querySelector('input[name="login-method"][value="' + (info.unlock === "file" ? "file" : "passphrase") + '"]');
          if (r) r.checked = true;
        } catch (e) { /* 형식 오류는 로그인할 때 알린다 */ }
      }
      syncLogin();
    });
    syncLogin();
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
        const useFile = method() === "file";
        if ((info.unlock === "file") !== useFile) throw new Error(M("unlockmismatch", "이 키 파일은 다른 잠금 해제 방법을 씁니다."));
        const unlockText = useFile ? await $("unlockfile").files[0].text() : "";
        const ch = await api("/api/auth/challenge", { User: user, KeyID: info.kid });
        say("status", M("signing", "서명하는 중…"));
        // 개인키와 잠금 파일의 비밀은 WASM 메모리 밖으로 나가지 않음
        const sig = useFile ? manakey.signPair(keyText, unlockText, ch.message) : manakey.sign(keyText, pass.value, ch.message);
        pass.value = "";
        const res = await api("/api/auth/verify", { ID: ch.id, Signature: sig });
        location.assign(res.next || "/");
      } catch (e) {
        pass.value = "";
        const msg = /does not match/.test(e.message || "") ? M("unlockother", "잠금 파일이 이 키 파일의 짝이 아닙니다.") : e.message;
        say("status", M("loginfail", "로그인에 실패했습니다. ") + (msg && msg.length < 80 ? msg : ""));
      }
    });
  }

  // --- 마이페이지: 브라우저 안에서 키 생성 → 키 파일 내려받기 → 공개키만 등록 ---
  const kg = $("keygen-form");
  if (kg) {
    const p1 = $("kg-pass"), p2 = $("kg-pass2");
    const method = () => picked(kg, "kg-method", "passphrase");
    const syncKg = () => {
      const f = method() === "file";
      $("kg-pass-fields").classList.toggle("mb-hidden", f);
      p1.required = p2.required = !f;
      $("kg-file-note").classList.toggle("mb-hidden", !f);
    };
    kg.addEventListener("change", syncKg);
    syncKg();
    // 텍스트를 파일로 내려받는다. 같은 파일을 다시 받을 수 있게 주소를 돌려준다(페이지를 떠날 때까지 유지).
    const save = (text, name) => {
      const url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      return url;
    };
    const again = (url, name, label) => {
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.className = "mb-btn mb-ghost";
      a.textContent = label;
      $("kg-downloads").appendChild(a);
    };
    kg.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pair = method() === "file";
      if (!pair && p1.value !== p2.value) { say("kg-status", M("kgmismatch", "패스프레이즈 확인이 일치하지 않습니다.")); return; }
      try {
        say("kg-status", M("kgworking", "키를 만드는 중… (수 초 걸릴 수 있습니다)"));
        await loadWasm();
        const out = pair ? manakey.generatePair(kg.dataset.server, kg.dataset.user)
                         : manakey.generate(kg.dataset.server, kg.dataset.user, p1.value);
        p1.value = p2.value = "";
        const base = kg.dataset.user + "-" + out.kid.slice(0, 8);
        const keyURL = save(out.keyFile, base + ".mbkey");
        let unlockURL = "";
        if (pair) {
          // 브라우저가 연속 내려받기를 막을 수 있어 잠깐 뒤에 두 번째 파일을 받고, 다시 받기 단추도 남긴다.
          await new Promise((r) => setTimeout(r, 600));
          unlockURL = save(out.unlockFile, base + ".mbunlock");
        }
        await api("/api/me/keys", { PublicKey: out.publicKey, Label: $("kg-label").value });
        if (!pair) {
          URL.revokeObjectURL(keyURL);
          say("kg-status", M("kgdone", "키 파일을 내려받고 등록했습니다. 안전한 곳에 보관하세요."));
          setTimeout(() => location.assign("/me?ok=key-added"), 1500);
          return;
        }
        kg.classList.add("mb-hidden");
        say("kg-status", M("kgdone.pair", "키 파일과 잠금 파일을 내려받고 키를 등록했습니다. 두 파일을 따로 보관하세요."));
        const box = $("kg-downloads");
        box.classList.remove("mb-hidden");
        again(keyURL, base + ".mbkey", M("dl.key", "키 파일 다시 받기"));
        again(unlockURL, base + ".mbunlock", M("dl.unlock", "잠금 파일 다시 받기"));
        const done = document.createElement("a");
        done.href = "/me?ok=key-added";
        done.className = "mb-btn";
        done.textContent = M("dl.done", "다 받았어요");
        box.appendChild(done);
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
