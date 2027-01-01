// manaboard 편집기: 원문 / WYSIWYG / 미리보기 3가지 모드.
// - WYSIWYG 는 자체 문법 ↔ DOM 을 이 파일 안에서 변환한다(createElement 만 사용, innerHTML 없음).
//   다이어그램·데이터 시각화·원시 HTML 펜스와 임베딩은 "섬(island)"으로 원문을 그대로 보존한다.
// - 미리보기는 서버가 sanitize 한 HTML 을 Trusted Types 정책 "manaboard" 로만 넣는다.
"use strict";

(() => {
  const area = document.querySelector('textarea[data-editor="doc"]');
  if (!area) return;
  const M = window.mbMsg || ((k, f) => f);
  const form = area.form;
  const box = area.closest(".mb-editor");
  const previewURL = box.dataset.preview;
  const idInput = form.querySelector('input[name="id"]');
  const policy = window.trustedTypes ? trustedTypes.createPolicy("manaboard", { createHTML: (s) => s }) : { createHTML: (s) => s };

  // --- UI ---
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v; else n.setAttribute(k, v);
    }
    for (const k of kids) n.append(k);
    return n;
  };
  const tabs = el("div", { class: "mb-toolbar", role: "tablist" });
  const modes = { source: "원문", wysiwyg: "WYSIWYG", preview: "미리보기" };
  const tabBtns = {};
  for (const [m, label] of Object.entries(modes)) {
    tabBtns[m] = el("button", { type: "button", role: "tab", text: label });
    tabBtns[m].addEventListener("click", () => setMode(m));
    tabs.append(tabBtns[m]);
  }
  const tools = el("div", { class: "mb-toolbar mb-hidden", "aria-label": "서식" });
  const wys = el("div", { class: "mb-wysiwyg mb-hidden", contenteditable: "true", role: "textbox", "aria-multiline": "true", "aria-label": "문서 편집" });
  const prev = el("div", { class: "mb-preview mb-hidden", "aria-live": "polite" });
  box.prepend(tabs);
  box.append(tools, wys, prev);

  const cmd = (label, title, fn) => { const b = el("button", { type: "button", title, "aria-label": title, text: label }); b.addEventListener("click", () => { wys.focus(); fn(); }); tools.append(b); };
  const exec = (c, v) => document.execCommand(c, false, v);
  cmd("B", "굵게", () => exec("bold"));
  cmd("I", "기울임", () => exec("italic"));
  cmd("S", "취소선", () => exec("strikeThrough"));
  cmd("`", "코드", () => wrapSelection("code"));
  cmd("H2", "제목 2", () => exec("formatBlock", "h2"));
  cmd("H3", "제목 3", () => exec("formatBlock", "h3"));
  cmd("¶", "문단", () => exec("formatBlock", "p"));
  cmd("•", "목록", () => exec("insertUnorderedList"));
  cmd("1.", "번호 목록", () => exec("insertOrderedList"));
  cmd("❝", "인용", () => exec("formatBlock", "blockquote"));
  cmd("[[ ]]", "문서 링크", () => {
    const t = prompt(M("link.prompt", "링크할 문서 ID (예: 문서#단락)"));
    if (t) insertNode(el("a", { "data-wiki": t, href: "#", text: t }));
  });
  cmd("🔗", "외부 링크", () => {
    const u = prompt(M("url.prompt", "주소 (https://…)"));
    if (u && /^(https?:|mailto:)/i.test(u)) exec("createLink", u);
  });
  cmd("—", "구분선", () => exec("insertHorizontalRule"));
  cmd("표", "표 넣기", () => insertNode(tableNode([["제목1", "제목2"], ["", ""]])));

  function wrapSelection(tag) {
    const sel = getSelection();
    if (!sel.rangeCount) return;
    const r = sel.getRangeAt(0);
    const n = el(tag);
    n.append(r.extractContents());
    r.insertNode(n);
  }
  function insertNode(n) {
    const sel = getSelection();
    if (!sel.rangeCount || !wys.contains(sel.anchorNode)) { wys.append(n); return; }
    const r = sel.getRangeAt(0);
    r.deleteContents();
    r.insertNode(n);
  }

  let mode = "source";
  async function setMode(m) {
    if (m === mode) return;
    if (mode === "wysiwyg") area.value = domToMarkup(wys);
    mode = m;
    for (const [k, b] of Object.entries(tabBtns)) { b.classList.toggle("mb-on", k === m); b.setAttribute("aria-selected", String(k === m)); }
    area.classList.toggle("mb-hidden", m !== "source");
    area.closest("label").classList.toggle("mb-hidden", m !== "source");
    wys.classList.toggle("mb-hidden", m !== "wysiwyg");
    tools.classList.toggle("mb-hidden", m !== "wysiwyg");
    prev.classList.toggle("mb-hidden", m !== "preview");
    if (m === "wysiwyg") { wys.replaceChildren(...markupToDom(area.value)); }
    if (m === "preview") await preview();
  }
  tabBtns.source.classList.add("mb-on");
  for (const [k, b] of Object.entries(tabBtns)) b.setAttribute("aria-selected", String(k === "source"));
  form.addEventListener("submit", () => { if (mode === "wysiwyg") area.value = domToMarkup(wys); });

  async function preview() {
    prev.textContent = M("rendering", "렌더링 중…");
    try {
      const doc = idInput ? idInput.value : new URL(previewURL, location.href).searchParams.get("doc");
      const r = await fetch("/api/preview", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ Doc: doc || "", Content: area.value }) });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error);
      prev.innerHTML = policy.createHTML(d.html); // 서버 sanitizer 출력만
    } catch (e) {
      prev.textContent = "미리보기 실패: " + e.message;
    }
  }

  // --- 문법 → DOM (WYSIWYG 용 부분 해석기) ---
  function inline(text, parent) {
    // 처리: **굵게** *기울임* ~~취소~~ ==강조== `코드` [[문서|글]] [글](주소). 나머지는 텍스트.
    const re = /(\*\*([^*]+)\*\*|~~([^~]+)~~|==([^=]+)==|`([^`]+)`|\[\[([^\]|]+)(?:\|([^\]]*))?\]\]|\[([^\]]+)\]\(((?:https?|mailto):[^)\s]+)\)|\*([^*\s][^*]*)\*)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) parent.append(text.slice(last, m.index));
      if (m[2] !== undefined) { const b = el("strong"); inline(m[2], b); parent.append(b); }
      else if (m[3] !== undefined) { const b = el("del"); inline(m[3], b); parent.append(b); }
      else if (m[4] !== undefined) { const b = el("mark"); inline(m[4], b); parent.append(b); }
      else if (m[5] !== undefined) parent.append(el("code", { text: m[5] }));
      else if (m[6] !== undefined) parent.append(el("a", { href: "#", "data-wiki": m[6], text: m[7] || m[6] }));
      else if (m[8] !== undefined) { const a = el("a", { href: m[9] }); inline(m[8], a); parent.append(a); }
      else if (m[10] !== undefined) { const b = el("em"); inline(m[10], b); parent.append(b); }
      last = re.lastIndex;
    }
    if (last < text.length) parent.append(text.slice(last));
  }

  function island(src, label) {
    const n = el("div", { class: "mb-island", contenteditable: "false", "data-src": src, title: "원문 모드에서 편집하세요" });
    n.append(el("small", { text: label }), el("pre", { text: src }));
    return n;
  }

  function tableNode(rows) {
    const t = el("table"), thead = el("thead"), tbody = el("tbody");
    rows.forEach((r, i) => {
      const tr = el("tr");
      r.forEach((c) => { const cell = el(i === 0 ? "th" : "td"); inline(c, cell); tr.append(cell); });
      (i === 0 ? thead : tbody).append(tr);
    });
    t.append(thead, tbody);
    return t;
  }

  function markupToDom(src) {
    const lines = src.replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0;
    const listStack = [];
    const closeLists = () => { listStack.length = 0; };
    while (i < lines.length) {
      const line = lines[i], t = line.trim();
      let m;
      if (t === "") { closeLists(); i++; continue; }
      if ((m = t.match(/^(`{3,}|~{3,})(.*)$/))) {
        const fence = m[1], info = m[2].trim();
        const body = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith(fence)) body.push(lines[i++]);
        i++;
        const src = fence + info + "\n" + body.join("\n") + "\n" + fence;
        if (info === "" || /^[a-z0-9+.-]+$/i.test(info) && !/-(tree|graph)$|^(chart|flow|venn|er|html)$/.test(info)) {
          const pre = el("pre", { "data-lang": info }); pre.append(el("code", { text: body.join("\n") })); out.push(pre);
        } else out.push(island(src, "블록: " + info));
        closeLists();
        continue;
      }
      if ((m = t.match(/^(#{1,6})\s+(.*?)(?:\s+\{#([A-Za-z0-9_-]+)\})?\s*#*$/))) {
        const h = el("h" + m[1].length); if (m[3]) h.dataset.id = m[3]; inline(m[2], h); out.push(h); closeLists(); i++; continue;
      }
      if (/^\{\{.+\}\}$/.test(t) || /^\[TOC\]$/i.test(t)) { out.push(island(t, "임베딩/목차")); closeLists(); i++; continue; }
      if (/^(-\s*){3,}$/.test(t)) { out.push(el("hr")); closeLists(); i++; continue; }
      if (t.startsWith(">")) {
        const q = el("blockquote");
        while (i < lines.length && lines[i].trim().startsWith(">")) { const p = el("p"); inline(lines[i].trim().replace(/^>\s?/, ""), p); q.append(p); i++; }
        out.push(q); closeLists(); continue;
      }
      if (t.includes("|") && i + 1 < lines.length && /^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/.test(lines[i + 1].trim())) {
        const rows = [];
        const split = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        rows.push(split(lines[i])); i += 2;
        while (i < lines.length && lines[i].includes("|") && lines[i].trim()) rows.push(split(lines[i++]));
        out.push(tableNode(rows)); closeLists(); continue;
      }
      if ((m = line.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/))) {
        const depth = Math.floor(m[1].replace(/\t/g, "    ").length / 2);
        const tag = /\d/.test(m[2]) ? "ol" : "ul";
        while (listStack.length > depth + 1) listStack.pop();
        let list = listStack[depth];
        if (!list || list.tagName.toLowerCase() !== tag) {
          list = el(tag);
          if (depth === 0) out.push(list); else if (listStack[depth - 1]) (listStack[depth - 1].lastElementChild || listStack[depth - 1]).append(list); else out.push(list);
          listStack[depth] = list; listStack.length = depth + 1;
        }
        const li = el("li"); inline(m[3], li); list.append(li); i++; continue;
      }
      const p = el("p");
      const para = [];
      while (i < lines.length && lines[i].trim() !== "" && !/^(#{1,6}\s|>|```|~~~|[-*+]\s|\d+[.)]\s|\{\{)/.test(lines[i].trim())) para.push(lines[i++]);
      if (para.length === 0) para.push(lines[i++]);
      // 줄 끝의 `\` 나 공백 두 칸은 강제 줄바꿈, 그 밖의 줄바꿈은 원문 모양을 지키는 "부드러운" 줄바꿈.
      let hard = false;
      para.forEach((raw, k) => {
        if (k) p.append(hard ? el("br") : el("br", { "data-soft": "1" }));
        let l = raw.trim();
        hard = /  $/.test(raw) || (/\\$/.test(l) && !/\\\\$/.test(l));
        if (hard && l.endsWith("\\")) l = l.slice(0, -1);
        inline(l, p);
      });
      out.push(p); closeLists();
    }
    return out;
  }

  // --- DOM → 문법 ---
  function inl(node) {
    let s = "";
    for (const n of node.childNodes) {
      if (n.nodeType === Node.TEXT_NODE) { s += n.nodeValue.replace(/([\\`*_~=[\]|<>{}])/g, "\\$1"); continue; }
      if (n.nodeType !== Node.ELEMENT_NODE) continue;
      const tag = n.tagName.toLowerCase(), inner = inl(n);
      if (tag === "strong" || tag === "b") s += "**" + inner + "**";
      else if (tag === "em" || tag === "i") s += "*" + inner + "*";
      else if (tag === "del" || tag === "s" || tag === "strike") s += "~~" + inner + "~~";
      else if (tag === "mark") s += "==" + inner + "==";
      else if (tag === "code") s += "`" + n.textContent + "`";
      else if (tag === "br") s += n.dataset.soft ? "\n" : "\\\n";
      else if (tag === "a" && n.dataset.wiki) s += n.textContent === n.dataset.wiki ? "[[" + n.dataset.wiki + "]]" : "[[" + n.dataset.wiki + "|" + n.textContent + "]]";
      else if (tag === "a") s += "[" + inner + "](" + n.getAttribute("href") + ")";
      else s += inner;
    }
    return s;
  }
  function block(n, indent = "") {
    if (n.nodeType === Node.TEXT_NODE) return n.nodeValue.trim() ? n.nodeValue.trim() + "\n\n" : "";
    if (n.nodeType !== Node.ELEMENT_NODE) return "";
    const tag = n.tagName.toLowerCase();
    if (n.classList.contains("mb-island")) return n.dataset.src + "\n\n";
    if (/^h[1-6]$/.test(tag)) return "#".repeat(+tag[1]) + " " + inl(n) + (n.dataset.id ? " {#" + n.dataset.id + "}" : "") + "\n\n";
    if (tag === "p" || tag === "div") return inl(n) + "\n\n";
    if (tag === "hr") return "---\n\n";
    if (tag === "pre") return "```" + (n.dataset.lang || "") + "\n" + n.textContent + "\n```\n\n";
    if (tag === "blockquote") return Array.from(n.childNodes).map((c) => block(c)).join("").trim().split("\n").map((l) => "> " + l).join("\n") + "\n\n";
    if (tag === "ul" || tag === "ol") {
      let k = 1, s = "";
      for (const li of n.children) {
        const sub = Array.from(li.children).filter((c) => /^(ul|ol)$/i.test(c.tagName));
        const clone = li.cloneNode(true);
        clone.querySelectorAll("ul,ol").forEach((x) => x.remove());
        s += indent + (tag === "ol" ? k++ + ". " : "- ") + inl(clone) + "\n";
        for (const x of sub) s += block(x, indent + "  ").replace(/\n\n$/, "\n");
      }
      return s + (indent ? "" : "\n");
    }
    if (tag === "table") {
      const rows = Array.from(n.querySelectorAll("tr")).map((tr) => Array.from(tr.children).map((c) => inl(c).replace(/\|/g, "\\|")));
      if (!rows.length) return "";
      return "| " + rows[0].join(" | ") + " |\n|" + rows[0].map(() => "---").join("|") + "|\n" + rows.slice(1).map((r) => "| " + r.join(" | ") + " |").join("\n") + "\n\n";
    }
    return inl(n) + "\n\n";
  }
  function domToMarkup(root) {
    return Array.from(root.childNodes).map((n) => block(n)).join("").replace(/\n{3,}/g, "\n\n").trim() + "\n";
  }
})();
