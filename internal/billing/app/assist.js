"use strict";
// "Ask Securenetes": the assistant in the corner of the website and the dashboard. Every answer is put on the page
// as text (textContent), never as HTML. The conversation stays in this tab only (sessionStorage).
(() => {
  const KEY = "sn-assist";
  const STARTERS = ["How do I get started?", "My dashboard is empty", "Is it safe to run on production?", "Add the check to GitHub Actions"];
  let turns = [];
  try { turns = JSON.parse(sessionStorage.getItem(KEY) || "[]").slice(-20); } catch (e) { turns = []; }
  const save = () => { try { sessionStorage.setItem(KEY, JSON.stringify(turns.slice(-20))); } catch (e) { /* private mode */ } };

  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

  // `code` and **bold** become real elements; everything else stays text
  function rich(text) {
    const box = el("div", "sna-text");
    text.split(/\n{2,}/).forEach(par => {
      const p = el("p");
      par.split("\n").forEach((line, i) => {
        if (i) p.append(el("br"));
        line.split(/(`[^`]+`|\*\*[^*]+\*\*)/).forEach(part => {
          if (/^`[^`]+`$/.test(part)) p.append(el("code", "", part.slice(1, -1)));
          else if (/^\*\*[^*]+\*\*$/.test(part)) p.append(el("b", "", part.slice(2, -2)));
          else if (part.startsWith("SOLUTION:")) { p.append(el("b", "sna-sol", "SOLUTION:")); p.append(document.createTextNode(part.slice(9))); }
          else if (part) p.append(document.createTextNode(part));
        });
      });
      box.append(p);
    });
    return box;
  }

  const fab = el("button", "sna-fab");
  fab.type = "button";
  fab.setAttribute("aria-haspopup", "dialog");
  fab.setAttribute("aria-expanded", "false");
  fab.innerHTML = '<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16v11H9l-5 4V5Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M8.5 10.5h7M8.5 13h4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
  fab.append(el("span", "sna-long", "Ask Securenetes"), el("span", "sna-short", "Ask"));

  const panel = el("section", "sna-panel");
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-label", "Ask Securenetes");
  panel.hidden = true;
  const head = el("header", "sna-head");
  const title = el("div", "sna-title");
  title.append(el("b", "", "Ask Securenetes"), el("span", "", "Answers from the Securenetes guide, solution first"));
  const newBtn = el("button", "sna-icon", "New"); newBtn.type = "button"; newBtn.title = "Start a new conversation";
  const closeBtn = el("button", "sna-icon", "\u2715"); closeBtn.type = "button"; closeBtn.setAttribute("aria-label", "Close");
  head.append(title, newBtn, closeBtn);
  const log = el("div", "sna-log"); log.setAttribute("aria-live", "polite");
  const form = el("form", "sna-form");
  const input = el("textarea", "sna-input");
  input.rows = 1; input.maxLength = 1000; input.placeholder = "Ask anything: setup, a bug, an error…";
  input.setAttribute("aria-label", "Your question");
  const send = el("button", "sna-send", "Ask"); send.type = "submit";
  form.append(input, send);
  const foot = el("p", "sna-foot", "Never paste a key or a password here. Stuck? Write to mhdali@storive.in.");
  panel.append(head, log, form, foot);
  document.body.append(fab, panel);

  function chips(list, cls) {
    const row = el("div", "sna-chips " + (cls || ""));
    list.forEach(q => { const b = el("button", "sna-chip", q); b.type = "button"; b.addEventListener("click", () => ask(q)); row.append(b); });
    return row;
  }
  function bubble(t) {
    const b = el("div", "sna-msg " + (t.role === "user" ? "me" : "bot"));
    if (t.role === "user") { b.textContent = t.text; return b; }
    b.append(rich(t.text));
    const meta = el("div", "sna-meta");
    const mode = { ai: "AI answer from the guide", guide: "From the guide", contact: "A person will answer", error: "Not answered" }[t.mode] || "";
    if (mode) meta.append(el("span", "sna-mode " + (t.mode || ""), mode));
    if (t.sources && t.sources.length) meta.append(el("span", "sna-src", t.sources[0]));
    b.append(meta);
    if (t.next && t.next.length) b.append(chips(t.next, "next"));
    return b;
  }
  function draw() {
    while (log.firstChild) log.removeChild(log.firstChild);
    if (!turns.length) {
      const hi = el("div", "sna-hello");
      hi.append(el("b", "", "Hi! What do you need?"), el("span", "", "Ask about getting started, a bug, an error or your dashboard. English or Hinglish both work."));
      log.append(hi, chips(STARTERS));
    }
    let last = null;
    turns.forEach(t => { last = bubble(t); log.append(last); });
    // a long answer is read from its start
    if (last && !last.classList.contains("me")) log.scrollTop = Math.max(0, last.offsetTop - log.offsetTop - 8);
    else log.scrollTop = log.scrollHeight;
  }

  let busy = false;
  async function ask(q) {
    q = (q || "").trim();
    if (!q || busy) return;
    busy = true; send.disabled = true; input.value = ""; grow();
    const history = turns.slice(-6).map(t => ({ role: t.role, text: t.text }));
    turns.push({ role: "user", text: q }); draw();
    const wait = el("div", "sna-msg bot sna-typing"); wait.append(el("i"), el("i"), el("i")); wait.setAttribute("aria-label", "Answering");
    log.append(wait); log.scrollTop = log.scrollHeight;
    try {
      const r = await fetch("/v1/assist", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question: q, history }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || "The assistant is not answering right now.");
      turns.push({ role: "assistant", text: j.answer, mode: j.mode, sources: (j.sources || []).map(s => s.title), next: j.next || [] });
    } catch (e) {
      turns.push({ role: "assistant", mode: "error", text: "SOLUTION: " + e.message + " Write to mhdali@storive.in and a person will answer." });
    }
    busy = false; send.disabled = false; save(); draw(); input.focus();
  }

  function grow() { input.style.height = "auto"; input.style.height = Math.min(input.scrollHeight, 140) + "px"; }
  function open(q) {
    panel.hidden = false; fab.setAttribute("aria-expanded", "true"); fab.classList.add("on"); draw(); input.focus();
    if (q) ask(q);
  }
  function close() { panel.hidden = true; fab.setAttribute("aria-expanded", "false"); fab.classList.remove("on"); fab.focus(); }
  fab.addEventListener("click", () => panel.hidden ? open() : close());
  closeBtn.addEventListener("click", close);
  newBtn.addEventListener("click", () => { turns = []; save(); draw(); input.focus(); });
  form.addEventListener("submit", ev => { ev.preventDefault(); ask(input.value); });
  input.addEventListener("input", grow);
  input.addEventListener("keydown", ev => { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); ask(input.value); } });
  panel.addEventListener("keydown", ev => { if (ev.key === "Escape") close(); });

  // the dashboard's setup guide opens the assistant on a step
  window.SNAssist = { open };
})();
