"use strict";
// Securenetes team dashboard. Every value from the server is put on the page as text (textContent, SVG text
// nodes), never as HTML. The session is an httpOnly cookie: this script never sees a key or a token except the
// one the user types to sign in and a new member's token shown once.
(() => {
  const $ = id => document.getElementById(id);
  const SEV = ["critical", "high", "medium", "low", "info"];
  const SEVCOL = { critical: "#e11d48", high: "#f97316", medium: "#f59e0b", low: "#3b82f6", info: "#94a3b8" };
  const S = { me: null, sources: [], source: null, report: null, view: "overview", node: null };
  const SVGNS = "http://www.w3.org/2000/svg";

  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function sv(tag, attrs, text) { const e = document.createElementNS(SVGNS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (text !== undefined) e.textContent = text; return e; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function say(id, text, kind) { const m = $(id); m.className = "msg " + (kind || ""); m.textContent = text || ""; }
  const ist = { timeZone: "Asia/Kolkata", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" };
  function when(unix) { return unix ? new Date(unix * 1000).toLocaleString("en-IN", ist) : "never"; }
  function ago(unix) {
    if (!unix) return "never";
    const s = Math.max(0, Date.now() / 1000 - unix);
    if (s < 90) return "just now";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    if (s < 129600) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " days ago";
  }

  // Loading is always visible: the thin bar at the top runs while any request is open, and a button that started
  // a request shows a spinner and its own "…ing" text until the answer comes back.
  let inflight = 0;
  function track(d) { inflight = Math.max(0, inflight + d); $("busybar").hidden = inflight === 0; }
  function busy(btn, text) {
    const label = btn.textContent;
    btn.disabled = true; btn.classList.add("busy"); btn.setAttribute("aria-busy", "true");
    clear(btn).append(el("span", "spin", ""), document.createTextNode(text));
    return () => { btn.disabled = false; btn.classList.remove("busy"); btn.removeAttribute("aria-busy"); btn.textContent = label; };
  }
  function boot(title, sub) {
    $("boot").hidden = false; $("boottitle").textContent = title; $("bootsub").textContent = sub;
    clearTimeout(boot.slow);
    boot.slow = setTimeout(() => { $("bootsub").textContent = "Taking longer than usual: a slow network. This page keeps going on its own."; }, 8000);
  }
  function unboot() { clearTimeout(boot.slow); $("boot").hidden = true; }

  async function call(path, body) {
    const opt = body === undefined ? { credentials: "same-origin" } :
      { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
    track(1);
    let r;
    try { r = await fetch(path, opt); }
    catch (e) { track(-1); throw new Error("No connection to the server. Check your internet and try again."); }
    const j = await r.json().catch(() => ({}));
    track(-1);
    if (r.status === 401 && path !== "/app/login") { showSignIn(); throw new Error("Sign in again."); }
    if (!r.ok) throw new Error(j.error || ("The server answered " + r.status + "."));
    return j;
  }

  // ---------- sign in ----------
  function showSignIn(msg) {
    unboot();
    $("app").hidden = true; $("plan").hidden = true; $("signout").hidden = true; $("company").textContent = "";
    $("signin").hidden = false; say("signinmsg", msg || "", msg ? "err" : ""); $("secret").focus();
  }
  $("signinform").addEventListener("submit", async ev => {
    ev.preventDefault();
    const secret = $("secret").value.trim();
    if (!/^sn[km]_/.test(secret)) return say("signinmsg", "A company key starts with snk_, a team token with snm_.", "err");
    say("signinmsg", "");
    const done = busy($("signinbtn"), "Signing in…");
    try {
      await call("/app/login", { secret });
      $("secret").value = ""; done();
      $("signin").hidden = true; boot("Opening your dashboard", "Signed in. Loading your company's checks…");
      start();
    } catch (e) { done(); say("signinmsg", e.message, "err"); }
  });
  $("signout").addEventListener("click", async () => { if (es) { es.close(); es = null; } $("live").hidden = true; try { await call("/app/logout", {}); } catch (e) {} showSignIn(); });

  // ---------- a new company key (owner) ----------
  // Two steps, so one stray click never stops a key that CI and machines are using.
  function newKey(box, btn) {
    if (btn.dataset.armed !== "1") {
      btn.dataset.armed = "1";
      btn.textContent = "Yes, stop the old key and make a new one";
      box.append(el("span", "sub", " The old key stops at once on every machine and in CI."));
      return;
    }
    btn.disabled = true;
    call("/app/api/key/rotate", {}).then(j => {
      const out = el("div", "newkey");
      out.append(el("b", "", "Your new company key (shown once):"));
      out.append(el("code", "cmd", j.key));
      out.append(el("span", "sub", "Put it in `securenetes license login` on each machine and in CI as SECURENETES_API_KEY."));
      box.append(out);
      btn.remove();
    }).catch(e => { btn.disabled = false; box.append(el("span", "sub", e.message)); });
  }

  // ---------- frame ----------
  function setView(v) {
    S.view = v;
    document.querySelectorAll("nav.rail button").forEach(b => b.setAttribute("aria-current", b.dataset.view === v ? "page" : "false"));
    document.querySelectorAll("[data-panel]").forEach(p => { p.hidden = p.dataset.panel !== v; });
    if (v === "graph") drawGraph();
    if (v === "holes") drawHoles();
    if (v === "team") loadTeam();
    if (v === "activity") loadActivity();
    if (v === "billing") loadBilling();
    if (v === "setup") drawSetup();
    if (v === "connect") drawConnect();
  }
  document.querySelectorAll("nav.rail button").forEach(b => b.addEventListener("click", () => setView(b.dataset.view)));

  function drawPlan() {
    const st = S.me.status, p = clear($("plan"));
    p.append(el("b", "", st.plan === "free" ? "Free" : st.plan[0].toUpperCase() + st.plan.slice(1)));
    if (st.state === "active") {
      p.append(el("span", "left num" + (st.renew_soon ? " soon" : ""), st.days_remaining + (st.days_remaining === 1 ? " day left" : " days left")));
    } else if (st.state !== "free") {
      p.append(el("span", "left soon", st.state === "grace" ? "renew now" : st.state));
    }
    p.hidden = false; $("signout").hidden = false;
    $("company").textContent = S.me.company + " · " + (S.me.role === "owner" ? "owner" : S.me.who + ", " + S.me.role);
    const n = clear($("notice"));
    if (st.renew_soon || st.state === "expired" || st.state === "revoked") {
      const box = el("div", "notice " + (st.state === "expired" || st.state === "revoked" ? "bad" : "warn"));
      box.append(el("span", "", st.message));
      if (S.me.role === "owner") { const a = el("a", "", "Renew"); a.href = "/pay"; box.append(a); }
      n.append(box);
    } else if (st.trial) {
      const box = el("div", "notice warn");
      box.append(el("span", "", st.message));
      if (S.me.role === "owner") { const a = el("a", "", "Buy now"); a.href = "/pay"; box.append(a); }
      n.append(box);
    } else if (st.state === "free" && S.me.open) {
      const box = el("div", "notice");
      box.append(el("span", "", "Securenetes is free for everyone right now: every feature, no limits."));
      if (S.me.role === "owner") {
        const b = el("button", "plain", "Make a new company key"); b.type = "button";
        b.addEventListener("click", () => newKey(box, b));
        box.append(b);
        if (location.hash === "#key") setTimeout(() => b.focus(), 0);
      }
      n.append(box);
    } else if (st.state === "free" && S.me.role === "owner") {
      const box = el("div", "notice warn");
      box.append(el("span", "", "Free shows the newest report and a day of history. A plan keeps the guard on, a team, and months of history."));
      const a = el("a", "", "See plans"); a.href = "/pay"; box.append(a);
      n.append(box);
    }
  }

  // ---------- overview ----------
  function total(c) { return SEV.reduce((s, k) => s + (c[k] || 0), 0); }
  function drawOverview() {
    const all = { critical: 0, high: 0, locked: 0, sources: S.sources.length };
    S.sources.forEach(s => { all.critical += s.counts.critical; all.high += s.counts.high; all.locked += s.locked; });
    const post = clear($("posture"));
    [["crit", all.critical, "critical bugs open"], ["hi", all.high, "high bugs open"], ["ok", all.locked, "bugs locked shut"],
     ["", all.sources, all.sources === 1 ? "repo or cluster watched" : "repos and clusters watched"]].forEach(([c, v, l]) => {
      const d = el("div", c + (v === 0 && c !== "ok" ? " none" : "")); d.append(el("b", "num", String(v)), el("span", "", l)); post.append(d); // zero bugs is good news, not red
    });
    const tb = clear($("sources"));
    if (!S.sources.length) {
      const tr = el("tr"), td = el("td"); td.colSpan = 4; td.className = "empty";
      td.append(el("b", "", "No report yet."));
      const p = el("p", "", "Turn the guard on in a repo and every change sends its check here:");
      const c1 = el("code", "cmd", "securenetes guard on .\n# in CI: set the secret SECURENETES_API_KEY to your company key");
      const p2 = el("p", "", "Or send one check from your machine:");
      const c2 = el("code", "cmd", "securenetes license login\nsecurenetes report --k8s . --cicd . --deps . --push");
      const g = el("button", "go", "Connect your infrastructure"); g.type = "button"; g.addEventListener("click", () => setView("connect"));
      const g2 = el("button", "ghost", "Open the setup guide"); g2.type = "button"; g2.addEventListener("click", () => setView("setup"));
      const row = el("div", "stepacts"); row.append(g, g2);
      td.append(p, c1, p2, c2, row); tr.append(td); tb.append(tr);
      clear($("trend")); return;
    }
    S.sources.forEach(s => {
      const tr = el("tr", "pick"); tr.tabIndex = 0; tr.setAttribute("aria-selected", String(s.source === S.source));
      const a = el("td"); a.append(el("div", "src", s.source), el("div", "sub mono", s.commit ? s.commit.slice(0, 10) : "no commit"));
      const b = el("td"), bar = el("div", "bar"), t = total(s.counts);
      SEV.forEach(k => { if (s.counts[k]) { const i = el("i", "c-" + k); i.style.width = (100 * s.counts[k] / t) + "%"; i.title = s.counts[k] + " " + k; bar.append(i); } });
      const tally = el("div", "tally num");
      ["critical", "high", "medium", "low"].forEach(k => { const x = el("span"); x.append(el("b", "", String(s.counts[k])), document.createTextNode(" " + k)); tally.append(x); });
      b.append(t ? bar : el("span", "sub", "no open bugs"), tally);
      const c = el("td", "num hide-sm", String(s.locked));
      const d = el("td"); d.append(el("div", "", ago(s.last_at)), el("div", "sub", when(s.last_at)));
      tr.append(a, b, c, d);
      const pick = () => choose(s.source);
      tr.addEventListener("click", pick);
      tr.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
      tb.append(tr);
    });
    drawTrend();
  }

  function drawTrend() {
    const s = S.sources.find(x => x.source === S.source), box = clear($("trend"));
    $("trendtitle").textContent = "Open bugs over time" + (s ? ": " + s.source : "");
    if (!s) return;
    const pts = s.trend, W = 760, H = 220, L = 34, R = 10, T = 10, B = 26;
    const max = Math.max(1, ...pts.map(p => p.critical + p.high + p.medium + p.low));
    const svg = sv("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Open bugs over time for " + s.source });
    const x = i => pts.length === 1 ? (L + W - R) / 2 : L + i * (W - L - R) / (pts.length - 1);
    const y = v => T + (H - T - B) * (1 - v / max);
    [0, Math.ceil(max / 2), max].forEach(v => {
      svg.append(sv("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "#e7eaf3" }));
      svg.append(sv("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: "#64748b" }, String(v)));
    });
    // stacked areas, worst on top
    const layers = ["low", "medium", "high", "critical"];
    let base = pts.map(() => 0);
    layers.forEach(k => {
      const top = pts.map((p, i) => base[i] + p[k]);
      if (top.some((v, i) => v !== base[i])) {
        let d = "M" + pts.map((p, i) => x(i) + "," + y(top[i])).join(" L");
        d += " L" + pts.map((p, i) => x(pts.length - 1 - i) + "," + y(base[pts.length - 1 - i])).join(" L") + " Z";
        svg.append(sv("path", { d, fill: SEVCOL[k], "fill-opacity": 0.85 }));
      }
      base = top;
    });
    if (pts.length === 1) svg.append(sv("text", { x: W / 2, y: H - 6, "text-anchor": "middle", "font-size": 11, fill: "#64748b" }, "one check so far: the trend grows with every check"));
    else {
      svg.append(sv("text", { x: L, y: H - 6, "font-size": 11, fill: "#64748b" }, when(pts[0].at)));
      svg.append(sv("text", { x: W - R, y: H - 6, "text-anchor": "end", "font-size": 11, fill: "#64748b" }, when(pts[pts.length - 1].at)));
    }
    box.append(svg);
  }

  async function choose(source) {
    S.source = source; S.node = null;
    const s = S.sources.find(x => x.source === source);
    S.report = s ? await call("/app/api/report?id=" + encodeURIComponent(s.report_id)) : null;
    const open = S.report ? S.report.findings.length : 0;
    $("holecount").textContent = open ? String(open) : "";
    drawMode();
    drawOverview();
    if (S.view === "graph") drawGraph();
    if (S.view === "holes") drawHoles();
  }

  // ---------- attack graph ----------
  function short(id) { const p = id.split("/"); return p[p.length - 1] || id; }
  function kindOf(id, kind) { return kind || (id.includes("/") ? id.split("/")[0] : id); }

  function drawGraph() {
    const box = clear($("graph")), chokes = clear($("chokes"));
    $("nodecard").hidden = true;
    const g = S.report && S.report.graph;
    $("graphlede").hidden = !g;
    if (!g || !g.nodes.length) {
      const d = el("div", "empty");
      d.append(el("b", "", S.report ? "No Kubernetes map in this report." : "No report yet."),
        el("p", "", "The attack graph comes from Kubernetes manifests: send a check with --k8s PATH --push."));
      box.append(d); chokes.append(el("li", "sub", "Nothing to cut yet."));
      return;
    }
    const onPath = new Set(), pathEdge = new Set();
    g.paths.forEach(p => p.forEach((n, i) => { onPath.add(n); if (i) pathEdge.add(p[i - 1] + "\u0000" + n); }));
    const cut = new Set(g.choke.map(c => c.src + "\u0000" + c.dst));
    // keep the graph readable: nodes on a path, plus their direct neighbours
    const keep = new Set(onPath);
    g.edges.forEach(e => { if (onPath.has(e.src) || onPath.has(e.dst)) { keep.add(e.src); keep.add(e.dst); } });
    if (!keep.size) g.nodes.slice(0, 60).forEach(n => keep.add(n.id));
    const nodes = g.nodes.filter(n => keep.has(n.id));
    const edges = g.edges.filter(e => keep.has(e.src) && keep.has(e.dst));
    // columns by the longest way in from the internet, so every edge on a path runs left to right; the data and
    // powers an attacker is after sit in the last column
    const col = {};
    const roots = nodes.filter(n => n.id === "internet" || /internet/i.test(n.kind)).map(n => n.id);
    roots.forEach(r => { col[r] = 0; });
    for (let round = 0; round < nodes.length; round++) {
      let moved = false;
      edges.forEach(e => {
        if (col[e.src] !== undefined && (col[e.dst] === undefined || col[e.dst] < col[e.src] + 1) && col[e.src] + 1 < nodes.length) {
          col[e.dst] = col[e.src] + 1; moved = true;
        }
      });
      if (!moved) break;
    }
    const targetsEnd = new Set(g.paths.map(p => p[p.length - 1]));
    let maxc = Math.max(0, ...Object.values(col));
    nodes.forEach(n => { if (col[n.id] === undefined) col[n.id] = maxc + 1; });
    maxc = Math.max(0, ...Object.values(col));
    targetsEnd.forEach(id => { if (col[id] !== undefined && col[id] > 0) col[id] = maxc; });
    const cols = {};
    nodes.forEach(n => (cols[col[n.id]] = cols[col[n.id]] || []).push(n));
    const NW = 176, NH = 46, GX = 70, GY = 18, P = 20;
    const pos = {};
    let H = 0;
    Object.keys(cols).sort((a, b) => a - b).forEach((c, ci) => {
      cols[c].sort((a, b) => (onPath.has(b.id) - onPath.has(a.id)) || a.id.localeCompare(b.id));
      cols[c].forEach((n, i) => { pos[n.id] = { x: P + ci * (NW + GX), y: P + i * (NH + GY) }; });
      H = Math.max(H, P * 2 + cols[c].length * (NH + GY));
    });
    const W = P * 2 + Object.keys(cols).length * (NW + GX) - GX;
    const svg = sv("svg", { viewBox: `0 0 ${W} ${Math.max(H, 160)}`, role: "img",
      "aria-label": "Attack graph: " + g.paths.length + " attack paths, " + g.choke.length + " cut points" });
    const defs = sv("defs");
    [["a", "#a3acc2"], ["ap", "#f97316"], ["ac", "#0a0a0a"]].forEach(([id, c]) => {
      const m = sv("marker", { id, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 9, markerHeight: 9, markerUnits: "userSpaceOnUse", orient: "auto-start-reverse" });
      m.append(sv("path", { d: "M0,0 L10,5 L0,10 z", fill: c })); defs.append(m);
    });
    svg.append(defs);
    edges.forEach(e => {
      const a = pos[e.src], b = pos[e.dst]; if (!a || !b) return;
      const k = e.src + "\u0000" + e.dst, isCut = cut.has(k), isPath = pathEdge.has(k);
      const x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2;
      const back = x2 <= x1;
      const d = back ? `M${a.x + NW / 2},${a.y + NH} C${a.x + NW / 2},${a.y + NH + 40} ${b.x + NW / 2},${b.y + NH + 40} ${b.x + NW / 2},${b.y + NH}`
        : `M${x1},${y1} C${x1 + GX / 2},${y1} ${x2 - GX / 2},${y2} ${x2},${y2}`;
      const p = sv("path", { d, class: "edge" + (isPath ? " on-path" : "") + (isCut ? " cut" : ""),
        "marker-end": "url(#" + (isCut ? "ac" : isPath ? "ap" : "a") + ")" });
      p.append(sv("title", {}, e.src + " → " + e.dst + " (" + e.label + ")" + (isCut ? ": cut here" : "")));
      svg.append(p);
    });
    const targets = targetsEnd;
    nodes.forEach(n => {
      const p = pos[n.id];
      const cls = "node" + (onPath.has(n.id) ? " on-path" : "") + (col[n.id] === 0 ? " entry" : "") + (targets.has(n.id) ? " target" : "");
      const gN = sv("g", { class: cls, transform: `translate(${p.x},${p.y})`, tabindex: 0, role: "button",
        "aria-label": n.id + (onPath.has(n.id) ? ", on an attack path" : "") });
      gN.append(sv("rect", { width: NW, height: NH, rx: 8 }));
      gN.append(sv("text", { class: "kind", x: 10, y: 17 }, kindOf(n.id, n.kind)));
      const name = short(n.id);
      gN.append(sv("text", { class: "name", x: 10, y: 34 }, name.length > 24 ? name.slice(0, 23) + "…" : name));
      gN.append(sv("title", {}, n.id));
      const pick = () => showNode(n.id, gN);
      gN.addEventListener("click", pick);
      gN.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
      svg.append(gN);
    });
    box.append(svg);
    if (!g.choke.length) chokes.append(el("li", "sub", g.paths.length ? "No single cut found." : "No attack path: nothing to cut."));
    g.choke.slice().sort((a, b) => b.breaks - a.breaks).forEach(c => {
      const li = el("li");
      li.append(el("b", "", short(c.src) + " → " + short(c.dst)));
      li.append(el("div", "how", c.how));
      li.append(el("div", "sub", "breaks " + c.breaks + (c.breaks === 1 ? " path" : " paths") + (c.rules.length ? " · " + c.rules.join(", ") : "")));
      chokes.append(li);
    });
  }

  function showNode(id, gN) {
    document.querySelectorAll(".graph .node.sel").forEach(n => n.classList.remove("sel"));
    gN.classList.add("sel");
    const hs = S.report.findings.filter(f => f.resource === id);
    $("nodetitle").textContent = id;
    const box = clear($("nodeholes"));
    if (!hs.length) box.append(el("p", "sub", "No bug on this one itself; it is on the map because an attacker can pass through it."));
    hs.forEach(f => box.append(holeRow(f)));
    $("nodecard").hidden = false;
  }

  // ---------- holes ----------
  function holeRow(f) {
    const locked = S.report.locked.includes(f.rule);
    const row = el("div", "hole");
    const sev = el("span", "sev", f.severity); sev.style.background = SEVCOL[f.severity];
    const body = el("div");
    body.append(el("div", "sol", f.solution || f.title));
    body.append(el("div", "what", f.title + " · " + f.resource));
    const chips = el("div", "chips");
    chips.append(el("span", "chip mono", f.rule));
    if (f.fixable) chips.append(el("span", "chip fix", "heals automatically"));
    if (locked) chips.append(el("span", "chip locked", "locked"));
    if (f.proof === "lead") chips.append(el("span", "chip lead", "lead: a scanner reported it, the mirror proves it next"));
    if (f.proof === "proven") chips.append(el("span", "chip proven", "proven on the mirror"));
    (f.techniques || []).forEach(t => chips.append(el("span", "chip mono", t)));
    body.append(chips);
    row.append(sev, body);
    return row;
  }
  // how far the latest check went: normal (15 min), deep (1 hour) or ultra (6 hours), its estimate and what it took
  const MODECAP = { normal: "up to 15 minutes", deep: "up to 1 hour", ultra: "up to 6 hours" };
  const dur = s => s < 60 ? s + " s" : s < 3600 ? Math.round(s / 60) + " min" : (s / 3600).toFixed(1) + " h";
  function drawMode() {
    const p = $("checkmode"), r = S.report;
    if (!r || !r.mode) { p.hidden = true; return; }
    p.textContent = r.mode[0].toUpperCase() + r.mode.slice(1) + " check (" + MODECAP[r.mode] + "): estimate " +
      dur(r.estimate_seconds || 0) + ", took " + dur(r.took_seconds || 0) + ".";
    p.hidden = false;
  }
  const PAGE = 400;
  function drawHoles() {
    const box = clear($("holes"));
    if (!S.report) { box.append(el("p", "sub", "No report yet.")); return; }
    const q = $("q").value.trim().toLowerCase(), sf = $("sevf").value, df = $("domf").value;
    const list = S.report.findings.filter(f => (!sf || f.severity === sf) && (!df || f.domain === df) &&
      (!q || [f.rule, f.title, f.resource, f.solution, (f.techniques || []).join(" ")].join(" ").toLowerCase().includes(q)))
      .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
    if (!list.length) box.append(el("p", "sub", S.report.findings.length ? "Nothing matches." : "No open bug in the latest check."));
    // every bug is reachable: a page at a time keeps a big check fast, "Show more" adds the next page
    const page = n => {
      list.slice(n, n + PAGE).forEach(f => box.append(holeRow(f)));
      const left = list.length - n - PAGE;
      if (left > 0) {
        const more = el("button", "more", "Show " + Math.min(left, PAGE) + " more (" + left + " left)");
        more.type = "button";
        more.addEventListener("click", () => { more.remove(); page(n + PAGE); });
        box.append(more);
      }
    };
    page(0);
  }
  ["q", "sevf", "domf"].forEach(id => $(id).addEventListener("input", drawHoles));

  // ---------- team ----------
  async function loadTeam() {
    const lim = S.me.limits;
    $("teamlede").textContent = S.me.status.plan === "free" || !["active", "grace"].includes(S.me.status.state)
      ? "A team comes with a plan: invite your engineers, and everyone sees the same bugs and graph."
      : "Seats on your plan: " + (lim.members ? lim.members + " (the owner is one)" : "unlimited") + ". Viewers look; admins also manage the team.";
    try {
      const t = await call("/app/api/team");
      S.members = t.members.length; setupCount();
      $("invitecard").hidden = !t.can_manage;
      const tb = clear($("members"));
      const ownerRow = el("tr");
      ownerRow.append(el("td", "", t.owner), el("td", "role", "owner (company key)"), el("td", "sub", ""), el("td"));
      tb.append(ownerRow);
      t.members.forEach(m => {
        const tr = el("tr"), n = el("td");
        n.append(el("div", "src", m.name), el("div", "sub", m.email));
        const act = el("td");
        if (t.can_manage) {
          const b = el("button", "ghost danger", "Remove"); b.type = "button";
          b.setAttribute("aria-label", "Remove " + m.name);
          b.addEventListener("click", async () => {
            if (!confirmRemove(b)) return;
            try { await call("/app/api/team/remove", { id: m.id }); loadTeam(); } catch (e) { say("teammsg", e.message, "err"); }
          });
          act.append(b);
        }
        tr.append(n, el("td", "role", m.role), el("td", "sub", m.last_seen ? ago(m.last_seen) : "not yet"), act);
        tb.append(tr);
      });
    } catch (e) { say("teammsg", e.message, "err"); }
  }
  // a second press confirms (no browser dialogs)
  function confirmRemove(b) {
    if (b.dataset.armed) return true;
    b.dataset.armed = "1"; b.textContent = "Press again to remove";
    setTimeout(() => { delete b.dataset.armed; b.textContent = "Remove"; }, 4000);
    return false;
  }
  $("inviteform").addEventListener("submit", async ev => {
    ev.preventDefault();
    $("newtoken").hidden = true; say("teammsg", "");
    try {
      const r = await call("/app/api/team/invite", { name: $("iname").value, email: $("iemail").value, role: $("irole").value });
      $("tokentext").textContent = r.token; $("newtoken").hidden = false;
      say("teammsg", r.member.name + " is on the team.", "ok");
      $("iname").value = ""; $("iemail").value = "";
      loadTeam();
    } catch (e) { say("teammsg", e.message, "err"); }
  });
  $("copytoken").addEventListener("click", async e => {
    try { await navigator.clipboard.writeText($("tokentext").textContent); e.currentTarget.textContent = "Copied"; }
    catch (x) { say("teammsg", "Copy is blocked here: select the token and copy it.", "err"); }
  });

  // ---------- invoices ----------
  const money = (v, cur) => (cur === "INR" ? "₹" : cur + " ") + (v / 100).toLocaleString(cur === "INR" ? "en-IN" : "en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  async function loadBilling() {
    try {
      const b = await call("/app/api/billing");
      const st = $("bstate");
      if (st.options.length === 1) {
        Object.entries(b.states).filter(([c]) => c !== "96" && c !== "97").sort((x, y) => x[1].localeCompare(y[1]))
          .forEach(([c, n]) => { const o = el("option", "", n + " (" + c + ")"); o.value = c; st.append(o); });
      }
      $("bname").value = b.buyer.name || ""; $("bgstin").value = b.buyer.gstin || ""; st.value = b.buyer.state || "";
      $("baddr").value = b.buyer.address || "";
      const tb = clear($("invoices"));
      if (!b.invoices.length) {
        const tr = el("tr"), td = el("td", "sub", b.issuing ? "No invoice yet: one is issued with every payment." : "Invoices are not issued on this server yet.");
        td.colSpan = 5; tr.append(td); tb.append(tr);
      }
      b.invoices.forEach(i => {
        const tr = el("tr"), a = el("a", "", "Open");
        a.href = "/app/invoice?n=" + encodeURIComponent(i.number); a.target = "_blank"; a.rel = "noopener";
        a.setAttribute("aria-label", "Open " + i.number);
        const what = i.kind === "credit" ? "Credit note for " + i.refers : i.plan + ", " + i.cycle;
        tr.append(el("td", "mono", i.number), el("td", "sub", when(i.issued)), el("td", "", what),
          el("td", "num", (i.kind === "credit" ? "−" : "") + money(i.total, i.currency)), el("td"));
        tr.lastChild.append(a); tb.append(tr);
      });
    } catch (e) { say("billmsg", e.message, "err"); }
  }
  $("billform").addEventListener("submit", async ev => {
    ev.preventDefault();
    const gstin = $("bgstin").value.trim().toUpperCase();
    if (gstin && !/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(gstin)) return say("billmsg", "A GSTIN has 15 characters, like 24ABCDE1234F1Z5.", "err");
    try {
      await call("/app/api/billing", { name: $("bname").value, gstin, state: $("bstate").value, address: $("baddr").value });
      say("billmsg", "Saved. Your next invoice uses these details.", "ok");
      loadBilling();
    } catch (e) { say("billmsg", e.message, "err"); }
  });

  // ---------- activity ----------
  async function loadActivity() {
    const box = clear($("activity"));
    try {
      const a = await call("/app/api/activity");
      if (!a.activity.length) box.append(el("p", "sub", "Nothing yet."));
      a.activity.forEach(x => { const r = el("div", "act"); const t = el("time", "", when(x.at)); t.dateTime = new Date(x.at * 1000).toISOString(); r.append(t, el("div", "", x.what)); box.append(r); });
    } catch (e) { box.append(el("p", "sub", e.message)); }
  }


  // ---------- setup guide ----------
  // Steps the dashboard can see are ticked by it; the rest the customer ticks (kept in this browser only).
  const INSTALL = "curl -fsSL https://securenetes.storive.in/install.sh | sh";
  const ACTION_YAML = "# .github/workflows/securenetes.yml\nname: securenetes\non: [pull_request]\npermissions:\n  contents: read\n  pull-requests: write\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262   # v4\n      - uses: Ideolect/Securenetes/action@main\n        with:\n          k8s-path: k8s\n          cicd-path: .github\n          deps-path: .\n          api-key: ${{ secrets.SECURENETES_API_KEY }}   # updates this dashboard\n# repository secret: SECURENETES_API_KEY = your company key";
  const STEPS = [
    { id: "key", title: "Your company key", why: "The key ties every machine and every check to your company.", auto: () => true,
      cmds: [], note: "Done: you are signed in with it. Keep the snk_ key in a password manager; the owner can make a new one on Overview." },
    { id: "install", title: "Install Securenetes on a machine", why: "One binary, no setup. Use the machine where your infrastructure files are, or a CI runner.",
      cmds: [INSTALL, "# or build it from source (Go 1.27.5+)\nCGO_ENABLED=0 go build -trimpath -ldflags \"-s -w\" -o securenetes ./cmd/securenetes\nsudo install securenetes /usr/local/bin/"], ask: "How do I install Securenetes?" },
    { id: "login", title: "Log the machine in", why: "Paste the company key once; it is kept only for this user (0600).",
      cmds: ["securenetes license login\nsecurenetes license status"], ask: "How do I log in on a machine with license login?" },
    { id: "first", title: "Run the whole loop once", why: "Finds every hole, heals a copy, proves the heal on the mirror and locks it. Nothing real changes yet.",
      cmds: ["securenetes on .", "# only after the mirror passed\nsecurenetes on . --apply"], ask: "How do I run Securenetes the first time?" },
    { id: "report", title: "Send the first report here", why: "Only findings, the attack graph and locks travel, never a file.", auto: () => S.sources.length > 0,
      cmds: ["securenetes report --k8s . --cicd . --deps . --push", "# Linux hosts and AWS, from `securenetes collect`\nsecurenetes report --hosts collected/ --aws collected/ --push"], ask: "My dashboard is empty, how do I send the first report?" },
    { id: "ci", title: "Check every pull request", why: "Every change gets one comment, solution first, and a change that brings back a closed hole fails.",
      cmds: [ACTION_YAML, "# or let Securenetes write it\nsecurenetes guard on ."], ask: "How do I add Securenetes to GitHub Actions?" },
    { id: "team", title: "Invite your team", why: "Everyone sees the same bugs, graph and locks.", auto: () => S.members > 0,
      cmds: [], note: "Open Team, enter a name and work email, pick Viewer or Admin. Give the snm_ token privately.", go: "team", ask: "How do I invite my team?" },
    { id: "guard", title: "Keep it on guard", why: "The lock, the gate on every change and the live defence stay on.",
      cmds: ["securenetes guard on .\nsecurenetes guard status .", "# under attack right now\nsecurenetes respond . --compromised <workload>"], ask: "How does live defence and fight back work?" },
  ];
  const doneKey = () => "sn-setup-" + (S.me ? S.me.company : "");
  function manualDone() { try { return JSON.parse(localStorage.getItem(doneKey()) || "{}"); } catch (e) { return {}; } }
  function setManual(id, on) { const m = manualDone(); if (on) m[id] = 1; else delete m[id]; try { localStorage.setItem(doneKey(), JSON.stringify(m)); } catch (e) { /* private mode */ } }
  function isDone(st) { return st.auto ? st.auto() || !!manualDone()[st.id] : !!manualDone()[st.id]; }
  function setupCount() {
    const n = STEPS.filter(isDone).length;
    // Red while nothing past the key is done (the key step is done the moment a company exists, so a new company
    // reads 1/8), yellow on the way, and gone once every step is done.
    const c = $("setupcount"), all = n === STEPS.length;
    c.textContent = all ? "" : n + "/" + STEPS.length;
    c.hidden = all;
    c.className = "count num " + (n <= 1 ? "zero" : "part");
    return n;
  }
  async function drawSetup() {
    if (S.members === undefined) {
      try { const t = await call("/app/api/team"); S.members = t.members.length; } catch (e) { S.members = 0; }
    }
    const n = setupCount(), list = clear($("steps")), prog = clear($("setupprogress"));
    const bar = el("div", "pbar " + (n <= 1 ? "zero" : n === STEPS.length ? "full" : "part")), fill = el("i"); fill.style.width = (100 * n / STEPS.length) + "%"; bar.append(fill);
    prog.append(el("b", "num", n + " of " + STEPS.length + " done"), bar);
    let current = STEPS.findIndex(st => !isDone(st));
    STEPS.forEach((st, i) => {
      const done = isDone(st), li = el("li", "step" + (done ? " done" : "") + (i === current ? " now" : ""));
      const top = el("div", "stephead");
      top.append(el("span", "stepn num", done ? "\u2713" : String(i + 1).padStart(2, "0")));
      const h = el("div", "steptitle"); h.append(el("b", "", st.title), el("span", "sub", st.why)); top.append(h);
      if (i === current) top.append(el("span", "tag", "Next"));
      li.append(top);
      const body = el("div", "stepbody");
      if (st.note) body.append(el("p", "", st.note));
      st.cmds.forEach(c => body.append(codeBlock(c)));
      const acts = el("div", "stepacts");
      if (st.go) { const g = el("button", "go", "Open " + st.go[0].toUpperCase() + st.go.slice(1)); g.type = "button"; g.addEventListener("click", () => setView(st.go)); acts.append(g); }
      if (!st.auto || !st.auto()) {
        const t = el("button", "ghost", done ? "Mark as not done" : "Mark as done"); t.type = "button";
        t.addEventListener("click", () => { setManual(st.id, !done); drawSetup(); });
        acts.append(t);
      }
      if (st.ask && window.SNAssist) { const a = el("button", "ghost ask", "Ask about this step"); a.type = "button"; a.addEventListener("click", () => window.SNAssist.open(st.ask)); acts.append(a); }
      body.append(acts); li.append(body); list.append(li);
    });
  }

  // ---------- copyable command ----------
  // Comment lines (# ...) explain; Copy takes only the commands.
  function codeBlock(c) {
    const wrap = el("div", "codewrap"), code = el("code", "cmd", c), cp = el("button", "ghost copy", "Copy"); cp.type = "button";
    cp.setAttribute("aria-label", "Copy the commands");
    cp.addEventListener("click", () => {
      const text = c.split("\n").filter(l => !l.trim().startsWith("#")).map(l => l.replace(/\s+#\s.*$/, "")).join("\n").trim();
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(() => { cp.textContent = "Copied"; setTimeout(() => { cp.textContent = "Copy"; }, 1500); }, () => { cp.textContent = "Select and copy"; });
    });
    wrap.append(code, cp);
    return wrap;
  }
  function download(name, text) {
    const a = el("a"); a.href = URL.createObjectURL(new Blob([text + "\n"], { type: "text/yaml" })); a.download = name;
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  // ---------- connect ----------
  // What a company connects, what each reads and needs, and exactly what to run. Every reader runs on the company's
  // side and only reads; the ones not built yet say so instead of looking covered (the honesty rule).
  const PERSONAS = [
    { id: "all", name: "Everything" },
    { id: "startup", name: "Startup", note: "Start with your code and CI, then Kubernetes and the live guard: most startup breaches begin in a pipeline or a public service." },
    { id: "saas", name: "SaaS and mid-size", note: "Code and CI, your cluster, AWS and the databases behind your apps: the paths from the internet to your data." },
    { id: "infra", name: "Infra and cloud", note: "Every server and the network between them, your clusters and cloud accounts: the mirror rebuilds them, attacks only the copy and heals the real ones." },
    { id: "bank", name: "Bank and fintech", note: "Servers, network segments, databases and AWS first, with the live guard. Findings map to MITRE ATT&CK today; RBI, CERT-In, PCI DSS and DPDP control mapping is planned, not built yet. Identity (Active Directory, Okta) is under Coming next." },
  ];
  const CONNECTORS = [
    { id: "code", name: "Code and CI/CD", mark: "CI", domains: ["cicd", "code"], personas: ["startup", "saas", "infra", "bank"],
      what: "GitHub Actions, GitLab CI, Bitbucket, Azure Pipelines and Drone: poisoned pipelines, secrets in files, risky permissions.",
      reads: ["Pipeline files (.github/workflows, .gitlab-ci.yml and the others) in the repository", "Nothing from the CI provider's API: only the files"],
      needs: ["The repository checked out", "For pull request checks: the repository secret SECURENETES_API_KEY set to your company key"],
      steps: [{ t: "Check this repository now and send the result here", c: "cd your-repo\nsecurenetes report --cicd . --deps . --push" },
        { t: "Check every pull request from now on (Securenetes writes the workflow)", c: "securenetes guard on ." },
        { t: "Or add the workflow by hand: download it, put it in .github/workflows/, then add the repository secret", c: ACTION_YAML }],
      file: { name: "securenetes.yml", label: "Download securenetes.yml", text: ACTION_YAML }, ask: "How do I add Securenetes to GitHub Actions?" },
    { id: "deps", name: "Dependencies", mark: "DEP", domains: ["deps"], personas: ["startup", "saas"],
      what: "npm, Composer and pip packages with known vulnerabilities, the ones attackers exploit first (CISA KEV and FIRST EPSS).",
      reads: ["Lock and manifest files (package-lock.json, composer.lock, requirements.txt and others)", "Only package names and versions go to OSV to look them up; no code leaves"],
      needs: ["The repository checked out", "Internet access to osv.dev (or --offline)"],
      steps: [{ t: "Check and send", c: "securenetes report --deps . --push" }, { t: "Write the safe upgrades for you (same major version only)", c: "securenetes deps . --fix" }],
      ask: "How do I check my dependencies?" },
    { id: "k8s", name: "Kubernetes", mark: "K8S", domains: ["kubernetes"], personas: ["startup", "saas", "infra", "bank"],
      what: "Workloads, services, RBAC and network policies, with the attack graph from the internet to your data and the fewest cuts.",
      reads: ["Your manifests (Helm output or YAML), or a read-only export of the live cluster", "Secrets are never exported or read"],
      needs: ["Manifest files, or a kubeconfig with read access (the built-in view role is enough)"],
      steps: [{ t: "From your manifests", c: "securenetes report --k8s k8s/ --push" },
        { t: "From a live cluster: export read-only (no Secrets), then send", c: "kubectl get deploy,sts,ds,job,cronjob,pod,svc,ing,sa,role,rolebinding,clusterrole,clusterrolebinding,netpol -A -o yaml > cluster.yaml\nsecurenetes report --k8s cluster.yaml --push" },
        { t: "Prove each fix on the mirror, then keep it locked", c: "securenetes on k8s/\nsecurenetes guard on k8s/" }],
      ask: "How do I connect my Kubernetes cluster?" },
    { id: "hosts", name: "Linux servers and network", mark: "OS", domains: ["host", "network"], personas: ["infra", "bank"],
      what: "Each server and the network between them: services, logins, firewall, live connections and the paths across segments.",
      reads: ["OS release, packages, services, users and groups (no password hashes, no keys)", "Addresses, listening sockets, live connections and the host firewall"],
      needs: ["sudo on each server, for reading only: nothing is changed", "Docker on one machine, to rebuild the servers in the mirror"],
      steps: [{ t: "On each server (add --role foothold on internet-facing ones)", c: "sudo securenetes collect host --out collected/" },
        { t: "Copy every collected/ snapshot to one machine, then send", c: "securenetes report --hosts collected/ --push" },
        { t: "Rebuild them in the mirror, attack the copy, heal, attack again", c: "securenetes prove collected/" }],
      ask: "How do I add my Linux servers?" },
    { id: "aws", name: "AWS", mark: "AWS", domains: ["aws"], personas: ["saas", "infra", "bank"],
      what: "IAM, S3, security groups, instances, EBS and CloudTrail: 17 checks; 7 heal by script after a dry run on an AWS twin.",
      reads: ["Account configuration only, through read-only API calls", "No secret, password, access key value or object content"],
      needs: ["An AWS profile with the SecurityAudit managed policy (read-only)"],
      steps: [{ t: "Read the account, every region", c: "securenetes collect aws --region all --profile audit --out collected/" },
        { t: "Send", c: "securenetes report --aws collected/ --push" },
        { t: "Prove the heals on the AWS twin (LocalStack in Docker, no network)", c: "securenetes prove collected/" }],
      ask: "How do I connect my AWS account?" },
    { id: "db", name: "Databases", mark: "DB", domains: [], personas: ["saas", "infra", "bank"],
      what: "PostgreSQL and Redis run as real copies in the mirror: attacked, healed and attacked again. Exposed database ports are found in Kubernetes, on servers and in AWS.",
      reads: ["How each database is deployed (manifests, server snapshots, AWS security groups)", "Never your data: the mirror copy holds canary data only"],
      needs: ["The manifests or snapshots from the cards above", "Docker for the mirror"],
      steps: [{ t: "Databases in Kubernetes: check and send", c: "securenetes report --k8s k8s/ --push" },
        { t: "Prove them on the mirror", c: "securenetes prove k8s/" },
        { t: "Databases on servers or in AWS: their open ports are checked with those cards", c: "securenetes report --hosts collected/ --aws collected/ --push" }],
      note: "Not built yet: reading a database by its address (users, grants, which tables hold personal data). It is under Coming next.",
      ask: "How do I connect a database?" },
    { id: "web", name: "Web apps and APIs", mark: "WEB", domains: ["web"], personas: ["startup", "saas"],
      what: "Your app rebuilt in the mirror and attacked there by open-source scanners; a bug counts only when Securenetes proves it.",
      reads: ["Your app's container image, run only inside the mirror's private network"],
      needs: ["The app's image and port", "Docker"],
      steps: [{ t: "15-minute check (deep: 1 hour, ultra: 6 hours)", c: "securenetes normal . --app your-app:latest=8080" }],
      ask: "How do I check my web app?" },
    { id: "guard", name: "Live guard", mark: "ON", domains: [], personas: ["startup", "saas", "infra", "bank"],
      what: "The lock, the check on every change, live defence and the admission gate, switched on to fit what it finds.",
      reads: ["The same files as the cards above, on every change"],
      needs: ["At least one card above connected first"],
      steps: [{ t: "Turn the guard on, then see what is on", c: "securenetes guard on .\nsecurenetes guard status ." },
        { t: "Under attack right now", c: "securenetes respond . --compromised <workload>" }],
      note: "On a live cluster the gate needs --apply --context; that path has not been run on a real cluster yet.",
      ask: "How does live defence and fight back work?" },
  ];
  const SOON = [
    { name: "Active Directory and Entra ID", mark: "ID", what: "Users, groups, admin roles, stale and over-privileged accounts, MFA gaps." },
    { name: "Okta and other identity providers", mark: "SSO", what: "Admins, MFA, risky sign-in policies, apps anyone can reach." },
    { name: "Databases by address", mark: "SQL", what: "Users, grants and which tables hold personal or card data, read with a read-only login." },
    { name: "Google Cloud", mark: "GCP", what: "IAM, buckets, firewall rules and instances." },
    { name: "Microsoft Azure", mark: "AZ", what: "Entra roles, storage, network security groups and VMs." },
    { name: "Windows servers", mark: "WIN", what: "Services, local admins, patches and the firewall." },
    { name: "IoT and OT", mark: "IOT", what: "Devices, firmware and their network." },
  ];
  S.persona = "all";
  try { S.persona = localStorage.getItem("sn-persona") || "all"; } catch (e) { /* private mode */ }
  function seenDomains() { const d = new Set(); S.sources.forEach(s => (s.domains || []).forEach(x => d.add(x))); return d; }
  function connState(c, seen) {
    if (!c.domains.length) return { cls: "", label: "Ready" };
    return c.domains.some(d => seen.has(d)) ? { cls: "on", label: "Reporting" } : { cls: "", label: "Not seen yet" };
  }
  function drawConnect() {
    if (!PERSONAS.some(p => p.id === S.persona)) S.persona = "all";
    const pb = clear($("personas"));
    PERSONAS.forEach(p => {
      const b = el("button", "persona", p.name); b.type = "button"; b.setAttribute("aria-pressed", String(p.id === S.persona));
      b.addEventListener("click", () => { S.persona = p.id; try { localStorage.setItem("sn-persona", p.id); } catch (e) { /* private mode */ } drawConnect(); });
      pb.append(b);
    });
    const pn = PERSONAS.find(p => p.id === S.persona);
    $("personanote").textContent = pn.note || "";
    $("personanote").hidden = !pn.note;
    clear($("installcmd")).append(codeBlock(INSTALL + "\nsecurenetes license login   # paste your company key (snk_...) once"));
    const seen = seenDomains(), grid = clear($("connectors"));
    const fits = c => S.persona === "all" || c.personas.includes(S.persona);
    [...CONNECTORS].sort((a, b) => Number(fits(b)) - Number(fits(a))).forEach(c => {
      const st = connState(c, seen);
      const t = el("button", "conn" + (fits(c) ? "" : " dim") + (S.conn === c.id ? " sel" : "")); t.type = "button";
      t.setAttribute("aria-expanded", String(S.conn === c.id)); t.setAttribute("aria-controls", "connectdetail");
      const head = el("span", "connhead");
      head.append(el("span", "connmark mono", c.mark), el("b", "", c.name), el("span", "connstate " + st.cls, st.label));
      t.append(head, el("span", "sub", c.what));
      if (S.persona !== "all" && fits(c)) t.append(el("span", "fit", "Fits you"));
      t.addEventListener("click", () => {
        S.conn = S.conn === c.id ? null : c.id; drawConnect();
        if (S.conn) $("connectdetail").scrollIntoView({ behavior: "smooth", block: "start" });
      });
      grid.append(t);
    });
    drawConnectDetail(seen);
    const soon = clear($("soonconnectors"));
    SOON.forEach(c => {
      const t = el("div", "conn soon");
      const head = el("span", "connhead");
      head.append(el("span", "connmark mono", c.mark), el("b", "", c.name), el("span", "connstate soon", "Collector needed"));
      const need = el("a", "need", "Need it first? Tell us"); need.href = "/#contact";
      t.append(head, el("span", "sub", c.what), need);
      soon.append(t);
    });
  }
  function drawConnectDetail(seen) {
    const box = clear($("connectdetail"));
    const c = CONNECTORS.find(x => x.id === S.conn);
    if (!c) return;
    const st = connState(c, seen);
    const card = el("section", "card conndetail"); card.setAttribute("aria-label", c.name);
    const top = el("div", "conntop");
    const h = el("div", "conntitle"); h.append(el("h3", "", c.name), el("p", "sub", c.what));
    const close = el("button", "ghost", "Close"); close.type = "button"; close.addEventListener("click", () => { S.conn = null; drawConnect(); });
    top.append(h, el("span", "connstate " + st.cls, st.label), close);
    card.append(top);
    const cols = el("div", "conncols");
    [["What it reads", c.reads], ["What it needs", c.needs]].forEach(([title, items]) => {
      const d = el("div", "connfacts"); d.append(el("h4", "", title));
      const ul = el("ul", "plainlist"); items.forEach(i => ul.append(el("li", "", i))); d.append(ul); cols.append(d);
    });
    card.append(cols);
    const ol = el("ol", "connsteps");
    c.steps.forEach(s => { const li = el("li"); li.append(el("b", "", s.t), codeBlock(s.c)); ol.append(li); });
    card.append(ol);
    if (c.note) card.append(el("p", "connnote", c.note));
    const acts = el("div", "stepacts");
    if (c.file) { const f = el("button", "go", c.file.label); f.type = "button"; f.addEventListener("click", () => download(c.file.name, c.file.text)); acts.append(f); }
    if (c.ask && window.SNAssist) { const a = el("button", "ghost ask", "Ask about this"); a.type = "button"; a.addEventListener("click", () => window.SNAssist.open(c.ask)); acts.append(a); }
    card.append(acts);
    if (c.domains.length) card.append(el("p", "sub", "Sent a report? This card shows Reporting once the dashboard sees findings from it."));
    box.append(card);
  }

  // ---------- live ----------
  // One stream per tab (/app/api/live). Each event refreshes only what it changes; a gap (missed events) reloads the
  // overview. The browser reconnects by itself and resumes after the last event it saw.
  let es = null, refreshTimer = 0;
  function liveState(state) {
    const d = $("live"); d.hidden = false; d.className = "livedot " + state;
    $("livetext").textContent = state === "on" ? "Live" : state === "wait" ? "Reconnecting…" : "Paused";
    d.title = state === "on" ? "Updates arrive as they happen" : state === "wait" ? "The connection dropped; reconnecting on its own" : "Live updates are paused while this tab is hidden";
  }
  async function refreshSources(changed) {
    try {
      const o = await call("/app/api/overview");
      S.sources = o.sources;
      if (changed && changed === S.source) await choose(S.source);
      else if (!S.source && S.sources.length) await choose(S.sources[0].source);
      else drawOverview();
      setupCount();
      if (S.view === "connect") drawConnect();
      if (S.view === "setup") drawSetup();
    } catch (e) { /* the next event or reconnect tries again */ }
  }
  function soon(fn) { clearTimeout(refreshTimer); refreshTimer = setTimeout(fn, 400); } // a burst of events, one reload
  function liveOn() {
    if (es || !window.EventSource) return;
    es = new EventSource("/app/api/live");
    es.addEventListener("open", () => liveState("on"));
    es.addEventListener("error", () => { if (es && es.readyState === EventSource.CLOSED) { es = null; setTimeout(liveOn, 5000); } liveState("wait"); });
    es.addEventListener("report.received", ev => {
      let d = {}; try { d = JSON.parse(ev.data).data || {}; } catch (e) { /* ignore a bad line */ }
      soon(() => refreshSources(d.source));
    });
    es.addEventListener("member.changed", () => { S.members = undefined; if (S.view === "team") loadTeam(); else soon(() => setupCount()); });
    es.addEventListener("gap", () => soon(() => refreshSources(S.source)));
  }
  function liveOff() { if (es) { es.close(); es = null; } liveState("off"); }
  document.addEventListener("visibilitychange", () => { if ($("app").hidden) return; if (document.hidden) liveOff(); else { liveOn(); soon(() => refreshSources()); } });

  // ---------- start ----------
  async function start() {
    let o;
    try { [S.me, o] = await Promise.all([call("/app/api/me"), call("/app/api/overview")]); } // one round trip, not two
    catch (e) { if ($("signin").hidden) showSignIn(e.message === "Sign in again." ? "" : e.message); return; }
    S.sources = o.sources;
    if (S.sources.length) {
      $("bootsub").textContent = "Loading your latest report…";
      try { await choose(S.sources.some(s => s.source === S.source) ? S.source : S.sources[0].source); }
      catch (e) { S.report = null; drawOverview(); }
    } else { drawOverview(); if (S.view === "overview") S.view = "setup"; } // a new company starts on the setup guide
    unboot();
    $("signin").hidden = true; $("app").hidden = false;
    $("billingnav").hidden = S.me.role === "viewer";
    drawPlan();
    setupCount();
    setView(S.view);
    liveOn();
  }
  boot("Loading your dashboard", "Checking your session…");
  track(1);
  fetch("/app/api/me", { credentials: "same-origin" })
    .then(r => { track(-1); if (r.ok) { $("bootsub").textContent = "Loading your company's checks…"; start(); } else showSignIn(); })
    .catch(() => { track(-1); showSignIn("No connection to the server. Check your internet and reload."); });
})();
