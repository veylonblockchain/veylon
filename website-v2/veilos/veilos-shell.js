/* VeilOS desktop shell (v3.0.13)
   A real desktop in the middle of VeilOS: floating windows, taskbar, start menu, desktop icons,
   right-click menu, holographic wallpaper and three built-in apps (Notes, Network, Settings).

   Decentralised part: the desktop layout is saved as an encrypted file (AES-256-GCM, vault key)
   split into shards on the network, like any VeilOS file. Open VeilOS with the same Vault Key on
   another device and the same desktop comes back. Notes are stored the same way.
   Nothing here talks to a server of its own. */
(function () {
  "use strict";

  var doc = document;
  var root = doc.documentElement;
  var $ = function (id) { return doc.getElementById(id); };
  var stage = $("desktop-stage");
  var vdesk = $("virtual-desktop");
  if (!stage || !vdesk) return;

  function el(tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function btn(cls, text, title, onclick) {
    var b = el("button", cls, text);
    b.type = "button";
    if (title) { b.title = title; b.setAttribute("aria-label", title); }
    if (onclick) b.addEventListener("click", onclick);
    return b;
  }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function net() { return (window.VeilOS && window.VeilOS.getNetwork && window.VeilOS.getNetwork()) || "mainnet"; }

  /* ------------------------------------------------------------------ apps */
  var APPS = [
    { key: "veyfs", name: "My Files", ic: "\uD83D\uDCC1", size: [0.58, 0.72], pin: true },
    { key: "site", name: "HoloGate", ic: "\uD83C\uDF10", size: [0.66, 0.8], pin: true },
    { key: "notes", name: "Notes", ic: "\uD83D\uDCDD", size: [0.46, 0.66], pin: true, builtin: true },
    { key: "media", name: "Media Player", ic: "\u25B6", size: [0.54, 0.74], pin: true },
    { key: "docs", name: "Reader", ic: "\uD83D\uDCC4", size: [0.5, 0.74], pin: true },
    { key: "crosschain", name: "Cross-Chain", ic: "\uD83D\uDD17", size: [0.56, 0.8], pin: true },
    { key: "market", name: "Market", ic: "\u2696", size: [0.5, 0.82], pin: true },
    { key: "wallet", name: "Wallet", ic: "\uD83D\uDC5B", size: [0.46, 0.86], pin: true, builtin: true },
    { key: "dex", name: "DEX", ic: "\uD83D\uDD04", size: [0.5, 0.86], pin: true, builtin: true },
    { key: "launchpad", name: "Launchpad", ic: "\uD83D\uDE80", size: [0.5, 0.86], pin: true, builtin: true },
    { key: "domains", name: ".vey Domains", ic: "\uD83C\uDF10", size: [0.5, 0.86], pin: true, builtin: true },
    { key: "tools", name: "Tools", ic: "\uD83E\uDDF0", size: [0.62, 0.84], pin: true, builtin: true },
    { key: "network", name: "Network", ic: "\uD83D\uDCE1", size: [0.4, 0.62], builtin: true },
    { key: "settings", name: "Settings", ic: "\u2699", size: [0.42, 0.7], builtin: true }
  ];
  var APPBY = {};
  APPS.forEach(function (a) { APPBY[a.key] = a; });

  var PAGES = [
    ["Explorer", "../explorer.html"], ["Launchpad", "../launchpad.html"], ["Market page", "../market.html"],
    ["DEX", "../dex.html"], ["Tools", "../tools.html"], ["Storage", "../storage.html"],
    ["Docs", "../docs.html"], ["Downloads", "../download.html"], ["Forge", "../forge.html"],
    ["Run a node", "../operators.html"], ["Whitepaper", "../whitepaper.html"], ["Roadmap", "../roadmap.html"]
  ];

  /* ------------------------------------------------------------------ state */
  var LS = "veilos.shell.v1";
  var SYSFILE = ".veilos-desktop.json";
  var WALLS = { aurora: "Holo field", floor: "Holo floor", plain: "Plain" };
  var W = {};          // key -> {x,y,w,h,max,open,min}
  var zTop = 10;
  var front = null;
  var layout = { v: 1, wallpaper: "aurora", icons: {}, wins: {}, open: [], updated: 0, autosync: true };
  var syncTimer = null;
  var syncing = false;
  var lastSyncedAt = 0;
  var cascade = 0;

  function loadLocal() {
    try {
      var s = JSON.parse(localStorage.getItem(LS) || "null");
      if (s && s.v === 1) layout = sanitize(s, layout);
    } catch (_) {}
  }

  // accepts only known keys and sane numbers (the saved file comes from the network)
  function sanitize(src, base) {
    var out = { v: 1, wallpaper: base.wallpaper, icons: {}, wins: {}, open: [], updated: 0, autosync: base.autosync };
    if (src && typeof src === "object") {
      if (WALLS[src.wallpaper]) out.wallpaper = src.wallpaper;
      if (typeof src.autosync === "boolean") out.autosync = src.autosync;
      if (isFinite(src.updated)) out.updated = clamp(Math.floor(src.updated), 0, 4e12);
      if (src.icons && typeof src.icons === "object") {
        Object.keys(src.icons).slice(0, 40).forEach(function (k) {
          var p = src.icons[k];
          if (/^[a-z0-9-]{1,24}$/.test(k) && Array.isArray(p) && isFinite(p[0]) && isFinite(p[1])) {
            out.icons[k] = [clamp(Math.floor(p[0]), 0, 40), clamp(Math.floor(p[1]), 0, 40)];
          }
        });
      }
      if (src.wins && typeof src.wins === "object") {
        Object.keys(src.wins).forEach(function (k) {
          var g = src.wins[k];
          if (!APPBY[k] || !g || typeof g !== "object") return;
          if ([g.x, g.y, g.w, g.h].every(function (n) { return isFinite(n); })) {
            out.wins[k] = { x: clamp(Math.floor(g.x), -2000, 6000), y: clamp(Math.floor(g.y), 0, 4000), w: clamp(Math.floor(g.w), 300, 4000), h: clamp(Math.floor(g.h), 200, 3000), max: g.max === true };
          }
        });
      }
      if (Array.isArray(src.open)) out.open = src.open.filter(function (k) { return APPBY[k]; }).slice(0, 12);
    }
    return out;
  }

  function snapshot() {
    layout.wins = {};
    layout.open = [];
    Object.keys(W).forEach(function (k) {
      var w = W[k];
      if (w.x == null) return;
      layout.wins[k] = { x: w.x, y: w.y, w: w.w, h: w.h, max: !!w.max };
      if (w.open) layout.open.push(k);
    });
    return layout;
  }

  function touched() {
    layout.updated = Date.now();
    snapshot();
    try { localStorage.setItem(LS, JSON.stringify(layout)); } catch (_) {}
    clearTimeout(syncTimer);
    if (layout.autosync) syncTimer = setTimeout(function () { syncToNetwork(true); }, 20000);
  }

  /* ------------------------------------------------------------------ windows */
  function winEl(key) { return $("win-" + key); }
  function isMobile() { return stage.clientWidth < 760 || (window.innerHeight < 520 && window.innerWidth < 1000); }

  function defaultGeom(key) {
    var sw = stage.clientWidth, sh = stage.clientHeight;
    var a = APPBY[key] || { size: [0.5, 0.7] };
    var w = Math.round(clamp(sw * a.size[0], 320, sw - 24));
    var h = Math.round(clamp(sh * a.size[1], 240, sh - 16));
    var off = (cascade++ % 6) * 28;
    var x = Math.round((sw - 330 - w) / 2) + off;      // keep the right-hand widgets visible if there is room
    if (x < 76) x = 76 + off;
    x = clamp(x, 0, Math.max(0, sw - w));
    return { x: x, y: clamp(18 + off, 0, Math.max(0, sh - h)), w: w, h: h, max: false };
  }

  function applyGeom(key) {
    var w = W[key], e = winEl(key);
    if (!w || !e) return;
    e.style.left = w.x + "px";
    e.style.top = w.y + "px";
    e.style.width = w.w + "px";
    e.style.height = w.h + "px";
    e.classList.toggle("vs-max", !!w.max);
  }

  function keepInside(key) {
    var w = W[key];
    if (!w || w.x == null) return;
    var sw = stage.clientWidth, sh = stage.clientHeight;
    w.w = Math.min(w.w, Math.max(300, sw));
    w.h = Math.min(w.h, Math.max(200, sh));
    w.x = clamp(w.x, -(w.w - 90), Math.max(0, sw - 90));
    w.y = clamp(w.y, 0, Math.max(0, sh - 40));
    applyGeom(key);
  }

  function focusWin(key) {
    front = key;
    Object.keys(W).forEach(function (k) {
      var e = winEl(k);
      if (e) e.classList.toggle("vs-front", k === key);
    });
    var e2 = winEl(key);
    if (e2 && !e2.classList.contains("site-fullscreen")) e2.style.zIndex = String(++zTop);
    renderTaskbar();
  }

  function openWin(key, opts) {
    if (key === "desktop") { showDesktop(); return; }
    if (!APPBY[key]) return;
    var e = ensureWin(key);
    if (!e) return;
    var w = W[key];
    if (w.x == null) { var g = defaultGeom(key); w.x = g.x; w.y = g.y; w.w = g.w; w.h = g.h; w.max = false; }
    w.open = true;
    w.min = false;
    e.classList.add("vs-open");
    e.classList.remove("vs-min");
    applyGeom(key);
    focusWin(key);
    if (!(opts && opts.quiet)) touched();
  }

  function closeWin(key) {
    var w = W[key], e = winEl(key);
    if (!w || !e) return;
    w.open = false;
    w.min = false;
    e.classList.remove("vs-open", "vs-min", "vs-front", "site-fullscreen");
    if (front === key) {
      front = null;
      var next = null, top = -1;
      Object.keys(W).forEach(function (k) {
        var x = winEl(k);
        if (W[k].open && !W[k].min && x && (+x.style.zIndex || 0) > top) { top = +x.style.zIndex || 0; next = k; }
      });
      if (next) focusWin(next);
    }
    renderTaskbar();
    touched();
  }

  function minWin(key) {
    var w = W[key], e = winEl(key);
    if (!w || !e || !w.open) return;
    w.min = true;
    e.classList.add("vs-min");
    e.classList.remove("vs-front");
    if (front === key) front = null;
    renderTaskbar();
  }

  function toggleMax(key) {
    var w = W[key];
    if (!w) return;
    w.max = !w.max;
    applyGeom(key);
    focusWin(key);
    touched();
  }

  function showDesktop() {
    var any = false;
    Object.keys(W).forEach(function (k) { if (W[k].open && !W[k].min) { any = true; } });
    Object.keys(W).forEach(function (k) {
      if (any) { minWin(k); }
      else if (W[k].open) { W[k].min = false; var e = winEl(k); if (e) e.classList.remove("vs-min"); }
    });
    if (!any) { var last = Object.keys(W).filter(function (k) { return W[k].open; }).pop(); if (last) focusWin(last); }
    renderTaskbar();
  }

  function taskbarClick(key) {
    var w = W[key];
    if (!w || !w.open) { openWin(key); return; }
    if (w.min) { openWin(key); return; }
    if (front === key) { minWin(key); return; }
    focusWin(key);
  }

  // add title-bar buttons, drag, resize handles and focus to a window element
  function wireWindow(e, key) {
    if (e.dataset.vsWired) return;
    e.dataset.vsWired = "1";
    var bar = e.querySelector(".win-bar");
    var actions = e.querySelector(".win-actions");
    if (actions) {
      actions.insertBefore(btn("win-btn vs-min", "\u2013", "Minimize", function (ev) { ev.stopPropagation(); minWin(key); }), actions.firstChild);
      var cl = actions.querySelector("[data-close-win]");
      if (cl) { cl.classList.add("vs-close"); cl.title = "Close"; }
    }
    ["e", "s", "se"].forEach(function (d) {
      var h = el("div", "vs-rz " + d);
      h.dataset.dir = d;
      e.appendChild(h);
      h.addEventListener("pointerdown", function (ev) { startResize(ev, key, d, h); });
    });
    e.addEventListener("pointerdown", function () { if (front !== key || !e.classList.contains("vs-front")) focusWin(key); }, true);
    if (bar) {
      bar.addEventListener("pointerdown", function (ev) { startDrag(ev, key, bar); });
      bar.addEventListener("dblclick", function (ev) { if (!ev.target.closest("button,input,a,select")) toggleMax(key); });
    }
    var w = W[key] || (W[key] = { x: null, y: null, w: 0, h: 0, max: false, open: false, min: false });
    return w;
  }

  var snapBox = null;
  function startDrag(ev, key, bar) {
    if (ev.button !== 0 || ev.target.closest("button,input,a,select,textarea") || isMobile()) return;
    var w = W[key]; if (!w) return;
    var r = stage.getBoundingClientRect();
    if (w.max) {
      w.max = false;
      w.x = clamp(ev.clientX - r.left - w.w / 2, 0, Math.max(0, r.width - w.w));
      w.y = 0;
      applyGeom(key);
    }
    var sx = ev.clientX, sy = ev.clientY, ox = w.x, oy = w.y, edge = null, moved = false;
    bar.setPointerCapture(ev.pointerId);
    bar.classList.add("vs-dragging");
    function move(m) {
      var dx = m.clientX - sx, dy = m.clientY - sy;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
      moved = true;
      w.x = clamp(ox + dx, -(w.w - 90), Math.max(0, r.width - 90));
      w.y = clamp(oy + dy, 0, Math.max(0, r.height - 40));
      applyGeom(key);
      var px = m.clientX - r.left, py = m.clientY - r.top;
      edge = px < 6 ? "l" : (px > r.width - 6 ? "r" : (py < 4 ? "t" : null));
      if (edge) {
        if (!snapBox) { snapBox = el("div", "vs-snap"); stage.appendChild(snapBox); }
        var g = snapRect(edge, r);
        snapBox.style.left = g.x + "px"; snapBox.style.top = g.y + "px"; snapBox.style.width = g.w + "px"; snapBox.style.height = g.h + "px";
      } else if (snapBox) { snapBox.remove(); snapBox = null; }
    }
    function up() {
      bar.removeEventListener("pointermove", move);
      bar.removeEventListener("pointerup", up);
      bar.removeEventListener("pointercancel", up);
      bar.classList.remove("vs-dragging");
      if (snapBox) { snapBox.remove(); snapBox = null; }
      if (edge === "t") { w.max = true; applyGeom(key); }
      else if (edge) { var g = snapRect(edge, r); w.x = g.x; w.y = g.y; w.w = g.w; w.h = g.h; applyGeom(key); }
      if (moved) touched();
    }
    bar.addEventListener("pointermove", move);
    bar.addEventListener("pointerup", up);
    bar.addEventListener("pointercancel", up);
  }
  function snapRect(edge, r) {
    var half = Math.floor(r.width / 2);
    if (edge === "l") return { x: 0, y: 0, w: half, h: r.height };
    if (edge === "r") return { x: half, y: 0, w: r.width - half, h: r.height };
    return { x: 0, y: 0, w: r.width, h: r.height };
  }

  function startResize(ev, key, dir, h) {
    if (ev.button !== 0) return;
    var w = W[key]; if (!w) return;
    ev.preventDefault();
    ev.stopPropagation();
    var r = stage.getBoundingClientRect();
    var sx = ev.clientX, sy = ev.clientY, ow = w.w, oh = w.h;
    h.setPointerCapture(ev.pointerId);
    function move(m) {
      if (dir.indexOf("e") >= 0) w.w = clamp(ow + m.clientX - sx, 300, Math.max(300, r.width - w.x));
      if (dir.indexOf("s") >= 0) w.h = clamp(oh + m.clientY - sy, 200, Math.max(200, r.height - w.y));
      applyGeom(key);
    }
    function up() {
      h.removeEventListener("pointermove", move);
      h.removeEventListener("pointerup", up);
      h.removeEventListener("pointercancel", up);
      touched();
    }
    h.addEventListener("pointermove", move);
    h.addEventListener("pointerup", up);
    h.addEventListener("pointercancel", up);
  }

  /* ------------------------------------------------------------------ built-in apps */
  function makeWindow(key, title, tag, dot) {
    var s = el("section", "win");
    s.id = "win-" + key;
    s.dataset.app = key;
    s.setAttribute("aria-label", title);
    var bar = el("div", "win-bar");
    var t = el("div", "win-title");
    t.appendChild(el("span", "win-dot " + (dot || "cyan")));
    t.appendChild(el("strong", "", title));
    if (tag) t.appendChild(el("span", "tag", tag));
    var act = el("div", "win-actions");
    var mx = btn("win-btn", "\u25A2", "Maximize");
    mx.dataset.max = "win-" + key;
    var cl = btn("win-btn", "\u2715", "Close");
    cl.dataset.closeWin = "win-" + key;
    act.appendChild(mx);
    act.appendChild(cl);
    bar.appendChild(t);
    bar.appendChild(act);
    var body = el("div", "win-body");
    s.appendChild(bar);
    s.appendChild(body);
    stage.appendChild(s);
    return { win: s, body: body };
  }

  /* ---- Tools: OmniLens, OmniNotary, HoloVault and the .vey name checker, pre-installed ---- */
  function buildTools(body) {
    var fr = el("iframe", "vs-frame");
    fr.title = "Veylon Tools";
    fr.setAttribute("loading", "lazy");
    fr.addEventListener("load", function () {
      // same-origin page: hide the website header and footer inside the window (CSSOM, allowed by the CSP)
      try {
        var d = fr.contentDocument;
        var sh = d && d.styleSheets && d.styleSheets[0];
        if (sh) {
          sh.insertRule("#vey-header, #vey-footer { display: none !important; }", sh.cssRules.length);
          sh.insertRule("body { padding-top: 0 !important; }", sh.cssRules.length);
        }
      } catch (_) {}
    });
    fr.src = "../tools.html";
    body.appendChild(fr);
  }

  /* ---- Wallet, DEX, Launchpad, Domains: the real wallet page in a window (testnet wallet when VeilOS is on Testnet) ---- */
  var WALLET_TAB = { wallet: "receive", dex: "dex", launchpad: "launch", domains: "domains" };
  var walletFrames = {};
  function walletUrl(key) {
    return (net() === "testnet" ? "../dev/wallet.html#" : "../wallet/index.html#") + WALLET_TAB[key];
  }
  function buildWalletApp(key) {
    return function (body) {
      var fr = el("iframe", "vs-frame");
      fr.title = "Veylon " + APPBY[key].name;
      fr.setAttribute("loading", "lazy");
      fr.name = "vey-inapp"; // the wallet page then hides its own website header (the window has its own bar)
      fr.dataset.wnet = net();
      fr.src = walletUrl(key);
      walletFrames[key] = fr;
      body.appendChild(fr);
    };
  }
  function refreshWalletApp(key) {
    var fr = walletFrames[key];
    if (fr && fr.dataset.wnet !== net()) { fr.dataset.wnet = net(); fr.src = walletUrl(key); }
  }

  var builders = {
    wallet: buildWalletApp("wallet"),
    dex: buildWalletApp("dex"),
    launchpad: buildWalletApp("launchpad"),
    domains: buildWalletApp("domains"),
    tools: buildTools,
    notes: buildNotes,
    network: buildNetwork,
    settings: buildSettings
  };

  function ensureWin(key) {
    var e = winEl(key);
    if (e && WALLET_TAB[key]) refreshWalletApp(key);
    if (!e && builders[key]) {
      var a = APPBY[key];
      var made = makeWindow(key, a.name, WALLET_TAB[key] ? (net() === "testnet" ? "Testnet \u00B7 test coins" : "Mainnet") : key === "notes" ? "Encrypted \u00B7 holographic" : key === "network" ? "Live" : key === "tools" ? "Lens \u00B7 Notary \u00B7 Vault \u00B7 .vey" : "", key === "settings" ? "violet" : "ok");
      builders[key](made.body);
      e = made.win;
    }
    if (!e) return null;
    if (!W[key]) W[key] = { x: null, y: null, w: 0, h: 0, max: false, open: false, min: false };
    wireWindow(e, key);
    return e;
  }

  /* ---- Notes: text saved as an encrypted holographic file ---- */
  function buildNotes(body) {
    var holo = function () { return window.VeilosHolo; };
    var wrap = el("div", "vs-notes");
    var list = el("div", "vs-notes-list");
    var edit = el("div", "vs-notes-edit");
    var title = el("input", "vs-input"); title.type = "text"; title.placeholder = "Title"; title.maxLength = 80; title.setAttribute("aria-label", "Note title");
    var text = el("textarea", "vs-textarea"); text.placeholder = "Write here. Saving encrypts it on this device and stores it as shards on the network."; text.setAttribute("aria-label", "Note text");
    var row = el("div", "vs-row");
    var status = el("div", "vs-status");
    var cur = null;
    function say(msg, tone) { status.textContent = msg; status.className = "vs-status" + (tone ? " " + tone : ""); }
    function notesOnly() {
      var h = holo();
      return h ? h.userBlobs().filter(function (b) { return /\.(md|txt)$/i.test(b.filename || ""); }) : [];
    }
    function renderList() {
      list.textContent = "";
      var items = notesOnly();
      if (!items.length) list.appendChild(el("div", "vs-note", "No saved notes on " + (net() === "testnet" ? "Testnet" : "Mainnet") + " yet."));
      items.forEach(function (m) {
        var b = btn(cur && cur.id === m.id ? "on" : "", m.filename, m.filename, function () { load(m); });
        list.appendChild(b);
      });
    }
    async function load(m) {
      var h = holo();
      if (!h) return;
      say("Opening \u2026");
      try {
        var entry = await h.fetchBlob(m);
        text.value = await entry.blob.text();
        title.value = m.filename.replace(/\.(md|txt)$/i, "");
        cur = m;
        say("Opened " + m.filename + " (decrypted on this device).", "ok");
        renderList();
      } catch (err) { say("Could not open: " + (err && err.message || err), "err"); }
    }
    async function save() {
      var h = holo();
      if (!h) { say("The holographic vault is not ready.", "err"); return; }
      var raw = title.value.trim().replace(/[\\/:*?"<>|\u0000-\u001f]+/g, "-").replace(/^\.+/, "");
      if (!raw) raw = "Note " + new Date().toISOString().slice(0, 16).replace("T", " ");
      var name = /\.(md|txt)$/i.test(raw) ? raw : raw + ".md";
      if (!text.value.length) { say("Nothing to save yet.", "err"); return; }
      say("Encrypting and storing \u2026");
      try {
        var file = new File([text.value], name, { type: /\.txt$/i.test(name) ? "text/plain" : "text/markdown" });
        var meta = await h.uploadFile(file, { silent: true });
        if (!meta) { say("The network did not accept the note.", "err"); return; }
        // replace the older copy (same file, new content)
        var olds = h.userBlobs().filter(function (b) { return b.id !== meta.id && (b.filename === name || (cur && b.id === cur.id)); });
        for (var i = 0; i < olds.length; i++) await h.deleteBlob(olds[i], true);
        cur = meta;
        say("Saved " + name + " \u00B7 " + meta.shard_count + " shards \u00B7 80-byte anchor " + String(meta.anchor_hash || "").slice(0, 12) + "\u2026", "ok");
        renderList();
      } catch (err) { say("Save failed: " + (err && err.message || err), "err"); }
    }
    function fresh() { cur = null; title.value = ""; text.value = ""; say(""); renderList(); title.focus(); }
    row.appendChild(btn("btn pri sm", "Save to network", "Save to network", save));
    row.appendChild(btn("btn sm", "New", "New note", fresh));
    row.appendChild(status);
    edit.appendChild(title);
    edit.appendChild(text);
    edit.appendChild(row);
    wrap.appendChild(list);
    wrap.appendChild(edit);
    body.appendChild(wrap);
    window.addEventListener("veilos:holo-synced", renderList);
    window.addEventListener("veilos:network-changed", function () { cur = null; renderList(); });
    text.addEventListener("keydown", function (ev) { if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") { ev.preventDefault(); save(); } });
    renderList();
    api.newNote = fresh;
  }

  /* ---- Network: what this node says about the chain ---- */
  function buildNetwork(body) {
    var kv = el("dl", "vs-kv");
    var note = el("p", "vs-note", "Read from the node you are connected to. Every node is an equal door; only counts are shown, never node names or addresses.");
    var row = el("div", "vs-row");
    var st = el("div", "vs-status");
    row.appendChild(btn("btn sm", "Refresh", "Refresh", refresh));
    row.appendChild(st);
    body.appendChild(el("h4", "vs-sec", "Chain"));
    body.appendChild(kv);
    body.appendChild(row);
    body.appendChild(note);
    function line(k, v) { kv.appendChild(el("dt", "", k)); kv.appendChild(el("dd", "", v == null ? "\u2014" : String(v))); }
    async function refresh() {
      kv.textContent = "";
      st.textContent = "Reading \u2026";
      var n = net();
      try {
        var d = await window.VeylonMesh.fetchWithFailover("/api/veilos/status", { net: n, timeoutMs: 9000 });
        line("Network", d.chain_id);
        line("Block height", d.height);
        line("Node software", d.node_version);
        line("Encrypted files on this node", d.blobs_count);
        line("Names registered", d.domains_count);
        line("Holography", d.holography_enabled ? "on" : "off");
        line("Signatures", d.verification);
        line("Genesis", d.genesis_hash);
        var p = $("live-peers");
        line("Mesh", p ? p.textContent : "\u2014");
        st.textContent = "Updated " + new Date().toLocaleTimeString();
        st.className = "vs-status ok";
      } catch (err) {
        st.textContent = "Node not reachable: " + (err && err.message || "offline");
        st.className = "vs-status err";
      }
    }
    window.addEventListener("veilos:network-changed", function () { if (W.network && W.network.open) refresh(); });
    api.refreshNetwork = refresh;
    refresh();
  }

  /* ---- Settings: wallpaper, saved desktop ---- */
  function buildSettings(body) {
    body.appendChild(el("h4", "vs-sec", "Wallpaper"));
    var sw = el("div", "vs-swatches");
    var sbtns = {};
    Object.keys(WALLS).forEach(function (k) {
      var b = btn("vs-swatch", WALLS[k], WALLS[k], function () { setWallpaper(k); });
      b.dataset.wall = k;
      b.classList.add("vs-sw-" + k);
      sw.appendChild(b);
      sbtns[k] = b;
    });
    body.appendChild(sw);
    body.appendChild(el("p", "vs-note", "The holo field pulses on every new block of the network you are on. It is decoration; it does not change anything on the chain."));

    body.appendChild(el("h4", "vs-sec", "Your desktop on the network"));
    body.appendChild(el("p", "vs-note", "Your window layout, icon places and wallpaper are saved as an encrypted file (AES-256-GCM with your Vault Key) and stored as shards on the network, like any VeilOS file. Open VeilOS with the same Vault Key on another device and press Restore: the same desktop comes back. Nobody without your Vault Key can read it."));
    var row = el("div", "vs-row");
    var st = el("div", "vs-status");
    row.appendChild(btn("btn pri sm", "Save desktop now", "Save desktop now", function () { syncToNetwork(false); }));
    row.appendChild(btn("btn sm", "Restore from network", "Restore from network", function () { restoreFromNetwork(true); }));
    row.appendChild(btn("btn sm", "Reset layout", "Reset layout", function () { resetLayout(); }));
    body.appendChild(row);
    var auto = el("label", "vs-row");
    var cb = el("input"); cb.type = "checkbox"; cb.checked = layout.autosync;
    cb.addEventListener("change", function () { layout.autosync = cb.checked; touched(); });
    auto.appendChild(cb);
    auto.appendChild(el("span", "vs-note", "Save automatically 20 seconds after a change"));
    body.appendChild(auto);
    body.appendChild(st);
    api.settingsStatus = function (msg, tone) { st.textContent = msg; st.className = "vs-status" + (tone ? " " + tone : ""); };
    api.markWall = function (k) { Object.keys(sbtns).forEach(function (x) { sbtns[x].classList.toggle("on", x === k); }); };
    api.markWall(layout.wallpaper);
  }

  /* ------------------------------------------------------------------ save / restore on the network */
  function say(msg, tone) { if (api.settingsStatus) api.settingsStatus(msg, tone); }

  async function syncToNetwork(quiet) {
    var h = window.VeilosHolo;
    if (!h || !h.ready() || syncing) { if (!quiet) say("The holographic vault is not ready yet.", "err"); return; }
    syncing = true;
    try {
      layout.updated = layout.updated || Date.now();
      var payload = JSON.stringify(snapshot());
      var meta = await h.uploadFile(new File([payload], SYSFILE, { type: "application/json" }), { silent: true });
      if (!meta) throw new Error("the network did not accept it");
      var olds = h.blobs().filter(function (b) { return b.filename === SYSFILE && b.id !== meta.id; });
      for (var i = 0; i < olds.length; i++) await h.deleteBlob(olds[i], true);
      lastSyncedAt = Date.now();
      say("Desktop saved on " + (net() === "testnet" ? "Testnet" : "Mainnet") + " at " + new Date().toLocaleTimeString() + " (" + meta.shard_count + " shards).", "ok");
    } catch (err) {
      say("Could not save the desktop: " + (err && err.message || err), "err");
    }
    syncing = false;
  }

  async function restoreFromNetwork(force) {
    var h = window.VeilosHolo;
    if (!h || !h.ready()) { if (force) say("The holographic vault is not ready yet.", "err"); return; }
    var all = h.blobs().filter(function (b) { return b.filename === SYSFILE; }).sort(function (a, b) { return (b.stored_at_ms || 0) - (a.stored_at_ms || 0); });
    if (!all.length) { if (force) say("No saved desktop for this Vault Key on this network yet.", "err"); return; }
    try {
      var entry = await h.fetchBlob(all[0]);
      var remote = sanitize(JSON.parse(await entry.blob.text()), layout);
      if (!force && remote.updated <= layout.updated) return;
      applyLayout(remote);
      say("Desktop restored from the network (saved " + new Date(remote.updated).toLocaleString() + ").", "ok");
    } catch (err) {
      if (force) say("Could not restore: " + (err && err.message || err), "err");
    }
  }

  function applyLayout(next) {
    layout = next;
    try { localStorage.setItem(LS, JSON.stringify(layout)); } catch (_) {}
    setWallpaper(layout.wallpaper, true);
    placeIcons();
    Object.keys(W).forEach(function (k) { if (W[k].open) closeSilent(k); });
    layout.open.forEach(function (k) {
      var g = layout.wins[k];
      ensureWin(k);
      if (g) { W[k].x = g.x; W[k].y = g.y; W[k].w = g.w; W[k].h = g.h; W[k].max = g.max; }
      openWin(k, { quiet: true });
    });
    Object.keys(layout.wins).forEach(function (k) {
      if (W[k] && !W[k].open) { var g = layout.wins[k]; W[k].x = g.x; W[k].y = g.y; W[k].w = g.w; W[k].h = g.h; W[k].max = g.max; }
    });
  }

  function closeSilent(k) {
    var w = W[k], e = winEl(k);
    if (!w || !e) return;
    w.open = false; w.min = false;
    e.classList.remove("vs-open", "vs-min", "vs-front");
  }

  function resetLayout() {
    Object.keys(W).forEach(function (k) { closeSilent(k); W[k].x = null; });
    layout.icons = {};
    cascade = 0;
    placeIcons();
    front = null;
    renderTaskbar();
    touched();
    say("Layout reset.", "ok");
  }

  /* ------------------------------------------------------------------ desktop icons */
  var CELLW = 96, CELLH = 104, PAD = 10;
  var icons = [];
  var iconDragged = false;
  var coarse = window.matchMedia && window.matchMedia("(pointer: coarse)").matches;

  function iconId(b) {
    if (b.id === "vd-ico-upload") return "upload";
    if (b.dataset.vdOpen === "veyfs") return "veyfs-" + (b.dataset.vdFilter || "all");
    return b.dataset.vdOpen || b.dataset.shellApp || "x";
  }

  function addShellIcon(key, name, sub, badge, glyph) {
    var b = el("button", "vd-icon");
    b.type = "button";
    b.dataset.shellApp = key;
    b.appendChild(el("span", "vd-ico-badge " + badge, glyph));
    b.appendChild(el("span", "vd-ico-label", name));
    b.appendChild(el("span", "vd-ico-sub", sub));
    b.addEventListener("click", function () { openWin(key); });
    return b;
  }

  function buildIcons() {
    var grid = vdesk.querySelector(".vd-icon-grid");
    if (!grid) return;
    var ex = {};
    Array.prototype.forEach.call(grid.querySelectorAll(".vd-icon"), function (b) { ex[iconId(b)] = b; });
    var notes = addShellIcon("notes", "Notes", "Encrypted notes", "ok", "\uD83D\uDCDD");
    var tls = addShellIcon("tools", "Tools", "Lens, Notary, Vault", "cyan", "\uD83E\uDDF0");
    var netw = addShellIcon("network", "Network", "Live chain", "cyan", "\uD83D\uDCE1");
    var sett = addShellIcon("settings", "Settings", "Desktop", "violet", "\u2699");
    var wal = addShellIcon("wallet", "Wallet", "Send \u00B7 receive", "ok", "\uD83D\uDC5B");
    var dx = addShellIcon("dex", "DEX", "Swap \u00B7 pools", "cyan", "\uD83D\uDD04");
    var lp = addShellIcon("launchpad", "Launchpad", "New token + pool", "violet", "\uD83D\uDE80");
    var dom = addShellIcon("domains", ".vey Domains", "Names", "ok", "\uD83C\uDF10");
    var order = [ex.upload, ex["veyfs-all"], ex["veyfs-photo"], ex["veyfs-video"], ex.media, notes, ex.site, ex.crosschain, ex.market, wal, dx, lp, dom, tls, netw, sett];
    order.forEach(function (b) { if (b) { grid.appendChild(b); icons.push(b); b.dataset.vsId = iconId(b); wireIcon(b); } });
  }

  function rows() { return Math.max(1, Math.floor((vdesk.clientHeight - PAD) / CELLH)); }

  function placeIcons() {
    var nrows = rows();
    var taken = {};
    icons.forEach(function (b) { var p = layout.icons[b.dataset.vsId]; if (p) taken[p[0] + "," + p[1]] = true; });
    var i = 0;
    icons.forEach(function (b) {
      var id = b.dataset.vsId, p = layout.icons[id];
      if (!p) {
        var c, r;
        do { c = Math.floor(i / nrows); r = i % nrows; i++; } while (taken[c + "," + r]);
        p = [c, r];
        taken[c + "," + r] = true;
        b.dataset.auto = "1";
      }
      b.style.left = (PAD + p[0] * CELLW) + "px";
      b.style.top = (PAD + p[1] * CELLH) + "px";
      b._cell = p;
    });
  }

  function wireIcon(b) {
    // single click selects, double click opens (a single tap opens on touch screens)
    b.addEventListener("click", function (ev) {
      if (iconDragged) { ev.stopImmediatePropagation(); ev.preventDefault(); return; }
      if (ev._vsOpen || coarse) return;
      ev.stopImmediatePropagation();
      select(b);
    }, true);
    b.addEventListener("dblclick", function () {
      var ev = new MouseEvent("click", { bubbles: true, cancelable: true });
      ev._vsOpen = true;
      b.dispatchEvent(ev);
    });
    b.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") { ev.preventDefault(); var c = new MouseEvent("click", { bubbles: true, cancelable: true }); c._vsOpen = true; b.dispatchEvent(c); }
    });
    b.addEventListener("pointerdown", function (ev) {
      if (ev.button !== 0 || coarse) return;
      var sx = ev.clientX, sy = ev.clientY, ox = parseFloat(b.style.left), oy = parseFloat(b.style.top), on = false;
      b.setPointerCapture(ev.pointerId);
      function move(m) {
        var dx = m.clientX - sx, dy = m.clientY - sy;
        if (!on && Math.abs(dx) + Math.abs(dy) < 6) return;
        on = true;
        b.classList.add("drag");
        b.style.left = clamp(ox + dx, 0, vdesk.clientWidth - 88) + "px";
        b.style.top = clamp(oy + dy, 0, vdesk.clientHeight - 96) + "px";
      }
      function up() {
        b.removeEventListener("pointermove", move);
        b.removeEventListener("pointerup", up);
        b.removeEventListener("pointercancel", up);
        b.classList.remove("drag");
        if (!on) return;
        iconDragged = true;
        setTimeout(function () { iconDragged = false; }, 60);
        var c = clamp(Math.round((parseFloat(b.style.left) - PAD) / CELLW), 0, Math.max(0, Math.floor((vdesk.clientWidth - 330) / CELLW)));
        var r = clamp(Math.round((parseFloat(b.style.top) - PAD) / CELLH), 0, rows() - 1);
        var busy = icons.some(function (o) { return o !== b && o._cell && o._cell[0] === c && o._cell[1] === r; });
        var cell = busy ? b._cell : [c, r];
        layout.icons[b.dataset.vsId] = cell;
        b._cell = cell;
        b.style.left = (PAD + cell[0] * CELLW) + "px";
        b.style.top = (PAD + cell[1] * CELLH) + "px";
        touched();
      }
      b.addEventListener("pointermove", move);
      b.addEventListener("pointerup", up);
      b.addEventListener("pointercancel", up);
    });
  }

  function select(b) {
    icons.forEach(function (i) { i.classList.toggle("sel", i === b); });
  }

  /* ------------------------------------------------------------------ taskbar, start menu, context menu */
  var taskbar, tbMid, tbDot, tbNet, tbClock, tbDate, startMenu = null, ctxMenu = null;

  function buildTaskbar() {
    taskbar = el("div", "vs-taskbar");
    taskbar.setAttribute("role", "toolbar");
    taskbar.setAttribute("aria-label", "VeilOS taskbar");
    var left = el("div", "vs-tb-left");
    tbMid = el("div", "vs-tb-mid");
    var right = el("div", "vs-tb-right");
    var start = btn("vs-tb-btn start", "", "Start", function (ev) { ev.stopPropagation(); toggleStart(); });
    var img = el("img"); img.src = "./assets/logo-512.png"; img.alt = ""; start.appendChild(img);
    start.id = "vs-start-btn";
    tbMid.appendChild(start);
    var home = btn("vs-tb-btn vs-tb-home", "\u2302", "Home", function (ev) { ev.stopPropagation(); closeMenus(); Object.keys(W).forEach(function (k) { if (W[k].open && !W[k].min) minWin(k); }); });
    home.setAttribute("aria-label", "Home screen");
    left.appendChild(home);
    var tray = el("div", "vs-tray");
    tbDot = el("i", "dot");
    tbNet = el("span", "", "\u2026");
    tray.appendChild(tbDot);
    tray.appendChild(tbNet);
    tray.title = "Live status of the network you are on";
    var clock = el("div", "vs-clock");
    tbClock = el("span", "", "");
    tbDate = el("small", "", "");
    clock.appendChild(tbClock);
    clock.appendChild(tbDate);
    var sd = el("button", "vs-showdesk"); sd.type = "button"; sd.title = "Show desktop"; sd.setAttribute("aria-label", "Show desktop");
    sd.addEventListener("click", showDesktop);
    right.appendChild(tray);
    right.appendChild(clock);
    right.appendChild(sd);
    taskbar.appendChild(left);
    taskbar.appendChild(tbMid);
    taskbar.appendChild(right);
    doc.body.appendChild(taskbar);
    tick();
    setInterval(tick, 2000);
  }

  function tick() {
    var d = new Date();
    tbClock.textContent = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    tbDate.textContent = d.toLocaleDateString([], { day: "2-digit", month: "short", year: "numeric" });
    var h = $("live-height"), p = $("live-peers"), n = $("live-net-label");
    var ok = $("live-dot") && $("live-dot").classList.contains("ok");
    tbDot.className = "dot" + (ok ? " ok" : "");
    var t = (n ? n.textContent : "") + " \u00B7 " + (h ? h.textContent.replace("Height ", "") : "") + (p ? " \u00B7 " + p.textContent : "");
    tbNet.textContent = t;
  }

  function renderTaskbar() {
    if (!tbMid) return;
    // phone: while an app is on screen the second top bar row (Vault, status) folds away to give the app room
    root.classList.toggle("vs-app-open", Object.keys(W).some(function (k) { return W[k].open && !W[k].min; }));
    var keep = tbMid.firstChild;
    while (keep.nextSibling) tbMid.removeChild(keep.nextSibling);
    APPS.forEach(function (a) {
      var w = W[a.key];
      var isOpen = !!(w && w.open);
      if (!a.pin && !isOpen) return;
      var b = btn("vs-tb-btn" + (isOpen ? " on" : "") + (isOpen && !w.min && front === a.key ? " front" : ""), a.ic, a.name, function () { taskbarClick(a.key); });
      tbMid.appendChild(b);
    });
  }

  function closeMenus() {
    if (startMenu) { startMenu.remove(); startMenu = null; }
    if (ctxMenu) { ctxMenu.remove(); ctxMenu = null; }
  }

  function toggleStart() {
    if (startMenu) { closeMenus(); return; }
    closeMenus();
    startMenu = el("div", "vs-start");
    startMenu.addEventListener("pointerdown", function (e) { e.stopPropagation(); });
    var q = el("input", "vs-search"); q.type = "search"; q.placeholder = "Search apps or type a .vey name"; q.setAttribute("aria-label", "Search apps or open a .vey name");
    startMenu.appendChild(q);
    startMenu.appendChild(el("h4", "", "Apps"));
    var apps = el("div", "vs-apps");
    var tiles = [];
    APPS.forEach(function (a) {
      var b = el("button", "vs-app"); b.type = "button";
      b.appendChild(el("span", "ic", a.ic));
      b.appendChild(el("span", "", a.name));
      b.addEventListener("click", function () { closeMenus(); openWin(a.key); });
      b._name = a.name.toLowerCase();
      apps.appendChild(b);
      tiles.push(b);
    });
    startMenu.appendChild(apps);
    var vey = btn("vs-pill hidden", "", "", null);
    vey.style.marginTop = "8px";
    startMenu.appendChild(vey);
    startMenu.appendChild(el("h4", "", "Veylon pages"));
    var links = el("div", "vs-links");
    PAGES.forEach(function (p) {
      var a = el("a", "", p[0]);
      a.href = p[1]; a.target = "_top"; a.rel = "noopener";
      links.appendChild(a);
    });
    startMenu.appendChild(links);
    var foot = el("div", "vs-foot");
    var g1 = el("div", "grp");
    ["mainnet", "testnet"].forEach(function (n) {
      var b = btn("vs-pill" + (net() === n ? " on" : ""), n === "mainnet" ? "Mainnet" : "Testnet", "Switch to " + n, function () {
        var nb = doc.querySelector('.net-btn[data-net="' + n + '"]');
        if (nb) nb.click();
        closeMenus();
      });
      g1.appendChild(b);
    });
    var g2 = el("div", "grp");
    g2.appendChild(btn("vs-pill", "Vault key", "Vault key", function () { closeMenus(); var v = $("btn-vault-key"); if (v) v.click(); }));
    g2.appendChild(btn("vs-pill", "Show desktop", "Show desktop", function () { closeMenus(); showDesktop(); }));
    foot.appendChild(g1);
    foot.appendChild(g2);
    startMenu.appendChild(foot);
    taskbar.appendChild(startMenu);

    function openVey() {
      var v = q.value.trim();
      closeMenus();
      openWin("site");
      var inp = $("hologate-input");
      if (inp) { inp.value = v; var go = $("btn-hologate-go"); if (go) go.click(); }
    }
    q.addEventListener("input", function () {
      var s = q.value.trim().toLowerCase();
      tiles.forEach(function (t) { t.classList.toggle("hidden", !!s && t._name.indexOf(s) < 0); });
      var isVey = /\.vey$/.test(s) || /^[a-z0-9-]+(\.[a-z0-9-]+)*\.vey$/.test(s);
      vey.classList.toggle("hidden", !isVey);
      vey.textContent = "Open " + s + " in HoloGate";
    });
    vey.addEventListener("click", openVey);
    q.addEventListener("keydown", function (e) {
      if (e.key !== "Enter") return;
      var s = q.value.trim().toLowerCase();
      if (/\.vey$/.test(s)) { openVey(); return; }
      var first = tiles.filter(function (t) { return !t.classList.contains("hidden"); })[0];
      if (first) first.click();
    });
    setTimeout(function () { q.focus(); }, 0);
  }

  function showContext(ev) {
    ev.preventDefault();
    closeMenus();
    ctxMenu = el("div", "vs-menu");
    ctxMenu.addEventListener("pointerdown", function (e) { e.stopPropagation(); });
    function item(label, fn) { var b = btn("", label, null, function () { closeMenus(); fn(); }); ctxMenu.appendChild(b); }
    item("Upload file\u2026", function () { var u = $("btn-vd-hero-upload"); if (u) u.click(); });
    item("New note", function () { openWin("notes"); if (api.newNote) api.newNote(); });
    item("Open HoloGate", function () { openWin("site"); });
    item("Refresh files", function () { var r = $("btn-vd-refresh"); if (r) r.click(); });
    ctxMenu.appendChild(el("hr"));
    Object.keys(WALLS).forEach(function (k) { item("Wallpaper: " + WALLS[k], function () { setWallpaper(k); }); });
    ctxMenu.appendChild(el("hr"));
    item("Arrange icons", function () { layout.icons = {}; placeIcons(); touched(); });
    item("Save desktop to network", function () { syncToNetwork(false); });
    item("Settings", function () { openWin("settings"); });
    stage.appendChild(ctxMenu);
    var r = stage.getBoundingClientRect();
    ctxMenu.style.left = clamp(ev.clientX - r.left, 0, Math.max(0, r.width - 230)) + "px";
    ctxMenu.style.top = clamp(ev.clientY - r.top, 0, Math.max(0, r.height - 300)) + "px";
  }

  /* ------------------------------------------------------------------ holographic wallpaper */
  var canvas, ctx2, raf = 0, lastFrame = 0, nodes = [], packets = [], pulses = [], mouse = { x: 0, y: 0 }, colors = { a: "56,189,248", b: "45,212,191" };
  var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function readColors() {
    var testnet = root.getAttribute("data-network") === "testnet";
    colors = testnet ? { a: "245,158,11", b: "16,185,129" } : { a: "56,189,248", b: "45,212,191" };
  }

  function initField() {
    var mesh = 0;
    var p = $("live-peers");
    if (p) { var m = /Mesh\s+(\d+)/.exec(p.textContent); if (m) mesh = +m[1]; }
    var n = clamp(24 + mesh * 3, 24, 48);
    nodes = [];
    for (var i = 0; i < n; i++) {
      var th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1), r = 0.55 + Math.random() * 0.45;
      nodes.push({ x: r * Math.sin(ph) * Math.cos(th), y: r * Math.sin(ph) * Math.sin(th) * 0.7, z: r * Math.cos(ph) });
    }
    packets = [];
  }

  function resizeCanvas() {
    if (!canvas) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w = vdesk.clientWidth, h = vdesk.clientHeight;
    canvas.width = Math.max(1, Math.floor(w * dpr));
    canvas.height = Math.max(1, Math.floor(h * dpr));
    ctx2.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function frame(t) {
    raf = 0;
    if (layout.wallpaper === "plain" || doc.hidden) { if (layout.wallpaper === "plain") clearWall(); return; }
    if (t - lastFrame >= 33) { lastFrame = t; drawWall(t / 1000); }
    if (!reduced) raf = requestAnimationFrame(frame);
  }
  function clearWall() { if (ctx2) ctx2.clearRect(0, 0, vdesk.clientWidth, vdesk.clientHeight); }
  function startWall() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    resizeCanvas();
    if (layout.wallpaper === "plain") { clearWall(); return; }
    raf = requestAnimationFrame(frame);
  }

  function drawWall(t) {
    var W2 = vdesk.clientWidth, H = vdesk.clientHeight;
    ctx2.clearRect(0, 0, W2, H);
    var cx = W2 * 0.46, cy = H * 0.5;
    if (layout.wallpaper === "floor") {
      var hor = H * 0.46;
      var g = ctx2.createLinearGradient(0, hor, 0, H);
      g.addColorStop(0, "rgba(" + colors.b + ",0.00)");
      g.addColorStop(1, "rgba(" + colors.a + ",0.16)");
      ctx2.fillStyle = g;
      ctx2.fillRect(0, hor, W2, H - hor);
      ctx2.lineWidth = 1;
      for (var i = -14; i <= 14; i++) {
        ctx2.strokeStyle = "rgba(" + colors.a + "," + (0.22 - Math.abs(i) * 0.012).toFixed(3) + ")";
        ctx2.beginPath();
        ctx2.moveTo(cx + i * 14, hor);
        ctx2.lineTo(cx + i * W2 * 0.12, H);
        ctx2.stroke();
      }
      var off = (t * 0.25) % 1;
      for (var j = 0; j < 12; j++) {
        var k = (j + off) / 12, y = hor + (H - hor) * k * k;
        ctx2.strokeStyle = "rgba(" + colors.b + "," + (0.05 + 0.2 * k).toFixed(3) + ")";
        ctx2.beginPath(); ctx2.moveTo(0, y); ctx2.lineTo(W2, y); ctx2.stroke();
      }
      drawPulses(cx, hor, t, Math.min(W2, H));
      return;
    }
    var ang = t * 0.07 + mouse.x * 0.5, tilt = mouse.y * 0.35;
    var sa = Math.sin(ang), ca = Math.cos(ang), st = Math.sin(tilt), ct = Math.cos(tilt);
    var scale = Math.min(W2 * 0.4, H * 0.62), pts = nodes.map(function (n) {
      var x = n.x * ca + n.z * sa, z = -n.x * sa + n.z * ca;
      var y = n.y * ct - z * st; z = n.y * st + z * ct;
      var f = 1.6 / (2.4 - z);
      return { x: cx + x * scale * f, y: cy + y * scale * f, f: f, z: z };
    });
    ctx2.lineWidth = 1;
    for (var a = 0; a < pts.length; a++) {
      for (var b = a + 1; b < pts.length; b++) {
        var dx = nodes[a].x - nodes[b].x, dy = nodes[a].y - nodes[b].y, dz = nodes[a].z - nodes[b].z;
        var d = dx * dx + dy * dy + dz * dz;
        if (d < 0.32) {
          ctx2.strokeStyle = "rgba(" + colors.a + "," + ((0.32 - d) * 0.9 * Math.min(pts[a].f, pts[b].f)).toFixed(3) + ")";
          ctx2.beginPath(); ctx2.moveTo(pts[a].x, pts[a].y); ctx2.lineTo(pts[b].x, pts[b].y); ctx2.stroke();
        }
      }
    }
    pts.forEach(function (p) {
      ctx2.fillStyle = "rgba(" + colors.b + "," + clamp(0.35 + p.f * 0.35, 0, 1).toFixed(2) + ")";
      ctx2.beginPath(); ctx2.arc(p.x, p.y, 1.4 + p.f * 1.6, 0, 6.283); ctx2.fill();
    });
    // a shard travelling between two nodes now and then
    if (!reduced && packets.length < 5 && Math.random() < 0.04 && nodes.length > 2) {
      packets.push({ a: Math.floor(Math.random() * nodes.length), b: Math.floor(Math.random() * nodes.length), k: 0 });
    }
    packets = packets.filter(function (pk) {
      pk.k += 0.02;
      if (pk.k >= 1 || pk.a === pk.b) return false;
      var A = pts[pk.a], B = pts[pk.b];
      ctx2.fillStyle = "rgba(255,255,255,0.85)";
      ctx2.beginPath(); ctx2.arc(A.x + (B.x - A.x) * pk.k, A.y + (B.y - A.y) * pk.k, 2.2, 0, 6.283); ctx2.fill();
      return true;
    });
    drawPulses(cx, cy, t, Math.min(W2, H));
  }

  function drawPulses(cx, cy, t, size) {
    pulses = pulses.filter(function (p) {
      var k = (t - p.t0) / 2.2;
      if (k >= 1) return false;
      ctx2.strokeStyle = "rgba(" + colors.b + "," + (0.5 * (1 - k)).toFixed(3) + ")";
      ctx2.lineWidth = 2;
      ctx2.beginPath(); ctx2.arc(cx, cy, size * 0.12 + size * 0.55 * k, 0, 6.283); ctx2.stroke();
      return true;
    });
  }

  function setWallpaper(k, quiet) {
    if (!WALLS[k]) return;
    layout.wallpaper = k;
    if (api.markWall) api.markWall(k);
    startWall();
    if (!quiet) touched();
  }

  function buildWallpaper() {
    canvas = el("canvas");
    canvas.id = "vs-wall";
    canvas.setAttribute("aria-hidden", "true");
    vdesk.insertBefore(canvas, vdesk.firstChild);
    ctx2 = canvas.getContext("2d");
    readColors();
    initField();
    stage.addEventListener("pointermove", function (e) {
      var r = stage.getBoundingClientRect();
      mouse.x = ((e.clientX - r.left) / r.width - 0.5) * 2;
      mouse.y = ((e.clientY - r.top) / r.height - 0.5) * 2;
    });
    doc.addEventListener("visibilitychange", function () { if (!doc.hidden) startWall(); });
    // every new block makes the field pulse (the height in the top bar comes from the live node)
    var hEl = $("live-height");
    if (hEl && window.MutationObserver) {
      new MutationObserver(function () { pulses.push({ t0: performance.now() / 1000 }); if (reduced) drawWall(performance.now() / 1000); }).observe(hEl, { childList: true, characterData: true, subtree: true });
    }
    window.addEventListener("veilos:network-changed", function () { readColors(); });
  }

  /* ------------------------------------------------------------------ boot */
  var api = {};

  function relayout() {
    root.classList.toggle("vs-mobile", isMobile());
    Object.keys(W).forEach(keepInside);
    placeIcons();
    resizeCanvas();
    if (layout.wallpaper === "plain" || reduced) startWall();
  }

  /* Slightly animated "AI core" around the official logo. Decoration only; CSS does the motion and
     it stops when the system asks for reduced motion. The logo image itself is not changed. */
  function buildCore() {
    var logo = doc.querySelector(".vd-logo");
    if (!logo || logo.parentNode.classList.contains("vs-core")) return;
    var core = el("span", "vs-core");
    core.setAttribute("aria-hidden", "true");
    ["vs-ring r1", "vs-ring r2", "vs-ring r3", "vs-orbit", "vs-scan"].forEach(function (c) { core.appendChild(el("i", c)); });
    logo.parentNode.insertBefore(core, logo);
    core.appendChild(logo);
    var sub = doc.querySelector(".vd-title");
    if (sub && !doc.querySelector(".vs-core-tag")) {
      var tag = el("span", "vs-core-tag", "Veylon core \u00B7 online");
      tag.appendChild(el("b", "vs-dots", "")); sub.parentNode.insertBefore(tag, sub.nextSibling);
    }
  }

  function boot() {
    root.classList.add("vs-on");
    loadLocal();

    // the address bar becomes the address bar of the HoloGate window
    var bar = doc.querySelector(".hologate-bar");
    var siteBody = doc.querySelector("#win-site .win-body");
    if (bar && siteBody) siteBody.insertBefore(bar, siteBody.firstChild);

    buildWallpaper();
    buildCore();
    buildIcons();
    Array.prototype.forEach.call(stage.querySelectorAll(".win"), function (e) {
      var k = e.dataset.app;
      if (k) { W[k] = W[k] || { x: null, y: null, w: 0, h: 0, max: false, open: false, min: false }; wireWindow(e, k); }
    });
    buildTaskbar();
    relayout();
    setWallpaper(layout.wallpaper, true);
    renderTaskbar();

    // use the shell's own buttons for close and maximize (the old handlers switch the whole page)
    doc.addEventListener("click", function (ev) {
      var c = ev.target.closest && ev.target.closest("[data-close-win]");
      if (c) { ev.stopImmediatePropagation(); ev.preventDefault(); var w = c.closest(".win"); if (w) closeWin(w.dataset.app); return; }
      var m = ev.target.closest && ev.target.closest("[data-max]");
      if (m) { ev.stopImmediatePropagation(); ev.preventDefault(); var w2 = m.closest(".win"); if (w2) toggleMax(w2.dataset.app); }
    }, true);
    doc.addEventListener("pointerdown", function (ev) {
      if (startMenu && !startMenu.contains(ev.target) && ev.target.closest && !ev.target.closest("#vs-start-btn")) closeMenus();
      else if (ctxMenu && !ctxMenu.contains(ev.target)) closeMenus();
      if (!ev.target.closest || !ev.target.closest(".vd-icon")) icons.forEach(function (i) { i.classList.remove("sel"); });
    });
    doc.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closeMenus(); });
    vdesk.addEventListener("contextmenu", showContext);
    window.addEventListener("resize", relayout);
    if (window.ResizeObserver) new ResizeObserver(function () { relayout(); }).observe(vdesk);

    // windows from the last visit
    layout.open.forEach(function (k) {
      var g = layout.wins[k];
      ensureWin(k);
      if (g && W[k]) { W[k].x = g.x; W[k].y = g.y; W[k].w = g.w; W[k].h = g.h; W[k].max = g.max; }
      openWin(k, { quiet: true });
    });

    // the saved desktop of this Vault Key on the network (newer than ours -> use it)
    window.addEventListener("veilos:holo-synced", function () { restoreFromNetwork(false); });
    if (window.VeilosHolo && window.VeilosHolo.ready()) restoreFromNetwork(false);

    window.addEventListener("beforeunload", function () { try { snapshot(); localStorage.setItem(LS, JSON.stringify(layout)); } catch (_) {} });
  }

  window.VeilShell = {
    ready: true,
    open: function (key) { openWin(key); },
    close: closeWin,
    showDesktop: showDesktop,
    saveDesktop: function () { return syncToNetwork(false); },
    restoreDesktop: function () { return restoreFromNetwork(true); },
    state: function () { return { windows: Object.keys(W).filter(function (k) { return W[k].open; }), wallpaper: layout.wallpaper, front: front }; }
  };

  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", boot);
  else boot();
})();

// In Developer Mode the way out of this page leads back to the Developer home, not to the public site.
(function () { try { if (sessionStorage.getItem("vey.dev") === "1") document.querySelectorAll(".veilos-exit-btn").forEach(function (a) { a.setAttribute("href", "../dev/"); a.removeAttribute("target"); if (a.textContent) a.innerHTML = "&larr; Developer home"; }); } catch (_) {} })();
