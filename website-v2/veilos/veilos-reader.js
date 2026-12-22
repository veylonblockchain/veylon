/* VeilOS Reader: opens almost any file, edits text files, deletes files.
   Files from "My Files" stay encrypted on the network; they are decrypted in memory only.
   Honest limits: no built-in viewer for Office files (docx, xlsx, pptx), archives or other binary formats
   yet; for those the Reader shows file facts and a Download button. */
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var viewer = $("doc-viewer");
  if (!viewer || !$("doc-file-input")) return;

  var frame = $("doc-pdf-frame");
  var titleBar = $("doc-title-bar");
  var statusEl = $("doc-status");
  var bEdit = $("doc-edit"), bSave = $("doc-save"), bCancel = $("doc-cancel"), bDown = $("doc-download"), bDel = $("doc-delete");
  var pick = $("doc-pick");
  var MAX_TEXT = 512 * 1024; // show at most 512 KB as text; larger files are read-only and cut
  var MAX_EDIT = 256 * 1024;
  var cur = null; // { blob, name, mime, meta|null, text|null, editable }
  var urls = [];
  var delTimer = 0;

  function fmtBytes(n) { return window.VeilOS && window.VeilOS.formatBytes ? window.VeilOS.formatBytes(n) : n + " B"; }
  function say(msg, tone) { statusEl.textContent = msg || ""; statusEl.className = "small " + (tone === "err" ? "doc-err" : tone === "ok" ? "doc-ok" : "muted"); }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function freeUrls() { urls.forEach(function (u) { try { URL.revokeObjectURL(u); } catch (_) {} }); urls = []; }
  function mkUrl(b) { var u = URL.createObjectURL(b); urls.push(u); return u; }
  function ext(name) { var m = /\.([A-Za-z0-9]+)$/.exec(name || ""); return m ? m[1].toLowerCase() : ""; }

  var TEXT_EXT = "md markdown txt text log json csv tsv xml yml yaml toml ini conf cfg env html htm css js mjs ts tsx jsx py rs go c h cpp hpp java kt swift rb php sh bat ps1 sql tex srt vtt gitignore".split(" ");
  var IMG_EXT = "png jpg jpeg gif webp svg bmp ico avif".split(" ");
  var AV_EXT = "mp4 webm mov m4v mkv ogv mp3 wav ogg m4a flac aac opus".split(" ");

  function kindOf(name, mime) {
    var e = ext(name), m = mime || "";
    if (m === "application/pdf" || e === "pdf") return "pdf";
    if (/^image\//.test(m) || IMG_EXT.indexOf(e) >= 0) return "image";
    if (/^(audio|video)\//.test(m) || AV_EXT.indexOf(e) >= 0) return "av";
    if (TEXT_EXT.indexOf(e) >= 0 || /^text\//.test(m) || /json|xml|javascript/.test(m)) return "text";
    return "unknown";
  }

  async function looksLikeText(blob) {
    var buf = new Uint8Array(await blob.slice(0, 8192).arrayBuffer());
    if (!buf.length) return true;
    for (var i = 0; i < buf.length; i++) if (buf[i] === 0) return false;
    try { new TextDecoder("utf-8", { fatal: true }).decode(buf, { stream: true }); return true; } catch (_) { return false; }
  }

  function clearView() {
    freeUrls();
    viewer.textContent = "";
    viewer.classList.remove("hidden", "doc-image", "doc-editing");
    frame.classList.add("hidden");
    frame.removeAttribute("src");
  }

  /* --- small, safe Markdown: headings, lists, code blocks, bold, inline code; built from text nodes only --- */
  function inlineMd(parent, line) {
    var re = /(\*\*[^*]+\*\*|`[^`]+`)/g, last = 0, m;
    while ((m = re.exec(line))) {
      if (m.index > last) parent.appendChild(document.createTextNode(line.slice(last, m.index)));
      var t = m[0];
      var n = el(t[0] === "`" ? "code" : "strong", "", t[0] === "`" ? t.slice(1, -1) : t.slice(2, -2));
      parent.appendChild(n);
      last = m.index + t.length;
    }
    if (last < line.length) parent.appendChild(document.createTextNode(line.slice(last)));
  }
  function renderMarkdown(text) {
    var box = el("div", "doc-md");
    var lines = text.split(/\r?\n/), inCode = false, code = [], list = null;
    lines.forEach(function (ln) {
      if (/^```/.test(ln)) {
        if (inCode) { box.appendChild(el("pre", "doc-code", code.join("\n"))); code = []; inCode = false; } else { inCode = true; list = null; }
        return;
      }
      if (inCode) { code.push(ln); return; }
      var h = /^(#{1,4})\s+(.*)$/.exec(ln);
      if (h) { list = null; var hh = el("h" + Math.min(4, h[1].length + 1)); inlineMd(hh, h[2]); box.appendChild(hh); return; }
      var li = /^\s*[-*]\s+(.*)$/.exec(ln);
      if (li) { if (!list) { list = el("ul"); box.appendChild(list); } var it = el("li"); inlineMd(it, li[1]); list.appendChild(it); return; }
      list = null;
      if (!ln.trim()) return;
      var p = el("p"); inlineMd(p, ln); box.appendChild(p);
    });
    if (inCode && code.length) box.appendChild(el("pre", "doc-code", code.join("\n")));
    return box;
  }

  /* --- CSV / TSV as a table (first 300 rows) --- */
  function parseCsv(text, sep) {
    var rows = [], row = [], cell = "", q = false;
    for (var i = 0; i < text.length && rows.length < 301; i++) {
      var c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
      else if (c === '"') q = true;
      else if (c === sep) { row.push(cell); cell = ""; }
      else if (c === "\n") { row.push(cell.replace(/\r$/, "")); rows.push(row); row = []; cell = ""; }
      else cell += c;
    }
    if (cell || row.length) { row.push(cell); rows.push(row); }
    return rows;
  }
  function renderTable(text, sep) {
    var rows = parseCsv(text, sep), wrap = el("div", "doc-table-wrap"), t = el("table", "doc-table");
    rows.slice(0, 300).forEach(function (r, i) {
      var tr = el("tr");
      r.forEach(function (c) { tr.appendChild(el(i === 0 ? "th" : "td", "", c)); });
      t.appendChild(tr);
    });
    wrap.appendChild(t);
    if (rows.length > 300) wrap.appendChild(el("div", "small muted", "Showing the first 300 rows."));
    return wrap;
  }

  function hexPreview(buf) {
    var out = [];
    for (var i = 0; i < buf.length; i += 16) {
      var part = Array.prototype.slice.call(buf.subarray(i, i + 16));
      var hex = part.map(function (b) { return b.toString(16).padStart(2, "0"); }).join(" ");
      var asc = part.map(function (b) { return b >= 32 && b < 127 ? String.fromCharCode(b) : "."; }).join("");
      out.push(String(i.toString(16)).padStart(4, "0") + "  " + hex.padEnd(47, " ") + "  " + asc);
    }
    return out.join("\n");
  }

  function setButtons() {
    var holo = !!(cur && cur.meta);
    bEdit.classList.toggle("hidden", !(cur && cur.editable && !viewer.classList.contains("doc-editing")));
    bSave.classList.toggle("hidden", !(cur && ((viewer.classList.contains("doc-editing")) || (!holo && cur.blob && cur.name))));
    bCancel.classList.toggle("hidden", !viewer.classList.contains("doc-editing"));
    bDown.classList.toggle("hidden", !(cur && cur.blob));
    bDel.classList.toggle("hidden", !(cur && cur.blob));
    bSave.textContent = viewer.classList.contains("doc-editing") ? "Save to network" : "Store on network";
    bDel.textContent = "Delete";
    bDel.classList.remove("danger");
    clearTimeout(delTimer);
  }

  async function show(blob, name, mime, meta) {
    clearView();
    name = name || "File";
    mime = mime || blob.type || "";
    cur = { blob: blob, name: name, mime: mime, meta: meta || null, text: null, editable: false };
    titleBar.textContent = name + " (" + fmtBytes(blob.size) + (meta ? " \u00B7 Holographic" : "") + ")";
    var kind = kindOf(name, mime);
    say("");
    if (kind === "pdf") {
      viewer.classList.add("hidden");
      frame.src = mkUrl(blob);
      frame.classList.remove("hidden");
    } else if (kind === "image") {
      viewer.classList.add("doc-image");
      var img = el("img", "doc-img"); img.alt = name; img.src = mkUrl(blob);
      img.addEventListener("error", function () { viewer.textContent = "This image could not be decoded by your browser."; });
      viewer.appendChild(img);
    } else if (kind === "av") {
      if (window.VeilOS && window.VeilOS.playMediaBlob) {
        window.VeilOS.playMediaBlob(blob, { filename: name, mime_type: mime, kind: /^audio\//.test(mime) || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/i.test(name) ? "audio" : "video" });
        say("Opened in the Media Player.", "ok");
      }
    } else {
      var isText = kind === "text" || (await looksLikeText(blob));
      if (isText) {
        var big = blob.size > MAX_TEXT;
        var text = await (big ? blob.slice(0, MAX_TEXT) : blob).text();
        cur.text = text;
        cur.editable = blob.size <= MAX_EDIT;
        var e = ext(name);
        if (e === "md" || e === "markdown") viewer.appendChild(renderMarkdown(text));
        else if (e === "csv" || e === "tsv") viewer.appendChild(renderTable(text, e === "tsv" ? "\t" : ","));
        else if (e === "json") { var shown = text; try { shown = JSON.stringify(JSON.parse(text), null, 2); } catch (_) {} viewer.appendChild(el("pre", "doc-code", shown)); }
        else viewer.appendChild(el("pre", "doc-code", text));
        if (big) viewer.appendChild(el("div", "small muted", "Showing the first " + fmtBytes(MAX_TEXT) + " only. This file is too large to edit here."));
      } else {
        var info = el("div", "doc-info");
        info.appendChild(el("h4", "", "No built-in viewer for this format yet"));
        [["Name", name], ["Type", mime || "unknown"], ["Size", fmtBytes(blob.size)]].forEach(function (kv) { info.appendChild(el("div", "small", kv[0] + ": " + kv[1])); });
        info.appendChild(el("p", "small muted", "You can download it and open it with another app. First bytes of the file:"));
        var head = new Uint8Array(await blob.slice(0, 256).arrayBuffer());
        info.appendChild(el("pre", "doc-code", hexPreview(head)));
        viewer.appendChild(info);
      }
    }
    setButtons();
  }

  function startEdit() {
    if (!cur || !cur.editable) return;
    viewer.textContent = "";
    viewer.classList.add("doc-editing");
    var ta = el("textarea", "doc-textarea"); ta.id = "doc-textarea"; ta.value = cur.text || ""; ta.spellcheck = false;
    ta.setAttribute("aria-label", "Edit " + cur.name);
    ta.addEventListener("keydown", function (ev) { if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") { ev.preventDefault(); save(); } });
    viewer.appendChild(ta);
    setButtons();
    ta.focus();
  }
  async function cancelEdit() { if (cur) await show(cur.blob, cur.name, cur.mime, cur.meta); }

  async function save() {
    var h = window.VeilosHolo;
    if (!cur || !h || !h.ready || !h.ready()) { say("The holographic vault is not ready.", "err"); return; }
    var ta = $("doc-textarea");
    var blob = cur.blob, name = cur.name;
    if (ta && viewer.classList.contains("doc-editing")) blob = new Blob([ta.value], { type: cur.mime || "text/plain" });
    say("Encrypting and storing \u2026");
    try {
      var file = new File([blob], name, { type: cur.mime || blob.type || "application/octet-stream" });
      var meta = await h.uploadFile(file, { silent: true });
      if (!meta) { say("The network did not accept the file.", "err"); return; }
      var olds = h.userBlobs().filter(function (b) { return b.id !== meta.id && (b.filename === name || (cur.meta && b.id === cur.meta.id)); });
      for (var i = 0; i < olds.length; i++) await h.deleteBlob(olds[i], true);
      await show(file, name, file.type, meta);
      say("Saved " + name + " \u00B7 " + meta.shard_count + " shards.", "ok");
      renderPick();
    } catch (err) { say("Save failed: " + (err && err.message || err), "err"); }
  }

  function download() {
    if (!cur) return;
    var a = document.createElement("a");
    a.href = URL.createObjectURL(cur.blob); a.download = cur.name; a.rel = "noopener";
    document.body.appendChild(a); a.click();
    setTimeout(function () { try { URL.revokeObjectURL(a.href); a.remove(); } catch (_) {} }, 4000);
  }

  // Delete asks once ("tap again"), never with a pop-up, so it also works on phones.
  async function del() {
    if (!cur) return;
    if (!bDel.classList.contains("danger")) {
      bDel.classList.add("danger"); bDel.textContent = "Tap again to delete";
      clearTimeout(delTimer); delTimer = setTimeout(function () { bDel.classList.remove("danger"); bDel.textContent = "Delete"; }, 4000);
      return;
    }
    clearTimeout(delTimer);
    var h = window.VeilosHolo, name = cur.name, stored = !!cur.meta;
    if (cur.meta && h) { var ok = await h.deleteBlob(cur.meta, true); if (!ok) { say("Delete failed.", "err"); setButtons(); return; } }
    cur = null; clearView();
    titleBar.textContent = "Deleted " + name;
    viewer.textContent = stored ? "The file is gone from the network." : "Closed. The file was never stored on the network.";
    setButtons(); renderPick(); say("Deleted " + name + ".", "ok");
  }

  /* --- My Files picker --- */
  function renderPick() {
    if (pick.classList.contains("hidden")) return;
    pick.textContent = "";
    var h = window.VeilosHolo, items = h ? h.userBlobs() : [];
    if (!items.length) { pick.appendChild(el("div", "small muted", "No files yet. Upload one from the desktop (+ Upload File).")); return; }
    items.forEach(function (m) {
      var b = el("button", "doc-pick-item", m.filename + " \u00B7 " + fmtBytes(m.size_bytes || 0));
      b.type = "button";
      b.addEventListener("click", async function () {
        say("Decrypting \u2026");
        try { var entry = await h.fetchBlob(m); pick.classList.add("hidden"); await show(entry.blob, m.filename, m.mime_type, m); }
        catch (err) { say("Could not open: " + (err && err.message || err), "err"); }
      });
      pick.appendChild(b);
    });
  }

  // replace the old text-only file handler
  var input = $("doc-file-input"), fresh = input.cloneNode(true);
  input.parentNode.replaceChild(fresh, input);
  fresh.addEventListener("change", function (e) { var f = e.target.files && e.target.files[0]; if (f) show(f, f.name, f.type, null); e.target.value = ""; });
  $("doc-files-btn").addEventListener("click", function () { pick.classList.toggle("hidden"); renderPick(); });
  bEdit.addEventListener("click", startEdit);
  bSave.addEventListener("click", save);
  bCancel.addEventListener("click", cancelEdit);
  bDown.addEventListener("click", download);
  bDel.addEventListener("click", del);
  window.addEventListener("veilos:holo-synced", renderPick);
  window.addEventListener("veilos:network-changed", function () { cur = null; setButtons(); renderPick(); });

  // presets (Welcome Guide / How VEY Works) clear the file actions
  document.querySelectorAll("[data-doc-preset]").forEach(function (b) { b.addEventListener("click", function () { cur = null; viewer.classList.remove("doc-image", "doc-editing"); freeUrls(); setButtons(); say(""); }); });

  if (window.VeilOS) {
    window.VeilOS.openDocBlob = async function (blob, meta) {
      window.VeilOS.openApp("docs");
      meta = meta || {};
      await show(blob, meta.filename || "Document", meta.mime_type || blob.type, meta.id ? meta : null);
    };
    window.VeilOS.openDocFile = function (f) { return show(f, f.name, f.type, null); };
  }
  setButtons();
})();
