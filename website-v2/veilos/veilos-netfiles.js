/* VeilOS Network Files: upload, play, share and delete files stored as holographic capsules (8 pieces on 8 nodes, any 4 rebuild).
   Talks to /api/capsule/f/* of a Veylon node. Private files are encrypted in this browser (AES-256-GCM); the node never sees the key.
   Payments are plain transfers to the Genesis Treasury; this screen shows the exact amount and waits for the block. */
(function () {
  "use strict";
  var CH = 2097152, SEAL = 16, P = "/api/capsule/f/";
  var LSK = "veilos.netfiles.v1";
  var enc = new TextEncoder(), dec = new TextDecoder();

  /* ---------- small helpers ---------- */
  function $e(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
  function hex(buf) { var a = new Uint8Array(buf), s = ""; for (var i = 0; i < a.length; i++) s += (a[i] < 16 ? "0" : "") + a[i].toString(16); return s; }
  function unhex(h) { var a = new Uint8Array(h.length / 2); for (var i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a; }
  function rnd(n) { return hex(crypto.getRandomValues(new Uint8Array(n))); }
  async function sha(s) { return hex(await crypto.subtle.digest("SHA-256", typeof s === "string" ? enc.encode(s) : s)); }
  function human(n) { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " KB"; if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB"; return (n / 1073741824).toFixed(2) + " GB"; }
  function vey(base) { return (base / 1e9).toFixed(9).replace(/0+$/, "").replace(/\.$/, ".0") + " VEY"; }
  function ivFor(i) { var iv = new Uint8Array(12); new DataView(iv.buffer).setUint32(8, i); return iv; }
  function load() { try { var s = JSON.parse(localStorage.getItem(LSK) || "{}"); s.files = s.files || {}; return s; } catch (e) { return { files: {} }; } }
  function save(s) { localStorage.setItem(LSK, JSON.stringify(s)); }
  function autoNode(net) { return net === "testnet" ? "https://veylon-gcp.fthelper.app/testnet" : "https://veylon-gcp.fthelper.app"; }
  function defaultNode(net) {
    if (window.VeylonLab && window.VeylonLab.origin) return window.VeylonLab.origin;
    var q = new URLSearchParams(location.search).get("cap");
    var st = load();
    if (q) return q.replace(/\/+$/, "");
    if (st.node) return st.node;
    return autoNode(net);
  }
  function kindOf(rec) {
    var k = rec.kind; if (k === "video" || k === "audio" || k === "pdf" || k === "image" || k === "zip") return k;
    var m = /\.([a-z0-9]+)$/i.exec(rec.name || ""), e = m ? m[1].toLowerCase() : "";
    if (/^(mp4|webm|mov|mkv|m4v|ogv)$/.test(e)) return "video"; if (/^(mp3|wav|ogg|m4a|flac|aac|opus)$/.test(e)) return "audio";
    if (e === "pdf") return "pdf"; if (/^(png|jpe?g|gif|webp|svg|bmp)$/.test(e)) return "image"; if (e === "zip") return "zip"; return k || "file";
  }
  function mimeByName(rec) {
    var m = /\.([a-z0-9]+)$/i.exec(rec.name || ""), e = m ? m[1].toLowerCase() : "";
    return { mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime", mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg", m4a: "audio/mp4", flac: "audio/flac", pdf: "application/pdf", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp" }[e] || "application/octet-stream";
  }
  function kindIcon(k, site) { if (site) return "\uD83C\uDF10"; return { video: "\uD83C\uDF9E", audio: "\uD83C\uDFB5", pdf: "\uD83D\uDCC4", image: "\uD83D\uDDBC", zip: "\uD83D\uDDDC", text: "\uD83D\uDCDD" }[k] || "\uD83D\uDCC1"; }

  function build(body, ctx) {
    var net = (ctx && ctx.net) || function () { return "mainnet"; };
    var root = $e("div", "nf"); body.appendChild(root);
    var S = load();
    var node = defaultNode(net());
    var tab = "mine";
    var viewer = $e("div"), status = $e("div", "muted"), main = $e("div");
    var live = {}; // id -> latest record
    var busy = false, gen = 0; // gen: a slow screen never draws over the one opened after it

    function say(msg, cls) { status.textContent = msg; status.className = "muted " + (cls || ""); }
    function auth(it) { return it.tok ? "t=" + it.tok : it.proof ? "s=" + it.proof : ""; }
    async function call(method, path, bodyData, ct, tmo) {
      var init = { method: method, headers: {} };
      if (bodyData != null) { init.body = bodyData instanceof Uint8Array || bodyData instanceof Blob ? bodyData : JSON.stringify(bodyData); init.headers["content-type"] = ct || "application/json"; }
      var ctl = new AbortController(); var tm = setTimeout(function () { ctl.abort(); }, tmo || 60000); init.signal = ctl.signal;
      try {
        var r = await fetch(node + P + path, init);
        var buf = new Uint8Array(await r.arrayBuffer());
        var j = null; if (buf.length < 400000 && /json/.test(r.headers.get("content-type") || "")) { try { j = JSON.parse(dec.decode(buf)); } catch (e) {} }
        return { status: r.status, json: j, buf: buf, headers: r.headers };
      } finally { clearTimeout(tm); }
    }
    async function pageApi(path) { var r = await fetch(node + path); var j = null; try { j = await r.json(); } catch (e) {} return { status: r.status, json: j }; }

    /* ---------- header ---------- */
    // no node address on screen: only an address the person chose themselves is shown, and only when they open this
    var head = $e("details", "muted"); head.appendChild($e("summary", "", "Advanced: choose a node"));
    var nodeIn = $e("input"); nodeIn.type = "text"; nodeIn.value = node === autoNode(net()) ? "" : node; nodeIn.placeholder = "automatic"; nodeIn.size = 30; nodeIn.setAttribute("aria-label", "Node address"); nodeIn.id = "nf-node";
    var setB = $e("button", "sm", "Connect"); setB.id = "nf-connect";
    head.appendChild(nodeIn); head.appendChild(setB);
    setB.addEventListener("click", function () { var v = nodeIn.value.trim().replace(/\/+$/, ""); node = v || autoNode(net()); S.node = v; save(S); refresh(); });
    var tabs = $e("div", "row tabs");
    [["mine", "My files"], ["public", "Public files"], ["upload", "Upload"], ["open", "Open with code"], ["domains", ".vey names"]].forEach(function (t) {
      var b = $e("button", "", t[1]); b.dataset.tab = t[0]; b.addEventListener("click", function () { tab = t[0]; render(); }); tabs.appendChild(b);
    });
    root.appendChild(head); root.appendChild(tabs); root.appendChild(status); root.appendChild(main); root.appendChild(viewer);

    /* ---------- encryption ---------- */
    async function importKey(h) { return crypto.subtle.importKey("raw", unhex(h), "AES-GCM", false, ["encrypt", "decrypt"]); }
    async function wrapKey(code) { return crypto.subtle.importKey("raw", unhex(await sha("veylon-share-wrap-v1:" + code)), "AES-GCM", false, ["encrypt", "decrypt"]); }

    /* ---------- upload ---------- */
    async function doUpload(file, opts, box) {
      if (busy) return say("One upload at a time.", "bad");
      busy = true;
      try {
        var priv = opts.priv;
        var meta = { name: file.name, size: file.size, visibility: priv ? "private" : "public", encrypted: priv, days: opts.days };
        var r = await call("POST", "new", meta);
        if (r.status !== 200) { say("The node refused: " + ((r.json && r.json.error) || r.status), "bad"); return; }
        var id = r.json.id, tok = r.json.owner_token, n = r.json.chunks, key = null, keyObj = null;
        if (priv) { key = rnd(32); keyObj = await importKey(key); }
        S.files[id] = { id: id, tok: tok, key: key, name: file.name, node: node, priv: priv }; save(S);
        if (r.json.pay_due > 0) {
          var due = r.json.pay_due;
          var info = await call("GET", "info");
          var payBox = $e("div", "pay");
          payBox.appendChild($e("div", "", "Payment needed: send exactly " + vey(due) + " (" + due + " base units) as a plain transfer to the Genesis Treasury. The upload starts when it is in a block."));
          var cp = $e("button", "sm", "Copy amount"); cp.addEventListener("click", function () { navigator.clipboard && navigator.clipboard.writeText((due / 1e9).toFixed(9)); });
          payBox.appendChild(cp); box.appendChild(payBox);
          var ok = false;
          for (var w = 0; w < 300; w++) {
            var c0 = await call("POST", id + "/c/0?t=" + tok + "&h=" + "0".repeat(64), new Uint8Array([1]), "application/octet-stream");
            if (c0.status !== 402) { ok = true; break; }
            say("Waiting for your payment to appear in a block (" + (w * 2) + " s)...");
            await new Promise(function (res) { setTimeout(res, 2000); });
          }
          payBox.remove();
          if (!ok) { say("No payment seen. The file stays pending on the node; paying later still works.", "bad"); return; }
        }
        var bar = $e("div", "bar"), fill = $e("i"); bar.appendChild(fill); box.appendChild(bar);
        var t0 = performance.now(), sent = 0;
        for (var i = 0; i < n; i++) {
          var plain = new Uint8Array(await file.slice(i * CH, Math.min(file.size, (i + 1) * CH)).arrayBuffer());
          var data = plain;
          if (priv) data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ivFor(i) }, keyObj, plain));
          var h = await sha(data);
          var done = false;
          for (var a = 0; a < 200 && !done; a++) {
            var u = await call("POST", id + "/c/" + i + "?t=" + tok + "&h=" + h, data, "application/octet-stream", 120000);
            if (u.status === 200) done = true; else if (u.status === 503 || u.status === 429) await new Promise(function (res) { setTimeout(res, 300); });
            else { say("Chunk " + i + " failed: " + ((u.json && u.json.error) || u.status), "bad"); return; }
          }
          if (!done) { say("The node stayed busy; try again.", "bad"); return; }
          sent += plain.length; fill.style.width = (100 * (i + 1) / n) + "%";
          var secs = (performance.now() - t0) / 1000;
          say("Uploading " + human(sent) + " of " + human(file.size) + " at " + (sent / 1048576 / Math.max(secs, 0.001)).toFixed(1) + " MB/s");
        }
        var f = await call("POST", id + "/finish?t=" + tok, {}, null, 300000);
        var secs2 = (performance.now() - t0) / 1000;
        if (f.status !== 200) { say("Finish failed: " + ((f.json && f.json.error) || f.status), "bad"); return; }
        S.files[id].kind = f.json.kind; save(S);
        say("Done: " + file.name + " (" + human(file.size) + ", " + (f.json.kind || "file") + ") in " + secs2.toFixed(1) + " s = " + (file.size / 1048576 / Math.max(secs2, 0.001)).toFixed(1) + " MB/s. " + (priv ? "Encrypted here; the key stays in this browser." : "Public."), "ok");
        tab = "mine"; render();
      } catch (e) { say("Upload error: " + e.message, "bad"); } finally { busy = false; }
    }

    /* ---------- read ---------- */
    async function readAll(it, rec, onp) {
      var parts = [], keyObj = null;
      if (rec.encrypted) { if (!it.key) throw new Error("this browser has no key for this file"); keyObj = await importKey(it.key); }
      for (var i = 0; i < rec.chunks; i++) {
        var g = await call("GET", rec.id + "/c/" + i + "?" + auth(it), null, null, 120000);
        if (g.status !== 200) throw new Error("chunk " + i + ": " + g.status);
        var d = g.buf;
        if (rec.encrypted) d = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: ivFor(i) }, keyObj, d));
        parts.push(d); if (onp) onp(i + 1, rec.chunks);
      }
      return new Blob(parts, { type: rec.mime || "application/octet-stream" });
    }
    function mimeOf(rec) { return rec.mime && rec.mime !== "application/octet-stream" ? rec.mime : mimeByName(rec); }

    async function openItem(it, rec) {
      viewer.textContent = "";
      var box = $e("div"); viewer.appendChild(box); box.appendChild($e("strong", "", rec.name));
      var t0 = performance.now();
      var kind = kindOf(rec);
      try {
        if (rec.site) { var tk = await call("POST", rec.id + "/ticket?" + auth(it), {}); if (tk.status !== 200) throw new Error("ticket " + tk.status); var a = $e("a", "sm", "Open the site"); a.href = node + tk.json.url; a.target = "_blank"; a.rel = "noopener"; box.appendChild(a); say("Site ticket ready (valid for a short time).", "ok"); return; }
        var el2, url;
        if (!rec.encrypted && (kind === "video" || kind === "audio")) {
          // plain files stream with HTTP ranges: the player asks for what it needs
          url = node + P + rec.id + "/raw" + (auth(it) ? "?" + auth(it) : "");
          el2 = $e(kind === "video" ? "video" : "audio"); el2.controls = true; el2.preload = "metadata"; el2.src = url; el2.id = "nf-player";
          el2.addEventListener("loadeddata", function () { say("Player ready " + Math.round(performance.now() - t0) + " ms after you pressed Play (streaming, no full download).", "ok"); });
          box.appendChild(el2); return;
        }
        var prog = $e("div", "bar"), fl = $e("i"); prog.appendChild(fl); box.appendChild(prog);
        var blob = await readAll(it, rec, function (a2, b2) { fl.style.width = (100 * a2 / b2) + "%"; say("Fetching and decrypting " + a2 + " / " + b2 + " pieces..."); });
        blob = new Blob([blob], { type: mimeOf(rec) }); prog.remove(); window.VeilosNetFiles.last = blob;
        url = URL.createObjectURL(blob);
        if (kind === "video" || kind === "audio") { el2 = $e(kind === "video" ? "video" : "audio"); el2.controls = true; el2.src = url; el2.id = "nf-player"; el2.addEventListener("loadeddata", function () { say("Decrypted and ready in " + Math.round(performance.now() - t0) + " ms.", "ok"); }); box.appendChild(el2); }
        else if (kind === "image") { var im = $e("img"); im.src = url; box.appendChild(im); say("Opened " + human(blob.size) + " in " + Math.round(performance.now() - t0) + " ms.", "ok"); }
        else { var ln = $e("a", "sm", kind === "pdf" ? "Open the document" : "Open"); ln.href = url; ln.target = "_blank"; ln.rel = "noopener"; box.appendChild(ln); say("Ready: " + human(blob.size) + " in " + Math.round(performance.now() - t0) + " ms.", "ok"); }
      } catch (e) { say("Could not open: " + e.message, "bad"); }
    }
    async function download(it, rec) {
      try {
        var blob;
        blob = await readAll(it, rec, function (a, b) { say((rec.encrypted ? "Downloading and decrypting " : "Downloading ") + a + " / " + b); });
        window.VeilosNetFiles.last = blob; var a2 = $e("a"); a2.href = URL.createObjectURL(blob); a2.download = rec.name; document.body.appendChild(a2); a2.click(); a2.remove(); say("Saved " + rec.name, "ok");
      } catch (e) { say("Download failed: " + e.message, "bad"); }
    }

    /* ---------- actions ---------- */
    async function share(it, rec) {
      var code = rnd(16), proof = await sha("veylon-share-v1:" + code), wrapped = "";
      if (rec.encrypted) { var wk = await wrapKey(code); var iv = crypto.getRandomValues(new Uint8Array(12)); var ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, wk, unhex(it.key))); wrapped = hex(iv) + hex(ct); }
      var hours = parseInt(prompt("How many hours should the code work?", "24") || "0", 10); if (!hours) return;
      var dl = confirm("Allow the other person to download the file? OK = view and download, Cancel = view only.");
      var r = await call("POST", rec.id + "/share?t=" + it.tok, { proof: proof, hours: hours, download: dl, label: "link", wrapped: wrapped });
      if (r.status !== 200) return say("Could not share: " + ((r.json && r.json.error) || r.status), "bad");
      var link = location.origin + location.pathname + "#netfiles=" + code + "@" + encodeURIComponent(node);
      viewer.textContent = ""; var b = $e("div", "pay"); b.id = "nf-sharebox";
      b.appendChild($e("div", "", "Share code (shown once; the node stores only its hash):")); var c = $e("code", "", code); c.id = "nf-sharecode"; b.appendChild(c);
      b.dataset.link = link; var lb = $e("button", "sm", "Copy link"); lb.id = "nf-copylink";
      lb.addEventListener("click", function () { if (navigator.clipboard) navigator.clipboard.writeText(link).then(function () { say("Link copied.", "ok"); }, function () { prompt("Copy the link", link); }); else prompt("Copy the link", link); });
      b.appendChild(lb); viewer.appendChild(b);
      S.files[rec.id].lastShare = r.json.share; save(S); say("Share code made, valid " + hours + " h, " + (dl ? "view and download" : "view only") + ".", "ok");
    }
    async function revoke(it, rec, sid) { var r = await call("POST", rec.id + "/revoke?t=" + it.tok, { share: sid }); say(r.status === 200 ? "Code revoked. It stops working now." : "Could not revoke: " + r.status, r.status === 200 ? "ok" : "bad"); refresh(); }
    async function del(it, rec) {
      if (!confirm("Delete " + rec.name + "? Deleting costs a small fee paid to the Genesis Treasury.")) return;
      var r = await call("POST", rec.id + "/delete?t=" + it.tok, {});
      if (r.status === 402) {
        var due = r.json.send_amount;
        viewer.textContent = ""; var b = $e("div", "pay"); b.id = "nf-delpay"; b.textContent = "Deleting costs " + vey(due) + ". Send exactly " + (due / 1e9).toFixed(9) + " VEY to the Genesis Treasury, then press Delete again.";
        viewer.appendChild(b); say("Delete fee needed: " + due + " base units.");
      } else if (r.status === 200) { delete S.files[rec.id]; save(S); say("Deleted. The pieces are removed from the nodes.", "ok"); viewer.textContent = ""; refresh(); }
      else say("Delete failed: " + ((r.json && r.json.error) || r.status), "bad");
    }

    /* ---------- screens ---------- */
    function card(it, rec, mine) {
      var row = $e("div", "item"); row.dataset.id = rec.id;
      row.appendChild($e("span", "ic", kindIcon(kindOf(rec), rec.site)));
      var nm = $e("div", "nm"); nm.appendChild($e("div", "", rec.name)); nm.appendChild($e("div", "muted", human(rec.size) + " \u00B7 " + (rec.encrypted ? "private, encrypted" : rec.visibility || "") + " \u00B7 " + (rec.status || "") + (rec.shares && rec.shares.length ? " \u00B7 " + rec.shares.filter(function (s) { return !s.revoked_ms; }).length + " active code(s)" : "")));
      row.appendChild(nm);
      var ready = rec.status === "ready";
      if (ready) { var pb = $e("button", "sm", rec.site ? "Open site" : (kindOf(rec) === "video" || kindOf(rec) === "audio") ? "Play" : "Open"); pb.dataset.act = "open"; pb.addEventListener("click", function () { openItem(it, rec); }); row.appendChild(pb); }
      var canDl = mine || (rec.share && rec.share.download) || (!rec.share && rec.visibility === "public");
      if (ready && canDl && !rec.site) { var db = $e("button", "sm", "Download"); db.dataset.act = "download"; db.addEventListener("click", function () { download(it, rec); }); row.appendChild(db); }
      if (mine) {
        var sb = $e("button", "sm", "Share"); sb.dataset.act = "share"; sb.addEventListener("click", function () { share(it, rec); }); row.appendChild(sb);
        (rec.shares || []).filter(function (s) { return !s.revoked_ms; }).forEach(function (s) { var rb = $e("button", "sm", "Stop code " + s.id.slice(0, 4)); rb.dataset.act = "revoke"; rb.addEventListener("click", function () { revoke(it, rec, s.id); }); row.appendChild(rb); });
        var xb = $e("button", "sm", "Delete"); xb.dataset.act = "delete"; xb.addEventListener("click", function () { del(it, rec); }); row.appendChild(xb);
      }
      return row;
    }
    async function renderMine(my) {
      main.textContent = ""; var ids = Object.keys(S.files).filter(function (k) { return S.files[k].node === node; });
      if (!ids.length) { main.appendChild($e("div", "muted", "No files here yet. Use Upload.")); return; }
      for (var i = 0; i < ids.length; i++) {
        var it = S.files[ids[i]]; var r = await call("GET", it.id + "?t=" + it.tok);
        if (my !== gen) return;
        if (r.status === 404) { main.appendChild($e("div", "muted", it.name + ": no longer on this node (deleted or expired).")); continue; }
        if (r.status !== 200) continue; live[it.id] = r.json; main.appendChild(card(it, r.json, true));
      }
    }
    async function renderPublic(my) {
      main.textContent = ""; var r = await call("GET", "list");
      if (my !== gen) return;
      if (r.status !== 200) { main.appendChild($e("div", "bad", "This node has no file service (" + ((r.json && r.json.error) || r.status) + ").")); return; }
      var l = (r.json && r.json.public) || [];
      if (!l.length) main.appendChild($e("div", "muted", "No public files on this node yet."));
      l.forEach(function (x) { var rec = { id: x.id, name: x.name, kind: x.kind, size: x.size, visibility: "public", status: "ready", site: x.site, encrypted: false, chunks: Math.ceil(x.size / CH), mime: "" }; main.appendChild(card({}, rec, false)); });
    }
    function renderUpload() {
      main.textContent = "";
      var box = $e("div"); var row = $e("div", "row");
      var fi = $e("input"); fi.type = "file"; fi.id = "nf-file";
      var vis = $e("select"); vis.id = "nf-vis"; [["private", "Private (encrypted here)"], ["public", "Public"]].forEach(function (o) { var op = $e("option", "", o[1]); op.value = o[0]; vis.appendChild(op); });
      var days = $e("input"); days.type = "number"; days.min = 1; days.max = 365; days.value = 7; days.style.width = "70px"; days.id = "nf-days";
      var go = $e("button", "sm", "Upload"); go.id = "nf-go";
      row.appendChild(fi); row.appendChild(vis); row.appendChild($e("span", "muted", "keep for")); row.appendChild(days); row.appendChild($e("span", "muted", "days")); row.appendChild(go);
      var quote = $e("div", "muted"); quote.id = "nf-quote";
      async function q() { var f = fi.files && fi.files[0]; if (!f) { quote.textContent = "Small files up to 25 MB are free for 7 days. Larger or longer files cost a few base units of VEY per MB and day, paid to the Genesis Treasury."; return; } var r = await call("GET", "quote?bytes=" + f.size + "&days=" + (parseInt(days.value, 10) || 7)); quote.textContent = r.json ? (r.json.price > 0 ? "Price: " + vey(r.json.price) + " for " + human(f.size) + ", " + days.value + " days. Goes to the Genesis Treasury." : "Free: " + human(f.size) + " fits the free tier.") : ""; }
      fi.addEventListener("change", q); days.addEventListener("change", q); q();
      go.addEventListener("click", function () { var f = fi.files && fi.files[0]; if (!f) return say("Choose a file first.", "bad"); doUpload(f, { priv: vis.value === "private", days: parseInt(days.value, 10) || 7 }, box); });
      main.appendChild(row); main.appendChild(quote); main.appendChild(box);
      main.appendChild($e("div", "muted", "A .zip with index.html becomes a static website that this network serves. Private files are encrypted in this browser before they leave it."));
    }
    function renderOpen(pre) {
      main.textContent = ""; var row = $e("div", "row"); var inp = $e("input"); inp.type = "text"; inp.size = 36; inp.placeholder = "Share code"; inp.id = "nf-code"; if (pre) inp.value = pre;
      var go = $e("button", "sm", "Open"); go.id = "nf-opencode"; row.appendChild(inp); row.appendChild(go); main.appendChild(row); var out = $e("div"); main.appendChild(out);
      async function run() {
        var code = inp.value.trim(); if (!code) return; var proof = await sha("veylon-share-v1:" + code);
        var r = await call("POST", "share/open", { proof: proof });
        out.textContent = "";
        if (r.status !== 200) { out.appendChild($e("div", "bad", r.status === 410 ? "This code was stopped or has expired." : "No file for this code (" + ((r.json && r.json.error) || r.status) + ")")); return; }
        var rec = r.json, it = { proof: proof };
        if (rec.encrypted && rec.share && rec.share.wrapped) { var wk = await wrapKey(code), w = unhex(rec.share.wrapped); it.key = hex(await crypto.subtle.decrypt({ name: "AES-GCM", iv: w.slice(0, 12) }, wk, w.slice(12))); }
        rec.status = rec.status || "ready"; out.appendChild(card(it, rec, false));
      }
      go.addEventListener("click", run); if (pre) run();
    }
    function renderDomains() {
      main.textContent = ""; var row = $e("div", "row"); var inp = $e("input"); inp.type = "text"; inp.placeholder = "name (without .vey)"; inp.id = "nf-dom";
      var days = $e("input"); days.type = "number"; days.value = 30; days.min = 1; days.style.width = "70px"; days.id = "nf-domdays";
      var go = $e("button", "sm", "Search"); go.id = "nf-domgo"; row.appendChild(inp); row.appendChild($e("span", "muted", "days")); row.appendChild(days); row.appendChild(go); main.appendChild(row);
      var out = $e("div"); out.id = "nf-domout"; main.appendChild(out);
      go.addEventListener("click", async function () {
        var n = inp.value.trim().toLowerCase().replace(/\.vey$/, ""); out.textContent = ""; if (!n) return;
        var r = await pageApi("/api/domain/" + encodeURIComponent(n) + ".vey");
        if (r.status === 200) {
          var d = r.json; out.appendChild($e("div", "bad", n + ".vey is taken (owner " + String(d.owner).slice(0, 10) + "..., until block " + d.expires_at_height + ")."));
          var a = $e("a", "sm", "Open the site"); a.href = node + "/g/" + n + ".vey/"; a.target = "_blank"; a.rel = "noopener"; out.appendChild(a);
        } else if (r.status === 404) {
          var p = await pageApi("/api/domain-price/" + encodeURIComponent(n) + ".vey?days=" + (parseInt(days.value, 10) || 30));
          var price = p.json && (p.json.price || p.json.price_base || p.json.total); 
          out.appendChild($e("div", "ok", n + ".vey is free" + (price ? ": " + vey(price) + " for " + days.value + " days, all to the Genesis Treasury (nothing is burned)." : ".")));
          out.appendChild($e("div", "muted", "Register it in Wallet \u2192 .vey Domains. After that, publish your site with a .zip upload or with the wallet's publish tool."));
        } else out.appendChild($e("div", "bad", "Search failed: " + ((r.json && r.json.error) || r.status)));
      });
    }

    async function render() {
      var my = ++gen;
      Array.prototype.forEach.call(tabs.children, function (b) { b.classList.toggle("on", b.dataset.tab === tab); });
      var info = await call("GET", "info").catch(function () { return { status: 0 }; });
      if (my !== gen) return;
      if (info.status !== 200) { main.textContent = ""; main.appendChild($e("div", "bad", info.status === 404 ? "File storage runs on the test chain only for now. The public network does not offer it yet." : "The file service does not answer right now (" + (info.status || "no answer") + "). Try again in a moment.")); return; }
      if (tab === "mine") await renderMine(my); else if (tab === "public") await renderPublic(my); else if (tab === "upload") renderUpload(); else if (tab === "open") renderOpen(); else renderDomains();
    }
    function refresh() { render(); }
    var m = /#netfiles=([0-9a-f]{32})@(.+)$/.exec(location.hash);
    if (m) { node = decodeURIComponent(m[2]).replace(/\/+$/, ""); nodeIn.value = node; tab = "open"; render().then(function () { renderOpen(m[1]); }); } else render();
    return { refresh: refresh, node: function () { return node; } };
  }
  window.VeilosNetFiles = { build: build };
})();
