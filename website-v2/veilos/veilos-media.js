(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const v = $("hsrs-video");
  if (!v) return;
  const queue = [];
  let idx = -1, actx = null, analyser = null, raf = 0;
  const fmt = (t) => { if (!isFinite(t)) return "0:00"; t = Math.floor(t); return Math.floor(t / 60) + ":" + String(t % 60).padStart(2, "0"); };
  const isAudio = (f) => /^audio\//.test(f.type) || /\.(mp3|wav|ogg|m4a|flac)$/i.test(f.name);

  function renderQueue() {
    const ol = $("mp-queue"); ol.textContent = "";
    if (!queue.length) { const li = document.createElement("li"); li.className = "muted small"; li.textContent = "Your playlist is empty."; ol.appendChild(li); return; }
    queue.forEach((q, i) => { const li = document.createElement("li"); li.textContent = q.name; if (i === idx) li.className = "on"; li.addEventListener("click", () => play(i)); ol.appendChild(li); });
  }
  function viz(on) {
    const c = $("mp-viz");
    c.classList.toggle("hidden", !on); v.classList.toggle("hidden", on);
    cancelAnimationFrame(raf);
    if (!on) return;
    try {
      if (!actx) { const A = window.AudioContext || window.webkitAudioContext; actx = new A(); const src = actx.createMediaElementSource(v); analyser = actx.createAnalyser(); analyser.fftSize = 128; src.connect(analyser); analyser.connect(actx.destination); }
      if (actx.state === "suspended") actx.resume();
    } catch (_) { return; }
    const g = c.getContext("2d"), data = new Uint8Array(analyser.frequencyBinCount);
    const draw = () => {
      analyser.getByteFrequencyData(data);
      g.clearRect(0, 0, c.width, c.height);
      const w = c.width / data.length;
      for (let i = 0; i < data.length; i++) {
        const hgt = (data[i] / 255) * c.height * 0.9 + 2;
        const grd = g.createLinearGradient(0, c.height, 0, c.height - hgt);
        grd.addColorStop(0, "#7c3aed"); grd.addColorStop(1, "#22d3ee");
        g.fillStyle = grd; g.fillRect(i * w + 1, c.height - hgt, w - 2, hgt);
      }
      raf = requestAnimationFrame(draw);
    };
    draw();
  }
  function play(i) {
    if (i < 0 || i >= queue.length) return;
    idx = i; const q = queue[i];
    v.src = q.url; $("media-empty").classList.add("hidden");
    $("mp-title").textContent = q.name;
    viz(q.audio);
    v.play().catch(() => {});
    renderQueue();
  }
  function add(files) {
    const start = queue.length;
    Array.from(files).forEach((f) => { if (/^(audio|video)\//.test(f.type) || /\.(mp4|webm|mov|mp3|wav|ogg|m4a)$/i.test(f.name)) queue.push({ name: f.name, url: URL.createObjectURL(f), audio: isAudio(f) }); });
    if (queue.length > start && (idx < 0 || v.paused)) play(start); else renderQueue();
  }
  // Replace the basic single-file handler with playlist support.
  const input = $("media-file-input");
  const fresh = input.cloneNode(true); input.parentNode.replaceChild(fresh, input);
  fresh.addEventListener("change", (e) => { add(e.target.files || []); e.target.value = ""; });
  const drop = $("mp-drop");
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("drag"); }));
  drop.addEventListener("drop", (e) => add((e.dataTransfer && e.dataTransfer.files) || []));

  const playBtn = $("mp-play");
  playBtn.addEventListener("click", () => { if (!v.src) { fresh.click(); return; } if (v.paused) v.play().catch(() => {}); else v.pause(); });
  v.addEventListener("play", () => { playBtn.innerHTML = "&#10074;&#10074;"; });
  v.addEventListener("pause", () => { playBtn.innerHTML = "&#9654;"; });
  v.addEventListener("ended", () => { if (idx + 1 < queue.length) play(idx + 1); });
  v.addEventListener("timeupdate", () => { $("mp-cur").textContent = fmt(v.currentTime); });
  v.addEventListener("loadedmetadata", () => { $("mp-dur").textContent = fmt(v.duration); });
  $("mp-back").addEventListener("click", () => { v.currentTime = Math.max(0, v.currentTime - 10); });
  $("mp-fwd").addEventListener("click", () => { if (isFinite(v.duration)) v.currentTime = Math.min(v.duration, v.currentTime + 10); });
  $("mp-vol").addEventListener("input", (e) => { v.volume = Number(e.target.value); v.muted = v.volume === 0; });
  $("mp-mute").addEventListener("click", () => { v.muted = !v.muted; $("mp-mute").innerHTML = v.muted ? "&#128263;" : "&#128266;"; });
  $("mp-speed").addEventListener("change", (e) => { v.playbackRate = Number(e.target.value); });
  $("mp-pip").addEventListener("click", async () => { try { if (document.pictureInPictureElement) await document.exitPictureInPicture(); else if (v.requestPictureInPicture) await v.requestPictureInPicture(); } catch (_) {} });
  $("mp-full").addEventListener("click", () => { const el = $("mp-drop"); const fn = el.requestFullscreen || el.webkitRequestFullscreen || v.webkitEnterFullscreen; if (fn) fn.call(fn === v.webkitEnterFullscreen ? v : el); });
  $("mp-list-toggle").addEventListener("click", () => document.querySelector(".mp-layout").classList.toggle("nolist"));
  if (window.innerWidth < 900) document.querySelector(".mp-layout").classList.add("nolist");
  $("mp-prev").addEventListener("click", () => { if (v.currentTime > 4 || idx <= 0) v.currentTime = 0; else play(idx - 1); });
  $("mp-next").addEventListener("click", () => { if (idx + 1 < queue.length) play(idx + 1); });

  // Play a decrypted blob (from My Files) in this player: it joins the playlist.
  function playBlob(blob, name, audio) {
    const url = URL.createObjectURL(blob);
    queue.push({ name: name || "Holographic media", url: url, audio: !!audio });
    play(queue.length - 1);
    v.play().catch(() => { $("mp-title").textContent = (name || "Media") + " \u00B7 tap \u25B6 to start"; });
  }
  // My Files: list the encrypted audio and video files and play one (decrypted in memory only).
  const pick = $("mp-pick");
  function renderPick() {
    pick.textContent = "";
    const h = window.VeilosHolo;
    const items = h ? h.userBlobs().filter((b) => { const k = b.kind || ""; return k === "video" || k === "audio" || /^(audio|video)\//.test(b.mime_type || ""); }) : [];
    if (!items.length) { const d = document.createElement("div"); d.className = "small muted"; d.textContent = "No audio or video files yet. Upload one from the desktop (+ Upload File)."; pick.appendChild(d); return; }
    items.forEach((m) => {
      const b = document.createElement("button"); b.type = "button"; b.className = "doc-pick-item";
      b.textContent = ((m.kind === "audio" || /^audio\//.test(m.mime_type || "")) ? "\uD83C\uDFB5 " : "\uD83C\uDFAC ") + m.filename + " \u00B7 " + (window.VeilOS ? window.VeilOS.formatBytes(m.size_bytes || 0) : "");
      b.addEventListener("click", async () => {
        try {
          $("mp-title").textContent = "Decrypting " + m.filename + " \u2026";
          const entry = await h.fetchBlob(m);
          pick.classList.add("hidden");
          playBlob(entry.blob, m.filename, m.kind === "audio" || /^audio\//.test(m.mime_type || ""));
        } catch (err) { $("mp-title").textContent = "Could not open: " + (err && err.message || err); }
      });
      pick.appendChild(b);
    });
  }
  $("mp-files-btn").addEventListener("click", () => { pick.classList.toggle("hidden"); if (!pick.classList.contains("hidden")) renderPick(); });
  window.addEventListener("veilos:holo-synced", () => { if (!pick.classList.contains("hidden")) renderPick(); });
  window.VeilosPlayer = { playBlob: playBlob };
  renderQueue();
})();

(function () {
  "use strict";
  // Files: privacy-by-default badges and simple sharing.
  const $ = (id) => document.getElementById(id);
  const list = $("veyfs-list");
  if (!list) return;
  const KEY = "veilos.shares";
  let shares = {};
  try { shares = JSON.parse(localStorage.getItem(KEY)) || {}; } catch (_) {}
  let target = null;
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(shares)); } catch (_) {} };
  const kind = (name, path) => (path.indexOf("/Public") >= 0 || name === "Public") ? "public" : (name === "Shared" || path.indexOf("/Shared") >= 0 || (shares[path] && shares[path].length)) ? "shared" : "private";
  function decorate() {
    const cwd = ($("veyfs-path").textContent || "My Drive").replace(/^My Drive/, "/root");
    list.querySelectorAll(".fs-item").forEach((b) => {
      if (b.querySelector(".badge")) return;
      const n = b.querySelector(".fs-name"); if (!n) return;
      const name = n.textContent.replace(/^\S+\s/, "");
      if (name === "Back" || name.indexOf("..") === 0) return;
      const path = cwd + "/" + name;
      const k = kind(name, path);
      const badge = document.createElement("span");
      badge.className = "badge " + k;
      badge.textContent = k === "public" ? "\u{1F310} Public" : k === "shared" ? "\u{1F465} Shared" : "\u{1F512} Private";
      b.appendChild(badge);
      b.dataset.path = path; b.dataset.name = name;
      b.addEventListener("contextmenu", (e) => { e.preventDefault(); openShare(path, name); });
      b.addEventListener("pointerdown", () => { list.querySelectorAll(".fs-item").forEach((x) => x.classList.remove("sel")); b.classList.add("sel"); target = { path: path, name: name }; });
    });
  }
  new MutationObserver(decorate).observe(list, { childList: true });
  decorate();
  function renderShares() {
    const ul = $("share-list"); ul.textContent = "";
    const arr = shares[target.path] || [];
    if (!arr.length) { const li = document.createElement("li"); li.textContent = "Not shared with anyone yet (Private)."; ul.appendChild(li); return; }
    arr.forEach((a, i) => {
      const li = document.createElement("li"); const s = document.createElement("span"); s.textContent = a;
      const r = document.createElement("button"); r.type = "button"; r.className = "btn sm"; r.textContent = "Revoke";
      r.addEventListener("click", () => { arr.splice(i, 1); save(); renderShares(); });
      li.appendChild(s); li.appendChild(r); ul.appendChild(li);
    });
  }
  async function syncShareRpcBadge() {
    const badge = $("share-rpc-badge");
    const note = $("share-rpc-note");
    if (!badge) return;
    const rpc = window.VeilOsRpc;
    const st = rpc && rpc.getStatus ? rpc.getStatus() : null;
    if (st && st.ok) {
      badge.textContent = "On-Node Verified \u00B7 ML-DSA-65";
      badge.className = "pill ok";
      if (note) {
        note.textContent = "Synced to " + (rpc.getActiveBase() || "node") + " (Height #" + st.height + ", " + (st.shares_count || 0) + " verified shares). Unsigned browser edits stay in local preview until signed with your ML-DSA-65 key.";
      }
      try {
        const savedOwner = localStorage.getItem("veilos.ownerAddr") || "";
        if (savedOwner && target) {
          const live = await rpc.fetchShares(savedOwner);
          if (live && live.ok && Array.isArray(live.shared_by_me)) {
            const matching = live.shared_by_me.filter((s) => s.folder === target.path).map((s) => s.grantee);
            if (matching.length) {
              const merged = Array.from(new Set((shares[target.path] || []).concat(matching)));
              shares[target.path] = merged;
              renderShares();
            }
          }
        }
      } catch (_) {}
    } else {
      badge.textContent = "Local Preview \u00B7 Offline";
      badge.className = "pill preview";
    }
  }
  window.addEventListener("veilos:rpc-status", syncShareRpcBadge);
  function openShare(path, name) {
    target = { path: path, name: name };
    $("share-title").textContent = "Share \u201C" + name + "\u201D";
    $("share-panel").classList.remove("hidden");
    renderShares();
    syncShareRpcBadge();
  }
  $("btn-share").addEventListener("click", () => {
    if (!target) { const cwd = ($("veyfs-path").textContent || "My Drive"); openShare(cwd.replace(/^My Drive/, "/root"), cwd); return; }
    openShare(target.path, target.name);
  });
  $("share-close").addEventListener("click", () => $("share-panel").classList.add("hidden"));
  $("share-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const a = $("share-addr").value.trim();
    if (!/^vey1[@\w.\-]{3,}$/i.test(a)) { $("share-addr").setCustomValidity("Enter a Veylon address starting with vey1"); $("share-addr").reportValidity(); return; }
    $("share-addr").setCustomValidity("");
    (shares[target.path] = shares[target.path] || []).indexOf(a) < 0 && shares[target.path].push(a);
    $("share-addr").value = ""; save(); renderShares();
    list.querySelectorAll(".badge").forEach((x) => x.remove()); decorate();
  });
})();
