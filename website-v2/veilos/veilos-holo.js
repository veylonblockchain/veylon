/* VeilOS Holographic Virtual Desktop & Encrypted Node Storage Client
 * Zero local file storage: every file is encrypted in memory (AES-256-GCM via WebCrypto),
 * packaged into holographic shards, uploaded to live Veylon nodes (/api/veilos/blob) via VeylonMesh,
 * and synced across any device using the user's deterministic Vault Key.
 * Mainnet and Testnet vaults are strictly namespaced so blobs never collide.
 */
(function () {
  "use strict";

  const VAULT_KEY_STORAGE = "veilos.vault.passphrase.v1";
  // The node takes at most 8 MiB per request on the nodes that run today, and a file grows by one third when it is
  // packed for sending, so a file above about 5.5 MiB is refused by the node and the phone only says "Load failed".
  // The page says it before it starts. (A node of the newest version takes up to 25 MiB; the limit moves when those run.)
  const MAX_FILE_BYTES = 5.5 * 1024 * 1024;

  const $ = (id) => document.getElementById(id);

  const hstate = {
    net: "mainnet",
    passphrase: "",
    ownerId: "",
    aesKey: null,
    filter: "all",
    blobs: [], // metadata records from live node GET /api/veilos/blobs?owner=...
    ramUrls: new Map(), // blobId -> { url, blob, mime } (in-memory only, revoked on delete/switch)
    decrypting: new Set(),
    lightboxId: null,
    toastTimer: null
  };

  function getNet() {
    if (window.VeilOS && typeof window.VeilOS.getNetwork === "function") {
      return window.VeilOS.getNetwork() === "testnet" ? "testnet" : "mainnet";
    }
    return hstate.net;
  }

  function formatBytes(bytes) {
    if (window.VeilOS && typeof window.VeilOS.formatBytes === "function") {
      return window.VeilOS.formatBytes(bytes);
    }
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    let v = bytes;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return (i === 0 ? v : v.toFixed(1)) + " " + units[i];
  }

  function toHex(buf) {
    const arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let out = "";
    for (let i = 0; i < arr.length; i += 1) {
      out += arr[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function fromHex(hex) {
    const clean = String(hex || "").trim();
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const chunk = 0x8000;
    const parts = [];
    for (let i = 0; i < u8.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + chunk)));
    }
    return btoa(parts.join(""));
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function showToast(msg, tone) {
    const el = $("holo-toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "holo-toast" + (tone ? " " + tone : "");
    if (hstate.toastTimer) clearTimeout(hstate.toastTimer);
    hstate.toastTimer = setTimeout(() => {
      el.classList.add("hidden");
    }, 3600);
  }

  function setProgress(active, label, pct) {
    const bars = [
      { box: $("desktop-upload-progress"), lbl: $("desktop-progress-label"), pctEl: $("desktop-progress-pct"), fill: $("desktop-progress-fill") },
      { box: $("gallery-upload-progress"), lbl: $("gallery-progress-label"), pctEl: $("gallery-progress-pct"), fill: $("gallery-progress-fill") }
    ];
    bars.forEach((b) => {
      if (!b.box) return;
      b.box.classList.toggle("hidden", !active);
      if (b.lbl && label) b.lbl.textContent = label;
      const clamped = Math.max(0, Math.min(100, Math.round(pct || 0)));
      if (b.pctEl) b.pctEl.textContent = clamped + "%";
      if (b.fill) b.fill.style.width = clamped + "%";
    });
  }

  function classifyFile(filename, mime) {
    const m = String(mime || "").toLowerCase();
    const f = String(filename || "").toLowerCase();
    if (m.startsWith("image/") || /.(png|jpe?g|gif|webp|avif|bmp|heic|svg)$/.test(f)) return "photo";
    if (m.startsWith("video/") || /.(mp4|webm|mov|m4v|mkv|ogv)$/.test(f)) return "video";
    if (m.startsWith("audio/") || /.(mp3|wav|ogg|m4a|flac|aac)$/.test(f)) return "audio";
    return "doc";
  }

  function generatePassphrase() {
    // 128 random bits (16 bytes) from the browser CSPRNG, shown in groups of 4 hex digits.
    const rand = new Uint8Array(16);
    crypto.getRandomValues(rand);
    let hex = "";
    for (let i = 0; i < rand.length; i += 1) hex += rand[i].toString(16).padStart(2, "0");
    return "vey-" + hex.match(/.{4}/g).join("-");
  }

  // The Vault Key is not kept as plain text any more. It is sealed with a WebCrypto AES-GCM key that cannot be
  // exported (kept in IndexedDB), so a copy of the browser folder, a backup or a look into localStorage shows no key.
  // This does not stop a script that runs inside this very page: it can still ask the browser to open the key.
  // Where IndexedDB or WebCrypto is missing the old plain storage is used, so nobody loses files.
  let sealedPass = "";
  function idb() {
    return new Promise((ok, no) => {
      try {
        const r = indexedDB.open("veilos-vault", 1);
        r.onupgradeneeded = () => r.result.createObjectStore("k");
        r.onsuccess = () => ok(r.result);
        r.onerror = () => no(r.error);
      } catch (e) { no(e); }
    });
  }
  const idbReq = (db, mode, fn) => new Promise((ok, no) => {
    const tx = db.transaction("k", mode); const rq = fn(tx.objectStore("k"));
    tx.oncomplete = () => ok(rq && rq.result); tx.onerror = () => no(tx.error);
  });
  async function sealPassphrase(pass) {
    const db = await idb();
    let key = await idbReq(db, "readonly", (st) => st.get("wrap"));
    if (!key) {
      key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      await idbReq(db, "readwrite", (st) => st.put(key, "wrap"));
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(pass));
    await idbReq(db, "readwrite", (st) => st.put({ iv, ct }, "pass"));
    db.close();
  }
  async function unsealPassphrase() {
    const db = await idb();
    const key = await idbReq(db, "readonly", (st) => st.get("wrap"));
    const box = await idbReq(db, "readonly", (st) => st.get("pass"));
    db.close();
    if (!key || !box) return "";
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: box.iv }, key, box.ct));
  }
  // Called once before the first use: opens the sealed key, and moves an old plain one into the sealed store.
  async function openSealedPassphrase() {
    try {
      if (!(window.indexedDB && crypto && crypto.subtle)) return;
      let pass = "";
      try { pass = await unsealPassphrase(); } catch (_) {}
      if (!pass || pass.trim().length < 8) {
        let old = "";
        try { old = localStorage.getItem(VAULT_KEY_STORAGE) || ""; } catch (_) {}
        if (old.trim().length >= 8) {
          await sealPassphrase(old.trim());
          pass = old.trim();
        }
      }
      if (pass) {
        sealedPass = pass.trim();
        try { localStorage.removeItem(VAULT_KEY_STORAGE); } catch (_) {}
      }
    } catch (_) { sealedPass = ""; }
  }
  function storePassphrase(val) {
    if (window.indexedDB && crypto && crypto.subtle) {
      sealedPass = val;
      sealPassphrase(val).then(() => { try { localStorage.removeItem(VAULT_KEY_STORAGE); } catch (_) {} },
        () => { try { localStorage.setItem(VAULT_KEY_STORAGE, val); } catch (_) {} });
    } else {
      try { localStorage.setItem(VAULT_KEY_STORAGE, val); } catch (_) {}
    }
  }

  function loadOrCreatePassphrase() {
    if (sealedPass && sealedPass.length >= 8) return sealedPass;
    try {
      const saved = localStorage.getItem(VAULT_KEY_STORAGE);
      if (saved && saved.trim().length >= 8) return saved.trim();
    } catch (_) {}
    const fresh = generatePassphrase();
    storePassphrase(fresh);
    return fresh;
  }

  async function deriveVault(passphrase, net) {
    const enc = new TextEncoder();
    const ownerSeed = enc.encode("veylon-veilos-owner-v1:" + net + ":" + passphrase);
    const ownerDigest = await crypto.subtle.digest("SHA-256", ownerSeed);
    const ownerId = net + "_" + toHex(ownerDigest).slice(0, 28);

    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: enc.encode("veylon-veilos-aes-salt-v1:" + net),
        iterations: 120000,
        hash: "SHA-256"
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );

    hstate.net = net;
    hstate.passphrase = passphrase;
    hstate.ownerId = ownerId;
    hstate.aesKey = aesKey;

    const rootEl = $("veyfs-root-hash");
    if (rootEl) rootEl.textContent = ownerId + " (" + (net === "testnet" ? "Testnet" : "Mainnet") + ")";
    const keyLbl = $("vault-key-label");
    if (keyLbl) keyLbl.textContent = "Vault: " + ownerId.slice(0, 14) + "...";
    const ownerPrev = $("vault-owner-preview");
    if (ownerPrev) ownerPrev.textContent = "Owner ID (" + net + "): " + ownerId;
  }

  function clearRamCache() {
    hstate.ramUrls.forEach((entry) => {
      if (entry && entry.url) {
        try { URL.revokeObjectURL(entry.url); } catch (_) {}
      }
    });
    hstate.ramUrls.clear();
    hstate.decrypting.clear();
  }

  async function meshApi(path, opts) {
    if (window.VeylonLab && window.VeylonLab.origin) {
      const r = await fetch(window.VeylonLab.origin + path, (opts && opts.init) || {});
      const data = await r.json();
      if (!r.ok) throw new Error(data.error || "HTTP " + r.status);
      return data;
    }
    const net = getNet();
    if (window.VeylonMesh && typeof window.VeylonMesh.fetchWithFailover === "function") {
      return await window.VeylonMesh.fetchWithFailover(path, {
        net: net,
        timeoutMs: (opts && opts.timeoutMs) || 15000,
        init: (opts && opts.init) || {}
      });
    }
    let base = net === "testnet" ? "https://veylon-gcp.fthelper.app/testnet" : "";
    if (net !== "testnet" && window.VeylonMesh && typeof window.VeylonMesh.getCandidates === "function") {
      base = (window.VeylonMesh.getCandidates(net)[0] || "").replace(/\/+$/, "");
    }
    const r = await fetch(base + path, (opts && opts.init) || {});
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || "HTTP " + r.status);
    return data;
  }

  // system files of the desktop itself (saved layout) start with this and are not shown as user files
  function isSystemFile(b) {
    return !!(b && typeof b.filename === "string" && b.filename.indexOf(".veilos-") === 0);
  }

  async function encryptAndUploadFile(file, opts) {
    if (!file) return null;
    const quiet = !!(opts && opts.silent);
    if (file.size > MAX_FILE_BYTES) {
      showToast(file.name + " is " + formatBytes(file.size) + ". The nodes accept up to about 5.5 MB per file for now, so photos and short clips fit, long videos do not yet.", "err");
      return null;
    }
    const net = getNet();
    if (!hstate.aesKey || hstate.net !== net) {
      await deriveVault(hstate.passphrase || loadOrCreatePassphrase(), net);
    }

    if (!quiet) setProgress(true, "Encrypting " + file.name + " (AES-256-GCM)...", 20);
    const plainBuf = await file.arrayBuffer();

    // Compute 80-byte (160 hex chars) HoloBoundaryAnchor root
    const h1 = toHex(await crypto.subtle.digest("SHA-256", plainBuf));
    const h2 = toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(file.name + ":" + file.size + ":" + net)));
    const sizeHex = file.size.toString(16).padStart(16, "0");
    const anchorHash = (h1 + h2 + "5645593100000001" + sizeHex).slice(0, 160);

    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, hstate.aesKey, plainBuf);

    if (!quiet) setProgress(true, "Packaging holographic shards for " + file.name + "...", 50);
    const shardCount = Math.max(4, Math.min(256, Math.ceil(file.size / (256 * 1024)) + 2));
    const kind = classifyFile(file.name, file.type);
    const mimeType = file.type || "application/octet-stream";
    const ciphertextB64 = bytesToBase64(new Uint8Array(cipherBuf));

    if (!quiet) setProgress(true, "Uploading shards to Veylon " + (net === "testnet" ? "Testnet" : "Mainnet") + " node...", 80);
    const res = await meshApi("/api/veilos/blob", {
      timeoutMs: 60000,
      init: {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          owner_id: hstate.ownerId,
          filename: file.name,
          mime_type: mimeType,
          size_bytes: file.size,
          kind: kind,
          anchor_hash: anchorHash,
          iv_hex: toHex(iv),
          ciphertext_b64: ciphertextB64,
          shard_count: shardCount
        })
      }
    });

    if (!res || !res.ok || !res.id) {
      throw new Error((res && res.error) || "Upload rejected by node");
    }

    // Cache decrypted object URL strictly in RAM so thumbnail renders immediately
    const blobObj = new Blob([plainBuf], { type: mimeType });
    const objUrl = URL.createObjectURL(blobObj);
    hstate.ramUrls.set(res.id, { url: objUrl, blob: blobObj, mime: mimeType });

    const newMeta = {
      id: res.id,
      owner_id: hstate.ownerId,
      filename: file.name,
      mime_type: mimeType,
      size_bytes: file.size,
      kind: kind,
      anchor_hash: res.anchor_hash || anchorHash,
      iv_hex: toHex(iv),
      shard_count: res.shards_stored || shardCount,
      stored_at_ms: res.stored_at_ms || Date.now()
    };

    hstate.blobs = [newMeta].concat(hstate.blobs.filter((b) => b.id !== res.id));

    if (!quiet && window.VeilOS && typeof window.VeilOS.showAnchorReceipt === "function") {
      const dataShards = Math.max(1, Math.ceil(file.size / (256 * 1024)));
      const parityShards = Math.max(2, shardCount - dataShards);
      window.VeilOS.showAnchorReceipt({
        name: file.name,
        size: file.size,
        dataShards: dataShards,
        parityShards: parityShards,
        anchorHex: newMeta.anchor_hash
      });
    }

    if (!quiet) {
      setProgress(true, "Stored holographically on Veylon " + (net === "testnet" ? "Testnet" : "Mainnet") + "!", 100);
      setTimeout(() => setProgress(false), 1100);
    }
    renderAllViews();
    if (!quiet) showToast("Uploaded " + file.name + " (" + shardCount + " holographic shards)", "ok");
    return newMeta;
  }

  async function handleFileList(files) {
    const arr = Array.from(files || []);
    if (!arr.length) return;
    for (let i = 0; i < arr.length; i += 1) {
      try {
        await encryptAndUploadFile(arr[i]);
      } catch (err) {
        setProgress(false);
        const why = String(err && err.message || err);
        showToast("Upload failed for " + arr[i].name + ": " + (/load failed|failed to fetch|network|abort/i.test(why) ? "the node did not answer (the file may be too big for it, or the connection dropped). Try again, or a smaller file." : why), "err");
      }
    }
  }

  async function fetchAndDecryptBlob(meta) {
    if (hstate.ramUrls.has(meta.id)) {
      return hstate.ramUrls.get(meta.id);
    }
    const bundle = await meshApi("/api/veilos/blob/" + encodeURIComponent(meta.id), { timeoutMs: 30000 });
    if (!bundle || !bundle.ciphertext_b64 || !bundle.iv_hex) {
      throw new Error("Encrypted shard bundle missing");
    }
    const cipherBytes = base64ToBytes(bundle.ciphertext_b64);
    const iv = fromHex(bundle.iv_hex);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv }, hstate.aesKey, cipherBytes);
    const mime = meta.mime_type || bundle.mime_type || "application/octet-stream";
    const blobObj = new Blob([plainBuf], { type: mime });
    const url = URL.createObjectURL(blobObj);
    const entry = { url: url, blob: blobObj, mime: mime };
    hstate.ramUrls.set(meta.id, entry);
    return entry;
  }

  async function syncFromNode() {
    const net = getNet();
    if (!hstate.aesKey || hstate.net !== net) {
      await deriveVault(hstate.passphrase || loadOrCreatePassphrase(), net);
    }
    const syncLbl = $("vd-sync-status");
    const nodeBadge = $("holo-node-badge");
    if (syncLbl) syncLbl.textContent = "Syncing from " + (net === "testnet" ? "Testnet" : "Mainnet") + " node...";
    try {
      const data = await meshApi("/api/veilos/blobs?owner=" + encodeURIComponent(hstate.ownerId), { timeoutMs: 12000 });
      hstate.blobs = Array.isArray(data && data.blobs) ? data.blobs : [];
      if (syncLbl) {
        syncLbl.textContent = hstate.blobs.length + " encrypted file" + (hstate.blobs.length === 1 ? "" : "s") + " live on " + (net === "testnet" ? "Testnet" : "Mainnet");
      }
      if (nodeBadge) {
        nodeBadge.className = "pill ok";
        nodeBadge.textContent = "Live " + (net === "testnet" ? "Testnet" : "Mainnet") + " Node";
      }
      renderAllViews();
      hydratePhotoThumbnails();
      try { window.dispatchEvent(new CustomEvent("veilos:holo-synced", { detail: { net: net } })); } catch (_) {}
    } catch (err) {
      if (syncLbl) syncLbl.textContent = "Node unreachable (" + (err.message || "offline") + ")";
      if (nodeBadge) {
        nodeBadge.className = "pill warn";
        nodeBadge.textContent = "Node Reconnecting...";
      }
      renderAllViews();
    }
  }

  async function hydratePhotoThumbnails() {
    const photos = hstate.blobs.filter((b) => (b.kind || classifyFile(b.filename, b.mime_type)) === "photo");
    for (let i = 0; i < photos.length; i += 1) {
      const meta = photos[i];
      if (hstate.ramUrls.has(meta.id) || hstate.decrypting.has(meta.id)) continue;
      hstate.decrypting.add(meta.id);
      try {
        const entry = await fetchAndDecryptBlob(meta);
        document.querySelectorAll('img[data-thumb-id="' + meta.id + '"]').forEach((img) => {
          img.src = entry.url;
          img.classList.remove("hidden");
          const ph = img.parentElement && img.parentElement.querySelector(".hc-thumb-ph");
          if (ph) ph.classList.add("hidden");
        });
      } catch (_) {
        document.querySelectorAll('[data-thumb-ph="' + meta.id + '"]').forEach((ph) => {
          ph.textContent = "Locked (Key Mismatch)";
        });
      } finally {
        hstate.decrypting.delete(meta.id);
      }
    }
  }

  async function openBlobItem(meta) {
    const kind = meta.kind || classifyFile(meta.filename, meta.mime_type);
    try {
      showToast("Decrypting " + meta.filename + " from holographic shards...", "");
      const entry = await fetchAndDecryptBlob(meta);
      if (kind === "photo") {
        openLightbox(meta, entry);
      } else if (kind === "video" || kind === "audio") {
        if (window.VeilOS && typeof window.VeilOS.playMediaBlob === "function") {
          window.VeilOS.playMediaBlob(entry.blob, meta);
        }
      } else {
        if (window.VeilOS && typeof window.VeilOS.openDocBlob === "function") {
          await window.VeilOS.openDocBlob(entry.blob, meta);
        }
      }
    } catch (err) {
      showToast("Could not decrypt " + meta.filename + ": " + (err.message || err), "err");
    }
  }

  async function deleteBlobItem(meta, quiet) {
    try {
      const res = await meshApi(
        "/api/veilos/blob/" + encodeURIComponent(meta.id) + "?owner=" + encodeURIComponent(hstate.ownerId),
        { timeoutMs: 15000, init: { method: "DELETE" } }
      );
      if (!res || !res.ok) {
        throw new Error((res && res.error) || "Delete failed");
      }
      try { // a file that is deleted must not stay open through an old share link
        const sh = sharesLoad();
        if (sh[meta.id]) {
          await meshApi("/api/veilos/blob/" + encodeURIComponent(sh[meta.id].id) + "?owner=" + encodeURIComponent(hstate.ownerId), { timeoutMs: 15000, init: { method: "DELETE" } });
          delete sh[meta.id]; sharesSave(sh);
        }
      } catch (_) {}
      const cached = hstate.ramUrls.get(meta.id);
      if (cached && cached.url) {
        try { URL.revokeObjectURL(cached.url); } catch (_) {}
      }
      hstate.ramUrls.delete(meta.id);
      hstate.blobs = hstate.blobs.filter((b) => b.id !== meta.id);
      if (hstate.lightboxId === meta.id) closeLightbox();
      renderAllViews();
      if (!quiet) showToast("Deleted " + meta.filename + " from holographic network", "ok");
      return true;
    } catch (err) {
      showToast("Delete failed: " + (err.message || err), "err");
      return false;
    }
  }

  // ---- Share: a private link. The file is copied once, encrypted with a fresh random key that lives only in the link
  // (after the # sign, which is never sent to a server). Your own vault key is never shared, so your other files stay private.
  const SHARE_PREFIX = ".veilos-share-";
  function sharesLoad() { try { return JSON.parse(localStorage.getItem("veilos-shares:" + getNet()) || "{}") || {}; } catch (_) { return {}; } }
  function sharesSave(m) { try { localStorage.setItem("veilos-shares:" + getNet(), JSON.stringify(m)); } catch (_) {} }
  function shareLink(blobId, keyHex) {
    const u = new URL("share.html", location.href);
    u.search = "?n=" + getNet() + "&b=" + encodeURIComponent(blobId);
    u.hash = "k=" + keyHex;
    return u.href;
  }
  function closeShareBox() { const o = document.getElementById("veilos-share-box"); if (o) o.remove(); }
  function showShareBox(meta, link, rec) {
    closeShareBox();
    const o = document.createElement("div");
    o.id = "veilos-share-box";
    o.style.cssText = "position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;padding:16px";
    const c = document.createElement("div");
    c.style.cssText = "background:#10201b;border:1px solid #2e5a4a;border-radius:16px;padding:18px;max-width:520px;width:100%;color:#e8f3ee;font:15px system-ui,sans-serif";
    const h = document.createElement("div"); h.style.cssText = "font-weight:700;font-size:17px;margin-bottom:6px"; h.textContent = "Link for " + meta.filename;
    const p = document.createElement("div"); p.style.cssText = "color:#9bb5aa;font-size:13px;margin-bottom:10px"; p.textContent = "Anyone with this whole link can open the file. It is encrypted; the key is inside the link.";
    const inp = document.createElement("input"); inp.readOnly = true; inp.value = link; inp.style.cssText = "width:100%;box-sizing:border-box;padding:10px;border-radius:10px;border:1px solid #2e5a4a;background:#0b1512;color:#e8f3ee;font:13px monospace";
    inp.addEventListener("focus", () => inp.select());
    const row = document.createElement("div"); row.style.cssText = "display:flex;gap:8px;flex-wrap:wrap;margin-top:12px";
    const mk = (t, fn) => { const b = document.createElement("button"); b.type = "button"; b.className = "btn sm"; b.textContent = t; b.addEventListener("click", fn); row.appendChild(b); return b; };
    mk("Copy link", async () => {
      try { await navigator.clipboard.writeText(link); showToast("Link copied", "ok"); }
      catch (_) { inp.focus(); inp.select(); showToast("Press and hold the link, then Copy", ""); }
    });
    if (navigator.share) mk("Send...", () => { navigator.share({ title: meta.filename, url: link }).catch(() => {}); });
    mk("Stop sharing", async () => {
      try {
        await meshApi("/api/veilos/blob/" + encodeURIComponent(rec.id) + "?owner=" + encodeURIComponent(hstate.ownerId), { timeoutMs: 15000, init: { method: "DELETE" } });
        const m = sharesLoad(); delete m[meta.id]; sharesSave(m);
        hstate.blobs = hstate.blobs.filter((x) => x.id !== rec.id);
        showToast("Sharing stopped. The old link no longer works.", "ok"); closeShareBox();
      } catch (err) { showToast("Could not stop sharing: " + (err.message || err), "err"); }
    });
    mk("Close", closeShareBox);
    c.appendChild(h); c.appendChild(p); c.appendChild(inp); c.appendChild(row); o.appendChild(c);
    o.addEventListener("click", (e) => { if (e.target === o) closeShareBox(); });
    document.body.appendChild(o);
    inp.focus(); inp.select();
  }

  async function shareBlobItem(meta) {
    const shares = sharesLoad();
    if (shares[meta.id] && shares[meta.id].link) { showShareBox(meta, shares[meta.id].link, shares[meta.id]); return; }
    try {
      setProgress(true, "Making a private link for " + meta.filename + "...", 30);
      const entry = await fetchAndDecryptBlob(meta);
      const plainBuf = await entry.blob.arrayBuffer();
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const keyHex = toHex(await crypto.subtle.exportKey("raw", key));
      const iv = new Uint8Array(12); crypto.getRandomValues(iv);
      const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, plainBuf);
      setProgress(true, "Uploading the shared copy...", 70);
      const res = await meshApi("/api/veilos/blob", {
        timeoutMs: 60000,
        init: {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            owner_id: hstate.ownerId,
            filename: SHARE_PREFIX + meta.filename,
            mime_type: meta.mime_type || "application/octet-stream",
            size_bytes: meta.size_bytes,
            kind: meta.kind || "document",
            anchor_hash: meta.anchor_hash,
            iv_hex: toHex(iv),
            ciphertext_b64: bytesToBase64(new Uint8Array(cipherBuf)),
            shard_count: meta.shard_count || 4
          })
        }
      });
      if (!res || !res.ok || !res.id) throw new Error((res && res.error) || "the node refused the shared copy");
      const link = shareLink(res.id, keyHex);
      const rec = { id: res.id, link: link, at: Date.now() };
      const m = sharesLoad(); m[meta.id] = rec; sharesSave(m);
      setProgress(false);
      showShareBox(meta, link, rec);
    } catch (err) {
      setProgress(false);
      const why = String(err && err.message || err);
      showToast("Could not make a link: " + (/load failed|failed to fetch|network|abort/i.test(why) ? "the node did not answer. Try again." : why), "err");
    }
  }

  function openLightbox(meta, entry) {
    const lb = $("photo-lightbox");
    if (!lb) return;
    hstate.lightboxId = meta.id;
    $("lb-title").textContent = meta.filename;
    $("lb-meta").textContent = formatBytes(meta.size_bytes) + " · " + (meta.shard_count || 4) + " shards · 80B Anchor 0x" + String(meta.anchor_hash || "").slice(0, 14) + "...";
    $("lb-img").src = entry.url;
    const dl = $("lb-download");
    dl.href = entry.url;
    dl.download = meta.filename;
    lb.classList.remove("hidden");
  }

  function closeLightbox() {
    const lb = $("photo-lightbox");
    if (lb) lb.classList.add("hidden");
    hstate.lightboxId = null;
  }

  function kindIcon(kind) {
    if (kind === "photo") return "🖼";
    if (kind === "video") return "🎬";
    if (kind === "audio") return "🎵";
    return "📄";
  }

  function buildFileCard(meta) {
    const kind = meta.kind || classifyFile(meta.filename, meta.mime_type);
    const cached = hstate.ramUrls.get(meta.id);

    const card = document.createElement("article");
    card.className = "holo-card";
    card.dataset.kind = kind;

    const preview = document.createElement("button");
    preview.type = "button";
    preview.className = "hc-preview";
    preview.title = "Open " + meta.filename;
    preview.addEventListener("click", () => openBlobItem(meta));

    if (kind === "photo") {
      const img = document.createElement("img");
      img.className = "hc-thumb" + (cached ? "" : " hidden");
      img.alt = meta.filename;
      img.dataset.thumbId = meta.id;
      if (cached) img.src = cached.url;
      preview.appendChild(img);

      const ph = document.createElement("div");
      ph.className = "hc-thumb-ph" + (cached ? " hidden" : "");
      ph.dataset.thumbPh = meta.id;
      ph.textContent = "Decrypting photo...";
      preview.appendChild(ph);
    } else {
      const badge = document.createElement("div");
      badge.className = "hc-kind-stage " + kind;
      const ico = document.createElement("span");
      ico.className = "hc-kind-ico";
      ico.textContent = kindIcon(kind);
      const lbl = document.createElement("span");
      lbl.className = "hc-kind-lbl";
      lbl.textContent = kind === "video" ? "Play Video" : kind === "audio" ? "Play Audio" : "Open Document";
      badge.appendChild(ico);
      badge.appendChild(lbl);
      preview.appendChild(badge);
    }

    const chip = document.createElement("span");
    chip.className = "hc-shard-chip mono";
    chip.textContent = (meta.shard_count || 4) + " shards";
    preview.appendChild(chip);

    const body = document.createElement("div");
    body.className = "hc-body";

    const title = document.createElement("div");
    title.className = "hc-name";
    title.textContent = meta.filename;
    title.title = meta.filename;

    const sub = document.createElement("div");
    sub.className = "hc-meta mono";
    sub.textContent = formatBytes(meta.size_bytes) + " · 80B L1";

    const actions = document.createElement("div");
    actions.className = "hc-actions";

    const btnOpen = document.createElement("button");
    btnOpen.type = "button";
    btnOpen.className = "btn sm pri";
    btnOpen.textContent = kind === "photo" ? "View" : (kind === "video" || kind === "audio") ? "Play" : "Open";
    btnOpen.addEventListener("click", () => openBlobItem(meta));

    const btnShare = document.createElement("button");
    btnShare.type = "button";
    btnShare.className = "btn sm";
    btnShare.textContent = "Share";
    btnShare.addEventListener("click", () => shareBlobItem(meta));

    const btnDel = document.createElement("button");
    btnDel.type = "button";
    btnDel.className = "btn sm danger";
    btnDel.textContent = "Delete";
    btnDel.addEventListener("click", () => deleteBlobItem(meta));

    actions.appendChild(btnOpen);
    actions.appendChild(btnShare);
    actions.appendChild(btnDel);

    body.appendChild(title);
    body.appendChild(sub);
    body.appendChild(actions);

    card.appendChild(preview);
    card.appendChild(body);
    return card;
  }

  function userBlobs() {
    return hstate.blobs.filter((b) => !isSystemFile(b));
  }

  function renderAllViews() {
    const shown = userBlobs();
    const counts = { all: shown.length, photo: 0, video: 0, audio: 0, doc: 0 };
    shown.forEach((b) => {
      const k = b.kind || classifyFile(b.filename, b.mime_type);
      if (counts[k] !== undefined) counts[k] += 1;
      else counts.doc += 1;
    });

    const setText = (id, val) => { const el = $(id); if (el) el.textContent = val; };
    setText("vd-file-count", String(counts.all));
    setText("vd-count-all", counts.all + " File" + (counts.all === 1 ? "" : "s"));
    setText("vd-count-photo", counts.photo + " Photo" + (counts.photo === 1 ? "" : "s"));
    setText("vd-count-video", counts.video + " Video" + (counts.video === 1 ? "" : "s"));
    setText("hf-count-all", String(counts.all));
    setText("hf-count-photo", String(counts.photo));
    setText("hf-count-video", String(counts.video));
    setText("hf-count-audio", String(counts.audio));
    setText("hf-count-doc", String(counts.doc));

    // 1. Desktop Recent Grid (up to 6)
    const recentGrid = $("vd-recent-grid");
    if (recentGrid) {
      recentGrid.textContent = "";
      if (!shown.length) {
        const empty = document.createElement("div");
        empty.className = "holo-empty";
        empty.textContent = "No holographic files on " + (getNet() === "testnet" ? "Testnet" : "Mainnet") + " yet. Tap + Upload or drag any photo, video, or file onto this desktop!";
        recentGrid.appendChild(empty);
      } else {
        shown.slice(0, 6).forEach((m) => recentGrid.appendChild(buildFileCard(m)));
      }
    }

    // 2. Full Gallery Grid (#holo-gallery)
    const gallery = $("holo-gallery");
    if (gallery) {
      gallery.textContent = "";
      const filtered = hstate.filter === "all"
        ? shown
        : shown.filter((b) => (b.kind || classifyFile(b.filename, b.mime_type)) === hstate.filter);

      if (!filtered.length) {
        const empty = document.createElement("div");
        empty.className = "holo-empty";
        empty.textContent = hstate.filter === "all"
          ? "Your holographic drive on " + (getNet() === "testnet" ? "Testnet" : "Mainnet") + " is empty. Click + Upload above or drop files anywhere."
          : "No files in this category yet. Upload one with + Upload above.";
        gallery.appendChild(empty);
      } else {
        filtered.forEach((m) => gallery.appendChild(buildFileCard(m)));
      }
    }
  }

  function setFilter(filter) {
    hstate.filter = filter || "all";
    document.querySelectorAll(".hf-btn").forEach((b) => {
      b.classList.toggle("on", b.dataset.filter === hstate.filter);
    });
    renderAllViews();
  }

  function triggerUploadPicker() {
    const inp = $("holo-global-upload-input");
    if (inp) inp.click();
  }

  function openVaultModal() {
    const modal = $("vault-key-modal");
    if (!modal) return;
    $("vault-key-input").value = hstate.passphrase;
    $("vault-owner-preview").textContent = "Owner ID (" + getNet() + "): " + hstate.ownerId;
    $("vault-modal-status").textContent = "";
    modal.classList.remove("hidden");
  }

  function closeVaultModal() {
    const modal = $("vault-key-modal");
    if (modal) modal.classList.add("hidden");
  }

  function bindHoloEvents() {
    // Upload triggers
    ["btn-vd-hero-upload", "vd-ico-upload", "btn-gallery-upload", "dock-upload"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("click", triggerUploadPicker);
    });

    const uploadInp = $("holo-global-upload-input");
    if (uploadInp) {
      uploadInp.addEventListener("change", (e) => {
        if (e.target.files && e.target.files.length) {
          handleFileList(e.target.files);
        }
        e.target.value = "";
      });
    }

    // Desktop icon clicks
    document.querySelectorAll("[data-vd-open]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const app = btn.dataset.vdOpen;
        const filter = btn.dataset.vdFilter;
        if (filter) setFilter(filter);
        if (window.VeilOS && typeof window.VeilOS.openApp === "function") {
          window.VeilOS.openApp(app);
        }
      });
    });

    const openAllBtn = $("btn-vd-open-all");
    if (openAllBtn) {
      openAllBtn.addEventListener("click", () => {
        setFilter("all");
        if (window.VeilOS) window.VeilOS.openApp("veyfs");
      });
    }

    // Refresh buttons
    ["btn-vd-refresh", "btn-gallery-sync"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("click", () => syncFromNode());
    });

    // Filter pills
    document.querySelectorAll(".hf-btn").forEach((btn) => {
      btn.addEventListener("click", () => setFilter(btn.dataset.filter));
    });

    // Vault Key modal
    ["btn-vault-key", "btn-gallery-vault"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("click", openVaultModal);
    });
    const vmClose = $("vault-modal-close");
    if (vmClose) vmClose.addEventListener("click", closeVaultModal);
    const vmBg = $("vault-key-modal");
    if (vmBg) {
      vmBg.addEventListener("click", (e) => {
        if (e.target === vmBg) closeVaultModal();
      });
    }
    const vmCopy = $("btn-vault-copy");
    if (vmCopy) {
      vmCopy.addEventListener("click", () => {
        const val = $("vault-key-input").value.trim();
        if (!val) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(val).then(() => {
            $("vault-modal-status").textContent = "Vault Key copied - paste it on any other device to see your files.";
          });
        }
      });
    }
    const vmGen = $("btn-vault-generate");
    if (vmGen) {
      vmGen.addEventListener("click", () => {
        $("vault-key-input").value = generatePassphrase();
        $("vault-modal-status").textContent = "Generated new key. Click 'Sync My Files on This Device' to activate.";
      });
    }
    const vmApply = $("btn-vault-apply");
    if (vmApply) {
      vmApply.addEventListener("click", async () => {
        const val = $("vault-key-input").value.trim();
        if (val.length < 8) {
          $("vault-modal-status").textContent = "Vault Key must be at least 8 characters.";
          return;
        }
        storePassphrase(val);
        clearRamCache();
        await deriveVault(val, getNet());
        closeVaultModal();
        showToast("Vault Key updated - syncing holographic files...", "ok");
        syncFromNode();
      });
    }

    // Lightbox events
    const lbClose = $("lb-close");
    if (lbClose) lbClose.addEventListener("click", closeLightbox);
    const lbBg = $("photo-lightbox");
    if (lbBg) {
      lbBg.addEventListener("click", (e) => {
        if (e.target === lbBg) closeLightbox();
      });
    }
    const lbShare = $("lb-share");
    if (lbShare) {
      lbShare.addEventListener("click", () => {
        const m = hstate.blobs.find((b) => b.id === hstate.lightboxId);
        if (m) shareBlobItem(m);
      });
    }
    const lbDel = $("lb-delete");
    if (lbDel) {
      lbDel.addEventListener("click", () => {
        const m = hstate.blobs.find((b) => b.id === hstate.lightboxId);
        if (m) deleteBlobItem(m);
      });
    }
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeLightbox();
        closeVaultModal();
      }
    });

    // Global Drag & Drop anywhere on the Virtual Desktop
    let dragDepth = 0;
    const overlay = $("desktop-drop-overlay");
    window.addEventListener("dragenter", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      dragDepth += 1;
      if (overlay) overlay.classList.remove("hidden");
    });
    window.addEventListener("dragover", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });
    window.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0 && overlay) overlay.classList.add("hidden");
    });
    window.addEventListener("drop", (e) => {
      if (!e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
      e.preventDefault();
      dragDepth = 0;
      if (overlay) overlay.classList.add("hidden");
      handleFileList(e.dataTransfer.files);
    });

    // Mainnet / Testnet switch listener -> re-namespace vault & reload from live node!
    window.addEventListener("veilos:network-changed", async (ev) => {
      const nextNet = (ev && ev.detail && ev.detail.net) || getNet();
      clearRamCache();
      hstate.blobs = [];
      await deriveVault(hstate.passphrase || loadOrCreatePassphrase(), nextNet);
      syncFromNode();
    });
  }

  async function init() {
    bindHoloEvents();
    await openSealedPassphrase();
    const pass = loadOrCreatePassphrase();
    await deriveVault(pass, getNet());
    syncFromNode();
  }

  // Small API for the desktop shell (notes, saved layout); it never exposes the vault key.
  window.VeilosHolo = {
    uploadFile: encryptAndUploadFile,
    deleteBlob: deleteBlobItem,
    fetchBlob: fetchAndDecryptBlob,
    sync: syncFromNode,
    blobs: () => hstate.blobs.slice(),
    userBlobs: userBlobs,
    isSystemFile: isSystemFile,
    ready: () => !!hstate.aesKey
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
