(function () {
  "use strict";

  const NETWORKS = {
    mainnet: {
      id: "veylon-mainnet",
      endpoints: [
        "https://veylon-gcp.fthelper.app",
        "http://127.0.0.1:9545",
        "http://127.0.0.1:18545"
      ]
    },
    testnet: {
      id: "veylon-testnet-v3",
      endpoints: [
        "https://veylon-gcp.fthelper.app/testnet",
        "http://127.0.0.1:19545",
        "http://127.0.0.1:28545"
      ]
    }
  };

  const DOC_PRESETS = {
    arch: {
      title: "VeilOS Holographic L2/L3 Architecture",
      body: [
        "VEILOS POST-QUANTUM DECENTRALIZED OS (L2 / L2.5 / L3)",
        "-----------------------------------------------------",
        "1. L1 Blockchain Footprint: Fixed 80-byte HoloBoundaryAnchor per file or directory tree.",
        "   Zero media bytes ever touch L1 blocks or miners.",
        "",
        "2. L2 Holographic Shredding (HSRS v1 + RLNC over GF(2^8)):",
        "   - Files are encrypted with ML-KEM-768 + ChaCha20-Poly1305 and AONT-entangled.",
        "   - Any K-1 shards reveal 0 bits of plaintext even to a quantum adversary.",
        "   - Peer-to-peer recoding heals missing shards without re-downloading the full object.",
        "",
        "3. L2.5 Watch-to-Carry Swarm + 64-byte SamplingPoR:",
        "   - Active viewers relay encrypted RLNC droplets from a capped LRU cache.",
        "   - Storage health is verified via 64-byte SamplingPoR proofs.",
        "",
        "4. L3 VeilOS Desktop:",
        "   - Runs locally inside Veylon SuperApp on Windows, Linux, macOS, Android, iPhone PWA, and Browser.",
        "   - Works on both Mainnet (veylon-mainnet) and Testnet (veylon-testnet-v3)."
      ].join("\n")
    },
    econ: {
      title: "How VEY Works.md",
      body: [
        "VEY PROTOCOL ECONOMICS (GENESIS LOCKED, 0% PREMINE)",
        "------------------------------------------------------------",
        "What is live and what is design (testnet first, nothing is audited):",
        "  - Domain payments (L1): 100% go to the Genesis Treasury. L1 VEY is never burned.",
        "  - Pool trading fee (DEX, testnet code, not live): 0.30% per swap, 1/6 of the fee growth is minted as pool shares to the Genesis Treasury.",
        "  - Storage-node reward split for VeilFS pinning: design only, no percentage is decided or live.",
        "  - Burn happens only in VRC-1 tokens where the creator chose it.",
        "",
        "Zero-Capital Price Discovery (P2P Orderbook + HTLC Escrow):",
        "  - BuyVey / SellVey limit orders signed with ML-DSA-65 (FIPS 204).",
        "  - Settlement uses BLAKE3 hashlock escrow with timeout refund safety.",
        "  - Last matched trade publishes the transparent VEY/USDC market ticker."
      ].join("\n")
    }
  };

  const state = {
    net: "mainnet",
    activeApp: "desktop",
    cwd: "/root",
    folders: {
      "/root": [
        { type: "dir", name: "Documents", meta: "Folder" },
        { type: "dir", name: "Videos", meta: "Folder" },
        { type: "dir", name: "Photos", meta: "Folder" },
        { type: "dir", name: "Music", meta: "Folder" },
        { type: "dir", name: "Apps", meta: "Folder" },
        { type: "dir", name: "Shared", meta: "Folder" },
        { type: "dir", name: "Public", meta: "Folder" }
      ],
      "/root/Documents": [{ type: "file", name: "Welcome Guide.md", meta: "Sample" }, { type: "file", name: "Whitepaper.pdf", meta: "Sample" }],
      "/root/Videos": [{ type: "file", name: "Veylon Intro.mp4", meta: "Sample" }],
      "/root/Photos": [{ type: "file", name: "Wallpaper.png", meta: "Sample" }],
      "/root/Music": [],
      "/root/Apps": [],
      "/root/Shared": [],
      "/root/Public": []
    },
    orderSide: "buy",
    asks: [],
    bids: [],
    lastPrice: null,
    mediaUrl: null,
    pdfUrl: null,
    totalShards: 0
  };

  const $ = (id) => document.getElementById(id);

  if (window.self !== window.top) {
    document.body.classList.add("embedded");
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
    if (bytes < 1073741824) return (bytes / 1048576).toFixed(2) + " MB";
    return (bytes / 1073741824).toFixed(2) + " GB";
  }

  function toHex(buf) {
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  async function fetchJsonTimeout(url, ms) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), ms);
    try {
      const res = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  }

  async function pollNetwork() {
    const cfg = NETWORKS[state.net];
    const dot = $("live-dot");
    const netLabel = $("live-net-label");
    const heightEl = $("live-height");
    const peersEl = $("live-peers");

    if (window.VeylonLab && window.VeylonLab.origin) {
      try {
        const data = await fetchJsonTimeout(window.VeylonLab.origin + "/api/status", 4500);
        const h = typeof data.height === "number" ? data.height.toLocaleString("en-US") : "--";
        dot.className = "dot ok";
        netLabel.textContent = data.chain_id || "local test";
        heightEl.textContent = "Height #" + h;
        peersEl.textContent = "This computer";
        return;
      } catch (_) {
        dot.className = "dot bad";
        netLabel.textContent = "local test";
        heightEl.textContent = "Local node offline";
        peersEl.textContent = "This computer";
        return;
      }
    }

    netLabel.textContent = cfg.id;
    dot.className = "dot warn";

    if (window.VeylonMesh && typeof window.VeylonMesh.raceNodes === "function") {
      try {
        const raced = await window.VeylonMesh.raceNodes({ net: state.net, extraSeeds: cfg.endpoints, timeoutMs: 3000 });
        if (raced && raced.ok && raced.status) {
          const h = typeof raced.height === "number" ? raced.height.toLocaleString("en-US") : "--";
          const p = typeof raced.peers === "number" ? String(raced.peers) : "--";
          const host = raced.endpoint.replace(/^https?:\/\//, "");
          dot.className = "dot ok";
          heightEl.textContent = "Height #" + h;
          peersEl.textContent = "Peers " + p + " \u00b7 Mesh " + raced.discoveredCount;
          $("live-status-pill").title = "Global Mesh · Connected (" + (state.net === "testnet" ? "Veylon Testnet" : "Veylon Mainnet") + ", " + raced.healthyCount + "/" + raced.triedCount + " healthy, " + raced.latencyMs + "ms)";
          return;
        }
      } catch (_) {}
    }

    for (let i = 0; i < cfg.endpoints.length; i += 1) {
      const ep = cfg.endpoints[i];
      try {
        const data = await fetchJsonTimeout(ep + "/api/status", 4500);
        const h = typeof data.height === "number" ? data.height.toLocaleString("en-US") : "--";
        const p = typeof data.peers === "number" ? String(data.peers) : "--";
        dot.className = "dot ok";
        heightEl.textContent = "Height #" + h;
        peersEl.textContent = "Peers " + p;
        $("live-status-pill").title = "Global Mesh · Connected (" + (state.net === "testnet" ? "Veylon Testnet" : "Veylon Mainnet") + ")";
        return;
      } catch (_) {
        // try next endpoint
      }
    }

    dot.className = "dot bad";
    heightEl.textContent = state.net === "testnet" ? "Testnet Offline" : "Reconnecting...";
    peersEl.textContent = "Peers 0";
  }

  function setNetwork(net) {
    if (!NETWORKS[net]) return;
    state.net = net;
    document.documentElement.setAttribute("data-network", net);
    try { localStorage.setItem("veylon.transparency.net.v1", net); } catch (_) {}
    window.dispatchEvent(new CustomEvent("veylon:network", { detail: { network: net } }));
    document.querySelectorAll(".net-btn").forEach((b) => {
      b.classList.toggle("on", b.dataset.net === net);
    });
    const vdNet = $("vd-net-badge");
    if (vdNet) vdNet.textContent = net === "testnet" ? "Testnet" : "Mainnet";
    const veyfsNet = $("veyfs-net-tag");
    if (veyfsNet) veyfsNet.textContent = net === "testnet" ? "Testnet" : "Mainnet";
    pollNetwork();
    window.dispatchEvent(new CustomEvent("veilos:network-changed", { detail: { net: net } }));
  }

  function activateApp(appKey) {
    if (window.VeilShell && window.VeilShell.ready) { state.activeApp = appKey; if (appKey === "desktop") { window.VeilShell.showDesktop(); } else { window.VeilShell.open(appKey); } return; }
    state.activeApp = appKey;
    const vd = $("virtual-desktop");
    const isDesktop = appKey === "desktop";
    if (vd) {
      vd.classList.toggle("hidden", !isDesktop);
    }
    document.querySelectorAll(".win").forEach((w) => {
      w.classList.toggle("active", !isDesktop && w.dataset.app === appKey);
    });
    document.querySelectorAll(".dock-btn").forEach((b) => {
      b.classList.toggle("on", b.dataset.open === appKey);
    });
    if (isDesktop) {
      try {
        document.querySelectorAll(".lightbox.open,.modal.open,.drawer.open,[data-modal].open").forEach((m) => m.classList.remove("open"));
        window.scrollTo({ top: 0, behavior: "smooth" });
        ["desktop-stage", "virtual-desktop"].forEach((id) => { const el = $(id); if (el && el.scrollTo) el.scrollTo({ top: 0, behavior: "smooth" }); });
        if (vd) { vd.classList.remove("vd-flash"); void vd.offsetWidth; vd.classList.add("vd-flash"); setTimeout(() => vd.classList.remove("vd-flash"), 700); }
      } catch (_) {}
    }
    if (!isDesktop) {
      const target = $("win-" + appKey);
      if (target && window.innerWidth >= 900) {
        target.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    }
  }

  /* ---- VeyFS Explorer ---- */
  function renderVeyFs() {
    $("veyfs-path").textContent = state.cwd.replace(/^\/root/, "My Drive");
    const list = $("veyfs-list");
    list.textContent = "";

    if (state.cwd !== "/root") {
      const up = document.createElement("button");
      up.type = "button";
      up.className = "fs-item";
      up.innerHTML = '<span class="fs-name">.. (Parent)</span><span class="fs-meta">Up one level</span>';
      up.addEventListener("click", () => {
        const parts = state.cwd.split("/").filter(Boolean);
        parts.pop();
        state.cwd = "/" + parts.join("/");
        if (state.cwd === "/") state.cwd = "/root";
        renderVeyFs();
      });
      list.appendChild(up);
    }

    const entries = state.folders[state.cwd] || [];
    entries.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "fs-item";
      const icon = item.type === "dir" ? "\u{1F4C1} " : "\u{1F4C4} ";
      const nameEl = document.createElement("span");
      nameEl.className = "fs-name";
      nameEl.textContent = icon + item.name;
      const metaEl = document.createElement("span");
      metaEl.className = "fs-meta";
      metaEl.textContent = item.meta;
      btn.appendChild(nameEl);
      btn.appendChild(metaEl);
      btn.addEventListener("click", () => {
        if (item.type === "dir") {
          const next = state.cwd + "/" + item.name;
          if (!state.folders[next]) state.folders[next] = [];
          state.cwd = next;
          renderVeyFs();
        } else if (item.anchor) {
          showAnchor(item.anchor);
        }
      });
      list.appendChild(btn);
    });
  }

  function showAnchor(a) {
    $("veyfs-anchor-card").classList.remove("hidden");
    $("anchor-file-name").textContent = a.name;
    $("anchor-file-size").textContent = formatBytes(a.size);
    $("anchor-shards").textContent = a.dataShards + " data + " + a.parityShards + " parity";
    $("anchor-hex").textContent = "0x" + a.anchorHex;
    $("veyfs-root-hash").textContent = "0x" + a.anchorHex.slice(0, 16) + "..." + a.anchorHex.slice(-8);

    const map = $("anchor-shard-map");
    map.textContent = "";
    const cells = 16;
    const parityCells = Math.max(3, Math.round((a.parityShards / (a.dataShards + a.parityShards)) * cells));
    for (let i = 0; i < cells; i += 1) {
      const c = document.createElement("span");
      c.className = i >= cells - parityCells ? "shard-cell parity" : "shard-cell";
      map.appendChild(c);
    }
  }

  async function projectLocalFile(file) {
    const slice = file.slice(0, Math.min(file.size, 4 * 1024 * 1024));
    const buf = await slice.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buf);
    const metaBytes = new TextEncoder().encode(file.name + ":" + file.size + ":" + state.net);
    const metaDigest = await crypto.subtle.digest("SHA-256", metaBytes);
    const h1 = toHex(digest);
    const h2 = toHex(metaDigest);
    // 80-byte (160 hex chars) HoloBoundaryAnchor preview: 32B content root + 32B zone salt + 16B size/codec header
    const sizeHex = file.size.toString(16).padStart(16, "0");
    const anchorHex = (h1 + h2 + "5645593100000001" + sizeHex).slice(0, 160);
    const dataShards = Math.max(1, Math.ceil(file.size / (256 * 1024)));
    const parityShards = Math.max(2, Math.ceil(dataShards * 0.35));
    const anchor = {
      name: file.name,
      size: file.size,
      dataShards: dataShards,
      parityShards: parityShards,
      anchorHex: anchorHex
    };
    if (!state.folders[state.cwd]) state.folders[state.cwd] = [];
    state.folders[state.cwd].push({
      type: "file",
      name: file.name,
      meta: formatBytes(file.size) + " · encrypted",
      anchor: anchor
    });
    renderVeyFs();
    showAnchor(anchor);
  }

  /* ---- HSRS Media Player ---- */
  function loadMediaFile(file) {
    const video = $("hsrs-video");
    if (state.mediaUrl) URL.revokeObjectURL(state.mediaUrl);
    state.mediaUrl = URL.createObjectURL(file);
    video.src = state.mediaUrl;
    $("media-empty").classList.add("hidden");
    state.totalShards = Math.max(4, Math.ceil(file.size / (256 * 1024)));
    $("swarm-droplets").textContent = String(Math.min(state.totalShards, 64));
    $("media-range-label").textContent = "Shard 0 / " + state.totalShards + " · Ready";
    video.play().catch(() => {});
  }

  /* ---- PQ Document Reader ---- */
  function openDocPreset(key) {
    const preset = DOC_PRESETS[key];
    if (!preset) return;
    $("doc-pdf-frame").classList.add("hidden");
    $("doc-viewer").classList.remove("hidden");
    $("doc-title-bar").textContent = preset.title;
    $("doc-viewer").textContent = preset.body;
  }

  async function openLocalDoc(file) {
    $("doc-title-bar").textContent = file.name + " (" + formatBytes(file.size) + ")";
    if (file.type === "application/pdf" || file.name.toLowerCase().endsWith(".pdf")) {
      if (state.pdfUrl) URL.revokeObjectURL(state.pdfUrl);
      state.pdfUrl = URL.createObjectURL(file);
      $("doc-viewer").classList.add("hidden");
      const frame = $("doc-pdf-frame");
      frame.src = state.pdfUrl;
      frame.classList.remove("hidden");
    } else {
      $("doc-pdf-frame").classList.add("hidden");
      const viewer = $("doc-viewer");
      viewer.classList.remove("hidden");
      viewer.textContent = await file.text();
    }
  }

  /* ---- VEY Market & 60/40 Treasury ---- */
  function renderBook() {
    const asksEl = $("mkt-asks");
    const bidsEl = $("mkt-bids");
    asksEl.textContent = "";
    bidsEl.textContent = "";

    const sortedAsks = state.asks.slice().sort((a, b) => b.price - a.price).slice(0, 5);
    const sortedBids = state.bids.slice().sort((a, b) => b.price - a.price).slice(0, 5);

    sortedAsks.forEach((o) => {
      const r = document.createElement("div");
      r.className = "book-row ask mono";
      r.innerHTML = "<span>$" + o.price.toFixed(4) + "</span><span>" + o.amount.toLocaleString("en-US") + "</span><span>ASK</span>";
      asksEl.appendChild(r);
    });
    sortedBids.forEach((o) => {
      const r = document.createElement("div");
      r.className = "book-row bid mono";
      r.innerHTML = "<span>$" + o.price.toFixed(4) + "</span><span>" + o.amount.toLocaleString("en-US") + "</span><span>BID</span>";
      bidsEl.appendChild(r);
    });

    $("mkt-spread").textContent = "No orders";
    $("mkt-ticker").textContent = "no trades yet";
  }

  /* ---- Bindings ---- */
  function bindEvents() {
    document.querySelectorAll(".net-btn").forEach((b) => {
      b.addEventListener("click", () => setNetwork(b.dataset.net));
    });
    $("btn-refresh-net").addEventListener("click", pollNetwork);

    document.querySelectorAll(".dock-btn").forEach((b) => {
      b.addEventListener("click", () => activateApp(b.dataset.open));
    });
    document.querySelectorAll(".win").forEach((w) => {
      w.addEventListener("pointerdown", () => {
        document.querySelectorAll(".win").forEach((x) => x.classList.remove("active"));
        w.classList.add("active");
        document.querySelectorAll(".dock-btn").forEach((b) => {
          b.classList.toggle("on", b.dataset.open === w.dataset.app);
        });
      });
    });
    document.querySelectorAll("[data-max]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const win = $(btn.dataset.max);
        if (win) win.classList.toggle("maximized");
      });
    });

    $("btn-new-folder").addEventListener("click", () => {
      const name = "New Folder " + Math.floor(100 + Math.random() * 900);
      if (!state.folders[state.cwd]) state.folders[state.cwd] = [];
      state.folders[state.cwd].push({ type: "dir", name: name, meta: "Folder" });
      state.folders[state.cwd + "/" + name] = [];
      renderVeyFs();
    });

    $("veyfs-file-input").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) projectLocalFile(f);
      e.target.value = "";
    });

    $("media-file-input").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) loadMediaFile(f);
      e.target.value = "";
    });

    

    const video = $("hsrs-video");
    const seek = $("media-seek");
    video.addEventListener("timeupdate", () => {
      if (!video.duration || !isFinite(video.duration)) return;
      const ratio = video.currentTime / video.duration;
      seek.value = String(Math.round(ratio * 1000));
      const shard = Math.floor(ratio * state.totalShards);
      $("media-range-label").textContent = "Shard " + shard + " / " + state.totalShards + " · " + video.currentTime.toFixed(1) + "s";
    });
    seek.addEventListener("input", () => {
      if (!video.duration || !isFinite(video.duration)) return;
      video.currentTime = (Number(seek.value) / 1000) * video.duration;
    });

    $("swarm-cap-slider").addEventListener("input", (e) => {
      $("swarm-cap-label").textContent = e.target.value + " MB";
    });

    $("doc-file-input").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) openLocalDoc(f);
      e.target.value = "";
    });
    document.querySelectorAll("[data-doc-preset]").forEach((b) => {
      b.addEventListener("click", () => openDocPreset(b.dataset.docPreset));
    });

    document.querySelectorAll(".side-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.orderSide = b.dataset.side;
        document.querySelectorAll(".side-btn").forEach((x) => x.classList.toggle("on", x === b));
      });
    });

    window.addEventListener("message", (ev) => {
      if (ev.data && ev.data.type === "veylon-network" && NETWORKS[ev.data.net]) {
        setNetwork(ev.data.net);
      }
    });
  }

  // Respect URL ?net=testnet
  const params = new URLSearchParams(window.location.search);
  if (params.get("net") === "testnet") {
    state.net = "testnet";
    document.querySelectorAll(".net-btn").forEach((b) => {
      b.classList.toggle("on", b.dataset.net === "testnet");
    });
    // the badges must say Testnet too, not only the top bar
    ["vd-net-badge", "veyfs-net-tag"].forEach((id) => { const el = $(id); if (el) el.textContent = "Testnet"; });
  }

  document.querySelectorAll("[data-close-win]").forEach((btn) => {
    btn.addEventListener("click", () => activateApp("desktop"));
  });
  const brandDesktopBtn = $("btn-show-desktop");
  if (brandDesktopBtn) {
    brandDesktopBtn.addEventListener("click", () => activateApp("desktop"));
  }

  window.VeilOS = {
    openApp: activateApp,
    getNetwork: () => state.net,
    setNetwork: setNetwork,
    formatBytes: formatBytes,
    showAnchorReceipt: showAnchor,
    playMediaBlob: function (blob, meta) {
      activateApp("media");
      if (window.VeilosPlayer) {
        const mm = meta || {};
        window.VeilosPlayer.playBlob(blob, mm.filename, mm.kind === "audio" || /^audio\//.test(mm.mime_type || blob.type || ""));
        return;
      }
      const video = $("hsrs-video");
      if (state.mediaUrl) URL.revokeObjectURL(state.mediaUrl);
      state.mediaUrl = URL.createObjectURL(blob);
      video.src = state.mediaUrl;
      const empty = $("media-empty");
      if (empty) empty.classList.add("hidden");
      const titleEl = $("mp-title");
      if (titleEl) titleEl.textContent = (meta && meta.filename ? meta.filename : "Holographic Media") + " (" + formatBytes(blob.size) + ")";
      state.totalShards = (meta && meta.shard_count) || Math.max(4, Math.ceil(blob.size / (256 * 1024)));
      const droplets = $("swarm-droplets");
      if (droplets) droplets.textContent = String(state.totalShards);
      const rangeLbl = $("media-range-label");
      if (rangeLbl) rangeLbl.textContent = "Holographic Stream · " + state.totalShards + " shards decrypted in memory";
      video.play().catch(() => {});
    },
    openDocBlob: async function (blob, meta) {
      activateApp("docs");
      const fname = (meta && meta.filename) || "Document";
      const mime = (meta && meta.mime_type) || blob.type || "";
      $("doc-title-bar").textContent = fname + " (" + formatBytes(blob.size) + " · Holographic)";
      if (mime === "application/pdf" || fname.toLowerCase().endsWith(".pdf")) {
        if (state.pdfUrl) URL.revokeObjectURL(state.pdfUrl);
        state.pdfUrl = URL.createObjectURL(blob);
        $("doc-viewer").classList.add("hidden");
        const frame = $("doc-pdf-frame");
        frame.src = state.pdfUrl;
        frame.classList.remove("hidden");
      } else {
        $("doc-pdf-frame").classList.add("hidden");
        const viewer = $("doc-viewer");
        viewer.classList.remove("hidden");
        viewer.textContent = await blob.text();
      }
    }
  };

  bindEvents();
  activateApp("desktop");
  renderVeyFs();
  openDocPreset("arch");
  renderBook();
  pollNetwork();
  setInterval(pollNetwork, 15000);
})();
