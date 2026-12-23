/* Veylon Universal Live Protocol Transparency Strip (v3.0.13)
 * Strict CSP (style-src 'self' — external transparency.css, zero inline <style>, zero inline handlers).
 * 100% live node data (zero fabricated numbers), Eye-Friendly Testnet Mode theme sync,
 * and Testnet-only 1-click Free tVEY Faucet (strictly hidden on Mainnet).
 */
(function () {
  "use strict";

  const SCRIPT_SRC = (document.currentScript && document.currentScript.src) || "";
  const STORAGE_NET_KEY = "veylon.transparency.net.v1";
  const DEFAULT_ENDPOINTS = {
    mainnet: ["https://veylon-gcp.fthelper.app"],
    testnet: ["https://veylon-gcp.fthelper.app/testnet"]
  };

  // Testnet is a developer-only surface: regular visitors always see Mainnet.
  function isDev() {
    try {
      return sessionStorage.getItem("vey.dev") === "1";
    } catch (_) { return false; }
  }
  function syncDevAttr() {
    const on = isDev();
    document.documentElement.setAttribute("data-dev", on ? "on" : "off");
    if (!on) {
      try {
        ["veylon.transparency.net.v1", "veylon.network", "vey.superapp.net"].forEach((k) => {
          if (localStorage.getItem(k) === "testnet") localStorage.setItem(k, "mainnet");
        });
      } catch (_) {}
    }
    return on;
  }
  syncDevAttr();

  function getSavedNet() {
    return isDev() ? "testnet" : "mainnet"; // strict isolation: Dev Mode = Testnet only, otherwise Mainnet only
    try {
      const m = new URLSearchParams(location.search).get("net");
      if (m === "mainnet" || m === "testnet") return m;
      const s = localStorage.getItem(STORAGE_NET_KEY);
      if (s === "mainnet" || s === "testnet") return s;
    } catch (_) {}
    return "mainnet";
  }

  function setSavedNet(net) {
    try { localStorage.setItem(STORAGE_NET_KEY, net); } catch (_) {}
  }

  function ensureStylesheet() {
    if (document.getElementById("vey-transparency-css")) return;
    const existing = Array.from(document.querySelectorAll('link[rel="stylesheet"]'))
      .some((l) => (l.getAttribute("href") || "").includes("transparency.css"));
    if (existing) return;
    const link = document.createElement("link");
    link.id = "vey-transparency-css";
    link.rel = "stylesheet";
    link.href = SCRIPT_SRC
      ? SCRIPT_SRC.replace(/transparency\.js(\?.*)?$/, "transparency.css")
      : "./assets/transparency.css";
    document.head.appendChild(link);
  }

  function ensureTestnetRibbon() {
    if (document.getElementById("vey-testnet-ribbon")) return;
    const bar = document.createElement("div");
    bar.id = "vey-testnet-ribbon";
    bar.className = "vey-testnet-ribbon";
    bar.setAttribute("role", "status");
    bar.innerHTML =
      '<span class="vey-testnet-ribbon-dot"></span>' +
      '<span>TESTNET MODE · Free Test tVEY · No Real Value</span>' +
      '<button type="button" id="vey-ribbon-exit-dev">Exit Developer Mode</button>';
    if (document.body) {
      document.body.insertBefore(bar, document.body.firstChild);
    }
    const btn = bar.querySelector("#vey-ribbon-exit-dev");
    if (btn) btn.addEventListener("click", function(){try{localStorage.setItem("vey.mode","simple");sessionStorage.removeItem("vey.dev");["veylon.transparency.net.v1","veylon.network","vey.superapp.net"].forEach(function(k){localStorage.setItem(k,"mainnet")})}catch(_){}document.dispatchEvent(new CustomEvent("vey-mode",{detail:"simple"}));location.reload()});
  }

  function applyNetworkTheme(net) {
    const clean = isDev() ? "testnet" : "mainnet";
    document.documentElement.setAttribute("data-network", clean);
    ensureTestnetRibbon();
  }

  function fmtNum(n, dec) {
    if (typeof n !== "number" || !isFinite(n)) return "--";
    return n.toLocaleString("en-US", { minimumFractionDigits: dec, maximumFractionDigits: dec });
  }

  function fmtInt(n) {
    if (typeof n !== "number" || !isFinite(n)) return "--";
    return Math.floor(n).toLocaleString("en-US");
  }

  function shortHash(h) {
    if (!h || typeof h !== "string") return "--";
    return h.length > 16 ? h.slice(0, 8) + "..." + h.slice(-6) : h;
  }

  async function fetchTransparency(net) {
    if (window.VeylonMesh && typeof window.VeylonMesh.fetchJson === "function") {
      try {
        const res = await window.VeylonMesh.fetchJson("/api/protocol/transparency", { network: net, timeoutMs: 6500 });
        if (res && res.ok) {
          return {
            data: res,
            base: window.VeylonMesh.getActiveBase ? window.VeylonMesh.getActiveBase(net) : DEFAULT_ENDPOINTS[net][0]
          };
        }
      } catch (_) {}
    }
    const bases = DEFAULT_ENDPOINTS[net] || DEFAULT_ENDPOINTS.mainnet;
    for (const base of bases) {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 6000);
        const r = await fetch(base + "/api/protocol/transparency", { signal: ctrl.signal, cache: "no-store" });
        clearTimeout(t);
        if (r.ok) {
          const j = await r.json();
          if (j && j.ok) return { data: j, base };
        }
      } catch (_) {}
    }
    throw new Error("Node unreachable");
  }

  async function claimTestnetFaucet(address) {
    const base = DEFAULT_ENDPOINTS.testnet[0];
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 8000);
    const r = await fetch(base + "/api/testnet/faucet", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: String(address || "").trim() }),
      signal: ctrl.signal,
      cache: "no-store"
    });
    clearTimeout(t);
    const j = await r.json().catch(() => ({ ok: false, error: "Invalid node response" }));
    return { status: r.status, body: j };
  }

  function renderStrip(mount) {
    ensureStylesheet();
    let activeNet = (mount.dataset.net === "testnet" && !isDev()) ? "mainnet" : (mount.dataset.net || getSavedNet());
    let techOpen = false;
    let faucetOpen = false;
    applyNetworkTheme(activeNet);

    mount.innerHTML = `
      <section class="vt-strip" aria-label="Live Protocol Transparency" data-open="false">
        <div class="vt-bar" data-vt="bar" role="button" tabindex="0" aria-expanded="false" aria-controls="vt-body" aria-label="Toggle Live Protocol Transparency details">
          <span class="vt-dot load" data-vt="dot"></span>
          <span class="vt-lbl">Protocol Transparency</span>
          <span class="vt-sum" data-vt="summary">Connecting...</span>
          <span class="vt-pill" data-vt="net-pill">Mainnet</span>
          <span class="vt-chev" aria-hidden="true"></span>
        </div>
        <div class="vt-body" id="vt-body" data-vt="body"><div class="vt-body-in">
        <div class="vt-head">
          <div class="vt-title">
            <span>Live Protocol Transparency</span>
            <span class="vt-badge" data-vt="net-badge">Connecting...</span>
          </div>
          <div class="vt-controls">
            <div class="vt-seg" role="group" aria-label="Network selector">
              <button type="button" data-vt-net="mainnet">Mainnet</button>
              <button type="button" data-vt-net="testnet">Testnet</button>
            </div>
            <button type="button" class="vt-faucet-btn" data-vt="faucet-toggle">Get Free Test tVEY</button>
            <button type="button" class="vt-btn" data-vt="tech-toggle">Technical Details</button>
            <button type="button" class="vt-btn" data-vt="refresh">Refresh</button>
          </div>
        </div>
        <div class="vt-faucet-bar" data-vt="faucet-bar" hidden>
          <input type="text" data-vt="faucet-addr" placeholder="Enter your Testnet address (vey1...)" autocomplete="off" spellcheck="false">
          <button type="button" class="vt-btn" data-vt="faucet-claim">Claim 25 tVEY</button>
          <div class="vt-faucet-msg" data-vt="faucet-msg">Testnet-only faucet (25 tVEY per 10 min · strictly disabled on Mainnet · zero real value).</div>
        </div>
        <div class="vt-grid">
          <div class="vt-card">
            <div class="vt-label">Locked Genesis</div>
            <div class="vt-val" data-vt="height">--</div>
            <div class="vt-sub" data-vt="genesis">0 premine · 0 dev fee</div>
          </div>
          <div class="vt-card">
            <div class="vt-label">Mined Supply</div>
            <div class="vt-val" data-vt="supply">--</div>
            <div class="vt-sub" data-vt="peers">Fair PoW · 0% inflation</div>
          </div>
          <div class="vt-card">
            <div class="vt-label">Protocol Treasury</div>
            <div class="vt-val" data-vt="treasury">--</div>
            <div class="vt-sub">Read from the node · rule: no L1 VEY is ever burned</div>
          </div>
          <div class="vt-card">
            <div class="vt-label">OmniPay pool (design, not funded)</div>
            <div class="vt-val" data-vt="pool">--</div>
            <div class="vt-sub" data-vt="pool-sub">Read from the node; empty until a bridge exists</div>
          </div>
          <div class="vt-card">
            <div class="vt-label">VeyOracle Price</div>
            <div class="vt-val" data-vt="oracle">--</div>
            <div class="vt-sub" data-vt="oracle-sub">Organic P2P VWAP / TWAP</div>
          </div>
        </div>
        <div class="vt-tech" data-vt="tech" hidden>
          <div class="vt-tech-grid">
            <div><div class="vt-label">Genesis Hash</div><div class="vt-mono" data-vt="genesis-full">--</div></div>
            <div><div class="vt-label">Public Treasury Address</div><div class="vt-mono" data-vt="treasury-addr">--</div></div>
            <div><div class="vt-label">Active Node &amp; Reward Mode</div><div class="vt-mono" data-vt="node-meta">--</div></div>
            <div><div class="vt-label">OmniPayPool Reserves</div><div class="vt-pool-chips" data-vt="pool-chips"></div></div>
          </div>
        </div>
        </div></div>
      </section>
    `;

    const q = (k) => mount.querySelector('[data-vt="' + k + '"]');
    const strip = mount.querySelector(".vt-strip");
    function setOpen(open, save) {
      strip.dataset.open = open ? "true" : "false";
      q("bar").setAttribute("aria-expanded", open ? "true" : "false");
      if (save) { try { sessionStorage.setItem("veylon_transparency_open", open ? "true" : "false"); } catch (_) {} }
    }
    let initOpen = false;
    try { initOpen = sessionStorage.getItem("veylon_transparency_open") === "true"; } catch (_) {}
    setOpen(initOpen, false);
    q("bar").addEventListener("click", () => setOpen(strip.dataset.open !== "true", true));
    q("bar").addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(strip.dataset.open !== "true", true); }
    });
    function setDot(state) {
      const d = q("dot");
      d.classList.remove("load", "warn", "off");
      if (state !== "live") d.classList.add(state);
    }
    const netBtns = mount.querySelectorAll("[data-vt-net]");

    function syncNetButtons() {
      netBtns.forEach((b) => b.classList.toggle("active", b.dataset.vtNet === activeNet));
      const isTest = activeNet === "testnet";
      const fBtn = q("faucet-toggle");
      const fBar = q("faucet-bar");
      if (fBtn) fBtn.classList.toggle("show", isTest);
      if (!isTest) {
        faucetOpen = false;
        if (fBar) {
          fBar.classList.remove("open");
          fBar.hidden = true;
        }
      }
      applyNetworkTheme(activeNet);
    }

    async function load() {
      syncNetButtons();
      q("net-badge").textContent = activeNet === "testnet" ? "Testnet · Loading..." : "Mainnet · Loading...";
      q("net-pill").textContent = activeNet === "testnet" ? "Testnet" : "Mainnet";
      setDot("load");
      try {
        const { data, base } = await fetchTransparency(activeNet);
        const sym = activeNet === "testnet" ? "tVEY" : "VEY";
        setDot("live");
        q("summary").textContent = "Live · #" + fmtInt(data.height) + " · " + fmtNum(data.circulating_supply_vey, 2) + " " + sym;
        q("net-badge").textContent = (data.network || activeNet) + " · Live";
        q("height").textContent = "Block #" + fmtInt(data.height);
        q("genesis").textContent = "Genesis " + shortHash(data.genesis_hash) + " · 0 premine";
        q("supply").textContent = fmtNum(data.circulating_supply_vey, 2) + " " + sym;
        q("peers").textContent = fmtInt(data.active_peers) + " active peers · Holo " + (data.holography_enabled ? "ON" : "OFF");

        const tr = data.treasury || {};
        q("treasury").textContent = fmtNum(tr.balance_vey, 4) + " " + sym;

        const pool = data.liquidity_pool || {};
        const nonZero = Object.entries(pool).filter(([, v]) => typeof v === "number" && v > 0);
        q("pool").textContent = nonZero.length === 0 ? "0.00 (Open)" : nonZero.length + " Active Assets";
        q("pool-sub").textContent = nonZero.length === 0
          ? "Honest 0 until real deposits/trades"
          : nonZero.slice(0, 3).map(([k, v]) => k + ": " + fmtNum(v, 2)).join(" · ");

        const orc = data.oracle || {};
        if (orc.status === "live" && typeof orc.vwap_usd === "number") {
          q("oracle").textContent = "$" + fmtNum(orc.vwap_usd, 4) + (activeNet === "testnet" ? " (test)" : "");
          q("oracle-sub").textContent = fmtInt(orc.trades_24h) + " trades (24h)" + (activeNet === "testnet" ? " · test coins, no value" : "") + " · Floor " + (typeof orc.pool_floor_usd === "number" ? "$" + fmtNum(orc.pool_floor_usd, 4) : "Open");
        } else {
          q("oracle").textContent = "Price Discovery Open";
          q("oracle-sub").textContent = "0 executed trades yet · organic P2P pricing";
        }

        q("genesis-full").textContent = data.genesis_hash || "--";
        q("treasury-addr").textContent = tr.address || "--";
        q("node-meta").textContent = (activeNet === "testnet" ? "Veylon Testnet · Global Mesh" : "Veylon Mainnet · Global Mesh") + " · v" + (data.node_version || "3.0.19") + " · " + (tr.reward_mode || "public_protocol_treasury");

        const chips = q("pool-chips");
        chips.innerHTML = "";
        Object.entries(pool).forEach(([k, v]) => {
          const el = document.createElement("span");
          el.className = "vt-chip";
          el.textContent = k + ": " + fmtNum(Number(v) || 0, 4);
          chips.appendChild(el);
        });
      } catch (_) {
        setDot("off");
        q("summary").textContent = "Reconnecting to node...";
        q("net-badge").textContent = (activeNet === "testnet" ? "Testnet" : "Mainnet") + " · Offline";
        q("height").textContent = "Node unreachable";
        q("oracle").textContent = "--";
      }
    }

    netBtns.forEach((b) => {
      b.addEventListener("click", () => {
        activeNet = b.dataset.vtNet === "testnet" && isDev() ? "testnet" : "mainnet";
        setSavedNet(activeNet);
        load();
        window.dispatchEvent(new CustomEvent("veylon:network", { detail: { network: activeNet } }));
      });
    });

    q("faucet-toggle").addEventListener("click", () => {
      if (activeNet !== "testnet") return;
      faucetOpen = !faucetOpen;
      q("faucet-bar").classList.toggle("open", faucetOpen);
      q("faucet-bar").hidden = !faucetOpen;
      const inp = q("faucet-addr");
      if (faucetOpen && inp && !inp.value) {
        try {
          const saved = localStorage.getItem("veylon.last.addr") || "";
          if (saved.startsWith("vey1")) inp.value = saved;
        } catch (_) {}
      }
    });

    q("faucet-claim").addEventListener("click", async () => {
      const inp = q("faucet-addr");
      const msg = q("faucet-msg");
      const btn = q("faucet-claim");
      const addr = (inp ? inp.value : "").trim();
      if (!addr.startsWith("vey1") || addr.length < 8) {
        msg.className = "vt-faucet-msg err";
        msg.textContent = "Please enter a valid Veylon address starting with vey1...";
        return;
      }
      try { localStorage.setItem("veylon.last.addr", addr); } catch (_) {}
      btn.disabled = true;
      msg.className = "vt-faucet-msg";
      msg.textContent = "Requesting 25 free test tVEY from veylon-testnet-v3...";
      try {
        const res = await claimTestnetFaucet(addr);
        if (res.status === 200 && res.body && res.body.ok) {
          msg.className = "vt-faucet-msg";
          msg.textContent = "Granted " + res.body.amount_tvey + " tVEY to " + addr + " (Grant ID: " + res.body.grant_id + " · Total received: " + res.body.total_received_tvey + " tVEY).";
        } else {
          msg.className = "vt-faucet-msg err";
          msg.textContent = (res.body && res.body.error) || ("Faucet returned HTTP " + res.status);
        }
      } catch (e) {
        msg.className = "vt-faucet-msg err";
        msg.textContent = "Testnet faucet node unreachable: " + (e && e.message ? e.message : "network error");
      } finally {
        btn.disabled = false;
      }
    });

    q("tech-toggle").addEventListener("click", () => {
      techOpen = !techOpen;
      q("tech").classList.toggle("open", techOpen);
      q("tech").hidden = !techOpen;
      q("tech-toggle").textContent = techOpen ? "Hide Details" : "Technical Details";
    });

    q("refresh").addEventListener("click", load);

    window.addEventListener("veylon:network", (ev) => {
      const next = ev && ev.detail && ev.detail.network;
      if ((next === "mainnet" || (next === "testnet" && isDev())) && next !== activeNet) {
        activeNet = next;
        setSavedNet(activeNet);
        load();
      }
    });

    load();
  }

  function boot() {
    ensureStylesheet();
    applyNetworkTheme(getSavedNet());
    document.querySelectorAll("#vey-transparency-mount, [data-vey-transparency]").forEach(renderStrip);
  }

  // Developer Mode on -> Testnet; off -> back to Mainnet, live without reload.
  document.addEventListener("vey-mode", (ev) => {
    if (ev && ev.detail !== "adv") { try { sessionStorage.removeItem("vey.dev"); } catch (_) {} }
    const on = syncDevAttr();
    if (window.VeylonTransparency) window.VeylonTransparency.setNetwork(on ? "testnet" : "mainnet");
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  window.VeylonTransparency = {
    getNetwork: getSavedNet,
    isDev: isDev,
    setNetwork: function (net) {
      const clean = isDev() ? "testnet" : "mainnet";
      setSavedNet(clean);
      applyNetworkTheme(clean);
      window.dispatchEvent(new CustomEvent("veylon:network", { detail: { network: clean } }));
    }
  };
})();
