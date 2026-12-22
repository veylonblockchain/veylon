(function () {
  "use strict";

  const CHAINS = {
    BTC:  { name: "Bitcoin",             ticker: "BTC",  htlc: true,  primitive: "Script OP_SHA256 + OP_CHECKLOCKTIMEVERIFY", sample: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" },
    ETH:  { name: "Ethereum",            ticker: "ETH",  htlc: true,  primitive: "Immutable Admin-Free EVM SHA-256 HTLC",     sample: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e" },
    SOL:  { name: "Solana",              ticker: "SOL",  htlc: true,  primitive: "Immutable PDA SHA-256 HTLC Program",        sample: "9sL7mswz1kGVo7r5S6U4CubqhduBUWd5yZVCvq9v9nMZ" },
    POL:  { name: "Polygon",             ticker: "POL",  htlc: true,  primitive: "Immutable Admin-Free EVM SHA-256 HTLC",     sample: "0x1111111111111111111111111111111111111111" },
    AVAX: { name: "Avalanche C-Chain",   ticker: "AVAX", htlc: true,  primitive: "Immutable Admin-Free EVM SHA-256 HTLC",     sample: "0x2222222222222222222222222222222222222222" },
    BNB:  { name: "BNB Smart Chain",     ticker: "BNB",  htlc: true,  primitive: "Immutable Admin-Free EVM SHA-256 HTLC",     sample: "0x3333333333333333333333333333333333333333" },
    TRX:  { name: "TRON",                ticker: "TRX",  htlc: true,  primitive: "Immutable Admin-Free TVM SHA-256 HTLC",     sample: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb" },
    XRP:  { name: "XRP Ledger",          ticker: "XRP",  htlc: true,  primitive: "Native EscrowCreate (PREIMAGE-SHA-256)",    sample: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" },
    XLM:  { name: "Stellar",             ticker: "XLM",  htlc: true,  primitive: "Native ClaimableBalance / Hash(x) Tx",      sample: "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H" },
    ZEC:  { name: "Zcash",               ticker: "ZEC",  htlc: true,  primitive: "Transparent Script OP_SHA256 + OP_CLTV",    sample: "t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU" },
    NEAR: { name: "NEAR Protocol",       ticker: "NEAR", htlc: true,  primitive: "Immutable Rust Wasm SHA-256 HTLC Contract", sample: "alice.near" },
    LINK: { name: "Chainlink Feeds",     ticker: "LINK", htlc: false, primitive: "Read-Only Reference USD Price Feed (No Custody)", sample: "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419" }
  };

  const PAY_RAILS = {
    SOL:    { label: "SOL (Solana)", mode: "crypto", note: "Design preview only: no external wallet adapter and no settlement is running. How fees are split is not decided." },
    ETH:    { label: "ETH (Ethereum)", mode: "crypto", note: "Design preview only: no external wallet adapter and no settlement is running. How fees are split is not decided." },
    BTC:    { label: "BTC (Bitcoin)", mode: "crypto", note: "Design preview only: no external wallet adapter and no settlement is running. How fees are split is not decided." },
    XRP:    { label: "XRP (XRP Ledger)", mode: "crypto", note: "Design preview only: no external wallet adapter and no settlement is running. How fees are split is not decided." },
    USDC:   { label: "USDC (Multi-Chain)", mode: "crypto", note: "Design preview only: no external wallet adapter and no settlement is running. How fees are split is not decided." },
    VEY:    { label: "VEY (Native)", mode: "native", note: "Native VEY fee. How fees are split is an owner decision that is still open." },
    CARD:   { label: "Card / Apple Pay / Google Pay (via Licensed USDC On-Ramp)", mode: "onramp", note: "Not integrated: no card provider is connected and no card payment is possible." }
  };

  const $ = (id) => document.getElementById(id);

  function isHex(s) { return /^[0-9a-fA-F]+$/.test(s); }
  function isBase58Btc(s) { return /^[1-9A-HJ-NP-Za-km-z]+$/.test(s); }
  function isBase58Xrp(s) { return /^[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]+$/.test(s); }
  function isBase32Stellar(s) { return /^[A-Z2-7]+$/.test(s); }
  function isBech32(s) { return /^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(s); }

  function validateAddress(chainKey, raw) {
    const addr = (raw || "").trim();
    if (!addr) return false;
    switch (chainKey) {
      case "BTC":
        if (addr.startsWith("bc1")) {
          const rest = addr.slice(3);
          return rest.length >= 11 && rest.length <= 87 && isBech32(rest);
        }
        return (addr.startsWith("1") || addr.startsWith("3")) && addr.length >= 26 && addr.length <= 35 && isBase58Btc(addr);
      case "ETH":
      case "POL":
      case "AVAX":
      case "BNB":
      case "LINK":
        return addr.length === 42 && (addr.startsWith("0x") || addr.startsWith("0X")) && isHex(addr.slice(2));
      case "SOL":
        return addr.length >= 32 && addr.length <= 44 && isBase58Btc(addr);
      case "TRX":
        return addr.length === 34 && addr.startsWith("T") && isBase58Btc(addr);
      case "XRP":
        return addr.length >= 25 && addr.length <= 35 && addr.startsWith("r") && isBase58Xrp(addr);
      case "XLM":
        return addr.length === 56 && addr.startsWith("G") && isBase32Stellar(addr);
      case "ZEC":
        if (addr.startsWith("t1") || addr.startsWith("t3")) return addr.length === 35 && isBase58Btc(addr);
        if (addr.startsWith("zs1")) return addr.length === 78 && isBech32(addr.slice(3));
        if (addr.startsWith("u1")) return addr.length >= 40 && isBech32(addr.slice(2));
        return false;
      case "NEAR":
        if (addr.length === 64 && /^[0-9a-f]{64}$/.test(addr)) return true;
        return (addr.endsWith(".near") || addr.endsWith(".testnet")) && addr.length >= 7 && addr.length <= 64 && /^[a-z0-9_.-]+$/.test(addr) && !addr.startsWith(".") && !addr.includes("..");
      default:
        return false;
    }
  }

  function assessQuantumRisk(chainKey, raw, hasOutboundTx) {
    const addr = (raw || "").trim();
    const info = CHAINS[chainKey] || CHAINS.BTC;
    const valid = validateAddress(chainKey, addr);
    if (!valid) {
      return {
        valid: false,
        level: "invalid",
        badge: "Invalid Address",
        cls: "warn",
        detail: "Address format does not match " + info.name + " rules. Double-check prefix and length.",
        info
      };
    }
    const alwaysExposed =
      (chainKey === "BTC" && addr.startsWith("bc1p")) ||
      chainKey === "SOL" ||
      chainKey === "XLM" ||
      (chainKey === "NEAR" && addr.length === 64);

    if (alwaysExposed || hasOutboundTx) {
      return {
        valid: true,
        level: "exposed",
        badge: "PubKey Exposed On-Chain",
        cls: "bad",
        detail: "Classical elliptic-curve public key is directly visible on-chain (vulnerable to future Shor-algorithm attacks). Stamp an ML-DSA-65 OmniNotary Quantum Shield certificate and avoid reusing this address.",
        info
      };
    }
    return {
      valid: true,
      level: "hash-only",
      badge: "Unexposed (Hash-Only)",
      cls: "ok",
      detail: "Public key is currently shielded behind a cryptographic hash until its first outbound transaction. Stamp an ML-DSA-65 OmniNotary certificate ahead of Q-Day.",
      info
    };
  }

  async function sha256Hex(text) {
    const data = new TextEncoder().encode(text);
    if (window.crypto && window.crypto.subtle) {
      const digest = await window.crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    // Deterministic fallback hash if subtle is unavailable on non-HTTPS localhost
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < data.length; i++) {
      h1 = Math.imul(h1 ^ data[i], 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (data[i] + i), 0x85ebca6b) >>> 0;
    }
    return (h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0")).repeat(4);
  }

  function switchTab(tabKey) {
    document.querySelectorAll(".cc-tab").forEach((btn) => {
      const active = btn.dataset.ccTab === tabKey;
      btn.classList.toggle("on", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".cc-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== "cc-panel-" + tabKey);
    });
  }

  function initTabs() {
    document.querySelectorAll(".cc-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.ccTab));
    });
  }

  function initOmniLens() {
    const form = $("cc-lens-form");
    const chainEl = $("cc-lens-chain");
    const addrEl = $("cc-lens-addr");
    const spentEl = $("cc-lens-spent");
    const sampleBtn = $("cc-lens-sample");
    const resultBox = $("cc-lens-result");
    const shieldJump = $("cc-lens-to-shield");
    if (!form || !chainEl || !addrEl) return;

    function runCheck() {
      const chainKey = chainEl.value;
      const addr = addrEl.value.trim();
      const rep = assessQuantumRisk(chainKey, addr, !!(spentEl && spentEl.checked));
      resultBox.classList.remove("hidden");
      $("cc-lens-badge").textContent = rep.badge;
      $("cc-lens-badge").className = "pill " + rep.cls;
      $("cc-lens-chain-name").textContent = rep.info.name + " (" + rep.info.ticker + ")";
      $("cc-lens-htlc").textContent = rep.info.htlc ? "Native HTLC Ready" : "Oracle Feed Only";
      $("cc-lens-primitive").textContent = rep.info.primitive;
      $("cc-lens-advice").textContent = rep.detail;
      if (shieldJump) shieldJump.disabled = !rep.valid;
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      runCheck();
    });

    if (sampleBtn) {
      sampleBtn.addEventListener("click", () => {
        const info = CHAINS[chainEl.value] || CHAINS.BTC;
        addrEl.value = info.sample;
        runCheck();
      });
    }

    if (shieldJump) {
      shieldJump.addEventListener("click", () => {
        const sChain = $("cc-shield-chain");
        const sAddr = $("cc-shield-addr");
        if (sChain) sChain.value = chainEl.value;
        if (sAddr) sAddr.value = addrEl.value.trim();
        switchTab("notary");
      });
    }
  }

  function initOmniNotary() {
    const form = $("cc-notary-form");
    const payEl = $("cc-pay-rail");
    const payNote = $("cc-pay-note");
    const payBadge = $("cc-pay-badge");
    const outBox = $("cc-notary-out");
    if (!form || !payEl) return;

    function updatePayRail() {
      const rail = PAY_RAILS[payEl.value] || PAY_RAILS.USDC;
      if (payNote) payNote.textContent = rail.note;
      if (payBadge) {
        if (rail.mode === "onramp") {
          payBadge.textContent = "Licensed On-Ramp (connect free provider key to go live)";
          payBadge.className = "pill preview";
        } else if (rail.mode === "native") {
          payBadge.textContent = "Native VEY · fee split not decided";
          payBadge.className = "pill ok";
        } else {
          payBadge.textContent = "Design preview · fee split not decided";
          payBadge.className = "pill ok";
        }
      }
    }

    payEl.addEventListener("change", updatePayRail);
    updatePayRail();

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const chainKey = $("cc-shield-chain").value;
      const addr = $("cc-shield-addr").value.trim();
      if (!validateAddress(chainKey, addr)) {
        outBox.classList.remove("hidden");
        $("cc-notary-status").textContent = "Invalid " + (CHAINS[chainKey] ? CHAINS[chainKey].name : chainKey) + " address format.";
        $("cc-notary-challenge").textContent = "--";
        $("cc-notary-anchor").textContent = "--";
        return;
      }
      const ts = Math.floor(Date.now() / 1000);
      const nonce = Math.floor(Math.random() * 1e9);
      const challenge = [
        "Veylon OmniNotary Quantum Shield v1",
        "Chain: " + chainKey,
        "Address: " + addr,
        "PaymentRail: " + (PAY_RAILS[payEl.value] ? PAY_RAILS[payEl.value].label : payEl.value),
        "Nonce: " + nonce,
        "IssuedAt: " + ts
      ].join("\n");
      const h1 = await sha256Hex(challenge);
      const h2 = await sha256Hex("Veylon/OmniNotary/Anchor/v1|" + h1);
      const anchor80Hex = ("01000000" + h1 + h2 + h1.slice(0, 24)).slice(0, 160);

      outBox.classList.remove("hidden");
      $("cc-notary-status").textContent = "Local cryptographic preview ready (sign challenge with your wallet & counter-sign with ML-DSA-65 to anchor on-chain).";
      $("cc-notary-challenge").textContent = challenge;
      $("cc-notary-anchor").textContent = "0x" + anchor80Hex + " (80 bytes fixed L1 root)";
    });
  }

  function initHoloVault() {
    const form = $("cc-vault-form");
    const beatBtn = $("cc-vault-heartbeat");
    const outBox = $("cc-vault-out");
    if (!form) return;

    let ratchetEpoch = 1;
    let lastBeat = null;

    function renderVault(stateLabel) {
      outBox.classList.remove("hidden");
      const days = $("cc-vault-days").value;
      const heirs = $("cc-vault-heirs").value;
      const label = ($("cc-vault-label").value || "Primary Multi-Chain Recovery").trim();
      $("cc-vault-state").textContent = stateLabel;
      $("cc-vault-meta").textContent =
        label + " · Heartbeat every " + days + "d (+7d grace) · " + heirs +
        " ML-KEM-768 heir(s) · Ratchet Epoch #" + ratchetEpoch +
        " · AONT + 80B L1 Anchor (Local Preview)";
      if (lastBeat) {
        $("cc-vault-beat-time").textContent = "Last heartbeat: " + lastBeat.toLocaleTimeString();
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      ratchetEpoch = 1;
      lastBeat = new Date();
      renderVault("Sealed");
    });

    if (beatBtn) {
      beatBtn.addEventListener("click", () => {
        ratchetEpoch += 1;
        lastBeat = new Date();
        renderVault("Renewed");
      });
    }
  }

  function initOmniSwap() {
    const form = $("cc-swap-form");
    const chainEl = $("cc-swap-chain");
    const makerEl = $("cc-swap-maker-hrs");
    const takerEl = $("cc-swap-taker-hrs");
    const outBox = $("cc-swap-out");
    if (!form || !chainEl) return;

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const chainKey = chainEl.value;
      const info = CHAINS[chainKey] || CHAINS.BTC;
      const amount = parseFloat($("cc-swap-amount").value || "0");
      const makerH = parseInt(makerEl.value || "4", 10);
      const takerH = parseInt(takerEl.value || "2", 10);

      outBox.classList.remove("hidden");
      if (!info.htlc) {
        $("cc-swap-status").textContent = info.name + " is a read-only reference USD price feed and does not lock HTLC funds.";
        $("cc-swap-hashes").textContent = "--";
        return;
      }
      if (!(amount > 0)) {
        $("cc-swap-status").textContent = "Enter a positive swap amount.";
        $("cc-swap-hashes").textContent = "--";
        return;
      }
      if (makerH < takerH * 2) {
        $("cc-swap-status").textContent = "Timelock safety rejected: Maker lock (" + makerH + "h) must be >= 2x Taker lock (" + (takerH * 2) + "h).";
        $("cc-swap-hashes").textContent = "--";
        return;
      }

      const rand = new Uint8Array(16);
      if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(rand);
      const secretHex = Array.from(rand).map((b) => b.toString(16).padStart(2, "0")).join("");
      const shaLock = await sha256Hex(secretHex);
      const b3Preview = await sha256Hex("Veylon/OmniSwap/v1|" + chainKey + "|" + shaLock);

      $("cc-swap-status").textContent =
        "Dual-Hash HTLC preview ready for " + amount + " " + info.ticker +
        " <-> VEY (" + info.primitive + "). Maker " + makerH + "h / Taker " + takerH + "h.";
      $("cc-swap-hashes").textContent =
        "Foreign SHA-256 Lock:  0x" + shaLock + "\n" +
        "Veylon Binding Lock:   0x" + b3Preview + "\n" +
        "VeyOracle Live Quote:  No trades yet — awaiting first P2P / Pool settlement";
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initOmniLens();
    initOmniNotary();
    initHoloVault();
    initOmniSwap();
  });
})();

// ── Live Market Orderbook feed inside VeilOS Market window (v3.0.12) ──
(function () {
  "use strict";
  async function loadVeilosLiveMarket() {
    const box = document.getElementById("veilos-live-mkt-list");
    if (!box) return;
    const net = (window.VeylonTransparency && (window.VeylonTransparency.getNetwork || window.VeylonTransparency.getSavedNet)) ? (window.VeylonTransparency.getNetwork || window.VeylonTransparency.getSavedNet)() : "mainnet";
    const base = (window.VeylonMesh && window.VeylonMesh.getActiveBase && window.VeylonMesh.getActiveBase(net))
      || (net === "testnet" ? "https://veylon-gcp.fthelper.app/testnet" : "https://veylon-gcp.fthelper.app");
    try {
      const r = await fetch(base + "/api/market/orders", { cache: "no-store" });
      const d = await r.json();
      const orders = (d && d.orders) || [];
      if (!orders.length) {
        box.textContent = "0 open P2P orders on " + (d.network || net) + " yet. Open Full Market Hub to post or start an atomic swap across 12 chains.";
        return;
      }
      box.innerHTML = orders.slice(0, 6).map((o) =>
        '<div style="padding:6px 0;border-bottom:1px solid rgba(255,255,255,.08)">' +
        '<strong>' + String(o.side).toUpperCase() + ' ' + Number(o.quantity) + ' ' + String(o.asset).replace(/</g, "&lt;") + '</strong>' +
        ' @ $' + Number(o.price_usd).toFixed(4) + ' via ' + String(o.payment_currency) + ' (' + String(o.chain) + ')' +
        '</div>'
      ).join("");
    } catch (e) {
      box.textContent = "Live orderbook offline (" + (e && e.message ? e.message : "reconnecting") + ").";
    }
  }
  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("veilos-live-mkt-refresh")?.addEventListener("click", loadVeilosLiveMarket);
    window.addEventListener("veylon:network-change", loadVeilosLiveMarket);
    loadVeilosLiveMarket();
  });
})();
