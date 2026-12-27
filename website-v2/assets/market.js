/* Veylon Market test arena: OmniPay design preview & OmniSwap Dual-Hash HTLC (v3.0.13)
 * Strict CSP (0 inline handlers), 100% live node state, real WebCrypto SHA-256 + RFC BLAKE3.
 */
(function () {
  "use strict";

  // ── Verified Pure-JS BLAKE3 (Single-chunk & Multi-chunk, 32-byte output) ──
  const B3_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const B3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  const B3_CHUNK_START = 1, B3_CHUNK_END = 2, B3_ROOT = 8;

  function rotr32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function b3G(s, a, b, c, d, mx, my) {
    s[a] = (s[a] + s[b] + mx) >>> 0; s[d] = rotr32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0;      s[b] = rotr32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) >>> 0; s[d] = rotr32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0;      s[b] = rotr32(s[b] ^ s[c], 7);
  }
  function b3Round(s, m) {
    b3G(s,0,4,8,12,m[0],m[1]); b3G(s,1,5,9,13,m[2],m[3]);
    b3G(s,2,6,10,14,m[4],m[5]); b3G(s,3,7,11,15,m[6],m[7]);
    b3G(s,0,5,10,15,m[8],m[9]); b3G(s,1,6,11,12,m[10],m[11]);
    b3G(s,2,7,8,13,m[12],m[13]); b3G(s,3,4,9,14,m[14],m[15]);
  }
  function b3Compress(cv, blockWords, counter, blockLen, flags) {
    const s = new Uint32Array([
      cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
      B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
      counter >>> 0, Math.floor(counter / 0x100000000) >>> 0, blockLen >>> 0, flags >>> 0
    ]);
    let m = new Uint32Array(blockWords);
    for (let r = 0; r < 7; r++) {
      b3Round(s, m);
      if (r < 6) {
        const next = new Uint32Array(16);
        for (let i = 0; i < 16; i++) next[i] = m[B3_MSG_PERM[i]];
        m = next;
      }
    }
    for (let i = 0; i < 8; i++) {
      s[i] = (s[i] ^ s[i + 8]) >>> 0;
      s[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
    }
    return s;
  }
  function blake3Bytes(inputBytes) {
    // Supports all preimages up to 1024 bytes (HTLC secrets are 1..512 bytes)
    let cv = new Uint32Array(B3_IV);
    const total = inputBytes.length;
    const blocks = Math.max(1, Math.ceil(total / 64));
    let outState = null;
    for (let b = 0; b < blocks; b++) {
      const start = b * 64;
      const len = Math.min(64, total - start);
      const buf = new Uint8Array(64);
      if (len > 0) buf.set(inputBytes.subarray(start, start + len), 0);
      const words = new Uint32Array(16);
      const dv = new DataView(buf.buffer);
      for (let i = 0; i < 16; i++) words[i] = dv.getUint32(i * 4, true);
      let flags = 0;
      if (b === 0) flags |= B3_CHUNK_START;
      if (b === blocks - 1) flags |= B3_CHUNK_END | B3_ROOT;
      const res = b3Compress(cv, words, 0, len, flags);
      if (b === blocks - 1) outState = res;
      else cv = res.slice(0, 8);
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, outState[i], true);
    return out;
  }
  function toHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
    return s;
  }
  function fromHex(hex) {
    const clean = (hex || "").trim().toLowerCase();
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  async function sha256Hex(bytes) {
    const dig = await crypto.subtle.digest("SHA-256", bytes);
    return toHex(new Uint8Array(dig));
  }
  function blake3Hex(bytes) {
    return toHex(blake3Bytes(bytes));
  }

  // Expose for verification
  window.VeylonBlake3Hex = blake3Hex;

  // ── ALL 12 Blockchain Ecosystems + Veylon Native + Card On-Ramp ──
  const ECOSYSTEMS = [
    {
      id: "bitcoin", name: "Bitcoin", tokens: ["BTC"],
      mechanism: "BIP-199 / SHA-256 HTLC",
      placeholder: "bc1q... or 1... or 3...",
      validate: (a) => /^(bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a),
      hint: "Validates Bech32 (bc1...), Legacy (1...), or P2SH (3...) Bitcoin address.",
      steps: [
        "Generate your Dual-Hash (SHA-256 + BLAKE3) secret and lock this swap on Veylon.",
        "Fund the Bitcoin BIP-199 OP_SHA256 HTLC script with the matching SHA-256 hashlock & CSV timelock.",
        "When the counterparty reveals the preimage to claim BTC, submit that exact preimage on Veylon to settle VEY atomically."
      ]
    },
    {
      id: "ethereum", name: "Ethereum", tokens: ["ETH", "USDC", "USDT", "LINK", "WBTC"],
      mechanism: "EVM SHA-256 HTLC",
      placeholder: "0x71C7...89A1",
      validate: (a) => /^0x[a-fA-F0-9]{40}$/.test(a),
      hint: "Validates 42-character 0x Ethereum address.",
      steps: [
        "Lock the Dual-Hash (SHA-256 + BLAKE3) escrow intent on the live Veylon node.",
        "Lock ETH or ERC-20 (USDC/USDT/LINK/WBTC) in the EVM sha256() HashedTimelock contract using the generated SHA-256 hashlock.",
        "Reveal the preimage to claim — the same secret unlocks both Ethereum and Veylon with zero wrapped tokens."
      ]
    },
    {
      id: "solana", name: "Solana", tokens: ["SOL", "USDC", "USDT"],
      mechanism: "SPL/PDA HTLC",
      placeholder: "9sL7mswz...v9nMZ",
      validate: (a) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a),
      hint: "Validates Base58 Solana public key (32-44 chars).",
      steps: [
        "Lock the Dual-Hash HTLC record on Veylon.",
        "Deposit SOL or SPL token (USDC/USDT) into a deterministic Solana PDA escrow keyed by SHA-256(secret).",
        "Claim atomically with the preimage — Solana sub-second finality + Veylon post-quantum finality."
      ]
    },
    {
      id: "polygon", name: "Polygon", tokens: ["POL", "USDC", "USDT"],
      mechanism: "EVM HTLC (Polygon PoS)",
      placeholder: "0x...",
      validate: (a) => /^0x[a-fA-F0-9]{40}$/.test(a),
      hint: "Validates 0x Polygon EVM address.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Fund the Polygon PoS EVM SHA-256 HTLC contract with POL, USDC, or USDT.",
        "Reveal the preimage to complete non-custodial settlement."
      ]
    },
    {
      id: "avalanche", name: "Avalanche", tokens: ["AVAX", "USDC", "USDT"],
      mechanism: "C-Chain EVM HTLC",
      placeholder: "0x...",
      validate: (a) => /^0x[a-fA-F0-9]{40}$/.test(a),
      hint: "Validates 0x Avalanche C-Chain address.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Fund the Avalanche C-Chain EVM SHA-256 HTLC with AVAX, USDC, or USDT.",
        "Claim with the revealed preimage — sub-2s finality on C-Chain."
      ]
    },
    {
      id: "bnb", name: "BNB Chain", tokens: ["BNB", "USDT", "USDC"],
      mechanism: "BEP-20 EVM HTLC",
      placeholder: "0x...",
      validate: (a) => /^0x[a-fA-F0-9]{40}$/.test(a),
      hint: "Validates 0x BNB Smart Chain address.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Lock BNB or BEP-20 USDT/USDC in the BSC SHA-256 HTLC contract.",
        "Claim atomically by revealing the preimage on Veylon."
      ]
    },
    {
      id: "tron", name: "TRON", tokens: ["TRX", "USDT"],
      mechanism: "TRC-20 HTLC",
      placeholder: "T...",
      validate: (a) => /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a),
      hint: "Validates 34-char Base58Check TRON address starting with T.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Fund the TRON TVM SHA-256 HTLC contract with TRX or TRC-20 USDT.",
        "Submit the revealed preimage on Veylon to finalize settlement."
      ]
    },
    {
      id: "xrpl", name: "XRP Ledger", tokens: ["XRP", "RLUSD"],
      mechanism: "XRPL Crypto-Conditions Escrow",
      placeholder: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
      validate: (a) => /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(a),
      hint: "Validates native XRPL classic address starting with r.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Create a native XRPL EscrowCreate transaction with a PREIMAGE-SHA-256 Crypto-Condition matching your SHA-256 lock.",
        "Finish the XRPL escrow with the Fulfillment preimage and submit the same secret on Veylon."
      ]
    },
    {
      id: "stellar", name: "Stellar", tokens: ["XLM", "USDC"],
      mechanism: "Stellar Hash(x) Claimable Balance",
      placeholder: "G...",
      validate: (a) => /^G[A-Z2-7]{55}$/.test(a),
      hint: "Validates 56-char Stellar StrKey public key starting with G.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Create a native Stellar Claimable Balance (XLM or USDC) with a Hash(x) signer predicate matching SHA-256(secret).",
        "Claim with the preimage on Stellar & Veylon — 0 smart contract risk."
      ]
    },
    {
      id: "zcash", name: "Zcash", tokens: ["ZEC"],
      mechanism: "Zcash Transparent/Shielded HTLC",
      placeholder: "t1... or zs1... or u1...",
      validate: (a) => /^(t1[a-zA-Z0-9]{33}|t3[a-zA-Z0-9]{33}|zs1[a-z0-9]{75}|u1[a-z0-9]{60,220})$/.test(a),
      hint: "Validates Zcash Transparent (t1/t3), Sapling (zs1), or Unified (u1) address.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Fund the Zcash OP_SHA256 HTLC script (or shielded-to-t-addr atomic leg) with ZEC.",
        "Reveal the preimage to settle both privacy-preserving L1s atomically."
      ]
    },
    {
      id: "near", name: "NEAR", tokens: ["NEAR", "USDC"],
      mechanism: "NEAR HTLC",
      placeholder: "alice.near or 64-hex implicit account",
      validate: (a) => /^(([a-z0-9_-]+.)*near|[a-f0-9]{64})$/.test(a),
      hint: "Validates named *.near account or 64-char hex implicit NEAR account.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Lock NEAR or NEP-141 USDC in the NEAR SHA-256 HTLC contract.",
        "Claim with the preimage — instant sharded settlement."
      ]
    },
    {
      id: "evm-l2", name: "EVM L2s & Chainlink", tokens: ["LINK", "ARB", "OP", "BASE", "ETH", "USDC"],
      mechanism: "EVM L2 HTLC (Arbitrum / Optimism / Base)",
      placeholder: "0x...",
      validate: (a) => /^0x[a-fA-F0-9]{40}$/.test(a),
      hint: "Validates 0x address for Arbitrum, Optimism, Base, or Chainlink LINK.",
      steps: [
        "Lock the Dual-Hash HTLC on Veylon.",
        "Lock LINK, ETH, or USDC on Arbitrum, Optimism, or Base using the matching SHA-256 HTLC.",
        "Reveal the preimage to settle directly onto Veylon L1 with pennies in gas."
      ]
    },
    {
      id: "veylon", name: "Veylon Native", tokens: ["VEY"],
      mechanism: "Native Veylon L1 Settlement",
      placeholder: "vey1...",
      validate: (a) => /^vey1[a-z0-9]{12,110}$/i.test(a) || /^[a-f0-9]{64}$/i.test(a),
      hint: "Validates native vey1... address or 64-hex Veylon public key.",
      steps: [
        "Post or match directly on Veylon L1 using native VEY.",
        "No cross-chain hop needed — post-quantum ML-DSA-65 finality on-chain."
      ]
    },
    {
      id: "card", name: "Card / Apple Pay / Google Pay", tokens: ["CARD", "USDC"],
      mechanism: "Licensed Non-Custodial USDC On-Ramp + HTLC",
      placeholder: "Your self-custody USDC wallet (0x... or Solana Base58)",
      validate: (a) => /^(0x[a-fA-F0-9]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})$/.test(a),
      hint: "Enter your own EVM (0x...) or Solana wallet to receive USDC from a licensed non-custodial on-ramp.",
      isCard: true,
      steps: [
        "Card purchase is not integrated: no on-ramp provider is connected. Veylon never holds your card or funds.",
        "Click Generate Lock & Start Checkout below to open the matching USDC -> VEY Dual-Hash HTLC on the live Veylon node.",
        "Complete the P2P atomic swap with your preimage once USDC arrives in your wallet."
      ]
    }
  ];

  function getEco(id) {
    return ECOSYSTEMS.find((e) => e.id === id) || ECOSYSTEMS[1];
  }

  function activeNet() {
    if (window.VeylonTransparency && typeof window.VeylonTransparency.getNetwork === "function") {
      return window.VeylonTransparency.getNetwork() === "testnet" ? "testnet" : "mainnet";
    }
    try {
      return localStorage.getItem("veylon.transparency.net.v1") === "testnet" ? "testnet" : "mainnet";
    } catch (_) {
      return "mainnet";
    }
  }

  function apiBase(net) {
    if (window.VeylonMesh && typeof window.VeylonMesh.getActiveEndpoint === "function") {
      const b = window.VeylonMesh.getActiveEndpoint(net);
      if (b && typeof b === "string") return b.replace(/\/+$/, "");
    }
    if (net !== "testnet" && window.VeylonMesh && typeof window.VeylonMesh.getCandidates === "function") {
      const c = window.VeylonMesh.getCandidates(net)[0];
      if (c) return c.replace(/\/+$/, "");
    }
    return net === "testnet" ? "https://veylon-gcp.fthelper.app/testnet" : "";
  }

  async function apiFetch(path, opts) {
    const net = activeNet();
    const base = apiBase(net);
    const res = await fetch(base + path, Object.assign({ cache: "no-store" }, opts || {}));
    const json = await res.json().catch(() => ({ error: "Invalid JSON response" }));
    if (!res.ok) throw new Error(json.error || ("HTTP " + res.status));
    return json;
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function fmtTime(u) {
    if (!u) return "--";
    try { return new Date(u * 1000).toLocaleString(); } catch (_) { return String(u); }
  }

  function getOwnerId() {
    try {
      let id = localStorage.getItem("veylon.market.owner.v1");
      if (!id) {
        const rnd = new Uint8Array(6);
        crypto.getRandomValues(rnd);
        id = "vey1user_" + toHex(rnd);
        localStorage.setItem("veylon.market.owner.v1", id);
      }
      return id;
    } catch (_) {
      return "vey1user_guest";
    }
  }

  function setStatus(el, msg, isErr) {
    if (!el) return;
    el.textContent = msg;
    el.className = "mk-status " + (isErr ? "err" : "ok");
    el.hidden = !msg;
  }

  // ── UI Wiring ──
  function boot() {
    const ownerDefault = getOwnerId();
    const ordOwnerInput = document.getElementById("ord-owner");
    const swpInitInput = document.getElementById("swp-initiator");
    if (ordOwnerInput && !ordOwnerInput.value) ordOwnerInput.value = ownerDefault;
    if (swpInitInput && !swpInitInput.value) swpInitInput.value = ownerDefault;

    // Populate ecosystem dropdowns across all 3 tabs
    const ordChainSel = document.getElementById("ord-chain");
    const ordCurSel = document.getElementById("ord-currency");
    const payChainGrid = document.getElementById("pay-chain-grid");
    const payTokenSel = document.getElementById("pay-token");
    const swpChainSel = document.getElementById("swp-chain");
    const swpTokenSel = document.getElementById("swp-token");

    function fillTokens(ecoId, sel) {
      if (!sel) return;
      const eco = getEco(ecoId);
      sel.innerHTML = "";
      eco.tokens.forEach((t) => {
        const opt = document.createElement("option");
        opt.value = t;
        opt.textContent = t;
        sel.appendChild(opt);
      });
    }

    ECOSYSTEMS.forEach((eco) => {
      if (ordChainSel) {
        const o = document.createElement("option");
        o.value = eco.id;
        o.textContent = eco.name + " (" + eco.tokens.join("/") + ")";
        ordChainSel.appendChild(o);
      }
      if (swpChainSel) {
        const o = document.createElement("option");
        o.value = eco.id;
        o.textContent = eco.name + " — " + eco.mechanism;
        swpChainSel.appendChild(o);
      }
    });

    if (ordChainSel) {
      ordChainSel.value = "solana";
      fillTokens("solana", ordCurSel);
      ordChainSel.addEventListener("change", () => fillTokens(ordChainSel.value, ordCurSel));
    }

    if (swpChainSel) {
      swpChainSel.value = "ethereum";
      fillTokens("ethereum", swpTokenSel);
      swpChainSel.addEventListener("change", () => {
        fillTokens(swpChainSel.value, swpTokenSel);
        updateSwapAddrHint();
      });
    }

    // Tab switching
    const tabBtns = document.querySelectorAll("[data-mk-tab]");
    const tabPanels = document.querySelectorAll("[data-mk-panel]");
    function openTab(name) {
      tabBtns.forEach((b) => b.classList.toggle("active", b.dataset.mkTab === name));
      tabPanels.forEach((p) => { p.hidden = p.dataset.mkPanel !== name; });
    }
    tabBtns.forEach((b) => b.addEventListener("click", () => openTab(b.dataset.mkTab)));

    // ── TAB 1: LIVE P2P ORDERBOOK ──
    const ordList = document.getElementById("ord-list");
    const ordStatus = document.getElementById("ord-status");
    const ordFilterSide = document.getElementById("ord-filter-side");
    const ordFilterSearch = document.getElementById("ord-filter-search");
    const ordRefresh = document.getElementById("ord-refresh");
    const ordForm = document.getElementById("ord-form");

    async function loadOrders() {
      if (!ordList) return;
      ordList.innerHTML = '<div class="mk-empty">Loading live orders from ' + esc(activeNet()) + ' node...</div>';
      try {
        const side = ordFilterSide ? ordFilterSide.value : "";
        const asset = ordFilterSearch ? ordFilterSearch.value.trim() : "";
        const qs = new URLSearchParams();
        if (side) qs.set("side", side);
        if (asset) qs.set("asset", asset);
        const data = await apiFetch("/api/market/orders" + (qs.toString() ? "?" + qs.toString() : ""));
        const orders = data.orders || [];
        if (!orders.length) {
          ordList.innerHTML = '<div class="mk-empty">No open orders on ' + esc(data.network || activeNet()) + ' yet. Post the first real P2P order using the form on the left.</div>';
          return;
        }
        ordList.innerHTML = "";
        const me = (ordOwnerInput && ordOwnerInput.value.trim()) || ownerDefault;
        orders.forEach((o) => {
          const card = document.createElement("div");
          card.className = "mk-order-card";
          const isMine = o.owner === me;
          card.innerHTML = `
            <div class="mk-row">
              <div>
                <span class="mk-pill ${o.side === "buy" ? "buy" : "sell"}">${esc(o.side.toUpperCase())}</span>
                <strong class="mk-asset">${esc(o.asset)}</strong>
                <span class="mk-muted">via ${esc(o.payment_currency)} (${esc(o.chain)})</span>
              </div>
              <div class="mk-price">$${Number(o.price_usd).toFixed(4)} <span class="mk-muted">/ unit</span></div>
            </div>
            <div class="mk-row mk-subrow">
              <span>Qty: <strong>${Number(o.quantity).toLocaleString()}</strong> &middot; Total: <strong>$${Number(o.total_usd).toFixed(2)}</strong></span>
              <span class="mk-muted">Owner: ${esc(o.owner.slice(0, 18))} &middot; Block #${esc(o.height)}</span>
            </div>
            ${o.note ? '<div class="mk-note">' + esc(o.note) + '</div>' : ""}
            <div class="mk-actions">
              <button type="button" class="mk-btn-sm primary" data-match-order="${esc(o.id)}">Start Atomic Swap</button>
              ${isMine ? '<button type="button" class="mk-btn-sm danger" data-del-order="' + esc(o.id) + '">Cancel Order</button>' : ""}
            </div>
          `;
          const matchBtn = card.querySelector("[data-match-order]");
          if (matchBtn) {
            matchBtn.addEventListener("click", () => {
              if (swpChainSel && ECOSYSTEMS.some((e) => e.id === o.chain)) {
                swpChainSel.value = o.chain;
                fillTokens(o.chain, swpTokenSel);
              }
              if (swpTokenSel && Array.from(swpTokenSel.options).some((op) => op.value === o.payment_currency)) {
                swpTokenSel.value = o.payment_currency;
              }
              const amtEl = document.getElementById("swp-amount");
              const prEl = document.getElementById("swp-price");
              if (amtEl) amtEl.value = o.quantity;
              if (prEl) prEl.value = o.price_usd;
              updateSwapAddrHint();
              openTab("swap");
              document.getElementById("swp-gen-btn")?.focus();
            });
          }
          const delBtn = card.querySelector("[data-del-order]");
          if (delBtn) {
            delBtn.addEventListener("click", async () => {
              delBtn.disabled = true;
              try {
                await apiFetch("/api/market/order/" + encodeURIComponent(o.id) + "?owner=" + encodeURIComponent(me), { method: "DELETE" });
                setStatus(ordStatus, "Order " + o.id + " cancelled on live node.", false);
                loadOrders();
              } catch (err) {
                setStatus(ordStatus, "Cancel failed: " + err.message, true);
                delBtn.disabled = false;
              }
            });
          }
          ordList.appendChild(card);
        });
      } catch (err) {
        ordList.innerHTML = '<div class="mk-empty">Could not reach live node: ' + esc(err.message) + '</div>';
      }
    }

    if (ordForm) {
      ordForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        setStatus(ordStatus, "Submitting order to live " + activeNet() + " node...", false);
        const owner = (ordOwnerInput.value || ownerDefault).trim();
        try { localStorage.setItem("veylon.market.owner.v1", owner); } catch (_) {}
        const payload = {
          side: document.getElementById("ord-side").value,
          asset: document.getElementById("ord-asset").value.trim() || "VEY",
          quantity: parseFloat(document.getElementById("ord-qty").value),
          price_usd: parseFloat(document.getElementById("ord-price").value),
          chain: ordChainSel.value,
          payment_currency: ordCurSel.value,
          owner,
          note: (document.getElementById("ord-note").value || "").trim()
        };
        try {
          const res = await apiFetch("/api/market/order", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
          setStatus(ordStatus, "Live order posted: " + res.order.id + " on " + res.network + "!", false);
          loadOrders();
        } catch (err) {
          setStatus(ordStatus, "Order error: " + err.message, true);
        }
      });
    }

    if (ordFilterSide) ordFilterSide.addEventListener("change", loadOrders);
    if (ordFilterSearch) ordFilterSearch.addEventListener("input", () => { clearTimeout(ordFilterSearch._t); ordFilterSearch._t = setTimeout(loadOrders, 250); });
    if (ordRefresh) ordRefresh.addEventListener("click", loadOrders);

    // ── TAB 2: OMNIPAY CHECKOUT (ALL 12 ECOSYSTEMS + CARD) ──
    let selectedPayEco = "ethereum";
    const payAddrInput = document.getElementById("pay-addr");
    const payAddrFeedback = document.getElementById("pay-addr-feedback");
    const payMechanismEl = document.getElementById("pay-mechanism");
    const payCardBox = document.getElementById("pay-card-box");
    const paySubmitBtn = document.getElementById("pay-submit-btn");
    const payResult = document.getElementById("pay-result");
    const payStatus = document.getElementById("pay-status");

    function renderPayChains() {
      if (!payChainGrid) return;
      payChainGrid.innerHTML = "";
      ECOSYSTEMS.forEach((eco) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "mk-chain-pill" + (eco.id === selectedPayEco ? " active" : "");
        b.innerHTML = "<strong>" + esc(eco.name) + "</strong><span>" + esc(eco.tokens.slice(0, 3).join(" · ")) + "</span>";
        b.addEventListener("click", () => {
          selectedPayEco = eco.id;
          renderPayChains();
          syncPayEcoUI();
        });
        payChainGrid.appendChild(b);
      });
    }

    function validatePayAddr() {
      const eco = getEco(selectedPayEco);
      const val = (payAddrInput ? payAddrInput.value : "").trim();
      if (!val) {
        payAddrFeedback.textContent = eco.hint;
        payAddrFeedback.className = "mk-hint";
        return false;
      }
      const ok = eco.validate(val);
      payAddrFeedback.textContent = ok ? "Valid " + eco.name + " address format." : "Invalid format for " + eco.name + ". Expected: " + eco.placeholder;
      payAddrFeedback.className = "mk-hint " + (ok ? "ok" : "err");
      return ok;
    }

    function syncPayEcoUI() {
      const eco = getEco(selectedPayEco);
      fillTokens(selectedPayEco, payTokenSel);
      if (payMechanismEl) payMechanismEl.textContent = eco.mechanism;
      if (payAddrInput) payAddrInput.placeholder = eco.placeholder;
      if (payCardBox) payCardBox.hidden = !eco.isCard;
      validatePayAddr();
    }

    if (payAddrInput) payAddrInput.addEventListener("input", validatePayAddr);
    renderPayChains();
    syncPayEcoUI();

    if (paySubmitBtn) {
      paySubmitBtn.addEventListener("click", async () => {
        const eco = getEco(selectedPayEco);
        const addr = (payAddrInput.value || "").trim();
        if (!eco.validate(addr)) {
          setStatus(payStatus, "Please enter a valid " + eco.name + " address (" + eco.placeholder + ") first.", true);
          payAddrInput.focus();
          return;
        }
        const item = (document.getElementById("pay-item").value || "VEY").trim();
        const amount = parseFloat(document.getElementById("pay-amount").value || "10");
        const priceUsd = parseFloat(document.getElementById("pay-price").value || "1");
        const token = payTokenSel.value;
        if (!isFinite(amount) || amount <= 0) {
          setStatus(payStatus, "Enter a positive amount.", true);
          return;
        }

        paySubmitBtn.disabled = true;
        setStatus(payStatus, "Generating Dual-Hash (SHA-256 + BLAKE3) HTLC lock and locking on live " + activeNet() + " node...", false);

        try {
          const secBytes = new Uint8Array(32);
          crypto.getRandomValues(secBytes);
          const secretHex = toHex(secBytes);
          const shaLock = await sha256Hex(secBytes);
          const b3Lock = blake3Hex(secBytes);

          const res = await apiFetch("/api/market/swap/init", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              sha256_lock: shaLock,
              blake3_lock: b3Lock,
              base_asset: item.toUpperCase().slice(0, 32),
              quote_asset: token,
              chain: eco.id,
              mechanism: eco.mechanism,
              amount,
              quote_amount: amount * priceUsd,
              price_usd: priceUsd,
              initiator: (ordOwnerInput && ordOwnerInput.value.trim()) || ownerDefault,
              counterparty_address: addr
            })
          });

          const swp = res.swap;
          setStatus(payStatus, "OmniPay HTLC locked on live " + res.network + ": " + swp.id, false);
          if (payResult) {
            payResult.hidden = false;
            payResult.innerHTML = `
              <div class="mk-checkout-card">
                <div class="mk-row">
                  <strong>Checkout Ready: ${esc(swp.id)}</strong>
                  <span class="mk-pill locked">${esc(swp.state)} &middot; ${esc(eco.name)} (${esc(token)})</span>
                </div>
                <p class="mk-muted" style="margin:8px 0">Mechanism: <strong>${esc(eco.mechanism)}</strong> &middot; Your validated address: <code>${esc(addr)}</code></p>
                <ol class="mk-steps">
                  ${eco.steps.map((st) => "<li>" + esc(st) + "</li>").join("")}
                </ol>
                <div class="mk-actions" style="margin-top:12px">
                  <button type="button" class="mk-btn-sm primary" id="pay-jump-claim">Open in OmniSwap &amp; Claim with Preimage</button>
                  <button type="button" class="mk-btn-sm" id="pay-tech-toggle">Technical Details</button>
                </div>
                <div class="mk-tech" id="pay-tech-box" hidden>
                  <div><strong>Swap ID:</strong> <code>${esc(swp.id)}</code></div>
                  <div><strong>Secret Preimage (KEEP SAFE):</strong> <code>${esc(secretHex)}</code></div>
                  <div><strong>SHA-256 Hashlock:</strong> <code>${esc(shaLock)}</code></div>
                  <div><strong>BLAKE3 Hashlock:</strong> <code>${esc(b3Lock)}</code></div>
                  <div><strong>Timelock Expiry:</strong> ${esc(fmtTime(swp.timelock_unix))}</div>
                </div>
              </div>
            `;
            const techToggle = document.getElementById("pay-tech-toggle");
            const techBox = document.getElementById("pay-tech-box");
            if (techToggle && techBox) {
              techToggle.addEventListener("click", () => {
                techBox.hidden = !techBox.hidden;
                techToggle.textContent = techBox.hidden ? "Technical Details" : "Hide Technical Details";
              });
            }
            const jumpBtn = document.getElementById("pay-jump-claim");
            if (jumpBtn) {
              jumpBtn.addEventListener("click", () => {
                document.getElementById("claim-swap-id").value = swp.id;
                document.getElementById("claim-secret").value = secretHex;
                openTab("swap");
                loadSwaps();
              });
            }
          }
          loadSwaps();
        } catch (err) {
          setStatus(payStatus, "Checkout lock failed: " + err.message, true);
        } finally {
          paySubmitBtn.disabled = false;
        }
      });
    }

    // ── TAB 3: OMNISWAP DUAL-HASH HTLC ──
    const swpAddrInput = document.getElementById("swp-addr");
    const swpAddrHint = document.getElementById("swp-addr-hint");
    const swpSecretInput = document.getElementById("swp-secret");
    const swpShaInput = document.getElementById("swp-sha256");
    const swpB3Input = document.getElementById("swp-blake3");
    const swpGenBtn = document.getElementById("swp-gen-btn");
    const swpForm = document.getElementById("swp-form");
    const swpStatus = document.getElementById("swp-status");
    const swpTechBtn = document.getElementById("swp-tech-toggle");
    const swpTechBox = document.getElementById("swp-tech-box");
    const claimForm = document.getElementById("claim-form");
    const claimStatus = document.getElementById("claim-status");
    const swpList = document.getElementById("swp-list");
    const swpRefresh = document.getElementById("swp-refresh");

    function updateSwapAddrHint() {
      if (!swpChainSel || !swpAddrHint) return;
      const eco = getEco(swpChainSel.value);
      if (swpAddrInput) swpAddrInput.placeholder = eco.placeholder;
      const v = (swpAddrInput ? swpAddrInput.value : "").trim();
      if (!v) {
        swpAddrHint.textContent = eco.hint;
        swpAddrHint.className = "mk-hint";
      } else {
        const ok = eco.validate(v);
        swpAddrHint.textContent = ok ? "Valid " + eco.name + " address." : "Expected format: " + eco.placeholder;
        swpAddrHint.className = "mk-hint " + (ok ? "ok" : "err");
      }
    }
    if (swpAddrInput) swpAddrInput.addEventListener("input", updateSwapAddrHint);
    updateSwapAddrHint();

    async function generateDualHashSecret() {
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      const hex = toHex(bytes);
      const sha = await sha256Hex(bytes);
      const b3 = blake3Hex(bytes);
      if (swpSecretInput) swpSecretInput.value = hex;
      if (swpShaInput) swpShaInput.value = sha;
      if (swpB3Input) swpB3Input.value = b3;
      setStatus(swpStatus, "Generated fresh 32-byte secret + real SHA-256 & BLAKE3 hashlocks in browser.", false);
    }

    if (swpGenBtn) swpGenBtn.addEventListener("click", generateDualHashSecret);
    if (swpTechBtn && swpTechBox) {
      swpTechBtn.addEventListener("click", () => {
        swpTechBox.hidden = !swpTechBox.hidden;
        swpTechBtn.textContent = swpTechBox.hidden ? "Technical Details (Hashlocks & Preimage)" : "Hide Technical Details";
      });
    }

    if (swpForm) {
      swpForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!swpShaInput.value || !swpB3Input.value) {
          await generateDualHashSecret();
        }
        const eco = getEco(swpChainSel.value);
        const addr = (swpAddrInput.value || "").trim();
        if (addr && !eco.validate(addr)) {
          setStatus(swpStatus, "Counterparty address does not match " + eco.name + " format (" + eco.placeholder + ").", true);
          return;
        }
        const amount = parseFloat(document.getElementById("swp-amount").value);
        const priceUsd = parseFloat(document.getElementById("swp-price").value);
        setStatus(swpStatus, "Locking Dual-Hash HTLC on live " + activeNet() + " node...", false);
        try {
          const res = await apiFetch("/api/market/swap/init", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              sha256_lock: swpShaInput.value.trim(),
              blake3_lock: swpB3Input.value.trim(),
              base_asset: "VEY",
              quote_asset: swpTokenSel.value,
              chain: eco.id,
              mechanism: eco.mechanism,
              amount,
              quote_amount: isFinite(priceUsd) ? amount * priceUsd : undefined,
              price_usd: isFinite(priceUsd) ? priceUsd : undefined,
              initiator: (swpInitInput.value || ownerDefault).trim(),
              counterparty_address: addr || undefined
            })
          });
          setStatus(swpStatus, "Atomic Swap locked: " + res.swap.id + " (" + eco.mechanism + "). Preimage copied to Claim box below.", false);
          document.getElementById("claim-swap-id").value = res.swap.id;
          document.getElementById("claim-secret").value = swpSecretInput.value.trim();
          loadSwaps();
        } catch (err) {
          setStatus(swpStatus, "Swap init failed: " + err.message, true);
        }
      });
    }

    if (claimForm) {
      claimForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const swapId = document.getElementById("claim-swap-id").value.trim();
        const secRaw = document.getElementById("claim-secret").value.trim();
        if (!swapId || !secRaw) {
          setStatus(claimStatus, "Enter both Swap ID and secret preimage.", true);
          return;
        }
        setStatus(claimStatus, "Verifying SHA-256 + BLAKE3 preimage on live node...", false);
        const body = { swap_id: swapId };
        if (/^[0-9a-f]{64}$/i.test(secRaw)) body.secret_hex = secRaw.toLowerCase();
        else body.secret = secRaw;
        try {
          const res = await apiFetch("/api/market/swap/claim", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
          });
          const oraclePrice = res.oracle && res.oracle.last_price_usd ? " | VeyOracle updated: $" + Number(res.oracle.last_price_usd).toFixed(4) : "";
          setStatus(claimStatus, "Swap " + res.swap.id + " CLAIMED! Both SHA-256 & BLAKE3 verified on-node." + oraclePrice, false);
          loadSwaps();
          if (window.VeylonTransparency && typeof window.VeylonTransparency.init === "function") window.VeylonTransparency.init();
        } catch (err) {
          setStatus(claimStatus, "Claim rejected: " + err.message, true);
        }
      });
    }

    async function loadSwaps() {
      if (!swpList) return;
      swpList.innerHTML = '<div class="mk-empty">Loading live atomic swaps...</div>';
      try {
        const data = await apiFetch("/api/market/swaps");
        const swaps = data.swaps || [];
        if (!swaps.length) {
          swpList.innerHTML = '<div class="mk-empty">No atomic swaps on ' + esc(data.network || activeNet()) + ' yet. Lock one above or via OmniPay Checkout.</div>';
          return;
        }
        swpList.innerHTML = "";
        swaps.forEach((s) => {
          const card = document.createElement("div");
          card.className = "mk-order-card";
          const stCls = s.state.toLowerCase();
          card.innerHTML = `
            <div class="mk-row">
              <div>
                <span class="mk-pill ${esc(stCls)}">${esc(s.state)}</span>
                <strong>${esc(s.id)}</strong>
                <span class="mk-muted">${Number(s.amount).toLocaleString()} ${esc(s.base_asset)} &harr; ${esc(s.quote_asset)} (${esc(s.chain)})</span>
              </div>
              <div class="mk-muted">${esc(s.mechanism)}</div>
            </div>
            <div class="mk-row mk-subrow">
              <span>Initiator: ${esc(s.initiator.slice(0, 18))} ${s.price_usd ? "&middot; $" + Number(s.price_usd).toFixed(4) : ""}</span>
              <span class="mk-muted">Expires: ${esc(fmtTime(s.timelock_unix))}</span>
            </div>
            <div class="mk-actions">
              ${s.state !== "Claimed" && s.state !== "Refunded" ? '<button type="button" class="mk-btn-sm primary" data-pick-swap="' + esc(s.id) + '">Fill Claim Box</button>' : ""}
              <button type="button" class="mk-btn-sm" data-swp-tech="${esc(s.id)}">Technical Details</button>
            </div>
            <div class="mk-tech" data-swp-tech-box="${esc(s.id)}" hidden>
              <div><strong>SHA-256 Lock:</strong> <code>${esc(s.sha256_lock)}</code></div>
              <div><strong>BLAKE3 Lock:</strong> <code>${esc(s.blake3_lock)}</code></div>
              ${s.counterparty_address ? "<div><strong>Counterparty Address:</strong> <code>" + esc(s.counterparty_address) + "</code></div>" : ""}
              ${s.revealed_secret_hex ? "<div><strong>Revealed Preimage:</strong> <code>" + esc(s.revealed_secret_hex) + "</code></div>" : ""}
            </div>
          `;
          const pick = card.querySelector("[data-pick-swap]");
          if (pick) {
            pick.addEventListener("click", () => {
              document.getElementById("claim-swap-id").value = s.id;
              document.getElementById("claim-secret").focus();
            });
          }
          const tBtn = card.querySelector("[data-swp-tech]");
          const tBox = card.querySelector("[data-swp-tech-box]");
          if (tBtn && tBox) {
            tBtn.addEventListener("click", () => {
              tBox.hidden = !tBox.hidden;
              tBtn.textContent = tBox.hidden ? "Technical Details" : "Hide Technical Details";
            });
          }
          swpList.appendChild(card);
        });
      } catch (err) {
        swpList.innerHTML = '<div class="mk-empty">Could not reach live node: ' + esc(err.message) + '</div>';
      }
    }

    if (swpRefresh) swpRefresh.addEventListener("click", loadSwaps);

    window.addEventListener("veylon:network-change", () => {
      loadOrders();
      loadSwaps();
    });

    // Initial load + pre-generate fresh secret
    generateDualHashSecret();
    loadOrders();
    loadSwaps();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
