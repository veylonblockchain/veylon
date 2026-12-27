/* Veylon Cross-Chain & Everyday Utility Suite: OmniLens, OmniNotary, .vey Checker, HoloVault (v3.0.13)
 * Strict CSP (0 inline handlers), 100% live node integration, real WebCrypto SHA-256 & AES-256-GCM.
 */
(function () {
  "use strict";

  function toHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
    return s;
  }
  function fromHex(hex) {
    const c = (hex || "").trim().toLowerCase();
    if (!c || c.length % 2 !== 0 || !/^[0-9a-f]+$/.test(c)) return null;
    const out = new Uint8Array(c.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(c.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function bytesToB64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  async function sha256Hex(bytes) {
    const d = await crypto.subtle.digest("SHA-256", bytes);
    return toHex(new Uint8Array(d));
  }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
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
    const base = apiBase(activeNet());
    const res = await fetch(base + path, Object.assign({ cache: "no-store" }, opts || {}));
    const json = await res.json().catch(() => ({ error: "Invalid JSON" }));
    if (!res.ok) throw new Error(json.error || ("HTTP " + res.status));
    return json;
  }
  function setStatus(el, msg, isErr) {
    if (!el) return;
    el.textContent = msg;
    el.className = "tl-status " + (isErr ? "err" : "ok");
    el.hidden = !msg;
  }

  // ── 1. OmniLens Quantum & Bridge Risk Scanner ──
  function analyzeAddress(raw) {
    const a = (raw || "").trim();
    if (!a) return null;
    if (/^vey1[a-z0-9]{12,110}$/i.test(a)) {
      return {
        chain: "Veylon L1 (Native)", algo: "ML-DSA-65 (FIPS 204 Lattice)", level: "QUANTUM-SAFE", score: 98, cls: "safe",
        summary: "Native post-quantum ML-DSA-65 signature scheme. Resistant to Shor's algorithm and Harvest-Now-Decrypt-Later attacks.",
        actions: ["Keep your seed phrase offline or back it up inside HoloVault.", "Use native Dual-Hash HTLCs instead of custodial bridges when moving across chains."]
      };
    }
    if (/^bc1p[a-z0-9]{38,87}$/.test(a)) {
      return {
        chain: "Bitcoin (Taproot P2TR)", algo: "secp256k1 Schnorr (Exposed Pubkey)", level: "HIGH QUANTUM RISK", score: 28, cls: "high",
        summary: "Taproot embeds the raw x-only public key directly in the output script. A future cryptographically relevant quantum computer can derive the private key without waiting for a spend.",
        actions: ["Avoid long-term cold storage on exposed P2TR scripts without a migration plan.", "Atomic (HTLC) swaps with Bitcoin are a design under test on the Veylon testnet only; they are not live on mainnet yet."]
      };
    }
    if (/^(bc1q[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a)) {
      return {
        chain: "Bitcoin (SegWit / Legacy)", algo: "secp256k1 ECDSA (Hash-Protected Until Spend)", level: "MODERATE-HIGH RISK", score: 45, cls: "med",
        summary: "Public key is hashed until the first outgoing spend, then permanently exposed on-chain to Shor's algorithm. Address reuse elevates risk to High.",
        actions: ["Never reuse a Bitcoin address after spending from it.", "Avoid wrapped BTC bridges; use direct BIP-199 SHA-256 HTLC atomic swaps on Veylon Market."]
      };
    }
    if (/^0x[a-fA-F0-9]{40}$/.test(a)) {
      return {
        chain: "Ethereum / EVM (ETH, Polygon, Avalanche, BNB, Arbitrum, Optimism, Base)", algo: "secp256k1 ECDSA (Keccak-256 Hash Until First Tx)", level: "HIGH RISK AFTER FIRST TX", score: 38, cls: "high",
        summary: "Account-model EVM addresses expose their secp256k1 public key permanently on the first outgoing transaction. Custodial wrapped bridges also add smart-contract & multisig risk.",
        actions: ["Do not park generational savings in a reused EVM EOA.", "Prefer non-custodial swaps over custodial bridges. Veylon EVM swaps are testnet or design only and not live on mainnet yet."]
      };
    }
    if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a)) {
      return {
        chain: "TRON (TRX / TRC-20)", algo: "secp256k1 ECDSA", level: "HIGH RISK AFTER FIRST TX", score: 38, cls: "high",
        summary: "Account-based secp256k1 key exposed after first outgoing transaction; vulnerable to Shor's algorithm.",
        actions: ["Rotate active spending wallets periodically.", "Settle TRC-20 USDT directly via non-custodial HTLCs instead of centralized bridges."]
      };
    }
    if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(a)) {
      return {
        chain: "XRP Ledger (XRP / RLUSD)", algo: "secp256k1 / Ed25519", level: "MODERATE-HIGH RISK", score: 42, cls: "med",
        summary: "Classical elliptic-curve account key exposed on first signed transaction.",
        actions: ["Use native XRPL Crypto-Conditions Escrow (PREIMAGE-SHA-256) on Veylon Market for bridge-free swaps."]
      };
    }
    if (/^G[A-Z2-7]{55}$/.test(a)) {
      return {
        chain: "Stellar (XLM / USDC)", algo: "Ed25519 (Raw Public Key IS the Address)", level: "HIGH QUANTUM RISK", score: 25, cls: "high",
        summary: "Stellar G... addresses encode the raw Ed25519 public key directly, meaning the key is always publicly visible before the first spend.",
        actions: ["Keep long-term reserves quantum-hedged.", "Use native Stellar Hash(x) Claimable Balances via OmniPay for zero-bridge atomic swaps."]
      };
    }
    if (/^(zs1[a-z0-9]{75}|u1[a-z0-9]{60,220})$/.test(a)) {
      return {
        chain: "Zcash (Shielded Sapling / Unified)", algo: "Jubjub / Pallas Elliptic Curve + zk-SNARK", level: "MODERATE RISK (PRIVACY STRONG, ECC CLASSICAL)", score: 58, cls: "med",
        summary: "Strong transaction privacy today, but underlying elliptic-curve discrete log assumptions remain classically vulnerable to large-scale quantum computers.",
        actions: ["Combine shielded privacy with post-quantum lattice custody on Veylon."]
      };
    }
    if (/^(t1|t3)[a-zA-Z0-9]{33}$/.test(a)) {
      return {
        chain: "Zcash (Transparent)", algo: "secp256k1 ECDSA", level: "MODERATE-HIGH RISK", score: 44, cls: "med",
        summary: "Transparent Bitcoin-style address; no privacy shielding and classical secp256k1 signatures.",
        actions: ["Avoid address reuse and settle atomically via HTLC."]
      };
    }
    if (/^([a-z0-9_-]+.)+near$/.test(a)) {
      return {
        chain: "NEAR Protocol (Named Account)", algo: "Ed25519 Access Keys", level: "HIGH QUANTUM RISK", score: 30, cls: "high",
        summary: "Named NEAR accounts publish Ed25519 public keys directly in on-chain access-key state.",
        actions: ["Rotate access keys and bridge-free settle via NEAR HTLC on Veylon Market."]
      };
    }
    if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) {
      return {
        chain: "Solana (SOL / SPL)", algo: "Ed25519 (Raw Public Key IS the Address)", level: "HIGH QUANTUM RISK", score: 25, cls: "high",
        summary: "Solana addresses are raw Base58-encoded Ed25519 public keys — permanently exposed on-chain from day one to Shor's algorithm.",
        actions: ["Never leave multi-year treasury reserves exclusively on exposed Ed25519 keys.", "Prefer non-custodial swaps over custodial bridges. Veylon Solana swaps are code and tests only, not live on any network yet."]
      };
    }
    if (/^[a-f0-9]{64}$/i.test(a)) {
      return {
        chain: "NEAR Implicit Account or 32-Byte Public Key", algo: "Ed25519 / Generic 32-Byte Key", level: "HIGH QUANTUM RISK (IF ED25519)", score: 32, cls: "high",
        summary: "64-hex implicit account exposes raw 32-byte public key directly.",
        actions: ["Verify whether this key is Ed25519 (quantum-vulnerable) or a Veylon ML-DSA-65 commitment."]
      };
    }
    return {
      chain: "Unrecognized Address Format", algo: "Unknown", level: "CHECK FORMAT", score: 0, cls: "med",
      summary: "Could not match a known address format across the 12 supported chains (BTC, ETH/EVM, SOL, TRX, XRP, XLM, ZEC, NEAR, VEY).",
      actions: ["Double-check for leading/trailing spaces or typos and try again."]
    };
  }

  // ── WebCrypto AES-256-GCM PBKDF2 helpers for HoloVault ──
  async function deriveAesKey(passphrase, salt) {
    const baseKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 120000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function boot() {
    // Tab switching
    const tabBtns = document.querySelectorAll("[data-tl-tab]");
    const tabPanels = document.querySelectorAll("[data-tl-panel]");
    function openTab(name) {
      tabBtns.forEach((b) => b.classList.toggle("active", b.dataset.tlTab === name));
      tabPanels.forEach((p) => { p.hidden = p.dataset.tlPanel !== name; });
    }
    tabBtns.forEach((b) => b.addEventListener("click", () => openTab(b.dataset.tlTab)));

    // ── TOOL 1: OMNILENS ──
    const lensForm = document.getElementById("lens-form");
    const lensInput = document.getElementById("lens-addr");
    const lensOut = document.getElementById("lens-out");
    function runLens() {
      const r = analyzeAddress(lensInput.value);
      if (!r) return;
      lensOut.hidden = false;
      lensOut.innerHTML = `
        <div class="tl-res-card ${esc(r.cls)}">
          <div class="tl-row">
            <div>
              <div class="tl-muted">Detected Network</div>
              <strong style="font-size:17px">${esc(r.chain)}</strong>
            </div>
            <span class="tl-badge ${esc(r.cls)}">${esc(r.level)} &middot; Score ${r.score}/100</span>
          </div>
          <p style="margin:10px 0;color:#e2e8f0;line-height:1.5">${esc(r.summary)}</p>
          <div class="tl-muted" style="margin-bottom:6px">Cryptographic Primitive: <code>${esc(r.algo)}</code></div>
          <ul class="tl-list">${r.actions.map((x) => "<li>" + esc(x) + "</li>").join("")}</ul>
          <div class="tl-actions" style="margin-top:12px">
            <a href="./market.html" class="tl-btn-sm primary">Open Veylon Market (swap design, testnet)</a>
          </div>
        </div>
      `;
    }
    if (lensForm) lensForm.addEventListener("submit", (e) => { e.preventDefault(); runLens(); });
    document.querySelectorAll("[data-lens-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        lensInput.value = btn.dataset.lensSample;
        runLens();
      });
    });

    // ── TOOL 2: OMNINOTARY + PUBLIC VERIFY PROOF ──
    const notFile = document.getElementById("not-file");
    const notHash = document.getElementById("not-hash");
    const notLabel = document.getElementById("not-label");
    const notBtn = document.getElementById("not-submit");
    const notStatus = document.getElementById("not-status");
    const notResult = document.getElementById("not-result");
    const verId = document.getElementById("ver-id");
    const verFile = document.getElementById("ver-file");
    const verHash = document.getElementById("ver-hash");
    const verBtn = document.getElementById("ver-btn");
    const verOut = document.getElementById("ver-out");

    if (notFile) {
      notFile.addEventListener("change", async () => {
        const f = notFile.files && notFile.files[0];
        if (!f) return;
        const buf = new Uint8Array(await f.arrayBuffer());
        const h = await sha256Hex(buf);
        notHash.value = h;
        if (notLabel && !notLabel.value) notLabel.value = f.name;
        setStatus(notStatus, "Computed local SHA-256 for " + f.name + " (" + f.size.toLocaleString() + " bytes). File stays on your device.", false);
      });
    }

    if (verFile) {
      verFile.addEventListener("change", async () => {
        const f = verFile.files && verFile.files[0];
        if (!f) return;
        const buf = new Uint8Array(await f.arrayBuffer());
        verHash.value = await sha256Hex(buf);
      });
    }

    if (notBtn) {
      notBtn.addEventListener("click", async () => {
        const h = (notHash.value || "").trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(h)) {
          setStatus(notStatus, "Drop a file or enter a valid 64-character SHA-256 hash first.", true);
          return;
        }
        const label = (notLabel.value || "notarized-document").trim();
        notBtn.disabled = true;
        setStatus(notStatus, "Anchoring holographic proof receipt on live " + activeNet() + " node...", false);
        try {
          const receipt = {
            schema: "veylon.omninotary.v1",
            sha256: h,
            label,
            network: activeNet(),
            created_iso: new Date().toISOString()
          };
          const payloadBytes = new TextEncoder().encode(JSON.stringify(receipt));
          const iv = new Uint8Array(12);
          crypto.getRandomValues(iv);
          const res = await apiFetch("/api/veilos/blob", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              owner_id: "omninotary_public",
              filename: label.slice(0, 120) + ".proof.json",
              mime: "application/json",
              kind: "notary-proof",
              size_bytes: payloadBytes.length,
              shard_count: 1,
              iv_hex: toHex(iv),
              ciphertext_b64: bytesToB64(payloadBytes)
            })
          });
          const proofId = res.id || (res.blob && res.blob.id);
          if (!proofId) throw new Error("Node returned no proof id");
          const shareUrl = location.origin + location.pathname + "#proof=" + encodeURIComponent(proofId) + "&sha256=" + encodeURIComponent(h);
          setStatus(notStatus, "Proof anchored on live " + activeNet() + " node! ID: " + proofId, false);
          notResult.hidden = false;
          notResult.innerHTML = `
            <div class="tl-res-card safe">
              <strong>Live Proof Receipt Created</strong>
              <div style="margin:8px 0;font-size:13px">Proof ID: <code>${esc(proofId)}</code></div>
              <div style="margin:8px 0;font-size:13px">Shareable Public Verifier Link:</div>
              <input type="text" readonly value="${esc(shareUrl)}" id="not-share-url" style="width:100%;padding:8px;border-radius:9px;background:rgba(0,0,0,.45);color:#67e8f9;border:1px solid rgba(255,255,255,.15);font-size:12px">
              <div class="tl-actions" style="margin-top:10px">
                <button type="button" class="tl-btn-sm primary" id="not-copy-btn">Copy Public Link</button>
                <button type="button" class="tl-btn-sm" id="not-verify-now">Verify Now</button>
              </div>
            </div>
          `;
          document.getElementById("not-copy-btn")?.addEventListener("click", () => {
            navigator.clipboard?.writeText(shareUrl).catch(() => {});
            setStatus(notStatus, "Public verification link copied to clipboard!", false);
          });
          document.getElementById("not-verify-now")?.addEventListener("click", () => {
            verId.value = proofId;
            verHash.value = h;
            verifyProof();
          });
        } catch (err) {
          setStatus(notStatus, "Notarization failed: " + err.message, true);
        } finally {
          notBtn.disabled = false;
        }
      });
    }

    async function verifyProof() {
      const id = (verId.value || "").trim();
      const expected = (verHash.value || "").trim().toLowerCase();
      if (!id) {
        verOut.hidden = false;
        verOut.innerHTML = '<div class="tl-res-card high">Enter a Proof ID to verify against the live node.</div>';
        return;
      }
      verOut.hidden = false;
      verOut.innerHTML = '<div class="tl-res-card">Fetching proof receipt from live ' + esc(activeNet()) + ' node...</div>';
      try {
        const res = await apiFetch("/api/veilos/blob/" + encodeURIComponent(id));
        const rawBytes = b64ToBytes(res.ciphertext_b64);
        const rec = JSON.parse(new TextDecoder().decode(rawBytes));
        const match = !expected || rec.sha256 === expected;
        verOut.innerHTML = `
          <div class="tl-res-card ${match ? "safe" : "high"}">
            <div class="tl-row">
              <strong>${match ? "VERIFIED ON-NODE PROOF" : "HASH MISMATCH — FILE DIFFERS"}</strong>
              <span class="tl-badge ${match ? "safe" : "high"}">${match ? "MATCH" : "MISMATCH"}</span>
            </div>
            <div style="margin-top:8px;font-size:13px;line-height:1.6">
              <div><strong>Label:</strong> ${esc(rec.label)}</div>
              <div><strong>Anchored SHA-256:</strong> <code>${esc(rec.sha256)}</code></div>
              ${expected ? "<div><strong>Your File SHA-256:</strong> <code>" + esc(expected) + "</code></div>" : ""}
              <div><strong>Timestamp:</strong> ${esc(rec.created_iso)}</div>
              <div><strong>Node Network:</strong> ${esc(rec.network || activeNet())}</div>
            </div>
          </div>
        `;
      } catch (err) {
        verOut.innerHTML = '<div class="tl-res-card high">Verification failed: ' + esc(err.message) + '</div>';
      }
    }
    if (verBtn) verBtn.addEventListener("click", verifyProof);

    // ── TOOL 3: .VEY DOMAIN CHECKER & REGISTRAR ──
    const domForm = document.getElementById("dom-form");
    const domInput = document.getElementById("dom-name");
    const domOut = document.getElementById("dom-out");
    const domList = document.getElementById("dom-list");

    async function checkDomain() {
      let name = (domInput.value || "").trim().toLowerCase();
      if (!name) return;
      if (!name.endsWith(".vey")) name += ".vey";
      domInput.value = name;
      domOut.hidden = false;
      domOut.innerHTML = '<div class="tl-res-card">Checking live ' + esc(activeNet()) + ' registry for <strong>' + esc(name) + '</strong>...</div>';
      try {
        const res = await apiFetch("/api/veilos/domain/" + encodeURIComponent(name));
        domOut.innerHTML = `
          <div class="tl-res-card med">
            <div class="tl-row">
              <strong>${esc(name)} is Registered</strong>
              <span class="tl-badge med">TAKEN</span>
            </div>
            <div style="margin-top:8px;font-size:13px;line-height:1.6">
              <div><strong>Registered Height:</strong> #${esc(res.recorded_height || "--")}</div>
              <div><strong>Owner Key:</strong> <code>${esc((res.owner_pubkey_hex || (res.record && res.record.owner_pubkey_hex) || "--").slice(0, 32))}...</code></div>
            </div>
            <div class="tl-actions" style="margin-top:10px">
              <a class="tl-btn-sm primary" href="./veilos/#domain=${encodeURIComponent(name)}">Open in HoloGate</a>
            </div>
          </div>
        `;
      } catch (err) {
        if (/404|not found|not registered/i.test(err.message)) {
          domOut.innerHTML = `
            <div class="tl-res-card safe">
              <div class="tl-row">
                <strong>${esc(name)} is Available!</strong>
                <span class="tl-badge safe">AVAILABLE</span>
              </div>
              <p style="margin:8px 0;font-size:13.5px;color:#e2e8f0">No ML-DSA-65 record is registered for <strong>${esc(name)}</strong> on ${esc(activeNet())} yet. Register it with your post-quantum wallet in VeilOS or the Web Wallet.</p>
              <div class="tl-actions">
                <a class="tl-btn-sm primary" href="./wallet/#domains">Register with Post-Quantum Wallet</a>
                <a class="tl-btn-sm" href="./veilos/">Open VeilOS Desktop</a>
              </div>
            </div>
          `;
        } else {
          domOut.innerHTML = '<div class="tl-res-card high">Registry lookup error: ' + esc(err.message) + '</div>';
        }
      }
    }
    if (domForm) domForm.addEventListener("submit", (e) => { e.preventDefault(); checkDomain(); });

    async function loadDomains() {
      if (!domList) return;
      try {
        const res = await apiFetch("/api/veilos/domains");
        const arr = res.domains || [];
        if (!arr.length) {
          domList.innerHTML = '<div class="tl-muted">No .vey domains registered on ' + esc(activeNet()) + ' yet — early names are wide open!</div>';
          return;
        }
        domList.innerHTML = arr.slice(0, 20).map((d) =>
          '<a class="tl-chip" href="./veilos/#domain=' + encodeURIComponent(d.name || d) + '">' + esc(d.name || d) + '</a>'
        ).join("");
      } catch (_) {
        domList.innerHTML = '<div class="tl-muted">Live domain list unavailable while node reconnects.</div>';
      }
    }

    // ── TOOL 4: HOLOVAULT QUANTUM-SAFE INHERITANCE / DEAD-MAN'S SWITCH ──
    const hvCreateForm = document.getElementById("hv-create-form");
    const hvStatus = document.getElementById("hv-status");
    const hvResult = document.getElementById("hv-result");
    const hvOpenForm = document.getElementById("hv-open-form");
    const hvOpenOut = document.getElementById("hv-open-out");

    if (hvCreateForm) {
      hvCreateForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const title = document.getElementById("hv-title").value.trim() || "My Inheritance Vault";
        const heir = document.getElementById("hv-heir").value.trim() || "Designated Heir";
        const days = parseInt(document.getElementById("hv-days").value, 10) || 90;
        const secretMsg = document.getElementById("hv-secret").value;
        const pass = document.getElementById("hv-pass").value;
        if (!secretMsg || pass.length < 8) {
          setStatus(hvStatus, "Enter your encrypted payload and a passphrase of at least 8 characters.", true);
          return;
        }
        setStatus(hvStatus, "Encrypting client-side with PBKDF2 + AES-256-GCM and uploading shards to live " + activeNet() + " node...", false);
        try {
          const salt = new Uint8Array(16);
          const iv = new Uint8Array(12);
          crypto.getRandomValues(salt);
          crypto.getRandomValues(iv);
          const key = await deriveAesKey(pass, salt);
          const envelope = {
            schema: "veylon.holovault.v1",
            title,
            heir,
            checkin_days: days,
            next_checkin_iso: new Date(Date.now() + days * 86400 * 1000).toISOString(),
            payload: secretMsg
          };
          const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(envelope)));
          // Prepend 16-byte salt to ciphertext so any device can derive the exact AES key
          const combined = new Uint8Array(16 + ctBuf.byteLength);
          combined.set(salt, 0);
          combined.set(new Uint8Array(ctBuf), 16);

          const res = await apiFetch("/api/veilos/blob", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              owner_id: "holovault_encrypted",
              filename: title.slice(0, 80) + ".holovault",
              mime: "application/octet-stream",
              kind: "holovault",
              size_bytes: combined.length,
              shard_count: 6,
              iv_hex: toHex(iv),
              ciphertext_b64: bytesToB64(combined)
            })
          });
          const vid = res.id || (res.blob && res.blob.id);
          if (!vid) throw new Error("Node returned no vault id");
          setStatus(hvStatus, "HoloVault encrypted & stored holographically on live " + activeNet() + " node! Zero plaintext left your browser.", false);
          hvResult.hidden = false;
          hvResult.innerHTML = `
            <div class="tl-res-card safe">
              <strong>HoloVault Active: <code>${esc(vid)}</code></strong>
              <p style="margin:8px 0;font-size:13px;color:#e2e8f0">Check-in cadence: <strong>Every ${days} days</strong> &middot; Heir: <strong>${esc(heir)}</strong>. Save this Vault ID and share the passphrase offline with your heir — it can be decrypted from ANY device.</p>
              <button type="button" class="tl-btn-sm primary" id="hv-test-open">Fill Decrypt Box Below</button>
            </div>
          `;
          document.getElementById("hv-test-open")?.addEventListener("click", () => {
            document.getElementById("hv-open-id").value = vid;
            document.getElementById("hv-open-pass").value = pass;
          });
        } catch (err) {
          setStatus(hvStatus, "HoloVault upload failed: " + err.message, true);
        }
      });
    }

    if (hvOpenForm) {
      hvOpenForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const vid = document.getElementById("hv-open-id").value.trim();
        const pass = document.getElementById("hv-open-pass").value;
        if (!vid || !pass) return;
        hvOpenOut.hidden = false;
        hvOpenOut.innerHTML = '<div class="tl-res-card">Fetching encrypted shards from live ' + esc(activeNet()) + ' node &amp; decrypting locally...</div>';
        try {
          const res = await apiFetch("/api/veilos/blob/" + encodeURIComponent(vid));
          const iv = fromHex(res.iv_hex || (res.meta && res.meta.iv_hex));
          const combined = b64ToBytes(res.ciphertext_b64);
          const salt = combined.slice(0, 16);
          const ct = combined.slice(16);
          const key = await deriveAesKey(pass, salt);
          const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
          const env = JSON.parse(new TextDecoder().decode(plainBuf));
          hvOpenOut.innerHTML = `
            <div class="tl-res-card safe">
              <div class="tl-row"><strong>${esc(env.title)}</strong><span class="tl-badge safe">DECRYPTED LOCALLY</span></div>
              <div class="tl-muted" style="margin:6px 0">Heir: ${esc(env.heir)} &middot; Check-in interval: ${esc(env.checkin_days)} days &middot; Next check-in: ${esc(env.next_checkin_iso)}</div>
              <pre style="white-space:pre-wrap;background:rgba(0,0,0,.4);padding:12px;border-radius:10px;color:#e2e8f0;font-size:13px;margin:8px 0 0">${esc(env.payload)}</pre>
            </div>
          `;
        } catch (err) {
          hvOpenOut.innerHTML = '<div class="tl-res-card high">Could not decrypt vault (wrong passphrase or unknown Vault ID): ' + esc(err.message) + '</div>';
        }
      });
    }

    // Handle direct #proof=... public verification URLs
    if (location.hash && location.hash.startsWith("#proof=")) {
      const params = new URLSearchParams(location.hash.slice(1));
      const pId = params.get("proof");
      const pSha = params.get("sha256") || "";
      if (pId) {
        openTab("notary");
        verId.value = pId;
        verHash.value = pSha;
        verifyProof();
      }
    }

    window.addEventListener("veylon:network-change", loadDomains);
    loadDomains();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
