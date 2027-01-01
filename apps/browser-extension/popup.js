/* Veylon Browser Extension (MV3) - strict CSP, no eval, no inline handlers.
 * It shows live node status and opens the website. It never creates or holds keys:
 * the wallet is the Veylon wallet (website /wallet/), which uses a real ML-DSA-65 key. */
(function () {
  "use strict";

  const SITE_BASE = "https://aegisai-sol.github.io/veylon-site";
  const ENDPOINTS = {
    mainnet: ["https://veylon-gcp.fthelper.app"],
    testnet: ["https://veylon-gcp.fthelper.app/testnet"]
  };

  const $ = (id) => document.getElementById(id);
  const state = { net: "mainnet" };

  function storageGet(keys) {
    return new Promise((resolve) => {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(keys, (res) => resolve(res || {}));
      } else {
        const out = {};
        keys.forEach((k) => {
          try { out[k] = JSON.parse(localStorage.getItem("vey.ext." + k) || "null"); } catch (_) {}
        });
        resolve(out);
      }
    });
  }

  function storageSet(obj) {
    return new Promise((resolve) => {
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set(obj, resolve);
      } else {
        Object.entries(obj).forEach(([k, v]) => {
          try { localStorage.setItem("vey.ext." + k, JSON.stringify(v)); } catch (_) {}
        });
        resolve();
      }
    });
  }

  function setMsg(id, text, isErr) {
    const el = $(id);
    if (!el) return;
    el.textContent = text || "";
    el.className = isErr ? "msg err" : "msg";
  }

  function applyNet(net) {
    state.net = net === "testnet" ? "testnet" : "mainnet";
    document.documentElement.setAttribute("data-network", state.net);
    $("btn-net-mainnet").classList.toggle("active", state.net === "mainnet");
    $("btn-net-testnet").classList.toggle("active", state.net === "testnet");
    storageSet({ net: state.net });
    pollTransparency();
  }

  async function pollTransparency() {
    $("st-meta").textContent = "Connecting to " + state.net + "...";
    const bases = ENDPOINTS[state.net] || ENDPOINTS.mainnet;
    for (const base of bases) {
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 5500);
        const r = await fetch(base + "/api/protocol/transparency", { signal: ctrl.signal, cache: "no-store" });
        clearTimeout(t);
        if (!r.ok) continue;
        const d = await r.json();
        if (!d || !d.ok) continue;
        const sym = state.net === "testnet" ? "tVEY" : "VEY";
        $("st-height").textContent = "#" + Number(d.height || 0).toLocaleString("en-US");
        $("st-peers").textContent = String(d.active_peers || 0);
        $("st-treasury").textContent = Number((d.treasury && d.treasury.balance_vey) || 0).toFixed(4) + " " + sym;
        $("st-oracle").textContent = d.oracle && d.oracle.status === "live" && d.oracle.vwap_usd
          ? "$" + Number(d.oracle.vwap_usd).toFixed(4)
          : "No market yet";
        $("st-meta").textContent = (d.network || state.net) + " · v" + (d.node_version || "?") + " · " + base.replace("https://", "");
        return;
      } catch (_) {}
    }
    $("st-height").textContent = "Offline";
    $("st-meta").textContent = "No reachable node right now.";
  }

  // Only says which signature scheme an address format belongs to. It does not move, swap or bridge anything.
  function checkAddress(addr) {
    const a = String(addr || "").trim();
    if (!a) return { ok: false, text: "Paste an address to check." };
    if (/^vey1[a-zA-Z0-9_@-]{4,120}$/.test(a)) {
      return { ok: true, text: "Veylon address: signed with ML-DSA-65 (NIST post-quantum signature)." };
    }
    if (/^0x[a-fA-F0-9]{40}$/.test(a)) {
      return { ok: true, text: "EVM-style address: secp256k1 signatures (not post-quantum)." };
    }
    if (/^(bc1|1|3)[a-zA-HJ-NP-Z0-9]{25,62}$/.test(a)) {
      return { ok: true, text: "Bitcoin-style address: ECDSA/Schnorr signatures (not post-quantum)." };
    }
    if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) {
      return { ok: true, text: "Looks like a Solana address: Ed25519 signatures (not post-quantum)." };
    }
    return { ok: false, text: "Format not recognised. This check knows Veylon, EVM-style, Bitcoin-style and Solana-style addresses only." };
  }

  function openSite(path) {
    const [page, hash] = path.split("#");
    const url = SITE_BASE + page + (state.net === "testnet" ? "?net=testnet" : "") + (hash ? "#" + hash : "");
    if (typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.create) {
      chrome.tabs.create({ url });
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  }

  async function init() {
    const saved = await storageGet(["net", "wallets", "activeId"]);
    if (saved.wallets && saved.wallets.length) {
      // Versions before 3.0.10 stored made-up addresses that had no real key. Remove them and warn.
      await storageSet({ wallets: [], activeId: "" });
      setMsg("wallet-msg", "Old versions of this extension showed addresses that had no real key. They were removed. Do not send coins to them. Use the Veylon wallet.", true);
    }
    applyNet(saved.net === "testnet" ? "testnet" : "mainnet");

    $("btn-net-mainnet").addEventListener("click", () => applyNet("mainnet"));
    $("btn-net-testnet").addEventListener("click", () => applyNet("testnet"));
    const exitDev = $("btn-exit-dev"); if (exitDev) exitDev.addEventListener("click", () => applyNet("mainnet"));
    $("btn-refresh-net").addEventListener("click", pollTransparency);

    $("btn-open-wallet").addEventListener("click", () => openSite("/wallet/"));
    $("btn-open-pools").addEventListener("click", () => openSite("/wallet/mine.html#pl-root"));
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getManifest) {
      $("ext-version").textContent = "v" + chrome.runtime.getManifest().version + " · Post-Quantum L1";
    }

    $("btn-hologate-go").addEventListener("click", () => {
      let d = $("hologate-input").value.trim().toLowerCase();
      if (!d) return setMsg("tool-msg", "Enter a .vey domain name.", true);
      if (!d.endsWith(".vey")) d += ".vey";
      setMsg("tool-msg", "Opening " + d + " in VeilOS HoloGate...", false);
      openSite("/veilos/?domain=" + encodeURIComponent(d));
    });

    $("btn-omnilens-scan").addEventListener("click", () => {
      const res = checkAddress($("omnilens-input").value);
      setMsg("tool-msg", res.text, !res.ok);
    });

    $("btn-open-launchpad").addEventListener("click", () => openSite("/launchpad.html"));
    $("btn-open-superapp").addEventListener("click", () => openSite("/superapp/"));
    $("btn-open-veilos").addEventListener("click", () => openSite("/veilos/"));
    $("btn-open-market").addEventListener("click", () => openSite("/market.html"));
    $("btn-open-tools").addEventListener("click", () => openSite("/tools.html"));
    $("btn-open-explorer").addEventListener("click", () => openSite("/explorer.html"));
  }

  document.addEventListener("DOMContentLoaded", init);
})();
