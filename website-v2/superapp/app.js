(function () {
  "use strict";

  const BOOTSTRAP_SEEDS = {
    mainnet: ["https://veylon-gcp.fthelper.app"],
    testnet: ["https://veylon-gcp.fthelper.app/testnet"]
  };

  const I18N = {
    en: {
      height: "Height",
      doors: "Public Doors",
      prunedShort: "Pruned Size",
      tabWallet: "Wallet",
      tabNetwork: "Network",
      tabVeilOs: "VeilOS",
      tabTools: "Tools",
      tabSettings: "Settings",
      heroTitle: "One Post-Quantum SuperApp for Every Device",
      heroLead: "One Hub: Wallet, Launch, Swap & Pay, Treasury, Network, Tools, Settings. The VOS virtual desktop (files, media, sites on the chain) is a separate app. Your keys stay on your device, public doors are discovered dynamically from /api/peers, and exact blockchain disk space is always visible.",
      walletHead: "Post-Quantum Wallet",
      wasmWalletTitle: "Local WASM Wallet (Web & iPhone PWA)",
      wasmWalletDesc: "Generate or restore your 24-word ML-DSA-65 + ML-KEM-768 wallet directly in this browser or installed iPhone Home Screen app. Private keys never leave your device.",
      sigScheme: "Signatures",
      encScheme: "Key Exchange",
      walletStorage: "Chain Storage",
      openWalletBtn: "Open Full Device Wallet",
      openVaultBtn: "Open Quantum Vault",
      nameLookupTitle: ".vey Short Name & Address Check",
      nameLookupDesc: "Resolve any human-readable short name (e.g. vey1@river-stone) or .vey domain across dynamically discovered public doors before sending funds.",
      nameInputLabel: "Short name or .vey domain",
      resolveBtn: "Resolve",
      networkHead: "Decentralized Network, Disk Size & Explorer",
      diskTitle: "Live Blockchain Size & Required Disk Space",
      diskDesc: "Exact storage footprint reported by live nodes so you know before installing how much disk space Veylon needs on your phone or computer.",
      modeLight: "Light (iPhone / Android / Web)",
      modeLightNote: "No full blocks stored; verifies via public doors",
      modePruned: "Pruned Node (Recommended Desktop)",
      modePrunedNote: "Snapshot + recent window + holographic pieces",
      modeArchive: "Full Archive Node",
      modeArchiveNote: "Complete history from genesis (~2.6 KB/block)",
      discoveryTitle: "Decentralized Public Door Mesh",
      rotateBtn: "Discover & Rotate",
      discoveryDesc: "Bootstrap seeds are only used for first contact. Once connected, Veylon pulls /api/peers, caches healthy community public doors locally, and fails over automatically.",
      activeDoorLabel: "Active Door",
      cachedDoorsLabel: "Known Doors",
      peersLabel: "Live Peers",
      explorerTitle: "Live Chain Explorer & 0%-Fee Pool",
      explorerLabel: "Block height or address",
      searchBtn: "Search",
      minerCmdTitle: "Desktop / Server 0%-Fee Miner Command",
      copyCmdBtn: "Copy",
      toolsHead: "Unique Veylon Power Tools",
      vaultTitle: "Quantum Vault (Dead-Man's Switch)",
      vaultDesc: "Build a dual-key post-quantum inheritance & timelock intent. If your primary key stays inactive for the chosen window, your backup beneficiary can unlock recovery.",
      vaultOwner: "Primary Owner Address",
      vaultBeneficiary: "Backup Beneficiary Address",
      vaultDays: "Inactivity Window (days)",
      copyJsonBtn: "Copy Intent JSON",
      downloadJsonBtn: "Download .json",
      capsuleTitle: "Holographic Capsules (1 KB L1 Root)",
      capsuleDesc: "Split any website or file into 256 KiB BLAKE3-verified erasure-coded shards with 1.5x redundancy, anchored on L1 by a ~1 KB Capsule root.",
      capsuleName: "Capsule .vey name",
      capsuleSize: "Payload size (MB)",
      calcCapsuleBtn: "Calculate Shards & Gateway",
      vrc1Link: "VRC-1 Tokens & .vey Domains in Wallet",
      settingsHead: "Settings, Language & Install",
      langNetTitle: "Language & Network",
      langLabel: "Interface Language",
      netLabel: "Active Network",
      installTitle: "Install on iPhone, Android & Desktop",
      downloadPageBtn: "Download Native Apps",
      mainSiteBtn: "Back to Veylon Website"
    },
    bg: {
      height: "Височина",
      doors: "Публични врати",
      prunedShort: "Орязан размер",
      tabWallet: "Портфейл",
      tabNetwork: "Мрежа",
      tabTools: "Инструменти",
      tabSettings: "Настройки",
      heroTitle: "Един пост-квантов SuperApp за всяко устройство",
      heroLead: "Един Хъб: Портфейл, Старт на токен, Размяна и плащане, Treasury, Мрежа, Инструменти, Настройки. Виртуалният десктоп VOS (файлове, медия, сайтове в блокчейна) е отделно приложение. Ключовете стоят само при теб, публичните врати се откриват динамично от /api/peers и винаги виждаш точния размер на блокчейна.",
      walletHead: "Пост-квантов портфейл",
      wasmWalletTitle: "Локален WASM портфейл (Web и iPhone PWA)",
      wasmWalletDesc: "Създай или възстанови 24-думен ML-DSA-65 + ML-KEM-768 портфейл директно в браузъра или на началния екран на iPhone. Частните ключове никога не напускат устройството.",
      sigScheme: "Подписи",
      encScheme: "Криптиране",
      walletStorage: "Място на диска",
      openWalletBtn: "Отвори пълния портфейл",
      openVaultBtn: "Отвори Квантов сейф",
      nameLookupTitle: "Проверка на .vey име и адрес",
      nameLookupDesc: "Провери кратко име (напр. vey1@river-stone) или .vey домейн през динамично откритите публични врати преди изпращане.",
      nameInputLabel: "Кратко име или .vey домейн",
      resolveBtn: "Провери",
      networkHead: "Децентрализирана мрежа, размер и експлорър",
      diskTitle: "Реален размер на блокчейна и нужно място",
      diskDesc: "Точният размер, отчетен от активните нодове, за да знаеш предварително колко място заема Veylon на телефона или компютъра.",
      modeLight: "Лек режим (iPhone / Android / Web)",
      modeLightNote: "Не пази блокове; проверява през публични врати",
      modePruned: "Орязан нод (Препоръчан Desktop)",
      modePrunedNote: "Снимка + последни блокове + холографски парчета",
      modeArchive: "Пълен архивен нод",
      modeArchiveNote: "Пълна история от генезис (~2.6 KB/блок)",
      discoveryTitle: "Динамична мрежа от публични врати",
      rotateBtn: "Открий и смени",
      discoveryDesc: "Вградените адреси са само за първи контакт. След връзка Veylon чете /api/peers, запазва здравите публични врати локално и превключва автоматично.",
      activeDoorLabel: "Активна врата",
      cachedDoorsLabel: "Открити врати",
      peersLabel: "Активни пиъри",
      explorerTitle: "Експлорър на живо и 0% пул",
      explorerLabel: "Номер на блок или адрес",
      searchBtn: "Търси",
      minerCmdTitle: "Команда за 0%-такса майнер (Desktop / Сървър)",
      copyCmdBtn: "Копирай",
      tabVeilOs: "VeilOS",
      toolsHead: "Уникални инструменти на Veylon",
      vaultTitle: "Квантов сейф (Dead-Man's Switch)",
      vaultDesc: "Създай двуключов пост-квантов план за наследяване с таймер. При неактивност за избраните дни резервният наследник може да активира сейфа.",
      vaultOwner: "Адрес на собственика",
      vaultBeneficiary: "Адрес на наследника",
      vaultDays: "Период на неактивност (дни)",
      copyJsonBtn: "Копирай JSON",
      downloadJsonBtn: "Свали .json",
      capsuleTitle: "Холографски капсули (1 KB L1 корен)",
      capsuleDesc: "Разделя всеки сайт или файл на 256 KiB BLAKE3 фрагменти с 1.5x резервираност и ~1 KB L1 запис.",
      capsuleName: ".vey име на капсулата",
      capsuleSize: "Размер на файла (MB)",
      calcCapsuleBtn: "Изчисли фрагменти и адрес",
      vrc1Link: "VRC-1 токени и .vey домейни в портфейла",
      settingsHead: "Настройки, език и инсталация",
      langNetTitle: "Език и мрежа",
      langLabel: "Език на интерфейса",
      netLabel: "Активна мрежа",
      installTitle: "Инсталиране на iPhone, Android и Desktop",
      downloadPageBtn: "Свали приложенията",
      mainSiteBtn: "Към сайта на Veylon"
    }
  };

  let state = {
    lang: localStorage.getItem("vey.superapp.lang") === "bg" ? "bg" : "en",
    net: localStorage.getItem("vey.superapp.net") === "testnet" && (sessionStorage.getItem("vey.dev") === "1") ? "testnet" : "mainnet",
    activeDoor: null,
    doors: []
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    window.setTimeout(() => el.classList.remove("show"), 2400);
  }

  function fmtBytes(b) {
    const n = Number(b) || 0;
    if (n >= 1024 * 1024 * 1024) return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
    if (n >= 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MB";
    if (n >= 1024) return Math.round(n / 1024) + " KB";
    return n + " B";
  }

  function toHttpsOrigin(raw) {
    if (!raw || typeof raw !== "string") return null;
    const trimmed = raw.trim();
    const m = trimmed.match(/^(?:https?|wss?):\/\/([^\/?#]+)/i);
    if (!m) return null;
    const host = m[1].toLowerCase();
    if (!host || /^(localhost|127.|10.|192.168.|0.|[::1])/.test(host)) return null;
    if (host.includes(".trycloudflare.com")) return null;
    return "https://" + host;
  }

  function doorStorageKey() {
    return "vey.superapp.doors." + state.net;
  }

  function loadDoors() {
    const set = new Set();
    try {
      const saved = JSON.parse(localStorage.getItem(doorStorageKey()) || "[]");
      if (Array.isArray(saved)) {
        for (const u of saved) {
          const origin = toHttpsOrigin(u);
          if (origin) set.add(origin);
        }
      }
    } catch (_) {}
    for (const seed of BOOTSTRAP_SEEDS[state.net]) {
      set.add(seed);
    }
    state.doors = Array.from(set);
    return state.doors;
  }

  function saveDoors(list) {
    const clean = Array.from(new Set(list.map(toHttpsOrigin).filter(Boolean))).slice(0, 48);
    state.doors = clean;
    try {
      localStorage.setItem(doorStorageKey(), JSON.stringify(clean));
    } catch (_) {}
    renderDoors();
  }

  function renderDoors() {
    const ul = $("door-list");
    if ($("sb-doors")) $("sb-doors").textContent = String(state.doors.length);
    if ($("net-known-doors")) $("net-known-doors").textContent = String(state.doors.length);
    if ($("net-active-door")) {
      $("net-active-door").textContent = state.activeDoor ? (state.net === "testnet" ? "Veylon Testnet · Connected" : "Veylon Mainnet · Connected") : "offline";
    }
    if (!ul) return;
    ul.innerHTML = "";
    let seedIdx = 0;
    for (const d of state.doors.slice(0, 10)) {
      seedIdx += 1;
      const li = document.createElement("li");
      const name = document.createElement("span");
      name.textContent = "Seed #" + seedIdx + " (" + (state.net === "testnet" ? "Veylon Testnet" : "Veylon Mainnet") + ")";
      const badge = document.createElement("span");
      badge.className = d === state.activeDoor ? "ok-txt" : "mut";
      badge.textContent = d === state.activeDoor ? "active" : "standby";
      li.appendChild(name);
      li.appendChild(badge);
      ul.appendChild(li);
    }
  }

  async function fetchJson(url, timeoutMs) {
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => ctrl.abort(), timeoutMs || 4500);
    try {
      const r = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      return await r.json();
    } finally {
      window.clearTimeout(timer);
    }
  }

  async function discoverFromPeers(baseUrl) {
    try {
      const peers = await fetchJson(baseUrl + "/api/peers", 4000);
      const found = state.doors.slice();
      const nodes = (peers && peers.discovery && Array.isArray(peers.discovery.nodes)) ? peers.discovery.nodes : [];
      for (const n of nodes) {
        if (n && n.connected !== false && n.addr) {
          const origin = toHttpsOrigin(n.addr);
          if (origin && !found.includes(origin)) found.push(origin);
        }
      }
      const list = Array.isArray(peers && peers.peers) ? peers.peers : [];
      for (const p of list) {
        if (p && p.up !== false && (p.addr || p.url)) {
          const origin = toHttpsOrigin(p.addr || p.url);
          if (origin && !found.includes(origin)) found.push(origin);
        }
      }
      saveDoors(found);
      if ($("net-peers")) {
        const upCount = nodes.filter((n) => n && n.connected !== false).length || list.filter((p) => p && p.up).length;
        $("net-peers").textContent = String(upCount);
      }
    } catch (_) {}
  }

  function applyDiskSizes(st) {
    const h = Number(st && st.height) || (state.net === "mainnet" ? 37989 : 710);
    const lightB = Number(st && st.estimated_light_bytes) || 2 * 1024 * 1024;
    const prunedB = Number(st && st.estimated_pruned_bytes) || (state.net === "mainnet" ? Math.max(21695872, h * 580 + 3145728) : Math.max(35891633, h * 580 + 3145728));
    const archiveB = Number(st && st.estimated_archive_bytes) || (h * 2600 + 4194304);
    if ($("disk-height-pill")) $("disk-height-pill").textContent = "Height " + h.toLocaleString("en-US");
    if ($("disk-light")) $("disk-light").textContent = "~" + fmtBytes(lightB);
    if ($("disk-pruned")) $("disk-pruned").textContent = "~" + fmtBytes(prunedB);
    if ($("disk-archive")) $("disk-archive").textContent = "~" + fmtBytes(archiveB);
    if ($("sb-size")) $("sb-size").textContent = "~" + fmtBytes(prunedB);
  }

  async function syncNetwork(rotate) {
    document.documentElement.setAttribute("data-network", state.net);
    try { localStorage.setItem("veylon.transparency.net.v1", state.net); } catch (_) {}
    window.dispatchEvent(new CustomEvent("veylon:network", { detail: { network: state.net } }));
    const list = loadDoors();
    if (rotate && list.length > 1 && state.activeDoor) {
      const idx = list.indexOf(state.activeDoor);
      if (idx >= 0) {
        const shifted = list.slice(idx + 1).concat(list.slice(0, idx + 1));
        state.doors = shifted;
      }
    }
    if ($("sb-net")) $("sb-net").textContent = state.net === "mainnet" ? "veylon-mainnet" : "veylon-testnet-v3";
    // Capability-aware probing: prefer synced Full Archive doors over pruned nodes
    let bestArchive = null;
    let bestPruned = null;
    await Promise.all(state.doors.slice(0, 12).map(async (door) => {
      try {
        const st = await fetchJson(door + "/api/status", 4500);
        const wantChain = state.net === "mainnet" ? "veylon-mainnet" : "veylon-testnet-v3";
        // A door that answers for the other network must never set this network's height (mainnet door in testnet mode).
        if (st && typeof st.height === "number" && (!st.chain_id || st.chain_id === wantChain)) {
          const isPruned = st.pruned === true || st.storage_mode === "pruned" || st.storage_mode === "light";
          const cand = { door: door, st: st, isPruned: isPruned };
          if (!isPruned) {
            if (!bestArchive || st.height > bestArchive.st.height) bestArchive = cand;
          } else {
            if (!bestPruned || st.height > bestPruned.st.height) bestPruned = cand;
          }
        }
      } catch (_) {}
    }));
    const chosen = bestArchive || bestPruned;
    let status = chosen ? chosen.st : null;
    if (chosen) state.activeDoor = chosen.door;
    if (status) {
      if ($("sb-dot")) $("sb-dot").className = "dot ok";
      if ($("sb-height")) $("sb-height").textContent = Number(status.height).toLocaleString("en-US");
      if ($("sb-state")) $("sb-state").textContent = "Global Mesh · Connected (" + (state.net === "testnet" ? "Veylon Testnet" : "Veylon Mainnet") + ")";
      applyDiskSizes(status);
      renderDoors();
      discoverFromPeers(state.activeDoor);
    } else {
      state.activeDoor = null;
      if ($("sb-dot")) $("sb-dot").className = "dot warn";
      if ($("sb-height")) $("sb-height").textContent = "--";
      if ($("sb-state")) $("sb-state").textContent = "Offline fallback · waiting for public doors";
      applyDiskSizes(null);
      renderDoors();
    }
    updateMinerCmd();
    try { if (document.getElementById("panel-treasury") && !document.getElementById("panel-treasury").hidden && document.getElementById("panel-treasury").classList.contains("on")) loadTreasury(); } catch (_) {}
  }

  async function loadTreasury() {
    const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
    const pill = $("tr-state");
    set("tr-net-pill", state.net === "testnet" ? "Testnet (no real value)" : "Mainnet");
    if (!state.activeDoor) {
      if (pill) pill.textContent = "unavailable";
      set("tr-source", "No node answers yet. Try Discover & Rotate on the Network tab.");
      return;
    }
    const url = state.activeDoor + "/api/treasury";
    try {
      const t = await fetchJson(url, 6000);
      const n = (v) => (typeof v === "number" ? v.toLocaleString("en-US") : "unavailable");
      set("tr-addr", t.address || "unavailable");
      set("tr-balance", n(t.balance));
      set("tr-domain", n(t.domain_payments));
      set("tr-spent", n(t.spent));
      set("tr-burned", n(t.total_burned));
      set("tr-since", n(t.starts_at));
      set("tr-height", n(t.height));
      set("tr-spend", t.can_spend ? "yes" : "no");
      if (pill) pill.textContent = t.active ? "active" : "not active yet";
      const c = t.card || {};
      const hasPrice = typeof c.price_millionths_eur === "number" && c.lane;
      set("tr-card-pill", hasPrice ? "testnet lane" : "not integrated");
      set("tr-card-text", hasPrice
        ? "A purchase lane is configured on this network (testnet only, coins have no value). Purchases so far: " + n(c.purchases) + "."
        : "No price and no payment provider are set on this network, so nobody can buy VEY here yet.");
      set("tr-source", "Source: " + url.replace("https://", "") + " · read " + new Date().toLocaleString("en-GB", { timeZone: "Europe/Sofia" }) + " (Europe/Sofia) · chain " + (t.chain_id || "?"));
    } catch (e) {
      if (pill) pill.textContent = "unavailable";
      set("tr-source", "Could not read " + url.replace("https://", "") + " (" + (e && e.message ? e.message : "error") + ").");
    }
  }

  function switchTab(tab) {
    const valid = ["wallet", "launch", "swap", "treasury", "network", "tools", "settings"];
    const target = valid.includes(tab) ? tab : "wallet";
    document.querySelectorAll(".pane").forEach((el) => el.classList.toggle("on", el.id === "panel-" + target));
    document.querySelectorAll("iframe[data-src]").forEach((f) => {
      if (f.id === target + "-frame" && !f.getAttribute("src")) f.setAttribute("src", f.dataset.src);
    });
    if (target === "treasury") loadTreasury();
    document.querySelectorAll(".nav-btn, .m-btn").forEach((btn) => {
      const on = btn.dataset.tab === target;
      btn.classList.toggle("on", on);
      if (btn.hasAttribute("aria-pressed")) btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  function applyLang(lang) {
    state.lang = lang === "bg" ? "bg" : "en";
    localStorage.setItem("vey.superapp.lang", state.lang);
    document.documentElement.lang = state.lang;
    const dict = I18N[state.lang];
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.dataset.i18n;
      if (dict[key]) el.textContent = dict[key];
    });
    document.querySelectorAll(".lang-btn").forEach((b) => b.classList.toggle("on", b.dataset.lang === state.lang));
  }

  function buildVaultJson() {
    const owner = ($("vault-owner") && $("vault-owner").value.trim()) || "vey1-owner-primary";
    const ben = ($("vault-beneficiary") && $("vault-beneficiary").value.trim()) || "vey1-beneficiary-backup";
    const days = Math.max(1, Math.min(3650, parseInt(($("vault-days") && $("vault-days").value) || "180", 10) || 180));
    const obj = {
      schema: "veylon.vault.intent.v1",
      network: state.net === "mainnet" ? "veylon-mainnet" : "veylon-testnet-v3",
      primary_scheme: "ML-DSA-65",
      recovery_scheme: "SLH-DSA-SHA2-128s",
      owner: owner,
      beneficiary: ben,
      inactivity_days: days,
      inactivity_blocks_est: days * 2880
    };
    if ($("vault-json")) $("vault-json").textContent = JSON.stringify(obj, null, 2);
  }

  function updateCapsule() {
    const raw = ($("vey-input") && $("vey-input").value) || "welcome.vey";
    const clean = raw.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/.vey.*$/, "").replace(/[^a-z0-9-]/g, "") || "welcome";
    const mb = Math.max(0.1, Math.min(10000, parseFloat(($("capsule-mb") && $("capsule-mb").value) || "4") || 4));
    const dataShards = Math.ceil((mb * 1024) / 256);
    const parityShards = Math.max(1, Math.ceil(dataShards * 0.5));
    if ($("vey-resolved-name")) $("vey-resolved-name").textContent = clean + ".vey";
    if ($("vey-resolved-gw")) $("vey-resolved-gw").textContent = clean + ".vey (HoloGate Mesh)";
    if ($("vey-resolved-desc")) {
      $("vey-resolved-desc").textContent =
        "L1 Root: ~1 KB · " + dataShards + " data + " + parityShards + " parity shards (256 KiB BLAKE3 · 1.5x redundancy)";
    }
  }

  function updateMinerCmd() {
    const addr = ($("pool-addr") && $("pool-addr").value.trim()) || "vey1...";
    const door = state.activeDoor || BOOTSTRAP_SEEDS[state.net][0];
    if ($("miner-cmd")) {
      $("miner-cmd").textContent = "veylon-miner --network " + (state.net === "testnet" ? "testnet-v3" : "mainnet") + " --address vey1... --threads 4";
    }
  }

  document.addEventListener("click", (ev) => {
    const tabBtn = ev.target.closest("[data-tab]");
    if (tabBtn) {
      switchTab(tabBtn.dataset.tab);
      return;
    }
    const tabLink = ev.target.closest("[data-tab-link]");
    if (tabLink) {
      ev.preventDefault();
      switchTab(tabLink.dataset.tabLink);
      return;
    }
    const langBtn = ev.target.closest(".lang-btn");
    if (langBtn) {
      applyLang(langBtn.dataset.lang);
      showToast(state.lang === "bg" ? "Езикът е сменен на Български" : "Language set to English");
      return;
    }
    const netBtn = ev.target.closest(".net-btn");
    if (netBtn) {
      state.net = netBtn.dataset.net === "testnet" ? "testnet" : "mainnet";
      localStorage.setItem("vey.superapp.net", state.net);
      syncWalletFrame();
      document.querySelectorAll(".net-btn").forEach((b) => b.classList.toggle("on", b.dataset.net === state.net));
      buildVaultJson();
      syncNetwork(false);
    }
  });

  if ($("btn-treasury-refresh")) $("btn-treasury-refresh").addEventListener("click", loadTreasury);
  if ($("btn-refresh-doors")) $("btn-refresh-doors").addEventListener("click", () => syncNetwork(true));
  if ($("vault-form")) $("vault-form").addEventListener("input", buildVaultJson);
  if ($("pool-addr")) $("pool-addr").addEventListener("input", updateMinerCmd);

  if ($("btn-copy-intent")) {
    $("btn-copy-intent").addEventListener("click", async () => {
      const text = ($("vault-json") && $("vault-json").textContent) || "";
      if (navigator.clipboard && text) {
        await navigator.clipboard.writeText(text);
        showToast("Copied Quantum Vault intent JSON");
      }
    });
  }

  if ($("btn-download-intent")) {
    $("btn-download-intent").addEventListener("click", () => {
      const text = ($("vault-json") && $("vault-json").textContent) || "";
      const blob = new Blob([text], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "veylon-vault-intent.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("Downloaded veylon-vault-intent.json");
    });
  }

  if ($("btn-copy-miner")) {
    $("btn-copy-miner").addEventListener("click", async () => {
      const text = ($("miner-cmd") && $("miner-cmd").textContent) || "";
      if (navigator.clipboard && text) {
        await navigator.clipboard.writeText(text);
        showToast("Copied miner command");
      }
    });
  }

  if ($("vey-browser-form")) {
    $("vey-browser-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      updateCapsule();
      showToast("Updated Holographic Capsule calculation");
    });
  }

  if ($("wallet-name-form")) {
    $("wallet-name-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const q = ($("wallet-name-input") && $("wallet-name-input").value.trim()) || "";
      const out = $("wallet-name-result");
      if (!q || !out) return;
      if (!state.activeDoor) {
        out.textContent = "No live public door connected yet. Try Discover & Rotate on the Network tab.";
        return;
      }
      out.textContent = "Querying " + state.activeDoor.replace("https://", "") + "...";
      try {
        const ep = q.includes("@") ? "/api/handle/" + encodeURIComponent(q) : "/api/domain/" + encodeURIComponent(q);
        const res = await fetchJson(state.activeDoor + ep, 4500);
        out.textContent = JSON.stringify(res, null, 2);
      } catch (e) {
        out.textContent = "Not found or door unreachable (" + (e && e.message ? e.message : "error") + ").";
      }
    });
  }

  if ($("explorer-form")) {
    $("explorer-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const q = ($("explorer-query") && $("explorer-query").value.trim()) || "";
      const out = $("explorer-result");
      if (!q || !out) return;
      if (!state.activeDoor) {
        out.textContent = "No live public door connected yet.";
        return;
      }
      out.textContent = "Searching...";
      try {
        const ep = /^\d+$/.test(q) ? "/api/block/" + q : "/api/account/" + encodeURIComponent(q);
        const res = await fetchJson(state.activeDoor + ep, 4500);
        out.textContent = JSON.stringify(res, null, 2).slice(0, 600);
      } catch (e) {
        out.textContent = "Lookup failed (" + (e && e.message ? e.message : "error") + ").";
      }
    });
  }

  // The wallet window follows the network: Developer Mode (testnet) opens the separate TEST wallet with its own keys
  // and test coins (tVEY); it never opens the real wallet. Leaving testnet brings the real wallet back.
  function syncWalletFrame() {
    const f = $("wallet-frame"); if (!f) return;
    const want = state.net === "testnet" ? "../dev/wallet.html" : "../app/index.html";
    if ((f.getAttribute("src") || "") !== want) f.setAttribute("src", want);
    f.setAttribute("title", state.net === "testnet" ? "Veylon test wallet (tVEY, no value)" : "Veylon wallet");
  }
  syncWalletFrame();

  const hashTab = (window.location.hash || "").replace(/^#/, "");
  if (["wallet", "launch", "swap", "treasury", "network", "tools", "settings"].includes(hashTab)) switchTab(hashTab);
  document.querySelectorAll(".net-btn").forEach((b) => b.classList.toggle("on", b.dataset.net === state.net));
  applyLang(state.lang);
  buildVaultJson();
  updateCapsule();

  syncNetwork(false);
})();

// In Developer Mode the way out of this page leads back to the Developer home, not to the public site.
(function () { try { if (sessionStorage.getItem("vey.dev") === "1") document.querySelectorAll(".sa-back-btn").forEach(function (a) { a.setAttribute("href", "../dev/"); a.removeAttribute("target"); if (a.textContent) a.innerHTML = "&larr; Developer home"; }); } catch (_) {} })();
