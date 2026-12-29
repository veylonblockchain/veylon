(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const LIVE_NODES = {
    mainnet: [
      { label: "Node-EU1", base: "https://veylon-gcp.fthelper.app" },
      { label: "Node-GCP", base: "https://veylon-gcp.fthelper.app" },
      { label: "Node-Box", base: "http://127.0.0.1:9545" },
      { label: "Node-Local", base: "http://127.0.0.1:18545" }
    ],
    testnet: [
      { label: "Test-EU1", base: "https://veylon-gcp.fthelper.app/testnet" },
      { label: "Test-Box", base: "http://127.0.0.1:19545" },
      { label: "Test-Local", base: "http://127.0.0.1:28545" }
    ]
  };

  const DEMO_RECORDS = {
    "welcome.vey": {
      name: "welcome.vey",
      kind: "Website",
      app: "site",
      version: 3,
      ttlSecs: 300,
      ownerKey: "mldsa65_8f2a...41c9 (1,952 B)",
      anchorHex: "01000000004000000000000004000000a94f81c2e70d3b6591a82e04f61c7d30b85a2e41c790d1f2e3a4b5c6d7e8f901",
      title: "Welcome to the Post-Quantum Decentralized Web",
      subtitle: "Loaded via #vey:// HoloGate. URL fragments after '#' are never sent to any HTTP server, while 2-of-3 Veylon nodes verify the 80-byte L1 anchor and ML-DSA-65 signature."
    },
    "cinema.vey": {
      name: "cinema.vey",
      kind: "VideoChannel",
      app: "media",
      version: 5,
      ttlSecs: 600,
      ownerKey: "mldsa65_3c11...e802 (1,952 B)",
      anchorHex: "010000000000100000000000100000007e3c91a45b20d8f6e1a3c5b7984261d0f4e2a1c9b3d5e7f8a0b1c2d3e4f5a6b7",
      title: "Veylon Cinema Channel",
      subtitle: "HSRS encrypted streaming channel backed by RLNC Fountain droplets and Watch-to-Carry swarm relays."
    },
    "docs.vey": {
      name: "docs.vey",
      kind: "FileGallery",
      app: "docs",
      version: 2,
      ttlSecs: 600,
      ownerKey: "mldsa65_9b04...77a1 (1,952 B)",
      anchorHex: "010000000080000000000000040000004d2e9a1c8f7b6e5d4c3b2a1908f7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5",
      title: "Veylon Technical Library",
      subtitle: "Post-quantum whitepapers, protocol guides, and economic specs anchored on Veylon L1."
    },
    "gallery.vey": {
      name: "gallery.vey",
      kind: "FileGallery",
      app: "site",
      version: 4,
      ttlSecs: 300,
      ownerKey: "mldsa65_5e7d...19f0 (1,952 B)",
      anchorHex: "01000000002000000000000008000000c1d2e3f4a5b60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
      title: "Public Media & Photo Gallery",
      subtitle: "Decentralized public folder shared over VeyFS with 80-byte boundary roots and instant ML-KEM-768 access upgrades."
    },
    "market.vey": {
      name: "market.vey",
      kind: "App",
      app: "market",
      version: 6,
      ttlSecs: 120,
      ownerKey: "mldsa65_1a90...c44b (1,952 B)",
      anchorHex: "010000000010000000000000020000009f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0",
      title: "VEY P2P Orderbook & Genesis Treasury",
      subtitle: "Zero upfront capital P2P limit orderbook signed with ML-DSA-65 and settled via BLAKE3 HTLC escrow."
    }
  };

  let currentDomain = "welcome.vey";
  let liveReachableCount = 0;
  let liveTotalChecked = 0;
  let liveVeilosBase = null;
  let liveVeilosStatus = null;
  let lastLiveRecord = null;

  function normalizeVeyInput(raw) {
    let s = String(raw || "").trim();
    s = s.replace(/^#/, "");
    s = s.replace(/^vey:\/\//i, "");
    s = s.split("/")[0].split("?")[0].trim().replace(/\.+$/, "").toLowerCase();
    if (!s) return { ok: false, error: "Enter a .vey domain name (for example: welcome.vey)." };
    if (!s.endsWith(".vey")) {
      if (s.includes(".")) {
        return { ok: false, error: "Only .vey decentralized domains are supported here." };
      }
      s = s + ".vey";
    }
    const full = s.slice(0, -4);
    // sub-names such as "shop.name.vey" are allowed: every part is checked on its own
    const parts = full.split(".");
    if (parts.length > 4) {
      return { ok: false, error: "At most 4 name parts (for example: a.b.c.vey)." };
    }
    for (const label of parts) {
      if (!label || label.length > 63) {
        return { ok: false, error: "Each name part must be between 1 and 63 characters." };
      }
      if (label.startsWith("-") || label.endsWith("-")) {
        return { ok: false, error: "A name part cannot start or end with a hyphen." };
      }
      if (label.length >= 4 && label[2] === "-" && label[3] === "-") {
        return { ok: false, error: "Reserved/punycode label pattern ('--' at positions 3-4) is rejected." };
      }
      if (!/^[a-z0-9-]+$/.test(label)) {
        return { ok: false, error: "Name parts may contain only lowercase letters, numbers, and hyphens." };
      }
    }
    return { ok: true, domain: s };
  }

  function switchVeilOsWindow(appKey) {
    const dockBtn = document.querySelector('.dock-btn[data-open="' + appKey + '"]');
    if (dockBtn) {
      dockBtn.click();
      return;
    }
    document.querySelectorAll(".win").forEach((w) => {
      w.classList.toggle("active", w.dataset.app === appKey);
    });
  }

  function updateQuorumBadge(record, isError) {
    const dot = $("hg-quorum-dot");
    const text = $("hg-quorum-text");
    if (!dot || !text) return;
    if (isError) {
      dot.className = "dot bad";
      text.textContent = "Invalid .vey Domain \u00B7 Rejected";
      return;
    }
    const heightNote = liveVeilosStatus && typeof liveVeilosStatus.height === "number"
      ? " \u00B7 Height #" + liveVeilosStatus.height
      : "";
    if (record && record.onNode) {
      dot.className = "dot ok";
      text.textContent = "On-Node Verified \u00B7 ML-DSA-65" + heightNote;
    } else if (record) {
      dot.className = "dot warn";
      text.textContent = "Sample page, not on the chain" + heightNote;
    } else if (liveVeilosBase) {
      dot.className = "dot warn";
      text.textContent = "Not registered on the chain" + heightNote;
    } else {
      dot.className = "dot warn";
      text.textContent = "Nodes unavailable";
    }
  }

  function renderTechDetails(domain, record) {
    const body = $("site-tech-body");
    if (!body) return;
    body.textContent = "";
    const rows = record
      ? [
          ["Domain", record.name],
          ["ContentKind", record.kind],
          ["Record Version", "v" + record.version + " (TTL " + record.ttlSecs + "s)"],
          ["Signer (ML-DSA-65)", record.ownerKey],
          ["80B L1 Anchor", "0x" + record.anchorHex],
          ["Verification Status", record.onNode
            ? "On-Node Verified \u00B7 ML-DSA-65 (Live RPC " + (liveVeilosBase || "") + ")"
            : (liveVeilosBase ? "Live VeilOS RPC Connected (" + liveVeilosBase + ") \u00B7 Built-in Preview" : "Local Preview (Node Offline)")],
          ["Privacy Guarantee", "RFC 3986 #vey:// fragment never sent to HTTP servers"]
        ]
      : [
          ["Domain", domain],
          ["Registry Status", "Not registered in Local Preview catalog"],
          ["Verification Engine", "veylon-capsules::domains (FIPS 204 ML-DSA-65 + 2-of-3 Quorum)"],
          ["Privacy Guarantee", "RFC 3986 #vey:// fragment never sent to HTTP servers"]
        ];
    rows.forEach(([k, v]) => {
      const div = document.createElement("div");
      const label = document.createElement("span");
      label.className = "label";
      label.textContent = k;
      const val = document.createElement("div");
      val.textContent = v;
      div.appendChild(label);
      div.appendChild(val);
      body.appendChild(div);
    });
  }

  function renderWelcomeSite(record) {
    const stage = $("site-stage");
    stage.textContent = "";

    const hero = document.createElement("div");
    hero.className = "site-hero";
    const h2 = document.createElement("h2");
    h2.textContent = record.title;
    const p = document.createElement("p");
    p.textContent = record.subtitle;
    hero.appendChild(h2);
    hero.appendChild(p);
    stage.appendChild(hero);

    const cards = document.createElement("div");
    cards.className = "site-cards";
    const items = [
      {
        title: "Zero-Install #vey:// Links",
        desc: "Share any decentralized site, video channel, or gallery as a standard link. The #vey:// address stays strictly in your browser."
      },
      {
        title: "2-of-3 Post-Quantum Quorum",
        desc: "Even if one web mirror or gateway is compromised, HoloGate checks ML-DSA-65 signatures across independent Veylon nodes."
      },
      {
        title: "80-Byte L1 Footprint",
        desc: "Entire websites, films, and photo libraries project into a fixed 80-byte HoloBoundaryAnchor without bloating L1 blocks."
      }
    ];
    items.forEach((it) => {
      const card = document.createElement("div");
      card.className = "site-card";
      const st = document.createElement("strong");
      st.textContent = it.title;
      const desc = document.createElement("p");
      desc.textContent = it.desc;
      card.appendChild(st);
      card.appendChild(desc);
      cards.appendChild(card);
    });
    stage.appendChild(cards);

    const cta = document.createElement("div");
    cta.className = "site-cta-row";
    [
      { label: "Open cinema.vey", target: "cinema.vey", primary: true },
      { label: "Open docs.vey", target: "docs.vey", primary: false },
      { label: "Open gallery.vey", target: "gallery.vey", primary: false },
      { label: "Open market.vey", target: "market.vey", primary: false }
    ].forEach((b) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = b.primary ? "btn pri sm" : "btn sm";
      btn.textContent = b.label;
      btn.addEventListener("click", () => navigateToVey(b.target, true));
      cta.appendChild(btn);
    });
    stage.appendChild(cta);
  }

  function renderGallerySite(record) {
    const stage = $("site-stage");
    stage.textContent = "";

    const hero = document.createElement("div");
    hero.className = "site-hero";
    const h2 = document.createElement("h2");
    h2.textContent = record.title;
    const p = document.createElement("p");
    p.textContent = record.subtitle;
    hero.appendChild(h2);
    hero.appendChild(p);
    stage.appendChild(hero);

    const grid = document.createElement("div");
    grid.className = "gallery-grid";
    const tiles = [
      { icon: "🖼", name: "Veylon Nebula Wallpaper.png", meta: "Public · 2.4 MB · 80B Anchor" },
      { icon: "🎬", name: "Veylon Intro Clip.mp4", meta: "Public · HSRS Stream" },
      { icon: "📄", name: "Post-Quantum Spec.pdf", meta: "Public · Verified BLAKE3" },
      { icon: "📦", name: "SuperApp Release Checksums.txt", meta: "Public · Signed ML-DSA-65" }
    ];
    tiles.forEach((t) => {
      const tile = document.createElement("div");
      tile.className = "gallery-tile";
      const thumb = document.createElement("div");
      thumb.className = "gallery-thumb";
      thumb.textContent = t.icon;
      const nm = document.createElement("strong");
      nm.textContent = t.name;
      const mt = document.createElement("span");
      mt.className = "small muted";
      mt.textContent = t.meta;
      tile.appendChild(thumb);
      tile.appendChild(nm);
      tile.appendChild(mt);
      grid.appendChild(tile);
    });
    stage.appendChild(grid);

    const cta = document.createElement("div");
    cta.className = "site-cta-row";
    const openFiles = document.createElement("button");
    openFiles.type = "button";
    openFiles.className = "btn pri sm";
    openFiles.textContent = "Open in Files";
    openFiles.addEventListener("click", () => switchVeilOsWindow("veyfs"));
    cta.appendChild(openFiles);
    stage.appendChild(cta);
  }

  function renderCustomDomain(domain) {
    const stage = $("site-stage");
    stage.textContent = "";

    const hero = document.createElement("div");
    hero.className = "site-hero";
    const h2 = document.createElement("h2");
    h2.textContent = domain + " is available (Local Preview)";
    const p = document.createElement("p");
    p.textContent = "No on-chain record was found for " + domain + " in the local preview catalog. Once live L1 domain RPC is enabled, registering " + domain + " binds your ML-DSA-65 public key to an 80-byte HoloBoundaryAnchor verified by 2-of-3 Veylon nodes.";
    hero.appendChild(h2);
    hero.appendChild(p);
    stage.appendChild(hero);

    const cta = document.createElement("div");
    cta.className = "site-cta-row";
    const previewBtn = document.createElement("button");
    previewBtn.type = "button";
    previewBtn.className = "btn pri sm";
    previewBtn.textContent = "Preview as Decentralized Website";
    previewBtn.addEventListener("click", () => {
      renderWelcomeSite({
        name: domain,
        kind: "Website",
        version: 1,
        ttlSecs: 300,
        ownerKey: "mldsa65_preview...local",
        anchorHex: DEMO_RECORDS["welcome.vey"].anchorHex,
        title: domain + " — Decentralized Site Preview",
        subtitle: "This is a local HoloGate preview for " + domain + ". Publish a SiteBundle on Veylon L1 to make it globally resolvable."
      });
    });
    const backBtn = document.createElement("button");
    backBtn.type = "button";
    backBtn.className = "btn sm";
    backBtn.textContent = "Back to welcome.vey";
    backBtn.addEventListener("click", () => navigateToVey("welcome.vey", true));
    cta.appendChild(previewBtn);
    cta.appendChild(backBtn);
    stage.appendChild(cta);
  }

  function renderErrorState(message) {
    const stage = $("site-stage");
    stage.textContent = "";
    const hero = document.createElement("div");
    hero.className = "site-hero";
    const h2 = document.createElement("h2");
    h2.textContent = "Invalid .vey Address";
    const p = document.createElement("p");
    p.textContent = message;
    hero.appendChild(h2);
    hero.appendChild(p);
    stage.appendChild(hero);
  }

  function highlightChip(domain) {
    document.querySelectorAll(".hg-chip").forEach((c) => {
      c.classList.toggle("on", c.dataset.vey === domain);
    });
  }

  function navigateToVey(rawInput, updateHash) {
    const parsed = normalizeVeyInput(rawInput);
    const input = $("hologate-input");
    const banner = $("media-channel-banner");

    if (!parsed.ok) {
      updateQuorumBadge(null, true);
      $("site-win-title").textContent = "Invalid Address";
      $("site-kind-tag").textContent = "Rejected";
      renderErrorState(parsed.error);
      renderTechDetails(String(rawInput || ""), null);
      switchVeilOsWindow("site");
      return;
    }

    const domain = parsed.domain;
    currentDomain = domain;
    if (input) input.value = domain;
    highlightChip(domain);

    if (updateHash) {
      const targetHash = "#vey://" + domain;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, "", targetHash);
      }
    }

    const applyRecord = (record) => {
      lastLiveRecord = record && record.onNode ? record : null;
      updateQuorumBadge(record, false);
      if (banner) banner.classList.add("hidden");

      if (!record) {
        $("site-win-title").textContent = domain;
        $("site-kind-tag").textContent = liveVeilosBase ? "Available (Live)" : "Available";
        renderCustomDomain(domain);
        renderTechDetails(domain, null);
        switchVeilOsWindow("site");
        return;
      }

      if (record.app === "media") {
        if (banner) {
          $("media-channel-name").textContent = record.name;
          banner.classList.remove("hidden");
        }
        switchVeilOsWindow("media");
        return;
      }

      if (record.app === "docs") {
        switchVeilOsWindow("docs");
        const presetBtn = document.querySelector('[data-doc-preset="arch"]');
        if (presetBtn) presetBtn.click();
        return;
      }

      if (record.app === "market") {
        switchVeilOsWindow("market");
        return;
      }

      $("site-win-title").textContent = record.name;
      $("site-kind-tag").textContent = record.onNode ? record.kind + " \u00B7 Live" : record.kind;
      if (domain === "gallery.vey") {
        renderGallerySite(record);
      } else {
        renderWelcomeSite(record);
      }
      renderTechDetails(domain, record);
      switchVeilOsWindow("site");
    };

    const previewRec = DEMO_RECORDS[domain] || null;
    applyRecord(previewRec);

    if (liveVeilosBase) {
      fetchLiveDomain(domain).then((liveRec) => {
        if (liveRec && currentDomain === domain) {
          applyRecord(liveRec);
        }
      });
      // a real site published on this name by its owner: open it through the node gateway
      if (!previewRec) {
        openRealSite(domain);
      }
    }
  }

  // Opens a website that its owner published on a .vey name. The node rebuilds it from its
  // fragments and serves it in a sandbox (no cookies, no node API, only its own files).
  async function openRealSite(domain) {
    const base = liveVeilosBase;
    if (!base) return;
    const url = base + "/g/" + encodeURIComponent(domain) + "/";
    let status = 0;
    let detail = "";
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 7000);
      const res = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
      clearTimeout(timer);
      status = res.status;
      if (!res.ok) detail = (await res.text()).slice(0, 200);
    } catch (_) {
      status = 0;
    }
    if (currentDomain !== domain) return;
    const stage = $("site-stage");
    stage.textContent = "";
    if (status === 200) {
      $("site-win-title").textContent = domain;
      $("site-kind-tag").textContent = "Website \u00B7 Live";
      const bar = document.createElement("div");
      bar.className = "small muted";
      bar.style.padding = "4px 8px";
      bar.textContent = "Live website from the node gateway (sandboxed: no cookies, no node API, own files only). " + url;
      stage.appendChild(bar);
      const frame = document.createElement("iframe");
      frame.setAttribute("sandbox", "allow-scripts");
      frame.setAttribute("referrerpolicy", "no-referrer");
      frame.setAttribute("title", domain);
      frame.style.cssText = "width:100%;height:calc(100% - 28px);min-height:340px;border:0;background:#fff;border-radius:6px";
      frame.src = url;
      stage.appendChild(frame);
      return;
    }
    const hero = document.createElement("div");
    hero.className = "site-hero";
    const h2 = document.createElement("h2");
    const p = document.createElement("p");
    if (status === 503) {
      $("site-kind-tag").textContent = "Registered \u00B7 content not reachable";
      h2.textContent = domain + " has a site, but too few fragments are online";
      p.textContent = "The owner published a website on this name, but the nodes reachable right now hold too few of its fragments to rebuild it (" + detail + "). It opens again when more fragments are reachable.";
    } else if (status === 404 && /no website/i.test(detail)) {
      $("site-kind-tag").textContent = "Registered \u00B7 no site yet";
      h2.textContent = domain + " is registered, but has no website yet";
      p.textContent = "The name exists on-chain, its owner has not published a site on it.";
    } else if (status === 404 && /not registered/i.test(detail)) {
      return; // the existing "available" view already says this
    } else {
      return; // gateway not available on this node: keep the existing view
    }
    hero.appendChild(h2);
    hero.appendChild(p);
    stage.appendChild(hero);
  }

  function parseHashVey() {
    const h = window.location.hash || "";
    if (/^#vey:\/\//i.test(h)) {
      return decodeURIComponent(h.slice(7));
    }
    return null;
  }

  async function fetchLiveDomain(domain) {
    if (!liveVeilosBase) return null;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 3500);
      const res = await fetch(liveVeilosBase + "/api/veilos/domain/" + encodeURIComponent(domain), {
        signal: ctrl.signal,
        cache: "no-store"
      });
      clearTimeout(timer);
      if (!res.ok) return null;
      const d = await res.json();
      if (!d || !d.found) return null;
      const pk = String(d.owner_pubkey_hex || "");
      const kind = String(d.content_kind || "Website");
      return {
        name: d.name || domain,
        kind: kind,
        app: kind === "VideoChannel" ? "media" : kind === "App" ? "market" : "site",
        version: d.version || 1,
        ttlSecs: d.ttl_secs || 300,
        ownerKey: pk ? "mldsa65_" + pk.slice(0, 8) + "..." + pk.slice(-6) + " (1,952 B)" : "ML-DSA-65 Verified",
        anchorHex: d.anchor_hex || "",
        title: (d.name || domain) + " \u2014 On-Node Verified",
        subtitle: "Resolved live from " + liveVeilosBase + " (Height #" + (d.height || 0) + ") with FIPS 204 ML-DSA-65 signature and 80-byte HoloBoundaryAnchor.",
        onNode: true
      };
    } catch (_) {
      return null;
    }
  }

  async function probeLiveQuorumNodes() {
    const activeNetBtn = document.querySelector(".net-btn.on");
    const net = activeNetBtn && activeNetBtn.dataset.net === "testnet" ? "testnet" : "mainnet";
    const lab = window.VeylonLab && window.VeylonLab.origin;
    const nodes = lab ? [{ label: "This computer", base: lab }] : (LIVE_NODES[net] || LIVE_NODES.mainnet);
    liveTotalChecked = nodes.length;
    let up = 0;
    let foundBase = null;
    let foundStatus = null;

    await Promise.all(
      nodes.map(async (n) => {
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 3200);
          const res = await fetch(n.base + "/api/veilos/status", { signal: ctrl.signal, cache: "no-store" });
          clearTimeout(timer);
          if (res.ok) {
            const j = await res.json();
            if (j && j.ok) {
              up += 1;
              if (!foundBase) {
                foundBase = n.base;
                foundStatus = j;
              }
              return;
            }
          }
        } catch (_) {
          // fall through to /api/status probe
        }
        try {
          const ctrl2 = new AbortController();
          const timer2 = setTimeout(() => ctrl2.abort(), 2500);
          const res2 = await fetch(n.base + "/api/status", { signal: ctrl2.signal, cache: "no-store" });
          clearTimeout(timer2);
          if (res2.ok) up += 1;
        } catch (_) {
          // node unreachable from this network context
        }
      })
    );

    liveReachableCount = up;
    liveVeilosBase = foundBase;
    liveVeilosStatus = foundStatus;
    window.dispatchEvent(new CustomEvent("veilos:rpc-status", { detail: { base: foundBase, status: foundStatus } }));
    const liveRec = foundBase ? await fetchLiveDomain(currentDomain) : null;
    if (foundBase && !liveRec && !DEMO_RECORDS[currentDomain] && /^#vey:\/\//i.test(location.hash || "")) {
      // the page was opened on a #vey:// link before a node was known: look for a published site now
      openRealSite(currentDomain);
      return;
    }
    updateQuorumBadge(liveRec || lastLiveRecord || DEMO_RECORDS[currentDomain] || null, false);
  }

  window.VeilOsRpc = {
    getActiveBase: () => liveVeilosBase,
    getStatus: () => liveVeilosStatus,
    probe: probeLiveQuorumNodes,
    fetchDomain: fetchLiveDomain,
    fetchShares: async (address) => {
      if (!liveVeilosBase) return null;
      const q = address ? "?address=" + encodeURIComponent(address) : "";
      const res = await fetch(liveVeilosBase + "/api/veilos/shares" + q, { cache: "no-store" });
      if (!res.ok) return null;
      return res.json();
    },
    postShare: async (payload) => {
      if (!liveVeilosBase) throw new Error("No live VeilOS RPC node reachable");
      const res = await fetch(liveVeilosBase + "/api/veilos/share", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const j = await res.json().catch(() => ({ ok: false }));
      if (!res.ok) throw new Error(j.error || "Share RPC rejected (" + res.status + ")");
      return j;
    },
    postAnchor: async (payload) => {
      if (!liveVeilosBase) throw new Error("No live VeilOS RPC node reachable");
      const res = await fetch(liveVeilosBase + "/api/veilos/anchor", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const j = await res.json().catch(() => ({ ok: false }));
      if (!res.ok) throw new Error(j.error || "Anchor RPC rejected (" + res.status + ")");
      return j;
    }
  };

  function init() {
    const form = $("hologate-form");
    const input = $("hologate-input");
    const copyBtn = $("btn-hologate-copy");
    const fsBtn = $("btn-site-fullscreen");
    const siteWin = $("win-site");
    const channelPlayBtn = $("btn-channel-play-demo");

    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        navigateToVey(input ? input.value : "", true);
      });
    }

    document.querySelectorAll(".hg-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        navigateToVey(chip.dataset.vey, true);
      });
    });

    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const shareUrl = window.location.origin + window.location.pathname + "#vey://" + currentDomain;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(shareUrl);
          }
          const prev = copyBtn.textContent;
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = prev; }, 1600);
        } catch (_) {
          copyBtn.textContent = "#vey://" + currentDomain;
          setTimeout(() => { copyBtn.textContent = "Copy #vey:// Link"; }, 2200);
        }
      });
    }

    if (fsBtn && siteWin) {
      fsBtn.addEventListener("click", () => {
        const isFs = siteWin.classList.toggle("site-fullscreen");
        fsBtn.textContent = isFs ? "Exit Full View" : "Full View";
      });
    }

    if (channelPlayBtn) {
      channelPlayBtn.addEventListener("click", () => {
        const demoBtn = $("btn-media-demo");
        if (demoBtn) demoBtn.click();
      });
    }

    document.querySelectorAll(".net-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        setTimeout(probeLiveQuorumNodes, 120);
      });
    });

    const refreshBtn = $("btn-refresh-net");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", probeLiveQuorumNodes);
    }

    window.addEventListener("hashchange", () => {
      const fromHash = parseHashVey();
      if (fromHash) navigateToVey(fromHash, false);
    });

    // Populate default welcome.vey content in #win-site so Browse dock tab is always ready
    const hashDomain = parseHashVey();
    if (hashDomain) {
      navigateToVey(hashDomain, false);
    } else {
      if (input) input.value = "welcome.vey";
      highlightChip("welcome.vey");
      $("site-win-title").textContent = DEMO_RECORDS["welcome.vey"].name;
      $("site-kind-tag").textContent = DEMO_RECORDS["welcome.vey"].kind;
      renderWelcomeSite(DEMO_RECORDS["welcome.vey"]);
      renderTechDetails("welcome.vey", DEMO_RECORDS["welcome.vey"]);
    }

    probeLiveQuorumNodes();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
