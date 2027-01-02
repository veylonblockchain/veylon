/* Veylon Hybrid P2P Auto-Failover & WebRTC Mesh (v3.0.13)
 * Zero-dependency, strict-CSP module for Browser, Explorer, VeilOS, SuperApp & PWA.
 * Works both WITH and WITHOUT veylon.fthelper.app via parallel multi-node race,
 * /api/mesh/peers discovery, localStorage peer caching, and direct WebRTC DataChannels.
 */
(function (root) {
  "use strict";

  const MESH_VERSION = "3.0.51";
  const CACHE_PREFIX = "veylon.mesh.peers.v1.";
  const CUSTOM_PREFIX = "veylon.mesh.custom.v1.";
  const MAX_CACHED_PEERS = 24;

  const IS_LOCAL_HOST =
    typeof location !== "undefined" &&
    (/^(127\.|localhost$|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[::1\]$)/.test(location.hostname) ||
      location.protocol === "file:");

  // A page opened on this computer with ?cap= or ?testchain= pointing at 127.0.0.1
  // talks only to that node. It must not race the public doors.
  (function pinLab() {
    if (!IS_LOCAL_HOST || typeof location === "undefined") return;
    const raw = new URLSearchParams(location.search).get("cap") || new URLSearchParams(location.search).get("testchain");
    if (!raw) return;
    try {
      const u = new URL(raw);
      if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") return;
      root.VeylonLab = { origin: u.origin };
    } catch (_) {}
  })();

  // No fixed "main" nodes for Mainnet: every door is equal. The list of known doors is read at
  // run time from the published seed list, then grows from /api/mesh/peers and the local cache.
  // Testnet (developer only) keeps its single door.
  const DEFAULT_SEEDS = {
    mainnet: [],
    testnet: [
      "https://veylon-gcp.fthelper.app/testnet"
    ]
  };
  const PUBLISHED_FALLBACK = "https://aegisai-sol.github.io/veylon-site/seeds-mainnet.json";
  const SCRIPT_SRC = (typeof document !== "undefined" && document.currentScript && document.currentScript.src) || "";

  const LOCAL_SEEDS = {
    mainnet: ["http://127.0.0.1:9545", "http://127.0.0.1:18545"],
    testnet: ["http://127.0.0.1:19545", "http://127.0.0.1:28545"]
  };

  const state = {
    activeEndpoint: { mainnet: null, testnet: null },
    lastRace: { mainnet: null, testnet: null },
    published: { mainnet: [], testnet: [] },
    healthy: { mainnet: [], testnet: [] },
    webrtcPeers: new Map()
  };

  function shuffle(arr) {
    const b = arr.slice();
    for (let i = b.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      const t = b[i]; b[i] = b[j]; b[j] = t;
    }
    return b;
  }

  function normalizeOrigin(url) {
    if (!url || typeof url !== "string") return null;
    let s = url.trim().replace(/\/+$/, "");
    if (!s) return null;
    if (s.startsWith("wss://")) s = "https://" + s.slice(6);
    if (s.startsWith("ws://")) s = "http://" + s.slice(5);
    if (!/^https?:\/\//i.test(s)) return null;
    try {
      const u = new URL(s);
      if (u.hostname.endsWith(".trycloudflare.com")) return null;
      if (typeof location !== "undefined" && location.protocol === "https:" && u.protocol === "http:") {
        if (!/^(127\.0\.0\.1|localhost|\[::1\])$/.test(u.hostname)) return null;
      }
      // keep a path prefix such as /testnet: it selects the chain behind one door
      const prefix = u.pathname.replace(/\/p2p(\/ws)?\/*$/, "").replace(/\/+$/, "");
      return u.origin + (/^\/[A-Za-z0-9._~\/-]*$/.test(prefix) ? prefix : "");
    } catch (_) {
      return null;
    }
  }

  function readList(key) {
    try {
      const raw = localStorage.getItem(key);
      if (!raw) return [];
      const arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr.map(normalizeOrigin).filter(Boolean) : [];
    } catch (_) {
      return [];
    }
  }

  function writeList(key, urls) {
    try {
      const unique = Array.from(new Set(urls.map(normalizeOrigin).filter(Boolean))).slice(0, MAX_CACHED_PEERS);
      localStorage.setItem(key, JSON.stringify(unique));
      return unique;
    } catch (_) {
      return [];
    }
  }

  function getCachedPeers(net) {
    const n = net === "testnet" ? "testnet" : "mainnet";
    return readList(CACHE_PREFIX + n);
  }

  function saveCachedPeers(net, urls) {
    const n = net === "testnet" ? "testnet" : "mainnet";
    const merged = getCachedPeers(n).concat(urls || []);
    return writeList(CACHE_PREFIX + n, merged);
  }

  function addCustomNode(net, url) {
    const n = net === "testnet" ? "testnet" : "mainnet";
    const norm = normalizeOrigin(url);
    if (!norm) return false;
    const cur = readList(CUSTOM_PREFIX + n);
    if (!cur.includes(norm)) cur.unshift(norm);
    writeList(CUSTOM_PREFIX + n, cur);
    return true;
  }

  function getCandidates(net, extraSeeds) {
    if (root.VeylonLab && root.VeylonLab.origin) return [root.VeylonLab.origin];
    const n = net === "testnet" ? "testnet" : "mainnet";
    const list = [];
    if (state.activeEndpoint[n]) list.push(state.activeEndpoint[n]);
    list.push(...readList(CUSTOM_PREFIX + n));
    if (IS_LOCAL_HOST) list.push(...(LOCAL_SEEDS[n] || []));
    list.push(...shuffle(state.published[n] || []));
    list.push(...(DEFAULT_SEEDS[n] || []));
    list.push(...shuffle(getCachedPeers(n)));
    if (Array.isArray(extraSeeds)) list.push(...extraSeeds);
    return Array.from(new Set(list.map(normalizeOrigin).filter(Boolean)));
  }

  async function fetchJson(url, timeoutMs, init) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs || 2500);
    try {
      const opts = Object.assign({ cache: "no-store", signal: ctrl.signal }, init || {});
      const res = await fetch(url, opts);
      if (!res.ok) throw new Error("HTTP " + res.status);
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  }

  let publishedPromise = null;
  // Reads the published list of doors (same site first, then the public copy) once per page.
  function loadPublished() {
    if (publishedPromise) return publishedPromise;
    const urls = [];
    if (SCRIPT_SRC) {
      try { urls.push(new URL("../seeds-mainnet.json", SCRIPT_SRC).href); } catch (_) {}
    }
    urls.push(PUBLISHED_FALLBACK);
    publishedPromise = (async () => {
      for (const u of Array.from(new Set(urls))) {
        try {
          const j = await fetchJson(u, 4000);
          const raw = [].concat(Array.isArray(j && j.endpoints) ? j.endpoints : [], Array.isArray(j && j.peers) ? j.peers : []);
          const list = Array.from(new Set(raw.map(normalizeOrigin).filter(Boolean)));
          if (list.length) {
            state.published.mainnet = list;
            saveCachedPeers("mainnet", list);
            return list;
          }
        } catch (_) {}
      }
      return [];
    })();
    return publishedPromise;
  }

  async function discoverPeers(net, origin) {
    const n = net === "testnet" ? "testnet" : "mainnet";
    const base = normalizeOrigin(origin);
    if (!base) return [];
    const found = [];
    try {
      const j = await fetchJson(base + "/api/mesh/peers", 2500);
      if (j && Array.isArray(j.peers)) {
        for (const p of j.peers) {
          const h = normalizeOrigin((p && (p.https || p.addr)) || "");
          if (h) found.push(h);
        }
      }
    } catch (_) {
      try {
        const j2 = await fetchJson(base + "/api/peers", 2500);
        if (j2 && j2.discovery && Array.isArray(j2.discovery.nodes)) {
          for (const nd of j2.discovery.nodes) {
            if (nd && nd.connected !== false && nd.addr) {
              const h = normalizeOrigin(nd.addr);
              if (h) found.push(h);
            }
          }
        }
      } catch (_) {}
    }
    if (found.length) saveCachedPeers(n, found);
    return Array.from(new Set(found));
  }

  async function raceNodes(opts) {
    const o = opts || {};
    const net = o.net === "testnet" ? "testnet" : "mainnet";
    const timeoutMs = typeof o.timeoutMs === "number" ? o.timeoutMs : 4500;
    if (net === "mainnet" && !(root.VeylonLab && root.VeylonLab.origin)) {
      await Promise.race([loadPublished().catch(() => []), new Promise((r) => setTimeout(r, 3500))]);
    }
    const candidates = getCandidates(net, o.extraSeeds);
    const wantChain = net === "testnet" ? "veylon-testnet-v3" : "veylon-mainnet";
    const wantGenesis = o.requireGenesis || null;
    const started = Date.now();

    const probes = candidates.slice(0, 16).map(async (ep) => {
      const t0 = Date.now();
      try {
        const data = await fetchJson(ep + "/api/status", timeoutMs);
        if (!data || data.loading === true) return null;
        if (!(root.VeylonLab && root.VeylonLab.origin) && data.chain_id && data.chain_id !== wantChain) return null;
        if (wantGenesis && data.genesis_hash && data.genesis_hash !== wantGenesis) return null;
        const height = typeof data.height === "number" ? data.height : 0;
        const pruned = data.pruned === true || data.storage_mode === "pruned" || data.storage_mode === "light";
        return {
          endpoint: ep,
          status: data,
          height: height,
          pruned: pruned,
          latencyMs: Date.now() - t0
        };
      } catch (_) {
        return null;
      }
    });

    const settled = (await Promise.all(probes)).filter(Boolean);
    if (!settled.length) {
      return {
        ok: false,
        endpoint: null,
        status: null,
        height: 0,
        peers: 0,
        healthyCount: 0,
        triedCount: candidates.length,
        discoveredCount: getCachedPeers(net).length,
        latencyMs: Date.now() - started
      };
    }

    // Prefer highest height; break near-ties (<= 2 blocks) in favor of archive nodes, then lowest latency.
    settled.sort((a, b) => {
      if (Math.abs(b.height - a.height) > 2) return b.height - a.height;
      if (a.pruned !== b.pruned) return a.pruned ? 1 : -1;
      return a.latencyMs - b.latencyMs;
    });

    const best = settled[0];
    state.activeEndpoint[net] = best.endpoint;
    state.healthy[net] = settled.map((s) => s.endpoint);
    saveCachedPeers(net, settled.map((s) => s.endpoint));

    // Opportunistically refresh peers from /api/mesh/peers in the background
    discoverPeers(net, best.endpoint).catch(() => {});

    const result = {
      ok: true,
      endpoint: best.endpoint,
      status: best.status,
      height: best.height,
      peers: typeof best.status.peers === "number" ? best.status.peers : 0,
      healthyCount: settled.length,
      triedCount: candidates.length,
      discoveredCount: Math.max(settled.length, getCachedPeers(net).length),
      latencyMs: best.latencyMs
    };
    state.lastRace[net] = result;
    return result;
  }

  async function fetchWithFailover(path, opts) {
    const o = opts || {};
    const net = o.net === "testnet" ? "testnet" : "mainnet";
    const timeoutMs = o.timeoutMs || 5000;
    const init = o.init || {};
    const cur = state.activeEndpoint[net];
    if (cur) {
      try {
        return await fetchJson(cur + path, timeoutMs, init);
      } catch (_) {
        state.activeEndpoint[net] = null;
      }
    }
    const raced = await raceNodes({ net: net, extraSeeds: o.extraSeeds });
    if (!raced.ok || !raced.endpoint) {
      throw new Error("No healthy Veylon mesh nodes reachable");
    }
    // try the best door first, then the next healthy ones, so one slow door never blocks the page
    const order = [raced.endpoint].concat((state.healthy[net] || []).filter((e) => e !== raced.endpoint)).slice(0, 3);
    let lastErr = null;
    for (const ep of order) {
      try {
        const out = await fetchJson(ep + path, timeoutMs, init);
        state.activeEndpoint[net] = ep;
        return out;
      } catch (e) {
        lastErr = e;
      }
    }
    throw lastErr || new Error("No healthy Veylon mesh nodes reachable");
  }

  /**
   * Direct browser-to-browser WebRTC DataChannel P2P link.
   * Uses any live node's /api/mesh/signal ONLY for the initial 1-second SDP/ICE handshake.
   * Once open, peers communicate directly even if all HTTP gateways go offline.
   */
  async function connectPeer(opts) {
    if (typeof RTCPeerConnection === "undefined") {
      throw new Error("WebRTC RTCPeerConnection is not available in this browser");
    }
    const o = opts || {};
    const net = o.net === "testnet" ? "testnet" : "mainnet";
    const peerId = String(o.peerId || ("vey-" + Math.random().toString(36).slice(2, 10)));
    const targetPeerId = String(o.targetPeerId || "").trim();
    if (!targetPeerId) throw new Error("targetPeerId is required");

    let signalBase = normalizeOrigin(o.signalEndpoint || state.activeEndpoint[net]);
    if (!signalBase) {
      const raced = await raceNodes({ net: net });
      signalBase = raced.endpoint;
    }
    if (!signalBase) throw new Error("No live signaling node available for initial WebRTC handshake");

    const pc = new RTCPeerConnection({
      iceServers: o.iceServers || [{ urls: "stun:stun.l.google.com:19302" }]
    });

    const emitState = (st) => {
      if (typeof o.onState === "function") o.onState(st, { peerId, targetPeerId, signalBase });
    };

    const sendSignal = async (kind, payload) => {
      await fetchJson(signalBase + "/api/mesh/signal", 4000, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ from: peerId, to: targetPeerId, kind: kind, payload: payload })
      });
    };

    let dc = null;
    let pollTimer = null;
    let closed = false;

    const attachChannel = (channel) => {
      dc = channel;
      dc.onopen = () => {
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        emitState("connected-p2p");
      };
      dc.onclose = () => emitState("closed");
      dc.onmessage = (ev) => {
        if (typeof o.onMessage === "function") {
          let parsed = ev.data;
          try { parsed = JSON.parse(ev.data); } catch (_) {}
          o.onMessage(parsed, targetPeerId);
        }
      };
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        sendSignal("ice", ev.candidate.toJSON ? ev.candidate.toJSON() : ev.candidate).catch(() => {});
      }
    };

    if (o.initiator !== false) {
      attachChannel(pc.createDataChannel("veylon-mesh", { ordered: true }));
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await sendSignal("offer", { type: offer.type, sdp: offer.sdp });
      emitState("signaling-offer-sent");
    } else {
      pc.ondatachannel = (ev) => attachChannel(ev.channel);
      emitState("signaling-waiting-offer");
    }

    const pollOnce = async () => {
      if (closed) return;
      try {
        const res = await fetchJson(
          signalBase + "/api/mesh/signal?peer_id=" + encodeURIComponent(peerId),
          3500
        );
        const msgs = (res && Array.isArray(res.messages)) ? res.messages : [];
        for (const m of msgs) {
          if (!m || m.from !== targetPeerId) continue;
          if (m.kind === "offer" && m.payload && m.payload.sdp) {
            await pc.setRemoteDescription(new RTCSessionDescription(m.payload));
            const answer = await pc.createAnswer();
            await pc.setLocalDescription(answer);
            await sendSignal("answer", { type: answer.type, sdp: answer.sdp });
            emitState("signaling-answer-sent");
          } else if (m.kind === "answer" && m.payload && m.payload.sdp) {
            await pc.setRemoteDescription(new RTCSessionDescription(m.payload));
            emitState("signaling-answer-applied");
          } else if (m.kind === "ice" && m.payload) {
            await pc.addIceCandidate(new RTCIceCandidate(m.payload)).catch(() => {});
          }
        }
      } catch (_) {}
    };

    pollTimer = setInterval(pollOnce, 1200);
    setTimeout(() => {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    }, 60000);

    const handle = {
      peerId: peerId,
      targetPeerId: targetPeerId,
      send: (obj) => {
        if (!dc || dc.readyState !== "open") return false;
        dc.send(typeof obj === "string" ? obj : JSON.stringify(obj));
        return true;
      },
      close: () => {
        closed = true;
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        try { if (dc) dc.close(); } catch (_) {}
        try { pc.close(); } catch (_) {}
        state.webrtcPeers.delete(targetPeerId);
      }
    };
    state.webrtcPeers.set(targetPeerId, handle);
    return handle;
  }

  root.VeylonMesh = {
    MESH_VERSION: MESH_VERSION,
    getCandidates: getCandidates,
    getCachedPeers: getCachedPeers,
    saveCachedPeers: saveCachedPeers,
    addCustomNode: addCustomNode,
    discoverPeers: discoverPeers,
    raceNodes: raceNodes,
    fetchWithFailover: fetchWithFailover,
    connectPeer: connectPeer,
    loadPublished: loadPublished,
    getActiveEndpoint: (net) => state.activeEndpoint[net === "testnet" ? "testnet" : "mainnet"],
    getActiveBase: (net) => state.activeEndpoint[net === "testnet" ? "testnet" : "mainnet"],
    getLastRace: (net) => state.lastRace[net === "testnet" ? "testnet" : "mainnet"]
  };
  if (typeof fetch === "function") loadPublished().catch(() => {});
})(typeof window !== "undefined" ? window : globalThis);
