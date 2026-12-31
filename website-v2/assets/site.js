// Veylon v2 site core: header + status bar, Developer Mode, node (RPC) connection with failover,
// OS detection, footer. No external libraries, no trackers.
'use strict';
const VEY_SCRIPT = document.currentScript || document.querySelector('script[src*="site.js"]');
// A page that names its network keeps it. A page that does not (dashboard, forge, pool, DEX) follows the node
// that serves it: mainnet, unless a node on a test chain marked the page (meta "veylon-network").
const VEY_TAG = document.querySelector('meta[name="veylon-network"]');
const VEY_PAGE_NET = (VEY_TAG && VEY_TAG.content) || (VEY_SCRIPT && VEY_SCRIPT.dataset.net) || 'mainnet';
const VEY = {cfg: null, endpoint: null, bad: new Set(), pruned: new Set(), tried: [], root: (VEY_SCRIPT && VEY_SCRIPT.dataset.root) || './', net: VEY_PAGE_NET === 'mainnet' ? 'mainnet' : 'testnet'};
// Keep every page on the newest published version (see sw.js).
if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register(VEY.root + 'sw.js', {updateViaCache: 'none'}).catch(() => {});
// Developer switch, only on this computer: `?testchain=http://127.0.0.1:PORT` points the wallet at a local test chain.
VEY.testchain = ['localhost', '127.0.0.1'].includes(location.hostname) ? new URLSearchParams(location.search).get('testchain') : null;
const veyRpcKey = () => VEY.net === 'mainnet' ? 'vey.rpc.mainnet' : 'vey.rpc';
// There is no Simple/Advanced switch: the technical details belong to Developer Mode only (this tab, confirmed once).
VEY.mode = sessionStorage.getItem('vey.dev') === '1' ? 'adv' : 'simple';
try { if (VEY.mode === 'simple' && localStorage.getItem('vey.mode') === 'adv') localStorage.setItem('vey.mode', 'simple'); } catch (_) {}
async function veyCfg() {
  if (!VEY.cfg) VEY.cfg = await fetch(VEY.root + 'network.json', {cache: 'no-store'}).then(r => r.json());
  return VEY.cfg;
}
function veySetMode(m, fromUser) {
  VEY.mode = m; localStorage.setItem('vey.mode', m);
  if (m !== 'adv') { try { sessionStorage.removeItem('vey.dev'); } catch (_) {} }
  document.documentElement.setAttribute('data-dev', (m === 'adv' || sessionStorage.getItem('vey.dev') === '1') ? 'on' : 'off');
  document.body.classList.toggle('mode-adv', m === 'adv');
  document.querySelectorAll('.mode button').forEach(b => b.classList.toggle('on', b.dataset.m === m));
  if (fromUser) {
    const targetNet = m === 'adv' ? 'testnet' : 'mainnet';
    try { localStorage.setItem('veylon.network', targetNet); localStorage.setItem('veylon.transparency.net.v1', targetNet); } catch (_) {}
    if (window.VeylonTransparency && typeof window.VeylonTransparency.setNetwork === 'function') {
      window.VeylonTransparency.setNetwork(targetNet);
    } else {
      window.dispatchEvent(new CustomEvent('veylon-network-change', { detail: { net: targetNet } }));
    }
  }
  document.dispatchEvent(new CustomEvent('vey-mode', {detail: m}));
}
// Primary pages (the same seven are the nodes of the home orb); the rest sit under "More".
const VEY_NAV = [['wallet/', 'Wallet'], ['wallet/#dex', 'DEX'], ['wallet/#launch', 'Launch'], ['wallet/#domains', 'Domains'], ['explorer.html', 'Explorer'], ['pool.html', 'Mine'], ['veilos/', 'VeilOS'], ['download.html', 'Download']];
const VEY_MORE = [['home.html', 'Home'], ['market.html', 'Market (coming soon)'], ['launchpad.html', 'L2 Launchpad (test arena)'], ['holographic.html', 'Storage'], ['accept.html', 'Accept VEY'], ['tools.html', 'Tools'], ['veilos-guide.html', 'VeilOS guide'], ['technology.html', 'Technology'], ['compare.html', 'Compare'], ['numbers.html', 'Numbers'], ['whitepaper.html', 'Whitepaper'], ['forge.html', 'Forge'], ['operators.html', 'Run a node'], ['roadmap.html', 'Roadmap'], ['rwa.html', 'RWA'], ['docs.html', 'Docs'], ['review.html', 'Security']];
function veyHeader(active) {
  const R = VEY.root;
  const sb = document.createElement('div'); sb.className = 'statusbar';
  sb.innerHTML = VEY.net === 'mainnet' ? `<div class="wrap"><span class="st-ok"><span class="dot ok"></span>Mainnet live</span>
    <span class="st-live" id="vey-live">node: checking&hellip;</span></div>` : `<div class="wrap"><span class="st-test"><span class="dot warn"></span>Testnet &middot; coins have no value</span>
    <span class="st-main">Mainnet is a separate network</span><span class="st-live" id="vey-live">node: checking&hellip;</span></div>`;
  const h = document.createElement('header'); h.className = 'top';
  const link = ([u, t]) => `<a href="${R}${u}" class="${active === u ? 'on' : ''}">${t}</a>`;
  const inMore = active !== 'home.html' && VEY_MORE.some(m => m[0] === active);
  h.innerHTML = `<div class="wrap"><a class="brand" href="${R}home.html"><img src="${R}assets/logo-512.png" alt="" width="28" height="28">Veylon Blockchain</a>
    <button class="burger" aria-label="Menu" aria-expanded="false">&#9776;</button>
    <nav class="main">${VEY_NAV.map(link).join('')}<button type="button" class="devtop" title="Free test coins on a separate test network">Developer Mode</button>
    <div class="more"><button type="button" aria-haspopup="true" aria-expanded="false" class="${inMore ? 'on' : ''}">More &#9662;</button><div class="menu">${VEY_MORE.map(link).join('')}</div></div>
    <span class="socials"><a class="tglink" href="https://t.me/veyloncommunity" target="_blank" rel="noopener noreferrer" title="Veylon on Telegram" aria-label="Veylon on Telegram (opens in a new tab)"><svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path fill="currentColor" d="M21.9 4.3 18.7 19.5c-.2 1-.9 1.3-1.7.8l-4.8-3.5-2.3 2.2c-.3.3-.5.5-1 .5l.3-4.9 8.9-8c.4-.3-.1-.5-.6-.2L6.5 13.3 1.8 11.8c-1-.3-1-1 .2-1.5L20.3 3.2c.9-.3 1.6.2 1.6 1.1z"/></svg></a><a class="tglink xlink" href="https://x.com/VeylonVEY" target="_blank" rel="noopener noreferrer" title="Veylon on X (@VeylonVEY)" aria-label="Veylon on X, @VeylonVEY (opens in a new tab)"><img src="${R}assets/x-logo.svg" alt="" width="15" height="15"></a></span>
    <form class="hsearch" action="${R}explorer.html" role="search"><input name="q" type="search" placeholder="Block, tx, address, name.vey" aria-label="Search the chain" autocomplete="off" spellcheck="false"></form></nav></div>`;
  document.body.prepend(h); document.body.prepend(sb);
  // Inside an unlocked wallet the page is shown under the wallet's own back bar.
  if (window.name === 'vey-inapp' && window.parent !== window) document.documentElement.classList.add('in-wallet');
  // A back arrow on every page but the start page (the wallet has its own).
  else if (active !== 'home.html' && active !== 'wallet/') {
    const back = document.createElement('button'); back.type = 'button'; back.className = 'hback'; back.textContent = '\u2190'; back.setAttribute('aria-label', 'Back');
    back.onclick = () => { if (window.navigation ? navigation.canGoBack : history.length > 1) history.back(); else location.href = R + 'home.html'; };
    h.querySelector('.wrap').prepend(back);
  }
  const nav = h.querySelector('nav'), bg = h.querySelector('.burger'), more = h.querySelector('.more'), mb = more.querySelector('button');
  // The phone menu must end above the bottom bar and the browser's own bars, so its last item can be scrolled to.
  const fitMenu = () => {
    if (!nav.classList.contains('open') || getComputedStyle(bg).display === 'none') { nav.style.maxHeight = ''; return; }
    const bar = document.querySelector('.tabbar'), seen = window.visualViewport ? visualViewport.height : innerHeight;
    nav.style.maxHeight = Math.max(160, seen - nav.getBoundingClientRect().top - (bar ? bar.offsetHeight : 0)) + 'px';
  };
  bg.onclick = () => { nav.classList.toggle('open'); bg.setAttribute('aria-expanded', nav.classList.contains('open')); fitMenu(); };
  addEventListener('resize', fitMenu); addEventListener('scroll', fitMenu, {passive: true});
  if (window.visualViewport) visualViewport.addEventListener('resize', fitMenu);
  const closeMore = () => { more.classList.remove('open'); mb.setAttribute('aria-expanded', 'false'); };
  mb.onclick = ev => { ev.stopPropagation(); more.classList.toggle('open'); mb.setAttribute('aria-expanded', more.classList.contains('open')); };
  document.addEventListener('click', ev => { if (!more.contains(ev.target)) closeMore(); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape') closeMore(); });
  // a link to the page you are on (for example Domains inside the wallet) closes the phone menu
  nav.addEventListener('click', ev => { if (ev.target.closest('a')) { nav.classList.remove('open'); bg.setAttribute('aria-expanded', 'false'); closeMore(); } });
  h.querySelector('.devtop').onclick = () => { nav.classList.remove('open'); bg.setAttribute('aria-expanded', 'false'); closeMore(); veyDevDialog(); };
  veySetMode(VEY.mode);
  veyLive();
}
// Live status bar: refreshed every 10 s from the connected node (real chain data, no placeholders).
async function veyLive() {
  const el = document.getElementById('vey-live'); if (!el) return;
  try {
    const s = await veyApi('/api/status');
    const net = s.network_kind === 'mainnet' ? 'mainnet' : veyEsc(s.chain_id || '');
    el.innerHTML = `${net === 'mainnet' ? '' : '<span class="dot ok"></span>live ' + net + ' &middot; '}block ${Number(s.height).toLocaleString('en-US')}<span class="advi"> &middot; ${s.peers} peers</span>`;
    document.dispatchEvent(new CustomEvent('vey-status', {detail: s}));
  } catch (e) {
    VEY.endpoint = null;
    el.innerHTML = `<span class="dot bad"></span>no node reachable &middot; <a href="#" id="vey-rpc-set">connect</a>`; document.getElementById('vey-rpc-set').onclick = ev => { ev.preventDefault(); veyRpcDialog(); };
  }
  if (!VEY._liveT) VEY._liveT = setInterval(() => { if (!document.hidden) veyLive(); }, 10000);
}
function veyShort(u) { return (u || '').replace(/^https?:\/\//, ''); }
// Candidate node endpoints, in order: user setting, this site's own origin (when the node serves the site), local node, public list.
async function veyEndpoints() {
  if (VEY.testchain) return [VEY.testchain.replace(/\/$/, '')];
  const c = await veyCfg(), out = [];
  const custom = localStorage.getItem(veyRpcKey()); if (custom) out.push(custom.replace(/\/$/, ''));
  // only a page served by a node answers on its own origin; static hosting does not
  // (the Android app serves its own files from appassets.androidplatform.net)
  if (location.protocol.startsWith('http') && !location.hostname.endsWith('.github.io') && location.hostname !== 'appassets.androidplatform.net') out.push(location.origin);
  if (VEY.net === 'mainnet') {
    // Public website: public nodes first, so it opens without any node of your own and without a
    // browser "local network" prompt. A page served from this computer uses the local node first.
    // Anyone who wants their own node picks it under "Node connection".
    const local = 'http://127.0.0.1:' + c.mainnet.rpc_port, pub = c.mainnet.endpoints || [];
    // Never wait for the live-door lookup here: a slow door would hold up every page. Doors this device already
    // knows (kept from earlier visits and from the last lookup) are used at once; the lookup runs in the background.
    const listed = veyKnownDoors();
    veyLiveDoors().catch(() => {});
    // network.json is rewritten by a bot that only keeps doors that answered in time, so one slow door must not
    // make the page lose the others: these two are always tried as well.
    const pubAll = [...pub, ...VEY_EXTRA_DOORS];
    const last = veyLastGood();
    if (['localhost', '127.0.0.1', ''].includes(location.hostname)) out.push(local, ...(last ? [last] : []), ...pubAll, ...listed);
    else out.push(...(last ? [last] : []), ...pubAll, ...listed, local);
    return [...new Set(out)];
  }
  const near = c.testnet.local_endpoints || [], seeds = c.testnet.endpoints_live ? c.testnet.endpoints || [] : [];  // planned public seeds are skipped until they are online
  if (['localhost', '127.0.0.1', ''].includes(location.hostname)) out.push(...near, ...seeds); else out.push(...seeds, ...near);
  return [...new Set(out)];
}
function veyIsPlaceholder(addr) {
  const a = String(addr || '').toLowerCase();
  return a.split(/[./]/).includes('example') || a.includes('.invalid') || /\.test(?:[:/]|$)/.test(a) || a.includes('.localhost');
}
function veyHttpOrigin(addr) {
  return String(addr || '').replace(/^wss:/, 'https:').replace(/^ws:/, 'http:').replace(/\/p2p\/ws\/?$/, '').replace(/\/$/, '');
}
function veyWssDoor(httpsOrigin) {
  const o = String(httpsOrigin || '').replace(/\/$/, '');
  if (o.startsWith('wss://') || o.startsWith('ws://')) return o;
  return o.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:') + '/p2p/ws';
}
// Doors this device has learned from live nodes. They are kept here so the wallet can still find the
// network when the built-in first addresses are gone. A kept address is only a hint: every node is
// checked for the right chain and genesis before it is used.
const veyDoorKey = () => 'vey.doors.' + VEY.net;
function veyKeptDoors() {
  try {
    const l = JSON.parse(localStorage.getItem(veyDoorKey()) || '[]');
    return Array.isArray(l) ? l.filter(u => typeof u === 'string' && /^https:\/\/[^\s"'<>]+$/.test(u)).slice(0, 24) : [];
  } catch (_) { return []; }
}
// Public doors the page always tries next to network.json (see veyEndpoints). Every door is still checked for the
// right chain and genesis hash before it is used, so a wrong or dead entry here can only cost one quick probe.
const VEY_EXTRA_DOORS = ['https://veylon-gcp.fthelper.app', 'https://veylon-laptop.fthelper.app'];
// Doors known right now without any network call: kept from earlier visits plus the last live lookup.
function veyKnownDoors() {
  const live = VEY._liveDoors ? VEY._liveDoors.list.map(d => d.https).filter(h => /^https:\/\//.test(h) && !h.includes('.trycloudflare.com')) : [];
  return [...new Set([...live, ...veyKeptDoors()])];
}
// The door that answered best last time is tried first and is checked again every time (never trusted blindly).
const veyLastKey = () => 'vey.lastgood.' + VEY.net;
function veyLastGood() { try { const u = localStorage.getItem(veyLastKey()); return u && /^https?:\/\/[^\s"'<>]+$/.test(u) ? u : null; } catch (_) { return null; } }
function veyKeepDoors(found) {
  const l = [...new Set([...found, ...veyKeptDoors()])].filter(u => /^https:\/\//.test(u) && !u.includes('.trycloudflare.com')).slice(0, 24);
  try { if (l.length) localStorage.setItem(veyDoorKey(), JSON.stringify(l)); } catch (_) {}
}
// Live public doors from advertisements on reachable nodes (not the static seeds file).
async function veyLiveDoors() {
  if (VEY._liveDoors && (Date.now() - VEY._liveDoors.at) < 8000) return VEY._liveDoors.list;
  const c = await veyCfg();
  const bootstrap = VEY.net === 'mainnet' ? [...new Set([...(c.mainnet.endpoints || []), ...veyKeptDoors()])] : [];
  const byId = new Map();
  const sources = [];
  await Promise.all(bootstrap.map(async origin => {
    const base = String(origin || '').replace(/\/$/, '');
    if (!base) return;
    try {
      const r = await fetch(base + '/api/peers', {signal: AbortSignal.timeout(4500), cache: 'no-store'});
      if (!r.ok) return;
      const j = await r.json();
      sources.push(base);
      const selfId = j.discovery && j.discovery.node_address;
      const selfAddr = (j.self && /^wss?:\/\//.test(j.self)) ? j.self : veyWssDoor(base);
      if (selfId && !veyIsPlaceholder(selfAddr)) {
        byId.set(selfId, {node_address: selfId, addr: selfAddr, https: base, height: j.height, connected: true, via: base});
      }
      for (const n of (j.discovery && j.discovery.nodes) || []) {
        if (!n || n.connected === false || veyIsPlaceholder(n.addr || '')) continue;
        const id = n.node_address || n.addr;
        const rec = {node_address: n.node_address, addr: n.addr, https: veyHttpOrigin(n.addr), height: n.height, connected: true, via: base, signed_ms: n.signed_ms};
        const prev = byId.get(id);
        if (!prev || (n.height || 0) >= (prev.height || 0)) byId.set(id, Object.assign({}, prev || {}, rec));
      }
    } catch (_) {}
  }));
  const list = [...byId.values()];
  VEY._liveDoors = {at: Date.now(), list, sources};
  veyKeepDoors([...sources, ...list.map(d => d.https)]);
  return list;
}
// How many nodes the network reports: connected, not answering, known. Names and addresses stay out of the page.
async function veyNodeCounts() {
  if (VEY._counts && Date.now() - VEY._counts.at < 15000) return VEY._counts;
  const c = await veyCfg();
  const urls = new Set(VEY.testchain ? [] : VEY.net === 'mainnet' ? [...(c.mainnet.endpoints || []), ...veyKeptDoors()] : (c.testnet.endpoints || []));
  if (VEY.endpoint) urls.add(VEY.endpoint);
  const seen = new Map();
  await Promise.all([...urls].map(async u => {
    try {
      const j = await (await fetch(u.replace(/\/$/, '') + '/api/peers', {signal: AbortSignal.timeout(4500), cache: 'no-store'})).json();
      if (j.node_id) seen.set(j.node_id, true);
      for (const p of j.peers || []) { const id = p.node_id || p.addr; if (id) seen.set(id, seen.get(id) === true || !!p.up); }
    } catch (_) {}
  }));
  const up = [...seen.values()].filter(Boolean).length;
  return (VEY._counts = {at: Date.now(), up, down: seen.size - up, total: seen.size});
}
function veyCountText(n) { return n && n.total ? n.up + ' connected \u00b7 ' + n.down + ' not answering \u00b7 ' + n.total + ' known' : 'No node answered just now'; }
function veyRenderLiveDoors(el) {
  if (!el) return;
  el.innerHTML = '<p class="mut">Counting nodes&hellip;</p>';
  veyNodeCounts().then(n => { el.innerHTML = '<div class="card"><p>' + veyEsc(veyCountText(n)) + '</p></div>'; })
    .catch(() => { el.innerHTML = '<p class="mut">Could not count the nodes.</p>'; });
}
// HTTPS origins of live doors the browser can actually call (quick-tunnels are node-only).
async function veyListedNodes() {
  const doors = await veyLiveDoors();
  return [...new Set(doors.map(d => d.https).filter(h => /^https:\/\//.test(h) && !h.includes('.trycloudflare.com')))];
}
// A node that stopped answering is tried last from now on.
function veyFail() { if (VEY.endpoint) VEY.bad.add(VEY.endpoint); VEY.endpoint = null; VEY.sick = false; }
async function veyProbe(e) {
  const t0 = performance.now();
  const res = await veyProbe1(e);
  res.ms = Math.round(performance.now() - t0);
  return res;
}
async function veyProbe1(e) {
  const r = await fetch(e + '/api/status', {signal: AbortSignal.timeout(VEY.slow ? 14000 : 9000), cache: 'no-store'});
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const j = await r.json();
  if (j && j.loading === true) throw new Error('node is still loading');
  const isPruned = j.pruned === true || j.storage_mode === 'pruned' || j.storage_mode === 'light';
  if (isPruned) VEY.pruned.add(e); else VEY.pruned.delete(e);
  // A node that answers but cannot see the network (isolated, still syncing, forked or with an old tip) is "sick": its numbers are old.
  // It is used only when no healthy node answers. A local test chain has no peers by design, so it is never judged this way.
  const sick = !VEY.testchain && veySick(j);
  if (VEY.testchain) { if (!/devnet|testnet|local/.test(String(j.chain_id))) throw new Error('not a test chain'); return {e, height: j.height || 0, pruned: isPruned, sick: false}; }
  if (VEY.net === 'mainnet') {
    const want = (await veyCfg()).mainnet.mainnet_genesis_hash;
    if (j.chain_id !== 'veylon-mainnet') throw new Error('not a Veylon mainnet node');
    if (want && j.genesis_hash !== want) throw new Error('mainnet genesis hash mismatch (expected ' + want.slice(0, 8) + '...)');
    return {e, height: j.height || 0, pruned: isPruned, sick};
  }
  const id = (await veyCfg()).testnet.chain_id;
  if (j.chain_id !== id) throw new Error('not a node of ' + id);
  return {e, height: j.height || 0, pruned: isPruned, sick};
}
function veySick(j) { const h = j && j.health; return !!h && (h.state !== 'synced' || h.stale_tip === true); }
async function veyEndpoint() {
  if (VEY.endpoint) return VEY.endpoint;
  if (!VEY._ep) VEY._ep = veyEndpoint2().finally(() => { VEY._ep = null; });
  return VEY._ep;
}
async function veyEndpoint2() {
  const all = await veyEndpoints(); const errs = [];
  // Capability-aware ordering: non-bad & non-pruned first, then pruned, then bad
  const eps = [
    ...all.filter(e => !VEY.bad.has(e) && !VEY.pruned.has(e)),
    ...all.filter(e => !VEY.bad.has(e) && VEY.pruned.has(e)),
    ...all.filter(e => VEY.bad.has(e))
  ];
  // Ask every door at the same time. The page does not wait for slow doors: it takes the first good answer, gives the
  // others a short moment (so a door that is a few blocks ahead is not skipped), then uses the quickest of the doors
  // that are within 3 blocks of the best height seen. A full-history door is preferred over a pruned one.
  const good = [], list = eps.slice(0, 12);
  let pending = list.length, timer = null, sickTimer = null, finish;
  const done = new Promise(r => { finish = r; });
  list.forEach(async e => {
    try {
      const res = await veyProbe(e);
      VEY.bad.delete(e); good.push(res);
      // A healthy answer ends the round after a short moment. A sick (isolated or old) answer does not: a healthy door that is a bit slower
      // (a loaded server, a phone on mobile data) gets up to 5 s, otherwise the page would keep the fast sick door.
      if (document.hidden) finish();
      else if (!res.sick) { if (!timer) timer = setTimeout(finish, 900); }
      else if (!sickTimer) sickTimer = setTimeout(finish, 5000);
    } catch (x) {
      errs.push([veyShort(e), /fetch|network|abort|time/i.test(x.name + ' ' + x.message) ? 'not answering' : x.message]);
    } finally { if (--pending <= 0) finish(); }
  });
  if (pending > 0) await done;
  clearTimeout(timer); clearTimeout(sickTimer);
  const pick = l => { if (!l.length) return null; const top = Math.max(...l.map(r => r.height)); return l.filter(r => r.height >= top - 3).sort((x, y) => x.ms - y.ms)[0]; };
  // Healthy nodes first (full history before pruned); a sick node is taken only when nothing healthy answered.
  const fine = good.filter(r => !r.sick);
  const chosen = pick(fine.filter(r => !r.pruned)) || pick(fine) || pick(good.filter(r => !r.pruned)) || pick(good);
  VEY.endpoint = chosen ? chosen.e : null;
  VEY.sick = !!(chosen && chosen.sick); VEY.pickedAt = Date.now();
  VEY.slow = !chosen;  // after a round where nobody answered in time, the next round waits longer
  if (chosen) { VEY.ms = chosen.ms; if (!chosen.sick) try { localStorage.setItem(veyLastKey(), chosen.e); } catch (_) {} }
  VEY.tried = errs;
  if (!VEY.endpoint) throw new Error('No Veylon node reachable (tried ' + errs.length + ')');
  // Opportunistically refresh dynamic community public doors from /api/mesh/peers & /api/peers in background
  if (window.VeylonMesh && typeof window.VeylonMesh.discoverPeers === 'function') {
    window.VeylonMesh.discoverPeers(VEY.net, VEY.endpoint).catch(() => {});
  }
  veyLiveDoors().catch(() => {});
  return VEY.endpoint;
}
async function veyApi(path) {
  const callOnce = async () => {
    const ep = await veyEndpoint();
    const r = await fetch(ep + path, {signal: AbortSignal.timeout(9000), cache: 'no-store'});
    if (r.ok) return {ok: true, data: await r.json()};
    let m = 'HTTP ' + r.status;
    try { m = (await r.json()).error || m; } catch (_) {}
    return {ok: false, status: r.status, error: m, ep};
  };
  // The door chosen once must not stay chosen forever: while the status is polled, look again every 90 s (every 15 s while the chosen
  // door is sick), so a door that fell behind or lost the network is left for a healthy one. If nobody answers, the old door stays.
  if (path === '/api/status' && VEY.endpoint && Date.now() - (VEY.pickedAt || 0) > (VEY.sick ? 15000 : 90000)) {
    const old = VEY.endpoint, oldSick = VEY.sick; VEY.endpoint = null;
    try { await veyEndpoint(); } catch (_) { VEY.endpoint = old; VEY.sick = oldSick; VEY.pickedAt = Date.now(); }
  }
  let res;
  try { res = await callOnce(); }
  catch (_) { veyFail(); res = await callOnce(); }
  // A door that now says "isolated" or "stale tip" is replaced at once, if a healthier one exists.
  if (res.ok && path === '/api/status' && veySick(res.data) && !VEY.sick) {
    const old = VEY.endpoint; VEY.endpoint = null; VEY.bad.add(old);
    try { const again = await callOnce(); if (again.ok && !VEY.sick) return again.data; } catch (_) {}
    VEY.bad.delete(old); VEY.endpoint = old; VEY.sick = true; VEY.pickedAt = Date.now();
  }
  if (!res.ok) {
    const prunedErr = /old blocks|pruned|block not found|full storage/i.test(res.error);
    if (res.status >= 500 || prunedErr) {
      if (prunedErr && res.ep) VEY.pruned.add(res.ep);
      veyFail();
      const retry = await callOnce();
      if (retry.ok) return retry.data;
      throw new Error(retry.error);
    }
    throw new Error(res.error);
  }
  return res.data;
}
async function veyPost(path, body) {
  const e = await veyEndpoint();
  const r = await fetch(e + path, {method: 'POST', headers: {'content-type': 'application/json'}, body: typeof body === 'string' ? body : JSON.stringify(body), signal: AbortSignal.timeout(30000)});
  let j = {}; try { j = await r.json(); } catch (_) {}
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}
// Shown when no node answers: why, what was tried, and how to run your own (optional).
function veyNodeHelp(box, retry) {
  box.innerHTML = `<h3>No Veylon node is answering</h3><p>The wallet cannot read your balance or send right now. Your keys and coins are safe: they do not depend on any one node.</p>
    <p class="small mut">Nodes tried just now: ${VEY.tried.length}. None answered.</p>
    <div class="row"><button class="btn" data-a="retry">Try again</button><button class="btn sec" data-a="node">Choose another node</button></div>
    <details class="hexdet"><summary>Run your own node on this computer (optional)</summary>
    <ol class="small"><li>Download <a href="${VEY.root}download.html">Veylon Node</a> for Windows or Linux and unpack it.</li>
    <li>Run <b>Install.cmd</b> (Windows) or <code>./install.sh</code> (Linux) and open the app.</li>
    <li>Choose <b>Full</b> storage, start the node and wait until it has caught up.</li>
    <li>Come back here and press <b>Try again</b>. If the browser asks for access to your local network, allow it.</li></ol>
    <p class="small mut">For a desktop computer. Phones cannot run a node. A node on your computer also needs other nodes online to get new blocks.</p></details>`;
  box.querySelector('[data-a=retry]').onclick = retry;
  box.querySelector('[data-a=node]').onclick = () => veyRpcDialog();
  box.classList.remove('hidden');
}
function veyRpcDialog() {
  const d = document.createElement('dialog');
  d.innerHTML = `<h3>Connect to a Veylon node</h3><p class="mut small">You do not need your own node: the public node is used automatically. To use your own, enter its address (on this computer: <code>http://127.0.0.1:${VEY.net === 'mainnet' ? 9545 : 8545}</code>).</p>
    <label>Node address</label><input id="vey-rpc-in" placeholder="https://your-veylon-node.example" value="${localStorage.getItem(veyRpcKey()) || ''}">
    <p id="vey-rpc-msg" class="small mut"></p><div class="row"><button class="btn" id="vey-rpc-ok">Test &amp; save</button><button class="btn sec" id="vey-rpc-clear">Use defaults</button><button class="btn sec" id="vey-rpc-no">Close</button></div>`;
  document.body.append(d); d.showModal();
  d.querySelector('#vey-rpc-no').onclick = () => d.close();
  // An unlocked wallet switches node without reloading (window.veyKeepPage), so it stays unlocked.
  const apply = () => { VEY.endpoint = null; VEY.bad.clear(); if (window.veyKeepPage && window.veyKeepPage()) { d.close(); d.remove(); veyLive(); } else location.reload(); };
  d.querySelector('#vey-rpc-clear').onclick = () => { localStorage.removeItem(veyRpcKey()); apply(); };
  d.querySelector('#vey-rpc-ok').onclick = async () => {
    const v = d.querySelector('#vey-rpc-in').value.trim().replace(/\/$/, ''); const m = d.querySelector('#vey-rpc-msg');
    const u = /^https?:\/\//.test(v) ? v : 'http://' + v;
    m.textContent = 'Testing ' + u + ' ...';
    try { await veyProbe(u); localStorage.setItem(veyRpcKey(), u); m.textContent = 'Connected.'; apply(); }
    catch (e) { m.textContent = 'Could not connect: ' + e.message; }
  };
}
function veyFmt(base) { return (Number(base) / 1e9).toLocaleString('en-US', {maximumFractionDigits: 6}) + (VEY.net === 'testnet' ? ' tVEY' : ' VEY'); }
function veyOS() {
  const u = navigator.userAgent, p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  if (/Android/i.test(u)) return 'android';
  if (/iPhone|iPad|iPod/i.test(u) || (/Mac/.test(p) && navigator.maxTouchPoints > 1)) return 'ios';
  if (/Win/i.test(p) || /Windows/i.test(u)) return 'windows';
  if (/Mac/i.test(p) || /Mac OS X/i.test(u)) return 'macos';
  if (/CrOS/i.test(u)) return 'chromeos';
  if (/Linux|X11/i.test(p + u)) return 'linux';
  return 'other';
}
const VEY_OS_NAME = {windows: 'Windows', macos: 'macOS', linux: 'Linux', android: 'Android', ios: 'iPhone / iPad', chromeos: 'ChromeOS', other: 'your device'};
function veyEsc(s) { return String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])); }
function veyToast(t) { const d = document.createElement('div'); d.className = 'toast'; d.textContent = t; document.body.append(d); setTimeout(() => d.remove(), 2200); }
async function veyCopy(t) { try { await navigator.clipboard.writeText(t); veyToast('Copied'); } catch (_) { veyToast('Copy failed: select and copy manually'); } }
document.addEventListener('click', e => { const b = e.target.closest('[data-copy]'); if (b) { const s = document.getElementById(b.dataset.copy); veyCopy(s ? (s.value || s.textContent) : b.dataset.copy); } });
function veyFooter() {
  const f = document.createElement('footer'); const R = VEY.root;
  f.innerHTML = `<div class="wrap"><div class="row"><div><b style="color:var(--t)">Veylon Blockchain</b> &middot; post-quantum Layer 1 &middot; ${VEY.net === 'mainnet' ? 'Mainnet' : 'public beta testnet'}</div>
    <div><a href="${R}explorer.html">Explorer</a> &middot; <a href="${R}market.html">Market</a> &middot; <a href="${R}tools.html">Tools</a> &middot; <a href="${R}download.html">Download</a> &middot; <a href="${R}wallet/">Wallet</a> &middot; <a href="${R}compare.html">Compare</a> &middot; <a href="${R}whitepaper.html">Whitepaper</a> &middot; <a href="${R}docs.html">Docs</a> &middot; <a href="https://t.me/veyloncommunity" target="_blank" rel="noopener noreferrer">Telegram</a> &middot; <a class="xfoot" href="https://x.com/VeylonVEY" target="_blank" rel="noopener noreferrer" title="Veylon on X (@VeylonVEY)" aria-label="Veylon on X, @VeylonVEY (opens in a new tab)"><img src="${R}assets/x-logo.svg" alt="X" width="12" height="12"></a> &middot; <a href="#" id="vey-rpc-f">Node connection</a></div></div>
    <div class="row" style="margin-top:12px"><button type="button" class="btn sec devbtn">Developer Mode &middot; testnet</button></div>
    <div class="fstat">${VEY.net === 'mainnet' ? `<span>Mainnet live</span><a class="aibadge" id="vey-audit" href="${R}review.html"><i>&#10003;</i>Weekly AI self-check, not an external audit</a><a href="${R}roadmap.html">Roadmap</a>` : '<span>Test network: coins have no value and the chain may be reset.</span>'}</div>
    <p class="small" style="margin-top:10px">No premine, no token sale, no admin keys. <a href="${R}review.html">Security</a></p>
    <p class="bspot"><a href="https://blockspot.io/coin/veylon-blockchain-vey/" target="_blank" rel="noopener noreferrer" title="Veylon Blockchain (VEY) on Blockspot.io, verified listing"><span>Listed on Blockspot</span><img src="${R}assets/blockspot-logo-white.svg" alt="Blockspot.io" width="76" height="20" loading="lazy" decoding="async"></a></p>
    <p class="bspot"><a href="https://gatevia.io/funded_listings" target="_blank" rel="noopener noreferrer" title="Veylon Blockchain (VEY) on the Gatevia Community Funded Listings page"><span>Community listing campaign on Gatevia</span><img class="gv" src="${R}assets/gatevia-logo.png" alt="Gatevia" width="24" height="24" loading="lazy" decoding="async"></a></p></div>`;
  document.body.append(f);
  fetch(R + 'ai-review.json', {cache: 'no-store'}).then(r => r.ok ? r.json() : Promise.reject()).then(d => {
    const a = f.querySelector('#vey-audit'); if (a) a.title = 'AI-assisted review by the project, not an audit by an outside firm. Last: ' + d.last_review;
  }).catch(() => {});
  f.querySelector('#vey-rpc-f').onclick = e => { e.preventDefault(); veyRpcDialog(); };
  f.querySelector('.devbtn').onclick = () => veyDevDialog();
}
// Developer Mode: the testnet side of the site (dev/). Entry is one deliberate confirmation, never a secret code.
// The confirmation is remembered for this browser tab only; Exit forgets it.
const VEY_DEV_FLAG = 'vey.dev';
function veyDevDialog(gate) {
  if (document.querySelector('dialog.devgate')) return;
  const d = document.createElement('dialog'); d.className = 'devgate';
  d.innerHTML = `<h3>Developer Mode</h3><p><b>You are entering the developer environment. Testnet coins have no value.</b></p>
    <p class="small mut">It is a separate test network with its own wallet and its own keys. Your mainnet wallet is not used there. The test chain can be reset at any time.</p>
    <div class="row"><button type="button" class="btn devgo" data-a="enter">Enter testnet</button><button type="button" class="btn sec" data-a="stay">${gate ? 'Back to the public site' : 'Cancel'}</button></div>`;
  const leave = () => { d.close(); d.remove(); if (gate) window.top.location.href = new URL(VEY.root + 'home.html', location.href).href; };
  d.addEventListener('cancel', e => { e.preventDefault(); leave(); });
  d.querySelector('[data-a=stay]').onclick = leave;
  d.querySelector('[data-a=enter]').onclick = () => {
    sessionStorage.setItem(VEY_DEV_FLAG, '1');
    try { localStorage.setItem('veylon.network', 'testnet'); localStorage.setItem('veylon.transparency.net.v1', 'testnet'); localStorage.setItem('vey.mode', 'adv'); } catch (_) {}
    if (window.VeylonTransparency && typeof window.VeylonTransparency.setNetwork === 'function') {
      window.VeylonTransparency.setNetwork('testnet');
    }
    if (gate) { d.close(); d.remove(); return; }
    window.top.location.href = new URL(VEY.root + 'dev/', location.href).href;
  };
  document.body.append(d); d.showModal(); d.querySelector('[data-a=stay]').focus();
}
const VEY_RM = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
function veyHeroNet() {
  const h = document.querySelector('.hero'); if (!h || VEY_RM) return;
  const c = document.createElement('canvas'); c.id = 'veylon-net'; h.prepend(c); const x = c.getContext('2d');
  let W, H, P; const N = innerWidth < 640 ? 24 : 54;
  const size = () => { W = c.width = h.offsetWidth; H = c.height = h.offsetHeight; P = Array.from({length: N}, () => ({x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .25, vy: (Math.random() - .5) * .25})); };
  size(); addEventListener('resize', size);
  (function f() {
    if (!document.hidden) {
      x.clearRect(0, 0, W, H);
      for (const p of P) { p.x += p.vx; p.y += p.vy; if (p.x < 0 || p.x > W) p.vx *= -1; if (p.y < 0 || p.y > H) p.vy *= -1; }
      for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) { const a = P[i], b = P[j], d = Math.hypot(a.x - b.x, a.y - b.y); if (d < 130) { x.strokeStyle = `rgba(139,92,246,${(1 - d / 130) * .3})`; x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke(); } }
      x.fillStyle = 'rgba(34,211,238,.75)'; for (const p of P) { x.beginPath(); x.arc(p.x, p.y, 1.5, 0, 7); x.fill(); }
    }
    requestAnimationFrame(f);
  })();
}
document.addEventListener('DOMContentLoaded', () => setTimeout(veyHeroNet, 30));

// A node that serves this website does not carry the large packages: take them from the public site.
const VEY_DOWNLOADS = 'https://aegisai-sol.github.io/veylon-site/';
const VEY_FROM_NODE = location.protocol.startsWith('http') && !location.hostname.endsWith('.github.io');
if (VEY_FROM_NODE)
  document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('a[href^="downloads/"]')
    .forEach(a => { a.href = VEY_DOWNLOADS + a.getAttribute('href'); }));

// The current package for this system, read from the release list published next to the files,
// so every download button follows a new release by itself.
async function veyPackage(os) {
  const base = VEY_FROM_NODE ? VEY_DOWNLOADS : VEY.root, android = os === 'android';
  const r = await fetch(base + 'downloads/' + (android ? 'android.json' : 'updates.json'), {cache: 'no-store'});
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const m = await r.json();
  const f = android ? m : m.files.find(x => x.platform === os + '-x86_64' && x.edition === 'node-miner');
  return {url: base + 'downloads/' + f.file, version: m.version, sha256: f.sha256};
}
// The line that stays next to every Android download button.
function veySafety(p) {
  const s = document.createElement('span');
  s.className = 'dl-safe small mut';
  s.innerHTML = `Only download it from this site. Version ${veyEsc(p.version)}, SHA-256:<br><span class="sha">${veyEsc(p.sha256)}</span>`;
  return s;
}

// Phone install button, iPhone steps and app tab bar.
document.head.append(Object.assign(document.createElement('script'), {src: VEY.root + 'assets/install.js'}));

/* Eye-Friendly Testnet Theme Sync across all static pages */
(function () {
  try {
    const q = new URLSearchParams(location.search).get("net");
    const dev = sessionStorage.getItem("vey.dev") === "1";
    document.documentElement.setAttribute("data-dev", dev ? "on" : "off");
    const want = (q === "testnet" || q === "mainnet") ? q : (localStorage.getItem("veylon.transparency.net.v1") === "testnet" ? "testnet" : "mainnet");
    const saved = dev ? "testnet" : "mainnet"; // strict isolation
    document.documentElement.setAttribute("data-network", saved);
    if (saved === "testnet" && !document.getElementById("vey-testnet-ribbon") && document.body) {
      const bar = document.createElement("div");
      bar.id = "vey-testnet-ribbon";
      bar.className = "vey-testnet-ribbon";
      bar.setAttribute("role", "status");
      bar.innerHTML = '<span class="vey-testnet-ribbon-dot"></span><span>TESTNET MODE · Free Test tVEY · No Real Value</span><a href="' + VEY.root + 'dev/" style="color:inherit;margin-left:12px;text-decoration:underline">Developer home</a><button type="button" id="vey-ribbon-exit-dev">Exit Developer Mode</button>';
      document.body.insertBefore(bar, document.body.firstChild);
      const b = bar.querySelector("#vey-ribbon-exit-dev");
      if (b) b.addEventListener("click", function(){try{localStorage.setItem("vey.mode","simple");sessionStorage.removeItem("vey.dev");["veylon.transparency.net.v1","veylon.network","vey.superapp.net"].forEach(function(k){localStorage.setItem(k,"mainnet")})}catch(_){}document.dispatchEvent(new CustomEvent("vey-mode",{detail:"simple"}));location.reload()});
    }
    window.addEventListener("veylon:network", (ev) => {
      const devNow = document.documentElement.getAttribute("data-dev") === "on";
      const n = devNow ? "testnet" : "mainnet";
      document.documentElement.setAttribute("data-network", n);
    });
  } catch (_) {}
})();

/* Phone back bar: every inner page can be left with one tap, back to where you came from (or to the start page). */
(function () {
  const run = () => { try {
    if (document.querySelector('.hback')) return; // the page header already has a back arrow
    if (window.parent !== window || window.name === 'vey-inapp') return;
    const b = document.body; if (!b || b.dataset.app) return;
    const root = new URL(VEY.root, location.href).pathname, p = location.pathname.replace(/index\.html$/, '');
    const dev = sessionStorage.getItem('vey.dev') === '1', devHome = root + 'dev/';
    if (p === root || p === root + 'home.html' || p === devHome || /\/(veilos|superapp)\/$/.test(p)) return;
    const st = document.createElement('style');
    st.textContent = '.vey-back{display:none}@media(max-width:820px){.vey-back{display:flex;align-items:center;gap:6px;position:sticky;top:0;z-index:60;margin:0;padding:9px 14px;background:rgba(10,12,20,.92);backdrop-filter:blur(6px);border-bottom:1px solid rgba(255,255,255,.12);color:inherit;font:600 .95rem system-ui,sans-serif;text-decoration:none;width:100%;box-sizing:border-box;cursor:pointer;border-left:0;border-right:0;border-top:0}}';
    document.head.append(st);
    const a = document.createElement('button'); a.type = 'button'; a.className = 'vey-back'; a.setAttribute('aria-label', 'Go back');
    a.innerHTML = '&#8249; Back' + (dev ? ' &middot; Developer Mode' : '');
    a.onclick = () => {
      const same = document.referrer && new URL(document.referrer).origin === location.origin;
      if (same && history.length > 1) history.back(); else location.href = new URL(dev ? devHome : root + 'home.html', location.href).href;
    };
    b.insertBefore(a, b.firstChild);
  } catch (_) {} };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run); else run();
})();
