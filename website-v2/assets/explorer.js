// Veylon Mainnet Explorer: search first, then live blocks, transactions and the network view. Reads ONLY from
// Veylon mainnet nodes (site.js checks the genesis hash) and never falls back to testnet. Every number shown
// comes from a node's API; nothing is invented.
'use strict';
(() => {
const $ = id => document.getElementById(id);
const POLL_MS = 4000, HEAVY_MS = 12000;
const X = {s: null, blocks: [], cache: new Map(), peers: null, sup: null, rol: [], tok: [], orph: null, seeds: [], seedsAt: 0, heavyAt: 0,
  lastOk: 0, lastErr: null, errCount: 0, tipSeen: null, newTip: false, pc: 0, ep: null, state: null, cfg: null, busy: false, viz: null, seq: 0, view: null, txKey: ''};
window.__xp = X;

// ---------- formatting ----------
const esc = s => veyEsc(s == null ? '' : s);
const num = n => (Number(n) || 0).toLocaleString('en-US');
const amt = (v, d = 6) => (Number(v || 0) / 1e9).toLocaleString('en-US', {maximumFractionDigits: d}) + ' VEY';
const secs = ms => (Date.now() - ms) / 1000;
function age(s) { s = Math.max(0, Math.round(s)); return s < 90 ? s + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' d'; }
const ago = ms => age(secs(ms)) + ' ago';
function utc(ms) { return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC'; }
function rate(h) { h = Number(h) || 0; const u = ['H/s', 'kH/s', 'MH/s', 'GH/s', 'TH/s']; let i = 0; while (h >= 1000 && i < u.length - 1) { h /= 1000; i++; } return (i ? h.toFixed(h < 10 ? 2 : 1) : Math.round(h)) + ' ' + u[i]; }
const short = (h, a = 10, b = 6) => { h = String(h || ''); return h.length > a + b + 1 ? h.slice(0, a) + '…' + h.slice(-b) : h; };
const link = (q, text) => '<a class="num" href="?q=' + encodeURIComponent(q) + '" data-q="' + esc(q) + '">' + esc(text) + '</a>';
const copy = v => ' <button type="button" class="xcopy" data-copy="' + esc(v) + '">Copy</button>';
const target = () => ((X.s && (X.s.target_block_ms || X.s.block_time_ms)) || 10000) / 1000;
const KIND = {coinbase: 'Mining reward', transfer: 'Transfer', shielded: 'Shielded', unshield: 'Unshield', token_create: 'New token', token_transfer: 'Token transfer',
  domain_register: '.vey registration', domain_subdomain: '.vey name under a name', handle_claim: 'New short name', handle_update: 'Short name change', key_migrate: 'Key upgrade', stake: 'Stake', unstake: 'Unstake', withdraw: 'Withdraw', evidence: 'Evidence', register_validator: 'Validator registration',
  gov_propose: 'Governance proposal', gov_vote: 'Governance vote', unjail: 'Unjail', l2_commit: 'Rollup update', evm_deploy: 'Contract deploy', evm_call: 'Contract call',
  bridge_deposit: 'Bridge deposit', bridge_withdraw: 'Bridge withdraw', bridge_release: 'Bridge release', bridge_forced_exit: 'Bridge forced exit', htlc_create: 'Swap lock (HTLC)', htlc_claim: 'Swap claim (HTLC)', htlc_refund: 'Swap refund (HTLC)'};
const kindName = k => KIND[k] || String(k || 'transaction').replace(/_/g, ' ');
const kindClass = k => k === 'shielded' || k === 'unshield' ? 'sh' : k === 'coinbase' ? 'cb' : k === 'transfer' || k === 'token_transfer' ? 'tr' : 'ot';
const chip = (k, n) => '<span class="chip ' + kindClass(k) + '">' + (n > 1 ? n + ' × ' : '') + esc(kindName(k)) + '</span>';
function userChips(kinds) { const c = {}; (kinds || []).filter(k => k !== 'coinbase').forEach(k => c[k] = (c[k] || 0) + 1); return Object.keys(c).map(k => chip(k, c[k])).join('') || '<span class="mut small">reward only</span>'; }
function tokenAmt(id, v, symbol) {
  const t = X.tok.find(q => q.id === id);
  return t ? (Number(v) / 10 ** t.decimals).toLocaleString('en-US', {maximumFractionDigits: Math.min(8, t.decimals)}) + ' ' + t.symbol : num(v) + ' ' + (symbol ? symbol + ' units' : 'token units');
}
function txAmount(t) {
  switch (t.kind) {
    case 'shielded': return '<span class="mut">hidden</span>';
    case 'transfer': return esc(amt(t.amount));
    case 'coinbase': case 'unshield': case 'unstake': case 'withdraw': return esc(amt(t.public_amount));
    case 'stake': return esc(amt(t.public_stake_amount));
    case 'token_transfer': return esc(tokenAmt(t.token, t.amount));
    case 'token_create': return esc(t.symbol || 'token');
    case 'domain_register': return esc(amt(t.price));
    case 'domain_subdomain': return esc(t.domain || '') + (t.removed ? ' removed' : '');
    default: return '<span class="mut">&ndash;</span>';
  }
}

// ---------- seeds and public nodes ----------
async function loadCfg() { if (!X.cfg) X.cfg = await veyCfg(); return X.cfg; }
// probe the public mainnet seeds (liveness + height), checking chain id and genesis hash
async function probeSeeds() {
  const cfg = await loadCfg(), want = cfg.mainnet.mainnet_genesis_hash;
  X.seeds = await Promise.all([...new Set([...(cfg.mainnet.endpoints || []), ...VEY_EXTRA_DOORS])].map(async u => {
    try { const r = await fetch(u + '/api/status', {signal: AbortSignal.timeout(6000), cache: 'no-store'}); if (!r.ok) throw new Error('HTTP ' + r.status); const j = await r.json();
      if (j.chain_id !== 'veylon-mainnet' || (want && j.genesis_hash !== want)) throw new Error('wrong network');
      return {url: u, name: u, up: true, height: j.height};
    } catch (e) { return {url: u, name: u, up: false}; }
  }));
  X.seedsAt = Date.now();
}
// how many nodes the network reports (counts only)
async function probeNodes() {
  if (VEY.testchain) { $('nodes').innerHTML = ''; const h = document.querySelector('.xhint'); if (h) h.textContent = 'Local test chain: nothing here has value.'; return; }
  const n = X.counts = await veyNodeCounts();
  $('nodes').innerHTML = '<tr><td>' + esc(veyCountText(n)) + '</td></tr>';
  if (X.s) renderStatus();
}

// ---------- status banner: green / yellow / red ----------
function setBanner(cls, title, detail, chips) {
  const b = $('xstat'); b.className = 'xstat ' + cls; $('xs-title').textContent = title; $('xs-detail').textContent = detail;
  $('xs-chips').innerHTML = (chips || []).map(([k, v]) => '<span>' + esc(k) + ' <b>' + esc(v) + '</b></span>').join('');
  b.dataset.state = cls === 'g' ? 'synced' : cls === 'y' ? 'waiting' : 'disconnected';
}
function evalState() {
  const s = X.s;
  if (!s) {
    const off = navigator.onLine === false;
    if (!off && !X.errCount && !X.lastOk) return {cls: 'y', title: 'Connecting…', detail: 'Looking for Veylon nodes.', chips: [], pill: 'connecting'};
    const why = off ? 'No internet connection detected on this device' : 'No node answers this browser' + (X.lastErr ? ' (' + X.lastErr + ')' : '');
    return {cls: 'r', title: 'Disconnected', detail: why + '. Retrying every ' + POLL_MS / 1000 + ' s.', chips: [['Attempts failed', X.errCount]], pill: 'offline'};
  }
  const cfg = X.cfg, ep = X.ep, seedMax = Math.max(0, ...X.seeds.filter(q => q.up).map(q => q.height || 0));
  const lastB = X.blocks[0], tgt = target();
  const nc = X.counts, chips = nc && nc.total ? [['Nodes connected', nc.up + ' of ' + nc.total]] : [];
  const launchMs = s.launch_time_ms || (cfg && cfg.mainnet.launch_time_ms);
  if (launchMs && Date.now() < launchMs) return {cls: 'y', title: 'Waiting: Mainnet starts soon', detail: 'Mainnet genesis is at ' + utc(launchMs) + '.', chips, pill: 'waiting'};
  // the node's own view of the network (nodes 2.3.0 and newer)
  const h = s.health;
  if (h && (h.state !== 'synced' || h.stale_tip)) {
    const titles = {isolated: 'Node isolated from the network', syncing: 'Syncing to a heavier chain', forked: 'Node is on a forked chain', synced: 'Stale tip'};
    chips.push(['Best peer', '#' + num(h.best_peer_height)], ['Last peer contact', h.seconds_since_peer == null ? 'never' : h.seconds_since_peer + ' s ago']);
    if (h.state === 'isolated') {
      // The node answered, so the network is running; it just sees no other node right now.
      return {cls: 'y', title: 'Network is running, but unstable', detail: 'The only node this page can reach right now is up, but it sees no other node (last contact ' + (h.seconds_since_peer == null ? 'never' : h.seconds_since_peer + ' s ago') + '), so the numbers below can be old. Every other known node was tried and is not answering or is not better. The page looks again every 15 s and switches by itself as soon as a healthy node answers. Do not rely on confirmations shown here until then.', chips, pill: 'unstable'};
    }
    return {cls: h.state === 'syncing' || h.state === 'synced' ? 'y' : 'r', title: titles[h.state] || h.state, detail: (h.warning || '') + ' Confirmations shown by this node may be unreliable.', chips, pill: h.state === 'synced' ? 'stale' : h.state};
  }
  if (seedMax - s.height >= 3) return {cls: 'y', title: 'Syncing', detail: 'This node is at block #' + num(s.height) + ', the network is at #' + num(seedMax) + '.', chips, pill: 'syncing'};
  if (s.height === 0) return {cls: 'y', title: 'Waiting for block #1', detail: 'Connected and in agreement with the network. No miner has found block #1 yet.', chips, pill: 'waiting'};
  if (lastB && secs(lastB.timestamp_ms) > Math.max(300, tgt * 20)) return {cls: 'y', title: 'No new block for ' + age(secs(lastB.timestamp_ms)), detail: 'Connected and at the network tip, but no miner has produced a block recently.', chips, pill: 'waiting'};
  return {cls: 'g', title: 'Connected and in sync', detail: 'Updated ' + (X.lastOk ? age(secs(X.lastOk)) : '0 s') + ' ago.', chips, pill: 'live'};
}
function renderStatus() {
  const e = evalState(); X.state = e; setBanner(e.cls, e.title, e.detail, e.chips);
  const np = $('np'); np.className = 'pill ' + (e.cls === 'g' ? 'live' : e.cls === 'y' ? 'warn' : 'bad'); np.textContent = e.pill;
  const vb = $('vz-badge'); vb.className = 'vz-badge' + (e.cls === 'g' ? ' live' : ''); vb.textContent = !X.s ? e.title : X.s.height === 0 ? 'Waiting for block #1' : e.cls === 'g' ? 'Live: block #' + num(X.s.height) : e.title;
  const n = X.counts; $('seeds').innerHTML = n && n.total ? '<span class="seed up"><i></i>' + n.up + ' node(s) connected</span><span class="seed ' + (n.down ? 'down' : 'up') + '"><i></i>' + n.down + ' not answering</span><span class="seed">' + n.total + ' known</span>' : '';
}

// ---------- live numbers ----------
function compact(n) { n = Number(n) || 0; const u = ['', ' K', ' M', ' G', ' T']; let i = 0; while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; } return (i ? n.toFixed(n < 10 ? 2 : 1) : String(Math.round(n))) + u[i]; }
function setK(id, v) { const e = $(id); if (e.textContent !== String(v)) { const first = e.textContent === '–'; e.textContent = v; if (!first) { e.classList.add('tick'); setTimeout(() => e.classList.remove('tick'), 700); } } }
function avgBlockTime() { const t = X.blocks.map(b => b.timestamp_ms); return t.length > 1 ? (Math.max(...t) - Math.min(...t)) / (t.length - 1) / 1000 : 0; }
function renderKpis() {
  const s = X.s; if (!s) { ['k-h', 'k-age', 'k-diff', 'k-avg', 'k-peers', 'k-hr', 'k-mp', 'k-mined', 'k-sh'].forEach(id => $(id).textContent = '–'); return; }
  const avg = avgBlockTime();
  setK('k-h', '#' + num(s.height));
  setK('k-avg', avg ? avg.toFixed(1) + ' s' : '–'); $('k-avg-l').textContent = '(goal ' + target() + ' s, average of the last ' + Math.max(X.blocks.length, 1) + ' blocks)';
  const dd = Number((s.difficulty || {}).cpu) || 0;
  setK('k-diff', dd ? compact(dd) : '–'); $('k-diff').title = dd ? num(dd) : '';
  // "Peers" is what this node itself reports as answering; the older peer list may come from another node.
  setK('k-peers', num(s.health && s.health.peers_answering != null ? s.health.peers_answering : X.pc));
  setK('k-hr', rate((s.network_hashrate || {}).cpu || 0));
  setK('k-mp', num(s.mempool));
  setK('k-mined', amt(s.mined_total, 2));
  setK('k-sh', amt(s.shielded_pool, 2));
  tickAges();
}
function tickAges() {
  if (X.blocks.length) {
    const sc = secs(X.blocks[0].timestamp_ms);
    $('k-age').textContent = ago(X.blocks[0].timestamp_ms);
    // amber when no miner has produced a block for a long time
    $('k-age').classList.toggle('late', sc > Math.max(300, target() * 20));
  }
  document.querySelectorAll('[data-ts]').forEach(td => { td.textContent = ago(Number(td.dataset.ts)); });
}

// ---------- latest blocks and transactions ----------
function renderBlocks() {
  const bl = X.blocks;
  $('blocks').innerHTML = bl.length ? '<tr><th>Block</th><th>Age</th><th>Transactions</th><th>Reward</th><th class="adv">Hash</th></tr>' + bl.slice(0, 10).map((b, i) =>
    '<tr class="' + (X.newTip && i === 0 ? 'new' : '') + '"><td>' + link(String(b.height), '#' + num(b.height)) + '</td><td data-ts="' + Number(b.timestamp_ms) + '">' + esc(ago(b.timestamp_ms)) + '</td><td>' + userChips(b.tx_kinds) + '</td><td class="num">' + esc(amt(b.coinbase_total, 3)) + '</td><td class="adv k small">' + esc(short(b.hash, 10, 4)) + '</td></tr>').join('')
    : '<tr><td class="mut">No mined blocks yet. The chain is at genesis and is waiting for the first miner.</td></tr>';
}
// Transaction details come from the newest blocks (and any recent block that holds user transactions).
async function loadTxs() {
  const want = X.blocks.filter((b, i) => i < 8 || (b.tx_kinds || []).some(k => k !== 'coinbase')).slice(0, 14);
  await Promise.all(want.filter(b => !X.cache.has(b.hash)).map(async b => { try { X.cache.set(b.hash, await veyApi('/api/block/' + b.hash)); } catch (e) {} }));
  while (X.cache.size > 120) X.cache.delete(X.cache.keys().next().value);
  const rows = [];
  for (const b of want) { const d = X.cache.get(b.hash); if (d) for (const t of d.txs || []) rows.push({t, h: b.height, ts: b.timestamp_ms}); }
  // user transactions are never hidden behind mining rewards
  const user = rows.filter(r => r.t.kind !== 'coinbase').slice(0, 10);
  const list = user.concat(rows.filter(r => r.t.kind === 'coinbase').slice(0, 10 - user.length)).sort((a, b) => b.h - a.h);
  if (!list.length) { if (!X.blocks.length) { X.txKey = ''; $('txs').innerHTML = '<tr><td class="mut">No transactions yet.</td></tr>'; } return; }
  const key = list.map(r => r.t.hash).join() + '|' + X.tok.length;
  if (key === X.txKey) return;
  X.txKey = key;
  $('txs').innerHTML = '<tr><th>Transaction</th><th>Type</th><th>Amount</th><th>Age</th></tr>' + list.map(r =>
    '<tr><td>' + link(r.t.hash, short(r.t.hash, matchMedia('(max-width:640px)').matches ? 4 : 8, 4)) + '</td><td>' + chip(r.t.kind) + '</td><td class="num">' + txAmount(r.t) + '</td><td data-ts="' + Number(r.ts) + '">' + esc(ago(r.ts)) + '</td></tr>').join('');
}

// ---------- network view and advanced details ----------
const DEP_INFO = {'v2-example-rules': 'Version-2 example rule-set (upgrade mechanism)', 'alg-slh-dsa-shake-128s': 'SLH-DSA-SHAKE-128s hash-based signature algorithm', 'alg-hybrid-mldsa65-slhdsa128s': 'Hybrid ML-DSA-65 + SLH-DSA-128s signatures', 'sunset-mldsa65': 'Sunset path for ML-DSA-65-only keys'};
function renderNetwork() {
  const s = X.s, sup = X.sup, cfg = X.cfg; if (!s) return;
  const tgt = target(), avg = avgBlockTime(), hr = (s.network_hashrate || {}).cpu || 0, premine = sup ? sup.premine : 0;
  const orph = X.orph;
  $('orph-s').hidden = !(orph && orph.count);
  if (orph && orph.count) $('orph').innerHTML = '<p class="mut">' + num(orph.count) + ' block(s) known to this node: ' + esc(orph.reason) + '.</p><table><tr><th>Height</th><th>When</th><th>Hash</th></tr>' + orph.blocks.map(b => '<tr><td class="num">#' + num(b.orphan_height) + '</td><td>' + esc(ago(b.timestamp_ms)) + '</td><td class="k">' + esc(short(b.orphan_hash, 16, 4)) + '</td></tr>').join('') + '</table>';
  const deps = Object.values(s.deployments || {}).map(d => '<tr><th>' + esc(d.name) + '</th><td>' + esc(d.status) + ' <span class="mut">(since height ' + num(d.since_height) + ')</span>' + (DEP_INFO[d.name] ? '<br><span class="mut">' + esc(DEP_INFO[d.name]) + '</span>' : '') + '</td></tr>').join('');
  const gh = s.genesis_hash || '', ghOk = cfg && gh === cfg.mainnet.mainnet_genesis_hash;
  const row = (k, v) => '<tr><th>' + k + '</th><td>' + v + '</td></tr>';
  const sb = sup && sup.breakdown ? sup.breakdown.map(([k, v]) => row(esc(k.replace(/_/g, ' ')), esc(veyFmt(v)))).join('') : '';
  const l2c = X.rol.reduce((a, r) => a + (r.commits || 0), 0);
  const open = [...document.querySelectorAll('#adv details')].map(d => d.open);
  $('adv').innerHTML =
    '<details><summary>Consensus &amp; mining</summary><table>' + row('Consensus', esc(String(s.consensus || '').toUpperCase()) + ' &middot; <span class="k">' + esc((s.algorithms || ['qv-ram-v1']).join(', ')) + '</span>') + row('Mining algorithm', esc(s.pow || '')) + row('Difficulty', 'CPU ' + num((s.difficulty || {}).cpu) + ' &middot; GPU ' + num((s.difficulty || {}).gpu)) + row('Hashrate', 'CPU ' + rate(hr) + ' &middot; GPU ' + rate((s.network_hashrate || {}).gpu)) + row('Block time', tgt + ' s goal' + (avg ? ', ' + avg.toFixed(1) + ' s over the last ' + X.blocks.length + ' blocks' : '')) + row('Reorgs seen', num(s.reorgs) + ' (max depth ' + num(s.max_reorg_seen) + ')') + row('Next block reward', esc(veyFmt(s.next_subsidy))) + '</table></details>' +
    '<details><summary>Post-quantum stack</summary><table>' + row('Signatures', 'ML-DSA-65') + row('Note encryption', 'ML-KEM-768') + row('Hashing', 'BLAKE3') + row('Public transport', 'wss:// (classical TLS at the seed edge); pq:// exists for direct peer links') + '</table></details>' +
    '<details><summary>Proof system</summary><table>' + row('Proof system', '<span class="k">' + esc(s.proof_system) + '</span> ' + (s.zero_knowledge ? '<span class="pill live">zero-knowledge on</span>' : '<span class="pill warn">not zero-knowledge</span>')) + row('What this means', s.zero_knowledge ? 'Wallets send private payments with a zero-knowledge Winterfell STARK (QIP-0043), switched on by the miners\u2019 vote. Earlier payments keep their old proofs. Not externally audited.' : 'Winterfell STARK proofs are in consensus. They are not zero-knowledge and have not been externally audited. Zero-knowledge proofs (QIP-0043) start with the miners\u2019 vote.') + row('Shielded transactions', s.shielded_enabled ? 'enabled' : 'disabled') + row('Shielded pool', esc(veyFmt(s.shielded_pool)) + ' &middot; ' + num(s.notes) + ' notes &middot; ' + num(s.nullifiers) + ' nullifiers') + '</table></details>' +
    '<details><summary>Upgrades</summary><table>' + (deps || row('Deployments', 'none')) + '</table></details>' +
    '<details><summary>Genesis and node</summary><table>' + row('Genesis hash', (ghOk ? '<span class="pill live">matches pinned mainnet</span>' : '<span class="pill bad">mismatch</span>') + '<br><span class="k small">' + esc(gh) + '</span>') + row('Genesis time', esc(utc(s.genesis_time_ms))) + row('Chain id', esc(s.chain_id)) + row('Node version', esc(s.version) + ' &middot; ' + esc(s.node) + ' &middot; up ' + age(s.uptime_s)) + row('Tip hash', '<span class="k small">' + esc(s.tip) + '</span>') + '</table></details>' +
    '<details><summary>Mempool, Layer 2 &amp; modules</summary><table>' + row('Mempool', num(s.mempool) + ' tx (+ ' + num(s.mempool_future) + ' future)') + row('Rollups', num(X.rol.length) + ' &middot; ' + num(l2c) + ' L2 commits') + row('Tokens', num(X.tok.length)) + row('EVM / bridges', (s.evm_enabled ? 'EVM on' : 'EVM off') + ' &middot; ' + (s.bridges_enabled ? 'bridges flag on, ' + num(s.bridge_committees) + ' relayer committees (deposits and withdrawals are rejected until a committee exists)' : 'bridges off')) + '</table></details>' +
    '<details><summary>Supply</summary><table>' + row('Premine', num(premine) + ' VEY') + row('Supply check', sup ? (sup.invariant_ok ? 'OK' : 'MISMATCH') : 'n/a') + sb + '</table></details>' +
    '<details><summary>Network and endpoint</summary><table>' + row('Reading from', '<span class="k">' + esc(X.ep) + '</span>') + row('P2P', num(s.p2p_inbound) + ' inbound &middot; ' + num(s.p2p_outbound) + ' outbound &middot; ' + num(s.p2p_known) + ' known') + row('Node P2P address', '<span class="k small">' + esc(s.p2p || '') + '</span>') + '</table></details>';
  document.querySelectorAll('#adv details').forEach((d, i) => { d.open = open.length ? !!open[i] : i === 0; });
  $('tokens').innerHTML = X.tok.length ? '<table><tr><th>Symbol</th><th>Name</th><th>Supply</th></tr>' + X.tok.map(t => '<tr><td><b>' + esc(t.symbol) + '</b></td><td>' + esc(t.name) + '</td><td class="num">' + num(t.supply / 10 ** t.decimals) + '</td></tr>').join('') + '</table>' : '<p class="mut small">No tokens on mainnet yet.</p>';
  $('rollups').innerHTML = X.rol.length ? '<table><tr><th>Rollup</th><th>L2 height</th><th>Commits</th></tr>' + X.rol.map(r => '<tr><td>#' + esc(r.rollup) + '</td><td class="num">' + num(r.l2_height) + '</td><td class="num">' + num(r.commits) + '</td></tr>').join('') + '</table>' : '<p class="mut small">No L2 / L3 rollup has anchored a state root yet.</p>';
  $('viz-l').textContent = X.pc + ' peers · ' + rate(hr) + ' · mempool ' + s.mempool;
}
function feedViz() {
  if (!X.viz || !X.s) return; const s = X.s, pl = (X.peers && X.peers.peers) || [];
  X.viz.update({height: s.height, blocks: X.blocks, hashrate: (s.network_hashrate || {}).cpu || 0, mempool: s.mempool || 0, l2: X.rol.length, tokens: X.tok.length, wait: s.height === 0,
    peerTotal: X.pc, peers: pl.map(p => ({id: p.node_id || p.addr, name: p.name || p.addr, up: p.up, inbound: p.inbound, height: p.height, age: p.last_seen_ms})),
    seeds: X.seeds.map(q => ({name: q.name, up: q.up, height: q.height, active: q.url === X.ep}))});
}

// ---------- polling ----------
async function refresh() {
  if (X.busy) return; X.busy = true;
  try {
    await loadCfg();
    if (Date.now() - X.seedsAt > HEAVY_MS) { X.seedsAt = Date.now(); probeSeeds().then(() => X.s && renderStatus()).catch(() => {}); }
    const s = await veyApi('/api/status'); X.ep = VEY.endpoint;
    const tipChanged = s.tip !== X.tipSeen, due = Date.now() - X.heavyAt > HEAVY_MS;
    X.newTip = tipChanged && X.tipSeen !== null; X.tipSeen = s.tip; X.s = s; X.pc = X.peers ? (X.peers.outbound || 0) + (X.peers.inbound || 0) : (s.peers || 0);
    X.lastOk = Date.now(); X.errCount = 0; X.lastErr = null; $('off').hidden = true;
    // The headline numbers are drawn at once; the heavier lists follow. One slow or failed list never wipes the page.
    renderStatus(); renderKpis(); feedViz();
    if (tipChanged || due || (!X.blocks.length && s.height > 0)) {
      const soft = (p, d) => veyApi(p).catch(() => d);
      const [bl, peers, tok, rol, sup, orph] = await Promise.all([soft('/api/blocks/latest?limit=30', null), soft('/api/peers', null), soft('/api/tokens', null),
        soft('/api/rollups', null), soft('/api/supply', null), soft('/api/orphans?limit=10', null)]);
      if (bl) X.blocks = bl; if (peers) X.peers = peers; if (tok) X.tok = tok; if (rol) X.rol = rol; if (sup) X.sup = sup; if (orph) X.orph = orph;
      if (bl) X.heavyAt = Date.now();  // a failed block list is asked again on the next round
      X.pc = X.peers ? (X.peers.outbound || 0) + (X.peers.inbound || 0) : (s.peers || 0);
      renderStatus(); renderKpis(); renderBlocks(); renderNetwork(); renderTreasury().catch(() => {}); feedViz();
    }
    loadTxs().catch(() => {});
    if (X.newTip) followView();
  } catch (e) {
    X.errCount++; X.lastErr = String(e.message || e).slice(0, 140); VEY.endpoint = null; X.ep = null;
    // A short hiccup keeps the last numbers on screen (they are only a few seconds old); the red state comes after 3 failed rounds in a row.
    if (X.s && X.errCount < 3 && Date.now() - X.lastOk < 60000) { renderStatus(); }
    else {
      X.s = null; X.tipSeen = null;
      renderStatus(); renderKpis(); $('off').hidden = false; $('off').textContent = 'Not connected to a Veylon Mainnet node: ' + X.lastErr + '. This page only reads Mainnet and never falls back to testnet. You can choose a node under "Node connection" at the bottom.';
    }
  } finally { X.busy = false; }
}

// ---------- Genesis Treasury ----------
// Shown only when the chain has opened a treasury (QIP-0028/0029). Every figure is the node's own answer.
function circles(p, rules) {
  const t = p.tally, mark = ok => ok ? '\u2713' : '\u2717';
  if (t && rules) return 'Miners ' + mark(t.miners_ok) + ' ' + num(t.miner_yes) + '/' + num(t.window) + ' blocks \u00b7 Nodes ' + mark(t.nodes_ok) + ' ' + num(t.node_yes_count) + '/' + num(p.nodes_counted) + ' \u00b7 Holders ' + mark(t.holders_ok) + ' ' + esc(amt(t.holder_yes, 0)) + ' yes, ' + esc(amt(t.holder_no, 0)) + ' no';
  return 'miners ' + num(p.miner_yes) + ' blocks \u00b7 nodes ' + num(p.nodes_voted) + '/' + num(p.nodes_counted) + ' \u00b7 holders ' + num(p.holders_voted);
}
function proposalRow(p, rules) {
  const a = p.action || {}, s = a.Spend || a.spend, l = a.Lane || a.lane;
  const what = s ? 'Spend <b class="num">' + esc(amt(s.amount)) + '</b> to ' + link(s.to, short(s.to, 8, 6)) : l ? (l.attestors.length ? 'Open the card sale lane' : 'Close the card sale lane') : esc(JSON.stringify(a));
  const r = p.receipt;
  return '<tr><td class="num">#' + num(p.id) + '</td><td>' + what + '<br><span class="mut small">' + esc(p.title) + '</span></td><td>' + esc(p.status) + '</td><td class="small">' + circles(p, rules) +
    (r ? '<br>Proof at block ' + link(String(r.height), '#' + num(r.height)) + ': treasury ' + esc(amt(r.vault_before)) + ' \u2192 ' + esc(amt(r.vault_after)) + ', receiver ' + esc(amt(r.to_before)) + ' \u2192 ' + esc(amt(r.to_after)) + ', coins created: ' + esc(amt(r.supply_after - r.supply_before)) : '') + '</td></tr>';
}
async function renderTreasury() {
  const box = $('treasury-s'); if (!box) return;
  const t = await veyApi('/api/treasury').catch(() => null);
  if (!t || !t.active) { box.hidden = true; return; }
  const c = t.card || {}, inn = t.domain_in + t.other_in + t.donated + t.forfeited, out = t.released + t.spent + t.fees_paid;
  // Anyone may pay the address directly; the treasury counters do not include such payments.
  const direct = t.balance - (inn - out);
  const recent = (c.recent || []).slice().reverse().slice(0, 5), props = (t.proposals || []).slice(0, 8);
  const canSpend = !!t.rules;
  const cell = (label, value, title) => '<div title="' + esc(title) + '"><b>' + value + '</b><span>' + esc(label) + '</span></div>';
  box.hidden = false;
  $('treasury-note').textContent = 'Live on mainnet \u00b7 no private key \u00b7 VEY leaves only by a vote of miners, nodes and holders';
  $('treasury').innerHTML = '<div class="kpi xkpi">' +
    cell('Treasury balance', esc(amt(t.balance, 3)), 'What the treasury holds now, from the chain state') +
    cell('Domain payments in', esc(amt(t.domain_in, 3)), num(t.domain_payments) + ' .vey payments, each one whole: nothing burned') +
    cell('Total burned', esc(amt(t.total_burned, 3)), 'All VEY ever burned on this chain: none from .vey names') +
    (canSpend ? cell('Sold by card (test)', esc(amt(t.released, 3)), 'Sent to buyers after a confirmed test payment') : '') +
    cell('Spent by vote', esc(amt(t.spent, 3)), 'Sent out after all three circles said yes') + '</div>' +
    kv([
      ['Treasury address', '<span class="k">' + esc(t.address) + '</span>' + copy(t.address) + ' ' + link(t.address, 'Open')],
      ['Other money in', 'Gifts ' + esc(amt(t.donated)) + ' \u00b7 former burns ' + esc(amt(t.other_in)) + ' \u00b7 lost vote deposits ' + esc(amt(t.forfeited)) + ' \u00b7 sent straight to the address ' + esc(amt(Math.max(0, direct)))],
      ['Check', 'Counted by the treasury: in ' + esc(amt(inn)) + ' \u2212 out ' + esc(amt(out)) + ' = ' + esc(amt(inn - out)) + (direct >= 0 ? ' \u2713 all of it is in the balance of ' + esc(amt(t.balance)) + (direct > 0 ? '; the other ' + esc(amt(direct)) + ' was sent straight to this address by ordinary payments' : '') : ' \u2717 the balance is only ' + esc(amt(t.balance)))],
      ['Who can spend', canSpend ? 'No key. Only a vote where miners (' + t.rules.miner_pct + '%), nodes (' + t.rules.node_pct + '%) and coin holders (' + t.rules.holder_pct + '%) all say yes.' : 'No key. Voting on spending is not open on mainnet yet, so today nothing can leave the treasury.'],
      canSpend ? ['Node circle', num(t.nodes.counted) + ' counted of ' + num(t.nodes.registered) + ' registered'] : null,
      canSpend ? ['Card sale', !c.lane ? 'closed (no vote has opened it)' : c.frozen ? 'paused' : 'open in test mode \u00b7 limit ' + num((c.buyer_limit_cents || 0) / 100) + ' EUR per buyer a day \u00b7 ' + num(c.queued) + ' waiting'] : null,
      t.snapshot ? ['Holographic proof', 'Snapshot at block ' + link(String(t.snapshot.height), '#' + num(t.snapshot.height)) + ' in ' + t.snapshot.fragments + ' fragments, any ' + t.snapshot.needed + ' rebuild it<br><span class="k">' + esc(t.snapshot.root) + '</span>'] : null
    ]) +
    (props.length ? '<h3 class="xsub">Votes</h3><div class="tscroll"><table><tr><th>No.</th><th>What</th><th>Status</th><th>Three circles</th></tr>' + props.map(p => proposalRow(p, t.rules)).join('') + '</table></div>' : '') +
    (recent.length ? '<h3 class="xsub">Latest card purchases (test)</h3><div class="tscroll"><table><tr><th>Block</th><th>Buyer</th><th>Paid</th><th>Received</th></tr>' +
      recent.map(x => '<tr><td>' + link(String(x.height), '#' + num(x.height)) + '</td><td>' + link(x.buyer, short(x.buyer, 8, 6)) + '</td><td class="num">' + (x.paid_cents / 100).toFixed(2) + ' ' + esc(x.currency) + '</td><td class="num">' + esc(amt(x.vey)) + '</td></tr>').join('') + '</table></div>' : '');
}

// ---------- search ----------
// vey1 address = "vey1" + hex(version 00 | owner tag 32 | account id 32 | encryption key 1184 | checksum 4)
const ADDRESS_RE = /^vey100[0-9a-f]{2504}$/;
const validName = s => /^[a-z0-9-]{1,100}$/.test(s) && !s.startsWith('-') && !s.endsWith('-') && s.slice(2, 4) !== '--';
function parseQuery(raw) {
  const q = String(raw || '').trim(); if (!q) return null;
  let m;
  if ((m = q.match(/^#?(\d{1,12})$/))) return {type: 'block', id: m[1]};
  if (/^(0x)?[0-9a-f]{64}$/i.test(q)) return {type: 'hash', id: q.replace(/^0x/i, '').toLowerCase()};
  if (/^veyt1[0-9a-f]+$/i.test(q)) return {type: 'testnet'};
  if (/^vey1@/i.test(q)) return {type: 'handle', id: q.toLowerCase()}; // a short name, not an address or an e-mail
  if (/^vey1/i.test(q)) { const a = q.toLowerCase(); return ADDRESS_RE.test(a) ? {type: 'account', id: a.slice(70, 134), address: a} : {type: 'badaddr'}; }
  const d = q.toLowerCase();
  if (/\.vey$/.test(d)) return {type: 'domain', id: d.slice(0, -4)};
  if (/^[0-9a-f]{16,63}$/.test(d)) return {type: 'partial'};
  if (/^[a-z0-9-]{3,32}$/.test(d)) return {type: 'domain', id: d};
  return {type: 'unknown'};
}
const notFound = e => /not found|unknown tx|not registered/i.test((e && e.message) || '');
const head = (title, extra) => '<div class="xd-head"><h2>' + title + '</h2>' + (extra || '') + '<button type="button" class="btn sec xclose" data-close>Close</button></div>';
const kv = rows => '<table class="xkv">' + rows.filter(Boolean).map(([k, v]) => '<tr><th>' + esc(k) + '</th><td>' + v + '</td></tr>').join('') + '</table>';
const raw = d => '<details class="adv xraw"><summary class="small mut">Raw data (JSON)</summary><pre>' + esc(JSON.stringify(d, null, 1)) + '</pre></details>';
const msg = (title, text) => head(esc(title)) + '<p class="notice">' + text + '</p>';
const warnBox = w => w ? '<p class="notice err">' + esc(w) + '</p>' : '';
async function tipHeight() { if (X.s) return X.s.height; const s = await veyApi('/api/status'); return s.height; }
async function loadTokens() { if (!X.tok.length) X.tok = await veyApi('/api/tokens').catch(() => []); }

async function blockView(id) {
  const d = await veyApi('/api/block/' + id), tip = Math.max(d.height, await tipHeight()), conf = tip - d.height + 1;
  const nav = '<span class="xnav">' + (d.height > 1 ? link(String(d.height - 1), '← Previous') : '') + (d.height < tip ? link(String(d.height + 1), 'Next →') : '') + '</span>';
  const txs = d.txs || [];
  if (txs.some(t => t.kind === 'token_transfer')) await loadTokens();
  X.view = {kind: 'block', height: d.height};
  return head('Block <span class="num">#' + num(d.height) + '</span>', nav) + kv([
    ['Time', esc(utc(d.timestamp_ms)) + ' <span class="mut">(' + esc(ago(d.timestamp_ms)) + ')</span>'],
    ['Confirmations', '<span class="num" id="d-conf">' + num(conf) + '</span>'],
    ['Reward', '<span class="num">' + esc(amt(d.coinbase_total)) + '</span>'],
    ['Hash', '<span class="k">' + esc(d.hash) + '</span>' + copy(d.hash)],
    ['Previous block', d.height > 1 ? link(d.parent, short(d.parent, 16, 8)) : '<span class="k">' + esc(short(d.parent, 16, 8)) + '</span>'],
    ['Mined with', esc(d.algo)],
    ['Difficulty', '<span class="num">' + num(d.difficulty) + '</span>'],
    ['Size', '<span class="num">' + num(d.size_bytes) + ' bytes</span>']
  ]) + '<h3 class="xsub">' + num(txs.length) + ' transaction' + (txs.length === 1 ? '' : 's') + '</h3><div class="tscroll"><table><tr><th>Transaction</th><th>Type</th><th>Amount</th><th>Fee</th></tr>' +
    txs.map(t => '<tr><td>' + link(t.hash, short(t.hash)) + '</td><td>' + chip(t.kind) + '</td><td class="num">' + txAmount(t) + '</td><td class="num">' + (t.fee != null ? esc(amt(t.fee)) : '&ndash;') + '</td></tr>').join('') + '</table></div>' + raw(d);
}
async function txView(hash) {
  const d = await veyApi('/api/tx/' + hash), done = d.status === 'committed';
  const blk = done ? await veyApi('/api/block/' + d.height).catch(() => null) : null;
  if (d.kind === 'token_transfer') await loadTokens();
  const acc = a => link(a, short(a, 16, 8)) + copy(a);
  const from = d.from_account || d.from || d.account_id, to = d.to_account || (d.kind === 'token_transfer' ? d.to : null);
  X.view = {kind: 'tx', raw: hash, pending: !done, height: d.height};
  return head('Transaction', '<span class="pill ' + (done ? 'live' : 'warn') + '">' + (done ? 'confirmed' : 'pending') + '</span>') +
    (d.kind === 'shielded' ? '<p class="notice ok">Shielded transaction: amounts, sender and receiver are hidden by design.</p>' : '') + kv([
      ['Type', chip(d.kind)],
      ['Hash', '<span class="k">' + esc(d.hash) + '</span>' + copy(d.hash)],
      done ? ['Block', link(String(d.height), '#' + num(d.height))] : ['Block', '<span class="mut">waiting to be mined</span>'],
      done ? ['Confirmations', '<span class="num" id="d-conf">' + num(d.confirmations) + '</span>'] : null,
      blk ? ['Time', esc(utc(blk.timestamp_ms)) + ' <span class="mut">(' + esc(ago(blk.timestamp_ms)) + ')</span>'] : null,
      from ? ['From', acc(from)] : null,
      to ? ['To', acc(to)] : null,
      d.handle ? ['Short name', link(d.handle, d.handle)] : null,
      d.kind === 'shielded' ? null : ['Amount', '<span class="num">' + txAmount(d) + '</span>'],
      d.fee != null ? ['Fee', '<span class="num">' + esc(amt(d.fee)) + '</span>'] : null,
      d.domain && d.kind !== 'domain_subdomain' ? ['Name', link(d.domain, d.domain) + ' for ' + num(d.terms) + ' term(s), ' + (Number(d.to_treasury) > 0 ? esc(amt(d.to_treasury)) + ' to the Genesis Treasury, nothing burned' : esc(amt(d.burned)) + ' burned')] : null,
      d.domain && d.kind === 'domain_subdomain' ? ['Name', link(d.domain, d.domain) + (d.removed ? ' removed' : ' opened')] : null,
      d.nonce != null && d.kind !== 'coinbase' ? ['Account sequence', '<span class="num">' + num(d.nonce) + '</span>'] : null,
      d.proof_system ? ['Proof', '<span class="k">' + esc(d.proof_system) + '</span> &middot; ' + num(d.proof_bytes) + ' bytes<br><span class="mut small">' + esc(/-zk(-|$)/.test(d.proof_system) ? 'Winterfell STARK, zero-knowledge form (QIP-0043): in-circuit Merkle membership, nullifiers and ownership. Experimental: not peer-reviewed and not externally audited.' : d.proof_note || '') + '</span>'] : null,
      d.nullifiers ? ['Notes', num(d.nullifiers.length) + ' spent &middot; ' + num((d.commitments || []).length) + ' created'] : null,
      ['Size', '<span class="num">' + num(d.size_bytes) + ' bytes</span>']
    ]) + raw(d);
}
async function accountView(id, address) {
  const d = await veyApi('/api/account/' + id);
  const tokens = d.tokens || [], unb = d.unbonding || [], del = d.delegations || [];
  if (tokens.length) await loadTokens();
  X.view = {kind: 'account', raw: id, address};
  return head('Account', '<span class="pill ' + (d.exists || tokens.length ? 'live' : '') + '">' + (d.exists || tokens.length ? 'active' : 'no activity yet') + '</span>') + kv([
    d.handle ? ['Short name', link(d.handle, d.handle) + copy(d.handle)] : null,
    ['Account id', '<span class="k">' + esc(d.account_id) + '</span>' + copy(d.account_id)],
    address ? ['From address', '<span class="k">' + esc(short(address, 16, 8)) + '</span> <span class="mut small">(the address checksum is not checked here)</span>'] : null,
    ['Public balance', '<span class="num">' + esc(amt(d.available)) + '</span>'],
    d.withdrawable ? ['Withdrawable', '<span class="num">' + esc(amt(d.withdrawable)) + '</span>'] : null,
    d.vesting_total ? ['Vesting', '<span class="num">' + esc(amt(d.vesting_total)) + '</span> (' + esc(amt(d.vesting_unlocked)) + ' unlocked)'] : null,
    ['Public transactions sent', '<span class="num">' + num(d.nonce) + '</span>'],
    del.length ? ['Staked', del.map(([v, a]) => 'validator ' + num(v) + ': ' + esc(amt(a))).join('<br>')] : null,
    unb.length ? ['Unbonding', unb.map(([v, a]) => 'validator ' + num(v) + ': ' + esc(amt(a))).join('<br>')] : null,
    tokens.length ? ['Tokens', tokens.map(([tid, sym, bal]) => esc(tokenAmt(tid, bal, sym))).join('<br>')] : null
  ]) + '<p class="small mut">Shielded (private) balances are never shown. Nodes do not keep a per-account history yet.</p>' + raw(d);
}
async function domainView(label) {
  const full = label + '.vey', sub = label.includes('.');
  try {
    const d = await veyApi('/api/domain/' + encodeURIComponent(label));
    const never = Number(d.expires_at_height) >= 1.8e19, left = d.expires_at_height - d.height, days = Math.max(0, Math.round(left * target() / 86400));
    X.view = {kind: 'domain'};
    return head('<span class="num">' + esc(full) + '</span>', '<span class="pill ' + (d.active ? 'live' : 'warn') + '">' + (d.active ? 'registered' : 'expired') + '</span>') + warnBox(d.phishing_warning) + kv([
      d.held_until_height ? ['Held for its previous owner until block', '<span class="num">#' + num(d.held_until_height) + '</span>'] : null,
      sub ? ['Under the name', link(label.slice(label.indexOf('.') + 1) + '.vey', label.slice(label.indexOf('.') + 1) + '.vey')] : null,
      [sub ? 'Points to account' : 'Owner account', link(d.owner, short(d.owner, 16, 8)) + copy(d.owner)],
      ['Registered in block', link(String(d.registered_height), '#' + num(d.registered_height))],
      never ? ['Expires', '<b>never</b> <span class="mut">(registered forever)</span>'] : ['Expires at block', '<span class="num">#' + num(d.expires_at_height) + '</span>' + (d.active ? ' <span class="mut">(in about ' + num(days) + ' days)</span>' : '')],
      sub ? null : ['Renewals', '<span class="num">' + num(d.renewals) + '</span>'],
      sub ? null : ['Total paid', esc(amt(d.total_paid)) + ' <span class="mut">(' + (Number(d.total_burned) ? esc(amt(d.total_burned)) + ' burned' : 'to the Genesis Treasury, nothing burned') + ')</span>']
    ]) + raw(d);
  } catch (e) {
    if (!notFound(e)) throw e;
    if (sub) {
      X.view = {kind: 'domain'};
      return head('<span class="num">' + esc(full) + '</span>', '<span class="pill warn">not opened</span>') +
        '<p>Nobody has opened this name. Only the owner of the name above it can.</p>';
    }
    const p = await veyApi('/api/domain-price/' + encodeURIComponent(label));
    const days = Math.round(p.term_blocks * target() / 86400);
    X.view = {kind: 'domain'};
    return head('<span class="num">' + esc(full) + '</span>', '<span class="pill live">available</span>') + warnBox(p.phishing_warning) +
      '<p>Nobody has registered this name. Price: <b class="num">' + esc(amt(p.price)) + '</b> for one term of ' + num(p.term_blocks) + ' blocks (about ' + num(days) + ' days at ' + target() + ' s blocks); ' + (Number(p.to_treasury) > 0 ? 'all of it goes to the Genesis Treasury, nothing is burned' : esc(amt(p.burned)) + ' of it is burned') + '.</p>' +
      '<p class="row"><a class="btn" href="wallet/#domains">Register in the wallet</a></p>';
  }
}
async function handleView(name) {
  X.view = {kind: 'handle'};
  try {
    const d = await veyApi('/api/handle/' + encodeURIComponent(name));
    return head('<span class="num">' + esc(d.name) + '</span>', '<span class="pill ' + (d.active ? 'live' : 'warn') + '">' + (d.active ? 'Veylon short name' : 'turned off') + '</span>') + kv([
      ['Safety code', '<span class="k">' + esc(d.fingerprint) + '</span>'],
      ['Owner account', link(d.owner, short(d.owner, 16, 8)) + copy(d.owner)],
      ['Registered in block', link(String(d.claimed_height), '#' + num(d.claimed_height))],
      d.updated_height !== d.claimed_height ? ['Last changed in block', link(String(d.updated_height), '#' + num(d.updated_height))] : null
    ]) + '<p class="small mut">This page shows what the node answers. A Veylon wallet checks the owner\u2019s signature itself before it pays.</p>' + raw(d);
  } catch (e) {
    if (!/no wallet|not found|404|check digit|typo|handle/i.test((e && e.message) || '')) throw e;
    return msg('No such short name', esc(e.message || 'Nobody has registered this name.') + '');
  }
}
async function buildView(p) {
  if (p.type === 'handle') return handleView(p.id);
  if (p.type === 'testnet') return msg('Testnet address', 'This address starts with <code>veyt1</code>, so it belongs to the test network. This explorer reads Veylon Mainnet only.');
  if (p.type === 'badaddr') return msg('Not a complete address', 'A mainnet address starts with <code>vey1</code> and is 2,510 characters long. Paste all of it, or use the 64-character account id.');
  if (p.type === 'partial') return msg('Only part of a hash', 'Paste the full 64-character hash. To look up a name, add <code>.vey</code> to it.');
  if (p.type === 'unknown') return msg('Search not understood', 'Try a block number (for example <code>1000</code>), a 64-character block or transaction hash, an account id, a <code>vey1</code> address or a name like <code>alice.vey</code>.');
  if (p.type === 'block') {
    try { return await blockView(p.id); } catch (e) {
      if (!notFound(e)) throw e;
      const tip = await tipHeight();
      return msg('Block #' + num(p.id) + ' not found', Number(p.id) > tip ? 'It has not been mined yet. The newest block is ' + link(String(tip), '#' + num(tip)) + '.' : 'This node does not have that block.');
    }
  }
  if (p.type === 'account') return accountView(p.id, p.address);
  if (p.type === 'domain') {
    if (!validName(p.id)) return msg('Not a valid .vey name', 'A name is 1 to 100 characters (a to z, 0 to 9 and hyphens) and does not start or end with a hyphen. On mainnet a new registration needs 3 to 32 characters; the testnet accepts 1 to 100 (QIP-0023).');
    return domainView(p.id);
  }
  // a 64-character value: block, then transaction, then account
  try { return await blockView(p.id); } catch (e) { if (!notFound(e)) throw e; }
  try { return await txView(p.id); } catch (e) { if (!notFound(e)) throw e; }
  return '<p class="notice">No block or transaction has this hash (transaction search covers the last 5,000 blocks). Here it is as an account id:</p>' + await accountView(p.id);
}
async function go(text, opts = {}) {
  const {push = true, quiet = false} = opts;
  const p = parseQuery(text);
  if (!p) return closeDetail(push);
  const seq = ++X.seq, box = $('detail');
  if (push) history.pushState(null, '', '?q=' + encodeURIComponent(p.address ? p.id : String(text).trim()));
  if (!quiet) {
    X.view = null; $('detail-s').hidden = false; box.innerHTML = '<p class="mut">Searching&hellip;</p>';
    $('detail-s').scrollIntoView({behavior: VEY_RM ? 'auto' : 'smooth', block: 'start'});
  }
  let html;
  try { html = await buildView(p); }
  catch (e) { if (quiet) return; html = head('Could not search') + '<p class="notice err">' + esc(e.message || e) + '</p>'; }
  if (seq !== X.seq) return;
  box.innerHTML = html;
  if (!quiet) { box.classList.remove('fade'); void box.offsetWidth; box.classList.add('fade'); }
}
function closeDetail(push) {
  X.seq++; X.view = null; $('detail-s').hidden = true; $('detail').innerHTML = '';
  if (push && location.search) history.pushState(null, '', location.pathname);
  $('q').value = '';
}
// a new block: keep the open result current
function followView() {
  const v = X.view; if (!v || !X.s) return;
  if (v.kind === 'tx' && v.pending) go(v.raw, {push: false, quiet: true});
  else if (v.kind === 'account') go(v.address || v.raw, {push: false, quiet: true});
  else if ((v.kind === 'block' || v.kind === 'tx') && v.height && $('d-conf')) $('d-conf').textContent = num(Math.max(1, X.s.height - v.height + 1));
}

// ---------- wiring ----------
$('sf').addEventListener('submit', e => { e.preventDefault(); const q = $('q').value.trim(); $('q').blur(); if (q) go(q); });
document.addEventListener('click', e => {
  if (e.target.closest('[data-close]')) return closeDetail(true);
  const a = e.target.closest('a[data-q]');
  if (!a || e.button || e.ctrlKey || e.metaKey || e.shiftKey) return;
  e.preventDefault(); $('q').value = a.dataset.q; go(a.dataset.q);
});
addEventListener('popstate', () => { const q = new URLSearchParams(location.search).get('q') || ''; $('q').value = q; go(q, {push: false}); });
$('vz-reset').onclick = () => X.viz && X.viz.reset();
addEventListener('online', () => refresh()); addEventListener('offline', () => { X.s = null; renderStatus(); renderKpis(); });
try { X.viz = VeyViz.create($('viz'), $('vizwrap'), $('vz-tip'), {reducedMotion: VEY_RM}); window.__viz = X.viz; } catch (e) { console.error('3D scene failed: ' + e.message); $('viz-l').textContent = '3D view unavailable in this browser.'; }
renderStatus(); refresh(); setInterval(() => { if (!document.hidden) refresh(); }, POLL_MS);
setInterval(() => { if (!document.hidden && X.s) { tickAges(); renderStatus(); } }, 1000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
probeNodes().catch(() => {}); setInterval(() => { if (!document.hidden) probeNodes().catch(() => {}); }, 60000);
const q0 = new URLSearchParams(location.search).get('q');
if (q0) { $('q').value = q0; go(q0, {push: false}); }
})();
