// The app around the wallet: home screen, first run, explorer, connection state.
// Wallet, names and miner are the same modules the website uses (../wallet/).
import {loadNames, resolveName} from '../wallet/handles.js';

const $ = id => document.getElementById(id);
const esc = veyEsc;
const num = n => Number(n).toLocaleString('en-US', {maximumFractionDigits: 2});
const hhmm = t => new Date(t).toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit'});
const load = k => { try { return JSON.parse(localStorage.getItem('vey.app.' + k)); } catch (_) { return null; } };
const keep = (k, v) => localStorage.setItem('vey.app.' + k, JSON.stringify({at: Date.now(), v}));

const current = () => document.querySelector('.pane.on')?.id.slice(2) || 'home';
const go = name => document.querySelector(`.tabs button[data-t="${name}"]`).click();
const unlocked = () => !$('v-main').classList.contains('hidden');
document.addEventListener('click', e => { const b = e.target.closest('[data-go]'); if (b) go(b.dataset.go); });

// ---------- connection state ----------
let lastOk = 0;
function netState() {
  const on = navigator.onLine && Date.now() - lastOk < 90000;   // refreshed every 60 s
  $('net-state').innerHTML = on ? '<span class="dot ok"></span>online' : navigator.onLine ? '<span class="dot warn"></span>connecting' : '<span class="dot off"></span>offline';
}
async function api(path) { const r = await veyApi(path); lastOk = Date.now(); netState(); return r; }

// ---------- home ----------
let showStats = function showStats(c) {
  if (!c) return;
  const s = c.v;
  $('home-height').textContent = num(s.height);
  $('home-rate').textContent = num(Math.round(s.network_hashrate.cpu));
  $('home-supply').textContent = num(s.mined_total / 1e9);
  $('home-peers').textContent = s.peers;
  $('home-asof').textContent = 'as of ' + hhmm(c.at);
}
async function stats() {
  try { const s = await api('/api/status'); keep('status', s); } catch (_) { netState(); }
  showStats(load('status'));
}
function homeName() {
  const shown = !$('h-mine').classList.contains('hidden') && $('h-name').textContent;
  $('home-name-text').textContent = shown || 'No name yet';
  $('home-name-b').textContent = shown ? 'Manage name and address' : 'Get a free name';
}
new MutationObserver(homeName).observe($('h-box'), {subtree: true, childList: true, attributes: true, characterData: true});

// ---------- explorer ----------
const row = (k, v) => `<tr><th>${esc(k)}</th><td class="k">${esc(v)}</td></tr>`;
const table = rows => `<div class="tscroll"><table>${rows.join('')}</table></div>`;
const when = ms => new Date(ms).toLocaleString('en-GB');
const link = (q, text) => `<a href="#" data-q="${esc(q)}">${esc(text)}</a>`;

async function show(q) {
  const box = $('x-res'); box.classList.remove('hidden'); box.textContent = 'Searching…';
  try {
    if (/^vey1@/i.test(q)) {
      await loadNames();
      const chain = (await api('/api/status')).chain_id;
      const v = await resolveName(q, chain);
      box.innerHTML = `<b>${esc(v.name)}</b>` + table([row('Safety code', v.fingerprint), row('State', v.active ? 'active' : 'turned off by its owner'), row('Address', v.address)]) + '<p class="small mut">The owner’s signature was checked on this device.</p>';
    } else if (/\.vey$/i.test(q)) {
      const label = q.slice(0, -4).toLowerCase();
      const j = await veyPost('/rpc', {jsonrpc: '2.0', id: 1, method: 'veylon_resolveDomain', params: [label]});
      if (j.result) box.innerHTML = `<b>${esc(label)}.vey</b>` + table(Object.entries(j.result).map(([k, v]) => row(k.replace(/_/g, ' '), typeof v === 'object' ? JSON.stringify(v) : v)));
      else if (/not registered/.test(j.error?.message)) box.innerHTML = `<b>${esc(label)}.vey</b> is not registered.`;
      else throw new Error(j.error?.message || 'No answer');
    } else if (/^\d+$/.test(q) || /^[0-9a-f]{64}$/i.test(q)) {
      let tx = null;
      if (q.length === 64) try { tx = await api('/api/tx/' + q); } catch (_) {}
      if (tx) box.innerHTML = '<b>Transaction</b>' + table([row('Hash', tx.hash), row('Kind', tx.kind), row('Status', tx.status), row('Confirmations', tx.confirmations)]) + `<p class="small">In ${link(tx.height, 'block ' + tx.height)}</p>`;
      else {
        const b = await api('/api/block/' + q);
        box.innerHTML = `<b>Block ${num(b.height)}</b>` + table([row('Hash', b.hash), row('Parent', b.parent), row('Time', when(b.timestamp_ms)), row('Difficulty', b.difficulty), row('Reward', num(b.coinbase_total / 1e9) + ' VEY'), row('Size', num(b.size_bytes) + ' bytes')])
          + (b.txs.length ? '<p class="small">' + b.txs.map(t => link(t.hash, t.kind + ' ' + t.hash.slice(0, 16) + '…')).join('<br>') + '</p>' : '');
      }
    } else box.textContent = 'Type a block number, a 64-character hash, vey1@name or name.vey.';
  } catch (e) {
    box.textContent = /No Veylon node reachable|Failed to fetch/.test(e.message) ? 'Offline. Search needs a connection.' : 'Not found or not available: ' + e.message;
  }
}
$('x-form').onsubmit = e => { e.preventDefault(); const q = $('x-q').value.trim(); if (q) show(q); };
$('t-explorer').addEventListener('click', e => { const a = e.target.closest('[data-q]'); if (!a) return; e.preventDefault(); $('x-q').value = a.dataset.q; show(a.dataset.q); });

function showBlocks(c) {
  if (!c) return;
  $('x-blocks').innerHTML = c.v.map(b => `<tr><td>${link(b.height, num(b.height))}</td><td>${esc(hhmm(b.timestamp_ms))}</td><td>${esc(b.tx_count)}</td></tr>`).join('');
  $('x-asof').textContent = 'as of ' + hhmm(c.at);
}
function showNodes(c) {
  if (!c) return;
  const up = c.v.filter(p => p.up).length;
  $('x-nodes-note').textContent = `${up} connected \u00b7 ${c.v.length - up} not answering \u00b7 ${c.v.length} known`;
  $('x-nodes').innerHTML = '';
}
async function explorer() {
  showBlocks(load('blocks')); showNodes(load('peers'));
  try { keep('blocks', await api('/api/blocks/latest?limit=10')); showBlocks(load('blocks')); } catch (_) { netState(); }
  try {
    const raw = await api('/api/peers');
    const live = (raw.discovery && raw.discovery.nodes) ? raw.discovery.nodes.filter(n => n && n.connected !== false) : [];
    keep('peers', live.length ? live.map(n => ({name: n.addr || n.node_address, up: true, inbound: false})) : (raw.peers || []).filter(p => p.up).map(p => ({name: p.name, up: p.up, inbound: p.inbound})));
    showNodes(load('peers'));
  } catch (_) {}
}

// ---------- first run ----------
let fresh = false;                       // this session created or restored the wallet
const box = $('h-box'), boxHome = [box.parentNode, box.nextSibling];
function setup(step) {
  document.body.dataset.setup = step ? '1' : '';
  $('v-setup').classList.toggle('hidden', !step);
  $('v-main').style.display = step ? 'none' : '';
  if (step === 1) { $('su-name-slot').append(box); $('su-1').classList.remove('hidden'); $('su-2').classList.add('hidden'); }
  else if (box.parentNode === $('su-name-slot')) boxHome[0].insertBefore(box, boxHome[1]);
  if (step === 2) { $('su-1').classList.add('hidden'); $('su-2').classList.remove('hidden'); }
  scrollTo(0, 0);
}
for (const id of ['b-create', 'b-restore']) $(id).addEventListener('click', () => { fresh = true; });
$('su-next').onclick = () => setup(2);
$('su-mine').onclick = () => { setup(0); go('miner'); };
$('su-skip').onclick = () => { setup(0); go('home'); };

let wasOpen = false;
new MutationObserver(() => {
  const open = unlocked();
  if (open && !wasOpen) {
    window.veyMiner?.refresh();
    if (fresh) { fresh = false; setup(1); }
  }
  if (!open && document.body.dataset.setup) setup(0);
  wasOpen = open;
  // a soft lock keeps the miner running: say so on the lock screen
  if (!open && $('go').textContent === 'Stop') $('u-addr').textContent = 'Mining is still running. ' + $('u-addr').textContent.replace('Mining is still running. ', '');
}).observe($('v-main'), {attributes: true, attributeFilter: ['class']});

// ---------- which screen is open ----------
let tab = '';
function tabChanged() {
  const now = current(); if (now === tab) return;
  tab = now; document.body.dataset.tab = now; scrollTo(0, 0);
  if (now === 'home') stats();
  if (now === 'explorer') explorer();
}
for (const p of document.querySelectorAll('.pane')) new MutationObserver(tabChanged).observe(p, {attributes: true, attributeFilter: ['class']});

// ---------- refresh while visible ----------
let beat = 0;
setInterval(() => {
  netState();
  if (document.hidden) return;
  beat++;
  if (beat % 3 === 0 && tab === 'home') stats();
  if (beat % 3 === 0 && tab === 'explorer') explorer();
  if (beat % 12 === 0 && unlocked() && navigator.onLine) $('m-refresh').click();
}, 5000);
addEventListener('online', () => { netState(); stats(); });
addEventListener('offline', netState);

showStats(load('status'));
tabChanged();
stats();
homeName();

// iPhone and iPad in Safari: install first, so the wallet is created inside the app
const ios = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
if (ios && !(navigator.standalone || matchMedia('(display-mode: standalone)').matches)) $('ios-hint').classList.remove('hidden');
$('home-ver').textContent = window.VeyAndroid?.versionCode ? 'Android app, build ' + VeyAndroid.versionCode() + '. Updates are signed and checked on this phone.' : 'Web app. Works offline after the first visit.';

// ---------- v3.0.2 live disk sizes & Power Tools (Quantum Vault + Capsules) ----------
function fmtDisk(b) {
  const n = Number(b) || 0;
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  return Math.round(n / 1024) + ' KB';
}
function updateDiskCard(s) {
  const h = Number(s && s.height) || 37989;
  const lightB = Number(s && s.estimated_light_bytes) || 2097152;
  const prunedB = Number(s && s.estimated_pruned_bytes) || Math.max(21695872, h * 580 + 3145728);
  const archB = Number(s && s.estimated_archive_bytes) || (h * 2600 + 4194304);
  if ($('app-disk-light')) $('app-disk-light').textContent = '~' + fmtDisk(lightB);
  if ($('app-disk-pruned')) $('app-disk-pruned').textContent = '~' + fmtDisk(prunedB);
  if ($('app-disk-archive')) $('app-disk-archive').textContent = '~' + fmtDisk(archB);
  if ($('app-doors-note') && window.VEY && VEY.endpoint) {
    const mode = VEY.pruned && VEY.pruned.has(VEY.endpoint) ? 'Pruned fallback' : 'Full Archive';
    $('app-doors-note').textContent = 'Connected: ' + VEY.endpoint.replace(/^https?:\/\//, '') + ' (' + mode + ') · dynamic /api/peers failover active.';
  }
}
const _origShowStats = showStats;
showStats = function(c) { _origShowStats(c); if (c && c.v) updateDiskCard(c.v); };
updateDiskCard(load('status')?.v);

function updateVaultTool() {
  if (!$('qv-json')) return;
  const owner = ($('qv-owner')?.value || '').trim() || 'vey1-owner-primary';
  const ben = ($('qv-ben')?.value || '').trim() || 'vey1-beneficiary-backup';
  const days = Math.max(1, Math.min(3650, parseInt($('qv-days')?.value || '180', 10) || 180));
  $('qv-json').textContent = JSON.stringify({
    schema: 'veylon.vault.intent.v1',
    network: 'veylon-mainnet',
    primary_scheme: 'ML-DSA-65',
    recovery_scheme: 'SLH-DSA-SHA2-128s',
    owner, beneficiary: ben,
    inactivity_days: days,
    inactivity_blocks_est: days * 2880
  }, null, 2);
}
function updateCapsuleTool() {
  if (!$('cap-out')) return;
  const clean = (($('cap-name')?.value || 'welcome').trim().toLowerCase().replace(/\.vey.*$/, '').replace(/[^a-z0-9-]/g, '')) || 'welcome';
  const mb = Math.max(0.1, Math.min(10000, parseFloat($('cap-mb')?.value || '4') || 4));
  const data = Math.ceil((mb * 1024) / 256);
  const parity = Math.max(1, Math.ceil(data * 0.5));
  $('cap-out').textContent = clean + '.vey → https://' + clean + '.vey.fthelper.app · L1 Root ~1 KB · ' + data + ' data + ' + parity + ' parity shards (256 KiB BLAKE3)';
}
for (const id of ['qv-owner', 'qv-ben', 'qv-days']) $(id)?.addEventListener('input', updateVaultTool);
for (const id of ['cap-name', 'cap-mb']) $(id)?.addEventListener('input', updateCapsuleTool);
$('qv-copy')?.addEventListener('click', () => veyCopy($('qv-json').textContent));
$('qv-dl')?.addEventListener('click', () => {
  const b = new Blob([$('qv-json').textContent], {type: 'application/json'});
  const u = URL.createObjectURL(b); const a = document.createElement('a');
  a.href = u; a.download = 'veylon-vault-intent.json'; document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(u);
});
updateVaultTool();
updateCapsuleTool();
