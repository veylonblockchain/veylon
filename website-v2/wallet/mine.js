// Light miner page. Mines alone (the public mining API of a node) or in a pool (/pool/work of a
// pool node, chosen in the pools card); it changes no network rule. Never starts by itself.
// Only the public payout address leaves the device, and the invite key to the pool it came from.
import init, {address_problem} from './miner-pkg/veylon_miner.js';

const APP = !!document.body.dataset.app;       // inside the app the miner is a tab, not a page
if (!APP) { veyHeader('pool.html'); veyFooter(); }
const $ = id => document.getElementById(id);
const KEY_TO = 'vey.miner.to';
const KEY_MODE = 'vey.miner.mode';
const WORKER = /Android|iPhone|iPad|Mobi/i.test(navigator.userAgent) ? 'phone' : 'browser';

let payout = '';                     // the full address the running job pays
let workers = [], phase = 'loading';    // loading | idle | running | paused
let chainId = 'veylon-mainnet', difficulty = 0, netRate = 0, height = 0;
let lastTip = '', lastJob = 0, poller = 0, busy = false, wake = null, battery = null;
const S = {hashes: 0, activeMs: 0, since: 0, accepted: 0, stale: 0, rejected: 0, shares: 0, blocks: 0, pauses: 0, prepareMs: 0, started: null, battStart: null, win: []};
let mode = localStorage.getItem(KEY_MODE) === 'pool' ? 'pool' : 'solo';
let run = null;                      // the pool this run works for: {url, key, name, invite, pool: private pool id}
let shareDiff = 0, pct = 0, holdUntil = 0, refusals = 0, poolFails = 0;
const pool = () => (window.veyPool ? window.veyPool.state() : null);
const usable = p => !!(p && p.url && p.info && p.info.enabled === true && (p.invite || p.info.private !== true));

const walletAddr = () => { try { return JSON.parse(localStorage.getItem(VEY.testchain ? 'vey.wallet.testchain' : 'vey.wallet.mainnet')).addr || ''; } catch (_) { return ''; } };
const chosen = () => ($('to-box').classList.contains('hidden') ? walletAddr() : $('to-in').value.trim());
const isName = t => /^vey1@/i.test(t);
let checkedName = ''; // the name and safety code the user has already seen
const say = (text, cls) => { $('msg').textContent = text; $('msg').style.color = cls === 'bad' ? 'var(--bad)' : cls === 'ok' ? 'var(--ok, #4ade80)' : ''; };
const short = a => a.slice(0, 14) + '\u2026' + a.slice(-10);

function showTo() {
  const w = walletAddr(), other = !$('to-box').classList.contains('hidden');
  $('to').textContent = other ? '' : w ? short(w) + '  (the wallet on this device)' : 'No address yet';
  $('to-none').classList.toggle('hidden', !!w);
  $('to').classList.toggle('hidden', other);
  $('to-change').classList.toggle('hidden', !w && other);   // nothing to go back to without a wallet
  $('to-change').textContent = other ? 'Use this device\u2019s wallet' : 'Use another address';
}
function active() { return S.activeMs + (phase === 'running' ? performance.now() - S.since : 0); }
function rate() {
  const now = performance.now();
  S.win = S.win.filter(x => now - x[0] < 15000);
  if (S.win.length < 2) return 0;
  return S.win.slice(1).reduce((a, x) => a + x[1], 0) / ((S.win[S.win.length - 1][0] - S.win[0][0]) / 1000);
}
const dur = s => s < 90 ? Math.round(s) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' days';
const clock = s => (s >= 3600 ? Math.floor(s / 3600) + ':' + String(Math.floor(s / 60) % 60).padStart(2, '0') : Math.floor(s / 60)) + ':' + String(Math.floor(s) % 60).padStart(2, '0');

// What the chosen way of mining means, in one or two plain lines.
function modeNote() {
  if (mode === 'solo') return 'On your own: a whole block at once, or nothing. A phone may wait very long.';
  const p = run || pool();
  if (!p) return 'The pool card on this page is loading.';
  if (run || usable(p)) return (p.invite ? 'Private pool' : 'Public pool') + (p.name ? ' \u201c' + p.name + '\u201d' : '') + ': many small payments, paid by each block straight to the members.' + (p.invite && !(pool() || {}).member ? ' The owner approves you first.' : '');
  if (!p.ready) return 'Looking for a pool\u2026';
  if (p.pool) return 'No node answers for your private pool right now. Try again in a moment, or use the public pool below.';
  return p.invite ? 'The pool from your invite does not answer. Ask its owner, or go back to the public pool below.' : 'No public pool is reachable right now. Paste an invite to a private pool below, or mine on your own.';
}
function paint() {
  const r = phase === 'running' ? rate() : 0, inPool = mode === 'pool';
  $('st-rate').textContent = r ? r.toFixed(r < 10 ? 1 : 0) : '\u2014';
  $('st-acc').textContent = inPool ? S.shares : S.accepted;
  $('st-acc-k').textContent = inPool ? 'shares the pool accepted' : 'blocks accepted';
  $('st-time').textContent = clock(active() / 1000);
  const need = inPool ? shareDiff : difficulty;
  $('st-eta').textContent = r && need ? '~' + dur(need / r) : '\u2014';
  $('st-eta-k').textContent = inPool ? 'average wait for a share' : 'average wait for a block';
  const late = S.stale || S.rejected ? ` \u00b7 late ${S.stale}, refused ${S.rejected}` : '';
  $('st-more').textContent = !height ? '' : inPool
    ? `Block ${height.toLocaleString('en-US')}` + (pct ? ` \u00b7 if this block is found, ${pct < 0.01 ? 'under 0.01' : pct.toFixed(2)}% of it is yours now` : '') + ` \u00b7 blocks your shares found: ${S.blocks}` + late
    : `Block ${height.toLocaleString('en-US')} \u00b7 whole network about ${Math.round(netRate).toLocaleString('en-US')} H/s` + late;
  for (const b of $('mode').querySelectorAll('[data-mode]')) {
    const on = b.dataset.mode === mode;
    b.classList.toggle('sec', !on); b.setAttribute('aria-pressed', on ? 'true' : 'false'); b.disabled = phase === 'running' || phase === 'paused';
  }
  $('mode-note').textContent = modeNote();
  const go = $('go');
  go.textContent = phase === 'running' ? 'Stop' : phase === 'paused' ? 'Resume mining' : 'Start mining';
  go.disabled = phase === 'loading';
  $('night').classList.toggle('hidden', phase !== 'running');
  if (!$('night-screen').classList.contains('hidden')) $('night-text').textContent = `Mining \u00b7 ${r ? r.toFixed(r < 10 ? 1 : 0) + ' H/s' : 'preparing'} \u00b7 ${inPool ? S.shares + ' shares' : S.accepted + ' blocks'}`;
  $('to-change').disabled = $('to-in').disabled = phase === 'running';
  if ($('threads')) $('threads').disabled = phase === 'running';
}

async function getText(path, opt) {
  let e;
  try {
    e = await veyEndpoint();
    const r = await fetch(e + path, Object.assign({signal: AbortSignal.timeout(30000), cache: 'no-store'}, opt));
    const text = await r.text();
    if (!r.ok) {
      let m = 'HTTP ' + r.status; try { m = JSON.parse(text).error || m; } catch (_) {}
      const x = new Error(m); x.node = true; throw x;
    }
    return text;
  } catch (x) { if (!x.node) veyFail(); throw x; }
}

async function poolText(path, opt) {
  const r = await fetch(run.url + path, Object.assign({signal: AbortSignal.timeout(30000), cache: 'no-store'}, opt));
  const text = await r.text();
  if (!r.ok) {
    let m = 'HTTP ' + r.status; try { m = JSON.parse(text).error || m; } catch (_) {}
    const x = new Error(m); x.node = true; throw x;
  }
  return text;
}
// The chain state the miner hashes over, one part at a time: only what was added since the last time
// is downloaded. All threads ask for the same part, so it is fetched once.
const parts = new Map();
function statePart(q) {
  if (!parts.has(q)) {
    const got = (async () => {
      const base = run ? run.url : await veyEndpoint();
      const r = await fetch(base + '/api/mining/state?' + q, {signal: AbortSignal.timeout(120000), cache: 'no-store'});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.arrayBuffer();
    })();
    parts.set(q, got);
    got.finally(() => setTimeout(() => parts.delete(q), 2000)).catch(() => {});
  }
  return parts.get(q);
}
const waiting = m => /approve your address|not a member/i.test(m);
function askOwner(yes) {
  const byHand = yes && !(run && run.pool);   // a private pool receives the request itself
  $('copy-addr').classList.toggle('hidden', !byHand);
  if (byHand) say('Waiting for the pool owner to approve your address. Send it to them (button below); mining starts by itself after that.');
  else if (yes) say('Waiting for the pool owner to approve you. Mining starts by itself after that.');
}
async function poolTick(force) {
  if (Date.now() < holdUntil) return;
  const s = JSON.parse(await poolText('/api/status'));
  height = s.height; netRate = s.network_hashrate.cpu; difficulty = s.difficulty.cpu;
  if (s.chain_id !== chainId) { halt('idle'); say('This pool works on another network. Mining stopped.', 'bad'); return; }
  if (!force && s.tip === lastTip && Date.now() - lastJob < 20000) return;
  // the speed hint lets the pool hand a slow device easy shares from the first job
  const hint = rate() || 3;
  const text = await poolText('/pool/work?address=' + encodeURIComponent(payout) + '&worker=' + WORKER + '&hashrate=' + hint.toFixed(1) + (run.pool ? '&pool=' + run.pool : '') + (run.key ? '&key=' + encodeURIComponent(run.key) : ''));
  if (phase !== 'running') return;
  lastTip = s.tip; lastJob = Date.now(); askOwner(false); poolFails = 0;
  shareDiff = Number(JSON.parse(text).share_difficulty) || 0;
  send({t: 'pooljob', text, address: payout, worker: WORKER, key: run.key, chain: chainId});
}

// Every node keeps the books of the public pool and of the private pools, so when one stops answering
// another can take over. Only a pool on one node with an access key has nowhere else to go.
function moveDoor() {
  if (run.invite && !run.pool) return false;
  if (window.veyPool.refresh) window.veyPool.refresh();   // look for a node that answers now
  const p = pool();
  if (!usable(p) || (p.pool || '') !== run.pool || (!run.pool && p.invite) || p.url.replace(/\/$/, '') === run.url) return false;
  run = Object.assign({}, run, {url: p.url.replace(/\/$/, ''), name: p.name});
  poolFails = 0; holdUntil = 0; lastTip = '';
  say('Mining. The pool node stopped answering, so this device moved to another one.');
  return true;
}

async function tick(force) {
  if (phase !== 'running' || busy) return;
  busy = true;
  try {
    if (run) { await poolTick(force); return; }
    const s = JSON.parse(await getText('/api/status'));
    chainId = s.chain_id; height = s.height; netRate = s.network_hashrate.cpu; difficulty = s.difficulty.cpu;
    if (force || s.tip !== lastTip || Date.now() - lastJob > 30000) {
      const text = await getText('/api/mining/template?address=' + encodeURIComponent(payout));
      if (phase !== 'running') return;
      lastTip = s.tip; lastJob = Date.now();
      send({t: 'job', text});
    }
  } catch (x) {
    lastTip = '';
    if (run && waiting(x.message)) { holdUntil = Date.now() + 10000; idle(); askOwner(true); }
    else if (run) {
      holdUntil = Date.now() + 5000;
      if (++poolFails < 2 || !moveDoor()) say(x.node ? 'The pool says: ' + x.message + '. Retrying\u2026' : 'The pool does not answer. Retrying\u2026', 'bad');
    }
    else say(x.node ? 'The node says: ' + x.message + '. Retrying\u2026' : 'No node reachable. Retrying\u2026', 'bad');
  } finally { busy = false; paint(); }
}

async function submitShare(body) {
  try {
    const r = JSON.parse(await poolText('/pool/submit', {method: 'POST', headers: {'content-type': 'application/json'}, body}));
    if (r.accepted) {
      S.shares++;
      if (r.block) { S.blocks++; say('Your share found a block: it pays the pool members directly.', 'ok'); tick(true); }
      else say('Mining. Last share accepted.', 'ok');
    } else if (/stale|unknown|expired/i.test(r.error)) { S.stale++; lastTip = ''; tick(true); }
    else if (waiting(r.error)) { idle(); askOwner(true); }
    else { S.rejected++; say('The pool refused a share: ' + r.error, 'bad'); }
  } catch (x) { S.rejected++; say('A share did not reach the pool: ' + x.message, 'bad'); }
  paint();
}
async function submit(body) {
  // a share for a pool and a whole block are different messages
  if (!body.startsWith('{"block"')) return run ? submitShare(body) : undefined;
  try {
    const r = JSON.parse(await getText('/api/mining/submit', {method: 'POST', headers: {'content-type': 'application/json'}, body}));
    if (/^(Tip|Reorg)/.test(r.result)) { S.accepted++; say('Block found and accepted. The reward appears in the wallet after a sync.', 'ok'); }
    else { S.stale++; say('Block found, but another one arrived first.'); }
  } catch (x) { S.rejected++; say('Block refused: ' + x.message, 'bad'); }
  paint(); tick(true);
}

function onWorker({data: d}, from) {
  if (d.t === 'loaded') { if (phase === 'loading') { phase = 'idle'; say('Ready. Press Start.'); } }
  // messages still in flight after Stop or a pause must not overwrite what the page says
  else if (phase !== 'running' && (d.t === 'preparing' || d.t === 'prepared')) { if (d.ms) S.prepareMs = d.ms; }
  else if (d.t === 'preparing') say(`Preparing ${d.mib} MB of work memory (once every few hours)\u2026`);
  else if (d.t === 'prepared') { S.prepareMs = d.ms; S.win = []; say('Mining.'); }
  else if (d.t === 'need-state') {
    if (d.q.startsWith('after=0&') && phase === 'running') say('Getting the chain data the miner needs\u2026');
    statePart(d.q).then(bytes => from.postMessage({t: 'state', bytes}), () => { lastTip = ''; from.postMessage({t: 'state-failed'}); });
  }
  else if (d.t === 'work') { S.hashes += d.n; S.win.push([performance.now(), d.n]); if (phase === 'running' && !/^(Mining|Block|Your share)/.test($('msg').textContent)) say('Mining.'); }
  else if (d.t === 'pool-ok') { pct = d.pct; refusals = 0; }
  else if (d.t === 'refused' && phase === 'running') {
    // never hash a job that does not pay us; a pool that keeps sending such jobs is left
    lastTip = ''; holdUntil = Date.now() + 5000;
    if (++refusals >= 3 * workers.length) { halt('idle'); say('Mining stopped: ' + d.msg + '.', 'bad'); }
    else say('Refused a pool job: ' + d.msg + '.', 'bad');
  }
  else if (d.t === 'found') submit(d.body);
  else if (d.t === 'error') say(d.msg, 'bad');
  else if (d.t === 'fatal') {
    halt('idle');
    const many = workers.length > 1;
    if (many) $('threads').value = '1';
    say('The miner stopped: ' + d.msg + (many ? '. Not enough free memory for more than one thread; now set to 1.' : '. This device may not have enough free memory.'), 'bad'); startWorker();
  }
  paint();
}
const send = m => workers.forEach(w => w.postMessage(m));
// Drops the job but keeps the threads awake, so the next job starts by itself.
const idle = () => { if (phase === 'running') send({t: 'run', v: $('effort').value / 100}); };
// One thread on the website; in the app the user picks how many, each with its own 256 MB of work memory.
function startWorker() {
  workers.forEach(w => w.terminate()); workers = [];
  for (let i = 0; i < (Number($('threads')?.value) || 1); i++) {
    const w = new Worker(new URL('./miner-worker.js', import.meta.url), {type: 'module'});
    w.onmessage = e => onWorker(e, w);
    w.onerror = () => { halt('idle'); say('The miner could not start in this browser.', 'bad'); paint(); };
    workers.push(w);
  }
}
if ($('threads')) {
  const max = Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 2) - 2, Math.floor((navigator.deviceMemory || 4) / 2)));
  for (let i = 1; i <= max; i++) $('threads').add(new Option(i + (i === 1 ? ' thread' : ' threads') + ' (about ' + i * 300 + ' MB)', i));
  $('threads').onchange = () => { if (workers.length) startWorker(); };
}

// Android app only: battery and temperature from the system.
let tempC = null;
function readBattery() {
  if (!window.VeyAndroid || !VeyAndroid.battery) return false;
  const b = JSON.parse(VeyAndroid.battery());
  battery = {level: b.level / 100, charging: b.charging}; tempC = b.tempC;
  $('st-batt').textContent = `Battery ${b.level}%${b.charging ? ', charging' : ''}, ${tempC.toFixed(1)} \u00b0C`;
  if (phase !== 'running') return true;
  if (!b.charging && b.level <= 20) { halt('idle'); say('Stopped: battery is at 20%.', 'bad'); }
  else if (tempC >= 45) { halt('idle'); say(`Stopped: the battery is at ${tempC.toFixed(0)} \u00b0C. Let the phone cool down.`, 'bad'); }
  else if (tempC >= 42) say(`The phone is getting hot (${tempC.toFixed(0)} \u00b0C). Lower the effort or stop.`, 'bad');
  return true;
}

const app = window.VeyAndroid && window.VeyAndroid.keepAwake ? window.VeyAndroid : null;   // inside the Android app
function night(on) {
  $('night-screen').classList.toggle('hidden', !on);
  if (app && phase === 'running') app.keepAwake(true, on);
  if (on) paint();
}
async function keepAwake() {
  if (app) return app.keepAwake(true, false);
  try { wake = await navigator.wakeLock.request('screen'); }
  catch (_) { say('This browser cannot keep the screen on. Set Auto-Lock to "Never" while mining.', 'bad'); }
}
function halt(next) {
  if (phase === 'running') S.activeMs += performance.now() - S.since;
  phase = next; clearInterval(poller); S.win = [];
  $('copy-addr').classList.add('hidden');
  if (next === 'idle') run = null;
  send({t: 'pause'});
  if (wake) { wake.release().catch(() => {}); wake = null; }
  if (app) app.keepAwake(false, false);
  night(false);
  paint();
}
async function begin() {
  let to = chosen();
  const typed = to;
  if (!to) return say('Add an address first.', 'bad');
  // the address is checked against the network the node really serves
  try { chainId = JSON.parse(await getText('/api/status')).chain_id; }
  catch (_) { return say('No node reachable. Check the connection and try again.', 'bad'); }
  payout = '';
  if (isName(to)) {
    // A short name is turned into its signed address. The first press shows the safety code.
    say('Checking the name\u2026'); $('go').disabled = true;
    let v;
    try {
      const names = await import('./handles.js');
      await names.loadNames();
      v = await names.resolveName(to, chainId);
    } catch (e) { return say(e.message || String(e), 'bad'); }
    finally { $('go').disabled = false; }
    if (!v.active) return say(v.name + ' was turned off by its owner. Nothing can be paid to it.', 'bad');
    const seen = v.name + ' ' + v.fingerprint;
    if (checkedName !== seen) {
      checkedName = seen;
      return say(v.name + ': safety code ' + v.fingerprint + '. Rewards will go to ' + short(v.address) + '. Check the code with the owner, then press Start mining again.');
    }
    to = v.address;
  }
  const problem = address_problem(to, chainId);
  if (problem) return say('That address is not valid: ' + problem, 'bad');
  if (mode === 'pool' && !usable(pool())) { paint(); return say(modeNote(), 'bad'); }
  payout = to; window.veyPayout = to;
  if (!$('to-box').classList.contains('hidden')) localStorage.setItem(KEY_TO, typed); else localStorage.removeItem(KEY_TO);
  readBattery();
  if (battery && !battery.charging && battery.level <= 0.2) return say('Battery is at 20% or less. Plug in the charger first.', 'bad');
  if (tempC >= 45) return say('The phone is too hot to start mining. Let it cool down.', 'bad');
  if (APP && !S.started && !confirm('Mining works the processor hard: the phone gets warm and the battery drains fast. It runs only while the app is open. It is not an income and a reward may never come. Start?')) return;
  if (!S.started) { S.started = new Date(); S.battStart = battery && Math.round(battery.level * 100); }
  const p = pool();
  run = mode === 'pool' ? {url: p.url.replace(/\/$/, ''), key: p.key, name: p.name, invite: p.invite, pool: p.pool || ''} : null;
  phase = 'running'; S.since = performance.now(); lastTip = ''; holdUntil = 0; refusals = 0; pct = 0; poolFails = 0;
  say('Getting work from the network\u2026');
  send({t: 'run', v: $('effort').value / 100});
  poller = setInterval(() => { tick(); paint(); }, 3000);
  keepAwake(); paint(); tick(true);
}

function report() {
  const secs = active() / 1000;
  return ['Veylon light miner: device test report',
    'Date: ' + new Date().toISOString(),
    'Device and browser: ' + navigator.userAgent,
    'Opened as installed app: ' + (matchMedia('(display-mode: standalone)').matches || navigator.standalone ? 'yes' : 'no'),
    'Effort: ' + $('effort').value + '%, threads: ' + workers.length,
    'Time mining: ' + clock(secs),
    'Average speed: ' + (secs ? (S.hashes / secs).toFixed(1) : '0') + ' H/s (' + S.hashes + ' hashes)',
    'Work memory preparation: ' + (S.prepareMs / 1000).toFixed(1) + ' s',
    'Way of mining: ' + (mode === 'pool' ? 'in a pool' : 'on your own'),
    'Blocks accepted: ' + S.accepted + ', pool shares: ' + S.shares + ', blocks found in the pool: ' + S.blocks + ', late: ' + S.stale + ', refused: ' + S.rejected,
    'Paused because the screen or app was left: ' + S.pauses + ' times',
    'Chain: ' + chainId + ', block ' + height + ', difficulty ' + difficulty,
    'Battery at start: ' + (S.battStart == null ? '___ % (fill in)' : S.battStart + ' %'),
    'Battery now: ' + (battery ? Math.round(battery.level * 100) + ' %' + (battery.charging ? ' (charging)' : '') : '___ % (fill in)'),
    tempC == null ? 'How warm (cool / warm / hot): ___ (fill in)' : 'Battery temperature now: ' + tempC.toFixed(1) + ' C'].join('\n');
}

$('go').onclick = () => { if (phase === 'running') { halt('idle'); say('Stopped.'); paint(); } else begin(); };
function setMode(m) { mode = m; localStorage.setItem(KEY_MODE, m); run = null; shareDiff = 0; pct = 0; paint(); }
$('mode').onclick = e => { const b = e.target.closest('[data-mode]'); if (b && phase !== 'running' && phase !== 'paused') setMode(b.dataset.mode); };
$('copy-addr').onclick = async () => { try { await navigator.clipboard.writeText(payout); say('Address copied. Send it to the pool owner; mining starts by itself after approval.'); } catch (_) { $('report-out').textContent = payout; $('report-out').classList.remove('hidden'); say('Select the address below and copy it.'); } };
window.addEventListener('vey-pool', () => paint());
// a confirmed invite means the user wants that pool
window.addEventListener('vey-pool-invite', () => { if (phase !== 'idle' && phase !== 'loading') { halt('idle'); say('Stopped: you chose another pool. Press Start mining.'); } setMode('pool'); });
$('effort').oninput = () => { $('effort-v').textContent = $('effort').value + '%'; S.win = []; if (phase === 'running') send({t: 'duty', v: $('effort').value / 100}); };
$('to-change').onclick = () => { $('to-box').classList.toggle('hidden'); showTo(); };
$('night').onclick = () => night(true);
$('night-screen').onclick = () => night(false);
$('night-screen').onkeydown = e => { if (e.key === 'Enter' || e.key === 'Escape') night(false); };
$('report').onclick = async () => {
  const t = report(); $('report-out').textContent = t; $('report-out').classList.remove('hidden');
  try { await navigator.clipboard.writeText(t); say('Report copied.'); } catch (_) { say('Select the text below and copy it.'); }
};
document.addEventListener('visibilitychange', () => {
  if (document.hidden && phase === 'running') { S.pauses++; halt('paused'); say('Paused because the screen or app was left. Press Resume.'); }
});

const saved = localStorage.getItem(KEY_TO) || '';
if (saved || !walletAddr()) { $('to-box').classList.remove('hidden'); $('to-in').value = saved; }
showTo(); paint();
// the app calls this after a wallet is created or restored
window.veyMiner = {refresh: () => { if (phase !== 'running' && !localStorage.getItem(KEY_TO) && walletAddr()) $('to-box').classList.add('hidden'); showTo(); }};
if (readBattery()) setInterval(readBattery, 5000);
else if (navigator.getBattery) navigator.getBattery().then(b => {
  battery = b;
  const f = () => {
    $('st-batt').textContent = `Battery ${Math.round(b.level * 100)}%${b.charging ? ', charging' : ''}`;
    if (phase === 'running' && !b.charging && b.level <= 0.2) { halt('idle'); say('Stopped: battery is at 20%.', 'bad'); }
  };
  b.onlevelchange = b.onchargingchange = f; f();
});
if (!window.WebAssembly || !window.Worker) say('This browser is too old for the miner.', 'bad');
else init().then(startWorker, () => say('Could not load the miner. Check the connection and reload.', 'bad'));
