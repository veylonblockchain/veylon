// Light miner page. Ordinary client of the public mining API of a Veylon node; it changes no
// network rule. Never starts by itself. Only the public payout address leaves the device.
import init, {address_problem} from './miner-pkg/veylon_miner.js';

const APP = !!document.body.dataset.app;       // inside the app the miner is a tab, not a page
if (!APP) { veyHeader('pool.html'); veyFooter(); }
const $ = id => document.getElementById(id);
const KEY_TO = 'vey.miner.to';

let payout = '';                     // the full address the running job pays
let workers = [], phase = 'loading';    // loading | idle | running | paused
let chainId = 'veylon-mainnet', difficulty = 0, netRate = 0, height = 0;
let lastTip = '', lastJob = 0, poller = 0, busy = false, wake = null, battery = null;
const S = {hashes: 0, activeMs: 0, since: 0, accepted: 0, stale: 0, rejected: 0, pauses: 0, prepareMs: 0, started: null, battStart: null, win: []};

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

function paint() {
  const r = phase === 'running' ? rate() : 0;
  $('st-rate').textContent = r ? r.toFixed(r < 10 ? 1 : 0) : '\u2014';
  $('st-acc').textContent = S.accepted;
  $('st-time').textContent = clock(active() / 1000);
  $('st-eta').textContent = r && difficulty ? '~' + dur(difficulty / r) : '\u2014';
  $('st-more').textContent = height ? `Block ${height.toLocaleString('en-US')} \u00b7 whole network about ${Math.round(netRate).toLocaleString('en-US')} H/s` + (S.stale || S.rejected ? ` \u00b7 late ${S.stale}, refused ${S.rejected}` : '') : '';
  const go = $('go');
  go.textContent = phase === 'running' ? 'Stop' : phase === 'paused' ? 'Resume mining' : 'Start mining';
  go.disabled = phase === 'loading';
  $('night').classList.toggle('hidden', phase !== 'running');
  if (!$('night-screen').classList.contains('hidden')) $('night-text').textContent = `Mining \u00b7 ${r ? r.toFixed(r < 10 ? 1 : 0) + ' H/s' : 'preparing'} \u00b7 ${S.accepted} blocks`;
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

async function tick(force) {
  if (phase !== 'running' || busy) return;
  busy = true;
  try {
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
    say(x.node ? 'The node says: ' + x.message + '. Retrying\u2026' : 'No node reachable. Retrying\u2026', 'bad');
  } finally { busy = false; }
}

async function submit(body) {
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
  else if (d.t === 'need-state') getText('/api/mining/state').then(text => from.postMessage({t: 'state', text}), () => { lastTip = ''; });
  else if (d.t === 'work') { S.hashes += d.n; S.win.push([performance.now(), d.n]); if (phase === 'running' && $('msg').textContent !== 'Mining.' && !$('msg').textContent.startsWith('Block')) say('Mining.'); }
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
  payout = to;
  if (!$('to-box').classList.contains('hidden')) localStorage.setItem(KEY_TO, typed); else localStorage.removeItem(KEY_TO);
  readBattery();
  if (battery && !battery.charging && battery.level <= 0.2) return say('Battery is at 20% or less. Plug in the charger first.', 'bad');
  if (tempC >= 45) return say('The phone is too hot to start mining. Let it cool down.', 'bad');
  if (APP && !S.started && !confirm('Mining works the processor hard: the phone gets warm and the battery drains fast. It runs only while the app is open. It is not an income and a reward may never come. Start?')) return;
  if (!S.started) { S.started = new Date(); S.battStart = battery && Math.round(battery.level * 100); }
  phase = 'running'; S.since = performance.now(); lastTip = '';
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
    'Blocks accepted: ' + S.accepted + ', late: ' + S.stale + ', refused: ' + S.rejected,
    'Paused because the screen or app was left: ' + S.pauses + ' times',
    'Chain: ' + chainId + ', block ' + height + ', difficulty ' + difficulty,
    'Battery at start: ' + (S.battStart == null ? '___ % (fill in)' : S.battStart + ' %'),
    'Battery now: ' + (battery ? Math.round(battery.level * 100) + ' %' + (battery.charging ? ' (charging)' : '') : '___ % (fill in)'),
    tempC == null ? 'How warm (cool / warm / hot): ___ (fill in)' : 'Battery temperature now: ' + tempC.toFixed(1) + ' C'].join('\n');
}

$('go').onclick = () => { if (phase === 'running') { halt('idle'); say('Stopped.'); } else begin(); };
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
