// Developer testnet: the Veylon Capsule test. Test key, test name, publish a small site, break
// nodes, watch the repair, run a sandboxed task, and optionally serve fragments from this browser.
import init, {WebWallet, set_network} from './pkg/veylon_wasm.js';

devShell('capsule.html');
const $ = id => document.getElementById(id);
const sleep = ms => new Promise(ok => setTimeout(ok, ms));
const KEY = 'vey.capsule.devtest', PHONE = 'vey.capsule.phone';
const SAMPLE = ['index.html', 'style.css', 'app.js', 'task.wasm'];
const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16));
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const kb = n => (n / 1024).toFixed(n < 10240 ? 2 : 1) + ' KB';
const say = (id, text) => { $(id).textContent = text; };

let W = null, VIEW = null, NODE = '', MINFEE = 10000, CHAIN = '';
let saved = {};
try { saved = JSON.parse(localStorage.getItem(KEY)) || {}; } catch (_) {}
const save = () => localStorage.setItem(KEY, JSON.stringify(saved));
const fullName = () => saved.name ? saved.name + '.vey' : '';
const mine = () => VIEW && VIEW.capsules.find(c => c.name === fullName());

async function account() {
  return veyApi('/api/account/' + W.account_id());
}
async function showBalance() {
  try { const a = await account(); say('t-balance', `Balance: ${veyFmt(a.available || 0)} (test)`); return a; } catch (e) { say('t-balance', e.message); return null; }
}
async function committed(hash, box) {
  for (let i = 0; i < 90; i++) {
    await sleep(2000);
    try { const t = await veyApi('/api/tx/' + hash); if (t.status === 'committed') return t.height; } catch (_) {}
    say(box, `Waiting for a block... ${(i + 1) * 2} s`);
  }
  throw new Error('no block yet; try again in a minute');
}

$('b-coins').onclick = async () => {
  const b = $('b-coins'); b.disabled = true;
  try {
    say('m1', 'Asking the faucet. It builds a post-quantum transaction...');
    const r = await veyPost('/api/faucet', {account: W.account_id()});
    const h = await committed(r.tx_hash, 'm1');
    say('m1', `${veyFmt(r.amount)} (test) arrived in block ${h}.`);
    await showBalance();
  } catch (e) { say('m1', e.message); }
  b.disabled = false;
};

$('b-reg').onclick = async () => {
  const b = $('b-reg'), label = $('i-name').value.trim().toLowerCase().replace(/\.vey$/, '');
  if (!/^[a-z0-9-]{5,32}$/.test(label)) return say('m1', 'Use 5 to 32 characters: a-z, 0-9 or -.');
  b.disabled = true;
  try {
    const a = await account();
    if (Number(a.available || 0) < 1e9 + MINFEE) throw new Error('Get test coins first.');
    say('m1', 'Signing with your test key...');
    const r = await veyPost('/api/submit', W.build_domain_register(label, 1, (MINFEE / 1e9).toString(), BigInt(a.nonce || 0)));
    const h = await committed(r.tx_hash, 'm1');
    saved.name = label; save();
    say('m1', `${label}.vey is yours (testnet), registered in block ${h}.`);
    await showBalance(); refresh();
  } catch (e) { say('m1', 'Not registered: ' + e.message); }
  b.disabled = false;
};

async function chosenFiles() {
  if (document.querySelector('input[name=src]:checked').value === 'sample') {
    return Promise.all(SAMPLE.map(async path => {
      const r = await fetch('capsule-sample/' + path, {cache: 'no-store'});
      if (!r.ok) throw new Error('cannot read the sample');
      let data = new Uint8Array(await r.arrayBuffer());
      if (path === 'index.html') {  // a visible stamp, so every upload is different content
        data = new TextEncoder().encode(new TextDecoder().decode(data).replace('</body>', `<p class="small">Published ${new Date().toISOString()} as ${fullName()}</p>\n</body>`));
      }
      return {path, data: hex(data)};
    }));
  }
  const list = [...$('i-files').files];
  if (!list.some(f => f.name === 'index.html')) throw new Error('Choose your files; one must be called index.html.');
  if (list.reduce((n, f) => n + f.size, 0) > 250 * 1024) throw new Error('Too big for this test: keep it under 250 KB.');
  return Promise.all(list.map(async f => ({path: f.name, data: hex(new Uint8Array(await f.arrayBuffer()))})));
}
document.querySelectorAll('input[name=src]').forEach(r => r.onchange = () => $('i-files').classList.toggle('hidden', r.value !== 'own' || !r.checked));

$('b-pub').onclick = async () => {
  const b = $('b-pub');
  if (!saved.name) return say('m2', 'Register a test name first (step 1).');
  b.disabled = true;
  try {
    say('m2', 'Packing, splitting into 8 fragments and signing on this device...');
    const files = await chosenFiles();
    const t0 = performance.now();
    const built = JSON.parse(W.capsule_record(CHAIN, fullName(), JSON.stringify(files), Date.now()));
    const signMs = Math.round(performance.now() - t0);
    const t1 = performance.now();
    const r = await veyPost('/api/capsule/publish', {record: built.record, bundle: built.bundle});
    say('m2', `Published: ${r.placed.length} of 8 fragments stored in ${r.ms} ms (signing here ${signMs} ms, upload and placement ${Math.round(performance.now() - t1)} ms).\nContent root ${r.root}`);
    saved.root = r.root; save();
    await refresh(); showSite();
  } catch (e) { say('m2', 'Not published: ' + e.message); }
  b.disabled = false;
};

const siteUrl = () => `${NODE}/c/${fullName()}/`;
async function showSite() {
  if (!saved.name) return;
  const f = $('site-frame');
  say('t-open', 'loading from fragments...');
  const t0 = performance.now();
  try {
    const res = await fetch(siteUrl() + '?t=' + Date.now(), {cache: 'no-store'});
    const text = await res.text();
    const ms = Math.round(performance.now() - t0);
    if (!res.ok) {
      f.classList.add('hidden');
      f.removeAttribute('src');
      let why = text;
      try { why = JSON.parse(text).error || text; } catch {}
      say('t-open', `Not available right now (answered in ${ms} ms): ${why}`);
    } else {
      f.classList.remove('hidden');
      f.src = siteUrl() + '?t=' + Date.now();
      say('t-open', `Opened: first page in ${ms} ms, from your device to the site and back.`);
    }
  } catch (e) { say('t-open', 'Could not reach the test node: ' + e.message); }
  refresh();
}
$('b-show').onclick = showSite;

async function control(body) {
  try {
    if (body.action === 'tamper') say('m4', 'Damaging one copy, then checking every fragment...');
    const r = await veyPost('/api/capsule/control', body);
    if (body.action === 'tamper') say('m4', `Damaged on purpose: ${r.nodes.join(', ')}. Checked ${r.checked} fragments: ` + (r.bad.length ? `${r.bad.length} failed its hash (${r.bad.join(', ')}), refused, dropped and being rebuilt.` : 'all matched.'));
    else {
      const done = {stop: 'Stopped', start: 'Started again', 'stop-random': 'Stopped at random', 'start-all': 'Started again'}[body.action];
      say('m4', r.nodes.length ? `${done}: ${r.nodes.join(', ')}` : 'Nothing to do.');
    }
  } catch (e) { say('m4', e.message); }
  refresh();
}
document.querySelectorAll('[data-ctl]').forEach(b => b.onclick = () => {
  const a = b.dataset.ctl;
  if (a === 'stop4') control({action: 'stop-random', count: 4});
  else if (a === 'stop5') control({action: 'stop-random', count: 5});
  else if (a === 'startall') control({action: 'start-all'});
  else if (!saved.name) say('m4', 'Publish a capsule first.');
  else control({action: 'tamper', name: fullName()});
});

$('b-task').onclick = async () => {
  const b = $('b-task');
  if (!saved.name) return say('m5', 'Publish a capsule first.');
  b.disabled = true; say('m5', 'Running on two nodes...');
  try {
    const r = await veyPost('/api/capsule/task', {name: fullName(), input: Number($('i-task').value)});
    const who = r.replicas.map(x => `${x.node}: ${x.output === null ? x.error : x.output} (${(x.fuel / 1e6).toFixed(1)} M fuel, ${x.signed ? 'signed' : 'NOT signed'})`).join('\n');
    say('m5', (r.output === null ? 'No agreed answer.' : `Primes up to ${r.input}: ${r.output}, agreed by two nodes.`) + ` Total ${r.ms} ms.\n${who}` + (r.takeovers.length ? `\nDid not answer, replaced: ${r.takeovers.join(', ')}` : ''));
  } catch (e) { say('m5', e.message); }
  b.disabled = false;
};

function kpi(value, label) {
  return `<div><b>${veyEsc(value)}</b><span>${veyEsc(label)}</span></div>`;
}
function draw() {
  const v = VIEW, c = mine();
  const phones = new Set(v.nodes.filter(n => n.browser).map(n => n.id));
  $('a-open').textContent = saved.name ? `Open ${fullName()} (${siteUrl()})` : 'Publish first';
  if (saved.name) $('a-open').href = siteUrl();
  $('t-status').textContent = c ? c.status : '–';
  $('t-status').className = c ? 'st-' + c.status : '';
  $('t-reach').textContent = c ? `${c.reachable} of ${v.total} (need ${v.need})` : '–';
  $('frags').innerHTML = c ? c.fragments.map(f => {
    const cls = !f.nodes.length ? 'gone' : f.nodes.every(n => phones.has(n)) ? 'phone' : 'ok';
    return `<div class="frag ${cls}"><b>${f.idx + 1}</b>${veyEsc(f.nodes.join(' ') || 'lost')}</div>`;
  }).join('') : '';
  if (c) {
    const p = c.publish, a = c.anchor, r = c.last_repair, o = c.last_open;
    $('numbers').innerHTML = [
      kpi(`${p.place_ms} ms`, 'publish: store 8 fragments'),
      kpi(kb(p.bundle_bytes), 'site size'),
      kpi(`8 × ${kb(p.fragment_bytes)}`, 'fragments (2× the site)'),
      kpi(kb(p.record_bytes + p.manifest_bytes), 'proof: signed record + manifest'),
      kpi(a ? (a.height ? `block ${a.height}` : 'sent') : 'waiting', a ? `root on L1, ${kb(a.tx_bytes)}` : 'root on L1'),
      kpi(o ? `${o.ms} ms` : '–', o ? `last open: fragments ${o.fragments.map(i => i + 1).join(' ')} from ${[...new Set(o.nodes)].join(' ')}${o.refused ? `, ${o.refused} refused` : ''}` : 'last open'),
      kpi(r ? `${r.silent_ms} ms` : '–', 'time to notice a dead node'),
      kpi(r ? `${r.rebuild_ms} ms` : '–', r ? `rebuild ${r.lost} fragment(s)` : 'rebuild'),
      kpi(r ? `${kb(r.bytes_in)} in, ${kb(r.bytes_out)} out` : '–', 'bytes moved by the last repair'),
      kpi(c.repairs, 'repairs so far')
    ].join('');
  } else $('numbers').innerHTML = '';
  $('t-nodes').innerHTML = v.nodes.slice().sort((a, b) => a.id.localeCompare(b.id, 'en', {numeric: true})).map(n =>
    `<tr><td>${veyEsc(n.id.replace('phone-', 'ph-'))}</td><td>${n.stopped ? 'stopped' : n.up ? 'up' : 'down'}${n.strikes ? `, ${n.strikes} strike${n.strikes > 1 ? 's' : ''}` : ''}</td><td>${n.fragments}</td><td>${(n.bytes / 1024).toFixed(1)}</td><td>${n.points}</td><td>${n.reward_of_1000}</td><td>${n.browser ? '' : n.stopped ? `<button type="button" class="btn sec" data-start="${veyEsc(n.id)}">start</button>` : `<button type="button" class="btn sec" data-stop="${veyEsc(n.id)}">stop</button>`}</td></tr>`).join('');
  $('log').innerHTML = v.events.slice(0, 25).map(e => `<li>${new Date(e.t).toLocaleTimeString('en-GB')} ${veyEsc(e.text)}</li>`).join('');
}
$('t-nodes').onclick = e => {
  const b = e.target.closest('button'); if (!b) return;
  if (b.dataset.stop) control({action: 'stop', id: b.dataset.stop});
  if (b.dataset.start) control({action: 'start', id: b.dataset.start});
};
async function refresh() {
  try {
    VIEW = await veyApi('/api/capsule');
    NODE = VEY.endpoint;
    say('c-avail', `${VIEW.nodes.filter(n => n.up).length} pooled test nodes up.`);
    draw();
  } catch (e) { say('c-avail', 'The capsule test is not reachable right now: ' + e.message); }
}

// ------------------------------------------------------------------ this browser as a node

const frags = new Map();  // "root-idx" -> Uint8Array, kept only while the page is open
let phone = null;
function doJob(j) {
  const k = `${j.root}-${j.idx}`, r = {id: j.id, ok: true};
  if (j.op === 'store') {
    const data = unhex(j.data);
    const used = [...frags].filter(([key]) => key !== k).reduce((n, [, d]) => n + d.length, 0);
    if (used + data.length > 512 * 1024) return {id: j.id, ok: false, error: 'over this node\'s disk limit'};
    frags.set(k, data);
  } else if (j.op === 'drop') frags.delete(k);
  else {
    const d = frags.get(k);
    if (!d) return {id: j.id, ok: false, error: 'not here'};
    if (j.op === 'send') r.data = hex(d);
    else if (j.op === 'audit') r.data = hex(d.subarray(j.chunk * 1024, (j.chunk + 1) * 1024));
    else if (j.op === 'tamper') d[0] ^= 1;
    else return {id: j.id, ok: false, error: 'phones only keep and serve fragments'};
  }
  return r;
}
async function phoneLoop(me) {
  let results = [];
  while (phone === me) {
    const holds = [...frags].map(([k, d]) => ({root: k.slice(0, 64), idx: Number(k.slice(65)), bytes: d.length}));
    try {
      const r = await veyPost('/api/capsule/poll', {node: me.id, token: me.token, browser: true, limits: {disk_kb: 512, cpu_mfuel_min: 0, net_kb_min: 2000}, holds, results, wait_ms: 1500});
      results = r.jobs.map(doJob);
      say('t-phone', `on as ${me.id}: holds ${frags.size} fragment(s), ${kb([...frags.values()].reduce((n, d) => n + d.length, 0))}`);
    } catch (e) { say('t-phone', 'retrying: ' + e.message); await sleep(2000); }
  }
}
$('b-phone').onclick = () => {
  if (phone) {
    phone = null; frags.clear();
    $('b-phone').textContent = 'Join as a node';
    return say('t-phone', 'off: the network will notice the silence and rebuild what was here');
  }
  let me = null;
  try { me = JSON.parse(localStorage.getItem(PHONE)); } catch (_) {}
  if (!me) { me = {id: 'phone-' + randHex(3), token: randHex(32)}; localStorage.setItem(PHONE, JSON.stringify(me)); }
  phone = me;
  $('b-phone').textContent = 'Leave';
  say('t-phone', 'joining...');
  phoneLoop(me);
};

// ------------------------------------------------------------------ start

(async () => {
  try {
    await init({module_or_path: new URL('./pkg/veylon_wasm_bg.wasm', import.meta.url)});
    set_network('testnet');
    W = saved.seed ? WebWallet.from_seed(saved.seed) : new WebWallet();
    if (!saved.seed) { saved.seed = W.seed(); save(); }
    $('i-name').value = saved.name || 'shop-' + randHex(3);
    const g = await veyApi('/api/genesis');
    W.ingest_genesis(JSON.stringify(g));  // signatures are bound to this chain id
    CHAIN = g.chain_id;
    MINFEE = (g.params && g.params.min_fee) || MINFEE;
    await refresh();
    await showBalance();
    (async () => { for (;;) { await sleep(document.hidden ? 5000 : 1500); await refresh(); } })();
  } catch (e) { say('c-avail', 'Could not start the test: ' + (e.message || e)); }
})();
