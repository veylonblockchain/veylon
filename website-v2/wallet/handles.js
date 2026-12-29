// Short names (vey1@name): claim one for this wallet, and check a name before paying it.
// The node only answers questions; this page verifies the owner's signatures itself (handle_verify).
import init, {set_network, handle_parse, handle_looks_alike, handle_verify, contact_card_check} from './pkg/veylon_wasm.js';

const $ = id => document.getElementById(id);
const show = (id, on) => $(id).classList.toggle('hidden', !on);
const note = (id, m) => { $(id).textContent = m || ''; show(id, !!m); };
const INACTIVE = 'Short names (vey1@...) are not active yet: miners voted them in, they switch on at block 10,080. Share your full address for now.';

let ctx = null; // {wallet(), chain(), key, sync()}
// Loads the checking code for pages that do not open the wallet (the light miner).
export const loadNames = async () => { await init({module_or_path: new URL('./pkg/veylon_wasm_bg.wasm', import.meta.url)}); set_network(document.body.dataset.dev === '1' ? 'testnet' : VEY.testchain ? 'devnet' : 'mainnet'); };
let PARAMS = null, MINE = null, PICK = null, CHECKED = null;

async function nodeText(path) {
  const r = await fetch((await veyEndpoint()) + path, {cache: 'no-store', signal: AbortSignal.timeout(15000)});
  const t = await r.text();
  if (!r.ok) { let m = 'HTTP ' + r.status; try { m = JSON.parse(t).error || m; } catch (_) {} const e = new Error(m); e.status = r.status; throw e; }
  return t;
}
const nodeJson = async path => JSON.parse(await nodeText(path));

// ---------- resolving ----------
// Returns {name, address, account, fingerprint, active}. Throws when the name cannot be trusted.
// Pages without the wallet (the light miner) pass the chain id they are connected to.
export async function resolveName(input, chain) {
  const name = handle_parse(input);
  let rec;
  try { rec = await nodeText('/api/handle/' + encodeURIComponent(name)); }
  catch (e) {
    if (e.status !== 404) throw e;
    let on = PARAMS && PARAMS.enabled;
    if (!PARAMS) try { on = (await nodeJson('/api/status')).handles.enabled; } catch (_) {}
    throw new Error(on ? 'No wallet has the name ' + name + '.' : INACTIVE);
  }
  const r = JSON.parse(rec);
  const claim = await nodeText('/api/raw-block/' + Number(r.claimed_height));
  const last = r.updated_height === r.claimed_height ? claim : await nodeText('/api/raw-block/' + Number(r.updated_height));
  const v = JSON.parse(handle_verify(chain || ctx.chain(), name, rec, claim, last));
  v.active = r.active; v.seq = r.seq; v.account = r.target; // the signature check ties this account to the address
  return v;
}

// A name can be typed with or without "vey1@" (klomba4821, vey1klomba4821 and vey1@klomba4821 are the same).
// Addresses are very long, so a short word followed by digits is always a name.
export function asName(raw) {
  const t = String(raw || '').trim();
  if (/^vey1@/i.test(t)) return t;
  if (t.length > 60 || t.includes('\n') || t.startsWith('{')) return null;
  if (/^vey1[a-z]+\d+$/i.test(t)) return 'vey1@' + t.slice(4);
  if (/^[a-z]+\d+$/i.test(t) && !/^veyt1/i.test(t)) return 'vey1@' + t;
  return null;
}

const paidKey = () => ctx.key + '.paid';
const paid = () => { try { return JSON.parse(localStorage.getItem(paidKey()) || '{}'); } catch (_) { return {}; } };
export function rememberPaid(v) { if (v && v.name) { const p = paid(); p[v.name] = v.fingerprint; localStorage.setItem(paidKey(), JSON.stringify(p)); } }

// What the sender must see before paying a name.
export function review(v) {
  const p = paid(), lines = [];
  let bad = false;
  if (p[v.name] && p[v.name] !== v.fingerprint) { bad = true; lines.push('WARNING: the address behind this name changed since you last paid it (old safety code ' + p[v.name] + '). Ask the owner before you send.'); }
  else if (p[v.name]) lines.push('You paid this name before and the address has not changed.');
  else lines.push('First payment to this name. Ask the recipient to read you their safety code and compare it.');
  for (const other of Object.keys(p)) if (handle_looks_alike(other, v.name)) { bad = true; lines.push('WARNING: this looks almost the same as ' + other + ', which you paid before. Check every character.'); }
  if (v.address === ctx.wallet().address()) lines.push('This is your own name.');
  return {lines, bad};
}

export function clearCheck() { CHECKED = null; show('s-name', false); $('s-go').textContent = 'Send'; }

// Turns what was typed into an address. A name needs two presses: the first one shows who it is.
// Returns {address, payee} or null when the sender still has to confirm.
export async function recipient(raw) {
  const t = String(raw || '').trim();
  let v = null;
  if (t.startsWith('{')) {
    const card = JSON.parse(contact_card_check(ctx.chain(), t));
    v = await resolveName(card.name);
    if (v.address !== card.address) throw new Error('The contact card does not match what is registered on the chain for ' + card.name + '. Do not pay it.');
  } else if (asName(t)) v = await resolveName(asName(t));
  else if (/\.vey$/i.test(t)) {
    const label = t.slice(0, -4).toLowerCase();
    const j = await veyPost('/rpc', {jsonrpc: '2.0', id: 1, method: 'veylon_resolveDomain', params: [label]});
    if (!j.result || j.result.active === false) throw new Error(label + '.vey is not registered.');
    const a = await nodeJson('/api/account/' + encodeURIComponent(j.result.owner));
    if (!a.handle) throw new Error(label + '.vey belongs to a wallet without a short name, so there is no address to pay. Ask for the full address.');
    v = await resolveName(a.handle);
  } else {
    const address = t.replace(/\s+/g, '');
    if (document.body.dataset.dev === '1' && !address.startsWith('veyt1')) throw new Error('This is the TEST wallet. Use a test address (veyt1...) or a testnet name. Never send here to a mainnet address.');
    if (!address.startsWith('vey1') && !ctx.test) throw new Error('The address must start with vey1 (Veylon mainnet), or be a name like vey1@...');
    return {address, payee: null};
  }
  if (!v.active) throw new Error(v.name + ' was turned off by its owner. Do not pay it.');
  if (CHECKED && CHECKED.name === v.name && CHECKED.fingerprint === v.fingerprint && CHECKED.input === t) return {address: v.address, payee: v};
  CHECKED = {name: v.name, fingerprint: v.fingerprint, input: t};
  const r = review(v);
  if (/\.vey$/i.test(t)) r.lines.unshift(t.toLowerCase() + ' is owned by ' + v.name + '.'); // say how the typed name led here
  $('s-name-title').textContent = v.name;
  $('s-name-fp').textContent = v.fingerprint;
  $('s-name-lines').textContent = r.lines.join('\n');
  $('s-name').classList.toggle('warn', r.bad);
  show('s-name', true);
  $('s-go').textContent = 'Send to ' + v.name;
  return null;
}

// ---------- my own name ----------
function view(part) { for (const p of ['h-mine', 'h-get', 'h-pick', 'h-confirm']) show(p, p === part); }

export async function refreshName() {
  note('h-err');
  try { PARAMS = await nodeJson('/api/handle-params/' + ctx.wallet().account_id()); }
  catch (e) { PARAMS = {enabled: false}; if (e.status !== 404) return offlineName(); }
  if (!PARAMS.enabled) { note('h-state', INACTIVE); view(''); return; }
  if (!PARAMS.current) { note('h-state', 'Get a short name you can say aloud. It is free and needs no balance.'); view('h-get'); return; }
  const name = PARAMS.current.name;
  try {
    MINE = await resolveName(name);
    note('h-state');
    $('h-name').textContent = name;
    $('h-fp').textContent = MINE.fingerprint;
    $('h-off').textContent = MINE.active ? 'Turn the name off' : 'Turn the name on';
    const own = MINE.address === ctx.wallet().address();
    note('h-where', !MINE.active ? 'Turned off: nobody can pay this name now.' : own ? '' : 'This name currently pays another address, not this wallet.');
    show('h-card-b', own && MINE.active);
    show('h-off', true); show('h-move', true);
    if (own && MINE.active) localStorage.setItem(nameKey(), JSON.stringify({name, fingerprint: MINE.fingerprint, account: ctx.wallet().account_id()}));
    else localStorage.removeItem(nameKey());
    view('h-mine');
  } catch (e) { note('h-state', 'Your name ' + name + ' could not be verified: ' + e.message); view(''); }
}

const nameKey = () => ctx.key + '.myname';
// No node: show the name this device verified last time, so it can still be read out.
function offlineName() {
  let c = null; try { c = JSON.parse(localStorage.getItem(nameKey())); } catch (_) {}
  if (!c || c.account !== ctx.wallet().account_id()) { note('h-state', 'Cannot check short names right now.'); view(''); return; }
  MINE = null;
  note('h-state', 'Offline: your name as verified on the last connection.');
  $('h-name').textContent = c.name; $('h-fp').textContent = c.fingerprint;
  note('h-where'); show('h-card-b', false); show('h-off', false); show('h-move', false);
  view('h-mine');
}

async function pick() {
  note('h-err'); note('h-ok');
  await refreshName();
  if (!PARAMS.enabled || PARAMS.current) return;
  const box = $('h-pick-list'); box.textContent = '';
  for (const c of PARAMS.candidates.slice(0, 6)) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn sec block h-cand'; b.textContent = c.name;
    b.onclick = () => { PICK = c; $('h-picked').textContent = c.name; view('h-confirm'); };
    box.appendChild(b);
  }
  note('h-state', 'Pick the one you like. You can say it to someone over the phone.');
  view('h-pick');
}

// Build, send and wait for one signed name transaction.
async function sendNameTx(build, done) {
  note('h-err'); note('h-ok', 'Working... keep this page open.');
  for (const id of ['h-claim', 'h-off', 'h-move']) $(id).disabled = true;
  try {
    await ctx.sync();
    const p = await nodeJson('/api/handle-params/' + ctx.wallet().account_id());
    await new Promise(r => setTimeout(r, 60)); // let the message appear before the proof of work
    const r = await veyPost('/api/submit', build(p));
    note('h-ok', 'Sent. Waiting for the next block...');
    for (let i = 0; i < 90; i++) {
      await new Promise(z => setTimeout(z, 2000));
      let t = null; try { t = await nodeJson('/api/tx/' + r.tx_hash); } catch (_) {}
      if (t && t.status === 'committed') { await refreshName(); note('h-ok', done); return; }
    }
    note('h-ok', 'Still waiting for a block. Check again in a few minutes.');
  } catch (e) { note('h-ok'); note('h-err', e.message || String(e)); }
  finally { for (const id of ['h-claim', 'h-off', 'h-move']) $(id).disabled = false; }
}

// ---------- live hint under the recipient box: red when it cannot be paid, green when the name exists ----------
let HINT_T = 0, HINT_N = 0;
function hintBox() {
  let h = $('s-hint');
  if (!h) { h = document.createElement('p'); h.id = 's-hint'; h.className = 'small'; h.style.cssText = 'margin:4px 0;min-height:1.2em'; h.setAttribute('role', 'status'); $('s-to').insertAdjacentElement('afterend', h); }
  return h;
}
function setHint(kind, msg) { const h = hintBox(); h.textContent = msg || ''; h.style.color = kind === 'bad' ? '#e5484d' : kind === 'ok' ? '#2fb344' : ''; h.dataset.kind = kind || ''; }
function hintSoon() { clearTimeout(HINT_T); setHint('', ''); HINT_T = setTimeout(hintNow, 450); }
async function hintNow() {
  const t = $('s-to').value.trim(), n = ++HINT_N;
  if (!t || t.startsWith('{')) return setHint('', '');
  const name = asName(t);
  if (name) {
    try { handle_parse(name); } catch (e) { return setHint('bad', String((e && e.message) || e).replace(/^Error:\s*/, '')); }
    setHint('', 'Checking the name\u2026');
    try {
      const v = await resolveName(name);
      if (n !== HINT_N) return;
      setHint(v.active ? 'ok' : 'bad', v.active ? 'Name found: ' + v.name + '. Safety code ' + v.fingerprint + '.' : v.name + ' was turned off by its owner. Do not pay it.');
    } catch (e) { if (n === HINT_N) setHint('bad', e.message || String(e)); }
    return;
  }
  if (/\.vey$/i.test(t)) return setHint('', '');
  const a = t.replace(/\s+/g, '');
  const dev = document.body.dataset.dev === '1';
  if (dev && !a.startsWith('veyt1')) return setHint('bad', 'This is the TEST wallet. Use a test address (veyt1...) or a test name.');
  if (!dev && !a.startsWith('vey1') && !(ctx && ctx.test)) return setHint('bad', 'This is not a Veylon address or name. An address starts with vey1, a name looks like klomba4821.');
  if (a.length < 2000 && /^vey1|^veyt1/.test(a)) return setHint('bad', 'This address is too short. Paste the whole address.');
  setHint('', '');
}

export function initNames(context) {
  ctx = context;
  $('h-get').onclick = pick;
  $('h-back').onclick = () => refreshName();
  $('h-claim').onclick = () => PICK && sendNameTx(p => ctx.wallet().build_handle_claim(p.tier, PICK.counter, p.anchor, p.pow_bits), 'Done. ' + PICK.name + ' is yours.');
  $('h-off').onclick = () => {
    if (!MINE) return;
    const on = !MINE.active;
    if (!confirm(on ? 'Turn your name on again?' : 'Turn your name off? Nobody will be able to pay it until you turn it on.')) return;
    sendNameTx(p => ctx.wallet().build_handle_update(MINE.name, MINE.address, on, p.current.seq + 1, p.anchor, p.pow_bits), on ? 'The name is on again.' : 'The name is off.');
  };
  $('h-move').onclick = () => {
    if (!MINE) return;
    const to = $('h-to').value.trim().replace(/\s+/g, '');
    if (!to) return note('h-err', 'Paste the full address the name should pay.');
    if (!confirm('Point ' + MINE.name + ' to ...' + to.slice(-12) + '? All new payments to the name will go there.')) return;
    sendNameTx(p => ctx.wallet().build_handle_update(MINE.name, to, true, p.current.seq + 1, p.anchor, p.pow_bits), 'The name now pays the new address.');
  };
  $('h-card-b').onclick = () => {
    const url = URL.createObjectURL(new Blob([ctx.wallet().contact_card(MINE.name)], {type: 'application/json'}));
    const a = document.createElement('a'); a.href = url; a.download = 'veylon-contact-' + MINE.name.slice(5) + '.json'; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  };
  $('s-to').oninput = () => { clearCheck(); hintSoon(); };
  $('s-card-file').onchange = async e => { const f = e.target.files[0]; if (f && f.size < 20000) { $('s-to').value = (await f.text()).trim(); clearCheck(); hintSoon(); } e.target.value = ''; };
}
