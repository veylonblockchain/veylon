// Offline payments tab (testnet): purses and cheques, QIP-0026 (module PURSE v1, test chains only).
// Payer: locks VEY in a purse while online, then signs cheques with no connection.
// Recipient: checks a cheque offline against the purse record cached while online, redeems it later.
// Everything is signed locally in veylon-wasm. A cheque is about 3.4 KB, too big for one QR code, so it is
// shown as a moving code (a few pictures in turn) that the receiver's camera collects with no internet.
import {cheque_info} from './pkg/veylon_wasm.js';
import {resolveName, asName} from './handles.js';
const $ = id => document.getElementById(id);
const CACHE = 'vey.purse.cache.v1';
let H = null;
let INFO = null;      // last /api/purses/<acc> answer
let ACC = null;       // last /api/account/<acc> answer
let LIST = [];        // purses where this wallet is owner or member
let busy = false;
let LAST = null;      // last accepted-but-not-yet-kept cheque check

const esc = s => H.esc(String(s == null ? '' : s));
const me = () => H.getWallet().account_id();
const fmt = v => { v = BigInt(v); const w = v / 1000000000n, f = (v % 1000000000n).toString().padStart(9, '0').slice(0, 6).replace(/0+$/, ''); return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
function units(text) {
  const s = String(text || '').trim();
  if (!/^\d*(\.\d{0,9})?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  return BigInt(w || '0') * 1000000000n + BigInt((f + '000000000').slice(0, 9));
}
const msg = (m, bad) => { const e = $('pu-msg'); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden'); if (m) e.scrollIntoView({block: 'nearest'}); };
const load = () => { try { return JSON.parse(localStorage.getItem(CACHE)) || {}; } catch (_) { return {}; } };
const save = c => localStorage.setItem(CACHE, JSON.stringify(c));
const mem = () => { const c = load(); const k = H.chain(); c[k] = c[k] || {rec: {}, got: {}, cheque: {}, issued: {}}; c[k].names = c[k].names || {}; return [c, c[k]]; };
const dec = v => { v = BigInt(v); return (v / 1000000000n).toString() + '.' + (v % 1000000000n).toString().padStart(9, '0'); };
const short = h => h ? h.slice(0, 10) + '\u2026' + h.slice(-6) : '';
const blockMs = () => (INFO && INFO.block_ms) || 5000;
function when(block) {
  if (!INFO) return 'block ' + block;
  const d = block - INFO.height; const ms = Math.abs(d) * blockMs();
  const h = ms / 3600000;
  const t = h >= 48 ? Math.round(h / 24) + ' days' : h >= 1 ? Math.round(h * 10) / 10 + ' h' : Math.max(1, Math.round(ms / 60000)) + ' min';
  return `block ${block} (${d >= 0 ? 'in about ' + t : t + ' ago'})`;
}

async function refresh() {
  const W = H.getWallet(); if (!W) return;
  try {
    INFO = await H.api('/api/purses/' + me());
    try { const st = await H.api('/api/status'); INFO.block_ms = st.block_time_ms || 5000; } catch (_) {}
    ACC = await H.api('/api/account/' + me());
  } catch (e) { INFO = null; }
  const st = $('pu-status');
  if (!INFO || !INFO.enabled) {
    st.textContent = 'Offline purses are not active on this chain';
    $('pu-body').classList.add('hidden'); $('pu-off').classList.remove('hidden');
    return;
  }
  $('pu-off').classList.add('hidden'); $('pu-body').classList.remove('hidden');
  LIST = (INFO.purses || []).map(p => p.purse || p);
  const [c, m] = mem();
  for (const p of LIST) m.rec[p.id] = {p, height: INFO.height, at: Date.now()};
  save(c);
  st.textContent = `Testnet \u00b7 block ${INFO.height} \u00b7 public balance ${fmt(ACC.available || 0)} VEY \u00b7 ${LIST.length} purse(s) of yours`;
  render();
}

function render() {
  const [, m] = mem();
  const rows = LIST.map(p => {
    const isMember = (p.members || []).includes(me());
    const paid = (p.paid || []).reduce((a, b) => a + BigInt(b), 0n);
    const left = BigInt(p.value) - paid;
    const got = m.got[p.id] ? fmt(m.got[p.id]) + ' VEY accepted' : '';
    const g = BigInt(p.bond) >= BigInt(Math.max(0, (p.members || []).length - 1)) * BigInt(p.value);
    // after the last redeem date what is left goes back to the payer (anybody may send this, it costs nothing)
    const over = INFO.height > p.redeem_until, rest = fmt(left + BigInt(p.bond));
    // a kept cheque that is not yet on chain gets its own button: nobody has to remember a purse id
    const mine = (p.members || []).indexOf(me());
    const waiting = mine >= 0 && m.cheque[p.id] ? BigInt(m.got[p.id] || '0') - BigInt((p.paid || [])[mine] || 0) : 0n;
    const action = !over ? (waiting > 0n ? `<button type="button" class="btn" data-pu-redeem="${esc(p.id)}">Redeem ${fmt(waiting)} VEY</button> ` : '')
      + (isMember ? '' : `<button type="button" class="btn sec" data-pu-pick="${esc(p.id)}">Pay from this purse</button>`)
      : `<button type="button" class="btn" data-pu-close="${esc(p.id)}">${p.conflict ? 'Close' : isMember ? 'Return the rest to the payer' : `Take back ${rest} VEY`}</button>`;
    // one block per purse, not a table: a table does not fit a phone screen
    return `<div style="border-top:1px solid rgba(128,128,128,.3);padding:10px 0">`
      + `<div><b>${fmt(p.value)} VEY</b>${BigInt(p.bond) ? ` + bond ${fmt(p.bond)}` : ''} · ${isMember ? 'you are a member' : 'you opened it'} <span class="k small mut">${esc(short(p.id))}</span></div>`
      + `<div class="small">${(p.members || []).length} member(s), drawn ${fmt(paid)}${got ? ' · ' + got : ''}${p.conflict ? ' · <b>overspent</b>' : ''}</div>`
      + `<div class="small mut">Hand over until ${esc(when(p.expiry))}<br>Redeem until ${esc(when(p.redeem_until))}<br>${g ? 'Bond covers every member' : 'Bond too small: first come, first served'}</div>`
      + `<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">${action}</div></div>`;
  });
  $('pu-list').innerHTML = rows.length ? rows.join('') : '<span class="small mut">No purse yet. Open one below while you are online.</span>';
  $('pu-list').querySelectorAll('[data-pu-pick]').forEach(b => b.onclick = () => pick(b.dataset.puPick));
  $('pu-list').querySelectorAll('[data-pu-redeem]').forEach(b => b.onclick = () => { $('pu-rd-purse').value = b.dataset.puRedeem; redeem(); });
  $('pu-list').querySelectorAll('[data-pu-close]').forEach(b => b.onclick = () => submit(() => JSON.stringify({type: 'PurseClose', purse: b.dataset.puClose}), 'Closing the purse'));
}

// "use" fills in everything already known, so the payer only types the amount.
function pick(id) {
  $('pu-sc-purse').value = id; $('pu-rd-purse').value = id;
  const p = LIST.find(x => x.id === id), [, m] = mem();
  if (p && (p.members || []).length === 1) {
    const who = p.members[0];
    $('pu-sc-payee').value = Object.keys(m.names).find(n => m.names[n] === who) || who;
    $('pu-sc-amt').focus();
  } else $('pu-sc-payee').focus();
}

function parseMembers() {
  const raw = $('pu-op-members').value.split(/[\s,;]+/).map(x => x.trim().toLowerCase()).filter(Boolean);
  const bad = raw.find(x => !/^[0-9a-f]{64}$/.test(x) && !asName(x));
  if (bad) return {err: `"${bad.slice(0, 40)}" is not a short name (vey1@…) or an account id (64 characters).`};
  const set = [...new Set(raw.map(x => asName(x) || x))].sort();
  if (set.length < 1 || set.length > 64) return {err: 'A purse names 1 to 64 members.'};
  return {list: set};
}

// Short names become account ids. The payer sees each safety code once before any coin is locked.
async function memberIds(list) {
  const ids = [], found = {}, named = [];
  for (const x of list) {
    if (!asName(x)) { ids.push(x); continue; }
    const v = await resolveName(x);
    if (!v.active) throw new Error(v.name + ' was turned off by its owner.');
    ids.push(v.account); found[x] = v.account; named.push(`${v.name}   safety code ${v.fingerprint}`);
  }
  if (named.length && !confirm('Check the safety code with everyone you will pay:\n\n' + named.join('\n'))) throw new Error('you did not confirm who may be paid.');
  const [c, m] = mem(); Object.assign(m.names, found); save(c); // the cheque can then be signed offline
  return [...new Set(ids)].sort();
}

async function submit(build, label) {
  if (busy) return; busy = true; msg('');
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + me());
    const tx = build(Number(acc.nonce || 0), H.getWallet());
    const r = await H.post('/api/submit', tx);
    msg(`${label}: sent. Waiting for the next block.`);
    (async () => {
      for (let i = 0; i < 120; i++) {
        await new Promise(z => setTimeout(z, 3000));
        try {
          const t = await H.api('/api/tx/' + r.tx_hash);
          if (t.status === 'committed') { msg(`${label}: confirmed in block ${t.height}.`); await H.sync(); await refresh(); return; }
          if (t.status === 'rejected' || t.status === 'invalid') { msg(`${label}: not accepted. ${t.error || t.status}`, true); return; }
        } catch (_) {}
      }
    })();
  } catch (e) {
    try { H.getWallet().clear_pending(); } catch (_) {}
    msg(`${label}: failed. ${e.message || e}`, true);
  } finally { busy = false; }
}

async function openPurse() {
  if (!INFO || !INFO.enabled || busy) return;
  const value = units($('pu-op-value').value), bond = units($('pu-op-bond').value || '0');
  if (value === null || value < 10000000n) return msg('Put at least 0.01 VEY in the purse.', true);
  if (bond === null) return msg('Bond: a number, or 0.', true);
  const mm = parseMembers(); if (mm.err) return msg(mm.err, true);
  const hrs = parseFloat($('pu-op-hours').value), win = parseFloat($('pu-op-window').value);
  if (!(hrs > 0) || !(win > 0)) return msg('Set how long the purse is valid and how long members may redeem.', true);
  const fee = BigInt(H.minFee());
  let ids;
  busy = true; $('pu-op-go').disabled = true; msg('');
  try {
    ids = await memberIds(mm.list);
    // a purse is paid from the public balance: private coins are moved there first, after a yes
    await H.publicFunds(Number(value + bond + fee), 'A purse locks VEY from your public balance.', t => msg(t));
    await refresh(); // the chain moved on while we waited
  } catch (e) { return msg('Purse not opened: ' + (e.message || e), true); }
  finally { busy = false; $('pu-op-go').disabled = false; }
  const perH = 3600000 / blockMs();
  const expiry = INFO.height + Math.max(2, Math.round(hrs * perH));
  const until = expiry + Math.max(30, Math.round(win * perH));
  await submit((n, W) => W.build_purse_open(dec(value), dec(bond), JSON.stringify(ids), BigInt(expiry), BigInt(until), fee, BigInt(n)), `Purse of ${fmt(value)} VEY`);
}

function guaranteeNote() {
  const value = units($('pu-op-value').value), bond = units($('pu-op-bond').value || '0'), mm = parseMembers();
  const el = $('pu-op-note');
  if (value === null || bond === null || mm.err) { el.textContent = ''; return; }
  const need = BigInt(mm.list.length - 1) * value;
  el.textContent = bond >= need
    ? `Guaranteed: with ${mm.list.length} member(s) the bond covers every cheque, even if you cheat.`
    : `Not guaranteed: for ${mm.list.length} member(s) a bond of ${fmt(need)} VEY is needed to guarantee every cheque. With less, the first to redeem is paid first.`;
}

async function signCheque() {
  const W = H.getWallet(); if (!W) return;
  const purse = $('pu-sc-purse').value.trim().toLowerCase();
  let payee = $('pu-sc-payee').value.trim().toLowerCase();
  const amt = units($('pu-sc-amt').value);
  if (!/^[0-9a-f]{64}$/.test(purse)) return msg('Press "use" on one of your purses above.', true);
  const name = asName(payee);
  if (name) {
    payee = mem()[1].names[name];
    if (!payee) {
      try { payee = (await resolveName(name)).account; const [c, m] = mem(); m.names[name] = payee; save(c); }
      catch (_) { return msg(`This device does not know ${name} yet. Go online once, or paste the account id.`, true); }
    }
  }
  if (!/^[0-9a-f]{64}$/.test(payee || '')) return msg('Receiver: the short name or account id you named when you opened the purse.', true);
  if (amt === null || amt === 0n) return msg('Enter an amount above 0.', true);
  const [c, m] = mem();
  const key = purse + ':' + payee;
  const total = BigInt(m.issued[key] || '0') + amt;
  const rec = m.rec[purse] && m.rec[purse].p;
  if (rec && !(rec.members || []).includes(payee)) return msg('This receiver was not named when the purse was opened.', true);
  if (rec && total > BigInt(rec.value)) return msg(`The purse holds ${fmt(rec.value)} VEY: the running total for this receiver would be ${fmt(total)}.`, true);
  try {
    const hex = W.sign_cheque(purse, payee, total);
    m.issued[key] = total.toString(); save(c);
    $('pu-sc-out').value = hex; $('pu-sc-box').classList.remove('hidden');
    $('pu-sc-info').textContent = `Cheque for ${fmt(amt)} VEY (${fmt(total)} VEY in total to this receiver). No internet needed: let the receiver scan this moving code.`;
    showQr(hex);
    msg('');
  } catch (e) { msg(String(e.message || e), true); }
}

// ---------- the moving code ----------
const FRAME = 390; // characters in one picture: a QR of version 15, readable from another phone's screen
let qrTimer = 0, PARTS = null;
const toB64 = hex => btoa(String.fromCharCode(...hex.match(/../g).map(h => parseInt(h, 16))));
const toHex = b64 => [...atob(b64)].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
export function chequeFrames(hex) {
  const s = toB64(hex), n = Math.ceil(s.length / FRAME), id = hex.slice(-8);
  return Array.from({length: n}, (_, i) => `VEYQ1:${id}:${i + 1}/${n}:${s.slice(i * FRAME, (i + 1) * FRAME)}`);
}
function showQr(hex) {
  clearInterval(qrTimer);
  const box = $('pu-sc-qr'); if (!box || !window.VeyQR) return;
  const pics = chequeFrames(hex).map(t => window.VeyQR.svg(t, 320));
  let i = 0;
  const paint = () => {
    if (i && !box.offsetParent) return; // hidden tab: wait
    box.innerHTML = pics[i % pics.length];
    box.firstChild.style.cssText = 'width:100%;height:auto';
    $('pu-sc-qr-n').textContent = `Picture ${i % pics.length + 1} of ${pics.length}`;
    i++;
  };
  paint(); if (pics.length > 1) qrTimer = setInterval(paint, 500);
}
// One scanned picture. Returns true when the whole cheque has arrived, else what to tell the receiver.
export function takeFrame(text) {
  const f = /^VEYQ1:([0-9a-f]{8}):(\d{1,2})\/(\d{1,2}):([A-Za-z0-9+/=]+)$/.exec(String(text || '').trim());
  const i = f ? Number(f[2]) : 0, n = f ? Number(f[3]) : 0;
  if (!f || i < 1 || i > n || n > 30) return 'That is not a Veylon cheque code.';
  if (!PARTS || PARTS.id !== f[1] || PARTS.n !== n) PARTS = {id: f[1], n, got: new Map()};
  PARTS.got.set(i, f[4]);
  if (PARTS.got.size < n) return `Got ${PARTS.got.size} of ${n}. Keep the camera on the code.`;
  const whole = Array.from({length: n}, (_, k) => PARTS.got.get(k + 1)).join('');
  PARTS = null;
  let hex; try { hex = toHex(whole); } catch (_) { return 'The code was damaged. Keep scanning.'; }
  $('pu-rc-in').value = hex; checkCheque();
  return true;
}

async function checkCheque() {
  const W = H.getWallet(); if (!W) return;
  const hex = $('pu-rc-in').value.trim().replace(/\s+/g, '');
  $('pu-rc-keep').classList.add('hidden'); LAST = null;
  let info; try { info = JSON.parse(cheque_info(hex)); } catch (_) { return msg('This is not a Veylon cheque. Scan the code again, or paste the whole text.', true); }
  const [c, m] = mem();
  let r = m.rec[info.purse];
  if (!r) { try { const p = await H.api('/api/purse/' + info.purse); r = m.rec[info.purse] = {p, height: INFO ? INFO.height : 0, at: Date.now()}; save(c); } catch (_) {} }
  if (!r) return msg('This purse is not cached on this device. Go online once, press Refresh, then check again: an unknown purse cannot be trusted.', true);
  const est = r.height + Math.floor((Date.now() - r.at) / blockMs());
  const prev = BigInt(m.got[info.purse] || '0');
  try {
    const res = JSON.parse(W.check_cheque(JSON.stringify(r.p), hex, BigInt(est), prev));
    LAST = {hex, purse: info.purse, total: res.total};
    $('pu-rc-res').innerHTML = `<b>Valid.</b> You get <b>${esc(fmt(res.amount))} VEY</b> more (running total ${esc(fmt(res.total))} VEY). `
      + (res.guaranteed ? '<span class="ok">Guaranteed by the purse bond.</span>' : '<b>Not guaranteed:</b> the bond is too small, redeem early.')
      + ` Redeem before ${esc(when(res.redeem_until))}.`;
    $('pu-rc-keep').classList.remove('hidden'); msg('');
  } catch (e) { $('pu-rc-res').textContent = ''; msg('Refused: ' + (e.message || e), true); }
}

function keepCheque() {
  if (!LAST) return;
  const [c, m] = mem();
  m.got[LAST.purse] = String(LAST.total); m.cheque[LAST.purse] = LAST.hex; save(c);
  $('pu-rc-keep').classList.add('hidden'); $('pu-rc-in').value = ''; $('pu-rd-purse').value = LAST.purse;
  $('pu-rc-res').textContent = 'Kept on this device. Redeem it when you are online.';
  LAST = null; render();
}

function redeem() {
  const W = H.getWallet(); if (!W) return;
  const id = $('pu-rd-purse').value.trim().toLowerCase();
  const [, m] = mem();
  const hex = m.cheque[id] || ($('pu-rc-in').value.trim().replace(/\s+/g, ''));
  if (!hex) return msg('No kept cheque for this purse. Paste it above first.', true);
  submit((n, Wl) => Wl.build_purse_redeem(hex, BigInt(H.minFee())), 'Redeeming the cheque');
}

export function initPurse(hooks) {
  H = hooks;
  $('pu-op-go').onclick = openPurse;
  $('pu-op-me').onclick = e => { e.preventDefault(); const a = me(); const t = $('pu-op-members'); if (!t.value.includes(a)) t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + a; guaranteeNote(); };
  for (const id of ['pu-op-value', 'pu-op-bond', 'pu-op-members']) $(id).oninput = guaranteeNote;
  $('pu-sc-go').onclick = signCheque;
  $('pu-sc-copy').onclick = () => { $('pu-sc-out').select(); try { navigator.clipboard.writeText($('pu-sc-out').value); } catch (_) { document.execCommand('copy'); } };
  $('pu-rc-go').onclick = checkCheque;
  $('pu-rc-keep').onclick = keepCheque;
  $('pu-rd-go').onclick = redeem;
  $('pu-refresh').onclick = refresh;
  $('pu-rc-scan').onclick = () => window.VeyScan
    ? window.VeyScan.camera(takeFrame, "Point the camera at the payer's moving code.", t => msg(t, true))
    : msg('This browser cannot scan here. Paste the cheque instead.', true);
}
export function purseEnter() { refresh(); }
// Purses that name this wallet are kept on the device while online, so a cheque can be checked later with
// no internet even if this tab was never opened.
let quietAt = 0;
export function purseAfterSync() {
  const p = $('t-purse'); if (!p || !H || !H.getWallet() || busy) return;
  if (!p.classList.contains('on')) { if (Date.now() - quietAt < 60000) return; quietAt = Date.now(); }
  refresh();
}
