// Offline payments tab (testnet): purses and cheques, QIP-0026 (module PURSE v1, test chains only).
// Payer: locks VEY in a purse while online, then signs cheques with no connection.
// Recipient: checks a cheque offline against the purse record cached while online, redeems it later.
// Everything is signed locally in veylon-wasm. A cheque is about 3.4 KB: copy and paste, no QR.
import {cheque_info} from './pkg/veylon_wasm.js';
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
const msg = (m, bad) => { const e = $('pu-msg'); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden'); };
const load = () => { try { return JSON.parse(localStorage.getItem(CACHE)) || {}; } catch (_) { return {}; } };
const save = c => localStorage.setItem(CACHE, JSON.stringify(c));
const mem = () => { const c = load(); const k = H.chain(); c[k] = c[k] || {rec: {}, got: {}, cheque: {}, issued: {}}; return [c, c[k]]; };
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
    return `<tr><td><span class="k">${esc(short(p.id))}</span><br><span class="small mut">${isMember ? 'you are a member' : 'you opened it'}</span></td>`
      + `<td>${fmt(p.value)} + bond ${fmt(p.bond)}<br><span class="small mut">${(p.members || []).length} member(s), drawn ${fmt(paid)}</span></td>`
      + `<td class="small">hand over until ${esc(when(p.expiry))}<br>redeem until ${esc(when(p.redeem_until))}${p.conflict ? '<br><b>overspent</b>' : ''}</td>`
      + `<td class="small">${g ? 'bond covers every member' : 'bond too small: first come, first served'}${got ? '<br>' + got : ''}`
      + `<br><button type="button" class="btn sec" data-pu-pick="${esc(p.id)}">use</button></td></tr>`;
  });
  $('pu-list').innerHTML = rows.length ? '<table><tr><th>Purse</th><th>Locked</th><th>Dates</th><th>Guarantee</th></tr>' + rows.join('') + '</table>' : '<span class="small mut">No purse yet. Open one below while you are online.</span>';
  $('pu-list').querySelectorAll('[data-pu-pick]').forEach(b => b.onclick = () => { $('pu-sc-purse').value = b.dataset.puPick; $('pu-sc-payee').focus(); });
}

function parseMembers() {
  const raw = $('pu-op-members').value.split(/[\s,;]+/).map(x => x.trim().toLowerCase()).filter(Boolean);
  const bad = raw.find(x => !/^[0-9a-f]{64}$/.test(x));
  if (bad) return {err: 'Each member must be a 64-character account id.'};
  const set = [...new Set(raw)].sort();
  if (set.length < 1 || set.length > 64) return {err: 'A purse names 1 to 64 members.'};
  return {list: set};
}

async function submit(build, label) {
  if (busy) return; busy = true; msg('');
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + me());
    const tx = build(Number(acc.nonce || 0), H.getWallet());
    const r = await H.post('/api/submit', tx);
    msg(`${label} submitted: ${String(r.tx_hash).slice(0, 16)}\u2026 Waiting for the next block.`);
    (async () => {
      for (let i = 0; i < 120; i++) {
        await new Promise(z => setTimeout(z, 3000));
        try {
          const t = await H.api('/api/tx/' + r.tx_hash);
          if (t.status === 'committed') { msg(`${label} confirmed at block ${t.height}.`); await refresh(); return; }
          if (t.status === 'rejected' || t.status === 'invalid') { msg(`${label} was not accepted: ${t.error || t.status}`, true); return; }
        } catch (_) {}
      }
    })();
  } catch (e) {
    try { H.getWallet().clear_pending(); } catch (_) {}
    msg(`${label} failed: ${e.message || e}`, true);
  } finally { busy = false; }
}

function openPurse() {
  if (!INFO || !INFO.enabled) return;
  const value = units($('pu-op-value').value), bond = units($('pu-op-bond').value || '0');
  if (value === null || value < 10000000n) return msg('Put at least 0.01 VEY in the purse.', true);
  if (bond === null) return msg('Bond: a number, or 0.', true);
  const mm = parseMembers(); if (mm.err) return msg(mm.err, true);
  const fee = BigInt(H.minFee());
  const have = BigInt((ACC && ACC.available) || 0);
  if (value + bond + fee > have) return msg(`Not enough public VEY: the purse locks ${fmt(value + bond)} VEY plus the fee ${fmt(fee)}. You have ${fmt(have)}.`, true);
  const hrs = parseFloat($('pu-op-hours').value), win = parseFloat($('pu-op-window').value);
  if (!(hrs > 0) || !(win > 0)) return msg('Set how long the purse is valid and how long members may redeem.', true);
  const perH = 3600000 / blockMs();
  const expiry = INFO.height + Math.max(2, Math.round(hrs * perH));
  const until = expiry + Math.max(30, Math.round(win * perH));
  submit((n, W) => W.build_purse_open(dec(value), dec(bond), JSON.stringify(mm.list), BigInt(expiry), BigInt(until), fee, BigInt(n)), `Purse of ${fmt(value)} VEY opened`);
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

function signCheque() {
  const W = H.getWallet(); if (!W) return;
  const purse = $('pu-sc-purse').value.trim().toLowerCase(), payee = $('pu-sc-payee').value.trim().toLowerCase();
  const amt = units($('pu-sc-amt').value);
  if (!/^[0-9a-f]{64}$/.test(purse)) return msg('Purse id: 64 characters. Press "use" on a purse above.', true);
  if (!/^[0-9a-f]{64}$/.test(payee)) return msg('The receiver must be a 64-character account id that you named when you opened the purse.', true);
  if (amt === null || amt === 0n) return msg('Enter an amount above 0.', true);
  const [c, m] = mem();
  const key = purse + ':' + payee;
  const total = BigInt(m.issued[key] || '0') + amt;
  const rec = m.rec[purse] && m.rec[purse].p;
  if (rec && total > BigInt(rec.value)) return msg(`The purse holds ${fmt(rec.value)} VEY: the running total for this receiver would be ${fmt(total)}.`, true);
  try {
    const hex = W.sign_cheque(purse, payee, total);
    m.issued[key] = total.toString(); save(c);
    $('pu-sc-out').value = hex; $('pu-sc-box').classList.remove('hidden');
    const i = JSON.parse(cheque_info(hex));
    $('pu-sc-info').textContent = `Cheque for ${fmt(amt)} VEY now, ${fmt(total)} VEY in total to this receiver, ${i.bytes} bytes. Works with no internet. Hand it over by copy and paste, file or message.`;
    msg('');
  } catch (e) { msg(String(e.message || e), true); }
}

async function checkCheque() {
  const W = H.getWallet(); if (!W) return;
  const hex = $('pu-rc-in').value.trim().replace(/\s+/g, '');
  $('pu-rc-keep').classList.add('hidden'); LAST = null;
  let info; try { info = JSON.parse(cheque_info(hex)); } catch (e) { return msg('This is not a Veylon cheque: ' + (e.message || e), true); }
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
  $('pu-rc-keep').classList.add('hidden'); $('pu-rc-in').value = '';
  $('pu-rc-res').textContent = 'Kept on this device. Redeem it when you are online.';
  LAST = null; render();
}

function redeem() {
  const W = H.getWallet(); if (!W) return;
  const id = $('pu-rd-purse').value.trim().toLowerCase();
  const [, m] = mem();
  const hex = m.cheque[id] || ($('pu-rc-in').value.trim().replace(/\s+/g, ''));
  if (!hex) return msg('No kept cheque for this purse. Paste it above first.', true);
  submit((n, Wl) => Wl.build_purse_redeem(hex, BigInt(H.minFee())), 'Cheque redeemed');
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
}
export function purseEnter() { refresh(); }
export function purseAfterSync() { const p = $('t-purse'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(); }
