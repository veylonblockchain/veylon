// BTC <-> VEY swaps in the wallet: two people, two locks, no operator.
// Keys, the secret, message signatures, the Bitcoin payment proof and the next step are worked out by
// veylon-wasm on this device. This file fetches the data, sends what it gets back and draws the screen.
// Nodes only pass the signed messages along. Text from the network is always escaped.
import {Swap, BtcChain, swap_new_nonce, swap_address_ok, swap_open} from './pkg/veylon_wasm.js';

const MAINNET = 'veylon-mainnet';
const MIN_SATS = 20000;
const MAX_SATS = 1000000;              // the first release swaps at most 0.01 BTC at a time
const OFFER_SECS = 24 * 3600, TAKE_SECS = 6 * 3600, ACCEPT_SECS = 2 * 3600;
const FRESH_SECS = 3 * 3600;           // with an older Bitcoin tip nothing is locked and no secret is shown
const TICK_MS = 15000;
const PUBLIC_APIS = ['https://mempool.space/api', 'https://blockstream.info/api'];
// Mainnet starting block, the same from both services above. Every block after it is checked on this device.
const CHECKPOINT = {height: 982431, header: '0000003efe518d9dbbd03b4d5a724ce63a87315fb7f6e326df2901000000000000000000698e461ad190706a21b1d8c95ac80eb9cefa15dc4c50bcc80f6307f1b99cfc1efd34366bda3802179de899d0', period_start_time: 1798348127};
const CLAIM_VBYTES = 139, REFUND_VBYTES = 131;
const STORE_PREFIX = 'vey.btcswap.v1:';

let H = null, ROOT = null;
let NET = '', APIS = [], CHAIN_ID = '', VEY_HEIGHT = 0;
let CHAIN = null, BASE = null, TIP_TIME = 0, SAVED_TIP = 0;
let DOOR = '';
let STORE = null, STORE_KEY = '';
let BOARD = {sell: [], buy: []}, INCOMING = [];
let running = false, again = false, problem = '', working = '', note = '', short = 0n, openRow = '';
const MSGS = new Map(), TXHEX = new Map(), LIVE = new Map(), DRAFT = new Map(), PAINTED = new Map();

// ---------- small helpers ----------
const $ = id => document.getElementById(id);
const esc = s => H.esc(String(s == null ? '' : s));
const wallet = () => H.getWallet();
const me = () => wallet().account_id();
const now = () => Math.floor(Date.now() / 1000);
const is64 = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const say = e => String((e && e.message) || e);
const testchain = () => (typeof VEY !== 'undefined' && VEY.testchain) || null;
const fee = () => BigInt(H.minFee());
const feeText = () => `${fee() / 1000000000n}.${String(fee() % 1000000000n).padStart(9, '0')}`;
const btcText = sats => (Number(sats) / 1e8).toFixed(8).replace(/0+$/, '').replace(/\.$/, '');
function veyText(base) {
  const v = BigInt(base), f = String(v % 1000000000n).padStart(9, '0').replace(/0+$/, '');
  return String(v / 1000000000n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : '');
}
function amount(text, decimals) {
  const s = String(text == null ? '' : text).trim().replace(',', '.');
  if (!/^\d*(\.\d*)?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  if (f.length > decimals) return null;
  return BigInt((w || '0') + f.padEnd(decimals, '0'));
}
const unitPrice = (sats, vey) => Number((Number(sats) * 1e9 / Number(vey)).toPrecision(4));
const hours = seconds => (seconds >= 5400 ? `${Math.round(seconds / 3600)} hours` : `${Math.max(1, Math.round(seconds / 60))} minutes`);
async function fits(secret, hash) {
  if (!is64(secret)) return false;
  const bytes = new Uint8Array(secret.match(/../g).map(x => parseInt(x, 16)));
  const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return [...sum].map(x => x.toString(16).padStart(2, '0')).join('') === hash;
}
async function request(url, init = {}) {
  const r = await fetch(url, {cache: 'no-store', signal: AbortSignal.timeout(12000), ...init});
  return {ok: r.ok, status: r.status, text: await r.text()};
}
const errorOf = r => { try { return JSON.parse(r.text).error || 'HTTP ' + r.status; } catch (_) { return 'HTTP ' + r.status; } };

// ---------- Bitcoin data ----------
async function btcGet(api, path) {
  const r = await request(api + path);
  if (!r.ok) throw new Error('A Bitcoin data service answered ' + r.status);
  return r.text.trim();
}
// The answers of every service that has one.
async function btcEach(path) {
  const all = await Promise.all(APIS.map(a => btcGet(a, path).catch(() => null)));
  return all.filter(t => t !== null);
}
async function btcAny(path) {
  const all = await btcEach(path);
  if (!all.length) throw new Error('The Bitcoin data services did not answer.');
  return all[0];
}
const reversed = h => h.match(/../g).reverse().join('');
const le32 = n => reversed((n >>> 0).toString(16).padStart(8, '0'));
const headerOf = b => le32(b.version) + reversed(b.previousblockhash || '0'.repeat(64)) + reversed(b.merkle_root) + le32(b.timestamp) + le32(b.bits) + le32(b.nonce);
const headerTime = h => parseInt(reversed(h.slice(136, 144)), 16);
async function headers(api, from, to) {
  const tops = [];
  for (let h = from; h <= to; h += 10) tops.push(Math.min(h + 9, to));
  const out = [];
  for (let i = 0; i < tops.length; i += 4) {
    await Promise.all(tops.slice(i, i + 4).map(async top => {
      for (const b of JSON.parse(await btcGet(api, '/blocks/' + top))) if (b.height >= from && b.height <= to) out[b.height - from] = headerOf(b);
    }));
  }
  for (let i = 0; i <= to - from; i++) if (!out[i]) throw new Error('A Bitcoin data service left out a block.');
  return out;
}
async function startChain() {
  let first = CHECKPOINT;
  if (NET !== 'bitcoin') {
    const header = await btcAny('/block/' + await btcAny('/block-height/0') + '/header');
    first = {height: 0, header, period_start_time: headerTime(header)};
  } else {
    // blocks checked on an earlier visit
    try {
      const s = JSON.parse(localStorage.getItem('vey.btchdr.' + NET) || 'null');
      if (s && s.base.height + s.list.length >= first.height) {
        const c = new BtcChain(NET, JSON.stringify(s.base));
        if (s.list.length) c.connect(s.base.height + 1, JSON.stringify(s.list));
        BASE = s.base;
        return c;
      }
    } catch (_) {}
  }
  BASE = first;
  return new BtcChain(NET, JSON.stringify(first));
}
async function extend(api, tip) {
  let from = CHAIN.tip() + 1, back = 6;
  while (from <= tip) {
    // a branch that replaces blocks has to come whole, so that it can show more work
    const to = from <= CHAIN.tip() ? tip : Math.min(tip, from + 199);
    try {
      CHAIN.connect(from, JSON.stringify(await headers(api, from, to)));
      from = CHAIN.tip() + 1;
    } catch (e) {
      if (/less work/.test(say(e))) return;
      if (!/does not follow/.test(say(e)) || from - back <= CHAIN.base()) throw e;
      from -= back;
      back *= 2;
    }
  }
}
function keepChain() {
  if (NET !== 'bitcoin' || SAVED_TIP === CHAIN.tip()) return;
  try {
    const tip = CHAIN.tip(), list = [];
    if (tip - CHAIN.base() > 2000) { // no swap looks further back than this
      const h = tip - 1500, start = h - (h % 2016);
      const next = {height: h, header: CHAIN.header_hex(h), period_start_time: start >= CHAIN.base() ? headerTime(CHAIN.header_hex(start)) : BASE.period_start_time};
      const rest = [];
      for (let i = h + 1; i <= tip; i++) rest.push(CHAIN.header_hex(i));
      const c = new BtcChain(NET, JSON.stringify(next));
      c.connect(h + 1, JSON.stringify(rest));
      CHAIN.free();
      CHAIN = c;
      BASE = next;
    }
    for (let i = CHAIN.base() + 1; i <= tip; i++) list.push(CHAIN.header_hex(i));
    localStorage.setItem('vey.btchdr.' + NET, JSON.stringify({base: BASE, list}));
    SAVED_TIP = tip;
  } catch (_) {} // they are fetched and checked again next time
}
async function syncHeaders() {
  if (!CHAIN) CHAIN = await startChain();
  let answered = false, failure = null;
  for (const api of APIS) {
    try { await extend(api, Number(await btcGet(api, '/blocks/tip/height'))); answered = true; } catch (e) { failure = e; }
  }
  TIP_TIME = headerTime(CHAIN.header_hex(CHAIN.tip()));
  keepChain();
  if (!answered) throw failure;
}
const fresh = () => NET === 'regtest' || now() - TIP_TIME < FRESH_SECS;

async function txHex(txid) {
  if (!TXHEX.has(txid)) TXHEX.set(txid, await btcAny('/tx/' + txid + '/hex'));
  return TXHEX.get(txid);
}
// Is the transaction in a block that this device has checked?
async function inBlock(txid) {
  for (const t of await btcEach(`/tx/${txid}/merkle-proof`)) {
    try { const p = JSON.parse(t); if (CHAIN.confirmations(txid, p.block_height, JSON.stringify(p.merkle), p.pos) >= 1) return true; } catch (_) {}
  }
  return false;
}
async function confirmationsOf(swap, timeout, txid, raw) {
  for (const t of await btcEach(`/tx/${txid}/merkle-proof`)) {
    try { const p = JSON.parse(t); return JSON.parse(CHAIN.payment(swap, timeout, raw, p.block_height, JSON.stringify(p.merkle), p.pos)).confirmations; } catch (_) {}
  }
  return 0;
}
async function spendOf(swap, timeout, f) {
  let found = null;
  for (const t of await btcEach(`/tx/${f.txid}/outspend/${f.vout}`)) {
    const s = JSON.parse(t);
    if (!s.spent || !is64(s.txid)) continue;
    const raw = await txHex(s.txid);
    if (swap.spends(f.txid, f.vout, raw) !== s.txid) continue;
    const here = {txid: s.txid, secret: swap.secret_from_btc(timeout, f.txid, f.vout, raw), confirmed: !!(s.status && s.status.confirmed) && await inBlock(s.txid)};
    if (!found || (here.confirmed && !found.confirmed)) found = here;
  }
  return found;
}
// Every payment made to the lock with this timeout.
async function paymentsTo(swap, timeout) {
  const address = swap.lock_address(timeout), seen = new Map();
  const answers = await btcEach(`/address/${address}/txs`);
  if (!answers.length) throw new Error('The Bitcoin data services did not answer.');
  for (const t of answers) {
    for (const tx of JSON.parse(t)) {
      if (is64(tx.txid) && (tx.vout || []).some(o => o.scriptpubkey_address === address)) seen.set(tx.txid, seen.get(tx.txid) || !!(tx.status && tx.status.confirmed));
    }
  }
  const out = [];
  for (const [txid, mined] of seen) {
    const raw = await txHex(txid);
    let f;
    try { f = JSON.parse(swap.funding(timeout, raw)); } catch (_) { continue; }
    if (f.txid !== txid) continue;
    f.confirmations = mined ? await confirmationsOf(swap, timeout, txid, raw) : 0;
    f.spend = await spendOf(swap, timeout, f);
    out.push(f);
  }
  return out;
}
// The payment the swap goes by: the one taken with the secret, else the best unspent one of the right amount.
function primary(list) {
  const exact = list.filter(f => f.exact), deepest = (a, b) => b.confirmations - a.confirmations;
  return exact.find(f => f.spend && f.spend.secret) || exact.filter(f => !f.spend).sort(deepest)[0] || exact[0] || list.slice().sort(deepest)[0] || null;
}
const btcSeen = (timeout, f) => ({timeout, exact: f.exact, confirmations: f.confirmations, spend: !f.spend ? 'none' : f.spend.secret ? 'claim' : 'refund', spend_confirmed: !!(f.spend && f.spend.confirmed)});

async function feeRate() {
  try {
    const j = JSON.parse(await btcAny('/fee-estimates'));
    return Math.min(Math.max(Number(j['2'] || j['3'] || j['6']) || 2, 1), 300);
  } catch (_) { return 5; }
}
async function broadcast(hex) {
  let taken = false, why = '';
  for (const api of APIS) {
    try { const r = await request(api + '/tx', {method: 'POST', body: hex}); if (r.ok) taken = true; else why = r.text; } catch (e) { why = say(e); }
  }
  if (!taken && !/already|known|in block chain|in mempool/i.test(why)) throw new Error('The Bitcoin network did not take the transaction: ' + why.slice(0, 160));
}

// ---------- Veylon doors ----------
async function doors() {
  let first = '';
  try { first = await H.endpoint(); } catch (_) {}
  return [...new Set([first, ...await veyEndpoints()].filter(Boolean))].slice(0, 12);
}
async function passesSwaps(door) {
  const r = await request(door + '/api/swap/offers?limit=1');
  if (!r.ok || !Array.isArray(JSON.parse(r.text).sell)) throw new Error('no swaps');
  return door;
}
async function swapDoor() {
  if (DOOR) return DOOR;
  const all = await doors();
  try { DOOR = await passesSwaps(all[0]); }
  catch (_) {
    try { DOOR = await Promise.any(all.map(passesSwaps)); }
    catch (_) { throw new Error('No node this wallet reaches passes swap messages yet. Try again later.'); }
  }
  return DOOR;
}
async function swapGet(path) {
  const door = await swapDoor();
  let r;
  try { r = await request(door + path); } catch (_) { DOOR = ''; throw new Error('The node did not answer.'); }
  if (!r.ok) throw new Error(errorOf(r));
  return r.text;
}
async function sendMessage(signed) {
  const door = await swapDoor(), init = {method: 'POST', headers: {'content-type': 'application/json'}, body: signed};
  let r;
  try { r = await request(door + '/api/swap/send', init); } catch (_) { DOOR = ''; throw new Error('The node did not answer. Try again.'); }
  if (!r.ok) throw new Error(errorOf(r));
  // two more doors get it too, so that one door going away does not lose it
  doors().then(all => all.filter(d => d !== door).slice(0, 2).forEach(d => request(d + '/api/swap/send', init).catch(() => {})));
  return JSON.parse(r.text).id;
}
// What the nodes say about a Veylon lock: {text, lock} or {none: true} when enough of them agree, else null.
async function lockAt(id, hash) {
  if (!is64(id)) return {none: true};
  const all = (await doors()).slice(0, 5);
  const answers = (await Promise.all(all.map(async door => {
    try {
      const r = await request(door + '/api/htlc/' + id);
      const j = JSON.parse(r.text);
      if (r.ok && j.id === id) return {door, text: r.text, lock: j};
      if (r.status === 404 && /no such lock/.test(j.error || '')) return {door, none: true};
    } catch (_) {}
    return null;
  }))).filter(Boolean);
  // a secret that fits the fingerprint proves itself, whoever shows it
  for (const a of answers) if (a.lock && a.lock.status === 'claimed' && await fits(a.lock.preimage, hash)) return a;
  // a node on this computer is the user's own; a test chain has one node
  const local = /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(all[0] + '/');
  if (local) { const own = answers.find(a => a.door === all[0]); if (own) return own; }
  const key = a => (a.none ? 'none' : [a.lock.status, a.lock.sender, a.lock.recipient, a.lock.amount, a.lock.hashlock, a.lock.refund_height].join('|'));
  const count = new Map();
  answers.forEach(a => count.set(key(a), (count.get(key(a)) || 0) + 1));
  const need = testchain() ? 1 : 2;
  return answers.find(a => count.get(key(a)) >= need && count.get(key(a)) * 2 > answers.length) || null;
}

// ---------- what this device keeps ----------
function openStore() {
  const key = STORE_PREFIX + CHAIN_ID + ':' + me();
  if (key === STORE_KEY) return;
  let s = null;
  try { s = JSON.parse(localStorage.getItem(key) || 'null'); } catch (_) {}
  STORE = s && s.records && s.offers ? s : {records: {}, offers: {}, cancelled: {}};
  STORE.cancelled = STORE.cancelled || {};
  STORE_KEY = key;
  LIVE.clear();
  INCOMING = [];
}
const save = () => localStorage.setItem(STORE_KEY, JSON.stringify(STORE));
const usedSwaps = () => Object.keys(localStorage).some(k => k.startsWith(STORE_PREFIX));

function opened(text, id) {
  const o = JSON.parse(swap_open(CHAIN_ID, text));
  if (id && o.id !== id) return null;
  const m = {id: o.id, from: o.from, body: o.body, json: text};
  MSGS.set(o.id, m);
  return m;
}
async function message(id) {
  if (MSGS.has(id)) return MSGS.get(id);
  if (!is64(id)) return null;
  try { return opened(await swapGet('/api/swap/msg/' + id), id); } catch (_) { return null; }
}
function record(role, offer, take, restored) {
  return {
    role, offer: offer.json, take: take.json, accept: '', offer_id: offer.id, take_id: take.id,
    other: role === 'maker' ? take.from : offer.from,
    pays: offer.body.pays, vey: offer.body.vey, sats: offer.body.sats, take_expires: take.body.expires,
    address: '', mine: {}, other_btc: [], other_vey: [], sent: {}, restored, created: now(),
  };
}
function takeNote(rec, m) {
  const mine = m.from === me(), b = m.body;
  if (!mine && m.from !== rec.other) return;
  if (b.btc) {
    if (mine) { rec.mine.btc_timeout = rec.mine.btc_timeout || b.btc.timeout; rec.noted_btc = true; }
    else if (!rec.other_btc.includes(b.btc.timeout) && rec.other_btc.length < 4) rec.other_btc.push(b.btc.timeout);
  }
  if (b.vey) {
    if (mine) { rec.mine.vey_htlc = rec.mine.vey_htlc || b.vey; rec.noted_vey = true; }
    else if (!rec.other_vey.includes(b.vey) && rec.other_vey.length < 4) rec.other_vey.push(b.vey);
  }
}
// Offers, takes, accepts and lock notes that concern this account.
async function readInbox() {
  const all = [];
  for (const it of JSON.parse(await swapGet('/api/swap/inbox/' + me())).messages || []) {
    const m = await message(it.id);
    if (m) all.push(m);
  }
  const mine = me(), incoming = [];
  for (const m of all) {
    if (m.body.t === 'offer' && m.from === mine) STORE.offers[m.id] = STORE.offers[m.id] || {address: '', json: m.json};
    if (m.body.t === 'cancel' && m.from === mine) STORE.cancelled[m.body.offer] = 1;
  }
  for (const t of all.filter(m => m.body.t === 'take')) {
    const offer = await message(t.body.offer);
    if (!offer) continue;
    const accept = all.find(a => a.body.t === 'accept' && a.body.take === t.id && a.from === offer.from);
    let rec = STORE.records[t.id];
    if (!rec && t.from === mine && offer.from !== mine) rec = STORE.records[t.id] = record('taker', offer, t, true);
    if (!rec && offer.from === mine && accept) rec = STORE.records[t.id] = record('maker', offer, t, true);
    if (rec) { if (accept && !rec.accept) rec.accept = accept.json; }
    else if (offer.from === mine && t.from !== mine) incoming.push({take: t, offer});
  }
  for (const m of all) if (m.body.t === 'locked' && STORE.records[m.body.take]) takeNote(STORE.records[m.body.take], m);
  const t = now();
  INCOMING = incoming.filter(x => x.take.body.expires > t && !STORE.cancelled[x.offer.id] && !swapping(x.offer.id) && !used(x.offer.id));
}
const swapping = offerId => Object.values(STORE.records).some(r => r.offer_id === offerId && r.accept && !r.closed);
// A swap that stopped before any lock leaves its offer hidden until my acceptance runs out.
const hiddenUntil = offerId => Math.max(0, ...Object.values(STORE.records).filter(r => r.offer_id === offerId && r.accept).map(r => (opened(r.accept) || {body: {}}).body.expires || 0));
// An offer whose swap reached my own lock is used up: the nodes no longer show it to anyone.
const used = offerId => Object.values(STORE.records).some(r => r.offer_id === offerId && r.accept && (r.mine.btc_timeout || r.mine.vey_htlc));

// ---------- one swap, one step ----------
const rightLock = (t, h) => h.hashlock === t.hash && h.sender === (t.pays === 'btc' ? t.maker : t.taker) && h.recipient === (t.pays === 'btc' ? t.taker : t.maker);

async function tell(rec, part) {
  await sendMessage(wallet().swap_sign(JSON.stringify({t: 'locked', take: rec.take_id, ...part, ts: now()})));
}
// Sends a claim or a refund, and again with a higher fee while no block takes it.
async function spendBtc(rec, view, swap, kind, f, secret) {
  const key = `${kind}:${f.txid}:${f.vout}`, last = rec.sent[key], t = now();
  if (last && t - last.at < 1800) {
    if (t - last.pushed > 300) { last.pushed = t; save(); await broadcast(last.hex); }
    return;
  }
  const rate = Math.max(await feeRate(), last ? last.rate * 1.5 : 0);
  const cost = Math.min(Math.ceil(rate * (kind === 'claim' ? CLAIM_VBYTES : REFUND_VBYTES)), Math.floor(f.sats / 4));
  const hex = kind === 'claim'
    ? wallet().swap_btc_claim(swap, rec.role, view.timeout, f.txid, f.vout, f.sats, rec.address, cost, secret)
    : wallet().swap_btc_refund(swap, rec.role, view.timeout, f.txid, f.vout, f.sats, rec.address, cost);
  rec.sent[key] = {hex, rate, at: t, pushed: t};
  save();
  await broadcast(hex);
}
async function act(rec, view, swap, terms, next) {
  view.stale = false; view.short = 0n; view.needAddress = false;
  const f = view.funding, byMe = kind => f && rec.sent[`${kind}:${f.txid}:${f.vout}`];
  if (next.step === 'lock_btc') {
    if (!fresh()) { view.stale = true; return; }
    if (!rec.address) { view.needAddress = true; return; }
    // written down before the address is shown: the timeout is part of it
    if (!rec.mine.btc_timeout && !rec.restored) { rec.mine.btc_timeout = next.timeout; save(); again = true; }
  } else if (next.step === 'lock_vey') {
    if (terms.pays === 'btc' && !fresh()) { view.stale = true; return; }
    const need = BigInt(next.amount) + fee(), have = BigInt((await H.get('/api/account/' + me())).available || 0);
    if (have < need) { view.short = need - have; return; }
    if (rec.restored) return;
    const landed = await H.send('Lock VEY for the swap', (n, W) => {
      if (rec.vey_nonce !== undefined && String(n) !== rec.vey_nonce) throw new Error('The first lock may still arrive.');
      const tx = W.build_htlc_create(next.to, next.amount, 'sha256', next.hashlock, BigInt(next.refund_height), feeText(), n);
      rec.mine.vey_htlc = W.htlc_id(n);
      rec.vey_nonce = String(n);
      rec.vey_sent_at = now();
      save();
      again = true;
      return tx;
    });
    // refused, or in no block yet: look again soon. A new try keeps the number, so it can never lock twice.
    if (!landed && rec.vey_sent_at) { rec.vey_sent_at = Math.min(rec.vey_sent_at, now() - 150); save(); }
  } else if (next.step === 'claim_vey') {
    const secret = rec.role === 'taker' ? wallet().swap_secret(swap) : f && f.spend && f.spend.secret;
    if (!await fits(secret, terms.hash)) return;
    if (await H.send('Take the VEY', (n, W) => W.build_htlc_claim(next.htlc, secret, feeText(), n))) again = true;
  } else if (next.step === 'claim_btc') {
    if (rec.role === 'taker' && !fresh()) { view.stale = true; return; }
    if (!rec.address) { view.needAddress = true; return; }
    const secret = rec.role === 'taker' ? '' : view.lock && view.lock.preimage;
    if (rec.role === 'maker' && !await fits(secret, terms.hash)) return;
    await spendBtc(rec, view, swap, 'claim', f, secret);
  } else if (next.step === 'refund_btc') {
    if (!rec.address) view.needAddress = true;
  } else if (next.step === 'refund_vey') {
    if (await H.send('Take your VEY back', (n, W) => W.build_htlc_refund(next.htlc, feeText(), n))) again = true;
  } else if (next.step === 'wait' && f && f.spend && !f.spend.confirmed && rec.address) {
    if (next.why === 'claim_sent' && byMe('claim')) await spendBtc(rec, view, swap, 'claim', f, rec.role === 'taker' ? '' : view.lock && view.lock.preimage);
    if (next.why === 'refund_sent' && byMe('refund')) await spendBtc(rec, view, swap, 'refund', f, '');
  }
}
async function step(rec, view, swap, terms) {
  const myBtc = (terms.pays === 'btc') === (rec.role === 'taker');
  view.myBtc = myBtc;
  // the Bitcoin lock: mine by the timeout I chose, theirs by the timeout in their note
  let list = [], timeout = 0;
  if (myBtc) {
    timeout = rec.mine.btc_timeout || 0;
    if (timeout) list = await paymentsTo(swap, timeout);
  } else {
    for (const t of rec.other_btc) {
      const l = await paymentsTo(swap, t);
      if (!timeout || l.some(f => f.exact)) { timeout = t; list = l; }
      if (l.some(f => f.exact)) break;
    }
  }
  const f = primary(list);
  Object.assign(view, {timeout, funding: f, address: timeout ? swap.lock_address(timeout) : ''});
  // the Veylon lock
  let lock = null, lockText = '', resend = false;
  for (const id of myBtc ? rec.other_vey : rec.mine.vey_htlc ? [rec.mine.vey_htlc] : []) {
    const a = await lockAt(id, terms.hash);
    if (!a) { view.step = {step: 'wait', why: 'network'}; return; }
    if (a.lock && (!lock || rightLock(terms, a.lock))) { lock = a.lock; lockText = a.text; }
    if (lock && rightLock(terms, lock)) break;
    // A lock of mine that is in no block may be sent again only with the same number: then at most
    // one of the two can ever be in a block, so the VEY is never locked twice.
    if (a.none && !myBtc && rec.vey_sent_at && now() - rec.vey_sent_at > 180) {
      const nonce = BigInt((await H.get('/api/account/' + me())).nonce || 0);
      resend = String(nonce) === rec.vey_nonce;
      if (nonce > BigInt(rec.vey_nonce) && now() - rec.vey_sent_at > 86400) {
        rec.closed = true;
        rec.result = 'Your lock never reached the network. Nothing of yours is locked.';
        return;
      }
    }
  }
  Object.assign(view, {lock, acceptExpires: terms.accept_expires});
  const mine = resend ? {...rec.mine, vey_htlc: null} : rec.mine;
  const next = JSON.parse(swap.next(rec.role, JSON.stringify(mine), now(), CHAIN.tip(), f ? JSON.stringify(btcSeen(timeout, f)) : '', VEY_HEIGHT, lockText));
  view.step = next;
  // tell the other side where to look
  if (myBtc && f && f.exact && !rec.noted_btc) { await tell(rec, {btc: {txid: f.txid, vout: f.vout, timeout}}); rec.noted_btc = true; save(); }
  if (!myBtc && lock && lock.id === rec.mine.vey_htlc && rightLock(terms, lock) && !rec.noted_vey) { await tell(rec, {vey: lock.id}); rec.noted_vey = true; save(); }
  await act(rec, view, swap, terms, next);
  // My own Bitcoin goes back after the timeout, also a payment that came late or twice.
  const over = ['done', 'refunded', 'abort', 'lost'].includes(next.step);
  const left = myBtc && timeout ? list.filter(p => !p.spend && !(next.step === 'done' && p === f)) : [];
  if (left.length && CHAIN.tip() >= timeout && (over || next.step === 'refund_btc')) {
    if (!rec.address) view.needAddress = true;
    else for (const p of left) await spendBtc(rec, view, swap, 'refund', p, '');
  }
  if (over) {
    rec.result = statusText(rec, view);
    const lockMayArrive = !myBtc && next.step === 'abort' && rec.vey_sent_at && now() - rec.vey_sent_at < 86400;
    const paymentMayArrive = myBtc && rec.mine.btc_timeout && (left.length || CHAIN.tip() <= rec.mine.btc_timeout + 144);
    if (!lockMayArrive && !paymentMayArrive) rec.closed = true;
  }
}
async function advance(rec) {
  const view = LIVE.get(rec.take_id) || {};
  LIVE.set(rec.take_id, view);
  view.error = '';
  if (!rec.accept) {
    view.step = {step: 'unaccepted'};
    if (now() > rec.take_expires + 600) { rec.closed = true; rec.result = 'Not accepted in time. Nothing was paid.'; }
    return;
  }
  const swap = new Swap(CHAIN_ID, rec.offer, rec.take, rec.accept);
  try { await step(rec, view, swap, JSON.parse(swap.terms())); }
  finally { swap.free(); }
}

// ---------- the round ----------
const visible = () => !!ROOT && !ROOT.classList.contains('hidden') && $('t-dex').classList.contains('on') && !document.hidden;

async function network() {
  const s = await H.api('/api/status');
  CHAIN_ID = String(s.chain_id || '');
  VEY_HEIGHT = Number(s.height) || 0;
  const local = testchain() && new URLSearchParams(location.search).get('btcapi');
  if (CHAIN_ID === MAINNET) { NET = 'bitcoin'; APIS = PUBLIC_APIS; }
  else if (local && /^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(local)) { NET = 'regtest'; APIS = [local]; }
  else NET = '';
}
async function tick() {
  if (running) { again = true; return; }
  if (!wallet() || (!visible() && !usedSwaps())) return;
  running = true;
  try {
    for (let pass = 0; pass < 3 && wallet(); pass++) {
      again = false;
      await network();
      if (!NET) break;
      openStore();
      // in the background only a swap that is under way needs anything
      if (!visible() && !Object.values(STORE.records).some(r => !r.closed)) break;
      problem = '';
      try { await readInbox(); } catch (e) { problem = say(e); }
      await syncHeaders();
      if (visible()) { try { BOARD = JSON.parse(await swapGet('/api/swap/offers?limit=100')); } catch (e) { problem = say(e); } }
      for (const rec of Object.values(STORE.records).filter(r => !r.closed)) {
        try { await advance(rec); } catch (e) { (LIVE.get(rec.take_id) || {}).error = say(e); }
        save();
        draw();
      }
      save();
      if (!again) break;
    }
  } catch (e) { problem = say(e); }
  finally { running = false; draw(); }
}

// ---------- what the user asks for ----------
async function doing(label, job) {
  if (working) return;
  working = label; note = ''; short = 0n; draw();
  try { await job(); }
  catch (e) { note = say(e); }
  finally { working = ''; draw(); tick(); }
}
async function enoughVey(need) {
  const have = BigInt((await H.get('/api/account/' + me())).available || 0);
  if (have >= need) return true;
  short = need - have;
  note = `You need ${veyText(short)} VEY more in your trading balance.`;
  return false;
}
const addressOk = text => {
  const a = String(text || '').trim();
  if (!swap_address_ok(NET, a)) throw new Error('Enter a Bitcoin address of your own.');
  return a;
};
async function makeOffer() {
  const pays = $('bx-dir').value, vey = amount($('bx-vey').value, 9), sats = amount($('bx-btc').value, 8);
  if (vey === null || vey <= fee()) throw new Error('Enter the amount of VEY.');
  if (sats === null || sats < BigInt(MIN_SATS) || sats > BigInt(MAX_SATS)) throw new Error(`Enter between ${btcText(MIN_SATS)} and ${btcText(MAX_SATS)} BTC.`);
  const address = addressOk($('bx-addr').value);
  if (pays === 'btc' && !await enoughVey(vey + 2n * fee())) return;
  await H.sync();
  const W = wallet(), nonce = swap_new_nonce();
  const json = W.swap_sign(JSON.stringify({t: 'offer', pays, vey: String(vey), sats: Number(sats), btc_key: W.swap_btc_key(nonce), btc_network: NET, expires: now() + OFFER_SECS, nonce}));
  const id = await sendMessage(json);
  STORE.offers[id] = {address, json};
  save();
  note = 'Your offer is published for 24 hours. When someone takes it, accept it here.';
}
async function takeOffer(row) {
  const offer = await message(row.id);
  const b = offer && offer.body;
  if (!b || b.t !== 'offer' || offer.from !== row.maker || b.pays !== row.pays || b.vey !== row.vey || b.sats !== row.sats) throw new Error('This offer cannot be read. Choose another one.');
  if (b.btc_network !== NET || b.sats > MAX_SATS || b.expires <= now()) throw new Error('This offer cannot be taken here.');
  const address = addressOk(DRAFT.get('take-' + row.id));
  if (b.pays === 'vey' && !await enoughVey(BigInt(b.vey) + 2n * fee())) return;
  await H.sync();
  const W = wallet(), nonce = swap_new_nonce();
  const json = W.swap_sign(JSON.stringify({t: 'take', offer: offer.id, hash: W.swap_hash(nonce), btc_key: W.swap_btc_key(nonce), nonce, expires: now() + TAKE_SECS}));
  const take = opened(json);
  const rec = record('taker', offer, take, false);
  rec.address = address;
  STORE.records[take.id] = rec;
  save();
  try { await sendMessage(json); } catch (e) { delete STORE.records[take.id]; save(); throw e; }
  openRow = '';
  note = 'Sent. When the other side accepts, the next step shows under "Your swaps". Keep the wallet open.';
}
async function accept(takeId) {
  const x = INCOMING.find(i => i.take.id === takeId);
  if (!x || x.take.body.expires <= now()) throw new Error('This request has expired.');
  if (swapping(x.offer.id) || used(x.offer.id)) throw new Error('This offer is already being swapped.');
  const b = x.offer.body, known = STORE.offers[x.offer.id];
  if (b.sats > MAX_SATS || b.btc_network !== NET) throw new Error('This offer cannot be swapped here.');
  const address = addressOk(DRAFT.has('accept-' + takeId) ? DRAFT.get('accept-' + takeId) : known && known.address);
  if (b.pays === 'btc' && !await enoughVey(BigInt(b.vey) + 2n * fee())) return;
  await H.sync();
  const json = wallet().swap_sign(JSON.stringify({t: 'accept', take: takeId, expires: now() + ACCEPT_SECS}));
  const rec = record('maker', x.offer, x.take, false);
  rec.accept = json;
  rec.address = address;
  STORE.records[takeId] = rec;
  save();
  try { await sendMessage(json); } catch (e) { delete STORE.records[takeId]; save(); throw e; }
  INCOMING = INCOMING.filter(i => i.offer.id !== x.offer.id);
  note = 'Accepted. Keep the wallet open until the swap says Done.';
}
async function cancelOffer(id) {
  await H.sync();
  await sendMessage(wallet().swap_sign(JSON.stringify({t: 'cancel', offer: id})));
  STORE.cancelled[id] = 1;
  save();
}
const swapData = () => JSON.stringify({v: 1, chain: CHAIN_ID, account: me(), records: STORE.records, offers: STORE.offers});
function saveFile() {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([swapData()], {type: 'application/json'}));
  a.download = 'veylon-btc-swaps.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
async function loadFile(file) {
  if (!file || file.size > 4e6) throw new Error('This is not a swap file.');
  const data = JSON.parse(await file.text());
  if (data.v !== 1 || data.chain !== CHAIN_ID || data.account !== me()) throw new Error('This swap file belongs to another wallet or network.');
  let added = 0;
  for (const [id, r] of Object.entries(data.records || {})) {
    const offer = opened(r.offer), take = opened(r.take);
    if (!offer || !take || take.id !== id || (r.role !== 'maker' && r.role !== 'taker')) continue;
    if (r.accept) new Swap(CHAIN_ID, r.offer, r.take, r.accept).free(); // throws when the three do not belong together
    const have = STORE.records[id] || (STORE.records[id] = record(r.role, offer, take, true));
    have.accept = have.accept || r.accept || '';
    have.address = have.address || (swap_address_ok(NET, String(r.address || '')) ? r.address : '');
    const m = r.mine || {};
    if (!have.mine.btc_timeout && Number.isInteger(m.btc_timeout)) have.mine.btc_timeout = m.btc_timeout;
    if (!have.mine.vey_htlc && is64(m.vey_htlc)) have.mine.vey_htlc = m.vey_htlc;
    have.closed = false;
    added++;
  }
  for (const [id, o] of Object.entries(data.offers || {})) {
    if (is64(id) && o && swap_address_ok(NET, String(o.address || ''))) STORE.offers[id] = {address: o.address, json: String(o.json || '')};
  }
  save();
  note = `Loaded ${added} swap(s).`;
}

// ---------- the screen ----------
function statusText(rec, view) {
  const s = view.step;
  if (!s) return 'Looking at both chains…';
  if (view.stale) return 'Waiting for fresh Bitcoin blocks before going on.';
  const got = rec.role === 'taker' ? (rec.pays === 'btc' ? `${veyText(rec.vey)} VEY` : `${btcText(rec.sats)} BTC`) : (rec.pays === 'btc' ? `${btcText(rec.sats)} BTC` : `${veyText(rec.vey)} VEY`);
  const waits = {
    other_lock: 'Waiting for the other side to lock their coins.',
    confirmations: 'Waiting for confirmations of their lock' + (!view.myBtc && view.funding ? ` (${view.funding.confirmations} so far).` : '.'),
    own_lock: 'Your lock is on its way.',
    other_side: 'Your coins are locked. Waiting for the other side.',
    claim_sent: 'Claim sent. Waiting for a Bitcoin block.',
    refund_sent: 'Refund sent. Waiting for a Bitcoin block.',
    too_late: 'Too late to go on safely. Your coins come back after the waiting time.',
    expired: 'This swap has expired.',
    wrong_amount: 'A lock has the wrong amount. Nothing more of yours is shown; your coins come back after the waiting time.',
    wrong_lock: 'Their lock is not the agreed one. Nothing more of yours is shown; your coins come back after the waiting time.',
    network: 'Waiting for the nodes to agree about the Veylon lock.',
  };
  switch (s.step) {
    case 'unaccepted': return 'Waiting for the other side to accept. Nothing is paid yet.';
    case 'lock_btc': return view.needAddress ? 'Your turn: enter your refund address.' : rec.mine.btc_timeout ? 'Your turn: pay the Bitcoin below.' : 'Your turn to pay Bitcoin.';
    case 'lock_vey': return view.short ? 'Your turn: move VEY to your trading balance.' : rec.restored ? 'Your turn: lock the VEY.' : 'Locking your VEY…';
    case 'claim_btc': return view.needAddress ? 'Enter the address that receives your BTC.' : 'Taking the BTC…';
    case 'claim_vey': return 'Taking the VEY…';
    case 'refund_btc': return view.needAddress ? 'Enter the address for your refund.' : 'Taking your BTC back…';
    case 'refund_vey': return 'Taking your VEY back…';
    case 'wait': return waits[s.why] || 'Waiting.';
    case 'done': return `Done. You received ${got}.`;
    case 'refunded': return 'Stopped. Your coins are back.';
    case 'abort': return s.why === 'too_late' ? 'Stopped: too late to go on safely. Nothing of yours is locked.' : s.why === 'expired' ? 'Stopped: it took too long. Nothing of yours is locked.' : 'Stopped: the other side locked something else. Nothing of yours is locked.';
    case 'lost': return 'A deadline passed while this wallet was closed, and the other side has the coins.';
    default: return 'Waiting.';
  }
}
const title = rec => ((rec.role === 'taker') === (rec.pays === 'btc') ? 'Buy' : 'Sell') + ` ${veyText(rec.vey)} VEY for ${btcText(rec.sats)} BTC`;
const addressField = (key, label, value) => `<label class="small">${label}<input data-k="${key}" value="${esc(value || '')}" placeholder="${NET === 'bitcoin' ? 'bc1…' : 'bcrt1…'}" autocomplete="off" spellcheck="false"></label>`;

function payBox(rec, view) {
  const sum = btcText(rec.sats), uri = `bitcoin:${view.address}?amount=${sum}`;
  // After this the other side no longer goes on: the Bitcoin lock would be too short, or (first lock)
  // the other side has stopped waiting, or (second lock) their VEY lock is too close to its end.
  const first = rec.role === 'taker';
  const blocks = view.timeout - CHAIN.tip() - (first ? 117 : 21);
  const other = first ? view.acceptExpires + 3000 - now() : (Number((view.lock || {}).refund_height) - VEY_HEIGHT - 10800) * 10;
  const left = Math.max(0, Math.min(blocks * 600, other));
  const qr = window.VeyQR ? window.VeyQR.svg(uri, 200) || '' : '';
  return `<p>Send <b>exactly ${sum} BTC</b>, in one payment, to:</p>
    <p class="vx-wrap"><code id="bx-pay-address">${esc(view.address)}</code> <button type="button" class="vx-link" data-bx="copy" data-text="${esc(view.address)}">Copy</button></p>
    <div style="max-width:200px">${qr}</div>
    <p class="vx-why">${left ? `Pay once, within ${hours(left)}, and leave this wallet open.` : 'It is too late to pay: do not send anything.'} An exchange that takes its fee out of the amount sends too little: pay from your own Bitcoin wallet.${rec.restored ? ' If you already paid from another device, do not pay again.' : ''}</p>`;
}
function swapCard(rec) {
  const view = LIVE.get(rec.take_id) || {}, s = view.step || {};
  let more = '';
  if (!rec.closed) {
    if (view.needAddress) more += addressField('addr-' + rec.take_id, 'Your Bitcoin address', '') + `<button type="button" class="btn" data-bx="address" data-id="${rec.take_id}">Save address</button>`;
    if (s.step === 'lock_btc' && !view.needAddress && !view.stale) {
      // the address is ready one round after the timeout is chosen
      if (rec.mine.btc_timeout && view.address) more += payBox(rec, view);
      else if (rec.restored && !rec.mine.btc_timeout) more += `<p class="vx-why">This swap was started on another device. If you already paid for it, do not pay again: load the swap file from that device.</p><button type="button" class="btn sec" data-bx="unpaid" data-id="${rec.take_id}">I have not paid: show the payment</button>`;
    }
    if (s.step === 'lock_vey' && view.short) more += `<button type="button" class="btn" data-bx="move" data-amount="${view.short}">Move ${veyText(view.short)} VEY to trading balance</button>`;
    else if (s.step === 'lock_vey' && rec.restored) more += `<p class="vx-why">This swap was started on another device. Lock only if that device did not.</p><button type="button" class="btn sec" data-bx="unpaid" data-id="${rec.take_id}">Lock the VEY from this device</button>`;
    const mineBtc = view.myBtc && view.funding && !view.funding.spend;
    const mineVey = !view.myBtc && view.lock && view.lock.status === 'locked';
    if (mineBtc) more += `<p class="small mut">Your BTC can be taken back after Bitcoin block ${view.timeout}, in about ${hours(Math.max(0, view.timeout - CHAIN.tip()) * 600)}.</p>`;
    if (mineVey) more += `<p class="small mut">Your VEY can be taken back after block ${Number(view.lock.refund_height)}, in about ${hours(Math.max(0, Number(view.lock.refund_height) - VEY_HEIGHT) * 10)}.</p>`;
    if (view.funding) more += `<p class="small mut vx-wrap">Bitcoin payment ${esc(view.funding.txid)} · ${view.funding.confirmations} confirmations</p>`;
  }
  return `<div class="vx-card" data-swap="${rec.take_id}"><div class="vx-between"><b>${title(rec)}</b><span class="small mut">${rec.role === 'maker' ? 'your offer' : 'taken by you'}</span></div>
    <p class="bx-status">${esc(rec.closed ? rec.result : statusText(rec, view))}</p>${view.error ? `<p class="vx-why">${esc(view.error)}</p>` : ''}${more}</div>`;
}
function offerRow(row, buying) {
  const label = buying ? 'Buy VEY' : 'Sell VEY';
  const open = openRow === row.id;
  return `<div class="bx-offer" data-offer="${esc(row.id)}"><div class="vx-between"><span><b>${veyText(row.vey)} VEY</b> for <b>${btcText(row.sats)} BTC</b><br><span class="small mut">${unitPrice(row.sats, row.vey)} sats per VEY · ends in ${hours(Math.max(0, row.expires - now()))}</span></span>
    <button type="button" class="btn sec" data-bx="open" data-id="${esc(row.id)}">${open ? 'Close' : label}</button></div>
    ${open ? addressField('take-' + row.id, buying ? 'Your Bitcoin address, for a refund if the swap stops' : 'Your Bitcoin address that receives the BTC', '') + `<button type="button" class="btn" data-bx="take" data-id="${esc(row.id)}">${buying ? `Pay ${btcText(row.sats)} BTC for ${veyText(row.vey)} VEY` : `Sell ${veyText(row.vey)} VEY for ${btcText(row.sats)} BTC`}</button>` : ''}</div>`;
}
const usable = row => row && is64(row.id) && row.btc_network === NET && row.sats >= MIN_SATS && row.sats <= MAX_SATS && /^\d+$/.test(row.vey) && row.maker !== me();

function paint(id, html) {
  const el = $(id);
  if (!el || PAINTED.get(id) === html) return;
  const focus = document.activeElement, key = focus && el.contains(focus) ? focus.dataset.k : '';
  const at = key ? focus.selectionStart : 0;
  el.innerHTML = html;
  PAINTED.set(id, html);
  for (const input of el.querySelectorAll('input[data-k]')) {
    if (DRAFT.has(input.dataset.k)) input.value = DRAFT.get(input.dataset.k);
    if (input.dataset.k === key) { input.focus(); try { input.setSelectionRange(at, at); } catch (_) {} }
  }
}
function draw() {
  if (!ROOT || !wallet() || ROOT.classList.contains('hidden')) return;
  const state = $('bx-state');
  state.textContent = !CHAIN_ID ? 'Looking for the network…' : !NET ? 'Bitcoin swaps run on the main network only.'
    : problem ? problem : CHAIN ? `Bitcoin block ${CHAIN.tip().toLocaleString('en-US')} checked on this device.` : 'Checking Bitcoin blocks…';
  $('bx-note').textContent = working ? working + '…' : note;
  $('bx-move').classList.toggle('hidden', !short);
  if (short) $('bx-move').textContent = `Move ${veyText(short)} VEY to trading balance`;
  $('bx-body').classList.toggle('hidden', !NET || !STORE);
  if (!NET || !STORE) return;
  // the swaps that are still going come first, then the newest
  const ended = r => (r.closed || ['done', 'refunded', 'abort', 'lost'].includes((LIVE.get(r.take_id) || {}).step?.step) ? 1 : 0);
  const records = Object.values(STORE.records).sort((a, b) => ended(a) - ended(b) || b.created - a.created).slice(0, 20);
  const incoming = INCOMING.map(x => {
    const b = x.offer.body, known = STORE.offers[x.offer.id];
    return `<div class="vx-card" data-take="${x.take.id}"><b>Someone wants to ${b.pays === 'btc' ? 'buy your VEY' : 'sell you VEY'}</b><p>${veyText(b.vey)} VEY for ${btcText(b.sats)} BTC · waits ${hours(Math.max(0, x.take.body.expires - now()))}</p>
      ${addressField('accept-' + x.take.id, b.pays === 'btc' ? 'Your Bitcoin address that receives the BTC' : 'Your Bitcoin address, for a refund if the swap stops', known && known.address)}<button type="button" class="btn" data-bx="accept" data-id="${x.take.id}">Accept</button></div>`;
  }).join('');
  paint('bx-mine', incoming + (records.length ? '<h3 class="vx-h">Your swaps</h3>' + records.map(swapCard).join('') : ''));
  const sell = (BOARD.sell || []).filter(usable).slice(0, 20), buy = (BOARD.buy || []).filter(usable).slice(0, 20);
  paint('bx-board', `<div class="vx-card"><h3 class="vx-h">Buy VEY with BTC</h3>${sell.map(r => offerRow(r, true)).join('') || '<p class="small mut">No offers right now.</p>'}</div>
    <div class="vx-card"><h3 class="vx-h">Sell VEY for BTC</h3>${buy.map(r => offerRow(r, false)).join('') || '<p class="small mut">No offers right now.</p>'}</div>`);
  const t = now();
  const own = Object.entries(STORE.offers).map(([id, o]) => {
    let m = MSGS.get(id);
    if (!m && o.json) { try { m = opened(o.json, id); } catch (_) {} }
    return m && m.body.expires > t && !STORE.cancelled[id] && (swapping(id) || !used(id)) ? {id, b: m.body} : null;
  }).filter(Boolean);
  paint('bx-own', own.length ? `<div class="vx-card"><h3 class="vx-h">Your offers</h3>${own.map(o => `<div class="vx-between"><span>${o.b.pays === 'btc' ? 'Sell' : 'Buy'} ${veyText(o.b.vey)} VEY for ${btcText(o.b.sats)} BTC<br><span class="small mut">${swapping(o.id) ? 'being swapped' : hiddenUntil(o.id) > t ? 'back on the list in ' + hours(hiddenUntil(o.id) - t) : 'open for ' + hours(o.b.expires - t)}</span></span>${swapping(o.id) ? '' : `<button type="button" class="btn sec" data-bx="cancel" data-id="${o.id}">Cancel</button>`}</div>`).join('')}</div>` : '');
}

const SKELETON = `
  <div class="vx-card">
    <h3 class="vx-h">Bitcoin and VEY, directly between two people</h3>
    <p class="small">No company and no vault holds the coins. Each side locks its own, and one secret opens both locks. If the other side stops, this wallet takes your coins back after the waiting time.</p>
    <div class="vx-lines">
      <div><span>One swap</span><b>${btcText(MIN_SATS)} to ${btcText(MAX_SATS)} BTC</b></div>
      <div><span>Refund of BTC</span><b>after about 24 hours (12 when you lock second)</b></div>
      <div><span>Refund of VEY</span><b>after about 36 hours (12 when you lock second)</b></div>
    </div>
    <p class="vx-why">Keep this wallet open and unlocked until your swap says Done. The wallet locks itself when left idle: unlock it again to let the swap go on. If it stays closed or locked past a deadline, coins can be lost.</p>
    <p class="small mut">Bitcoin is read from mempool.space and blockstream.info: they see this device's internet address.</p>
    <p class="small" id="bx-state">Looking for the network…</p>
  </div>
  <p class="vx-why" id="bx-note" role="status" aria-live="polite"></p>
  <button type="button" class="btn hidden" id="bx-move" data-bx="move-short"></button>
  <div class="hidden" id="bx-body">
    <div id="bx-mine"></div>
    <div id="bx-board"></div>
    <div class="vx-card">
      <h3 class="vx-h">Make an offer</h3>
      <label class="small">What you want<select id="bx-dir"><option value="btc">Sell VEY for BTC</option><option value="vey">Buy VEY with BTC</option></select></label>
      <div class="vx-two"><label class="small">VEY<input id="bx-vey" inputmode="decimal" autocomplete="off"></label><label class="small">BTC<input id="bx-btc" inputmode="decimal" autocomplete="off"></label></div>
      <label class="small"><span id="bx-addr-label">Your Bitcoin address that receives the BTC</span><input id="bx-addr" autocomplete="off" spellcheck="false"></label>
      <button type="button" class="btn block" data-bx="offer">Publish the offer</button>
    </div>
    <div id="bx-own"></div>
    <p class="small mut">A swap is remembered on this device. To go on from another device, take the swap file with you. It holds no keys.
      <button type="button" class="vx-link" data-bx="save">Save swap file</button> · <button type="button" class="vx-link" data-bx="load">Load swap file</button></p>
    <input type="file" id="bx-file" accept=".json,application/json" class="hidden">
  </div>`;

function onClick(ev) {
  const el = ev.target.closest('[data-bx]');
  if (!el || el.disabled) return;
  const {bx, id} = el.dataset;
  const rec = STORE && id ? STORE.records[id] : null;
  if (bx === 'open') { openRow = openRow === id ? '' : id; draw(); }
  else if (bx === 'copy') navigator.clipboard?.writeText(el.dataset.text).then(() => { el.textContent = 'Copied'; });
  else if (bx === 'offer') doing('Publishing your offer', makeOffer);
  else if (bx === 'take') doing('Sending your request', () => takeOffer([...(BOARD.sell || []), ...(BOARD.buy || [])].find(r => r.id === id)));
  else if (bx === 'accept') doing('Accepting', () => accept(id));
  else if (bx === 'cancel') doing('Cancelling', () => cancelOffer(id));
  else if (bx === 'move-short') { const n = short; doing('Moving VEY', async () => { await H.moveToPublic(n); }); }
  else if (bx === 'move') H.moveToPublic(BigInt(el.dataset.amount)).then(tick);
  else if (bx === 'unpaid' && rec) { rec.restored = false; save(); tick(); }
  else if (bx === 'address' && rec) doing('Saving', async () => { rec.address = addressOk(DRAFT.get('addr-' + id)); save(); });
  else if (bx === 'save') saveFile();
  else if (bx === 'load') $('bx-file').click();
}

export function initBtc(root, hooks) {
  H = hooks;
  ROOT = root;
  root.innerHTML = SKELETON;
  root.addEventListener('click', onClick);
  root.addEventListener('input', ev => { if (ev.target.dataset && ev.target.dataset.k) DRAFT.set(ev.target.dataset.k, ev.target.value); });
  $('bx-dir').onchange = () => { $('bx-addr-label').textContent = $('bx-dir').value === 'btc' ? 'Your Bitcoin address that receives the BTC' : 'Your Bitcoin address, for a refund if the swap stops'; };
  $('bx-file').onchange = () => { const file = $('bx-file').files[0]; $('bx-file').value = ''; doing('Loading', () => loadFile(file)); };
  setInterval(tick, TICK_MS);
  setTimeout(tick, 3000); // a swap that is under way goes on as soon as the wallet is open
}
export function btcShow() {
  draw();
  tick();
}
