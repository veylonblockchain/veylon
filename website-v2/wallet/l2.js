// Veylon L2 tab (testnet): balance, test coins, payments by short name, public VEY into the lane and back,
// and the proof against the root anchored on L1.
// Signs locally with the wallet's post-quantum account key (W.sign_l2_tx in veylon-wasm).
// Locked coins are listed from the chain, so a closed tab or another device loses nothing.
import {resolveName, asName, review, rememberPaid} from './handles.js';

const $ = id => document.getElementById(id);
let H = null;
let INFO = null;
let ACC = null;
let HELD = null;
let drawn = '';
let seen = '';
let busy = false;

const fmt = v => { v = BigInt(v); const w = v / 1000000000n, f = (v % 1000000000n).toString().padStart(9, '0').slice(0, 4).replace(/0+$/, ''); return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
function units(text) {
  const s = String(text || '').trim().replace(',', '.');
  if (!/^\d*(\.\d{0,9})?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  return BigInt(w || '0') * 1000000000n + BigInt((f + '000000000').slice(0, 9));
}
const msg = (m, bad) => {
  const e = $('l2-msg'); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden');
  if (m) e.scrollIntoView({block: 'nearest'});
};
const sleep = ms => new Promise(z => setTimeout(z, ms));
const me = () => H.getWallet().account_id();
const feeBase = () => (H.minFee ? H.minFee() : 10000);
const account = () => H.api('/api/l2/account/' + me());
const locks = () => H.api('/api/l2/locks/' + me());

// Run one button press: one at a time, and every failure ends in plain words.
async function once(job) {
  if (busy || !H.getWallet()) return;
  busy = true; msg('');
  try { await job(H.getWallet()); }
  catch (e) { msg(e.message || String(e), true); }
  busy = false;
  drawn = '';
  await refresh();
}

// An unreachable node is not a node without L2: keep this account's list and balance on screen.
async function refresh() {
  const W = H.getWallet(); if (!W) return;
  const st = $('l2-status');
  if (seen !== me()) { seen = me(); HELD = ACC = null; drawn = ''; showLocks(); $('l2-bal').textContent = '-'; $('l2-proof').textContent = ''; }
  try { INFO = await H.api('/api/l2'); }
  catch (_) { st.textContent = 'Cannot reach the node. What you locked stays on the chain. Try again in a moment.'; return; }
  try { HELD = await locks(); } catch (_) {}
  const on = !!(INFO && INFO.enabled);
  $('l2-off').classList.toggle('hidden', on);
  $('l2-body').classList.toggle('hidden', !on);
  showLocks();
  if (!on) { st.textContent = 'No L2 sequencer on this node'; return; }
  try { ACC = await account(); } catch (_) { return; }
  const root = INFO.stopped ? 'the lane is stopped' : !INFO.l2_height ? 'no payments yet' : INFO.l1_matches ? 'root anchored on L1' : 'writing the newest root to L1';
  st.textContent = `Testnet L2 \u00b7 height ${INFO.l2_height}` + (INFO.pending ? ` \u00b7 ${INFO.pending} waiting` : '') + ` \u00b7 ${root}`;
  $('l2-bal').textContent = fmt(ACC.balance) + ' L2 VEY';
  const pr = ACC.proof;
  $('l2-proof').textContent = pr ? (pr.verifies && pr.root_is_on_l1 ? 'Your balance is proven against the root stored on L1.' : pr.verifies ? 'Proof is valid; the newest root is not on L1 yet.' : 'Proof does not verify.') : 'No L2 balance yet. Take test coins or lock public VEY below.';
  const lim = INFO.limits || {};
  $('l2-limits').textContent = `One L1 data blob holds about ${lim.txs_per_batch} signed transactions (${lim.tx_bytes} bytes each).`;
  $('l2-fee').textContent = 'Fee on L2: none for you. The sequencer pays the L1 anchor fee (test coins).';
}

// What one locked amount is doing now, and what the owner can press.
function lockState(row) {
  if (!row.credited) return {text: row.credit_queued ? 'On its way to L2.' : 'Locked on L1, not on L2 yet.', back: true, add: !row.credit_queued && HELD.lane};
  if (row.claim_batch !== null) return {text: 'Withdrawn on L2. One step left.', back: true};
  if (row.withdraw_waiting) return {text: 'The withdrawal is being written to L1.', back: true};
  if (HELD.lane) return {text: 'On L2.', back: true};
  if (HELD.moved) return {text: 'The lane is stopped. You already paid on L2, so this returns only when the lane runs again.', back: false};
  if (HELD.quiet_in_blocks > 0) return {text: `The lane is stopped. You can take this back after ${HELD.quiet_in_blocks} more blocks.`, back: false};
  return {text: 'The lane is stopped. You can take this back now.', back: true};
}

function button(label, cls, onclick) {
  const b = document.createElement('button');
  b.type = 'button'; b.className = cls; b.textContent = label; b.onclick = onclick;
  return b;
}

function showLocks() {
  const box = $('l2-locks'); if (!box) return;
  const rows = (HELD && HELD.locks) || [];
  const now = JSON.stringify(HELD);
  if (now === drawn) return; // do not rebuild a button under the finger
  drawn = now;
  box.textContent = '';
  box.classList.toggle('hidden', !rows.length);
  if (!rows.length) return;
  const head = document.createElement('p'); head.innerHTML = '<b>Your locked VEY</b>'; box.appendChild(head);
  for (const row of rows) {
    const s = lockState(row);
    const card = document.createElement('div'); card.className = 'card'; card.style.marginBottom = '8px';
    const title = document.createElement('b'); title.textContent = fmt(row.amount) + ' VEY';
    const text = document.createElement('p'); text.className = 'small mut'; text.style.margin = '4px 0 8px'; text.textContent = s.text;
    const bar = document.createElement('div'); bar.className = 'row'; bar.style.gap = '8px';
    if (s.add) bar.appendChild(button('Add to L2', 'btn', () => once(W => addToLane(W, row.lock, BigInt(row.amount)))));
    if (s.back) bar.appendChild(button('Move back to public', 'btn sec', () => once(W => moveBack(W, row.lock))));
    card.append(title, text, bar);
    box.appendChild(card);
  }
}

// Wait until the lock shows the wanted state. Returns the row, or null when it is gone.
async function waitLock(lock, ready, seconds = 90) {
  for (let i = 0; i < seconds / 2; i++) {
    const held = await locks().catch(() => null);
    if (held) {
      const row = held.locks.find(x => x.lock === lock);
      if (!row || ready(row, held)) return row || null;
    }
    await sleep(2000);
  }
  return undefined;
}

// Send one public (L1) transaction and wait for the block that stores it.
async function onL1(tx, slow) {
  const sent = await H.post('/api/submit', tx);
  const hash = sent.tx_hash || sent.hash;
  for (let i = 0; i < 60 && hash; i++) {
    await sleep(2000);
    try { if ((await H.api('/api/tx/' + hash)).status === 'committed') return hash; } catch (_) {}
  }
  throw new Error(slow);
}

const publicNonce = async () => BigInt((await H.api('/api/account/' + me())).nonce || 0);
const needPublic = (need, why) => H.publicFunds && H.publicFunds(need, why, t => msg(t));

async function send(W) {
  const amt = units($('l2-amt').value);
  if (amt === null || amt === 0n) throw new Error('Enter an amount above 0.');
  const raw = $('l2-to').value.trim();
  const name = asName(raw);
  let to = raw.toLowerCase(), payee = null;
  if (!name && !/^[0-9a-f]{64}$/.test(to)) throw new Error('Type a short name (vey1@...) or a 64-character account id.');
  ACC = await account();
  if (BigInt(ACC.balance) - BigInt(ACC.pending_out) < amt) throw new Error(`You have ${fmt(ACC.balance)} L2 VEY, not enough for this payment.`);
  if (name) {
    payee = await resolveName(name);
    if (!payee.active) throw new Error(payee.name + ' was turned off by its owner. Do not pay it.');
    to = payee.account;
  }
  if (to === me()) throw new Error('That is your own account.');
  if (payee && !confirm(`Pay ${fmt(amt)} L2 VEY to ${payee.name}?\n\nSafety code ${payee.fingerprint}\n${review(payee).lines.join('\n')}`)) throw new Error('Not sent.');
  const nonce = ACC.next_nonce;
  await H.post('/api/l2/tx', W.sign_l2_tx(INFO.rollup, 'transfer', to, amt.toString(), BigInt(nonce)));
  rememberPaid(payee);
  $('l2-amt').value = '';
  const who = payee ? payee.name : to.slice(0, 8) + '...';
  msg(`Sending ${fmt(amt)} L2 VEY to ${who}...`);
  for (let i = 0; i < 20; i++) {
    await sleep(1500);
    if ((await account()).nonce > nonce) return msg(`Sent ${fmt(amt)} L2 VEY to ${who}.`);
  }
  msg('The payment is still waiting in the lane. Check your balance in a minute before you send again.', true);
}

// Credit a lock that L1 already holds.
async function addToLane(W, lock, amt) {
  ACC = await account();
  await H.post('/api/l2/tx', W.sign_l2_tx(INFO.rollup, 'deposit', lock, amt.toString(), BigInt(ACC.next_nonce)));
  msg('Adding to L2...');
  const row = await waitLock(lock, r => r.credited);
  if (row && row.credited) return msg(`Done. ${fmt(amt)} VEY is on L2.`);
  msg('Still waiting for the lane. The amount stays listed under "Your locked VEY".', true);
}

async function lockPublic(W) {
  const amt = units($('l2-amt').value);
  if (amt === null || amt === 0n) throw new Error('Enter an amount above 0.');
  // room for this fee and for the one that brings the coins back
  await needPublic(Number(amt) + 2 * feeBase(), 'Only VEY from your public balance can go to L2, and locking costs a small network fee.');
  const built = JSON.parse(W.build_l2_deposit(INFO.rollup, amt.toString(), String(feeBase()), await publicNonce()));
  msg('Locking on L1. Waiting for a block...');
  await onL1(built.tx, 'The lock is still waiting for a block. It appears under "Your locked VEY" once a block stores it.');
  $('l2-amt').value = '';
  await addToLane(W, built.lock, amt);
}

async function refund(W, lock, amount) {
  const tx = W.build_l2_deposit_refund(lock, String(feeBase()), await publicNonce());
  msg('Returning. Waiting for a block...');
  await onL1(tx, 'The return is still waiting for a block. Check your locked VEY in a minute.');
  msg(`Done. ${fmt(amount)} VEY is back in your public balance.`);
}

// One button: whatever step the lock is in, carry it to the public balance.
async function moveBack(W, lock) {
  const held = await locks();
  let row = held.locks.find(x => x.lock === lock);
  if (!row) return msg('This amount is already back.');
  await needPublic(feeBase(), 'Returning locked VEY costs a small network fee from your public balance.');
  if (!row.credited || (!held.lane && row.claim_batch === null)) return refund(W, lock, row.amount);
  if (row.claim_batch === null && !row.withdraw_waiting) {
    ACC = await account();
    if (BigInt(ACC.balance) - BigInt(ACC.pending_out) < BigInt(row.amount)) throw new Error(`Moving ${fmt(row.amount)} VEY back needs that much in your L2 balance. You have ${fmt(ACC.balance)}.`);
    await H.post('/api/l2/tx', W.sign_l2_tx(INFO.rollup, 'withdraw', '', String(row.amount), BigInt(ACC.next_nonce)));
  }
  msg('Step 1 of 2: leaving L2...');
  row = await waitLock(lock, r => r.claim_batch !== null);
  if (row === null) return msg('This amount is already back.');
  if (!row || row.claim_batch === null) throw new Error('The withdrawal is not on L1 yet. Press "Move back to public" again in a minute.');
  const batch = await H.api('/api/l2/batch/' + row.claim_batch);
  msg('Step 2 of 2: paying your public balance...');
  await onL1(W.build_l2_exit_claim(lock, batch.blob_hex, String(feeBase()), await publicNonce()), 'The claim is still waiting for a block. Check your locked VEY in a minute.');
  msg(`Done. ${fmt(row.amount)} VEY is back in your public balance.`);
}

async function testCoins() {
  const before = BigInt((await account()).balance);
  const r = await H.post('/api/l2/faucet', {account: me()});
  msg(`${fmt(r.amount)} L2 test coins are on the way...`);
  for (let i = 0; i < 20; i++) {
    await sleep(1500);
    if (BigInt((await account()).balance) > before) return msg(`${fmt(r.amount)} L2 test coins arrived.`);
  }
}

export function initL2(hooks) {
  H = hooks;
  $('l2-send').onclick = () => once(send);
  $('l2-lock').onclick = () => once(lockPublic);
  $('l2-drip').onclick = () => once(testCoins);
}
export function l2Enter() { drawn = ''; refresh(); }
export function l2AfterSync() { const p = $('t-l2'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(); }
