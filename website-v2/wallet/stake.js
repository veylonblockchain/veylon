// Stake VEY (test chain): lock VEY and receive a share of real trading fees.
// Rules live on the chain (veylon-types/src/vault.rs). Nothing here computes or promises a rate.
// Signs locally with the wallet's post-quantum account key.
const $ = id => document.getElementById(id);
let H = null;
let INFO = null;
let days = 0;
let busy = false;
let drawn = '';
let seen = '';
let asked = 0;

const fmt = v => { v = BigInt(v); const w = v / 1000000000n, f = (v % 1000000000n).toString().padStart(9, '0').slice(0, 4).replace(/0+$/, ''); return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
const plain = v => { v = BigInt(v); return `${v / 1000000000n}.${(v % 1000000000n).toString().padStart(9, '0')}`; };
function units(text) {
  const s = String(text || '').trim().replace(',', '.');
  if (!/^\d*(\.\d{0,9})?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  return BigInt(w || '0') * 1000000000n + BigInt((f + '000000000').slice(0, 9));
}
const msg = (m, bad) => {
  const e = $('sk-msg'); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden');
  if (m) e.scrollIntoView({block: 'nearest'});
};
const sleep = ms => new Promise(z => setTimeout(z, ms));
const me = () => H.getWallet().account_id();
const feeBase = () => BigInt(H.minFee ? H.minFee() : 10000);
const nonce = async () => BigInt((await H.api('/api/account/' + me())).nonce || 0);

// A length in blocks as days. A test chain runs its days fast, so say how long that really is.
function span(blocks) {
  blocks = Math.max(0, blocks);
  const d = Math.ceil(blocks / INFO.blocks_per_day);
  const text = d + (d === 1 ? ' day' : ' days');
  if (INFO.blocks_per_day >= 8640) return text;
  return `${text} (test speed: about ${Math.ceil(blocks * INFO.block_time_ms / 1000)} seconds)`;
}

const tierOf = d => INFO && INFO.tiers.find(t => t.days === d);
const tierName = d => (d ? d + ' days' : 'Flexible');

function terms() {
  document.querySelectorAll('#t-stake [data-days]').forEach(b => { b.className = 'btn' + (Number(b.dataset.days) === days ? '' : ' sec'); b.setAttribute('aria-pressed', String(Number(b.dataset.days) === days)); });
  const t = tierOf(days); if (!t) return;
  $('sk-terms').textContent = `Weight ${t.weight_bps / 10000}x. ` + (days ? `Leaving before ${days} days costs ${t.early_exit_bps / 100}%. ` : 'You can leave at any time without a cost. ') + `Payment arrives ${INFO.exit_days} days after you ask to leave.`;
}

function rowText(r) {
  const h = INFO.height;
  if (r.leaving) return `Leaving. Paid to you in ${span(r.release_height - h)}.`;
  const parts = [r.earning ? 'Earning now.' : `Starts to earn in ${span(r.active_from - h)}.`];
  if (r.days) parts.push(h + 1 < r.unlock_height ? `Free to leave in ${span(r.unlock_height - h)}.` : 'Lock finished: leaving is free.');
  return parts.join(' ');
}

function button(label, cls, onclick) {
  const b = document.createElement('button');
  b.type = 'button'; b.className = cls; b.textContent = label; b.onclick = onclick; b.disabled = busy;
  return b;
}

function showRows() {
  const box = $('sk-locks');
  const rows = INFO.positions || [];
  const now = JSON.stringify(rows.map(r => [r.id, r.amount, r.reward, rowText(r)])) + busy;
  if (now === drawn) return; // do not rebuild a button under the finger
  drawn = now;
  box.textContent = '';
  for (const r of rows) {
    const card = document.createElement('div'); card.className = 'card'; card.style.marginBottom = '8px';
    const title = document.createElement('b'); title.textContent = `${fmt(r.amount)} VEY \u00b7 ${tierName(r.days)}`;
    const text = document.createElement('p'); text.className = 'small mut'; text.style.margin = '4px 0'; text.textContent = rowText(r);
    const reward = document.createElement('p'); reward.className = 'small'; reward.style.margin = '0 0 8px'; reward.textContent = r.leaving ? `Reward paid together with it: ${fmt(r.reward)} VEY` : `Reward so far: ${fmt(r.reward)} VEY`;
    const bar = document.createElement('div'); bar.className = 'row'; bar.style.gap = '8px';
    if (!r.leaving && BigInt(r.reward) > 0n) bar.appendChild(button('Take reward', 'btn', () => once(W => claim(W, r))));
    if (!r.leaving) bar.appendChild(button('Stop staking', 'btn sec', () => once(W => leave(W, r))));
    card.append(title, text, reward, bar);
    box.appendChild(card);
  }
}

function show() {
  const rows = INFO.positions || [];
  const sum = f => rows.reduce((a, r) => a + f(r), 0n);
  $('sk-mine').textContent = fmt(sum(r => BigInt(r.amount))) + ' VEY';
  $('sk-reward').textContent = fmt(sum(r => (r.leaving ? 0n : BigInt(r.reward)))) + ' VEY';
  const weight = sum(r => (r.earning && tierOf(r.days) ? BigInt(r.amount) * BigInt(tierOf(r.days).weight_bps) / 10000n : 0n));
  $('sk-share').textContent = BigInt(INFO.weight) > 0n ? (Number(weight * 10000n / BigInt(INFO.weight)) / 100) + '%' : '0%';
  $('sk-total').textContent = fmt(INFO.locked) + ' VEY';
  $('sk-paid').textContent = fmt(INFO.paid) + ' VEY';
  $('sk-status').textContent = `Rewards are ${INFO.cut_bps / 100}% of the VEY in every pool trade. No trading means no reward.`;
  $('sk-note').textContent = `A new stake starts to earn after ${span(INFO.warmup_days * INFO.blocks_per_day)}. No rate is promised. Nothing is printed and nothing is burned. A fee for leaving early goes to the Genesis Treasury. Test chain only: these numbers are not final.`;
  terms();
  showRows();
}

async function refresh() {
  if (!H.getWallet()) return;
  const account = me();
  if (seen !== account) { seen = account; INFO = null; drawn = ''; $('sk-locks').textContent = ''; for (const id of ['sk-mine', 'sk-reward', 'sk-share', 'sk-total', 'sk-paid']) $(id).textContent = '-'; }
  let info;
  try { info = await H.api('/api/vault/' + account); }
  catch (_) { $('sk-status').textContent = 'Cannot reach the node. What you staked stays on the chain. Try again in a moment.'; return; }
  if (!H.getWallet() || me() !== account) return;
  INFO = info;
  $('sk-off').classList.toggle('hidden', info.enabled);
  $('sk-body').classList.toggle('hidden', !info.enabled);
  if (!info.enabled) { $('sk-status').textContent = 'Staking is not switched on on this network.'; return; }
  show();
}

// One button press at a time; every failure ends in plain words.
async function once(job) {
  if (busy || !H.getWallet() || !INFO) return;
  busy = true; $('sk-go').disabled = true; msg('');
  try { await job(H.getWallet()); }
  catch (e) { msg(e.message || String(e), true); }
  busy = false; $('sk-go').disabled = false; drawn = '';
  await refresh();
}

async function send(tx, doing) {
  const sent = await H.post('/api/submit', tx);
  const hash = sent.tx_hash || sent.hash;
  msg(doing + ' Waiting for a block...');
  for (let i = 0; i < 90 && hash; i++) {
    await sleep(2000);
    let done = false;
    try { done = (await H.api('/api/tx/' + hash)).status === 'committed'; } catch (_) {}
    if (!done) continue;
    try { await H.sync(); if (H.spending) H.spending(); } catch (_) {}
    return;
  }
  throw new Error('Still waiting for a block. Check your stake in a minute before you try again.');
}

async function funds(need, why) { if (H.publicFunds) await H.publicFunds(Number(need), why, t => msg(t)); }

async function stake(W) {
  const amt = units($('sk-amt').value);
  if (amt === null || amt === 0n) throw new Error('Enter an amount above 0.');
  if (amt < BigInt(INFO.min_lock)) throw new Error(`The smallest amount is ${fmt(INFO.min_lock)} VEY.`);
  // room for this fee and for the two that bring the coins and the reward back
  await funds(amt + 3n * feeBase(), 'Staking uses your public balance and a small network fee.');
  msg('Signing...'); await sleep(30);
  await send(W.build_vault_lock(amt.toString(), days, plain(feeBase()), await nonce()), 'Staking.');
  $('sk-amt').value = '';
  msg(`Done. ${fmt(amt)} VEY is staked. It starts to earn in ${span(INFO.warmup_days * INFO.blocks_per_day)}.`);
}

async function claim(W, r) {
  await funds(feeBase(), 'Taking a reward costs a small network fee from your public balance.');
  msg('Signing...'); await sleep(30);
  await send(W.build_vault_claim(r.id, plain(feeBase()), await nonce()), 'Taking the reward.');
  msg('Done. The reward is in your public balance.');
}

async function leave(W, r) {
  const cost = BigInt(r.early_exit_cost), back = BigInt(r.amount) - cost;
  const lines = [`Stop staking ${fmt(r.amount)} VEY?`, '', 'It stops earning now.', `You are paid after ${span(INFO.exit_days * INFO.blocks_per_day)}.`];
  lines.push(cost > 0n ? `You are leaving early: ${fmt(cost)} VEY goes to the Genesis Treasury. You get back ${fmt(back)} VEY and the reward.` : `You get back ${fmt(back)} VEY and the reward.`);
  if (!confirm(lines.join('\n'))) return;
  await funds(feeBase(), 'Stopping costs a small network fee from your public balance.');
  msg('Signing...'); await sleep(30);
  await send(W.build_vault_exit(r.id, plain(feeBase()), await nonce()), 'Stopping.');
  msg(`Done. ${fmt(back)} VEY comes back in ${span(INFO.exit_days * INFO.blocks_per_day)}.`);
}

// The tab shows only where the node says staking runs.
async function offer() {
  const tab = document.querySelector('.tabs button[data-t="stake"]');
  if (!tab || !tab.classList.contains('hidden') || Date.now() - asked < 60000) return;
  asked = Date.now();
  try { if ((await H.api('/api/vault')).enabled) tab.classList.remove('hidden'); } catch (_) {}
}

export function initStake(hooks) {
  H = hooks;
  $('t-stake').innerHTML = `
   <div class="dx-head"><b>Stake VEY</b> <span class="pill prev">test chain</span></div>
   <p class="small mut" id="sk-status" style="margin:6px 0 12px">checking</p>
   <div class="card hidden" id="sk-off"><p class="small mut">Staking is a test feature. It is not part of mainnet.</p></div>
   <div id="sk-body">
    <div class="card dx-card">
     <div class="dx-details">
      <div><span>Your stake</span><b id="sk-mine">-</b></div>
      <div><span>Reward to take</span><b id="sk-reward">-</b></div>
      <div><span>Your share of new rewards</span><b id="sk-share">-</b></div>
      <div><span>All stakers together</span><b id="sk-total">-</b></div>
      <div><span>Paid to stakers so far</span><b id="sk-paid">-</b></div>
     </div>
     <label for="sk-amt" style="margin-top:12px">Amount (VEY)</label><input id="sk-amt" inputmode="decimal" placeholder="0.0" autocomplete="off">
     <div class="row" style="gap:8px;margin-top:10px" role="group" aria-label="How long">${[0, 30, 90, 180].map(d => `<button type="button" class="btn sec" data-days="${d}">${tierName(d)}</button>`).join('')}</div>
     <p class="small mut" id="sk-terms" style="margin:8px 0 10px"></p>
     <button type="button" class="btn block" id="sk-go">Stake</button>
     <p class="small mut" id="sk-note" style="margin:10px 0 0"></p>
    </div>
    <div id="sk-locks" style="margin-top:12px"></div>
   </div>
   <p class="notice hidden" id="sk-msg" role="status"></p>`;
  document.querySelectorAll('#t-stake [data-days]').forEach(b => b.onclick = () => { days = Number(b.dataset.days); terms(); });
  $('sk-go').onclick = () => once(stake);
  offer();
}
export function stakeEnter() { drawn = ''; refresh(); }
export function stakeAfterSync() {
  offer();
  const p = $('t-stake'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh();
}
