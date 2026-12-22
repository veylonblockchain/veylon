// Launchpad tab (testnet): launch a token with its pool (and an optional pool-share lock) in ONE transaction
// (TokenLaunch, QIP-0031 D4/D5), or in two guided steps (TokenCreate, then PoolCreate).
// L2 tokens are design: shown, not selectable.
const $ = id => document.getElementById(id);
let H = null;
let DEX = null, ACC = null, TOK = [], ST = null;
let busy = false;
let PICK = null;      // token id chosen for the listing step

const esc = s => H.esc(String(s == null ? '' : s));
const me = () => H.getWallet().account_id();
const fmtU = (v, d, mf = 6) => { v = BigInt(v); const b = 10n ** BigInt(d); const w = v / b, f = (v % b).toString().padStart(d, '0').slice(0, mf).replace(/0+$/, ''); return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
const vey = v => fmtU(v, 9, 5) + ' VEY';
function parseU(text, d) {
  const s = String(text || '').trim();
  if (!/^\d*(\.\d*)?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  if (f.length > d) return null;
  return BigInt(w || '0') * (10n ** BigInt(d)) + BigInt((f + '0'.repeat(d)).slice(0, d) || '0');
}
const note = (id, m, bad) => { const e = $(id); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden'); };
const dexTok = id => (DEX ? DEX.tokens.find(t => t.token === id) : null) || null;

async function refresh() {
  if (!H || !H.getWallet()) return;
  try {
    DEX = await H.api('/api/dex');
    ACC = await H.api('/api/account/' + me());
    TOK = await H.api('/api/tokens/' + me());
    try { ST = await H.api('/api/status'); } catch (_) {}
  } catch (e) { DEX = null; }
  render();
}

function render() {
  const live = !!(DEX && DEX.enabled);
  $('ln-off').classList.toggle('hidden', live);
  $('ln-body').classList.toggle('hidden', !live);
  $('ln-pill').textContent = live ? 'testnet' : 'not active here';
  if (!live) return;
  const one = !!DEX.launch_enabled;
  $('ln-one').classList.toggle('hidden', !one);
  if (one) { $('l1-go').disabled = busy; onePreview(); }
  const fee = H.tokenFee(), mf = H.minFee();
  $('ln-cost').textContent = `Token creation fee ${vey(fee)}: ${vey(Math.floor(fee / 2))} to the Genesis Treasury and ${vey(fee - Math.floor(fee / 2))} to the miner, nothing burned. Plus the network fee ${vey(mf)}. Opening the pool puts your own VEY and tokens in the pool; you can take them out again.`;
  // tokens of mine that have no pool yet
  const mine = TOK.map(r => ({id: r[0], sym: r[1], bal: BigInt(r[2])})).filter(t => t.bal > 0n);
  const open = mine.filter(t => { const d = dexTok(t.id); return d && !d.pool; });
  const sel = $('ln-pick');
  const keep = PICK && open.find(t => t.id === PICK) ? PICK : (open[0] && open[0].id);
  PICK = keep || null;
  sel.innerHTML = open.length ? open.map(t => `<option value="${esc(t.id)}">${esc(t.sym)} \u00b7 you hold ${esc(fmtU(t.bal, (dexTok(t.id) || {}).decimals || 0))}</option>`).join('') : '<option value="">(create a token first)</option>';
  if (PICK) sel.value = PICK;
  $('ln-list-go').disabled = !PICK || busy;
  const done = mine.filter(t => { const d = dexTok(t.id); return d && d.pool; });
  $('ln-done').innerHTML = done.length ? done.map(t => { const d = dexTok(t.id); return `<li><b>${esc(t.sym)}</b>: pool of ${esc(vey(d.pool.reserve_vey))} + ${esc(fmtU(d.pool.reserve_tok, d.decimals))} ${esc(t.sym)}, price ${esc(String(d.pool.price_vey_per_token.toPrecision(4)))} VEY</li>`; }).join('') : '<li class="mut">Nothing launched from this wallet yet.</li>';
  const pools = DEX.tokens.filter(t => t.pool);
  const ts = pools.reduce((a, t) => a + BigInt(t.pool.treasury_shares || 0), 0n);
  $('ln-eco').innerHTML = [
    ['VEY locked in pools', vey(DEX.vey_in_pools || 0), 'testnet, measured now'],
    ['Pools open / tokens listed', `${DEX.pools} / ${DEX.listed_tokens}`, 'testnet, measured now'],
    ['Pool shares held by the Genesis Treasury', ts.toString(), 'testnet (1/6 of every swap fee)'],
    ['Burned L1 VEY', ST ? vey(ST.total_burned) : '-', 'unchanged by tokens, pools and swaps'],
  ].map(r => `<tr><td>${esc(r[0])}</td><td><b>${esc(r[1])}</b></td><td class="small mut">${esc(r[2])}</td></tr>`).join('');
  preview();
}

function preview() {
  const d = dexTok(PICK); const el = $('ln-prev');
  if (!d) { el.textContent = ''; return; }
  const v = parseU($('ln-vey').value, 9), t = parseU($('ln-tok').value, d.decimals);
  if (v === null || t === null || v <= 0n || t <= 0n) { el.textContent = 'Enter how many VEY and how many tokens to put in. The ratio is the starting price.'; return; }
  const price = Number(v) / 1e9 / (Number(t) / 10 ** d.decimals);
  el.textContent = `Starting price: 1 ${d.symbol} = ${price.toPrecision(4)} VEY. Pool shares you get: about ${BigInt(Math.floor(Math.sqrt(Number(v) * Number(t)))).toString()} (1000 are locked for ever). The pool takes at least ${vey(DEX.min_pool_vey)}.`;
}

const blocksFor = days => {
  const ms = (ST && ST.block_time_ms) || 5000;
  return Math.round(days * 86400000 / ms);
};
function oneInputs() {
  const dec = parseInt($('l1-dec').value, 10);
  return {
    sym: $('l1-sym').value.toUpperCase().replace(/[^A-Z0-9]/g, ''), name: $('l1-name').value.trim(), dec,
    sup: $('l1-sup').value.trim(), v: parseU($('l1-vey').value, 9),
    t: (dec >= 0 && dec <= 18) ? parseU($('l1-tok').value, dec) : null,
    days: parseFloat($('l1-lock').value || '0'),
  };
}
function onePreview() {
  const el = $('l1-prev'); if (!DEX || !DEX.launch_enabled) return;
  const x = oneInputs();
  const fee = Number(DEX.launch_fee || 0);
  if (x.v === null || x.t === null || x.v <= 0n || x.t <= 0n) { el.textContent = `Launch fee ${vey(fee)} (half to the Genesis Treasury, half to the miner). Enter how many VEY and tokens go in the pool; the ratio is the starting price.`; return; }
  const price = Number(x.v) / 1e9 / (Number(x.t) / 10 ** x.dec);
  const shares = BigInt(Math.floor(Math.sqrt(Number(x.v) * Number(x.t))));
  const lock = x.days > 0 ? ` Your shares stay locked about ${x.days} day(s) (${blocksFor(x.days).toLocaleString('en-US')} blocks).` : ' No lock: you can take the liquidity out at any time.';
  el.textContent = `Starting price: 1 ${x.sym || 'token'} = ${price.toPrecision(4)} VEY. Pool shares: about ${shares.toString()} (1000 are locked for ever). You pay ${vey(x.v)} into the pool plus ${vey(fee)} fee.${lock}`;
}
async function launchOne() {
  if (busy) return;
  note('ln-err', ''); note('ln-ok', '');
  const x = oneInputs(), fee = BigInt(DEX.launch_fee || 0);
  if (x.sym.length < 1 || x.sym.length > 12) return note('ln-err', 'Symbol: 1-12 letters or digits.', true);
  if (!x.name) return note('ln-err', 'Enter a name.', true);
  if (!(x.dec >= 0 && x.dec <= 18)) return note('ln-err', 'Decimals: 0-18.', true);
  if (!/^[0-9]+$/.test(x.sup) || BigInt(x.sup) <= 0n) return note('ln-err', 'Supply: a whole number above 0.', true);
  const supBase = BigInt(x.sup) * 10n ** BigInt(x.dec);
  if (supBase > 18446744073709551615n) return note('ln-err', 'Supply x 10^decimals is too large.', true);
  if (x.v === null || x.t === null || x.v <= 0n || x.t <= 0n) return note('ln-err', 'Enter both pool amounts.', true);
  if (x.t > supBase) return note('ln-err', 'The pool cannot take more tokens than the total supply.', true);
  if (x.v < BigInt(DEX.min_pool_vey)) return note('ln-err', `Put at least ${vey(DEX.min_pool_vey)} on the VEY side.`, true);
  if (!(x.days >= 0) || blocksFor(x.days) > Number(DEX.lock_max_ahead || 0)) return note('ln-err', 'The lock is too long for this chain.', true);
  if (x.v + fee > BigInt((ACC && ACC.available) || 0)) return note('ln-err', `Not enough public VEY: the pool and the fee need ${vey(x.v + fee)}. Use Get coins, then the public balance.`, true);
  busy = true; $('l1-go').disabled = true;
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + me());
    const st = await H.api('/api/status');
    const until = x.days > 0 ? Number(st.height) + 2 + blocksFor(x.days) : 0;
    const tx = H.getWallet().build_token_launch(x.sym, x.name, x.dec, supBase.toString(), x.v.toString(), x.t.toString(), String(until), String(Number(fee) / 1e9), BigInt(acc.nonce || 0));
    const r = await H.post('/api/submit', tx);
    note('ln-ok', `Launch submitted: ${String(r.tx_hash).slice(0, 16)}\u2026 Waiting for the next block.`);
    for (let i = 0; i < 120; i++) {
      await new Promise(z => setTimeout(z, 3000));
      try {
        const s = await H.api('/api/tx/' + r.tx_hash);
        if (s.status === 'committed') { note('ln-ok', `${x.sym} is launched and listed on the DEX (block ${s.height})${until ? `; your pool shares are locked until block ${until.toLocaleString('en-US')}` : ''}.`); break; }
        if (s.status === 'rejected' || s.status === 'invalid') { note('ln-err', 'The launch was not accepted, nothing was charged: ' + (s.error || s.status), true); break; }
      } catch (_) {}
    }
  } catch (e) { try { H.getWallet().clear_pending(); } catch (_) {} note('ln-err', 'Launch failed: ' + (e.message || e), true); }
  busy = false; await refresh();
}

async function pollToken(sym) {
  for (let i = 0; i < 80; i++) {
    await new Promise(z => setTimeout(z, 3000));
    try { await refresh(); if (TOK.some(r => r[1] === sym && BigInt(r[2]) > 0n)) { note('ln-ok', `Token ${sym} is created. Step 3: list it on the DEX.`); return; } } catch (_) {}
  }
}

function create() {
  if (busy) return;
  const sym = $('ln-sym').value.toUpperCase().replace(/[^A-Z0-9]/g, ''), name = $('ln-name').value.trim();
  const dec = parseInt($('ln-dec').value, 10), sup = $('ln-sup').value.trim();
  note('ln-err', ''); note('ln-ok', '');
  if ($('ln-where').value !== 'l1') return note('ln-err', 'Only L1 tokens can be created today.', true);
  if (sym.length < 2 || sym.length > 12) return note('ln-err', 'Symbol: 2-12 letters or digits.', true);
  if (!name) return note('ln-err', 'Enter a name.', true);
  if (!(dec >= 0 && dec <= 18)) return note('ln-err', 'Decimals: 0-18.', true);
  if (!/^[0-9]+$/.test(sup) || BigInt(sup) <= 0n) return note('ln-err', 'Supply: a whole number above 0.', true);
  const base = BigInt(sup) * 10n ** BigInt(dec);
  if (base > 18446744073709551615n) return note('ln-err', 'Supply x 10^decimals is too large.', true);
  const cfee = H.tokenFee(), mf = H.minFee();
  const b = JSON.parse(H.getWallet().balance());
  if (b.spendable_base < cfee + mf) return note('ln-err', `Creating a token costs ${vey(cfee)} plus the network fee, paid from your private balance (Get coins tab). Spendable now: ${b.spendable}.`, true);
  busy = true; $('ln-create-go').disabled = true;
  H.submitBuilt(() => H.getWallet().build_token_create(sym, name, dec, base.toString(), String((cfee + mf) / 1e9)), 'ln-ok', 'ln-err', 'Token ' + sym)
    .then(() => { if ($('ln-err').classList.contains('hidden')) return pollToken(sym); }).finally(() => { busy = false; $('ln-create-go').disabled = false; render(); });
}

async function listIt() {
  if (busy || !PICK) return;
  const d = dexTok(PICK); const W = H.getWallet();
  note('ln-err', ''); note('ln-ok', '');
  const v = parseU($('ln-vey').value, 9), t = parseU($('ln-tok').value, d.decimals);
  if (v === null || t === null || v <= 0n || t <= 0n) return note('ln-err', 'Enter both amounts.', true);
  if (v < BigInt(DEX.min_pool_vey)) return note('ln-err', `Put at least ${vey(DEX.min_pool_vey)} on the VEY side.`, true);
  const mf = BigInt(H.minFee());
  if (v + mf > BigInt((ACC && ACC.available) || 0)) return note('ln-err', 'Not enough public VEY for the pool and the network fee. Use Get coins, then the public balance.', true);
  const row = TOK.find(r => r[0] === PICK);
  if (!row || t > BigInt(row[2])) return note('ln-err', `Not enough ${d.symbol} in this public account.`, true);
  busy = true; $('ln-list-go').disabled = true;
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + me());
    const tx = W.build_pool_create(PICK, v.toString(), t.toString(), String(Number(mf) / 1e9), BigInt(acc.nonce || 0));
    const r = await H.post('/api/submit', tx);
    note('ln-ok', `Pool submitted: ${String(r.tx_hash).slice(0, 16)}\u2026 Waiting for the next block.`);
    for (let i = 0; i < 120; i++) {
      await new Promise(z => setTimeout(z, 3000));
      try {
        const s = await H.api('/api/tx/' + r.tx_hash);
        if (s.status === 'committed') { note('ln-ok', `${d.symbol} is listed on the DEX (block ${s.height}). Anyone can swap it now.`); break; }
        if (s.status === 'rejected' || s.status === 'invalid') { note('ln-err', 'The pool was not accepted: ' + (s.error || s.status), true); break; }
      } catch (_) {}
    }
  } catch (e) { try { W.clear_pending(); } catch (_) {} note('ln-err', 'Listing failed: ' + (e.message || e), true); }
  busy = false; await refresh();
}

export function initLaunch(hooks) {
  H = hooks;
  $('ln-create-go').onclick = create;
  $('ln-list-go').onclick = listIt;
  $('l1-go').onclick = launchOne;
  ['l1-sym','l1-name','l1-sup','l1-dec','l1-vey','l1-tok','l1-lock'].forEach(i => { $(i).oninput = onePreview; });
  $('ln-pick').onchange = () => { PICK = $('ln-pick').value || null; preview(); };
  $('ln-vey').oninput = preview; $('ln-tok').oninput = preview;
  $('ln-offline').onclick = () => { H.openTab('purse'); const t = $('pu-op-members'); const a = me(); if (t && !t.value.includes(a)) t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + a; };
  $('ln-dex').onclick = () => H.openTab('dex');
}
export function launchEnter() { refresh(); }
export function launchAfterSync() { const p = $('t-launch'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(); }
