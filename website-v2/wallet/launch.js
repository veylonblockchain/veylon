// Launchpad (inside the Tokens tab): launch a token with its pool (and an optional pool-share lock) in ONE transaction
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
  const main = !H.chainId || H.chainId() === 'veylon-mainnet';
  const net = main ? 'measured now' : 'testnet, measured now';
  $('ln-pill').textContent = main ? '' : 'testnet'; $('ln-pill').classList.toggle('hidden', main);
  if (!live) return;
  const one = !!DEX.launch_enabled;
  $('f-poolrow').classList.toggle('hidden', !one);
  if (!one) $('f-pool').checked = false;
  poolMode();
  // tokens of mine that have no pool yet
  const mine = TOK.map(r => ({id: r[0], sym: r[1], bal: BigInt(r[2])})).filter(t => t.bal > 0n);
  const open = mine.filter(t => { const d = dexTok(t.id); return d && !d.pool; });
  const sel = $('ln-pick');
  const keep = PICK && open.find(t => t.id === PICK) ? PICK : (open[0] && open[0].id);
  PICK = keep || null;
  sel.innerHTML = open.length ? open.map(t => `<option value="${esc(t.id)}">${esc(t.sym)} \u00b7 you hold ${esc(fmtU(t.bal, (dexTok(t.id) || {}).decimals || 0))}</option>`).join('') : '<option value="">(no token without a pool yet)</option>';
  if (PICK) sel.value = PICK;
  $('ln-list-go').disabled = !PICK || busy;
  const done = mine.filter(t => { const d = dexTok(t.id); return d && d.pool; });
  $('ln-done').innerHTML = done.length ? done.map(t => { const d = dexTok(t.id); return `<li><b>${esc(t.sym)}</b>: pool of ${esc(vey(d.pool.reserve_vey))} + ${esc(fmtU(d.pool.reserve_tok, d.decimals))} ${esc(t.sym)}, price ${esc(String(d.pool.price_vey_per_token.toPrecision(4)))} VEY</li>`; }).join('') : '<li class="mut">Nothing launched from this wallet yet.</li>';
  const pools = DEX.tokens.filter(t => t.pool);
  const ts = pools.reduce((a, t) => a + BigInt(t.pool.treasury_shares || 0), 0n);
  $('ln-eco').innerHTML = [
    ['VEY locked in pools', vey(DEX.vey_in_pools || 0), net],
    ['Pools open / tokens listed', `${DEX.pools} / ${DEX.listed_tokens}`, net],
    ['Pool shares held by the Genesis Treasury', ts.toString(), '1/6 of every swap fee'],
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
  const dec = parseInt($('f-dec').value, 10);
  return {
    sym: $('f-sym').value.toUpperCase().replace(/[^A-Z0-9]/g, ''), name: $('f-name').value.trim(), dec,
    sup: $('f-sup').value.trim(), v: parseU($('l1-vey').value, 9),
    t: (dec >= 0 && dec <= 18) ? parseU($('l1-tok').value, dec) : null,
    days: parseFloat($('l1-lock').value || '0'),
  };
}
// one place to create a token: the box decides between a plain token and a token with its pool
function poolMode() {
  const on = !!(DEX && DEX.launch_enabled && $('f-pool').checked);
  $('f-poolbox').classList.toggle('hidden', !on);
  const b = $('f-before'); if (b) b.classList.toggle('hidden', on);
  $('f-go').textContent = on ? 'Create token and open pool' : 'Create token';
  if (on) onePreview();
}
// The wallet signs only a launch fee it knows: 0.2 VEY (mainnet) or 2 VEY (old public testnet). A node cannot make it sign more.
function launchFee() {
  let f; try { f = BigInt(DEX.launch_fee || 0); } catch (e) { return null; }
  return (f === 200000000n || f === 2000000000n) ? f : null;
}
function onePreview() {
  const el = $('l1-prev'); if (!DEX || !DEX.launch_enabled) return;
  const x = oneInputs();
  const fee = Number(launchFee() || 0);
  if (x.v === null || x.t === null || x.v <= 0n || x.t <= 0n) { el.textContent = `Launch fee ${vey(fee)} (half to the Genesis Treasury, half to the miner). Enter how many VEY and tokens go in the pool; the ratio is the starting price.`; return; }
  const price = Number(x.v) / 1e9 / (Number(x.t) / 10 ** x.dec);
  const shares = BigInt(Math.floor(Math.sqrt(Number(x.v) * Number(x.t))));
  const lock = x.days > 0 ? ` Your shares stay locked about ${x.days} day(s) (${blocksFor(x.days).toLocaleString('en-US')} blocks).` : ' No lock: you can take the liquidity out at any time.';
  el.textContent = `Starting price: 1 ${x.sym || 'token'} = ${price.toPrecision(4)} VEY. Pool shares: about ${shares.toString()} (1000 are locked for ever). You pay ${vey(x.v)} into the pool plus ${vey(fee)} fee.${lock}`;
}
async function launchOne() {
  if (busy) return;
  note('f-err', ''); note('f-ok', '');
  const x = oneInputs(), fee = launchFee();
  if (fee === null) return note('f-err', 'This node reports a launch fee that is not a known network fee, so nothing was signed. Update the app or connect to another node.', true);
  if (x.sym.length < 2 || x.sym.length > 12) return note('f-err', 'Symbol: 2-12 letters or digits.', true);
  if (!x.name) return note('f-err', 'Enter a name.', true);
  if (!(x.dec >= 0 && x.dec <= 18)) return note('f-err', 'Decimals: 0-18.', true);
  if (!/^[0-9]+$/.test(x.sup) || BigInt(x.sup) <= 0n) return note('f-err', 'Supply: a whole number above 0.', true);
  const supBase = BigInt(x.sup) * 10n ** BigInt(x.dec);
  if (supBase > 18446744073709551615n) return note('f-err', 'Supply x 10^decimals is too large.', true);
  if (x.v === null || x.t === null || x.v <= 0n || x.t <= 0n) return note('f-err', 'Enter both pool amounts.', true);
  if (x.t > supBase) return note('f-err', 'The pool cannot take more tokens than the total supply.', true);
  if (x.v < BigInt(DEX.min_pool_vey)) return note('f-err', `Put at least ${vey(DEX.min_pool_vey)} on the VEY side.`, true);
  if (!(x.days >= 0) || blocksFor(x.days) > Number(DEX.lock_max_ahead || 0)) return note('f-err', 'The lock is too long for this chain.', true);
  if (x.v + fee > BigInt((ACC && ACC.available) || 0)) return note('f-err', `Not enough public VEY: the pool and the fee need ${vey(x.v + fee)}. Use Get coins, then the public balance.`, true);
  busy = true; $('f-go').disabled = true;
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + me());
    const st = await H.api('/api/status');
    const until = x.days > 0 ? Number(st.height) + 2 + blocksFor(x.days) : 0;
    const tx = H.getWallet().build_token_launch(x.sym, x.name, x.dec, supBase.toString(), x.v.toString(), x.t.toString(), String(until), String(Number(fee) / 1e9), BigInt(acc.nonce || 0));
    const r = await H.post('/api/submit', tx);
    note('f-ok', `Launch submitted: ${String(r.tx_hash).slice(0, 16)}\u2026 Waiting for the next block.`);
    for (let i = 0; i < 120; i++) {
      await new Promise(z => setTimeout(z, 3000));
      try {
        const s = await H.api('/api/tx/' + r.tx_hash);
        if (s.status === 'committed') { note('f-ok', `${x.sym} is launched and listed on the DEX (block ${s.height})${until ? `; your pool shares are locked until block ${until.toLocaleString('en-US')}` : ''}.`); break; }
        if (s.status === 'rejected' || s.status === 'invalid') { note('f-err', 'The launch was not accepted, nothing was charged: ' + (s.error || s.status), true); break; }
      } catch (_) {}
    }
  } catch (e) { try { H.getWallet().clear_pending(); } catch (_) {} note('f-err', 'Launch failed: ' + (e.message || e), true); }
  busy = false; $('f-go').disabled = false; await refresh();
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
  $('ln-list-go').onclick = listIt;
  // the one Create button: with the box ticked it launches token and pool in one transaction
  $('f-go').addEventListener('click', e => { if (DEX && DEX.launch_enabled && $('f-pool').checked) { e.stopImmediatePropagation(); launchOne(); } }, true);
  $('f-pool').onchange = poolMode;
  ['f-sym','f-name','f-sup','f-dec','l1-vey','l1-tok','l1-lock'].forEach(i => { $(i).addEventListener('input', onePreview); });
  $('ln-pick').onchange = () => { PICK = $('ln-pick').value || null; preview(); };
  $('ln-vey').oninput = preview; $('ln-tok').oninput = preview;
  $('ln-offline').onclick = () => { H.openTab('purse'); const t = $('pu-op-members'); const a = me(); if (t && !t.value.includes(a)) t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + a; };
  $('ln-dex').onclick = () => H.openTab('dex');
}
export function launchEnter() { refresh(); }
export function launchAfterSync() { const p = $('t-launch'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(); }
