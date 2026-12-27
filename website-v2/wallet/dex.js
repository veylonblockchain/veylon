﻿﻿// Veylon DEX (Veylon Pools) tab: swap card, pool list, add/remove liquidity.
// Signs locally with the wallet's post-quantum account key (W.build_pool_* in veylon-wasm).
// All amounts are handled as BigInt base units; the maths mirrors veylon_types::dex::swap_out.
const $ = id => document.getElementById(id);
const U64 = 18446744073709551615n;
let H = null;           // hooks from app.js
let DEX = null;         // last /api/dex answer
let ACC = null;         // last /api/account answer
let TOK = [];           // last /api/tokens/<acc> answer
let POS = [];           // last /api/dex/positions/<acc> answer
let DIR = true;         // true: VEY -> token, false: token -> VEY
let VIEW = 'swap';
let FORM = null;        // {mode, token} while a liquidity form is open
let busy = false;

const esc = s => H.esc(String(s == null ? '' : s));
const base = () => H.getWallet().account_id();
const netOn = () => !!(DEX && DEX.enabled);

function fail(m) { const e = $('dx-err'); e.textContent = m || ''; e.classList.toggle('hidden', !m); if (m) { const o = $('dx-ok'); o.textContent = ''; o.classList.add('hidden'); } }
function ok(m) { const e = $('dx-ok'); e.textContent = m || ''; e.classList.toggle('hidden', !m); if (m) fail(''); }

function parseUnits(text, decimals) {
  const s = String(text || '').trim();
  if (!/^\d*(\.\d*)?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  if (f.length > decimals) return null;
  const n = BigInt(w || '0') * (10n ** BigInt(decimals)) + BigInt((f + '0'.repeat(decimals)).slice(0, decimals) || '0');
  return n;
}
function fmtUnits(v, decimals, maxFrac = 6) {
  v = BigInt(v);
  const b = 10n ** BigInt(decimals);
  const w = v / b, f = (v % b).toString().padStart(decimals, '0').slice(0, maxFrac).replace(/0+$/, '');
  return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : '');
}
const fmtVey = v => fmtUnits(v, 9, 4) + ' VEY';
const tokOf = t => (DEX ? DEX.tokens.find(x => x.token === t) : null) || null;
const poolOf = t => { const x = tokOf(t); return x && x.pool ? x.pool : null; };
const symOf = t => { const x = tokOf(t); return x ? x.symbol : '?'; };
const decOf = t => { const x = tokOf(t); return x ? x.decimals : 0; };
const poolsList = () => (DEX ? DEX.tokens.filter(x => x.pool) : []);
const tokBal = t => { const row = TOK.find(r => r[0] === t); return row ? BigInt(row[2]) : 0n; };
const availVey = () => (ACC ? BigInt(ACC.available || 0) : 0n);
const feeVey = () => BigInt(H.minFee());
const feeStr = () => String(H.minFee() / 1e9);

function swapOut(amountIn, rin, rout) {
  if (amountIn <= 0n || rin <= 0n || rout <= 0n) return 0n;
  const f = BigInt(DEX.fee_bps);
  const inFee = amountIn * (10000n - f);
  return (inFee * rout) / (rin * 10000n + inFee);
}
function quoteCur() {
  const sel = $('dx-token').value;
  const pool = poolOf(sel);
  if (!pool) return null;
  const t = tokOf(sel);
  const dec = t.decimals;
  const inDec = DIR ? 9 : dec;
  const outDec = DIR ? dec : 9;
  const amt = parseUnits($('dx-amt').value, inDec);
  if (amt === null || amt <= 0n) return null;
  const rin = BigInt(DIR ? pool.reserve_vey : pool.reserve_tok);
  const rout = BigInt(DIR ? pool.reserve_tok : pool.reserve_vey);
  const out = swapOut(amt, rin, rout);
  const slip = BigInt($('dx-slip').value);
  const minOut = out * (10000n - slip) / 10000n;
  const maxIn = rin * BigInt(DEX.max_trade_percent) / 100n;
  const ideal = amt * rout / rin;
  const impact = (!ideal || out >= ideal) ? 0 : Number((ideal - out) * 10000n / ideal);
  return { amt, out, minOut, inDec, outDec, rin, rout, maxIn, impact, pool, t, sel };
}

function renderStatus() {
  const pill = $('dx-status-pill'), st = $('dx-status');
  const tl = $('dx-testlink'); if (tl) tl.classList.toggle('hidden', !!(DEX && DEX.enabled) || document.body.dataset.dev === '1');
  if (!DEX) { pill.textContent = 'checking'; pill.className = 'pill'; st.textContent = ''; return; }
  if (DEX.enabled) {
    pill.textContent = document.body.dataset.dev === '1' ? 'testnet live' : 'live'; pill.className = 'pill live';
    st.textContent = `Block ${DEX.height}. Fee ${(DEX.fee_bps / 100).toFixed(2)}% per swap stays in the pool; 1/6 of it is minted as pool shares for the Genesis Treasury. One swap can use at most ${DEX.max_trade_percent}% of the pool's input side.`;
  } else if (DEX.active_from != null) {
    pill.textContent = 'opens at block ' + DEX.active_from; pill.className = 'pill prev';
    st.textContent = `The DEX is not switched on yet on this chain: it opens at block ${DEX.active_from} (now ${DEX.height}).`;
  } else {
    pill.textContent = DEX.chain_id === 'veylon-mainnet' ? 'testnet only' : 'not active here'; pill.className = 'pill prev';
    st.textContent = DEX.chain_id === 'veylon-mainnet'
      ? 'The DEX is not switched on for mainnet. It runs on testnet first; mainnet needs its own proof and the owner writes yes before it opens.'
      : 'The DEX is not switched on on this network.';
  }
}

function fillTokens() {
  const sel = $('dx-token'), old = sel.value;
  const all = DEX.tokens.slice().sort((a, b) => (b.pool ? 1 : 0) - (a.pool ? 1 : 0));
  const opts = all.map(x => `<option value="${esc(x.token)}" title="${esc(x.name)}">${esc(x.symbol)}${x.pool ? '' : ' (no pool yet)'}</option>`).join('');
  sel.innerHTML = opts || '<option value="">No tokens yet</option>';
  if (old && all.some(x => x.token === old)) sel.value = old;
}

const plain = (v, dec) => fmtUnits(v, dec, dec).replace(/,/g, '');
function placeChips(t, sel) {
  const selEl = $('dx-token'), inC = $('dx-in-chip'), outC = $('dx-out-chip');
  const tokenSide = DIR ? outC : inC, veySide = DIR ? inC : outC;
  veySide.textContent = 'VEY';
  tokenSide.textContent = '';
  tokenSide.appendChild(selEl);
  const vb = 'Balance: ' + fmtUnits(availVey(), 9, 4) + ' VEY';
  const tb = 'Balance: ' + (t ? fmtUnits(tokBal(sel), t.decimals) + ' ' + t.symbol : '-');
  $('dx-in-bal').textContent = DIR ? vb : tb;
  $('dx-out-bal').textContent = DIR ? tb : vb;
}
function maxInput() {
  const sel = $('dx-token').value, t = tokOf(sel);
  if (DIR) { const m = availVey() - feeVey(); return m > 0n ? plain(m, 9) : ''; }
  return t ? plain(tokBal(sel), t.decimals) : '';
}
function renderTrending() {
  const box = $('dx-trending'); if (!box) return;
  const list = poolsList().slice().sort((a, b) => ((b.pool.swaps || 0) - (a.pool.swaps || 0)) || (Number(BigInt(b.pool.reserve_vey) - BigInt(a.pool.reserve_vey))));
  if (!list.length) { box.innerHTML = '<p class="small mut">No pool yet.</p>'; return; }
  box.innerHTML = list.slice(0, 5).map(x => {
    const rv = BigInt(x.pool.reserve_vey), rt = BigInt(x.pool.reserve_tok);
    const price = rt > 0n ? fmtUnits(rv * 10n ** BigInt(x.decimals) / rt, 9, 6) : '-';
    return `<button type="button" class="mm-trow" data-pick="${esc(x.token)}"><span><b>${esc(x.symbol)}</b> <small>${esc(x.name)}</small></span><span>${price} VEY<br><small>${x.pool.swaps || 0} swaps</small></span></button>`;
  }).join('');
  box.querySelectorAll('[data-pick]').forEach(b => { b.onclick = () => { $('dx-token').value = b.dataset.pick; renderSwap(); }; });
}

function renderSwap() {
  const q = quoteCur();
  const sel = $('dx-token').value;
  const t = tokOf(sel), pool = poolOf(sel);
  $('dx-in-label').textContent = DIR ? 'You pay (VEY)' : 'You pay (' + (t ? t.symbol : 'token') + ')';
  $('dx-out-label').textContent = DIR ? 'You receive (' + (t ? t.symbol : 'token') + ')' : 'You receive (VEY)';
  $('dx-amt').placeholder = '0';
  placeChips(t, sel);
  const op = $('dx-open-pool');
  if (op) {
    const need = netOn() && t && !pool;
    op.classList.toggle('hidden', !need);
    if (need) op.textContent = `No ${t.symbol} / VEY pool yet. Open it and set the first price`;
  }
  if (!netOn() || !pool || !q) {
    $('dx-out').textContent = '-';
    $('dx-rate').textContent = '-'; $('dx-fee').textContent = '-'; $('dx-impact').textContent = '-'; $('dx-min').textContent = '-';
    $('dx-pool-info').textContent = pool ? `Pool: ${fmtVey(pool.reserve_vey)} + ${fmtUnits(pool.reserve_tok, t.decimals)} ${t.symbol}` : (t && netOn() ? 'There is nothing to trade against yet: the first deposit opens the pool and sets the price.' : '');
    $('dx-swap-go').disabled = true;
    $('dx-bal-line').textContent = 'Public balance: ' + fmtVey(availVey());
    return;
  }
  $('dx-out').textContent = fmtUnits(q.out, q.outDec, 8) + ' ' + (DIR ? t.symbol : 'VEY');
  const rate = DIR
    ? `1 VEY = ${fmtUnits(q.rout * 10n ** BigInt(q.inDec) / q.rin, q.outDec + 0, 8)} ${t.symbol}`
    : `1 ${t.symbol} = ${fmtUnits(q.rout * 10n ** BigInt(q.inDec) / q.rin, 9, 8)} VEY`;
  $('dx-rate').textContent = rate;
  $('dx-fee').textContent = fmtUnits(q.amt * BigInt(DEX.fee_bps) / 10000n, q.inDec, 8) + ' ' + (DIR ? 'VEY' : t.symbol);
  $('dx-impact').textContent = (q.impact / 100).toFixed(2) + '%';
  $('dx-min').textContent = fmtUnits(q.minOut, q.outDec, 8) + ' ' + (DIR ? t.symbol : 'VEY');
  $('dx-pool-info').textContent = `Pool: ${fmtVey(pool.reserve_vey)} + ${fmtUnits(pool.reserve_tok, t.decimals)} ${t.symbol} | swaps: ${pool.swaps || 0}`;
  const have = DIR ? availVey() : tokBal(sel);
  const need = DIR ? q.amt + feeVey() : feeVey();
  $('dx-bal-line').textContent = `Public balance: ${fmtVey(availVey())} and ${fmtUnits(tokBal(sel), t.decimals)} ${t.symbol}. ` +
    (DIR ? `This swap needs ${fmtVey(q.amt)} + ${feeStr()} VEY network fee in public balance.` : `This swap needs ${feeStr()} VEY network fee in public balance and ${fmtUnits(q.amt, t.decimals)} ${t.symbol} in tokens.`);
  let why = '';
  if (q.amt > q.maxIn) why = `Too big for one trade: at most ${fmtUnits(q.maxIn, q.inDec)} ${DIR ? 'VEY' : t.symbol} (${DEX.max_trade_percent}% of that side). Split it.`;
  else if (q.out <= 0n) why = 'Amount too small.';
  else if (availVey() < need) why = `Not enough public VEY balance for the amount and the ${feeStr()} VEY fee.`;
  else if (!DIR && tokBal(sel) < q.amt) why = `Not enough ${t.symbol} tokens in this account.`;
  else if (q.minOut <= 0n) why = 'Output is too small after slippage.';
  if (why) { $('dx-why').textContent = why; $('dx-why').classList.remove('hidden'); } else $('dx-why').classList.add('hidden');
  $('dx-swap-go').disabled = !!why || busy;
}

function renderPools() {
  const box = $('dx-pools-list');
  if (!DEX) { box.textContent = 'Loading...'; return; }
  const rows = DEX.tokens.slice().sort((a, b) => (b.pool ? 2 : 0) - (a.pool ? 2 : 0));
  if (!rows.length) { box.innerHTML = '<p class="small mut">No tokens on this chain yet. Create a token in the Tokens tab first, then open its pool here.</p>'; return; }
  box.innerHTML = rows.map(x => {
    const p = x.pool;
    if (!p) return `<div class="dx-pool"><div><b>${esc(x.symbol)}</b> <span class="small mut">${esc(x.name)}</span><div class="small mut">No pool yet</div></div><button type="button" class="btn sec" data-dx-form="create" data-token="${esc(x.token)}" ${netOn() ? '' : 'disabled'}>Create pool</button></div>`;
    return `<div class="dx-pool"><div><b>${esc(x.symbol)} / VEY</b> <span class="pill">${(p.price_vey_per_token || 0).toPrecision(6)} VEY</span>
      <div class="small mut">VEY in pool: ${fmtVey(p.reserve_vey)} | ${esc(x.symbol)} in pool: ${fmtUnits(p.reserve_tok, x.decimals)}</div>
      <div class="small mut">Pool value: ${fmtVey(p.tvl_vey)} | swaps: ${p.swaps || 0} | Treasury shares: ${p.treasury_shares || 0} of ${p.shares}</div></div>
      <div class="dx-pool-b"><button type="button" class="btn sec" data-dx-form="add" data-token="${esc(x.token)}" ${netOn() ? '' : 'disabled'}>Add liquidity</button></div></div>`;
  }).join('');
}

const lockBlocks = days => Math.round(days * 86400000 / (DEX.block_time_ms || 5000));
const lockDays = blocks => { const d = blocks * (DEX.block_time_ms || 5000) / 86400000; return d >= 1 ? d.toFixed(1) + ' days' : Math.max(1, Math.round(d * 24)) + ' hours'; };
function renderPositions() {
  const box = $('dx-pos-list');
  if (!netOn()) { box.innerHTML = '<p class="small mut">Liquidity positions open when the DEX is active on this chain.</p>'; return; }
  if (!POS.length) { box.innerHTML = '<p class="small mut">No liquidity positions in this account yet. Add liquidity to a pool to get pool shares; they earn the 0.25% of every swap that stays in the pool.</p>'; return; }
  box.innerHTML = POS.map(p => {
    const pool = poolOf(p.token); if (!pool) return '';
    const t = tokOf(p.token), dec = t.decimals;
    const lockedNow = Number(p.locked_until || 0) > Number(DEX.height || 0) ? BigInt(p.locked_shares || 0) : 0n;
    const free = BigInt(p.shares) > lockedNow ? BigInt(p.shares) - lockedNow : 0n;
    const lockLine = lockedNow > 0n ? `<div class="small mut">Locked: ${lockedNow} shares until block ${Number(p.locked_until).toLocaleString('en-US')} (about ${lockDays(Number(p.locked_until) - Number(DEX.height))} left). You can remove ${free} now.</div>` : '';
    const lockBtn = DEX.launch_enabled ? `<button type="button" class="btn sec" data-dx-form="lock" data-token="${esc(p.token)}" data-shares="${free}" ${free > 0n ? '' : 'disabled'}>Lock shares</button>` : '';
    return `<div class="dx-pool"><div><b>${esc(p.symbol || symOf(p.token))} / VEY</b>
      <div class="small mut">Your shares: ${p.shares} of ${p.of_total} (${(Number(p.shares) / Number(p.of_total) * 100).toFixed(4)}%)</div>${lockLine}
      <div class="small mut">Worth about ${fmtVey(p.vey_value)} + ${fmtUnits(p.token_value, dec)} ${esc(p.symbol || '?')}</div></div>
      <div class="dx-pool-b"><button type="button" class="btn sec" data-dx-form="remove" data-token="${esc(p.token)}" data-shares="${free}" ${free > 0n ? '' : 'disabled'}>Remove liquidity</button> ${lockBtn}</div></div>`;
  }).join('');
}

function openForm(mode, token, shares) {
  const t = tokOf(token); if (!t) return;
  FORM = { mode, token, shares };
  $('dx-form').classList.remove('hidden');
  if (mode === 'create') {
    $('dx-form-title').textContent = 'Open the ' + t.symbol + ' / VEY pool';
    $('dx-form-body').innerHTML = `
      <p class="small mut">The first deposit sets the price. Minimum ${fmtVey(DEX.min_pool_vey)} on the VEY side. 1000 shares are locked for ever; the rest go to you. Both deposits go from your public account balance: ${fmtUnits(tokBal(token), t.decimals)} ${esc(t.symbol)} now.</p>
      <label>VEY amount (at least ${fmtVey(DEX.min_pool_vey)})</label><input id="dx-f-vey" inputmode="decimal" placeholder="${fmtUnits(DEX.min_pool_vey, 9)}">
      <label>${esc(t.symbol)} amount</label><input id="dx-f-tok" inputmode="decimal" placeholder="0">
      <div class="small mut" id="dx-f-preview"></div>
      <button type="button" class="btn block" id="dx-f-go">Create pool</button>`;
  } else if (mode === 'add') {
    $('dx-form-title').textContent = 'Add liquidity to ' + t.symbol + ' / VEY';
    $('dx-form-body').innerHTML = `
      <p class="small mut">Deposit both sides in the pool's current ratio. It takes at most 2% more ${esc(t.symbol)} than the ratio needs. Both come from your public account balance: ${fmtVey(availVey())} and ${fmtUnits(tokBal(token), t.decimals)} ${esc(t.symbol)}.</p>
      <label>VEY amount</label><input id="dx-f-vey" inputmode="decimal" placeholder="0.0">
      <div class="small mut" id="dx-f-preview"></div>
      <button type="button" class="btn block" id="dx-f-go">Add liquidity</button>`;
  } else if (mode === 'lock') {
    const held = BigInt(FORM.shares || 0);
    $('dx-form-title').textContent = 'Lock ' + t.symbol + ' / VEY pool shares';
    $('dx-form-body').innerHTML = `
      <p class="small mut">You have ${held} pool shares that are not locked yet. Locked shares cannot be taken out until the end block: it shows buyers that you cannot pull the liquidity early. A lock can only grow (more shares, later end; your older locked shares then wait for the later end too); it cannot be undone. Max ${DEX.lock_max_ahead ? Number(DEX.lock_max_ahead).toLocaleString('en-US') : '?'} blocks ahead.</p>
      <label>Shares to lock (max ${held})</label><input id="dx-f-shares" inputmode="numeric" placeholder="share count">
      <label>Lock for how many days</label><input id="dx-f-days" inputmode="decimal" value="30">
      <div class="row" style="margin-top:8px"><button type="button" class="btn sec" id="dx-f-all">All my shares</button></div>
      <div class="small mut" id="dx-f-preview"></div>
      <button type="button" class="btn block" id="dx-f-go">Lock shares</button>`;
    $('dx-f-all').onclick = () => { $('dx-f-shares').value = String(held); formPreview(); };
    $('dx-f-shares').oninput = formPreview; $('dx-f-days').oninput = formPreview;
  } else {
    const held = BigInt(FORM.shares || 0);
    $('dx-form-title').textContent = 'Remove ' + t.symbol + ' / VEY liquidity';
    $('dx-form-body').innerHTML = `
      <p class="small mut">You hold ${held} pool shares. Give some back to receive VEY and ${esc(t.symbol)} in proportion; the minimums allow 2% slippage.</p>
      <label>Shares to remove (max ${held})</label><input id="dx-f-shares" inputmode="numeric" placeholder="share count">
      <div class="row" style="margin-top:8px"><button type="button" class="btn sec" id="dx-f-half">25%</button><button type="button" class="btn sec" id="dx-f-all">All</button></div>
      <div class="small mut" id="dx-f-preview"></div>
      <button type="button" class="btn block" id="dx-f-go">Remove liquidity</button>`;
    const set = n => { $('dx-f-shares').value = String(n); formPreview(); };
    $('dx-f-half').onclick = () => set(held / 4n);
    $('dx-f-all').onclick = () => set(held);
    $('dx-f-shares').oninput = formPreview;
  }
  if ($('dx-f-vey')) $('dx-f-vey').oninput = formPreview;
  if ($('dx-f-tok')) $('dx-f-tok').oninput = formPreview;
  $('dx-f-go').onclick = formGo;
  formPreview();
  $('dx-form').scrollIntoView({behavior: 'smooth', block: 'nearest'});
}

function formPreview() {
  const prev = $('dx-f-preview'); if (!FORM || !prev) return;
  const t = tokOf(FORM.token), p = poolOf(FORM.token);
  if (FORM.mode === 'lock') {
    const sh = parseUnits($('dx-f-shares').value, 0), d = parseFloat($('dx-f-days').value);
    if (sh === null || sh <= 0n || !(d > 0)) { prev.textContent = 'Enter the shares and the days.'; return; }
    prev.textContent = `Locks ${sh} shares for about ${d} day(s): until block ${(Number(DEX.height) + 2 + lockBlocks(d)).toLocaleString('en-US')}.`; return;
  }
  if (FORM.mode === 'create') {
    const v = parseUnits($('dx-f-vey').value, 9), tk = parseUnits($('dx-f-tok').value, t.decimals);
    if (v === null || tk === null || v <= 0n || tk <= 0n) { prev.textContent = 'Enter both amounts.'; return; }
    if (v < BigInt(DEX.min_pool_vey)) { prev.textContent = `Put at least ${fmtVey(DEX.min_pool_vey)} on the VEY side.`; return; }
    const shares = isqrt(v * tk);
    const my = shares > BigInt(DEX.min_liquidity) ? shares - BigInt(DEX.min_liquidity) : 0n;
    prev.textContent = `First price: 1 ${t.symbol} = ${fmtUnits(v * 10n ** BigInt(t.decimals) / tk, 9, 8)} VEY (1 VEY = ${fmtUnits(tk * 10n ** 9n / v, t.decimals, 8)} ${t.symbol}). You get ${my} pool shares (1000 locked for ever).`;
  } else if (FORM.mode === 'add') {
    const v = parseUnits($('dx-f-vey').value, 9);
    if (!p) return;
    if (v === null || v <= 0n) { prev.textContent = ''; return; }
    const need = (v * BigInt(p.reserve_tok) + BigInt(p.reserve_vey) - 1n) / BigInt(p.reserve_vey);
    const shares = v * BigInt(p.shares) / BigInt(p.reserve_vey);
    prev.textContent = `Takes ${fmtUnits(need, t.decimals)} ${t.symbol} and gives ${shares} pool shares.`;
  } else {
    const sh = parseUnits($('dx-f-shares').value, 0);
    if (!p || sh === null || sh <= 0n) { prev.textContent = ''; return; }
    prev.textContent = `You receive about ${fmtVey(sh * BigInt(p.reserve_vey) / BigInt(p.shares))} + ${fmtUnits(sh * BigInt(p.reserve_tok) / BigInt(p.shares), t.decimals)} ${t.symbol}.`;
  }
}
function isqrt(n) { if (n < 2n) return n; let x = n, y = (x + 1n) / 2n; while (y < x) { x = y; y = (x + n / x) / 2n; } return x; }

async function submitDex(build, label) {
  if (busy) return;
  const W = H.getWallet(); if (!W) return;
  busy = true; fail(''); ok(''); renderAll();
  try {
    await H.sync();
    const acc = await H.api('/api/account/' + base());     // fresh nonce after sync
    const nonce = Number(acc.nonce || 0);
    const tx = build(nonce, W);
    const r = await H.post('/api/submit', tx);
    ok(`${label} submitted: ${String(r.tx_hash).slice(0, 16)}... Waiting for the next block.`);
    (async () => {
      for (let i = 0; i < 120; i++) {
        await new Promise(z => setTimeout(z, 3000));
        try {
          const t = await H.api('/api/tx/' + r.tx_hash);
          if (t.status === 'committed') { ok(`${label} confirmed at block ${t.height}.`); await refresh(true); return; }
          if (t.status === 'rejected' || t.status === 'invalid') { fail(`${label} was not accepted: ${t.error || t.status}`); await refresh(true); return; }
        } catch (_) {}
      }
    })();
  } catch (e) {
    try { W.clear_pending(); } catch (_) {}
    fail(`${label} failed: ${e.message || e}`);
  } finally {
    busy = false; renderAll();
  }
}

// Another wallet may open the same pool a moment before us. Re-read the chain first: if the pool now
// exists we do NOT overwrite its price; we show the real price and switch to "Add liquidity".
async function createPoolChecked(tok, v, tk, label) {
  if (busy) return;
  const W = H.getWallet(); if (!W) return;
  fail(''); ok('');
  await refresh(true);
  const now = poolOf(tok);
  if (now) {
    const t = tokOf(tok);
    openForm('add', tok);
    return fail(`The ${t.symbol} / VEY pool was just opened by someone else. Its price is 1 ${t.symbol} = ${(now.price_vey_per_token || 0).toPrecision(6)} VEY. Add liquidity at that price instead.`);
  }
  submitDex(n => W.build_pool_create(tok, v, tk, feeStr(), BigInt(n)), label);
}

function formGo() {
  if (busy || !FORM || !netOn()) return;
  const t = tokOf(FORM.token), p = poolOf(FORM.token), W = H.getWallet();
  const f = (x) => x.toString();
  if (FORM.mode === 'lock') {
    const sh = parseUnits($('dx-f-shares').value, 0), d = parseFloat($('dx-f-days').value);
    if (sh === null || sh <= 0n) return fail('Enter the number of shares.');
    if (sh > BigInt(FORM.shares || 0)) return fail(`You hold ${FORM.shares} shares.`);
    if (!(d > 0) || lockBlocks(d) > Number(DEX.lock_max_ahead || 0)) return fail('Enter a lock time in days that this chain allows.');
    if (feeVey() > availVey()) return fail(`Not enough public VEY for the ${feeStr()} VEY network fee.`);
    const until = Number(DEX.height) + 2 + lockBlocks(d);
    return submitDex(n => W.build_pool_lock(FORM.token, f(sh), String(until), feeStr(), BigInt(n)), `${f(sh)} ${t.symbol}/VEY shares locked until block ${until}`);
  }
  if (FORM.mode === 'create') {
    const v = parseUnits($('dx-f-vey').value, 9), tk = parseUnits($('dx-f-tok').value, t.decimals);
    if (v === null || tk === null || v <= 0n || tk <= 0n) return fail('Enter both amounts.');
    if (v < BigInt(DEX.min_pool_vey)) return fail(`Put at least ${fmtVey(DEX.min_pool_vey)} on the VEY side.`);
    if (v + feeVey() > availVey()) return fail('Not enough public VEY for the deposit and the network fee.');
    if (tk > tokBal(FORM.token)) return fail(`Not enough ${t.symbol} in this public account.`);
    const tok = FORM.token, price = fmtUnits(v * 10n ** BigInt(t.decimals) / tk, 9, 8);
    return createPoolChecked(tok, f(v), f(tk), `Pool ${t.symbol}/VEY at 1 ${t.symbol} = ${price} VEY`);
  } else if (FORM.mode === 'add') {
    const v = parseUnits($('dx-f-vey').value, 9);
    if (v === null || v <= 0n) return fail('Enter a VEY amount.');
    if (!p) return fail('This pool no longer exists.');
    if (v + feeVey() > availVey()) return fail('Not enough public VEY for the deposit and the network fee.');
    const need = (v * BigInt(p.reserve_tok) + BigInt(p.reserve_vey) - 1n) / BigInt(p.reserve_vey);
    const shares = v * BigInt(p.shares) / BigInt(p.reserve_vey);
    if (need > tokBal(FORM.token)) return fail(`Not enough ${t.symbol}: the pool needs ${fmtUnits(need, t.decimals)}.`);
    if (shares <= 0n) return fail('Amount too small.');
    const tokenMax = need * 102n / 100n + 1n;       // 2% ratio move allowed
    const minShares = shares * 98n / 100n;
    submitDex(n => W.build_pool_add(FORM.token, f(v), f(tokenMax), f(minShares), feeStr(), BigInt(n)), `Liquidity added to ${t.symbol}/VEY`);
  } else {
    const sh = parseUnits($('dx-f-shares').value, 0);
    const held = BigInt(FORM.shares || 0);
    if (sh === null || sh <= 0n) return fail('Enter the number of shares.');
    if (sh > held) return fail(`You hold ${held} shares.`);
    if (!p) return fail('This pool no longer exists.');
    if (feeVey() > availVey()) return fail(`Not enough public VEY for the ${feeStr()} VEY network fee.`);
    const veyOut = sh * BigInt(p.reserve_vey) / BigInt(p.shares);
    const tokOut = sh * BigInt(p.reserve_tok) / BigInt(p.shares);
    submitDex(n => W.build_pool_remove(FORM.token, f(sh), f(veyOut * 98n / 100n), f(tokOut * 98n / 100n), feeStr(), BigInt(n)), `Liquidity removed from ${t.symbol}/VEY`);
  }
}

function renderAll() {
  renderStatus();
  if (!DEX) return;
  fillTokens();
  // tab switch: disable forms while the DEX is not active on this chain
  document.querySelectorAll('[data-dx]').forEach(b => { b.disabled = b.dataset.dx !== 'swap' && !netOn(); });
  if (VIEW === 'swap') renderSwap();
  renderTrending();
  renderPools();
  renderPositions();
  if (FORM && $('dx-form') && !$('dx-form').classList.contains('hidden')) { /* keep the open form */ }
  else $('dx-form').classList.add('hidden');
}

async function refresh(force) {
  if (!H || !H.getWallet()) return;
  try {
    const accId = base();
    DEX = await H.api('/api/dex');
    ACC = await H.api('/api/account/' + accId);
    TOK = await H.api('/api/tokens/' + accId);
    POS = DEX.enabled ? (await H.api('/api/dex/positions/' + accId)).positions || [] : [];
    // if the wallet address changed (re-unlock), close any open form
    if (FORM && !tokOf(FORM.token)) FORM = null;
    renderAll();
  } catch (e) {
    if (force) fail('Cannot load the DEX from the node: ' + (e.message || e));
    const pill = $('dx-status-pill'); if (pill) { pill.textContent = 'node not answering'; pill.className = 'pill prev'; }
  }
}

function setView(v) {
  VIEW = v;
  document.querySelectorAll('[data-dx]').forEach(b => { b.classList.toggle('on', b.dataset.dx === v); b.disabled = v !== 'swap' && !netOn(); });
  for (const id of ['swap', 'pools', 'positions']) $('dx-' + id).classList.toggle('hidden', id !== v);
}

export function initDex(hooks) {
  H = hooks;
  document.querySelectorAll('[data-dx]').forEach(b => { b.onclick = () => { setView(b.dataset.dx); }; });
  $('dx-token').onchange = renderSwap;
  $('dx-amt').oninput = () => { $('dx-amt').value = $('dx-amt').value.replace(',', '.'); renderSwap(); };
  $('dx-slip').onchange = renderSwap;
  $('dx-arrow').onclick = () => { DIR = !DIR; $('dx-amt').value = ''; renderSwap(); };
  $('dx-max').onclick = () => { $('dx-amt').value = maxInput(); renderSwap(); };
  $('dx-swap-go').onclick = () => {
    const q = quoteCur(); if (!q || busy) return;
    const W = H.getWallet(); const tok = q.sel;
    const deadline = BigInt((DEX.height || 0) + 2000);   // 2000 blocks (~2.8 h at 5 s); max allowed is 100,000 ahead
    const dir = DIR;
    submitDex(n => W.build_pool_swap(tok, dir, q.amt.toString(), q.minOut.toString(), deadline, feeStr(), BigInt(n)), dir ? `Swap VEY -> ${q.t.symbol}` : `Swap ${q.t.symbol} -> VEY`);
  };
  if ($('dx-open-pool')) $('dx-open-pool').onclick = () => { const sel = $('dx-token').value; if (sel && tokOf(sel) && !poolOf(sel)) { setView('pools'); openForm('create', sel); } };
  $('dx-f-close').onclick = () => { FORM = null; $('dx-form').classList.add('hidden'); };
  $('dx-pools-list').onclick = ev => { const b = ev.target.closest('[data-dx-form]'); if (b && !b.disabled) openForm(b.dataset.dxForm, b.dataset.token, b.dataset.shares); };
  $('dx-pos-list').onclick = ev => { const b = ev.target.closest('[data-dx-form]'); if (b && !b.disabled) openForm(b.dataset.dxForm, b.dataset.token, b.dataset.shares); };
}
export function dexEnter() { setView(VIEW); refresh(true); }
export function dexAfterSync() { const p = $('t-dex'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(false); }
