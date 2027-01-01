// Veylon DEX: swap, token list and token page, three-step launch, liquidity and buy-with-a-lock.
// This one module draws the whole DEX pane (#t-dex) for the wallet, the app and the test wallet.
// Signing happens on this device (W.build_* in veylon-wasm). Amounts are BigInt base units; the maths mirrors
// veylon_types::dex::swap_out and the curve rules in veylon_state::dex. Text from the chain is always escaped.
import {initBtc, btcShow} from './btc.js?v=swap1';
const $ = id => document.getElementById(id);
const U64 = 18446744073709551615n;
const UNIT = 1000000000n; // base units in 1 VEY
const ZERO = /^0*$/;

let H = null;                          // hooks from app.js
let DEX = null, ACC = null, TOK = [], POS = [], PRIV = 0n, FAUCET = false;
let VIEW = 'swap', SEL = '', BUY = true, SLIP = 100;
let PAGE_ID = '', FRAME = '1m', PAGE = null, PAGE_SIG = '', LIST_SIG = '', SORT = 'trending';
let FORM = null, CONFIRM = '', PRESET = 'meme', PICTURE = '';
let down = false, busy = false, inFlight = null, lastLoad = 0, metaVer = 0;
const META = new Map();                // fingerprint -> {description, links, image}
const MY_META = new Map();             // fingerprint -> the exact text this device made, until a node has it

// ---------- small helpers ----------
const esc = s => H.esc(String(s == null ? '' : s));
const big = v => BigInt(v || 0);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const wallet = () => H && H.getWallet();
const me = () => wallet().account_id();
const feeVey = () => BigInt(H.minFee());
const onTest = () => document.body.dataset.dev === '1' || !!(window.VEY && window.VEY.testchain);
const tokOf = id => (DEX ? DEX.tokens.find(t => t.token === id) : null) || null;
const tokBal = id => { const row = TOK.find(r => r[0] === id); return row ? big(row[2]) : 0n; };
const availVey = () => big(ACC && ACC.available);
const onCurve = t => !!(t && t.curve && !t.curve.graduated);
const min = (a, b) => (a < b ? a : b);

function parseUnits(text, decimals) {
  const s = String(text == null ? '' : text).trim().replace(',', '.');
  if (!/^\d*(\.\d*)?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  if (f.length > decimals) return null;
  return BigInt(w || '0') * 10n ** BigInt(decimals) + BigInt((f + '0'.repeat(decimals)).slice(0, decimals) || '0');
}
function fmtUnits(v, decimals, maxFrac = 6) {
  v = big(v);
  const b = 10n ** BigInt(decimals);
  const w = v / b, f = (v % b).toString().padStart(decimals, '0').slice(0, maxFrac).replace(/0+$/, '');
  if (w === 0n && !f && v > 0n) return '<0.' + '0'.repeat(Math.max(0, maxFrac - 1)) + '1';
  return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : '');
}
const plain = (v, decimals) => fmtUnits(v, decimals, decimals).replace(/,/g, '');
const fmtVey = (v, frac = 4) => fmtUnits(v, 9, frac) + ' VEY';
// A readable number with 4 significant digits, never in "1e-7" form.
function sig(n, digits = 4) {
  if (!Number.isFinite(n) || n === 0) return '0';
  if (Math.abs(n) >= 1000) return n.toLocaleString('en-US', {maximumFractionDigits: 2});
  const places = Math.min(18, Math.max(0, digits - 1 - Math.floor(Math.log10(Math.abs(n)))));
  const s = n.toFixed(places);
  return s.includes('.') ? s.replace(/0+$/, '').replace(/\.$/, '') : s;
}
// Price of one whole token in VEY, times 10^18.
const priceE18 = (vey, tok, decimals) => (big(tok) > 0n ? big(vey) * 10n ** BigInt(decimals) * UNIT / big(tok) : 0n);
const num18 = e18 => Number(e18) / 1e18;
function swapOut(amountIn, rin, rout) {
  if (amountIn <= 0n || rin <= 0n || rout <= 0n) return 0n;
  const inFee = amountIn * (10000n - BigInt(DEX.fee_bps));
  return inFee * rout / (rin * 10000n + inFee);
}
function isqrt(n) { if (n < 2n) return n; let x = n, y = (x + 1n) / 2n; while (y < x) { x = y; y = (x + n / x) / 2n; } return x; }
const hex = bytes => [...bytes].map(x => x.toString(16).padStart(2, '0')).join('');
const sha256 = async bytes => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
const pct = bps => (bps == null ? '—' : (Number(bps) >= 0 ? '+' : '') + (Number(bps) / 100).toFixed(2) + '%');
const upDown = bps => (bps == null || Number(bps) === 0 ? '' : Number(bps) > 0 ? 'vx-up' : 'vx-bad');
const ago = blocks => { const s = blocks * (DEX.block_time_ms || 5000) / 1000; return s >= 172800 ? (s / 86400).toFixed(1) + ' days' : s >= 7200 ? Math.round(s / 3600) + ' hours' : s >= 120 ? Math.round(s / 60) + ' minutes' : Math.max(1, Math.round(s)) + ' seconds'; };

// ---------- node ----------
// JSON numbers above 2^53 lose digits in JavaScript, so they are quoted before parsing (strings are left alone).
const BIG_NUMBERS = /("(?:[^"\\]|\\.)*")|([[:,]\s*)(-?\d{16,})(?=\s*[,}\]])/g;
const parseExact = text => JSON.parse(text.replace(BIG_NUMBERS, (m, str, before, n) => (str ? str : before + '"' + n + '"')));
async function get(path) {
  const ep = await H.endpoint();
  let r;
  try { r = await fetch(ep + path, {cache: 'no-store', signal: AbortSignal.timeout(9000)}); }
  catch (_) { H.api('/api/status').catch(() => {}); throw new Error('The node did not answer.'); }
  const text = await r.text();
  if (!r.ok) {
    let m = 'HTTP ' + r.status;
    try { m = JSON.parse(text).error || m; } catch (_) {}
    throw new Error(m);
  }
  return parseExact(text);
}

function readPrivate() {
  try { return parseUnits(String(JSON.parse(wallet().balance()).spendable).replace(/[^0-9.]/g, ''), 9) || 0n; }
  catch (_) { return 0n; }
}

function load() {
  if (!wallet()) return Promise.resolve();
  if (!inFlight) inFlight = loadNow().finally(() => { inFlight = null; });
  return inFlight;
}
async function loadNow() {
  try {
    const id = me();
    const dex = await get('/api/dex');
    const [acc, tok] = await Promise.all([get('/api/account/' + id), get('/api/tokens/' + id)]);
    const pos = dex.enabled ? (await get('/api/dex/positions/' + id)).positions || [] : [];
    DEX = dex; ACC = acc; TOK = tok; POS = pos; down = false;
    PRIV = readPrivate();
    if (!SEL || !tokOf(SEL)) {
      const best = DEX.tokens.filter(t => t.pool || onCurve(t)).sort(byActivity)[0];
      SEL = best ? best.token : '';
    }
    if (VIEW === 'token') await loadPage();
  } catch (_) { down = true; }
  lastLoad = Date.now();
  render();
}
const byActivity = (a, b) => (Number(b.trades || 0) - Number(a.trades || 0)) || Number(liquidity(b) - liquidity(a));
const liquidity = t => (onCurve(t) ? big(t.curve.real_vey) : t.pool ? big(t.pool.reserve_vey) * 2n : 0n);
const createdAt = t => Number((t.curve && t.curve.created_height) || (t.pool && t.pool.created_height) || 0);
const spot = t => (onCurve(t) ? priceE18(t.curve.virtual_vey, t.curve.virtual_tok, t.decimals)
  : t.pool ? priceE18(t.pool.reserve_vey, t.pool.reserve_tok, t.decimals) : 0n);

// ---------- token text and picture (checked against the fingerprint on the chain) ----------
function cleanMeta(j) {
  return {
    description: typeof j.description === 'string' ? j.description.slice(0, 500) : '',
    links: Array.isArray(j.links) ? j.links.filter(u => typeof u === 'string' && u.length <= 200 && /^https:\/\/[^\s"'<>\\]+$/.test(u)).slice(0, 4) : [],
    image: typeof j.image === 'string' && j.image.length <= 49152 && /^data:image\/(webp|png|jpeg);base64,[A-Za-z0-9+/=]+$/.test(j.image) ? j.image : ''
  };
}
const fingerprintOf = t => { const h = t && t.curve && t.curve.logo_hash; return h && !ZERO.test(h) ? h : ''; };
function metaOf(t) {
  const h = fingerprintOf(t);
  if (!h) return null;
  if (META.has(h)) return META.get(h);
  META.set(h, null);
  (async () => {
    try {
      const r = await fetch((await H.endpoint()) + '/api/dex/meta/' + h, {signal: AbortSignal.timeout(9000)});
      if (!r.ok) throw new Error('not there');
      const bytes = new Uint8Array(await r.arrayBuffer());
      if (bytes.length > 65536 || (await sha256(bytes)) !== h) throw new Error('does not match the chain');
      META.set(h, cleanMeta(JSON.parse(new TextDecoder().decode(bytes))));
      metaVer++; render();
    } catch (_) { setTimeout(() => { if (META.get(h) === null) META.delete(h); }, 30000); }
  })();
  return null;
}
function avatar(t, large) {
  const m = metaOf(t), cls = 'vx-ava' + (large ? ' lg' : '');
  if (m && m.image) return `<img class="${cls}" src="${esc(m.image)}" alt="">`;
  const a = parseInt(t.token.slice(0, 4), 16) % 360, b = parseInt(t.token.slice(4, 8), 16) % 360;
  return `<span class="${cls}" style="background:linear-gradient(135deg,hsl(${a} 70% 48%),hsl(${b} 70% 42%))" aria-hidden="true">${esc(String(t.symbol).slice(0, 1))}</span>`;
}

// ---------- status line under the page: what happens to a transaction ----------
function toast(kind, title, text) {
  const box = $('vx-toast');
  if (!box) return;
  box.className = 'vx-toast vx-toast-' + kind;
  $('vx-toast-title').textContent = title;
  $('vx-toast-text').textContent = text;
  clearTimeout(box._hide);
  if (kind === 'ok') box._hide = setTimeout(() => box.classList.add('hidden'), 9000);
}

// One action at a time: sign, send, then wait for the block. The next nonce is only used after that.
async function send(title, build, {shielded = false} = {}) {
  if (busy || !wallet()) return false;
  busy = true; CONFIRM = '';
  toast('wait', title, 'Signing on this device…'); render();
  const started = Date.now();
  let sent = false;
  try {
    await H.sync();
    const W = wallet();
    const acc = await get('/api/account/' + me());
    const tx = build(BigInt(acc.nonce || 0), W);
    if (!shielded && H.spending) H.spending();
    const r = await H.post('/api/submit', tx);
    sent = true;
    toast('wait', title, 'Sent. Waiting for the next block…');
    while (Date.now() - started < 150000) {
      await sleep(1500);
      let st;
      try { st = await get('/api/tx/' + r.tx_hash); } catch (_) { continue; }
      if (st.status === 'committed') {
        toast('ok', title, `Confirmed in block ${st.height} after ${((Date.now() - started) / 1000).toFixed(1)} s.`);
        await H.sync(); await load(); return true;
      }
      if (st.status === 'rejected' || st.status === 'invalid') {
        if (shielded) W.clear_pending();
        toast('bad', title, 'The chain did not accept it: ' + (st.error || st.status));
        await load(); return false;
      }
    }
    toast('warn', title, 'No block with it yet. It may still go through: look at your balance before you try again.');
    return false;
  } catch (e) {
    if (!sent) { try { wallet().clear_pending(); } catch (_) {} }
    toast('bad', title, sent ? 'Sent, but the node stopped answering. Look at your balance before you try again.' : String((e && e.message) || e));
    return false;
  } finally { busy = false; render(); }
}

const moveToPublic = shortfall => send(`Move ${fmtVey(shortfall)} to trading balance`, (_, W) => W.build_unshield(shortfall, feeVey()), {shielded: true});

async function testCoins() {
  if (busy) return;
  busy = true; toast('wait', 'Test VEY', 'Asking the test faucet…'); render();
  const before = availVey();
  try {
    await H.post('/api/faucet', {account: me()});
    for (let i = 0; i < 60; i++) {
      await sleep(2000); await load();
      if (availVey() > before) { toast('ok', 'Test VEY', fmtVey(availVey() - before) + ' arrived. It has no value.'); return; }
    }
    toast('warn', 'Test VEY', 'The faucet accepted the request, but no block has it yet.');
  } catch (e) { toast('bad', 'Test VEY', String((e && e.message) || e)); }
  finally { busy = false; render(); }
}

// ---------- the pane ----------
const SKELETON = `
<div class="vx">
  <div class="vx-head"><span class="vx-title">Veylon DEX</span><span class="pill" id="dx-status-pill">checking</span><span class="vx-block" id="vx-block"></span></div>
  <div class="vx-banner hidden" id="vx-down" role="alert">The node is not answering. Trading is paused and prices on screen may be old. Trying again…</div>
  <div class="vx-banner hidden" id="vx-off"></div>
  <p class="hidden" id="dx-testlink" style="margin:10px 0 0"><a class="btn sec" href="../dev/wallet.html#dex">Open the test wallet (test coins)</a></p>
  <div class="vx-tabs" role="tablist">
    <button type="button" data-dx="swap">Swap</button><button type="button" data-dx="tokens">Tokens</button><button type="button" data-dx="create">Create</button><button type="button" data-dx="liquidity">Liquidity</button><button type="button" data-dx="lock">Lock</button><button type="button" data-dx="btc">Bitcoin</button>
  </div>

  <div data-view="swap">
    <div class="vx-card">
      <div class="vx-between"><span class="vx-muted" id="vx-venue">Market order</span>
        <label class="mm-slip">Slippage <select id="dx-slip"><option value="50">0.5%</option><option value="100" selected>1%</option><option value="200">2%</option><option value="500">5%</option></select></label></div>
      <div class="mm-box" style="margin-top:10px">
        <div class="mm-lab">You pay</div>
        <div class="mm-line"><input id="dx-amt" inputmode="decimal" placeholder="0" autocomplete="off" aria-label="Amount you pay"><button type="button" class="vx-chip" id="dx-in-chip"></button></div>
        <div class="mm-foot"><span id="dx-in-bal"></span><button type="button" class="mm-max" id="dx-max">Max</button></div>
      </div>
      <div class="mm-flip"><button type="button" id="dx-arrow" aria-label="Switch direction">&#8645;</button></div>
      <div class="mm-box">
        <div class="mm-lab">You receive</div>
        <div class="mm-line"><div class="mm-out" id="dx-out">0</div><button type="button" class="vx-chip" id="dx-out-chip"></button></div>
        <div class="mm-foot"><span id="dx-out-bal"></span><span></span></div>
      </div>
      <div class="vx-lines" id="vx-quote"></div>
      <p class="vx-why hidden" id="dx-why"></p>
      <button type="button" class="btn block vx-cta" id="dx-swap-go" disabled>Loading…</button>
      <button type="button" class="vx-link hidden" id="vx-to-page">Chart, holders and rules</button>
    </div>
  </div>

  <div data-view="tokens" class="hidden">
    <input id="vx-search" class="vx-search" placeholder="Search by name or ticker" autocomplete="off" aria-label="Search tokens">
    <div class="vx-chips"><button type="button" data-sort="trending" class="on">Trending</button><button type="button" data-sort="new">New</button></div>
    <div id="vx-list"><p class="small mut">Loading…</p></div>
  </div>

  <div data-view="token" class="hidden"><button type="button" class="vx-link" data-back>&larr; All tokens</button><div id="vx-page"></div></div>

  <div data-view="create" class="hidden">
    <div class="vx-banner hidden" id="vx-nocurve">Launching with a price curve runs on the test chain only for now. On this network you can create a token in the Tokens tab of the wallet, then open its pool under Liquidity.</div>
    <div id="vx-launch">
      <div class="vx-card">
        <div class="vx-step"><b>1</b> Your token</div>
        <div class="vx-pic-row">
          <label class="vx-pic" id="vx-pic-box"><input id="cv-file" type="file" accept="image/png,image/jpeg,image/webp,image/gif" hidden><span>Add<br>picture</span></label>
          <div style="flex:1;min-width:0">
            <label for="cv-name">Name</label><input id="cv-name" maxlength="40" placeholder="Golden Pierogi" autocomplete="off">
            <label for="cv-sym">Ticker</label><input id="cv-sym" maxlength="12" placeholder="PIEROG" autocomplete="off" autocapitalize="characters">
          </div>
        </div>
        <label for="cv-desc">Description (optional)</label><textarea id="cv-desc" maxlength="500" rows="3" placeholder="What is it for?"></textarea>
        <label for="cv-link1">Links (optional, https://)</label>
        <input id="cv-link1" maxlength="200" placeholder="https://" autocomplete="off" inputmode="url">
        <input id="cv-link2" maxlength="200" placeholder="https://" autocomplete="off" inputmode="url" style="margin-top:6px">
      </div>
      <div class="vx-card">
        <div class="vx-step"><b>2</b> Kind of launch</div>
        <div class="vx-presets">
          <button type="button" data-preset="meme" class="on"><b>Meme</b><small>1 billion, no share for you</small></button>
          <button type="button" data-preset="fair"><b>Fair launch</b><small>1 million, max 10% per trade</small></button>
          <button type="button" data-preset="utility"><b>Utility</b><small>10 million, 20% for you</small></button>
        </div>
        <label for="cv-quote">Paired with</label>
        <select id="cv-quote"><option>VEY</option><option disabled>SOL (not live yet)</option><option disabled>BTC (not live yet)</option><option disabled>ETH (not live yet)</option><option disabled>BNB (not live yet)</option><option disabled>USDT (not live yet)</option><option disabled>USDC (not live yet)</option></select>
        <button type="button" class="vx-link" id="cv-more" aria-expanded="false">Advanced settings</button>
        <div id="cv-adv" class="hidden">
          <div class="vx-two"><div><label for="cv-sup">Total supply</label><input id="cv-sup" inputmode="numeric" autocomplete="off"></div><div><label for="cv-dec">Decimals</label><input id="cv-dec" inputmode="numeric" autocomplete="off"></div></div>
          <div class="vx-two"><div><label for="cv-share">Your share %</label><input id="cv-share" inputmode="decimal" autocomplete="off"></div><div><label for="cv-max">Max one trade % (0 = none)</label><input id="cv-max" inputmode="decimal" autocomplete="off"></div></div>
          <label class="vx-check"><input id="cv-sniper" type="checkbox"> Early limit: for 6 blocks one wallet holds at most 2%</label>
        </div>
      </div>
      <div class="vx-card">
        <div class="vx-step"><b>3</b> Check and launch</div>
        <div class="vx-lines" id="cv-review"></div>
        <p class="vx-why hidden" id="cv-why"></p>
        <button type="button" class="btn block vx-cta" id="cv-go" disabled>Loading…</button>
        <p class="small mut">The supply is fixed and nobody can mint more. Your choices cannot be changed later. Creating a token is not a promise that anyone will buy it.</p>
      </div>
    </div>
  </div>

  <div data-view="liquidity" class="hidden">
    <p class="small mut">Put VEY and a token in a pool and earn the trading fee. It is not a savings account: if the price moves, you can end up with less than if you had just kept both.</p>
    <div class="vx-card hidden" id="dx-form">
      <div class="vx-between"><b id="dx-form-title">Liquidity</b><button type="button" class="vx-link" id="dx-f-close">Close</button></div>
      <div id="dx-form-body"></div>
      <p class="vx-why hidden" id="dx-f-why"></p>
    </div>
    <h4 class="vx-h">Your liquidity</h4><div id="dx-pos-list"></div>
    <h4 class="vx-h">Pools</h4><div id="dx-pools-list"></div>
  </div>

  <div data-view="lock" class="hidden">
    <div class="buy-card">
      <b>Buy with a lock</b>
      <p class="buy-lead">The seller locks VEY first and keeps a secret. You match its fingerprint on the other coin. You take the VEY only after the secret is public. This screen does not move SOL, BTC, ETH, USDT, USDC or TRON; Bitcoin has its own tab.</p>
      <div class="buy-grid">
        <div>
          <b>You are buying</b>
          <label for="dx-buy-id">Lock id from the seller</label><input id="dx-buy-id" autocomplete="off" spellcheck="false">
          <label for="dx-buy-secret-in">Secret the seller revealed</label><input id="dx-buy-secret-in" autocomplete="off" spellcheck="false" placeholder="64 characters">
          <button type="button" class="btn" id="dx-buy-claim" style="margin-top:8px">Take the VEY</button>
        </div>
        <div>
          <b>You are selling</b>
          <button type="button" class="btn sec" id="dx-sell-secret" style="margin-top:8px">Make a secret</button>
          <p class="small vx-wrap" id="dx-sell-hash"></p>
          <label for="dx-sell-to">Buyer account</label><input id="dx-sell-to" autocomplete="off" spellcheck="false" placeholder="64 characters">
          <label for="dx-sell-amt">VEY to lock</label><input id="dx-sell-amt" inputmode="decimal" placeholder="1" autocomplete="off">
          <button type="button" class="btn" id="dx-sell-go" style="margin-top:8px">Lock VEY</button>
          <p class="small vx-wrap" id="dx-sell-id"></p>
          <label for="dx-sell-back-id">Take back a lock that ran out</label><input id="dx-sell-back-id" autocomplete="off" spellcheck="false" placeholder="lock id">
          <button type="button" class="btn sec" id="dx-sell-back" style="margin-top:8px">Take it back</button>
        </div>
      </div>
      <p class="small vx-wrap" id="dx-buy-note"></p>
    </div>
  </div>

  <div data-view="btc" class="hidden"></div>

  <details class="vx-how"><summary>How it works and what it costs</summary>
    <p>Every trade pays 0.30%. It stays in the pool for the people who added liquidity (one sixth of it goes to the Genesis Treasury as pool shares). VEY is never burned. You also pay the small network fee shown before you confirm.</p>
    <p>A new token starts on a price curve: the price rises as people buy and falls as they sell. When the curve holds 10 VEY it becomes a normal pool whose shares are locked for ever.</p>
    <p>Trades, prices and pool reserves are public. Private VEY stays private until you move it to your trading balance.</p>
  </details>

  <div class="vx-sheet hidden" id="vx-sheet" role="dialog" aria-label="Choose a token">
    <div class="vx-sheet-box"><div class="vx-between"><b>Choose a token</b><button type="button" class="vx-link" id="vx-sheet-close">Close</button></div>
      <input id="vx-pick-search" class="vx-search" placeholder="Search" autocomplete="off" aria-label="Search"><div id="vx-pick-list"></div></div>
  </div>
  <div class="vx-toast hidden" id="vx-toast" role="status" aria-live="polite"><b id="vx-toast-title"></b><div id="vx-toast-text"></div><button type="button" id="vx-toast-close" aria-label="Close">&times;</button></div>
</div>`;

function setView(v) {
  VIEW = v; CONFIRM = '';
  const root = $('t-dex');
  root.querySelectorAll('[data-view]').forEach(el => el.classList.toggle('hidden', el.dataset.view !== v));
  const tab = v === 'token' ? 'tokens' : v;
  root.querySelectorAll('[data-dx]').forEach(b => { b.classList.toggle('on', b.dataset.dx === tab); b.setAttribute('aria-selected', b.dataset.dx === tab ? 'true' : 'false'); });
  render();
  if (v === 'btc') btcShow();
}

function render() {
  if (!$('vx-toast') || !wallet()) return;
  const pill = $('dx-status-pill');
  const live = DEX && DEX.enabled && !down;
  pill.textContent = down ? 'node not answering' : !DEX ? 'checking' : DEX.enabled ? (onTest() ? 'testnet live' : 'live') : 'not open here';
  pill.className = 'pill ' + (live ? 'live' : DEX || down ? 'prev' : '');
  $('vx-block').textContent = DEX ? 'block ' + Number(DEX.height).toLocaleString('en-US') : '';
  $('vx-down').classList.toggle('hidden', !down);
  const off = $('vx-off');
  off.classList.toggle('hidden', !DEX || DEX.enabled);
  if (DEX && !DEX.enabled) off.textContent = DEX.active_from != null ? `The DEX opens on this network at block ${DEX.active_from}.` : 'The DEX is not switched on for this network.';
  $('dx-testlink').classList.toggle('hidden', onTest() || !DEX || DEX.enabled);
  if (VIEW === 'swap') drawSwap();
  else if (VIEW === 'tokens') drawList();
  else if (VIEW === 'token') drawPage();
  else if (VIEW === 'create') drawCreate();
  else if (VIEW === 'liquidity') drawLiquidity();
  if (!$('vx-sheet').classList.contains('hidden')) drawPicker();
}

// ---------- swap ----------
function quote() {
  const t = tokOf(SEL);
  if (!t) return {};
  const curve = onCurve(t);
  if (!curve && !t.pool) return {t, none: true};
  const rv = big(curve ? t.curve.virtual_vey : t.pool.reserve_vey), rt = big(curve ? t.curve.virtual_tok : t.pool.reserve_tok);
  const q = {t, curve, inDec: BUY ? 9 : t.decimals, outDec: BUY ? t.decimals : 9, rin: BUY ? rv : rt, rout: BUY ? rt : rv};
  const amt = parseUnits($('dx-amt').value, q.inDec);
  if (amt === null || amt <= 0n || amt > U64) return q;
  q.amt = amt;
  q.out = swapOut(amt, q.rin, q.rout);
  q.minOut = q.out * BigInt(10000 - SLIP) / 10000n;
  const ideal = amt * (10000n - BigInt(DEX.fee_bps)) * q.rout / (q.rin * 10000n); // the price before this trade, after the fee
  q.impact = ideal > q.out ? Number((ideal - q.out) * 10000n / ideal) : 0;
  return q;
}

// The same limits the chain applies, so a trade it would refuse is not offered.
function limitText(q) {
  const t = q.t, c = t.curve;
  if (!q.curve) {
    const max = q.rin * BigInt(DEX.max_trade_percent) / 100n;
    return q.amt > max ? `One trade can use at most ${fmtUnits(max, q.inDec, 4)} ${BUY ? 'VEY' : t.symbol} (${DEX.max_trade_percent}% of the pool). Make it smaller.` : '';
  }
  const maxBps = big(c.max_trade_bps);
  if (BUY) {
    if (maxBps > 0n && q.amt * 10000n > big(c.virtual_vey) * maxBps) return `This token allows at most ${fmtVey(big(c.virtual_vey) * maxBps / 10000n)} in one buy.`;
    if (q.out > big(c.tokens_left) || q.out >= q.rout) return 'The curve does not have that many tokens left.';
    const until = Number(c.created_height) + Number(DEX.curve_sniper_blocks);
    if (c.sniper && Number(DEX.height) + 1 < until && tokBal(t.token) + q.out > big(t.supply) * big(DEX.curve_sniper_bps) / 10000n) {
      return `New token: for ${until - Number(DEX.height)} more blocks one wallet may hold at most 2% of the supply.`;
    }
    const real = big(c.real_vey) + q.amt;
    if (real >= big(DEX.curve_graduate_vey)) {
      const poolTok = (big(c.tokens_left) - q.out) * real / (big(c.virtual_vey) + q.amt); // the same split the chain makes
      if (poolTok <= 0n || isqrt(real * poolTok) <= big(DEX.min_liquidity)) return 'Too big: nothing would be left to open the pool with.';
    }
    return '';
  }
  if (q.out > big(c.real_vey) || q.out >= big(c.virtual_vey)) return `The curve holds ${fmtVey(c.real_vey)} and cannot pay more than that.`;
  if (maxBps > 0n && q.out * 10000n > big(c.real_vey) * maxBps) return `This token allows a sale of at most ${fmtVey(big(c.real_vey) * maxBps / 10000n)}.`;
  return '';
}

function swapAction(q) {
  const off = (label, why) => ({label, why, run: null});
  if (down) return off('Node not answering');
  if (!DEX) return off('Loading…');
  if (!DEX.enabled) return off('DEX not open on this network');
  if (!q.t) return DEX.tokens.length ? {label: 'Choose a token', run: openPicker} : {label: 'No tokens yet: create the first', run: () => setView('create')};
  const sym = q.t.symbol;
  if (q.none) return {label: 'No pool yet: open one', run: () => { setView('liquidity'); openForm('create', SEL); }};
  if (busy) return off('Waiting for the block…');
  if (q.amt === undefined) {
    const typed = $('dx-amt').value.trim();
    return typed && parseUnits(typed, q.inDec) === null ? off('Check the amount', `Use digits and one dot, with at most ${q.inDec} decimals.`) : off('Enter an amount');
  }
  if (q.out <= 0n || q.minOut <= 0n) return off('Amount too small');
  // What you do not have comes first: "too big for the pool" would be the wrong thing to fix.
  if (!BUY && tokBal(SEL) < q.amt) return off('Not enough ' + sym);
  const limit = limitText(q);
  if (limit) return BUY && q.amt > availVey() + PRIV ? off('Not enough VEY') : off('Cannot trade this amount', limit);
  const fee = feeVey(), need = BUY ? q.amt + fee : fee;
  if (availVey() < need) {
    const short = need - availVey() + 100n * fee;
    if (PRIV >= short + fee) return {label: `Move ${fmtVey(short)} to trading balance`, why: 'Step 1 of 2. Trades use your public balance, so your private VEY moves there first. Trade amounts are public.', run: () => moveToPublic(short)};
    if (FAUCET) return {label: 'Get 20 test VEY', why: 'You need test VEY for this. It has no value.', run: testCoins};
    return off('Not enough VEY');
  }
  const key = [SEL, BUY, q.amt].join(':');
  if (q.impact > 500 && CONFIRM !== key) return {label: `Price impact ${(q.impact / 100).toFixed(1)}%: tap to confirm`, why: 'This trade moves the price a lot. A smaller amount gets a better price.', danger: true, run: () => { CONFIRM = key; drawSwap(); }};
  return {label: (q.impact > 500 ? 'Trade anyway: ' : '') + (BUY ? 'Buy ' : 'Sell ') + sym, danger: q.impact > 500, run: () => swap(q)};
}

function swap(q) {
  const id = q.t.token, buy = BUY, amt = q.amt.toString(), least = q.minOut.toString(), curve = q.curve;
  const deadline = BigInt(Number(DEX.height) + 200);
  const fee = plain(feeVey(), 9);
  send(`${buy ? 'Buy' : 'Sell'} ${q.t.symbol}`, (nonce, W) => curve
    ? (buy ? W.build_curve_buy(id, amt, least, deadline, fee, nonce) : W.build_curve_sell(id, amt, least, deadline, fee, nonce))
    : W.build_pool_swap(id, buy, amt, least, deadline, fee, nonce))
    .then(done => { if (done) { $('dx-amt').value = ''; drawSwap(); } });
}

// A long number shrinks to stay on one line of a phone. Only a huge one may still wrap.
function fitLine(el) {
  el.style.fontSize = ''; el.style.whiteSpace = 'nowrap';
  let px = parseFloat(getComputedStyle(el).fontSize);
  while (el.clientWidth && el.scrollWidth > el.clientWidth && px > 13) el.style.fontSize = --px + 'px';
  el.style.whiteSpace = '';
}

let ACTION = null;
function drawSwap() {
  const q = quote(), t = q.t;
  const veyChip = '<span class="vx-ava vx-vey" aria-hidden="true">V</span>VEY';
  const tokChip = (t ? avatar(t) + esc(t.symbol) : 'Choose token') + ' <span aria-hidden="true">&#9662;</span>';
  const inChip = $('dx-in-chip'), outChip = $('dx-out-chip');
  inChip.innerHTML = BUY ? veyChip : tokChip; outChip.innerHTML = BUY ? tokChip : veyChip;
  inChip.classList.toggle('vx-static', BUY); outChip.classList.toggle('vx-static', !BUY);
  const veyBal = 'Balance: ' + fmtVey(availVey()) + (PRIV > 0n ? ` · private ${fmtUnits(PRIV, 9, 2)}` : '');
  const tokBalText = t ? `Balance: ${fmtUnits(tokBal(t.token), t.decimals, 4)} ${t.symbol}` : '';
  $('dx-in-bal').textContent = BUY ? veyBal : tokBalText;
  $('dx-out-bal').textContent = BUY ? tokBalText : veyBal;
  const outBox = $('dx-out');
  const thousands = q.out && q.out >= 1000n * 10n ** BigInt(q.outDec);
  outBox.textContent = q.out ? fmtUnits(q.out, q.outDec, thousands ? 2 : 6) : '0';
  fitLine(outBox);
  $('vx-venue').textContent = !t || q.none ? 'Market order' : q.curve ? 'On the launch curve' : 'Through the pool';
  $('vx-to-page').classList.toggle('hidden', !t);
  const lines = [];
  if (t && !q.none) {
    lines.push(['Price now', `1 ${t.symbol} = ${sig(num18(spot(t)))} VEY`]);
    if (q.amt !== undefined && q.out > 0n) {
      const cls = q.impact > 500 ? 'vx-bad' : q.impact > 100 ? 'vx-warn' : '';
      lines.push(['Price impact', (q.impact / 100).toFixed(2) + '%', cls]);
      lines.push(['At least you receive', `${fmtUnits(q.minOut, q.outDec, 6)} ${BUY ? t.symbol : 'VEY'}`]);
      lines.push([`Trading fee ${(DEX.fee_bps / 100).toFixed(2)}%`, `${fmtUnits(q.amt * BigInt(DEX.fee_bps) / 10000n, q.inDec, 8)} ${BUY ? 'VEY' : t.symbol}`]);
      lines.push(['Network fee', fmtUnits(feeVey(), 9, 9) + ' VEY']);
      if (q.curve && BUY && big(t.curve.real_vey) + q.amt >= big(DEX.curve_graduate_vey)) lines.push(['This buy', 'opens the pool (graduation)', 'vx-up']);
    }
  }
  $('vx-quote').innerHTML = lines.map(([a, b, c]) => `<div><span>${esc(a)}</span><b class="${c || ''}">${esc(b)}</b></div>`).join('');
  ACTION = swapAction(q);
  const why = $('dx-why');
  why.textContent = ACTION.why || ''; why.classList.toggle('hidden', !ACTION.why);
  const go = $('dx-swap-go');
  go.textContent = ACTION.label; go.disabled = !ACTION.run || busy;
  go.classList.toggle('vx-danger', !!ACTION.danger);
}

function maxInput() {
  const q = quote(), t = q.t;
  if (!t || q.none) return '';
  if (!BUY) return plain(tokBal(t.token), t.decimals);
  const fee = feeVey();
  let v = availVey() - fee;
  if (v <= 0n) v = PRIV - 102n * fee;
  if (!q.curve) v = min(v, q.rin * BigInt(DEX.max_trade_percent) / 100n);
  else if (big(t.curve.max_trade_bps) > 0n) v = min(v, big(t.curve.virtual_vey) * big(t.curve.max_trade_bps) / 10000n);
  return v > 0n ? plain(v, 9) : '';
}

// ---------- token list and picker ----------
const matches = (t, text) => !text || (t.symbol + ' ' + t.name).toLowerCase().includes(text);
function badges(t) {
  const out = [];
  if (onCurve(t)) out.push('<span class="vx-tag">curve</span>');
  else if (t.curve && t.curve.graduated) out.push('<span class="vx-tag vx-tag-ok">graduated</span>');
  else if (t.pool) out.push('<span class="vx-tag">pool</span>');
  else out.push('<span class="vx-tag">no market</span>');
  if (t.creator === me()) out.push('<span class="vx-tag vx-tag-you">yours</span>');
  return out.join('');
}
function row(t, attr) {
  const price = spot(t);
  const progress = onCurve(t) ? Math.min(100, Number(big(t.curve.real_vey) * 1000n / big(DEX.curve_graduate_vey)) / 10) : null;
  return `<button type="button" class="vx-row" ${attr}="${esc(t.token)}">
    ${avatar(t, true)}
    <span class="vx-row-main"><span class="vx-row-top"><b>${esc(t.symbol)}</b>${badges(t)}</span><small>${esc(t.name)}</small>
      ${progress === null ? '' : `<span class="vx-bar" title="${progress.toFixed(1)}% of the way to a pool"><i style="width:${progress}%"></i></span>`}</span>
    <span class="vx-row-num"><b>${price > 0n ? sig(num18(price)) : '—'}</b><small class="${upDown(t.change_bps)}">${pct(t.change_bps)}</small><small>${fmtUnits(liquidity(t), 9, 2)} VEY</small></span>
  </button>`;
}
function drawList() {
  if (!DEX) return;
  const text = $('vx-search').value.trim().toLowerCase();
  const list = DEX.tokens.filter(t => matches(t, text)).sort(SORT === 'new' ? (a, b) => createdAt(b) - createdAt(a) : byActivity).slice(0, 100);
  list.forEach(metaOf);
  const signature = JSON.stringify([list, text, SORT, metaVer]);
  if (signature === LIST_SIG) return;
  LIST_SIG = signature;
  $('vx-list').innerHTML = list.length ? list.map(t => row(t, 'data-open')).join('')
    : `<div class="vx-empty">${text ? 'No token matches.' : 'No tokens yet. Yours can be the first.'}</div>`;
}
function openPicker() { $('vx-sheet').classList.remove('hidden'); $('vx-pick-search').value = ''; drawPicker(); }
function closePicker() { $('vx-sheet').classList.add('hidden'); }
let PICK_SIG = '';
function drawPicker() {
  if (!DEX) return;
  const text = $('vx-pick-search').value.trim().toLowerCase();
  const list = DEX.tokens.filter(t => matches(t, text)).sort(byActivity).slice(0, 100);
  const signature = JSON.stringify([list, text, metaVer]);
  if (signature === PICK_SIG) return;
  PICK_SIG = signature;
  $('vx-pick-list').innerHTML = list.length ? list.map(t => row(t, 'data-pick')).join('') : '<div class="vx-empty">No token matches.</div>';
}

// ---------- token page ----------
async function loadPage() {
  if (!PAGE_ID) return;
  const id = PAGE_ID, frame = FRAME;
  try {
    const page = await get('/api/dex/token/' + id + '?frame=' + frame);
    if (id === PAGE_ID && frame === FRAME) PAGE = page;
  } catch (e) { if (id === PAGE_ID) PAGE = {error: String(e.message || e)}; }
}
function openToken(id) {
  PAGE_ID = id; PAGE = null; PAGE_SIG = '';
  setView('token');
  loadPage().then(render);
}
let CANDLES = [];
const clock = (ms, frame) => {
  const d = new Date(ms), p = n => String(n).padStart(2, '0');
  return frame === '1d' ? `${p(d.getDate())}.${p(d.getMonth() + 1)}` : frame === '1h' ? `${p(d.getDate())}.${p(d.getMonth() + 1)} ${p(d.getHours())}:00` : `${p(d.getHours())}:${p(d.getMinutes())}`;
};
const W_CHART = 360, PLOT = 280; // the right margin holds prices with many zeros
function chart(page) {
  const scale = page.price_decimals === 18 ? 1n : UNIT;
  CANDLES = (page.candles || []).slice(-60).map(c => ({
    t: c.start_ms, o: num18(big(c.open) * scale), h: num18(big(c.high) * scale), l: num18(big(c.low) * scale), c: num18(big(c.close) * scale), v: big(c.volume_vey)
  }));
  if (!CANDLES.length) return '<div class="vx-empty">No trades yet. The chart starts with the first one.</div>';
  let hi = Math.max(...CANDLES.map(c => c.h)), lo = Math.min(...CANDLES.map(c => c.l));
  const pad = hi === lo ? Math.abs(hi) * 0.05 || 1 : (hi - lo) * 0.08;
  hi += pad; lo = Math.max(0, lo - pad);
  const y = p => 6 + (hi - p) / (hi - lo) * 144;
  const slot = PLOT / Math.max(CANDLES.length, 28), body = Math.max(1.5, slot * 0.68);
  const maxV = CANDLES.reduce((a, c) => (c.v > a ? c.v : a), 1n);
  let out = '';
  [hi, (hi + lo) / 2, lo].forEach(p => {
    out += `<line x1="0" x2="${PLOT}" y1="${y(p)}" y2="${y(p)}" class="vx-grid"/><text x="${PLOT + 4}" y="${y(p) + 3}" class="vx-axis">${sig(p, 3)}</text>`;
  });
  CANDLES.forEach((c, i) => {
    const x = PLOT - (CANDLES.length - i) * slot + slot / 2, cls = c.c >= c.o ? 'vx-cu' : 'vx-cd';
    const top = y(Math.max(c.o, c.c)), height = Math.max(1.2, y(Math.min(c.o, c.c)) - top);
    const vol = Math.max(1, Number(c.v * 1000n / maxV) / 1000 * 34);
    out += `<g class="${cls}"><line x1="${x}" x2="${x}" y1="${y(c.h)}" y2="${y(c.l)}"/><rect x="${x - body / 2}" y="${top}" width="${body}" height="${height}"/><rect class="vx-vol" x="${x - body / 2}" y="${196 - vol}" width="${body}" height="${vol}"/></g>`;
  });
  out += `<text x="0" y="209" class="vx-axis">${clock(CANDLES[0].t, page.frame)}</text><text x="${PLOT}" y="209" text-anchor="end" class="vx-axis">${clock(CANDLES[CANDLES.length - 1].t, page.frame)}</text>`;
  out += '<line id="vx-cross" x1="0" x2="0" y1="4" y2="196" class="vx-cross" style="display:none"/>';
  return `<svg id="vx-svg" viewBox="0 0 ${W_CHART} 212" role="img" aria-label="Price candles and volume">${out}</svg>`;
}
function readout(i) {
  const c = CANDLES[i], el = $('vx-ohlc');
  if (!c || !el) return;
  el.textContent = `${clock(c.t, FRAME)}  O ${sig(c.o)}  H ${sig(c.h)}  L ${sig(c.l)}  C ${sig(c.c)}  Vol ${fmtUnits(c.v, 9, 2)} VEY`;
}
function hoverChart(ev) {
  const svg = $('vx-svg');
  if (!svg || !CANDLES.length) return;
  const box = svg.getBoundingClientRect(), x = (ev.clientX - box.left) / box.width * W_CHART;
  const slot = PLOT / Math.max(CANDLES.length, 28);
  const i = Math.max(0, Math.min(CANDLES.length - 1, Math.floor((x - (PLOT - CANDLES.length * slot)) / slot)));
  const cx = PLOT - (CANDLES.length - i) * slot + slot / 2, cross = $('vx-cross');
  cross.setAttribute('x1', cx); cross.setAttribute('x2', cx); cross.style.display = '';
  readout(i);
}
function shares(page, t) {
  const h = page.holders || {};
  const rows = [
    ['Creator holds now', h.creator_allocation],
    ['Creator chose at launch', page.curve && page.curve.creator_bps != null ? (Number(page.curve.creator_bps) / 100).toFixed(2) + '%' : null],
    ['Largest holder', h.largest_holder], ['Top 5', h.top_5], ['Top 10', h.top_10],
    [onCurve(t) ? 'Still on the curve' : 'Locked at graduation', t.curve ? h.curve_share : null], ['In the pool', h.pool_share], ['Locked pool shares', h.locked_share], ['Burned', h.burned_share]
  ].filter(r => r[1] != null && !(onCurve(t) && (r[0] === 'In the pool' || r[0] === 'Locked pool shares')));
  return rows.map(([label, value]) => {
    const n = /^\d+(\.\d+)?%$/.test(value) ? Math.min(100, parseFloat(value)) : null;
    return `<div class="vx-share"><div class="vx-between"><span>${label}</span><b>${esc(value)}</b></div>${n === null ? '' : `<span class="vx-bar"><i style="width:${n}%"></i></span>`}</div>`;
  }).join('') + (h.note ? `<p class="small mut">${esc(h.note)}</p>` : '');
}
function drawPage() {
  const box = $('vx-page');
  const t = tokOf(PAGE_ID);
  if (!t) { box.innerHTML = '<div class="vx-empty">Loading…</div>'; PAGE_SIG = ''; return; }
  if (!PAGE) { box.innerHTML = '<div class="vx-empty">Loading…</div>'; PAGE_SIG = ''; return; }
  if (PAGE.error) {
    const why = /unknown endpoint/i.test(PAGE.error)
      ? 'The node you are connected to has no chart or holder figures for tokens yet. Swap and Liquidity work as usual.'
      : `This node cannot show the token page: ${esc(PAGE.error)}`;
    box.innerHTML = `<div class="vx-empty">${why}</div>`; PAGE_SIG = ''; return;
  }
  const page = PAGE, m = metaOf(t), mine = tokBal(t.token), price = spot(t);
  const signature = JSON.stringify([page, mine.toString(), metaVer, MY_META.has(fingerprintOf(t))]);
  if (signature === PAGE_SIG) return;
  PAGE_SIG = signature;
  const volume = (page.candles || []).reduce((a, c) => a + big(c.volume_vey), 0n);
  const dec = t.decimals;
  const cap = price * big(t.supply) / 10n ** BigInt(dec);
  const c = page.curve;
  const stats = [['Liquidity', fmtVey(liquidity(t), 2)], ['Volume shown', fmtUnits(volume, 9, 2) + ' VEY'],
    ['Value of all tokens', sig(num18(cap)) + ' VEY'], ['Total supply', fmtUnits(t.supply, dec, 0)]];
  if (onCurve(t)) stats.push(['Real reserve (VEY in the curve)', fmtVey(c.real_vey)], ['Virtual reserve (only sets the price)', fmtVey(c.virtual_vey)]);
  else if (t.pool) stats.push(['VEY in the pool', fmtVey(t.pool.reserve_vey)], [t.symbol + ' in the pool', fmtUnits(t.pool.reserve_tok, dec, 2)]);
  let grad = '';
  if (onCurve(t)) {
    const p = Math.min(100, Number(big(c.real_vey) * 1000n / big(c.graduate_vey)) / 10);
    grad = `<div class="vx-card"><div class="vx-between"><span>On the way to a pool</span><b>${p.toFixed(1)}%</b></div><span class="vx-bar vx-bar-lg"><i style="width:${p}%"></i></span><p class="small mut">At ${fmtVey(c.graduate_vey)} the curve becomes a pool at the same price and its shares are locked for ever. Tokens the pool does not need stay locked too.</p></div>`;
  } else if (c && c.graduated) grad = '<div class="vx-card"><b class="vx-up">Graduated.</b> <span class="mut">Trades now go through the pool. The pool shares and the tokens it did not need are locked for ever.</span></div>';
  const trades = (page.trades || []).slice(0, 20).map(x => `<tr><td>${new Date(x.time_ms).toLocaleTimeString('en-GB')}</td><td class="${x.buy ? 'vx-up' : 'vx-bad'}">${x.buy ? 'Buy' : 'Sell'}</td><td>${fmtUnits(x.vey, 9, 3)}</td><td>${fmtUnits(x.tok, dec, 2)}</td><td>${sig(num18(priceE18(x.vey, x.tok, dec)))}</td></tr>`).join('');
  const rules = [];
  if (c) {
    rules.push('Fixed supply. No minting, no admin key, no way to freeze it.');
    rules.push(Number(c.max_trade_bps) > 0 ? `One trade is limited to ${(Number(c.max_trade_bps) / 100).toFixed(2)}% of the reserve.` : 'No limit on the size of one trade.');
    rules.push(c.sniper ? (Number(c.sniper_blocks_left) > 0 ? `Early limit is on for ${c.sniper_blocks_left} more blocks: at most 2% per wallet.` : 'Early limit of 2% per wallet applied to the first 6 blocks.') : 'No early limit.');
  }
  const hasMarket = onCurve(t) || !!t.pool;
  const upload = MY_META.has(fingerprintOf(t)) ? '<button type="button" class="btn sec block" data-upload>Save picture and text on this node</button>' : '';
  box.innerHTML = `
    <div class="vx-token-head">${avatar(t, true)}<div style="min-width:0"><div class="vx-row-top"><b>${esc(t.symbol)}</b>${badges(t)}</div><small class="mut">${esc(t.name)}</small></div></div>
    <div class="vx-price">${price > 0n ? sig(num18(price)) : '—'} <small>VEY</small> <span class="${upDown(page.change_bps)}">${pct(page.change_bps)}</span>${page.change_bps == null ? '' : ' <small>24h</small>'}</div>
    <div class="vx-card">
      <div class="vx-chips">${['1m', '5m', '1h', '1d'].map(f => `<button type="button" data-frame="${f}" class="${f === FRAME ? 'on' : ''}">${f}</button>`).join('')}</div>
      <div class="vx-ohlc" id="vx-ohlc"></div>
      <div class="vx-chart">${chart(page)}</div>
    </div>
    ${hasMarket ? `<div class="vx-two"><button type="button" class="btn vx-buy" data-trade="buy">Buy ${esc(t.symbol)}</button><button type="button" class="btn vx-sell" data-trade="sell" ${mine > 0n ? '' : 'disabled'}>Sell</button></div>` : ''}
    ${mine > 0n ? `<div class="vx-card vx-between"><span>You hold</span><span style="text-align:right"><b>${fmtUnits(mine, dec, 4)} ${esc(t.symbol)}</b><br><small class="mut">about ${fmtVey(mine * price / 10n ** BigInt(dec) / UNIT)}</small></span></div>` : ''}
    ${grad}
    <div class="vx-stats">${stats.map(([a, b]) => `<div><small>${esc(a)}</small><b>${esc(b)}</b></div>`).join('')}</div>
    ${m && (m.description || m.links.length) ? `<div class="vx-card"><h4 class="vx-h">About</h4><p class="vx-wrap">${esc(m.description)}</p>${m.links.map(u => `<a class="vx-ext" href="${esc(u)}" target="_blank" rel="noopener noreferrer nofollow">${esc(u)}</a>`).join('')}<p class="small mut">Written by the creator. Not checked by anyone.</p></div>` : ''}
    ${upload}
    <div class="vx-card"><h4 class="vx-h">Who holds it</h4>${shares(page, t)}</div>
    <div class="vx-card"><h4 class="vx-h">Trades</h4>${trades ? `<div class="vx-scroll"><table><tr><th>Time</th><th></th><th>VEY</th><th>${esc(t.symbol)}</th><th>Avg price</th></tr>${trades}</table></div><p class="small mut">Newest first. The node keeps the last ${page.trades_keep_max} trades of a token.</p>` : '<p class="small mut">No trades yet.</p>'}</div>
    ${rules.length ? `<div class="vx-card"><h4 class="vx-h">Rules</h4><ul class="vx-rules">${rules.map(r => `<li>${esc(r)}</li>`).join('')}</ul></div>` : ''}
    <p class="small mut">Pairs with SOL, BTC, ETH, BNB, USDT and USDC are not live. This token is priced in VEY only.</p>`;
  if (CANDLES.length) readout(CANDLES.length - 1);
  const svg = $('vx-svg');
  if (svg) { svg.onpointermove = hoverChart; svg.onpointerdown = hoverChart; }
}

async function uploadMeta(fingerprint) {
  const text = MY_META.get(fingerprint);
  if (!text) return true;
  for (let i = 0; i < 4; i++) {
    try {
      await H.post('/api/dex/meta', text);
      META.set(fingerprint, cleanMeta(JSON.parse(text)));
      MY_META.delete(fingerprint); metaVer++;
      return true;
    } catch (_) { await sleep(2000); }
  }
  return false;
}

// ---------- create ----------
const PRESETS = {
  meme: {sup: '1000000000', dec: '6', share: '0', max: '0', sniper: true},
  fair: {sup: '1000000', dec: '9', share: '0', max: '10', sniper: true},
  utility: {sup: '10000000', dec: '8', share: '20', max: '0', sniper: false}
};
function setPreset(name) {
  PRESET = name;
  const p = PRESETS[name];
  $('cv-sup').value = p.sup; $('cv-dec').value = p.dec; $('cv-share').value = p.share; $('cv-max').value = p.max; $('cv-sniper').checked = p.sniper;
  $('t-dex').querySelectorAll('[data-preset]').forEach(b => b.classList.toggle('on', b.dataset.preset === name));
  drawCreate();
}
function launchForm() {
  const f = {
    name: $('cv-name').value.trim(), symbol: $('cv-sym').value.trim().toUpperCase(), description: $('cv-desc').value.trim(),
    links: [$('cv-link1').value.trim(), $('cv-link2').value.trim()].filter(Boolean),
    sniper: $('cv-sniper').checked, image: PICTURE
  };
  const supText = $('cv-sup').value.replace(/[\s,]/g, ''), decText = $('cv-dec').value.trim();
  const share = Number($('cv-share').value.replace(',', '.') || '0'), max = Number($('cv-max').value.replace(',', '.') || '0');
  if (!f.name) return {...f, error: 'Give your token a name.'};
  if (new TextEncoder().encode(f.name).length > 64) return {...f, error: 'The name is too long.'};
  if (!/^[A-Z0-9]{2,12}$/.test(f.symbol)) return {...f, error: 'Ticker: 2 to 12 Latin letters or digits.'};
  if (f.links.some(u => !/^https:\/\/[^\s"'<>\\]+$/.test(u))) return {...f, error: 'A link must start with https:// and have no spaces.'};
  if (!/^\d+$/.test(decText) || Number(decText) > 18) return {...f, error: 'Decimals: 0 to 18.'};
  f.dec = Number(decText);
  if (!/^\d+$/.test(supText) || /^0+$/.test(supText)) return {...f, error: 'Total supply: a whole number above 0.'};
  f.supply = BigInt(supText) * 10n ** BigInt(f.dec);
  if (f.supply > U64) return {...f, error: 'That supply is too large for these decimals.'};
  if (!(share >= 0 && share <= 99.99)) return {...f, error: 'Your share: 0 to 99.99%. Some tokens must stay on the curve.'};
  if (!(max >= 0 && max <= 100)) return {...f, error: 'Max one trade: 0 (no limit) to 100%.'};
  f.creatorBps = Math.round(share * 100); f.maxBps = Math.round(max * 100); f.share = share; f.max = max;
  return f;
}
let CREATE_ACTION = null;
function drawCreate() {
  // !! matters: a node without price curves sends no `curve_enabled`, and toggle(name, undefined) flips on every repaint.
  const curve = !DEX || !!DEX.curve_enabled;
  $('vx-nocurve').classList.toggle('hidden', curve);
  $('vx-launch').classList.toggle('hidden', !curve);
  if (!curve) return;
  const f = launchForm(), fee = feeVey(), seed = big(DEX && DEX.curve_seed_vey);
  const same = DEX && f.symbol && DEX.tokens.some(t => t.symbol === f.symbol);
  const lines = [
    ['You pay', fmtUnits(seed + fee, 9, 9) + ' VEY'],
    ['of which into the token\'s reserve', fmtVey(seed)],
    ['and network fee', fmtUnits(fee, 9, 9) + ' VEY'],
    ['Total supply', f.supply ? fmtUnits(f.supply, f.dec, 0) : '—'],
    ['Your share, visible to everyone', f.error && f.share === undefined ? '—' : (f.share || 0) + '%'],
    ['Max one trade', f.max ? f.max + '%' : 'no limit'],
    ['Early limit', f.sniper ? 'on' : 'off']
  ];
  if (DEX && f.supply && f.creatorBps !== undefined) {
    const left = f.supply * BigInt(10000 - f.creatorBps) / 10000n;
    lines.push(['Starting price', sig(num18(priceE18(DEX.curve_virtual_vey, left, f.dec))) + ' VEY']);
  }
  $('cv-review').innerHTML = lines.map(([a, b]) => `<div><span>${esc(a)}</span><b>${esc(b)}</b></div>`).join('');
  const off = label => ({label, run: null});
  let a;
  if (down) a = off('Node not answering');
  else if (!DEX) a = off('Loading…');
  else if (busy) a = off('Waiting for the block…');
  else if (f.error) a = {label: 'Fill in the token', why: f.name || f.symbol ? f.error : '', run: null};
  else if (availVey() < seed + fee) {
    const short = seed + fee - availVey() + 100n * fee;
    if (PRIV >= short + fee) a = {label: `Move ${fmtVey(short)} to trading balance`, why: 'Your VEY is private. It moves to your public balance first (one block).', run: () => moveToPublic(short)};
    else if (FAUCET) a = {label: 'Get 20 test VEY', run: testCoins};
    else a = off('Not enough VEY');
  } else a = {label: 'Launch ' + f.symbol, run: () => launch(f)};
  if (!a.why && same) a.why = `Another token already uses ${f.symbol}. Buyers may mix them up.`;
  CREATE_ACTION = a;
  const why = $('cv-why');
  why.textContent = a.why || ''; why.classList.toggle('hidden', !a.why);
  const go = $('cv-go');
  go.textContent = a.label; go.disabled = !a.run;
}
async function launch(f) {
  let text = '', fingerprint = '';
  if (f.description || f.links.length || f.image) {
    const bundle = {v: 1};
    if (f.description) bundle.description = f.description;
    if (f.links.length) bundle.links = f.links;
    if (f.image) bundle.image = f.image;
    text = JSON.stringify(bundle);
    fingerprint = await sha256(new TextEncoder().encode(text));
    MY_META.set(fingerprint, text);
  }
  let token = '';
  const done = await send('Launch ' + f.symbol, (nonce, W) => {
    const made = JSON.parse(W.build_curve_create(f.symbol, f.name, f.dec, f.supply.toString(), fingerprint, f.creatorBps, f.sniper, f.maxBps, plain(feeVey(), 9), nonce));
    token = made.token;
    return made.tx;
  });
  if (!done) return;
  const saved = fingerprint ? await uploadMeta(fingerprint) : true;
  toast(saved ? 'ok' : 'warn', f.symbol + ' is live', saved ? 'Anyone can trade it now.' : 'The token is live, but the picture and text are not saved yet. Use the button on its page.');
  ['cv-name', 'cv-sym', 'cv-desc', 'cv-link1', 'cv-link2', 'cv-file'].forEach(id => { $(id).value = ''; });
  PICTURE = ''; drawPicture();
  SEL = token;
  openToken(token);
}
function drawPicture() {
  const box = $('vx-pic-box');
  box.style.backgroundImage = PICTURE ? `url("${PICTURE}")` : '';
  box.querySelector('span').classList.toggle('hidden', !!PICTURE);
}
// The picture is cut square, made small and stored as text next to the description.
async function readPicture(file) {
  const bitmap = await createImageBitmap(file);
  const side = Math.min(bitmap.width, bitmap.height), canvas = document.createElement('canvas');
  for (const size of [160, 128, 96]) {
    canvas.width = canvas.height = size;
    canvas.getContext('2d').drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, size, size);
    for (const quality of [0.85, 0.65, 0.45]) {
      let url = canvas.toDataURL('image/webp', quality);
      if (!url.startsWith('data:image/webp')) url = canvas.toDataURL('image/jpeg', quality);
      if (url.length <= 40000) return url;
    }
  }
  throw new Error('This picture cannot be made small enough. Try another one.');
}

// ---------- liquidity ----------
const lockBlocks = days => Math.round(days * 86400000 / (DEX.block_time_ms || 5000));
let POOLS_SIG = '';
function drawLiquidity() {
  if (!DEX) return;
  const signature = JSON.stringify([DEX.tokens, POS, TOK, DEX.enabled, metaVer, Math.floor(Number(DEX.height) / 12)]);
  if (signature !== POOLS_SIG) {
    POOLS_SIG = signature;
    $('dx-pos-list').innerHTML = POS.map(p => {
      const t = tokOf(p.token);
      if (!t || !t.pool) return '';
      const locked = Number(p.locked_until || 0) > Number(DEX.height) ? big(p.locked_shares) : 0n;
      const free = big(p.shares) > locked ? big(p.shares) - locked : 0n;
      return `<div class="vx-card"><div class="vx-between"><b>${esc(t.symbol)} / VEY</b><span class="vx-tag">${(Number(p.shares) / Number(p.of_total) * 100).toFixed(2)}% of the pool</span></div>
        <p class="small mut">Worth about ${fmtVey(p.vey_value)} + ${fmtUnits(p.token_value, t.decimals, 4)} ${esc(t.symbol)}</p>
        ${locked > 0n ? `<p class="small mut">${(Number(locked) / Number(p.of_total) * 100).toFixed(2)}% of the pool is locked for about ${ago(Number(p.locked_until) - Number(DEX.height))} (until block ${Number(p.locked_until).toLocaleString('en-US')}).</p>` : ''}
        <div class="vx-two"><button type="button" class="btn sec" data-form="remove" data-token="${esc(p.token)}" ${free > 0n ? '' : 'disabled'}>Take out</button>
        ${DEX.launch_enabled ? `<button type="button" class="btn sec" data-form="lock" data-token="${esc(p.token)}" ${free > 0n ? '' : 'disabled'}>Lock</button>` : ''}</div></div>`;
    }).join('') || '<div class="vx-empty">You have not added liquidity yet.</div>';
    const pools = DEX.tokens.filter(t => t.pool).sort(byActivity);
    const open = DEX.tokens.filter(t => !t.pool && !onCurve(t) && tokBal(t.token) > 0n);
    $('dx-pools-list').innerHTML = pools.map(t => `<div class="vx-card vx-between">${avatar(t, true)}<div style="flex:1;min-width:0"><b>${esc(t.symbol)} / VEY</b><br><small class="mut">${fmtVey(t.pool.reserve_vey, 2)} + ${fmtUnits(t.pool.reserve_tok, t.decimals, 2)} ${esc(t.symbol)}</small></div><button type="button" class="btn sec" data-form="add" data-token="${esc(t.token)}">Add</button></div>`).join('')
      + open.map(t => `<div class="vx-card vx-between">${avatar(t, true)}<div style="flex:1;min-width:0"><b>${esc(t.symbol)}</b><br><small class="mut">No pool yet</small></div><button type="button" class="btn sec" data-form="create" data-token="${esc(t.token)}">Open pool</button></div>`).join('')
      || '<div class="vx-empty">No pools yet. A token on the curve gets its pool by itself when it graduates.</div>';
  }
  previewForm();
}
const freeShares = token => {
  const p = POS.find(x => x.token === token);
  if (!p) return 0n;
  const locked = Number(p.locked_until || 0) > Number(DEX.height) ? big(p.locked_shares) : 0n;
  return big(p.shares) > locked ? big(p.shares) - locked : 0n;
};
function openForm(mode, token) {
  const t = tokOf(token);
  if (!t) return;
  FORM = {mode, token};
  const titles = {create: `Open the ${t.symbol} / VEY pool`, add: `Add to ${t.symbol} / VEY`, lock: `Lock ${t.symbol} / VEY shares`, remove: `Take out of ${t.symbol} / VEY`};
  $('dx-form-title').textContent = titles[mode];
  const amount = (id, label) => `<label for="${id}">${esc(label)}</label><input id="${id}" inputmode="decimal" placeholder="0" autocomplete="off">`;
  const percent = '<div class="vx-chips"><button type="button" data-part="25">25%</button><button type="button" data-part="50">50%</button><button type="button" data-part="100">All</button></div>';
  let html = '';
  if (mode === 'create') html = '<p class="small mut">The first deposit sets the price. At least 1 VEY. A very small part of the shares stays locked for ever.</p>' + amount('dx-f-vey', 'VEY') + amount('dx-f-tok', t.symbol);
  else if (mode === 'add') html = '<p class="small mut">Both sides go in at the pool\'s current price.</p>' + amount('dx-f-vey', 'VEY');
  else if (mode === 'remove') html = amount('dx-f-pct', 'How much of your share to take out (%)') + percent;
  else html = '<p class="small mut">Locked shares cannot be taken out before the end. It shows buyers you will not pull the liquidity. A lock cannot be undone.</p>' + amount('dx-f-pct', 'How much of your share to lock (%)') + percent + amount('dx-f-days', 'For how many days');
  $('dx-form-body').innerHTML = html + '<div class="vx-lines" id="dx-f-preview"></div><button type="button" class="btn block vx-cta" id="dx-f-go"></button>';
  if (mode === 'lock') $('dx-f-days').value = '30';
  $('dx-form-body').querySelectorAll('input').forEach(i => { i.oninput = previewForm; });
  $('dx-form-body').querySelectorAll('[data-part]').forEach(b => { b.onclick = () => { $('dx-f-pct').value = b.dataset.part; previewForm(); }; });
  $('dx-f-go').onclick = () => { if (FORM && FORM.run) FORM.run(); };
  $('dx-form').classList.remove('hidden');
  previewForm();
  $('dx-form').scrollIntoView({behavior: 'smooth', block: 'nearest'});
}
function closeForm() { FORM = null; $('dx-form').classList.add('hidden'); }
function previewForm() {
  if (!FORM || !DEX || !$('dx-f-go')) return;
  const t = tokOf(FORM.token);
  if (!t) return closeForm();
  const p = t.pool, fee = feeVey(), id = FORM.token, dec = t.decimals, sym = t.symbol, feeText = plain(fee, 9);
  const s = v => v.toString();
  let lines = [], why = '', label = '', run = null, needVey = fee;
  if (FORM.mode === 'create') {
    const v = parseUnits($('dx-f-vey').value, 9), k = parseUnits($('dx-f-tok').value, dec);
    label = 'Open the pool';
    if (p) why = 'This pool is already open. Close this and use Add.';
    else if (v === null || k === null || v <= 0n || k <= 0n) why = `Enter both amounts. You hold ${fmtUnits(tokBal(id), dec, 4)} ${sym}.`;
    else if (v < big(DEX.min_pool_vey)) why = `At least ${fmtVey(DEX.min_pool_vey)}.`;
    else if (k > tokBal(id)) why = `You hold only ${fmtUnits(tokBal(id), dec, 4)} ${sym}.`;
    else {
      needVey = v + fee;
      lines = [['First price', `1 ${sym} = ${sig(num18(priceE18(v, k, dec)))} VEY`], ['Network fee', feeText + ' VEY']];
      run = () => act(`Open ${sym} / VEY pool`, (n, W) => W.build_pool_create(id, s(v), s(k), feeText, n));
    }
  } else if (!p) why = 'This pool is not there.';
  else if (FORM.mode === 'add') {
    const v = parseUnits($('dx-f-vey').value, 9);
    label = 'Add liquidity';
    if (v === null || v <= 0n) why = 'Enter a VEY amount.';
    else {
      const need = (v * big(p.reserve_tok) + big(p.reserve_vey) - 1n) / big(p.reserve_vey);
      const got = v * big(p.shares) / big(p.reserve_vey);
      needVey = v + fee;
      lines = [[`${sym} also goes in`, `${fmtUnits(need, dec, 6)} ${sym}`], ['Your part of the pool after', (Number(got) / Number(big(p.shares) + got) * 100).toFixed(2) + '%'], ['Network fee', feeText + ' VEY']];
      if (need > tokBal(id)) why = `Not enough ${sym}: you hold ${fmtUnits(tokBal(id), dec, 4)}.`;
      else if (got <= 0n) why = 'Amount too small.';
      else run = () => act(`Add to ${sym} / VEY`, (n, W) => W.build_pool_add(id, s(v), s(need * 102n / 100n + 1n), s(got * 98n / 100n), feeText, n));
    }
  } else {
    const pct = parseUnits($('dx-f-pct').value.replace(',', '.'), 2), free = freeShares(id);
    const sh = pct === null || pct > 10000n ? 0n : free * pct / 10000n;
    label = FORM.mode === 'lock' ? 'Lock' : 'Take out';
    if (free <= 0n) why = 'All of your share in this pool is locked.';
    else if (pct === null || pct <= 0n || pct > 10000n) why = 'Enter a percentage from 0.01 to 100.';
    else if (sh <= 0n) why = 'Amount too small.';
    else if (FORM.mode === 'remove') {
      const v = sh * big(p.reserve_vey) / big(p.shares), k = sh * big(p.reserve_tok) / big(p.shares);
      lines = [['You receive about', `${fmtVey(v)} + ${fmtUnits(k, dec, 4)} ${sym}`], ['Network fee', feeText + ' VEY']];
      run = () => act(`Take out of ${sym} / VEY`, (n, W) => W.build_pool_remove(id, s(sh), s(v * 98n / 100n), s(k * 98n / 100n), feeText, n));
    } else {
      const days = Number($('dx-f-days').value.replace(',', '.'));
      if (!(days > 0) || lockBlocks(days) > Number(DEX.lock_max_ahead || 0)) why = 'Enter a number of days.';
      else {
        const until = Number(DEX.height) + 2 + lockBlocks(days);
        lines = [['Locks', `${(Number(sh) / Number(p.shares) * 100).toFixed(2)}% of the pool`], ['Locked until', `block ${until.toLocaleString('en-US')} (about ${days} days)`], ['Network fee', feeText + ' VEY']];
        run = () => act(`Lock ${sym} / VEY shares`, (n, W) => W.build_pool_lock(id, s(sh), String(until), feeText, n));
      }
    }
  }
  if (run && availVey() < needVey) {
    const short = needVey - availVey() + 100n * fee;
    if (PRIV >= short + fee) { label = `Move ${fmtVey(short)} to trading balance`; why = 'This uses your public balance. Your private VEY moves there first.'; run = () => moveToPublic(short); }
    else { why = 'Not enough VEY.'; run = null; }
  }
  if (down) { run = null; why = 'The node is not answering.'; }
  FORM.run = run;
  $('dx-f-preview').innerHTML = lines.map(([a, b]) => `<div><span>${esc(a)}</span><b>${esc(b)}</b></div>`).join('');
  $('dx-f-why').textContent = why; $('dx-f-why').classList.toggle('hidden', !why);
  $('dx-f-go').textContent = label; $('dx-f-go').disabled = !run || busy;
}
async function act(title, build) { if (await send(title, build)) closeForm(); }

// ---------- buy with a lock ----------
let SECRET = '', HASH = '';
const lockReady = () => !!(wallet() && typeof wallet().build_htlc_create === 'function');
function note(text, bad) { const e = $('dx-buy-note'); e.textContent = text || ''; e.style.color = bad ? '#ffb4b4' : ''; }
function bindLock() {
  const is64 = s => /^[0-9a-f]{64}$/.test(s);
  const value = id => $(id).value.trim().toLowerCase();
  const feeText = () => plain(feeVey(), 9);
  $('dx-sell-secret').onclick = async () => {
    const raw = new Uint8Array(32); crypto.getRandomValues(raw);
    SECRET = hex(raw); HASH = await sha256(raw);
    $('dx-sell-hash').textContent = 'Fingerprint for the buyer: ' + HASH;
    note('Your secret, write it down and keep it: ' + SECRET + '. Send only the fingerprint. Reloading the page forgets the secret.');
  };
  $('dx-buy-claim').onclick = () => {
    const id = value('dx-buy-id'), secret = value('dx-buy-secret-in');
    if (!lockReady()) return note('This wallet version cannot sign a lock.', true);
    if (!is64(id)) return note('The lock id has 64 characters (0-9, a-f).', true);
    if (!is64(secret)) return note('The secret has 64 characters (0-9, a-f).', true);
    note(''); send('Take the VEY', (n, W) => W.build_htlc_claim(id, secret, feeText(), n));
  };
  $('dx-sell-go').onclick = () => {
    const to = value('dx-sell-to'), amt = parseUnits($('dx-sell-amt').value, 9);
    if (!lockReady()) return note('This wallet version cannot sign a lock.', true);
    if (!is64(HASH)) return note('Make a secret first.', true);
    if (!is64(to)) return note('The buyer account has 64 characters (0-9, a-f).', true);
    if (amt === null || amt <= 0n) return note('Enter how much VEY to lock.', true);
    if (!DEX) return note('The node is not answering.', true);
    const refund = Number(DEX.height) + 600, hash = HASH;
    send('Lock VEY', (n, W) => {
      $('dx-sell-id').textContent = 'Lock id for the buyer: ' + W.htlc_id(n) + '. It ends at block ' + refund + '.';
      return W.build_htlc_create(to, amt.toString(), 'sha256', hash, BigInt(refund), feeText(), n);
    });
  };
  $('dx-sell-back').onclick = () => {
    const id = value('dx-sell-back-id');
    if (!lockReady()) return note('This wallet version cannot sign a lock.', true);
    if (!is64(id)) return note('The lock id has 64 characters (0-9, a-f).', true);
    note(''); send('Take the lock back', (n, W) => W.build_htlc_refund(id, feeText(), n));
  };
}

// ---------- wiring ----------
function onClick(ev) {
  const el = ev.target.closest('button');
  if (ev.target === $('vx-sheet')) return closePicker();
  if (!el || el.disabled) return;
  const d = el.dataset;
  if (d.dx) setView(d.dx);
  else if (d.open) openToken(d.open);
  else if (d.pick) { SEL = d.pick; CONFIRM = ''; closePicker(); drawSwap(); }
  else if (d.sort) { SORT = d.sort; el.parentNode.querySelectorAll('button').forEach(b => b.classList.toggle('on', b === el)); drawList(); }
  else if (d.frame) { FRAME = d.frame; PAGE = PAGE && {...PAGE, candles: [], frame: FRAME}; PAGE_SIG = ''; loadPage().then(render); }
  else if (d.trade) { SEL = PAGE_ID; BUY = d.trade === 'buy'; $('dx-amt').value = ''; setView('swap'); }
  else if (d.preset) setPreset(d.preset);
  else if (d.form) openForm(d.form, d.token);
  else if (d.back !== undefined) setView('tokens');
  else if (d.upload !== undefined) { const t = tokOf(PAGE_ID); uploadMeta(fingerprintOf(t)).then(ok => { toast(ok ? 'ok' : 'bad', 'Picture and text', ok ? 'Saved.' : 'The node did not take it. Try again later.'); PAGE_SIG = ''; render(); }); }
}

export function initDex(hooks) {
  H = hooks;
  const root = $('t-dex');
  if (!root) return;
  root.innerHTML = SKELETON;
  root.addEventListener('click', onClick);
  bindLock();
  initBtc(root.querySelector('[data-view="btc"]'), {getWallet: H.getWallet, api: H.api, esc: H.esc, minFee: H.minFee, endpoint: H.endpoint, sync: H.sync, get, send, moveToPublic});
  const amt = $('dx-amt');
  amt.oninput = () => { amt.value = amt.value.replace(',', '.'); CONFIRM = ''; drawSwap(); };
  $('dx-slip').onchange = () => { SLIP = Number($('dx-slip').value); drawSwap(); };
  $('dx-arrow').onclick = () => { BUY = !BUY; amt.value = ''; CONFIRM = ''; drawSwap(); };
  $('dx-max').onclick = () => { amt.value = maxInput(); CONFIRM = ''; drawSwap(); };
  $('dx-in-chip').onclick = () => { if (!BUY) openPicker(); };
  $('dx-out-chip').onclick = () => { if (BUY) openPicker(); };
  $('dx-swap-go').onclick = () => { if (ACTION && ACTION.run && !busy) ACTION.run(); };
  $('vx-to-page').onclick = () => openToken(SEL);
  $('vx-search').oninput = drawList;
  $('vx-pick-search').oninput = drawPicker;
  $('vx-sheet-close').onclick = closePicker;
  $('vx-toast-close').onclick = () => $('vx-toast').classList.add('hidden');
  $('dx-f-close').onclick = closeForm;
  $('cv-go').onclick = () => { if (CREATE_ACTION && CREATE_ACTION.run && !busy) CREATE_ACTION.run(); };
  $('cv-more').onclick = () => { const hidden = $('cv-adv').classList.toggle('hidden'); $('cv-more').setAttribute('aria-expanded', hidden ? 'false' : 'true'); };
  ['cv-name', 'cv-sym', 'cv-desc', 'cv-link1', 'cv-link2', 'cv-sup', 'cv-dec', 'cv-share', 'cv-max'].forEach(id => { $(id).oninput = drawCreate; });
  $('cv-sym').oninput = () => { $('cv-sym').value = $('cv-sym').value.toUpperCase().replace(/[^A-Z0-9]/g, ''); drawCreate(); };
  $('cv-sniper').onchange = drawCreate;
  $('cv-file').onchange = async () => {
    const file = $('cv-file').files && $('cv-file').files[0];
    PICTURE = '';
    if (file) { try { PICTURE = await readPicture(file); } catch (e) { toast('bad', 'Picture', e.message || 'This file is not a picture.'); } }
    drawPicture();
  };
  const p = PRESETS[PRESET];
  $('cv-sup').value = p.sup; $('cv-dec').value = p.dec; $('cv-share').value = p.share; $('cv-max').value = p.max; $('cv-sniper').checked = p.sniper;
  setInterval(() => {
    if (!root.classList.contains('on') || document.hidden || !wallet()) return;
    load();
  }, 4000);
}

export function dexEnter() {
  if (!$('vx-toast')) return;
  setView(VIEW);
  // A faucet exists on test chains only; the button for it is never offered on mainnet.
  load().then(() => get('/api/faucet')).then(f => { FAUCET = !!(f && f.enabled) && !!DEX && DEX.chain_id !== 'veylon-mainnet'; render(); }).catch(() => { FAUCET = false; });
}
export function dexAfterSync() {
  const root = $('t-dex');
  if (root && root.classList.contains('on') && wallet() && !busy && Date.now() - lastLoad > 1500) load();
}
