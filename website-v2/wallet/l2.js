// Veylon L2 tab (testnet): balance, test coins, send, proof against the root anchored on L1.
// Signs locally with the wallet's post-quantum account key (W.sign_l2_tx in veylon-wasm).
const $ = id => document.getElementById(id);
let H = null;
let INFO = null;
let ACC = null;
let busy = false;

const esc = s => H.esc(String(s == null ? '' : s));
const fmt = v => { v = BigInt(v); const w = v / 1000000000n, f = (v % 1000000000n).toString().padStart(9, '0').slice(0, 4).replace(/0+$/, ''); return w.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (f ? '.' + f : ''); };
function units(text) {
  const s = String(text || '').trim();
  if (!/^\d*(\.\d{0,9})?$/.test(s) || s === '' || s === '.') return null;
  const [w, f = ''] = s.split('.');
  return BigInt(w || '0') * 1000000000n + BigInt((f + '000000000').slice(0, 9));
}
const msg = (m, bad) => { const e = $('l2-msg'); e.textContent = m || ''; e.className = 'notice ' + (bad ? 'err' : 'ok') + (m ? '' : ' hidden'); };

async function refresh() {
  const W = H.getWallet(); if (!W) return;
  try {
    INFO = await H.api('/api/l2');
  } catch (e) { INFO = null; }
  const st = $('l2-status');
  if (!INFO || !INFO.enabled) {
    st.textContent = 'No L2 sequencer on this node';
    $('l2-body').classList.add('hidden');
    $('l2-off').classList.remove('hidden');
    return;
  }
  $('l2-off').classList.add('hidden'); $('l2-body').classList.remove('hidden');
  ACC = await H.api('/api/l2/account/' + W.account_id());
  const pend = INFO.pending ? ` \u00b7 ${INFO.pending} waiting` : '';
  st.textContent = `Testnet L2 \u00b7 height ${INFO.l2_height}${pend} \u00b7 ` + (INFO.l1_matches ? 'root anchored on L1' : 'anchoring...');
  $('l2-bal').textContent = fmt(ACC.balance) + ' L2 VEY';
  const pr = ACC.proof;
  $('l2-proof').textContent = pr ? (pr.verifies && pr.root_is_on_l1 ? 'Your balance is proven against the root stored on L1.' : pr.verifies ? 'Proof is valid; the newest root is not on L1 yet.' : 'Proof does not verify.') : 'No balance yet: take test coins below.';
  const lim = INFO.limits || {};
  $('l2-limits').textContent = `One L1 data blob holds about ${lim.txs_per_batch} signed transactions (${lim.tx_bytes} bytes each).`;
  $('l2-fee').textContent = 'Fee on L2: none for you. The sequencer pays the L1 anchor fee (test coins).';
}

async function send(kind) {
  if (busy) return;
  const W = H.getWallet(); if (!W || !INFO) return;
  const amt = units($('l2-amt').value);
  if (amt === null || amt === 0n) return msg('Enter an amount above 0.', true);
  const to = $('l2-to').value.trim().toLowerCase();
  if (kind === 'transfer' && !/^[0-9a-f]{64}$/.test(to)) return msg('The receiver must be a 64-character account id.', true);
  busy = true; msg('');
  try {
    ACC = await H.api('/api/l2/account/' + W.account_id());
    const tx = W.sign_l2_tx(INFO.rollup, kind, to || '', amt.toString(), BigInt(ACC.next_nonce));
    const r = await H.post('/api/l2/tx', tx);
    msg(`${kind === 'transfer' ? 'Sent' : 'Withdrawal queued'} on L2. ${r.note || ''}`);
    $('l2-amt').value = '';
    setTimeout(refresh, 4000);
  } catch (e) { msg(e.message || String(e), true); }
  busy = false;
}

export function initL2(hooks) {
  H = hooks;
  $('l2-send').onclick = () => send('transfer');
  $('l2-withdraw').onclick = () => send('withdraw');
  $('l2-drip').onclick = async () => {
    if (busy) return; busy = true; msg('');
    try { const r = await H.post('/api/l2/faucet', {account: H.getWallet().account_id()}); msg(`${fmt(r.amount)} L2 test coins are on the way.`); setTimeout(refresh, 5000); }
    catch (e) { msg(e.message || String(e), true); }
    busy = false;
  };
  $('l2-self').onclick = () => { $('l2-to').value = H.getWallet().account_id(); };
}
export function l2Enter() { refresh(); }
export function l2AfterSync() { const p = $('t-l2'); if (p && p.classList.contains('on') && H && H.getWallet() && !busy) refresh(); }
