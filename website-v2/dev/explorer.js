'use strict';
devShell('explorer.html');
(function explorer() {
  const $ = id => document.getElementById(id);
  const esc = v => veyEsc(v == null ? '' : String(v));
  const short = h => { h = String(h || ''); return h.length > 20 ? h.slice(0, 10) + '…' + h.slice(-6) : h; };
  const link = (q, text) => `<a href="?q=${encodeURIComponent(q)}" data-q="${esc(q)}">${esc(text)}</a>`;
  const vey = v => (Number(v || 0) / 1e9).toLocaleString('en-US', {maximumFractionDigits: 6}) + ' tVEY';
  const num = n => Number(n || 0).toLocaleString('en-US');
  const msg = (t, bad) => { $('x-msg').textContent = t || ''; $('x-msg').className = 'small' + (bad ? ' err' : ''); };
  const KIND = {coinbase: 'mining reward', transfer: 'transfer', shielded: 'shielded', unshield: 'unshield', handle_claim: 'short name', htlc_create: 'HTLC lock', htlc_claim: 'HTLC claim', htlc_refund: 'HTLC refund', l2_commit: 'rollup update'};
  const kind = k => KIND[k] || String(k || '').replace(/_/g, ' ');
  const VEY_KEYS = ['fee', 'public_amount', 'coinbase_total', 'public_stake_amount', 'balance', 'available', 'price'];
  const LINK_KEYS = ['parent', 'tip', 'from_account', 'to_account', 'account_id'];

  function cell(k, v, o) {
    if (v == null) return '<span class="mut">none</span>';
    if (k === 'timestamp_ms') return esc(new Date(Number(v)).toISOString().replace('T', ' ').slice(0, 19) + ' UTC') + ' <span class="mut">(' + esc(devAgo(v)) + ')</span>';
    if (k === 'height') return link(String(v), num(v));
    if (VEY_KEYS.includes(k) || (k === 'amount' && o && o.kind === 'transfer')) return esc(vey(v));
    if (k === 'output_amounts') return esc(v.map(vey).join(', '));
    if (LINK_KEYS.includes(k)) return `<span class="hash">${link(v, v)}</span>`;
    if (typeof v === 'object') return `<span class="hash">${esc(JSON.stringify(v))}</span>`;
    return `<span class="hash">${esc(v)}</span>`;
  }
  const table = o => '<table>' + Object.entries(o).filter(([k]) => k !== 'txs').map(([k, v]) => `<tr><th>${esc(k === 'height' ? 'block' : k.replace(/_/g, ' '))}</th><td>${cell(k, v, o)}</td></tr>`).join('') + '</table>';

  function show(title, body) {
    const d = $('x-detail'); d.classList.remove('hidden');
    d.innerHTML = `<div class="row" style="justify-content:space-between"><h3 style="margin:0">${esc(title)}</h3><button type="button" class="btn sec" data-close>Close</button></div><div style="overflow-x:auto">${body}</div>`;
    d.querySelector('[data-close]').onclick = () => go('');
    d.scrollIntoView({block: 'nearest'});
  }
  async function tryGet(path) { try { return await veyApi(path); } catch (e) { return null; } }

  async function find(q) {
    msg('');
    if (!q) { $('x-detail').classList.add('hidden'); return; }
    if (/^vey1/i.test(q)) { $('x-detail').classList.add('hidden'); return msg('That is a MAINNET address. This explorer shows the testnet only; keep the two apart.', true); }
    if (/^veyt1[0-9a-f]+$/i.test(q)) {
      // address = version (1 byte) + owner tag (32) + account id (32) + key: show the public account
      return account(q.slice(5 + 2 + 64, 5 + 2 + 64 + 64), 'Test address');
    }
    msg('Searching…');
    if (/^\d+$/.test(q)) {
      const b = await tryGet('/api/block/' + q);
      return b ? block(b) : msg('No block at height ' + q + ' yet.', true);
    }
    if (!/^[0-9a-f]{64}$/i.test(q)) return msg('Type a block height, a 64-character hash or a veyt1 address.', true);
    const t = await tryGet('/api/tx/' + q);
    if (t) { msg(''); return show('Transaction · ' + kind(t.kind), (t.kind === 'shielded' ? '<p class="small mut">Shielded transaction: amounts and addresses are not written openly on the chain. ' + (/-zk(-|$)/.test(t.proof_system || '') ? 'This one carries a zero-knowledge proof; it is experimental and has no external audit.' : 'This test network proof is not zero-knowledge, so do not treat this as private.') + '</p>' : '') + table(t)); }
    const b = await tryGet('/api/block/' + q);
    if (b) return block(b);
    return account(q, 'Account');
  }
  function block(b) {
    msg('');
    const txs = (b.txs || []).map(t => `<tr><td>${link(t.hash, short(t.hash))}</td><td>${esc(kind(t.kind))}</td><td>${t.public_amount != null ? esc(vey(t.public_amount)) : t.kind === 'transfer' ? esc(vey(t.amount)) : '<span class="mut">hidden or none</span>'}</td></tr>`).join('');
    show('Block ' + num(b.height), table(b) + `<h3 style="margin-top:14px">Transactions</h3><table><tr><th>Hash</th><th>Type</th><th>Amount</th></tr>${txs}</table>`);
  }
  async function account(id, title) {
    const a = await tryGet('/api/account/' + id);
    if (!a) return msg('Nothing found on the testnet for that value.', true);
    msg('');
    show(title, '<p class="small"><b>This is only the public record.</b> Coins sent here (also by the faucet) usually sit in shielded notes, so it can show 0 while the wallet holds coins. Only the wallet shows that balance.</p>' + table(a));
  }

  function go(q) { history.pushState(null, '', q ? '?q=' + encodeURIComponent(q) : location.pathname); $('x-q').value = q; find(q); }
  $('x-form').onsubmit = e => { e.preventDefault(); go($('x-q').value.trim()); };
  document.addEventListener('click', e => { const a = e.target.closest('a[data-q]'); if (a) { e.preventDefault(); go(a.dataset.q); } });
  addEventListener('popstate', () => { const q = new URLSearchParams(location.search).get('q') || ''; $('x-q').value = q; find(q); });

  async function live() {
    try {
      const s = await veyApi('/api/status'), bl = await veyApi('/api/blocks/latest?limit=15');
      $('k-height').textContent = num(s.height);
      $('k-last').textContent = bl[0] ? devAgo(bl[0].timestamp_ms) : 'none yet';
      $('k-mp').textContent = num(s.mempool);
      $('k-mined').textContent = num(Math.round(s.mined_total / 1e9));
      $('x-blocks').innerHTML = '<tr><th>Block</th><th>Age</th><th>Contains</th><th>Hash</th></tr>' + bl.map(b => {
        const user = (b.tx_kinds || []).filter(k => k !== 'coinbase').map(kind);
        return `<tr><td>${link(String(b.height), num(b.height))}</td><td>${esc(devAgo(b.timestamp_ms))}</td><td>${user.length ? esc(user.join(', ')) : '<span class="mut">reward only</span>'}</td><td>${link(b.hash, short(b.hash))}</td></tr>`;
      }).join('');
    } catch (e) { $('x-blocks').innerHTML = `<tr><td class="err">The test node is not answering: ${esc(e.message)}</td></tr>`; }
    setTimeout(live, 8000);
  }
  const q = new URLSearchParams(location.search).get('q') || '';
  $('x-q').value = q; find(q); live();
})();
