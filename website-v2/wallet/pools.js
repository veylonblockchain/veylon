// Pools card for the light miner page and /app.
// It reads the pool a node serves (/api/pool, /api/pool/ledger), tells the miner on this page
// which pool to use (window.veyPool), shows the miner program command, accepts a private-pool
// invite, and lets the owner of a node on this computer create a private pool and approve or
// remove members. Nothing here holds keys or coins: the block pays members directly.
(function () {
  'use strict';
  const root = document.getElementById('pl-root');
  if (!root || typeof VEY === 'undefined') return;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => (typeof veyEsc === 'function' ? veyEsc(s) : String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])));
  const short = (a) => { a = String(a || ''); return a.length > 22 ? a.slice(0, 12) + '...' + a.slice(-6) : a; };
  const fmt = (u) => (typeof veyFmt === 'function' ? veyFmt(u) : String(u));
  const test = VEY.net === 'testnet', port = test ? 8545 : 9545;
  // Veylon addresses are long (post-quantum keys), about 1,900 to 2,500 letters and digits
  const okAddr = (a) => /^veyt?1[0-9a-z]{60,4000}$/i.test(String(a || '').trim());
  const okUrl = (u) => /^https?:\/\/[^\s<>"']{3,200}$/.test(u);
  const okKey = (k) => /^[A-Za-z0-9_-]{16,128}$/.test(k);
  const poolPage = () => new URL('../pool.html', location.href).href;
  const walletAddr = () => { try { return JSON.parse(localStorage.getItem(VEY.testchain ? 'vey.wallet.testchain' : 'vey.wallet.mainnet')).addr || ''; } catch (_) { return ''; } };
  const myAddr = () => { if (okAddr(window.veyPayout)) return window.veyPayout; const t = ($('to-in') && !$('to-in').closest('.hidden') ? $('to-in').value.trim() : ''); return okAddr(t) ? t : walletAddr(); };
  const cell = (k, v) => '<div><b>' + esc(v) + '</b><span>' + esc(k) + '</span></div>';

  // Nodes known to run the public pool. A node runs it only if its owner turned it on (it is off by default).
  const POOL_DOORS = ['https://veylon-laptop.fthelper.app'];
  let base = '', key = '', name = '', tab = 'linux', last = null, timer = null, tried = false;
  // the pool address comes only from the node this page already uses, or from an invite the user pastes and confirms
  let custom = '';
  // a confirmed invite stays on this device, so the owner's approval can arrive later
  const KEY_INV = 'vey.pool.invite';
  const local = (u) => /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(u);
  try { const s = JSON.parse(localStorage.getItem(KEY_INV)); if (s && okUrl(s.url) && okKey(s.key)) { custom = s.url; key = s.key; name = String(s.name || '').slice(0, 40); } } catch (_) { /* no saved invite */ }
  // developer switch with ?testchain= on this computer: extra local pool nodes to fail over to
  const testDoors = VEY.testchain ? String(new URLSearchParams(location.search).get('testdoors') || '').split(',').filter(local) : [];
  // a public pool is one anyone may join; a private one needs the key from its invite
  const open = (d) => !!d && d.enabled === true && d.private !== true;
  const changed = () => window.dispatchEvent(new Event('vey-pool'));

  function cmd(u, a, k, t) {
    // a private key goes in an environment variable so it does not show in the process list
    const pre = k ? (t === 'windows' ? "$env:VEYLON_POOL_KEY='" + k + "'; " : 'VEYLON_POOL_KEY=' + k + ' ') : '';
    if (t === 'windows') return pre + '.\\veylon-miner.exe --pool ' + u + ' --address ' + a + ' --worker my-pc --threads 2';
    if (t === 'phone') return '# Android (Termux), Raspberry Pi, old laptop: low memory, limited CPU\n' + pre + './veylon-miner --pool ' + u + ' --address ' + a + ' --worker my-phone --light --cpu-percent 50 --threads 1';
    return pre + './veylon-miner --pool ' + u + ' --address ' + a + ' --worker my-rig --threads 4';
  }
  function renderCmd() {
    const a = myAddr(), addr = okAddr(a) ? a : (test ? 'veyt1' : 'vey1') + 'YOUR_ADDRESS';
    const u = base || 'http://YOUR-POOL-NODE:' + port;
    $('pl-cmd').innerHTML = '<pre class="small" style="white-space:pre-wrap;word-break:break-all;margin:6px 0">' + esc(cmd(u, addr, key, tab)) + '</pre><button class="btn sec" type="button" data-pl-copy>Copy</button>';
    $('pl-note').textContent = last && last.enabled ? 'Pool ' + last.pool_id + ' at ' + base + (key ? ' (private: key from your invite)' : '') : 'No pool is live on this node. Paste an invite below, or run your own pool.';
  }
  async function getPool() {
    if (custom) {
      base = custom;
      const r = await fetch(custom + '/api/pool', {signal: AbortSignal.timeout(15000), cache: 'no-store'});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }
    let d = null, down = null;
    try { d = await veyApi('/api/pool'); base = VEY.endpoint; if (open(d)) return d; }
    catch (e) { down = e; }   // the node this page uses is down: a pool door may still answer
    // otherwise look at the known pool doors (nodes that run the public pool)
    const doors = VEY.testchain ? testDoors : test ? [] : [...new Set([...(((VEY.cfg || {}).mainnet || {}).pool_endpoints || []), ...POOL_DOORS])];
    for (const u of doors) {
      try {
        const r = await fetch(u + '/api/pool', {signal: AbortSignal.timeout(8000), cache: 'no-store'});
        if (!r.ok) continue;
        const x = await r.json();
        if (open(x)) { base = u; return x; }
      } catch (_) { /* try the next one */ }
    }
    if (!d) throw down;
    return Object.assign({}, d, {enabled: false});
  }
  async function mine() {
    const a = myAddr();
    if (!okAddr(a) || !last || !last.ledger || !last.enabled) { $('pl-me').textContent = okAddr(a) ? '' : 'Create a wallet or paste an address to see your pool balance.'; return; }
    try {
      const r = await fetch(base + '/api/pool/ledger?address=' + encodeURIComponent(a), {signal: AbortSignal.timeout(10000), cache: 'no-store'});
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const y = (await r.json()).you || {};
      $('pl-me').textContent = 'You: waiting for payout ' + fmt(y.owed || 0) + ', work in the bank ' + (y.work_held || 0) + (y.queue_position ? ', place ' + y.queue_position + ' of ' + y.queue_length + ' in the payout queue' : ', not in the payout queue');
    } catch (e) { $('pl-me').textContent = ''; }
  }
  // what the miner on this page needs to know about the chosen pool
  let looking = null;   // one look at a time, so there is only ever one timer
  const refresh = () => looking || (looking = tick().finally(() => { looking = null; }));
  window.veyPool = {
    state: () => ({url: custom || base, key, name: name || (last && last.pool_id) || '', invite: !!custom, ready: tried, info: last}),
    refresh,   // the miner asks for this when its pool stops answering
  };
  function render(d) {
    tried = true;
    last = d;
    const on = d.enabled === true;
    $('pl-state').textContent = on ? 'pool live' : 'no pool on this node';
    $('pl-k').innerHTML = on
      ? [['Active workers', d.active_workers], ['Blocks found', d.blocks_found + ' (' + d.blocks_on_chain + ' on chain)'], ['Pool fee', (d.fee_bps / 100) + '%'], ['Kind', d.private ? 'private' : 'public']].map(([k, v]) => cell(k, v)).join('')
      : [['Height', d.height], ['Pool', 'none']].map(([k, v]) => cell(k, v)).join('');
    renderCmd(); mine(); changed();
  }
  async function tick() {
    clearTimeout(timer);
    try { render(await getPool()); }
    catch (e) { last = null; tried = true; $('pl-state').textContent = 'offline'; $('pl-k').innerHTML = ''; $('pl-note').textContent = 'Pool node not reachable: ' + e.message; renderCmd(); changed(); }
    timer = setTimeout(refresh, 15000);
  }

  // ---- invite to a private pool ----
  let pending = null;
  function readInvite(text) {
    const m = /#j=([^\s]+)/.exec(String(text || ''));
    if (!m) return null;
    let j; try { j = JSON.parse(decodeURIComponent(m[1])); } catch (e) { return null; }
    if (!Array.isArray(j) || j.length < 3) return null;
    const [name, url, k] = j.map(String);
    if (!okUrl(url) || !okKey(k)) return null;
    return {name: name.slice(0, 40), url: url.replace(/\/+$/, ''), key: k};
  }
  $('pl-inv-read').onclick = () => {
    pending = readInvite($('pl-inv-in').value);
    if (!pending) { $('pl-inv-msg').textContent = 'This is not a valid private-pool invite.'; $('pl-inv-use').classList.add('hidden'); return; }
    if (location.protocol === 'https:' && !/^https:/.test(pending.url) && !local(pending.url)) {
      $('pl-inv-msg').textContent = 'This pool has no secure address (https), so a browser cannot join it. Use the miner program instead.';
      pending = null; $('pl-inv-use').classList.add('hidden'); return;
    }
    $('pl-inv-msg').textContent = 'Pool "' + pending.name + '" at ' + pending.url + '. Only continue if you trust the person who sent it.';
    $('pl-inv-use').classList.remove('hidden');
  };
  $('pl-inv-use').onclick = () => {
    if (!pending) return;
    custom = pending.url; key = pending.key; name = pending.name; last = null;
    localStorage.setItem(KEY_INV, JSON.stringify(pending));
    $('pl-inv-use').classList.add('hidden'); $('pl-inv-in').value = '';
    $('pl-inv-msg').textContent = 'Using pool "' + pending.name + '". Press Start mining. The owner must approve your address first; this page waits and tells you.';
    window.dispatchEvent(new Event('vey-pool-invite'));
    looking = null; refresh();
  };
  $('pl-public').onclick = () => { custom = ''; key = ''; name = ''; pending = null; last = null; localStorage.removeItem(KEY_INV); $('pl-inv-msg').textContent = ''; changed(); looking = null; refresh(); };

  // ---- create and manage a private pool (a node on this computer) ----
  async function localApi(path, body) {
    const loc = $('pl-local').value.trim().replace(/\/+$/, '');
    if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(loc)) throw new Error('The node address must be http://127.0.0.1:' + port);
    const r = await fetch(loc + path, {method: body ? 'POST' : 'GET', headers: body ? {'Content-Type': 'application/json'} : {}, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(15000)});
    const t = await r.text(); let v; try { v = JSON.parse(t); } catch (e) { v = {error: t}; }
    if (!r.ok) throw new Error(v.error || ('HTTP ' + r.status));
    return v;
  }
  async function members() {
    try {
      const v = await localApi('/api/pool/members');
      const rows = [];
      (v.pending || []).forEach((p) => rows.push('<tr><td title="' + esc(p.address) + '">' + esc(short(p.address)) + '</td><td>asks to join</td><td><button class="btn" data-ap="' + esc(p.address) + '">Approve</button> <button class="btn sec" data-rm="' + esc(p.address) + '">Refuse</button></td></tr>'));
      (v.members || []).forEach((m) => rows.push('<tr><td title="' + esc(m.address) + '">' + esc(short(m.address)) + '</td><td>member, waiting ' + esc(fmt(m.owed)) + '</td><td><button class="btn sec" data-rm="' + esc(m.address) + '">Remove</button></td></tr>'));
      $('pl-members').innerHTML = rows.length ? '<tr><th>Address</th><th>State</th><th></th></tr>' + rows.join('') : '<tr><td class="mut">No members yet.</td></tr>';
    } catch (e) { $('pl-members').innerHTML = '<tr><td class="mut">' + esc(e.message) + ' (is your node running on this computer, with the pool enabled?)</td></tr>'; }
  }
  $('pl-make').onclick = async () => {
    $('pl-msg').textContent = 'Creating...';
    try {
      const pub = $('pl-pub').value.trim().replace(/\/+$/, '');
      if (!okUrl(pub)) throw new Error('Enter the address friends will use to reach your node (https://...).');
      const v = await localApi('/api/pool/private', {name: $('pl-name').value.trim() || 'friends', owner: myAddr() || undefined});
      const link = poolPage() + '#j=' + encodeURIComponent(JSON.stringify([v.name, pub, v.key]));
      $('pl-link').textContent = link; $('pl-out').classList.remove('hidden');
      $('pl-qr').innerHTML = (window.VeyQR && link.length <= 200) ? window.VeyQR.svg(link, 200) : '<p class="small mut">The link is too long for a QR code: copy it instead.</p>';
      $('pl-msg').textContent = 'Private pool "' + v.name + '" runs on your node. Fee 0%. Send the invite only to friends you trust.';
      members();
    } catch (e) { $('pl-msg').textContent = e.message; }
  };
  $('pl-refresh').onclick = members;
  $('pl-members').addEventListener('click', async (ev) => {
    const b = ev.target.closest('button'); if (!b) return;
    try { await localApi('/api/pool/members', b.dataset.ap ? {approve: [b.dataset.ap]} : {remove: [b.dataset.rm]}); } catch (e) { $('pl-msg').textContent = e.message; }
    members();
  });

  root.addEventListener('click', (ev) => {
    const t = ev.target.closest('[data-pl-tab]');
    if (t) { tab = t.dataset.plTab; root.querySelectorAll('[data-pl-tab]').forEach((x) => x.classList.toggle('sec', x !== t)); renderCmd(); return; }
    const c = ev.target.closest('[data-pl-copy]');
    if (c) { const txt = c.parentElement.querySelector('pre').textContent; navigator.clipboard.writeText(txt).then(() => { c.textContent = 'Copied'; setTimeout(() => { c.textContent = 'Copy'; }, 1500); }); }
    const l = ev.target.closest('[data-pl-copylink]');
    if (l) navigator.clipboard.writeText($('pl-link').textContent).then(() => { l.textContent = 'Copied'; setTimeout(() => { l.textContent = 'Copy invite'; }, 1500); });
  });
  $('pl-local').value = 'http://127.0.0.1:' + port;
  $('pl-all').href = poolPage();
  setInterval(() => { if (last) { renderCmd(); mine(); } }, 20000);
  renderCmd(); refresh();
})();
