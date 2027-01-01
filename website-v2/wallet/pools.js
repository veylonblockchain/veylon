// Pools card for the light miner page and /app.
// Public pool: read from the node (/api/pool). Private pools (QIP-0044): a record signed by its owner's
// wallet. Create it with a name and a fee, invite with a one-time link or QR code, approve with one tap.
// Every node checks and keeps the records; signing happens in pool-worker.js. The card tells the miner on
// this page which pool to use (window.veyPool). Nothing here moves coins: each block pays members directly.
(function () {
  'use strict';
  const root = document.getElementById('pl-root');
  if (!root || typeof VEY === 'undefined') return;
  const SELF = document.currentScript.src;
  const desktop = root.dataset.desktop === '1';   // the dashboard of this computer's own node
  const own = desktop ? location.origin : '';
  const $ = (id) => document.getElementById(id);
  const esc = (s) => (typeof veyEsc === 'function' ? veyEsc(s) : String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c])));
  const short = (a) => { a = String(a || ''); return a.length > 22 ? a.slice(0, 12) + '\u2026' + a.slice(-6) : a; };
  const fmt = (u) => (typeof veyFmt === 'function' ? veyFmt(u) : String(u));
  const test = VEY.net === 'testnet', port = test ? 8545 : 9545;
  const network = () => (document.body.dataset.dev === '1' ? 'testnet' : VEY.testchain ? 'devnet' : 'mainnet');
  const PAGES = 'https://aegisai-sol.github.io/veylon-site/';
  const INVITE_BLOCKS = 8640;   // about a day
  // Veylon addresses are long (post-quantum keys), about 1,900 to 2,500 letters and digits
  const okAddr = (a) => /^veyt?1[0-9a-z]{60,4000}$/i.test(String(a || '').trim());
  const okUrl = (u) => /^https?:\/\/[^\s<>"']{3,200}$/.test(u);
  const okKey = (k) => /^[A-Za-z0-9_-]{16,128}$/.test(k);
  const local = (u) => /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(u);
  const walletRecord = () => { try { const s = JSON.parse(localStorage.getItem(VEY.testchain ? 'vey.wallet.testchain' : 'vey.wallet.mainnet')); return s && s.addr && s.ct && s.salt && s.iv ? s : null; } catch (_) { return null; } };
  const myAddr = () => {
    if (okAddr(window.veyPayout)) return window.veyPayout;
    const t = ($('to-in') && !$('to-in').closest('.hidden') ? $('to-in').value.trim() : '');
    if (okAddr(t)) return t;
    const w = walletRecord();
    return w ? w.addr : '';
  };
  const cell = (k, v) => '<div><b>' + esc(v) + '</b><span>' + esc(k) + '</span></div>';

  root.innerHTML = `
    <p style="margin:0"><b>Pools: mine together</b> <span class="small mut" id="pl-state">checking&hellip;</span></p>
    <p class="small mut" style="margin:6px 0 0">A pool shares the work and pays many small amounts, so a weak machine sees income. It does not create more coins: your average income is the same as mining alone. The pool never holds your coins; each block pays members directly. ${desktop ? 'To mine here, choose a pool and press <b>Start mining</b>: the node on this computer does the work.' : 'To mine here with this device, choose <b>In a pool</b> in the mining card and press Start.'}</p>
    <div class="row${desktop ? ' hidden' : ''}" style="margin-top:8px;justify-content:space-between"><span class="small">Pool: <b id="pl-cur">public pool</b></span><button class="btn sec hidden" id="pl-public" type="button">Use the public pool</button></div>
    <div class="stats" id="pl-k"></div>
    <p class="small" id="pl-me" style="margin:0 0 8px"></p>
    <p class="small mut" id="pl-note" style="margin:0"></p>
    <div id="pl-invited" class="hidden" style="margin-top:10px">
      <p class="small" id="pl-invited-text" style="margin:0 0 6px"></p>
      <button class="btn block hidden" id="pl-join" type="button">Join this pool</button>
    </div>
    <div id="pl-mine" style="margin-top:10px"></div>
    <div id="pl-detail" class="hidden" style="margin-top:10px;border-top:1px solid var(--line);padding-top:10px"></div>
    <div id="pl-out" class="hidden" style="margin-top:8px">
      <p class="small" style="margin:0 0 4px">Send this link or show the code. It works for one person, for about a day.</p>
      <p class="small" id="pl-link" style="margin:0 0 6px;word-break:break-all"></p>
      <button class="btn sec" id="pl-copylink" type="button">Copy invite link</button>
      <div id="pl-qr" style="margin-top:8px"></div>
    </div>
    <p class="small" id="pl-msg" role="status" style="margin:8px 0 0"></p>
    <details id="pl-create" style="margin-top:10px"><summary>Create a private pool for friends</summary>
      <p class="small mut" style="margin:6px 0 0">Only a name and a fee. Nothing to set up, and your device does not have to stay on. You approve who joins.</p>
      <label for="pl-name">Pool name</label><input id="pl-name" maxlength="32" placeholder="friends" autocomplete="off">
      <label for="pl-fee">Your fee</label><select id="pl-fee"><option value="0">0%</option><option value="100">1%</option><option value="200">2%</option><option value="500">5%</option></select>
      <button class="btn block" id="pl-make" type="button" style="margin-top:8px">Create private pool</button>
    </details>
    <details style="margin-top:8px"><summary>I have an invite</summary>
      <label for="pl-inv-in">Paste the invite link</label><textarea id="pl-inv-in" rows="2" spellcheck="false" autocomplete="off" autocapitalize="none"></textarea>
      <button class="btn block" id="pl-inv-read" type="button" style="margin-top:6px">Open invite</button>
    </details>
    <details class="${desktop ? 'hidden' : ''}" style="margin-top:8px"><summary>Use the miner program on a computer instead (faster)</summary>
      <div class="row" style="margin-top:6px"><button class="btn" type="button" data-pl-tab="linux">Linux / Mac</button><button class="btn sec" type="button" data-pl-tab="windows">Windows</button><button class="btn sec" type="button" data-pl-tab="phone">Termux / Raspberry Pi</button></div>
      <div id="pl-cmd"></div>
    </details>
    <a class="btn sec block" id="pl-all" style="margin-top:10px" href="../pool.html" target="_blank" rel="noopener">Open the full Pools page</a>
    <dialog id="pl-dlg" style="width:min(340px,92vw)">
      <form id="pl-dlg-form" method="dialog">
        <p style="margin:0"><b>Sign with your wallet</b></p>
        <label for="pl-pw">Wallet password</label><input id="pl-pw" type="password" autocomplete="current-password">
        <p class="small" id="pl-pw-msg" role="status" style="margin:6px 0"></p>
        <div class="row"><button class="btn" id="pl-pw-ok" type="submit">Sign</button><button class="btn sec" id="pl-pw-no" type="button">Cancel</button></div>
      </form>
    </dialog>`;
  const say = (text, bad) => { $('pl-msg').textContent = text; $('pl-msg').style.color = bad ? 'var(--bad)' : ''; };

  // Nodes known to run the public pool. A node runs it only if its owner turned it on (it is off by default).
  const POOL_DOORS = ['https://veylon-laptop.fthelper.app'];
  const suffix = VEY.testchain ? '.test' : '';
  const KEY_CUR = 'vey.pool.current' + suffix;   // the private pool chosen for mining
  const KEY_JOIN = 'vey.pool.join' + suffix;     // an invite not used yet
  const KEY_OLD = 'vey.pool.invite';             // a pool on one node with an access key (before QIP-0044)
  const load = (k) => { try { return JSON.parse(localStorage.getItem(k)); } catch (_) { return null; } };
  const store = (k, v) => { if (v) localStorage.setItem(k, JSON.stringify(v)); else localStorage.removeItem(k); };
  // developer switch with ?testchain= on this computer: extra local pool nodes to fail over to
  const testDoors = VEY.testchain ? String(new URLSearchParams(location.search).get('testdoors') || '').split(',').filter(local) : [];

  let base = own, info = null, tried = false, tab = 'linux', timer = null;
  let cur = load(KEY_CUR), old = load(KEY_OLD), invite = load(KEY_JOIN);
  if (!cur || !/^[0-9a-f]{64}$/.test(cur.id || '')) cur = null;
  if (!old || !okUrl(old.url) || !okKey(old.key)) old = null;
  let mine = [], open = cur ? cur.id : '', shown = null;
  const changed = () => window.dispatchEvent(new Event('vey-pool'));
  // a public pool is one anyone may join
  const isPublic = (d) => !!d && d.enabled === true && d.private !== true;

  async function getJson(url, ms) {
    const r = await fetch(url, {signal: AbortSignal.timeout(ms || 10000), cache: 'no-store'});
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }
  async function doors() {
    let list = [];
    try { list = await veyEndpoints(); } catch (_) { /* the fixed doors remain */ }
    const more = VEY.testchain ? testDoors : test ? [] : [...(((VEY.cfg || {}).mainnet || {}).pool_endpoints || []), ...POOL_DOORS];
    return [...new Set([VEY.endpoint, ...list, ...more].filter(Boolean).map((u) => u.replace(/\/+$/, '')))];
  }
  // The first node that answers `ask`, the one used last first.
  async function firstDoor(preferred, ask) {
    if (preferred) { try { return await ask(preferred); } catch (_) { /* look at the others */ } }
    const list = (await doors()).filter((u) => u !== preferred);
    try { return await Promise.any(list.map(ask)); } catch (_) { return null; }
  }
  const findPool = (id, preferred) => firstDoor(preferred, async (u) => {
    const a = myAddr();
    const v = await getJson(u + '/api/pool?pool=' + id + (okAddr(a) ? '&address=' + encodeURIComponent(a) : ''), 8000);
    if (!v || v.id !== id) throw new Error('not here');
    return {door: u, view: v};
  });
  const myPools = (address) => firstDoor(base, async (u) => {
    const v = await getJson(u + '/api/pools?account=' + encodeURIComponent(okAddr(address) ? address : ''), 8000);
    if (!v || !Array.isArray(v.pools)) throw new Error('no private pools here');
    return {door: u, chain: v.chain_id, pools: v.pools};
  });
  // Hand a signed record or request to a node; it passes it on to all the others.
  async function publish(path, body, preferred) {
    let last = 'No node takes pool records right now.';
    for (const u of [...new Set([preferred, ...(await doors())].filter(Boolean))]) {
      let r;
      try { r = await fetch(u + path, {method: 'POST', headers: {'content-type': 'application/json'}, body, signal: AbortSignal.timeout(20000)}); }
      catch (e) { last = e.message; continue; }
      const v = await r.json().catch(() => ({}));
      if (r.ok) return v;
      last = v.error || ('HTTP ' + r.status);
      if ([400, 413, 429].includes(r.status)) break;   // the record is refused: another node would say the same
    }
    throw new Error(last);
  }

  // ---- signing, away from the page ----
  let signer = null, calls = 0;
  const waiting = new Map();
  function ask(msg) {
    if (!signer) {
      signer = new Worker(new URL('pool-worker.js', SELF), {type: 'module'});
      signer.onmessage = (e) => { const done = waiting.get(e.data.id); if (done) { waiting.delete(e.data.id); done(e.data); } };
      signer.onerror = () => { waiting.forEach((done) => done({error: 'This browser could not start the signer.'})); waiting.clear(); signer = null; };
    }
    return new Promise((resolve) => { const id = ++calls; waiting.set(id, resolve); signer.postMessage(Object.assign({id, network: network()}, msg)); });
  }
  async function call(msg) {
    const r = await ask(msg);
    if (r.error) throw new Error(r.error);
    return r;
  }
  function unlock(record) {
    const d = $('pl-dlg'), form = $('pl-dlg-form'), pw = $('pl-pw');
    pw.value = ''; $('pl-pw-msg').textContent = '';
    d.showModal(); pw.focus();
    return new Promise((resolve, reject) => {
      const done = (err) => { form.onsubmit = d.onclose = $('pl-pw-no').onclick = null; if (d.open) d.close(); pw.value = ''; if (err) reject(err); else resolve(); };
      form.onsubmit = async (ev) => {
        ev.preventDefault();
        if (!pw.value) return;
        $('pl-pw-ok').disabled = true; $('pl-pw-msg').textContent = 'Opening the wallet\u2026';
        try { await call({op: 'open', wallet: record, password: pw.value}); done(); }
        catch (e) { $('pl-pw-msg').textContent = e.message; }
        finally { $('pl-pw-ok').disabled = false; }
      };
      $('pl-pw-no').onclick = () => done(new Error('Cancelled.'));
      d.onclose = () => done(new Error('Cancelled.'));
    });
  }
  async function sign(msg) {
    const record = walletRecord();
    if (!record) throw new Error('Create a wallet on this device first (a new, empty one is fine).');
    msg.addr = record.addr;
    let r = await call(msg);
    if (r.locked) { await unlock(record); say('Signing\u2026 this takes a few seconds.'); r = await call(msg); }
    return r.out;
  }

  // ---- which pool the miner on this page uses ----
  function choose(pool) {
    cur = pool; old = null; base = own; info = null; tried = false;
    store(KEY_CUR, cur); localStorage.removeItem(KEY_OLD);
    if (pool) open = pool.id;
    window.dispatchEvent(new Event('vey-pool-invite'));
  }
  let looking = null;   // one look at a time, so there is only ever one timer
  const refresh = () => {
    if (looking) return looking;
    const p = tick().finally(() => { if (looking === p) looking = null; });
    return (looking = p);
  };
  const again = () => { looking = null; return refresh(); };
  window.veyPool = {
    state: () => (old ? {url: old.url, key: old.key, name: old.name, invite: true, ready: tried, info}
      : cur ? {url: base, key: '', name: cur.name, invite: true, pool: cur.id, member: mine.some((p) => p.id === cur.id), ready: tried, info}
        : {url: base, key: '', name: (info && info.pool_id) || '', invite: false, ready: tried, info}),
    refresh,   // the miner asks for this when its pool stops answering
  };

  async function publicPool() {
    let d = null, down = null;
    try { d = await veyApi('/api/pool'); base = VEY.endpoint || base; if (isPublic(d)) return d; }
    catch (e) { down = e; }   // the node this page uses is down: a pool door may still answer
    const known = VEY.testchain ? testDoors : test ? [] : [...new Set([...(((VEY.cfg || {}).mainnet || {}).pool_endpoints || []), ...POOL_DOORS])];
    for (const u of known) {
      try {
        const x = await getJson(u + '/api/pool', 8000);
        if (isPublic(x)) { base = u; return x; }
      } catch (_) { /* try the next one */ }
    }
    if (!d) throw down;
    return Object.assign({}, d, {enabled: false});
  }

  async function tick() {
    clearTimeout(timer);
    try {
      const want = old ? 'old' : cur ? cur.id : '';
      let next, door = '';
      if (old) { next = await getJson(old.url + '/api/pool', 15000); door = old.url; }
      else if (cur) {
        const f = await findPool(cur.id, base);
        next = f ? Object.assign({}, f.view, {enabled: true, private: true}) : null;
        door = f ? f.door : '';
      } else next = await publicPool();
      if (want !== (old ? 'old' : cur ? cur.id : '')) return;   // another pool was chosen meanwhile
      info = next; if (door) base = door;
      tried = true;
    } catch (e) {
      info = null; tried = true;
      $('pl-note').textContent = 'Pool node not reachable: ' + e.message;
    }
    const w = walletRecord();
    const accounts = [...new Set([myAddr(), w && w.addr].filter(okAddr))];
    const lists = await Promise.all(accounts.map(myPools));
    if (lists.length && lists.every(Boolean)) {
      const merged = new Map();   // one entry per pool; the one that says it is yours wins
      lists.forEach((m) => m.pools.forEach((p) => { if (!merged.has(p.id) || p.owner) merged.set(p.id, p); }));
      mine = [...merged.values()];
    }
    await look();
    render(); changed(); await invited();
    timer = setTimeout(refresh, 15000);
  }

  // The pool shown in detail.
  async function look() {
    if (!open) { shown = null; return; }
    if (cur && cur.id === open && info) { shown = {door: base, view: info}; return; }
    shown = await findPool(open, base);
  }

  function cmd(a, t) {
    const pre = old ? (t === 'windows' ? "$env:VEYLON_POOL_KEY='" + old.key + "'; " : 'VEYLON_POOL_KEY=' + old.key + ' ') : '';
    // a private pool is found by its id: the program looks for a node by itself
    // the public pool needs no address on the main network: the program takes this computer's node, else a public one
    const pub = !test && !VEY.testchain ? 'auto' : base || VEY.endpoint || 'http://YOUR-POOL-NODE:' + port;
    const pool = old ? '--pool ' + old.url : cur ? '--pool-id ' + cur.id : '--pool ' + pub;
    if (t === 'windows') return pre + '.\\veylon-miner.exe ' + pool + ' --address ' + a + ' --worker my-pc --threads 2';
    if (t === 'phone') return '# Android (Termux), Raspberry Pi, old laptop: low memory, limited CPU\n' + pre + './veylon-miner ' + pool + ' --address ' + a + ' --worker my-phone --light --cpu-percent 50 --threads 1';
    return pre + './veylon-miner ' + pool + ' --address ' + a + ' --worker my-rig --threads 4';
  }
  function renderCmd() {
    const a = myAddr(), addr = okAddr(a) ? a : (test ? 'veyt1' : 'vey1') + 'YOUR_ADDRESS';
    $('pl-cmd').innerHTML = '<pre class="small" style="white-space:pre-wrap;word-break:break-all;margin:6px 0">' + esc(cmd(addr, tab)) + '</pre><button class="btn sec" type="button" data-pl-copy>Copy</button>';
  }

  function render() {
    const on = !!info && info.enabled === true, priv = !!cur;
    $('pl-state').textContent = !tried ? 'checking\u2026' : priv ? (info ? 'private pool' : 'no node has this pool yet') : on ? 'pool live' : info ? 'no pool on this node' : 'offline';
    $('pl-cur').textContent = old ? old.name || 'private pool' : cur ? cur.name : 'public pool';
    $('pl-public').classList.toggle('hidden', !cur && !old);
    let cells = [];
    if (priv && info) cells = [['Members', info.members.length], ['Pool speed', Math.round((info.network && info.network.hashrate) || 0) + ' H/s'], ['Pool fee', (info.fee_bps / 100) + '%'], ['Kind', 'private']];
    else if (on) cells = [['Active workers', info.active_workers], ['Blocks found', info.blocks_found + ' (' + info.blocks_on_chain + ' on chain)'], ['Pool fee', (info.fee_bps / 100) + '%'], ['Kind', info.private ? 'private' : 'public']];
    else if (info) cells = [['Height', info.height], ['Pool', 'none']];
    $('pl-k').innerHTML = cells.map(([k, v]) => cell(k, v)).join('');
    if (info) {
      $('pl-note').textContent = priv ? 'Every node keeps this pool\u2019s shares, so it works while its owner\u2019s computer is off.'
        : on ? 'Public pool ' + info.pool_id + '.' : 'No public pool on this node right now.';
    }
    const a = myAddr();
    if (!okAddr(a)) $('pl-me').textContent = 'Create a wallet or paste an address to see your pool balance.';
    else if (priv) you(info && info.you);
    else balance(a);
    list(); detail(); renderCmd();
  }
  function you(y) {
    $('pl-me').textContent = y ? 'You: waiting for payout ' + fmt(y.owed || 0) + ', work in the bank ' + (y.work_held || 0) + (y.queue_position ? ', place ' + y.queue_position + ' of ' + y.queue_length + ' in the payout queue' : ', not in the payout queue') : '';
  }
  async function balance(a) {
    if (!info || !info.ledger || !info.enabled) { $('pl-me').textContent = ''; return; }
    const door = base || VEY.endpoint;   // empty for a moment while another node is being picked
    if (!door) { $('pl-me').textContent = ''; return; }
    try {
      const r = await getJson(door + '/api/pool/ledger?address=' + encodeURIComponent(a), 10000);
      if (!cur) you(r.you || {});
    } catch (_) { $('pl-me').textContent = ''; }
  }

  function list() {
    $('pl-mine').innerHTML = mine.length ? '<p class="small" style="margin:0 0 4px"><b>Your private pools</b></p>' + mine.map((p) =>
      '<div class="row" style="justify-content:space-between;margin-bottom:4px"><span class="small">' + esc(p.name) + ' \u00b7 ' + esc(p.members) + (p.members === 1 ? ' member' : ' members') + (p.owner ? ' \u00b7 yours' : '') + (p.waiting ? ' \u00b7 <b>' + esc(p.waiting) + ' waiting</b>' : '') + '</span><button class="btn sec" type="button" data-pl-open="' + esc(p.id) + '">Open</button></div>').join('') : '';
    const own = mine.some((p) => p.owner);
    $('pl-create').classList.toggle('hidden', own);   // one pool per wallet
  }

  function detail() {
    const box = $('pl-detail'), v = shown && shown.view;
    box.classList.toggle('hidden', !v);
    if (!v) { box.innerHTML = ''; return; }
    const entry = mine.find((p) => p.id === v.id), own = !!(entry && entry.owner), height = v.height;
    const saved = v.in_chain_seq === v.seq ? 'saved in the chain' : v.in_chain_seq == null ? 'not in the chain yet' : 'last change not in the chain yet';
    let h = '<div class="row" style="justify-content:space-between"><b>' + esc(v.name) + '</b><button class="btn sec" type="button" data-pl-act="close">Close</button></div>';
    h += '<p class="small mut" style="margin:4px 0">' + v.members.length + (v.members.length === 1 ? ' member' : ' members') + ' \u00b7 owner fee ' + (v.fee_bps / 100) + '% \u00b7 ' + saved + '</p>';
    if (own && v.waiting.length) {
      h += '<p class="small" style="margin:8px 0 4px"><b>Asking to join</b></p>' + v.waiting.map((w, i) =>
        '<div class="row" style="margin-bottom:4px"><span class="small" title="' + esc(w.address) + '">' + esc(short(w.address)) + '</span><button class="btn" type="button" data-pl-act="approve" data-i="' + i + '">Approve</button><button class="btn sec" type="button" data-pl-act="refuse" data-i="' + i + '">Refuse</button></div>').join('');
    }
    if (own) h += '<button class="btn block" type="button" data-pl-act="invite" style="margin-top:6px">Invite a friend</button>';
    h += '<div class="tscroll" style="margin-top:8px;overflow-x:auto"><table><tr><th>Member</th><th>Share</th><th>H/s</th><th>Waiting payout</th><th></th></tr>' + v.members.map((m, i) =>
      '<tr><td title="' + esc(m.address || m.account) + '">' + esc(short(m.address || m.account)) + (m.owner ? ' (owner)' : '') + '</td><td>' + esc(m.share_pct) + '%</td><td>' + esc(Math.round(m.hashrate || 0)) + '</td><td>' + esc(fmt(m.owed)) + '</td><td>' + (own && !m.owner ? '<button class="btn sec" type="button" data-pl-act="remove" data-i="' + i + '">Remove</button>' : '') + '</td></tr>').join('') + '</table></div>';
    const invites = (v.record.pool.invites || []).filter((x) => x.until > height);
    if (own && invites.length) {
      h += '<p class="small" style="margin:8px 0 4px"><b>Open invites</b></p>' + invites.map((x) =>
        '<div class="row" style="margin-bottom:4px"><span class="small mut">ends in about ' + Math.max(1, Math.round((x.until - height) / 360)) + ' h</span><button class="btn sec" type="button" data-pl-act="revoke" data-v="' + esc(x.code_hash) + '">Revoke</button></div>').join('');
    }
    const queue = (v.payout_queue || []).slice(0, 5);
    if (queue.length) h += '<p class="small mut" style="margin:8px 0 0;word-break:break-all">Next to be paid: ' + queue.map((q) => esc(short(q.address)) + ' ' + esc(fmt(q.owed))).join(', ') + '</p>';
    if (entry) {
      h += cur && cur.id === v.id && !desktop ? '<p class="small" style="margin:8px 0 0">This device mines here: choose <b>In a pool</b> and press Start.</p>'
        : '<button class="btn sec block" type="button" data-pl-act="mine" style="margin-top:8px">Mine in this pool</button>';
    }
    box.innerHTML = h;
  }

  // Sign the owner's next version of the pool shown, and hand it to the network.
  async function change(what) {
    const id = shown.view.id;
    for (let attempt = 0; attempt < 2; attempt++) {
      const f = await findPool(id, shown.door);
      if (!f) throw new Error('No node has this pool right now. Try again in a moment.');
      const record = await sign({op: 'change', chain: f.view.chain_id, record: JSON.stringify(f.view.record), height: f.view.height, change: JSON.stringify(what)});
      const r = await publish('/api/pool/object', record, f.door);
      if (cur && cur.id === id) base = f.door;
      shown.door = f.door;
      if (r.new !== false) return;   // false: a newer version got there first, so build on that one
    }
    throw new Error('The pool was changed somewhere else at the same time. Try again.');
  }

  let busy = false;
  async function act(button, work) {
    if (busy) return;
    busy = true; button.disabled = true; say('');
    try { await work(); }
    catch (e) { say(e.message, e.message !== 'Cancelled.'); }
    finally { busy = false; button.disabled = false; }
    await again();
  }

  function inviteLink(id, code) {
    const hosted = location.protocol.startsWith('http') && !['localhost', '127.0.0.1', 'appassets.androidplatform.net'].includes(location.hostname);
    return (hosted ? new URL(VEY.root + 'wallet/mine.html', location.href).href : PAGES + 'wallet/mine.html') + '#p=' + id + '.' + code;
  }
  async function makeInvite() {
    const id = shown.view.id;
    const code = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    await change({invite: {code, blocks: INVITE_BLOCKS}});
    const link = inviteLink(id, code);
    $('pl-link').textContent = link;
    $('pl-qr').innerHTML = window.VeyQR && link.length <= 200 ? window.VeyQR.svg(link, 220) : '';
    $('pl-out').classList.remove('hidden');
    say('Invite ready.');
  }

  async function create() {
    const record = walletRecord();
    if (!record) throw new Error('Create a wallet on this device first (a new, empty one is fine).');
    const m = await myPools(record.addr);
    if (!m) throw new Error('No reachable node keeps private pools yet.');
    const name = $('pl-name').value.trim() || 'friends';
    const signed = await sign({op: 'create', chain: m.chain, name, feeBps: Number($('pl-fee').value) || 0});
    const made = JSON.parse((await call({op: 'check', chain: m.chain, record: signed})).out);
    await publish('/api/pool/object', signed, m.door);
    choose({id: made.id, name: made.name});
    base = m.door;
    $('pl-create').open = false; $('pl-name').value = '';
    say('Your pool \u201c' + made.name + '\u201d is ready. Tap Invite a friend.');
  }

  // ---- joining with an invite ----
  function readInvite(text) {
    const m = /#p=([0-9a-f]{64})\.([0-9a-f]{32})(?![0-9a-f])/i.exec(String(text || ''));
    if (m) return {pool: m[1].toLowerCase(), code: m[2].toLowerCase()};
    const j = /#j=([^\s]+)/.exec(String(text || ''));
    if (!j) return null;
    let v; try { v = JSON.parse(decodeURIComponent(j[1])); } catch (_) { return null; }
    if (!Array.isArray(v) || v.length < 3) return null;
    const [name, url, key] = v.map(String);
    return okUrl(url) && okKey(key) ? {name: name.slice(0, 40), url: url.replace(/\/+$/, ''), key} : null;
  }
  let offered = null;   // the invited pool, once its record is checked
  function takeInvite(v) {
    invite = v; offered = null;
    store(KEY_JOIN, invite);
    $('pl-out').classList.add('hidden');
    say('');
  }
  async function invited() {
    $('pl-invited').classList.toggle('hidden', !invite);
    if (!invite) return;
    const text = $('pl-invited-text'), go = $('pl-join');
    if (invite.url) {
      if (location.protocol === 'https:' && !/^https:/.test(invite.url) && !local(invite.url)) {
        text.textContent = 'This pool has no secure address (https), so a browser cannot join it. Use the miner program instead.';
        go.classList.add('hidden'); return;
      }
      text.textContent = 'Invite to \u201c' + invite.name + '\u201d at ' + invite.url + '. Only continue if you trust the person who sent it.';
      go.classList.remove('hidden'); return;
    }
    if (!offered || offered.id !== invite.pool) {
      const f = await findPool(invite.pool, base);
      if (!invite) return;
      if (!f) { text.textContent = 'Looking for the pool you were invited to\u2026'; go.classList.add('hidden'); return; }
      try {
        // the node is not trusted: the record must be signed by the owner and be the pool in the link
        const checked = JSON.parse((await call({op: 'check', chain: f.view.chain_id, record: JSON.stringify(f.view.record)})).out);
        if (checked.id !== invite.pool) throw new Error('This node sent another pool.');
        offered = Object.assign(checked, {door: f.door});
      } catch (e) { text.textContent = e.message; go.classList.add('hidden'); return; }
    }
    text.textContent = 'You are invited to \u201c' + offered.name + '\u201d: ' + offered.members + (offered.members === 1 ? ' member' : ' members') + ', owner fee ' + (offered.fee_bps / 100) + '%.'
      + (okAddr(myAddr()) ? '' : ' First create a wallet on this device (a new, empty one is fine) or paste an address.');
    go.classList.remove('hidden');
  }
  async function join() {
    if (!invite) return;
    if (invite.url) {
      old = {name: invite.name, url: invite.url, key: invite.key}; cur = null; base = own; info = null;
      store(KEY_OLD, old); localStorage.removeItem(KEY_CUR); takeInvite(null); open = '';
      window.dispatchEvent(new Event('vey-pool-invite'));
      say(desktop ? 'This computer\u2019s node cannot mine in a pool on one node; use the miner program for it.' : 'Using this pool. Press Start mining; the owner must approve your address first.');
      return;
    }
    const address = myAddr();
    if (!okAddr(address)) throw new Error('Create a wallet on this device first (a new, empty one is fine) or paste an address.');
    if (!offered) throw new Error('The pool is not found yet. Try again in a moment.');
    const pool = {id: offered.id, name: offered.name}, door = offered.door;
    const m = await myPools(address);
    const member = !!m && m.pools.some((p) => p.id === pool.id);
    if (!member) await publish('/api/pool/join', (await call({op: 'join', pool: pool.id, address, code: invite.code})).out, door);
    takeInvite(null);
    choose(pool);
    base = door;
    say(member ? 'You are a member of this pool.' : desktop ? 'Request sent. When the owner approves you, this computer mines in the pool by itself if mining is on.' : 'Request sent. When the owner approves you, mining starts: choose In a pool and press Start.');
  }
  function fromLink() {
    const v = /^#[pj]=/.test(location.hash) && readInvite(location.hash);
    if (!v) return false;
    takeInvite(v);
    // the code stays out of the address bar and the history
    history.replaceState(null, '', location.pathname + location.search);
    return true;
  }

  $('pl-make').onclick = (ev) => act(ev.currentTarget, create);
  $('pl-join').onclick = (ev) => act(ev.currentTarget, join);
  $('pl-inv-read').onclick = () => {
    const v = readInvite($('pl-inv-in').value);
    if (!v) { say('This is not a valid pool invite.', true); return; }
    takeInvite(v); $('pl-inv-in').value = ''; again();
  };
  $('pl-public').onclick = () => { open = ''; shown = null; $('pl-out').classList.add('hidden'); say(''); choose(null); again(); };
  $('pl-copylink').onclick = (ev) => { const b = ev.currentTarget; navigator.clipboard.writeText($('pl-link').textContent).then(() => { b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy invite link'; }, 1500); }, () => say('Select the link and copy it.')); };

  root.addEventListener('click', (ev) => {
    const t = ev.target.closest('[data-pl-tab]');
    if (t) { tab = t.dataset.plTab; root.querySelectorAll('[data-pl-tab]').forEach((x) => x.classList.toggle('sec', x !== t)); renderCmd(); return; }
    const c = ev.target.closest('[data-pl-copy]');
    if (c) { const txt = c.parentElement.querySelector('pre').textContent; navigator.clipboard.writeText(txt).then(() => { c.textContent = 'Copied'; setTimeout(() => { c.textContent = 'Copy'; }, 1500); }); return; }
    const o = ev.target.closest('[data-pl-open]');
    if (o) { open = o.dataset.plOpen; $('pl-out').classList.add('hidden'); say(''); again(); return; }
    const b = ev.target.closest('[data-pl-act]');
    if (!b || !shown) return;
    const v = shown.view, what = b.dataset.plAct, i = Number(b.dataset.i);
    if (what === 'close') { open = ''; shown = null; $('pl-out').classList.add('hidden'); detail(); return; }
    if (what === 'mine') { choose({id: v.id, name: v.name}); again(); return; }
    if (what === 'invite') act(b, makeInvite);
    else if (what === 'approve') { const w = v.waiting[i]; act(b, async () => { await change({approve: {address: w.address, invite_pk: w.invite_pk, sig: w.sig}}); say('Approved. They are in the pool.'); }); }
    else if (what === 'refuse') { const w = v.waiting[i]; act(b, async () => { await change({refuse: w.invite_pk}); say('Refused.'); }); }
    else if (what === 'remove') { const m = v.members[i]; if (confirm('Remove this member? Work already done is still paid.')) act(b, async () => { await change({remove: m.account}); say('Removed.'); }); }
    else if (what === 'revoke') { const hash = b.dataset.v; act(b, async () => { await change({revoke: hash}); $('pl-out').classList.add('hidden'); say('Invite revoked.'); }); }
  });

  $('pl-all').href = new URL(VEY.root + 'pool.html', location.href).href;
  window.addEventListener('hashchange', () => { if (fromLink()) again(); });
  fromLink();
  renderCmd(); refresh();
})();
