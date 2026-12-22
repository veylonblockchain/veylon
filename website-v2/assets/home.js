// Home page: the download button for this system, the orb, short names state and live numbers from a node (no reload).
'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const os = veyOS(), cta = $('cta-dl');
  const phone = os === 'android' || os === 'ios';
  // Android gets the signed APK itself, a computer gets its own package, an iPhone gets the home screen steps.
  // If the release list cannot be read, the button still leads to the download page.
  if (os === 'ios') { cta.textContent = 'Add Veylon to your iPhone'; cta.href = 'download.html#install'; }
  else if (os === 'android' || os === 'windows' || os === 'linux') {
    cta.textContent = os === 'android' ? 'Download the Android app' : 'Download for ' + VEY_OS_NAME[os];
    veyPackage(os).then(p => {
      cta.href = p.url; cta.setAttribute('download', '');
      const note = $('cta-note');
      if (os === 'android') note.replaceChildren(veySafety(p));
      else note.innerHTML = `Node + Miner ${veyEsc(p.version)} &middot; <a href="download.html">all editions and checksums</a>`;
    }).catch(() => {});
  } else cta.textContent = 'See all downloads';

  if (phone) $('o-mine').href = 'wallet/mine.html';
  const orb = VeyOrb.create($('orbbox'), $('orb'), [...document.querySelectorAll('.olink')]);
  const names = s => {  // the chain itself says whether short names are on
    const h = s.handles; if (!h) return;
    const left = 10080 - Number(s.height);
    $('name-state').className = 'st' + (h.enabled ? ' on' : '');
    $('name-state').textContent = h.enabled ? 'Live now.' : left > 0 ? 'Switches on at block 10,080, in about ' + (left > 360 ? Math.round(left / 360) + ' h.' : Math.max(1, Math.round(left / 6)) + ' min.') : 'Switching on now.';
  };
  let blocks = [], tip = null, busy = false;
  const num = n => Number(n || 0).toLocaleString('en-US');
  const amount = v => (Number(v || 0) / 1e9).toLocaleString('en-US', {maximumFractionDigits: 2}) + ' VEY';
  const ago = s => s < 90 ? Math.max(0, Math.round(s)) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? (s / 3600).toFixed(1) + ' h' : Math.round(s / 86400) + ' d';
  const set = (id, v) => { const e = $(id); if (e.textContent !== String(v)) { const first = e.textContent === '–'; e.textContent = v; if (!first) { e.classList.add('tick'); setTimeout(() => e.classList.remove('tick'), 700); } } };
  const pill = (cls, text) => { const p = $('net-pill'); p.className = 'pill ' + cls; p.textContent = text; };

  function ages() {
    if (!blocks.length) return;
    const s = (Date.now() - blocks[0].timestamp_ms) / 1000;
    $('k-age').textContent = ago(s);
    document.querySelectorAll('#blk td[data-ts]').forEach(td => { td.textContent = ago((Date.now() - Number(td.dataset.ts)) / 1000) + ' ago'; });
    $('net-idle').hidden = s < 600;
    if (s >= 600) $('net-idle').textContent = 'No new block for ' + ago(s) + '. Miners keep the chain moving: join in.';
  }
  function table(fresh) {
    const rows = blocks.slice(0, 6).map(b => `<tr class="${fresh.has(b.hash) ? 'new' : ''}"><td><a class="num" href="explorer.html?q=${Number(b.height)}">#${num(b.height)}</a></td><td data-ts="${Number(b.timestamp_ms)}"></td><td class="num">${num(b.tx_count)}</td><td class="h c-h">${veyEsc(String(b.hash).slice(0, 20))}&hellip;</td></tr>`).join('');
    $('blk').tBodies[0].innerHTML = rows || '<tr><td colspan="4" class="mut">Only the first (genesis) block so far.</td></tr>';
  }
  async function tick() {
    if (busy) return; busy = true;
    try {
      const s = await veyApi('/api/status');
      pill('live', 'live data');
      set('k-h', num(s.height)); orb.setPeers(Number(s.peers) || 0); names(s);
      set('k-mined', amount(s.mined_total));
      $('net-msg').textContent = 'Live from the chain. Updates every 5 seconds.';
      if (s.tip !== tip || !blocks.length) {
        const list = await veyApi('/api/blocks/latest?limit=30');
        const seen = new Set(blocks.map(b => b.hash)), fresh = new Set(blocks.length ? list.filter(b => !seen.has(b.hash)).map(b => b.hash) : []);
        if (tip !== null && s.tip !== tip) orb.pulse();
        blocks = list; tip = s.tip;
        const t = list.map(b => b.timestamp_ms);
        set('k-avg', t.length > 1 ? ago((Math.max(...t) - Math.min(...t)) / (t.length - 1) / 1000) : '–');
        table(fresh);
      }
      ages();
    } catch (e) {
      pill('bad', 'offline');
      $('net-msg').textContent = 'No node is answering right now, so no numbers are shown. Try again in a moment, or choose a node under “Node connection” at the bottom.';
    } finally { busy = false; }
  }
  tick();
  setInterval(() => { if (!document.hidden) tick(); }, 5000);
  setInterval(() => { if (!document.hidden) ages(); }, 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
})();
