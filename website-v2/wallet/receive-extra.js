// Receive screen extras (QR code, network line, explorer link) and the "Wallets on this device" card.
// Reads the page only; never touches keys. A QR can carry the short name (vey1@name), not the long address.
(function () {
  'use strict';
  var me = document.currentScript, base = me ? me.src : location.href;
  var DEV = document.body.dataset.dev === '1';
  var V = (typeof VEY !== 'undefined' && VEY) || window.VEY || {};
  var net = DEV ? 'Developer Mode test wallet (tVEY, no value)' : V.testchain ? 'Local test chain (no value)' : 'Mainnet (real value)';
  var explorer = new URL(DEV ? '../dev/explorer.html' : '../explorer.html', base).href;
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }

  function build() {
    var pane = $('t-receive'); if (!pane || $('rx-box')) return;
    var box = el('div', 'card', ''); box.id = 'rx-box'; box.style.cssText = 'padding:14px;margin-bottom:14px;text-align:center';
    box.innerHTML = '<div class="row" style="justify-content:space-between;text-align:left"><span class="pill ' + (DEV || V.testchain ? 'warn' : 'live') + '" id="rx-net"></span><a id="rx-exp" class="small" target="_blank" rel="noopener">Open in explorer</a></div>' +
      '<div id="rx-qr" style="margin:12px auto 6px;width:210px;max-width:100%;background:#fff;border-radius:10px;padding:2px;line-height:0" role="img" aria-label="QR code of your short name"></div>' +
      '<p class="small mut" id="rx-note" style="margin:6px 0 0"></p>';
    pane.insertBefore(box, pane.firstChild);
    $('rx-net').textContent = net; $('rx-exp').href = explorer;
  }
  function paint() {
    var n = $('h-name'), t = n ? (n.textContent || '').trim() : '';
    var q = $('rx-qr'), note = $('rx-note'); if (!q) return;
    var ok = /^vey1@[A-Za-z0-9._-]{1,60}$/.test(t) || /^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$/.test(t);
    if (ok && window.VeyQR && window.VeyQR.maxBytes && new TextEncoder().encode(t).length <= window.VeyQR.maxBytes) {
      q.style.display = ''; q.innerHTML = window.VeyQR.svg(t, 210); q.dataset.text = t;
      note.textContent = 'Scan to pay ' + t + '. The QR holds only the short name; the payer checks the safety code below.';
    } else {
      q.style.display = 'none'; q.innerHTML = ''; delete q.dataset.text;
      note.textContent = 'A QR code needs a short name: the full address holds post-quantum keys and is far too long for a QR. Get a free short name below, or copy the full address.';
    }
  }
  function slots() {
    var pane = $('t-settings'); if (!pane || $('wd-box')) return;
    var rows = [['vey.wallet.mainnet', 'Mainnet wallet'], ['vey.wallet.testchain', 'Local test-chain wallet'], ['vey.wallet.devtest', 'Developer Mode test wallet']];
    var here = DEV ? 'vey.wallet.devtest' : V.testchain ? 'vey.wallet.testchain' : 'vey.wallet.mainnet';
    var h = '<p><b>Wallets on this device</b></p><ul class="small" style="margin:6px 0 8px;padding-left:18px">';
    rows.forEach(function (r) {
      var has = false; try { has = !!localStorage.getItem(r[0]); } catch (_) {}
      h += '<li>' + r[1] + ': ' + (has ? 'saved' : 'none') + (r[0] === here ? ' <b>(this page)</b>' : '') + '</li>';
    });
    h += '</ul><p class="small mut" style="margin:0">One wallet per network on each device. Several accounts and custom networks are not built yet. To use another wallet here, write down the recovery phrase, remove this one, then restore the other. Networks are chosen by the page you open; Developer Mode keeps test coins fully apart from real ones.</p>';
    var b = el('div', 'card', h); b.id = 'wd-box'; b.style.cssText = 'padding:14px;margin-bottom:16px';
    pane.insertBefore(b, pane.firstChild);
  }
  function start() {
    build(); slots(); paint();
    var n = $('h-name'); if (n) new MutationObserver(paint).observe(n, {childList: true, characterData: true, subtree: true});
    var tabs = document.querySelectorAll('.tabs button[data-t="settings"]');
    for (var i = 0; i < tabs.length; i++) tabs[i].addEventListener('click', function () { var o = $('wd-box'); if (o) o.remove(); slots(); });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
