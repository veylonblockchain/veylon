// "Pay with Veylon": one line on any web page.
//   <script src="https://aegisai-sol.github.io/veylon-site/pay.js" data-to="vey1@yourshop" data-amount="5" data-note="Order 12"></script>
// data-to: your free short name (vey1@...) or your .vey name. data-amount and data-note are optional.
// data-qr="1" also shows a QR code. The button opens the buyer's Veylon wallet with the form filled in.
// It never touches money or keys, calls no server and sets no cookie.
(function () {
  'use strict';
  var s = document.currentScript; if (!s) return;
  var to = (s.getAttribute('data-to') || '').trim();
  var amount = (s.getAttribute('data-amount') || '').trim().replace(',', '.');
  var note = (s.getAttribute('data-note') || '').trim().slice(0, 120);
  var box = document.createElement('span');
  box.style.cssText = 'display:inline-block;text-align:center;font:600 15px/1.3 system-ui,sans-serif';
  var put = function () { s.parentNode.insertBefore(box, s.nextSibling); };
  if (!/^(vey1@[a-z0-9._-]{1,60}|[a-z0-9][a-z0-9.-]{0,60}\.vey)$/i.test(to) || (amount && !(/^\d{1,12}(\.\d{1,9})?$/.test(amount) && Number(amount) > 0))) {
    box.textContent = 'Veylon payment button: check data-to and data-amount.';
    return put();
  }
  var p = new URLSearchParams({pay: to}); if (amount) p.set('amount', amount); if (note) p.set('note', note);
  var url = (s.getAttribute('data-wallet') || new URL('wallet/index.html', s.src).href) + '#' + p.toString();
  var a = document.createElement('a');
  a.href = url; a.target = '_blank'; a.rel = 'noopener';
  a.textContent = amount ? 'Pay ' + amount + ' VEY with Veylon' : 'Pay with Veylon';
  a.style.cssText = 'display:inline-block;padding:12px 20px;border-radius:10px;background:linear-gradient(135deg,#7C3AED,#0891B2);color:#fff;text-decoration:none';
  box.appendChild(a);
  put();
  if (s.getAttribute('data-qr') !== '1') return;
  var show = function () {
    var svg = window.VeyQR && window.VeyQR.svg(url, 200); if (!svg) return;
    var q = document.createElement('div');
    q.style.cssText = 'margin:10px auto 0;width:204px;background:#fff;border-radius:10px;padding:2px;line-height:0';
    q.innerHTML = svg; // drawn by the QR code file from the same place as this one; it holds only the link above
    box.appendChild(q);
  };
  if (window.VeyQR) return show();
  var lib = document.createElement('script');
  lib.src = new URL('wallet/qr.js', s.src).href; lib.onload = show;
  document.head.appendChild(lib);
})();
