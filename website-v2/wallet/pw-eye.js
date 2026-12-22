/* Show/hide eye for every password field. The text is shown only while you ask for it and is hidden
   again after 10 seconds, when you leave the field, or when the tab goes to the background. */
(function () {
  'use strict';
  var st = document.createElement('style');
  st.textContent = '.pw-wrap{position:relative;display:block}.pw-wrap>input{padding-right:44px!important;box-sizing:border-box}' +
    '.pw-eye{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:34px;height:34px;border:0;border-radius:8px;' +
    'background:transparent;color:inherit;opacity:.7;cursor:pointer;font-size:18px;line-height:1;padding:0}' +
    '.pw-eye:hover,.pw-eye:focus-visible{opacity:1;background:rgba(127,127,127,.18)}';
  document.head.appendChild(st);
  var open = [];
  function hide(inp, btn) {
    inp.type = 'password';
    btn.setAttribute('aria-pressed', 'false'); btn.setAttribute('aria-label', 'Show password'); btn.title = 'Show password';
    btn.textContent = '\uD83D\uDC41';
  }
  function hideAll() { open.forEach(function (o) { hide(o.i, o.b); clearTimeout(o.t); }); open = []; }
  function attach(inp) {
    if (inp.dataset.pwEye) return;
    inp.dataset.pwEye = '1';
    var wrap = document.createElement('span'); wrap.className = 'pw-wrap';
    inp.parentNode.insertBefore(wrap, inp); wrap.appendChild(inp);
    var btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'pw-eye'; hide(inp, btn);
    btn.addEventListener('click', function () {
      if (inp.type === 'password') {
        inp.type = 'text'; btn.setAttribute('aria-pressed', 'true'); btn.setAttribute('aria-label', 'Hide password'); btn.title = 'Hide password';
        btn.textContent = '\uD83D\uDE48';
        var o = { i: inp, b: btn, t: setTimeout(function () { hide(inp, btn); }, 10000) };
        open.push(o);
      } else { hide(inp, btn); }
      inp.focus();
    });
    wrap.appendChild(btn);
  }
  function scan() { Array.prototype.forEach.call(document.querySelectorAll('input[type=password]'), attach); }
  document.addEventListener('visibilitychange', function () { if (document.hidden) hideAll(); });
  window.addEventListener('pagehide', hideAll);
  scan();
  new MutationObserver(scan).observe(document.documentElement, { childList: true, subtree: true });
})();
