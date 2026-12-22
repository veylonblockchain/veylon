/* Veylon splash: enter on click / tap / Enter / Space / TV remote OK, or automatically after 1.5 s (a "Skip" button is visible the whole time); only on the first visit. No external code. */
(function () {
  'use strict';
  // Keep every page on the newest published version (see sw.js).
  if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register('sw.js', {updateViaCache: 'none'}).catch(function () {});
  var TARGET = 'home.html', WAIT = 1500, seen = false;
  try { seen = localStorage.getItem('vey.seen') === '1'; localStorage.setItem('vey.seen', '1'); } catch (e) {}
  if (seen && location.search !== '?intro') { location.replace(TARGET); return; }
  var portal = document.getElementById('enter-portal');
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var left = false;
  function enter(ev) {
    if (ev && ev.preventDefault) ev.preventDefault();
    if (left) return; left = true;
    document.body.classList.add('leaving');
    setTimeout(function () { location.replace(TARGET); }, reduce ? 0 : 200);
  }
  if (portal) {
    portal.addEventListener('click', enter);
    try { portal.focus({ preventScroll: true }); } catch (e) { portal.focus(); }
  }
  document.addEventListener('click', enter);
  document.addEventListener('keydown', function (ev) {
    var k = ev.key, c = ev.keyCode;
    if (k === 'Enter' || k === ' ' || k === 'Spacebar' || k === 'Select' || k === 'Accept' || k === 'OK' || c === 13 || c === 32 || c === 29443 || c === 65376) enter(ev);
  });
  setTimeout(enter, WAIT);

  /* ambient particles */
  var cv = document.getElementById('particles');
  if (!cv || !cv.getContext) return;
  var cx = cv.getContext('2d'), W = 0, H = 0, dpr = 1, P = [], raf = 0, last = 0;
  function size() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth; H = window.innerHeight;
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    cx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var n = Math.max(28, Math.min(90, Math.round(W * H / 22000)));
    P = [];
    for (var i = 0; i < n; i++) P.push(make(true));
  }
  function make(init) {
    var cyan = Math.random() < 0.45;
    return { x: Math.random() * W, y: init ? Math.random() * H : H + 10, r: 0.6 + Math.random() * 1.8, vy: 4 + Math.random() * 14, vx: (Math.random() - 0.5) * 6,
      ph: Math.random() * 6.28, sp: 0.4 + Math.random() * 1.2, rgb: cyan ? '34,211,238' : '167,139,250' };
  }
  function frame(t) {
    raf = requestAnimationFrame(frame);
    var dt = Math.min(0.05, (t - last) / 1000 || 0.016); last = t;
    cx.clearRect(0, 0, W, H);
    for (var i = 0; i < P.length; i++) {
      var p = P[i];
      p.y -= p.vy * dt; p.x += (p.vx + Math.sin(t / 2500 + p.ph) * 4) * dt;
      if (p.y < -10) P[i] = p = make(false);
      var a = 0.25 + 0.5 * (0.5 + 0.5 * Math.sin(t / 1000 * p.sp + p.ph));
      cx.beginPath(); cx.fillStyle = 'rgba(' + p.rgb + ',' + a.toFixed(3) + ')'; cx.arc(p.x, p.y, p.r, 0, 6.2832); cx.fill();
    }
  }
  function drawStatic() {
    cx.clearRect(0, 0, W, H);
    for (var i = 0; i < P.length; i++) { var p = P[i]; cx.beginPath(); cx.fillStyle = 'rgba(' + p.rgb + ',0.4)'; cx.arc(p.x, p.y, p.r, 0, 6.2832); cx.fill(); }
  }
  size();
  window.addEventListener('resize', function () { size(); if (reduce) drawStatic(); });
  if (reduce) { drawStatic(); return; }
  document.addEventListener('visibilitychange', function () { if (document.hidden) { cancelAnimationFrame(raf); } else { last = 0; raf = requestAnimationFrame(frame); } });
  raf = requestAnimationFrame(frame);
})();
