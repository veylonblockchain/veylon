// One unlock per session. The decrypted keys live only in this page's memory, and a normal link would
// load another page and lose them. So while the wallet is unlocked, the rest of the site opens in a
// frame on top of the wallet, and Back (the arrow, or the browser's and phone's own) returns to it.
// Also here: the history of the wallet tabs and the idle auto-lock. Nothing secret is stored anywhere.
const IDLE_KEY = 'vey.wallet.idle';                 // minutes; only a preference
const IDLE_CHOICES = [5, 15, 30, 60, 360];
const ROOT = new URL('../', location.href).pathname;
// the page that holds the unlocked keys: the wallet, or the test wallet of Developer Mode
const WALLET = document.body.dataset.dev === '1' ? [ROOT + 'dev/wallet.html'] : [ROOT + 'wallet/', ROOT + 'wallet/index.html'];
const IN_APP = location.hostname === 'appassets.androidplatform.net'; // the Android shell opens other pages outside
const FRAME = 'vey-inapp';
const $ = id => document.getElementById(id);

let api = null;          // {isUnlocked, lock(soft), tab(name)} from app.js
let overlay = null, frame = null, lastUse = Date.now(), locking = false;
const here = () => (history.state && history.state.vey ? history.state : {vey: 'tab', tab: 'receive', n: 0});

export const idleMinutes = () => { const m = Number(localStorage.getItem(IDLE_KEY)); return IDLE_CHOICES.includes(m) ? m : 360; };
const used = () => { lastUse = Date.now(); };

function selectTab(name) {
  const b = document.querySelector(`.tabs button[data-t="${CSS.escape(name === 'forge' || name === 'launch' ? 'tokens' : name)}"]`);
  if (!b) return null;
  api.tab(b.dataset.t);
  return b.dataset.t;
}
function arrow() {
  const b = $('m-back');
  if (!b) return;
  const inside = here().n > 0;
  b.classList.toggle('hidden', !inside);
  // One back button, not two: the site's phone bar stays only while the wallet shows none of its own.
  const bar = document.querySelector('.vey-back');
  if (bar) bar.style.display = inside ? 'none' : '';
}

// ---------- history ----------
export function goTab(name) {
  closeOverlay();
  const t = selectTab(name) || 'receive', s = here();
  if (s.vey !== 'tab' || s.tab !== t) history.pushState({vey: 'tab', tab: t, n: s.n + 1}, '');
  arrow(); scrollTo(0, 0);
}
function openPage(url) {
  const s = here();
  if (s.vey !== 'page' || s.url !== url) history.pushState({vey: 'page', url, n: s.n + 1}, '');
  showOverlay(url);
}
function onPop(e) {
  if (locking) return location.reload();
  const s = e.state && e.state.vey ? e.state : {vey: 'tab', tab: 'receive'};
  if (!api.isUnlocked()) { if (s.vey !== 'page') closeOverlay(); return; } // locked beside a running miner
  if (s.vey === 'page') showOverlay(s.url);
  else { closeOverlay(); selectTab(s.tab); arrow(); }
}

// ---------- the frame with the rest of the site ----------
function buildOverlay() {
  overlay = document.createElement('div');
  overlay.className = 'inapp hidden';
  overlay.innerHTML = `<div class="inapp-bar"><button type="button" class="btn sec" data-a="back" aria-label="Back">&#8592; Back</button>
    <span class="inapp-title"></span><button type="button" class="btn sec" data-a="wallet">Wallet</button><button type="button" class="btn sec" data-a="lock">Lock</button></div>`;
  overlay.querySelector('[data-a=back]').onclick = () => history.back();
  overlay.querySelector('[data-a=wallet]').onclick = () => goTab(document.querySelector('.tabs button.on')?.dataset.t || 'receive');
  overlay.querySelector('[data-a=lock]').onclick = () => lockNow();
  document.body.append(overlay);
}
function framePath() { try { return frame.contentWindow.location.href; } catch (_) { return ''; } }
function showOverlay(url) {
  if (!overlay) buildOverlay();
  overlay.classList.remove('hidden');
  overlay.querySelector('[data-a=lock]').classList.toggle('hidden', !api.isUnlocked());
  document.documentElement.style.overflow = 'hidden';
  if (!frame) {
    frame = document.createElement('iframe');
    frame.name = FRAME; frame.title = 'Veylon page'; frame.allow = 'clipboard-write; screen-wake-lock';
    frame.addEventListener('load', frameLoaded);
    frame.src = url;                       // set before it is attached, so it adds no history entry
    overlay.append(frame);
  } else if (framePath() !== url) frame.contentWindow.location.replace(url);
}
function closeOverlay() {
  if (!overlay) return;
  overlay.classList.add('hidden');
  document.documentElement.style.overflow = '';
  if (frame) { frame.remove(); frame = null; }
}
function frameLoaded() {
  if (!frame) return;
  let w, d;
  try { w = frame.contentWindow; d = w.document; } catch (_) { return; }
  if (WALLET.includes(w.location.pathname)) return goTab(w.location.hash.slice(1) || 'receive'); // never a second wallet inside the first
  overlay.querySelector('.inapp-title').textContent = d.title.split(/[:|(]|\u00b7/)[0].replace(/\s*Veylon( Blockchain)?\s*/, ' ').trim(); // the short page name
  listen(w, true);
}

// ---------- links ----------
// What a click or a search box would open: 'tab', 'page', 'window' (a file or another site) or null (leave it alone).
function route(u) {
  if (!/^https?:$/.test(u.protocol)) return null;
  const site = u.origin === location.origin && u.pathname.startsWith(ROOT);
  if (site && WALLET.includes(u.pathname)) return 'tab';
  if (IN_APP && !(site && u.pathname.startsWith(ROOT + 'wallet/'))) return null;
  if (!site || /\.(apk|zip|gz|exe|json|txt|pdf|sha256|sig|md)$/i.test(u.pathname)) return 'window';
  return 'page';
}
function follow(u, kind, w) {
  if (kind === 'window') return void window.open(u.href, '_blank', 'noopener');
  if (kind === 'tab') return goTab(u.hash.slice(1) || 'receive');
  if (w !== window && u.pathname === w.location.pathname && u.search === w.location.search) return void (w.location.hash = u.hash);
  openPage(u.href);
}
function listen(w, inFrame) {
  // bubbling phase: a page that handles a link itself has already called preventDefault
  w.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href]');
    if (!a || e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    if (a.hasAttribute('download') || (a.target && a.target !== '_self') || !(inFrame || api.isUnlocked())) return;
    const u = new URL(a.href, w.location.href), kind = route(u);
    if (!kind) return;
    e.preventDefault();
    follow(u, kind, w);
  });
  w.addEventListener('submit', e => {
    const f = e.target;
    if (e.defaultPrevented || (f.method || '').toLowerCase() !== 'get' || !(inFrame || api.isUnlocked())) return;
    const u = new URL(f.getAttribute('action') || w.location.href, w.location.href);
    u.search = new URLSearchParams(new FormData(f)).toString();
    const kind = route(u);
    if (kind !== 'page') return;
    e.preventDefault();
    openPage(u.href);
  });
  for (const ev of ['pointerdown', 'keydown', 'touchstart', 'wheel', 'scroll']) w.addEventListener(ev, used, {capture: true, passive: true});
}

// ---------- locking ----------
const stopShown = d => { try { return d.querySelector('#go').textContent === 'Stop'; } catch (_) { return false; } };
const mining = () => stopShown(document) || stopShown(frame && frame.contentDocument); // the app has the miner on its own page
export function lockNow() {
  if (!api.isUnlocked()) return;
  const n = here().n;
  closeOverlay(); api.lock(false);
  // Step back to the first wallet entry before reloading, so Back after the next unlock stays in this page.
  if (n > 0) { locking = true; history.go(-n); setTimeout(() => location.reload(), 700); }
  else location.reload();
}
function checkIdle() {
  if (!api.isUnlocked() || Date.now() - lastUse < idleMinutes() * 60000) return;
  if (!mining()) return lockNow();
  // The light miner needs no keys: wipe them and let it go on; the wallet itself shows the unlock screen.
  api.lock(true);
  if (overlay) overlay.querySelector('[data-a=lock]').classList.add('hidden');
}

export function initSession(hooks) {
  api = hooks;
  history.scrollRestoration = 'manual';
  listen(window, false);
  addEventListener('popstate', onPop);
  setInterval(checkIdle, 2000);
  // timers sleep in a hidden tab or a background app: check the moment it is shown again
  document.addEventListener('visibilitychange', () => { if (!document.hidden) checkIdle(); });
  addEventListener('pageshow', checkIdle);
  const sel = $('st-idle');
  const label = () => { const n = $('m-idle'), m = idleMinutes(); if (n) n.textContent = `Unlocked. Locks after ${m < 60 ? m + ' minutes' : m === 60 ? '1 hour' : m / 60 + ' hours'} without use.`; };
  if (sel) { sel.value = String(idleMinutes()); sel.onchange = () => { localStorage.setItem(IDLE_KEY, sel.value); used(); label(); }; }
  label();
  if ($('m-back')) $('m-back').onclick = () => history.back();
}

// ---------- payment links ----------
export function dropRequest() { const b = $('s-req'); if (!b) return; b.remove(); const m = $('s-memo'); if (m) m.value = ''; }
// wallet/#pay=vey1@shop&amount=5&note=Order%2012 (a shared request, a QR or a shop's "Pay with Veylon" button).
// It only fills the Send form. Nothing is sent without the usual name check and the Send press.
function payLink() {
  const h = location.hash.slice(1);
  if (!h.startsWith('pay=')) return false;
  const p = new URLSearchParams(h);
  history.replaceState(history.state, '', location.pathname + location.search + '#send'); // a reload does not refill
  const to = (p.get('pay') || '').trim(), amount = (p.get('amount') || '').trim(), note = (p.get('note') || '').slice(0, 120);
  const okTo = /^[A-Za-z0-9@._-]{1,4000}$/.test(to), okAmount = !amount || (/^\d{1,12}(\.\d{1,9})?$/.test(amount) && Number(amount) > 0);
  let box = $('s-req');
  if (!box) {
    box = document.createElement('p'); box.id = 's-req'; box.className = 'notice'; box.setAttribute('role', 'status'); box.style.whiteSpace = 'pre-line';
    $('t-send').prepend(box);
  }
  box.classList.toggle('err', !(okTo && okAmount));
  if (!(okTo && okAmount)) { box.textContent = 'This payment link is damaged. Ask the recipient for a new one.'; return true; }
  const put = (id, v) => { const f = $(id); if (!f) return; f.value = v; f.dispatchEvent(new Event('input', {bubbles: true})); };
  box.dataset.to = to;
  put('s-to', to); put('s-amt', amount); put('s-memo', note);
  // another recipient: the note of this request must not travel to someone else (the field is hidden in the simple view)
  if (!$('s-to').dataset.req) { $('s-to').dataset.req = '1'; $('s-to').addEventListener('input', () => { const b = $('s-req'); if (b && $('s-to').value !== b.dataset.to) dropRequest(); }); }
  box.textContent = 'Payment request from a link. Check who and how much, then press Send.' + (note ? '\nNote sent privately to the recipient: ' + note : '');
  return true;
}

// Called every time the wallet opens (first unlock, new wallet, unlock after a soft lock).
let hashWatch = false;
export function sessionOpened() {
  used(); locking = false;
  // a link such as wallet.html#dex clicked while the wallet is already open must still switch the tab
  if (!hashWatch) { hashWatch = true; addEventListener('hashchange', () => { if (locking || !api.isUnlocked()) return; if (payLink()) return void selectTab('send'); const t = location.hash.slice(1); if (t) selectTab(t); }); }
  const want = payLink() ? 'send' : location.hash.slice(1);
  const t = (want && selectTab(want)) || document.querySelector('.tabs button.on')?.dataset.t || 'receive';
  const s = here();
  history.replaceState({vey: 'tab', tab: t, n: s.n}, '');
  arrow();
}
export const openTab = goTab;
