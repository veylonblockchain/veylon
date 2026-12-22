// Developer Mode shell (testnet). Loaded after ../assets/site.js by every page under dev/.
// It draws the TESTNET banner, the developer menu and Exit, and asks for the confirmation
// when a page is opened without it (a shared link, a bookmark).
'use strict';
const DEV_PAGES = [['', 'Home'], ['wallet.html', 'Wallet (test)'], ['wallet.html#dex', 'DEX'], ['wallet.html#launch', 'Launch'], ['wallet.html#domains', 'Domains'], ['../launchpad.html', 'L2 Launchpad'], ['../veilos/', 'VeilOS'], ['../market.html', 'OmniSwap'], ['../superapp/', 'SuperApp'], ['explorer.html', 'Explorer'], ['faucet.html', 'Faucet'], ['tools.html', 'L2 · Tools'], ['api.html', 'API & docs']];
// One tap out: forget the confirmation and show the public site again.
function devExit(page) {
  sessionStorage.removeItem(VEY_DEV_FLAG);
  try { localStorage.setItem('veylon.network', 'mainnet'); localStorage.setItem('veylon.transparency.net.v1', 'mainnet'); localStorage.setItem('vey.mode', 'simple'); } catch (_) {}
  window.top.location.href = new URL(VEY.root + (page || 'home.html'), location.href).href;
}
function devShell(active) {
  try { localStorage.setItem('veylon.network', 'testnet'); localStorage.setItem('veylon.transparency.net.v1', 'testnet'); } catch (_) {}
  if (window.name === 'vey-inapp' && window.parent !== window) document.documentElement.classList.add('in-wallet');
  const banner = document.createElement('div'); banner.className = 'tn-banner'; banner.setAttribute('role', 'status');
  banner.innerHTML = '<b>TESTNET</b><span>no real value</span><span class="st-live" id="vey-live">node: checking&hellip;</span><button type="button" class="tn-exit">Exit &#10005;</button>';
  const head = document.createElement('header'); head.className = 'dev-top';
  head.innerHTML = `<div class="wrap"><a class="dev-brand" href="./"><img src="test-icon.svg" alt="" width="26" height="26">Veylon Developer</a>
    <nav class="dev-nav" aria-label="Developer Mode">${DEV_PAGES.map(([u, t]) => `<a href="${u || './'}" class="${active === u ? 'on' : ''}">${t}</a>`).join('')}</nav></div>`;
  document.body.prepend(head); document.body.prepend(banner);
  banner.querySelector('.tn-exit').onclick = () => devExit();
  const on = head.querySelector('.dev-nav a.on'); if (on) on.parentElement.scrollLeft = Math.max(0, on.offsetLeft - 90);
  const foot = document.createElement('footer');
  foot.innerHTML = `<div class="wrap"><p>Developer Mode &middot; Veylon testnet. Test coins have no value, nothing here is a mainnet balance, and the test chain can be reset.</p>
    <div class="row"><button type="button" class="btn sec" data-a="exit">Exit to the public site</button><button type="button" class="btn sec" data-a="node">Test node connection</button></div></div>`;
  foot.querySelector('[data-a=exit]').onclick = () => devExit();
  foot.querySelector('[data-a=node]').onclick = () => veyRpcDialog();
  document.body.append(foot);
  document.querySelectorAll('[data-exit]').forEach(b => b.onclick = () => devExit(b.dataset.exit));
  const gate = () => { if (!sessionStorage.getItem(VEY_DEV_FLAG)) veyDevDialog(true); };
  gate(); addEventListener('pageshow', e => { if (e.persisted) gate(); });
  veyLive();
}
// "2 min ago" for a block time in milliseconds.
function devAgo(ms) {
  const s = Math.max(0, Math.round((Date.now() - Number(ms)) / 1000));
  return s < 90 ? s + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago';
}
