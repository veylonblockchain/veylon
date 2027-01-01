// Veylon app service worker: caches everything the app needs so it opens and signs offline.
// Node API calls (/api/...) are never cached.
const CACHE = 'veylon-app-v53-pools';
const W = '../wallet/';
const SHELL = ['./', './index.html', './shell.js', './manifest.webmanifest',
  ...['app.js', 'chain-fix.js', 'handles.js', 'book.js', 'apk.js', 'store.js', 'session.js', 'mine.js', 'pools.js', 'pool-worker.js', 'miner-worker.js', 'sign-worker.js', 'received.js', 'miner-pkg/veylon_miner.js', 'miner-pkg/veylon_miner_bg.wasm', 'bip39-en.js', 'pw-eye.js', 'qr.js', 'scan.js', 'jsqr.js', 'receive-extra.js', 'dex-mm.css', 'dex.js', 'btc.js', 'stake.js', 'l2.js','launch.js', 'files.js', 'purse.js', 'pkg/veylon_wasm.js', 'pkg/veylon_wasm_bg.wasm'].map(f => W + f),
  '../assets/site.css', '../assets/site.js', '../assets/install.js', '../assets/logo-192.png', '../network.json', '../seedlist-mainnet.json'];
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL.map(u => new Request(u, {cache: 'reload'})))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('veylon-app-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.includes('/api/')) return;
  // network first (fresh code), cache fallback (offline)
  e.respondWith(fetch(e.request, {cache: 'no-cache'}).then(r => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); } return r; }).catch(() => caches.match(e.request, {ignoreSearch: true})));
});
