// Veylon wallet service worker: caches the app shell so the wallet opens offline.
// Node API calls (/api/...) are never cached.
const CACHE = 'veylon-wallet-v72-delta';
const SHELL = ['./', './index.html', './app.js', './chain-fix.js', './scan-worker.js', './dex.js', './btc.js', './stake.js', './l2.js','./launch.js', './purse.js', './testunit.js', './handles.js', './book.js', './boot.js', './apk.js', './store.js', './session.js', './mine.html', './mine.js', './pools.js', './pool-worker.js', './miner-worker.js', './miner-pkg/veylon_miner.js', './miner-pkg/veylon_miner_bg.wasm', './bip39-en.js', './qr.js', './scan.js', './jsqr.js', './receive-extra.js', './received.js', './dex-mm.css', './files.js', './manifest.webmanifest', './pkg/veylon_wasm.js', './pkg/veylon_wasm_bg.wasm',
  '../assets/site.css', '../assets/site.js', '../assets/install.js', '../manifest.webmanifest', '../assets/logo.webp', '../assets/logo-192.png', '../network.json', '../seedlist-mainnet.json'];
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL.map(u => new Request(u, {cache: 'reload'})))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('veylon-wallet-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.includes('/api/')) return;
  // network first (fresh code), cache fallback (offline)
  e.respondWith(fetch(e.request, {cache: 'no-cache'}).then(r => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); } return r; }).catch(() => caches.match(e.request)));
});
