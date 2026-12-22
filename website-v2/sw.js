// Veylon site service worker: the app opens offline, and a new release always wins when online.
// Images are cache-first. Pages, code and the node list are network-first (cache only as fallback),
// so a fix reaches you at once. Live chain data comes from other origins or /api/ and is never cached,
// and nothing outside SHELL is ever stored. Keys and passwords never pass through here.
const CACHE = 'veylon-v3.0.14';
const SHELL = ['./', './index.html', './home.html', './download.html', './explorer.html', './market.html', './tools.html', './storage.html', './operators.html', './compare.html', './technology.html', './whitepaper.html', './docs.html', './forge.html', './review.html', './roadmap.html', './roadmap.json', './ai-review.json', './manifest.webmanifest',
  './network.json', './seedlist-mainnet.json', './assets/site.css', './assets/site.js', './assets/veylon-mesh.js', './assets/transparency.js', './assets/market.js', './assets/tools.js', './assets/install.js', './assets/splash.css', './assets/splash.js',
  './assets/explorer.css', './assets/explorer.js', './assets/explorer-net.js', './assets/explorer-viz.js',
  './assets/home.css', './assets/home.js', './assets/orb3d.js', './assets/roadmap.js', './assets/compare.js', './assets/favicon.svg', './assets/veylon-orb-art.webp',
  './assets/logo.webp', './assets/logo-192.png', './assets/logo-512.png', './assets/logo-maskable-512.png', './assets/favicon.png', './assets/apple-touch-icon.png'];
const KNOWN = new Set(SHELL.map(u => new URL(u, self.location).href));
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE)
  .then(c => c.addAll(SHELL.map(u => new Request(u, {cache: 'reload'})))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys()
  .then(ks => Promise.all(ks.filter(k => k.startsWith('veylon-site-') && k !== CACHE).map(k => caches.delete(k))))
  .then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin || r.headers.has('range') || u.pathname.includes('/downloads/') || u.pathname.includes('/api/')) return;
  const key = u.origin + u.pathname, known = KNOWN.has(key);
  if (known && /\.(png|webp|svg)$/.test(u.pathname)) { e.respondWith(caches.match(key).then(hit => hit || fetch(r))); return; }
  e.respondWith(fetch(r, {cache: 'no-cache'}).then(res => {
    if (known && res.ok) { const copy = res.clone(); e.waitUntil(caches.open(CACHE).then(c => c.put(key, copy))); }
    return res;
  }).catch(async () => (await caches.match(key)) || (r.mode === 'navigate' ? caches.match(new URL('./home.html', self.location).href) : Response.error())));
});
