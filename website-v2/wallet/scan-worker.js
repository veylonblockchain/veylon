// Background coin finder for a long first read: gets one /api/scan page, tries each output with the wallet's own key and returns the
// positions that belong to the wallet. It only reads; the page adopts nothing from it except that list. The seed stays in this browser:
// the worker is the same origin and has no network access of its own here.
import init, {WebWallet, set_network, hash_pairs} from './pkg/veylon_wasm.js';

let ready = null, W = null, who = '';
self.onmessage = async e => {
  const m = e.data;
  try {
    if (!ready) ready = init();
    await ready;
    set_network(m.network);
    if (m.op === 'hash') { self.postMessage({id: m.id, hits: hash_pairs(m.bytes)}); return; } // pairs of tree nodes -> parents
    if (!W || who !== m.addr) { W = WebWallet.from_seed(m.seed); who = m.addr; }
    self.postMessage({id: m.id, hits: W.scan_hits(m.txt)});
  } catch (err) {
    self.postMessage({id: m.id, error: String((err && err.message) || err)});
  }
};
