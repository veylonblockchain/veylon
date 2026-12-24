// Background signer: builds one self-payment (a merge) away from the page, so the wallet screen never freezes while the
// post-quantum proof is computed. It gets a copy of the wallet (seed + synced coins) for each job, works on its own copy and
// returns the signed transaction plus the new wallet state. The page submits the transaction and only then adopts the state.
// The seed never leaves this browser: the worker is the same origin and has no network access of its own here.
import init, {WebWallet, set_network} from './pkg/veylon_wasm.js';

let ready = null, W = null, who = '';
self.onmessage = async e => {
  const m = e.data;
  try {
    if (!ready) ready = init();
    await ready;
    set_network(m.network);
    if (!W || who !== m.addr) { W = WebWallet.from_seed(m.seed); who = m.addr; }
    W.import_state(m.state);
    const tx = W.build_send(m.to, m.amount, m.fee, m.memo || '');
    self.postMessage({id: m.id, tx, state: W.export_state()});
  } catch (err) {
    self.postMessage({id: m.id, error: String((err && err.message) || err)});
  }
};
