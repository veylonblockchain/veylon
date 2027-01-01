// Signs private-pool records away from the page (QIP-0044). A record carries proof of work, which takes a few
// seconds, so the screen must stay free. The wallet is opened here with its password and stays in this worker
// only: neither the seed nor a key goes back to the page, and the worker talks to no node.
import init, {WebWallet, set_network, argon2id_key, mining_pool_check, mining_pool_join} from './pkg/veylon_wasm.js';
import {unb64} from './store.js';

const IDLE_MS = 5 * 60 * 1000;
let ready = null, W = null, who = '', idle = 0;

function lock() {
  if (W) { try { W.free(); } catch (_) {} }
  W = null; who = '';
}

// The same record the wallet screen writes: AES-256-GCM, the key from Argon2id (old records: PBKDF2).
async function open(record, password) {
  const salt = unb64(record.salt);
  let key;
  if (record.v >= 2) {
    const raw = argon2id_key(password, salt);
    try { key = await crypto.subtle.importKey('raw', raw, {name: 'AES-GCM'}, false, ['decrypt']); } finally { raw.fill(0); }
  } else {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    key = await crypto.subtle.deriveKey({name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256'}, base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  }
  let plain;
  try { plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(record.iv)}, key, unb64(record.ct)); }
  catch (_) { throw new Error('Wrong password.'); }
  lock();
  W = WebWallet.from_seed(JSON.parse(new TextDecoder().decode(plain)).seed);
  who = record.addr;
}

self.onmessage = async e => {
  const m = e.data;
  try {
    if (!ready) ready = init();
    await ready;
    set_network(m.network);
    let out;
    if (m.op === 'check') out = mining_pool_check(m.chain, m.record);
    else if (m.op === 'join') out = mining_pool_join(m.pool, m.address, m.code);
    else if (m.op === 'lock') { lock(); out = ''; }
    else {
      if (m.op === 'open') { await open(m.wallet, m.password); out = ''; }
      else if (!W || who !== m.addr) { self.postMessage({id: m.id, locked: true}); return; }
      else if (m.op === 'create') out = W.mining_pool_create(m.chain, m.name, m.feeBps);
      else if (m.op === 'change') out = W.mining_pool_change(m.chain, m.record, m.height, m.change);
      else throw new Error('unknown request');
      clearTimeout(idle); idle = setTimeout(lock, IDLE_MS);
    }
    self.postMessage({id: m.id, out});
  } catch (err) {
    self.postMessage({id: m.id, error: String((err && err.message) || err)});
  }
};
