// Veylon web wallet (PWA). Keys are generated and used only in this browser (WebAssembly build of
// veylon-wallet-core: ML-DSA-65 + ML-KEM-768). The encrypted wallet is stored in localStorage.
import init, {WebWallet, set_network, domain_quote_for, domain_rules, token_create_fee, argon2id_key } from './pkg/veylon_wasm.js';
import {b64, unb64, saveState, loadState, dropState} from './store.js';
import {initNames, refreshName, recipient, rememberPaid, clearCheck, resolveName, review, asName} from './handles.js';
import {initBook, addRecent, sendAnim} from './book.js';
import {initSession, sessionOpened, lockNow, openTab, dropRequest} from './session.js';
import {initDex, dexEnter, dexAfterSync} from './dex.js?v=swap1';
import {initL2, l2Enter, l2AfterSync} from './l2.js?v=names2';
import {initStake, stakeEnter, stakeAfterSync} from './stake.js';
import {initLaunch, launchEnter, launchAfterSync} from './launch.js';
import {receivedCard} from './received.js';
import {initFiles, filesEnter, filesAfterSync} from './files.js';
import {initPurse, purseEnter, purseAfterSync} from './purse.js';
import {isLost, fillLost} from './chain-fix.js';
import './testunit.js'; // the test wallet writes tVEY, never VEY
const $ = id => document.getElementById(id);
const DEV = document.body.dataset.dev === '1'; // the Developer Mode test wallet (dev/wallet.html): testnet only, its own keys
const KEY = DEV ? 'vey.wallet.devtest' : VEY.testchain ? 'vey.wallet.testchain' : 'vey.wallet.mainnet'; // a test wallet never mixes with the real one
const BACKUP_FILE = DEV ? 'veylon-TESTNET-seed-backup.txt' : 'veylon-seed-backup.txt';
// One seed gives the same account on both networks, so the start of the address (after vey1/veyt1) shows a shared seed.
const keyPart = a => String(a || '').replace(/^veyt?1/, '').slice(0, 130);
const usesMainnetKeys = addr => { try { return keyPart(JSON.parse(localStorage.getItem('vey.wallet.mainnet')).addr) === keyPart(addr); } catch (_) { return false; } };
const SHARED_KEYS = 'This recovery phrase belongs to the mainnet wallet in this browser. The test wallet must have its own keys: create a new test wallet.';
const OLD_TESTNET_KEY = 'vey.wallet.testnet-v2'; // a testnet v2 wallet saved earlier in this browser is kept untouched
const VIEWS = ['v-loading', 'v-welcome', 'v-create', 'v-backup', 'v-unlock', 'v-main'];
const show = v => VIEWS.forEach(x => $(x).classList.toggle('hidden', x !== v));
const err = (id, m) => { const e = $(id); e.textContent = m || ''; e.classList.toggle('hidden', !m); };
const SW_VERSION = 2;
const APP = !!document.body.dataset.app; // the standalone app page (app/), not the website wallet

// ---------- 24-word seed phrase (BIP-39 English, bip39-en.js) + backup file ----------
// The 24 words encode the same 32-byte recovery key (64 hex chars) that the wallet already uses.
let BK = null, ST = null; // {hex, words, addr} while shown; cleared when hidden
function renderWords(olId, words) {
  const ol = $(olId); ol.textContent = '';
  words.split(' ').forEach((w, i) => { const li = document.createElement('li'); const n = document.createElement('span'); n.className = 'n'; n.textContent = (i + 1) + '. '; li.appendChild(n); li.appendChild(document.createTextNode(w)); ol.appendChild(li); });
}
// The note about private payments follows what the network does now (QIP-0043).
function zkNote(on) {
  for (const el of document.querySelectorAll('#stark-honesty, [data-zk-note]')) {
    if (el.dataset.plain === undefined) el.dataset.plain = el.innerHTML;
    el.innerHTML = on ? el.dataset.plain.replace('and not zero-knowledge yet', 'and use zero-knowledge proofs, without an external audit') : el.dataset.plain;
  }
}

async function makeBackup(hex) { return {hex, words: await VeylonBip39.seedHexToMnemonic(hex), addr: W.address()}; }
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); return true; } catch (_) {}
  const ta = document.createElement('textarea'); ta.value = t; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select(); let ok = false; try { ok = document.execCommand('copy'); } catch (_) {}
  ta.value = ''; ta.remove(); return ok;
}
function backupFileText(b) {
  const lines = b.words.split(' ').map((w, i) => String(i + 1).padStart(2, ' ') + '. ' + w);
  return [DEV ? 'Veylon TESTNET wallet backup (test coins, no value). Never use this phrase for a mainnet wallet.' : 'Veylon wallet backup', '====================', '',
    'Created: ' + new Date().toISOString(),
    'Wallet address: ' + b.addr, '',
    '24-word seed phrase (BIP-39 English, in order):', ...lines, '',
    'Seed phrase on one line:', b.words, '',
    '64-character hex recovery key (same wallet, older format):', b.hex, '',
    'SECURITY WARNING',
    '- Anyone who has this seed phrase or recovery key can spend all coins in this wallet.',
    '- Keep this file offline in a safe place. Do not upload it to cloud storage, email or chat.',
    '- Veylon will never ask you for your seed phrase or recovery key.',
    '- The 24 words are the standard BIP-39 encoding of the Veylon 64-character recovery key.', ''].join('\n');
}
function saveBackupFile(b) {
  const url = URL.createObjectURL(new Blob([backupFileText(b)], {type: 'text/plain;charset=utf-8'}));
  const a = document.createElement('a'); a.href = url; a.download = BACKUP_FILE; a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
// Two random word positions the user has to type back before the new wallet opens.
let BKQ = [];
function showBackupStep(checking) {
  if (!$('bk-check')) return;
  $('bk-show').classList.toggle('hidden', checking); $('bk-check').classList.toggle('hidden', !checking);
  $('bk-w1').value = $('bk-w2').value = ''; err('bk-err', '');
}
function askBackupWords() {
  const r = crypto.getRandomValues(new Uint32Array(2)), a = r[0] % 24, b = (a + 1 + r[1] % 23) % 24;
  BKQ = [a, b].sort((x, y) => x - y);
  BKQ.forEach((n, i) => { $('bk-l' + (i + 1)).textContent = 'Word number ' + (n + 1); });
  showBackupStep(true); $('bk-w1').focus();
}
function clearBackupViews() {
  BK = null; ST = null;
  for (const id of ['bk-words', 'bk-seed', 'st-words', 'st-hex', 'bk-msg', 'st-msg']) if ($(id)) $(id).textContent = '';
  if ($('bk-hexdet')) $('bk-hexdet').open = false;
  showBackupStep(false);
  if ($('st-seed-box')) $('st-seed-box').classList.add('hidden');
}
async function parseRestoreInput(raw) {
  const t = String(raw || '').trim();
  const compact = t.replace(/\s+/g, '');
  if (/^[0-9a-fA-F]{64}$/.test(compact)) return compact.toLowerCase();
  if (!window.VeylonBip39) throw new Error('The seed phrase module did not load. Reload the page, or restore with the 64-character recovery key.');
  const ws = VeylonBip39.normalizeWords(t);
  if (ws.length === 24 || (ws.length > 1 && !/^[0-9a-fA-F]+$/.test(compact))) return VeylonBip39.mnemonicToSeedHex(t);
  throw new Error('Enter your 24-word seed phrase or your recovery key (64 hex characters, 0-9 and a-f).');
}
let W = null, AES = null, GEN = null, MINFEE = 10000, restoring = false, syncing = false;

// ---------- encryption at rest (WebCrypto) ----------
// New wallets and every unlocked old one use Argon2id (in the WebAssembly engine) + AES-256-GCM.
// Records saved before 2.4.1 used PBKDF2; they are re-encrypted after the first successful unlock.
async function deriveKey(pw, salt, kdf = 'argon2id') {
  if (kdf === 'argon2id') {
    const raw = argon2id_key(pw, salt);
    try { return await crypto.subtle.importKey('raw', raw, {name: 'AES-GCM'}, false, ['encrypt', 'decrypt']); } finally { raw.fill(0); }
  }
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256'}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
const kdfOf = s => s.v >= 2 ? 'argon2id' : 'pbkdf2';
async function persist() {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(JSON.stringify({seed: W.seed()}));
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, AES.key, pt);
  localStorage.setItem(KEY, JSON.stringify({v: 2, kdf: 'argon2id', addr: W.address(), salt: AES.salt, iv: b64(iv), ct: b64(ct)}));
  // synced coins: only a cache, so a failure here must never stop a sync or a payment
  try { await saveState(KEY, AES.key, W.export_state()); } catch (e) { console.warn('wallet cache not saved', e); }
}
async function unlock(pw) {
  const s = JSON.parse(localStorage.getItem(KEY));
  const key = await deriveKey(pw, unb64(s.salt), kdfOf(s));
  let pt; try { pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(s.iv)}, key, unb64(s.ct)); } catch (_) { throw new Error('Wrong password.'); }
  const o = JSON.parse(new TextDecoder().decode(pt));
  W = WebWallet.from_seed(o.seed);
  // records saved by earlier versions still carry the state inside
  const state = await loadState(KEY, key) || o.state;
  if (state) try { W.import_state(state); } catch (_) { W.reset_state(); }
  AES = {key, salt: s.salt};
  if (kdfOf(s) !== 'argon2id') { const salt = crypto.getRandomValues(new Uint8Array(16)); AES = {key: await deriveKey(pw, salt), salt: b64(salt)}; await persist(); }
}

// ---------- payments signed while offline (app only) ----------
// The signed payment is kept encrypted on the device and sent when a node answers. Only one can wait
// at a time, so two payments can never be signed over the same coins.
let OUT = null, flushing = false;
const showNodeCount = () => { $('st-node').textContent = 'Connected'; veyNodeCounts().then(n => { if (n.total) $('st-node').textContent = 'Connected: ' + n.up + ' of ' + n.total + ' nodes'; }).catch(() => {}); };
const netError = e => e instanceof TypeError || /TimeoutError|AbortError/.test(e && e.name) || /No Veylon node reachable/.test(e && e.message);
const outboxKey = KEY + '.outbox';
async function saveOutbox() { if (OUT) await saveState(outboxKey, AES.key, JSON.stringify(OUT)); else await dropState(outboxKey); }
async function loadOutbox() { OUT = null; if (APP) try { OUT = JSON.parse(await loadState(outboxKey, AES.key)); } catch (_) {} renderOutbox(); }
function renderOutbox() {
  if (!APP) return;
  $('ob-box').classList.toggle('hidden', !OUT);
  if (!OUT) return;
  $('ob-what').textContent = OUT.amt + ' VEY to ' + (OUT.payee || OUT.to.slice(0, 14) + '\u2026' + OUT.to.slice(-10));
  $('ob-note').textContent = OUT.note || 'Signed on this device ' + new Date(OUT.at).toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit'}) + '. It is sent when a node answers.';
}
const outboxBusy = id => { if (OUT) err(id, 'A signed payment is still waiting to be sent. Send or delete it first (on the Home tab).'); return !!OUT; };
async function flushOutbox() {
  if (!OUT || !W || flushing) return;
  flushing = true; $('ob-send').disabled = true;
  const note = m => { if (OUT) OUT.note = m; renderOutbox(); };
  try {
    await sync();
    let r;
    try { r = await veyPost('/api/submit', OUT.tx); }
    catch (e) {
      if (netError(e)) return note('No connection yet. It will be sent automatically.');
      if (/unknown or expired anchor/i.test(e.message)) {
        // too old for the chain: nodes check spent coins first, so signing it again cannot pay twice
        W.clear_pending();
        OUT.tx = W.build_send(OUT.to, OUT.amt, OUT.fee, OUT.memo); OUT.at = Date.now();
        await persist(); await saveOutbox();
        r = await veyPost('/api/submit', OUT.tx);
      } else if (/already committed|already spent|double spend/i.test(e.message)) {
        OUT = null; await saveOutbox(); renderOutbox(); await sync();
        return err('s-ok', 'These coins are already spent on the network: the waiting payment (or another one from this wallet) went through. Check your balance.');
      } else return note('The network refused it: ' + e.message + '. Delete it and make a new payment.');
    }
    OUT = null; await saveOutbox(); await persist(); render(); renderOutbox();
    err('s-ok', 'The saved payment was sent. Transaction ' + r.tx_hash.slice(0, 16) + '... is waiting for a block.');
    waitTx(r.tx_hash);
  } catch (e) { note('Not sent yet: ' + (e.message || e)); }
  finally { flushing = false; $('ob-send').disabled = false; }
}
async function dropOutbox() {
  if (!OUT || flushing || !confirm('Delete the waiting payment? It was not confirmed by the network.')) return;
  OUT = null; await saveOutbox(); W.clear_pending(); await persist(); render(); renderOutbox();
}

// ---------- sync with the node ----------
let syncP = null;
// A second caller waits for the sync that is already running (it used to return at once, and a payment could then be signed
// on an old list of coins).
function sync() { if (!syncP) syncP = syncRun().finally(() => { syncP = null; }); return syncP; }
async function syncRun() {
  syncing = true; err('m-err');
  let failed = null;
  try {
    // A node that fails is set aside and the next one is tried.
    for (let attempt = 0; attempt < 4; attempt++) {
      try { await veyEndpoint(); } catch (e) { failed = e; break; }
      try { await syncNode(); failed = null; break; } catch (e) {
        failed = e;
        // A node that keeps only recent blocks is set aside; the full-history ones are tried again (they may have been slow, not dead).
        if (e && e.pruned) { VEY.bad.clear(); VEY.endpoint = null; } else veyFail();
      }
    }
    let online = true;
    try { await veyEndpoint(); } catch (_) { online = false; }
    if (online) {
      $('m-node').classList.add('hidden'); showNodeCount();
      if (APP) $('m-err').classList.remove('info');
      if (failed) err('m-err', 'Cannot sync: ' + (failed.message || failed) + ' Try again in a minute, or choose another node in Settings.');
    } else if (APP && (!navigator.onLine || VEY.tried.every(t => t[1] === 'not answering'))) {
      $('st-node').textContent = 'Offline'; $('m-node').classList.add('hidden');
      err('m-err', 'Offline. The balance is from the last sync. You can still view your address and sign a payment; it is sent when you are back online.');
      $('m-err').classList.add('info');
    } else {
      $('st-node').textContent = 'No node is answering'; veyNodeHelp($('m-node'), sync);
    }
  } finally { syncing = false; }
}
// Background helpers for a long first read: each one finds the wallet's own coins in a page (the slow step) in its own thread.
// If workers are missing or fail, the page does everything itself, as before (a missing answer is null).
let SCAN = null;
function scanPool() {
  if (SCAN) return SCAN;
  SCAN = {ws: [], rr: 0, id: 0, wait: new Map()};
  if (typeof Worker === 'undefined') return SCAN;
  try {
    const n = Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 2) - 1));
    const dead = () => { for (const r of SCAN.wait.values()) r(null); SCAN.wait.clear(); for (const w of SCAN.ws) { try { w.terminate(); } catch (_) {} } SCAN.ws = []; };
    for (let k = 0; k < n; k++) {
      const w = new Worker(new URL('./scan-worker.js', import.meta.url), {type: 'module'});
      w.onmessage = e => { const r = SCAN.wait.get(e.data.id); if (r) { SCAN.wait.delete(e.data.id); r(e.data.error ? null : e.data.hits); } };
      w.onerror = dead;
      SCAN.ws.push(w);
    }
  } catch (_) { SCAN.ws = []; }
  return SCAN;
}
function poolCall(msg) {
  const S = scanPool();
  if (!S.ws.length) return Promise.resolve(null);
  return new Promise(res => {
    const id = ++S.id, w = S.ws[S.rr++ % S.ws.length], timer = setTimeout(() => { S.wait.delete(id); res(null); }, 90000);
    S.wait.set(id, v => { clearTimeout(timer); res(v); });
    try { w.postMessage({...msg, id, network: netName()}); } catch (_) { S.wait.delete(id); clearTimeout(timer); res(null); }
  });
}
const scanHits = txt => poolCall({op: 'scan', addr: W.address(), seed: W.seed(), txt});
// Hashing the coin tree is the other slow part (about 1 ms per coin): after a long first read the hashes are made by the helpers.
async function buildTree() {
  W.tree_lazy(false);
  const S = SCAN, nw = S ? S.ws.length : 0;
  if (!nw || !W.tree_work) return;
  for (let guard = 0; guard < 100000; guard++) {
    const w = W.tree_work(500 * nw);
    if (!w.length) break;
    const dv = new DataView(w.buffer, w.byteOffset, w.byteLength);
    const level = dv.getUint32(0, true), start = Number(dv.getBigUint64(4, true)), count = dv.getUint32(12, true);
    if (count < 64) break; // the small top of the tree: the page does it itself
    const per = Math.ceil(count / nw), jobs = [];
    for (let k = 0; k < nw && k * per < count; k++) jobs.push(poolCall({op: 'hash', bytes: w.slice(16 + k * per * 64, 16 + Math.min(count, (k + 1) * per) * 64)}));
    const parts = await Promise.all(jobs);
    if (parts.some(x => !x)) break; // a helper failed: the page finishes alone (prepareFast)
    const out = new Uint8Array(parts.reduce((s, x) => s + x.length, 0));
    let o = 0; for (const x of parts) { out.set(x, o); o += x.length; }
    W.tree_put(level, start, out);
    const [d, nd] = String(W.paths_progress()).split('/').map(Number);
    $('m-prog').style.width = (nd ? Math.min(99, Math.round(100 * d / nd)) : 99) + '%';
    $('m-sync').textContent = `Preparing fast payments (one time): ${nd ? Math.min(99, Math.round(100 * d / nd)) : 99}%. Keep this page open.`;
  }
}
function scanClose() {
  if (!SCAN) return;
  for (const r of SCAN.wait.values()) r(null);
  for (const w of SCAN.ws) { try { w.terminate(); } catch (_) {} }
  SCAN = null;
}
async function syncNode() {
    if (!GEN) {
      const g = await veyApi('/api/genesis');
      CHEIGHT = Number((await veyApi('/api/status')).height) || 0;
      GEN = g; MINFEE = (GEN.params && GEN.params.min_fee) || MINFEE; feeUi(); treasuryUi(); if (domFlex()) domInit();
    }
    if (DEV) { if (GEN.chain_id !== (await veyCfg()).testnet.chain_id) throw new Error('Connected node is not the Veylon testnet (' + GEN.chain_id + ').'); }
    else if (VEY.testchain ? !/devnet|testnet|local/.test(GEN.chain_id) : GEN.chain_id !== 'veylon-mainnet') throw new Error('Connected node is not Veylon mainnet (' + GEN.chain_id + ').');
    // A test chain can be started again from nothing, with a new genesis or the same one. What was read from the old one is
    // not on the new one, so it is read anew; the first block tells them apart.
    if (GEN.chain_id !== 'veylon-mainnet') {
      const first = await veyApi('/api/block/1').catch(() => null);
      if (first && first.hash) {
        const seen = 'vey_first_' + GEN.chain_id + '_' + W.address().slice(-16);
        if (Number(W.synced_height()) > 0 && localStorage.getItem(seen) !== first.hash) W.reset_state();
        localStorage.setItem(seen, first.hash);
      }
    }
    if (Number(W.synced_height()) === 0 || GEN.chain_id !== 'veylon-mainnet') {
      try { W.ingest_genesis(JSON.stringify(GEN)); }
      catch (e) {
        if (String(e).includes('different genesis')) { W.reset_state(); W.ingest_genesis(JSON.stringify(GEN)); }
        else if (!String(e).includes('already')) throw e;
      }
    }
    // Pages are fetched one after the other, but the slow part (finding the wallet's own coins, about 1 ms per output) runs in
    // background workers while the next pages are fetched; the main wallet then only does the cheap part, strictly in order.
    const inflight = [];
    let nextFrom = Number(W.synced_height()) + 1, more = true, lastSave = performance.now(), lazyOn = false;
    const ingestPage = async p => {
      const hits = await p.hits;
      if (hits) W.ingest_scan_hinted(p.txt, hits); else W.ingest_scan(p.txt);
      $('m-prog').style.width = (p.j.tip ? Math.min(100, 100 * Number(W.synced_height()) / p.j.tip) : 100) + '%';
      $('m-sync').textContent = `synced ${W.synced_height()} / ${p.j.tip}`;
      if (performance.now() - lastSave > 6000) { lastSave = performance.now(); await persist(); } // keep the progress if the app is closed during a long sync
    };
    const drain = async all => { while (inflight.length && (all || inflight.length >= 5 || inflight[0].ready)) await ingestPage(inflight.shift()); };
    try {
      for (let i = 0; i < 500 && more; i++) {
        const from = nextFrom;
        // A slow door (more than 20 s for one page) is dropped and the next one is tried; a page that took over 8 s moves the
        // rest of the sync to another door.
        const ep = await veyEndpoint(), t0 = performance.now();
        const r = await fetch(ep + `/api/scan?from=${from}&limit=1000`, {cache: 'no-store', signal: AbortSignal.timeout(20000)});
        if (!r.ok) throw new Error('scan failed: HTTP ' + r.status);
        let txt = await r.text();
        const j = JSON.parse(txt), main = GEN.chain_id === 'veylon-mainnet';
        if (typeof j.zk === 'boolean' && W.set_zk) { W.set_zk(j.zk); zkNote(j.zk); } // also when there is no new block to read
        // A node without old blocks answers a scan with the blocks it has and skips the rest: the wallet would build a wrong coin
        // tree (no payment could then be accepted). So every page from such a node is checked, and the first page from any node.
        if ((i === 0 || VEY.pruned.has(ep)) && j.tip >= from && !(main && isLost(from))) {
          const b = await fetch(ep + '/api/block/' + from, {cache: 'no-store', signal: AbortSignal.timeout(10000)});
          if (b.status === 404) { VEY.pruned.add(ep); const e = new Error('This node does not keep old blocks (it needs Full storage).'); e.pruned = true; throw e; }
        }
        if (performance.now() - t0 > 8000 && j.to < j.tip) {
          // move on to another full-history door, but never drop the only one
          const arch = (await veyEndpoints()).filter(x => !VEY.pruned.has(x) && !VEY.bad.has(x));
          if (arch.length > 1) { VEY.bad.add(ep); VEY.endpoint = null; }
        }
        if (main) txt = fillLost(j, txt); // a block that this node lost is put back before the page is read
        if (j.to >= j.from || j.blocks.length) {
          const big = j.tip - from >= 3000 && scanPool().ws.length > 0;
          if (big && !lazyOn) { lazyOn = true; W.tree_lazy(true); }
          const p = {txt, j, ready: false, hits: big ? scanHits(txt) : Promise.resolve(null)};
          p.hits.then(() => { p.ready = true; });
          inflight.push(p);
        }
        if (j.to >= j.tip || j.to < from) more = false; else nextFrom = j.to + 1;
        await drain(!more);
      }
      await drain(true);
      if (lazyOn) { $('m-sync').textContent = 'Preparing fast payments (one time)...'; await buildTree(); }
    } catch (e) {
      try { await drain(true); } catch (_) {} // pages that were already read are kept
      throw e;
    } finally { try { if (lazyOn) W.tree_lazy(false); } catch (_) {} scanClose(); }
    try { if (W.release_stale_pending) W.release_stale_pending(60n); } catch (_) {} // a lost payment must not lock coins for ever
    await prepareFast();
    await publicBalance();
    render(); await persist();
    await verifyTree();
}
// The wallet's coin tree must give the same root as the network's. A wrong tree (read once from a node without old blocks)
// makes every payment fail with "unknown or expired anchor". It is found and repaired here, once, instead of during a payment.
let treeChecked = false, treeBad = 0, treeTimer = null, treeTicks = 0;
const TREE_SEEN = new Map(); // node height -> the network's anchor at that height
async function treeSample() {
  try {
    const hp = await (await fetch((await veyEndpoint()) + '/api/handle-params/' + '00'.repeat(32), {cache: 'no-store', signal: AbortSignal.timeout(8000)})).json();
    if (hp.anchor && hp.height) { TREE_SEEN.set(Number(hp.height), String(hp.anchor).toLowerCase()); if (TREE_SEEN.size > 40) TREE_SEEN.delete(TREE_SEEN.keys().next().value); }
  } catch (_) {}
}
// The wallet reads a few blocks behind the tip, so the network's root at the wallet's height is one that was noted a moment ago.
// Returns true (same), false (different) or null (no note for that height yet).
function treeJudge() {
  const h = Number(W.synced_height()), known = TREE_SEEN.get(h);
  if (known === undefined) return null;
  TREE_SEEN.delete(h);
  return known === String(W.tree_root()).toLowerCase();
}
async function verifyTree() {
  if (treeChecked || !W || !W.tree_root || VEY.testchain) return;
  await treeSample();
  const ok = treeJudge();
  if (ok === true) { treeChecked = true; clearInterval(treeTimer); localStorage.removeItem(KEY + '.treefix'); return; }
  if (ok === false && ++treeBad >= 2) { // twice, so one odd block cannot cause a repair
    treeChecked = true; clearInterval(treeTimer);
    // A repair reads the whole chain again. If one was made in the last day and the list still does not match, another one
    // would not help, so the wallet says so instead of starting over every time it is opened.
    if (Date.now() - Number(localStorage.getItem(KEY + '.treefix') || 0) < 86400000) {
      veyFail();
      return err('m-err', 'Your coin list does not match this node. Choose another node in Settings, or try again later.');
    }
    localStorage.setItem(KEY + '.treefix', String(Date.now()));
    $('m-sync').textContent = 'Repairing your coin list (one time)...';
    W.clear_pending(); W.reset_state(); await persist(); VEY.endpoint = null;
    return syncNode();
  }
  if (!treeTimer) treeTimer = setInterval(async () => {
    if (treeChecked || ++treeTicks > 45) { clearInterval(treeTimer); return; }
    await treeSample();
    if (treeTicks % 2 === 0 && !syncP) sync(); // keeps the wallet at the tip; the check runs at the end of each sync
  }, 4000);
}
// One-time work after the update: the wallet builds a table of the note tree, so that a payment finds the proof path of each coin
// at once instead of walking over every note on the chain (that walk took minutes on a phone). In small steps with a progress line.
async function prepareFast() {
  if (!W || !W.prepare_paths) return;
  let first = true;
  for (let i = 0; i < 100000; i++) {
    if (W.prepare_paths(1000)) break;
    if (first) { first = false; await persist(); }
    const [d, nd] = String(W.paths_progress()).split('/').map(Number);
    const pct = nd ? Math.min(99, Math.round(100 * d / nd)) : 99;
    $('m-prog').style.width = pct + '%';
    $('m-sync').textContent = `Preparing fast payments (one time): ${pct}%. Keep this page open.`;
    await new Promise(r => setTimeout(r, 0));
  }
  $('m-sync').textContent = `synced ${W.synced_height()}`;
}
// ---------- the balance card ----------
// The amount is the private coins plus the transparent account. PEAK is the most this session has owned
// (spendable and waiting), so change coming back from a payment is not shown as money received.
const HIDE = 'vey.hide_balance';
let PUB = null, PEAK = null, SHOWN = null, gainOff = 0, anim = 0, late = 0n;
const amountParts = v => { const [w, f = ''] = fromBase(v).split('.'); return [w.replace(/\B(?=(\d{3})+$)/g, ','), '.' + f.padEnd(2, '0')]; };
const amountText = v => amountParts(v).join('');
function paintAmount(v) { const [w, f] = amountParts(v); $('m-bal').innerHTML = `<b>${w}</b><small>${f}</small><em>VEY</em>`; }
function countTo(to) {
  cancelAnimationFrame(anim);
  const from = SHOWN, start = performance.now();
  SHOWN = to;
  if (from === null || from === to || document.hidden || matchMedia('(prefers-reduced-motion: reduce)').matches) return paintAmount(to);
  const step = now => {
    const t = Math.min(1, (now - start) / 900), ease = 1 - (1 - t) ** 3;
    paintAmount(from + (to - from) * BigInt(Math.round(ease * 1000)) / 1000n);
    if (t < 1) anim = requestAnimationFrame(step);
  };
  step(start);
}
// What a payment of ours takes out (amount and fee) while the chain has not confirmed it. The coins it uses are locked as a
// whole until then, so without this the balance would read as if everything was gone.
const leavingKey = () => 'vey.leaving.' + W.address().slice(-16);
function leaving(v) {
  localStorage.setItem(leavingKey(), String(BigInt(localStorage.getItem(leavingKey()) || 0) + v));
  if (PEAK !== null) PEAK -= v; // money received later is announced again
}
function held() {
  const b = JSON.parse(W.balance()), pend = toBase(b.pending);
  if (!pend) localStorage.removeItem(leavingKey());
  const out = BigInt(localStorage.getItem(leavingKey()) || 0);
  return {priv: BigInt(b.spendable_base), pend, out, back: pend > out ? pend - out : 0n};
}
function balanceUi() {
  const {priv, pend, out, back} = held(), total = priv + back + (PUB || 0n);
  const hidden = localStorage.getItem(HIDE) === '1';
  $('m-hide').textContent = hidden ? 'Show amount' : 'Hide amount';
  $('m-parts').classList.toggle('hidden', hidden || !PUB);
  $('m-priv').textContent = amountText(priv + back); $('m-pub').textContent = amountText(PUB || 0n);
  if (PUB !== null) {
    if (PEAK !== null && total > PEAK) {
      $('m-gain').textContent = '+' + amountText(total - PEAK) + ' VEY'; $('m-gain').style.opacity = 1;
      clearTimeout(gainOff); gainOff = setTimeout(() => { $('m-gain').style.opacity = 0; }, 8000);
      if (!document.hidden) receivedCard(amountText(total - PEAK), hidden); else late += total - PEAK; // shown when the page comes back
    }
    if (PEAK === null || total > PEAK) PEAK = total;
  }
  if (hidden) { cancelAnimationFrame(anim); SHOWN = null; $('m-gain').textContent = ''; $('m-bal').innerHTML = '<b>&bull;&bull;&bull;&bull;&bull;&bull;</b><em>VEY</em>'; }
  else countTo(total);
  $('m-pend').textContent = pend && !hidden ? (out ? 'Sending ' + amountText(out) + ' VEY (with the fee). ' : 'Confirming. ') + 'The rest can be spent again in a few seconds.' : '';
}
// The wallet's own trade is about to change the balance: count "coins received" from here, so the
// proceeds of a sale are announced in full and not only what exceeds an older, higher balance.
function rebaseBalance() {
  if (!W || PUB === null) return;
  const h = held();
  PEAK = h.priv + h.back + PUB;
}
async function publicBalance() {
  const w = W; if (!w) return;
  try { const acc = await veyApi('/api/account/' + w.account_id()); if (W === w) PUB = BigInt(acc.available || 0); } catch (_) {} // the last known value stays
}
function balanceInit() {
  document.addEventListener('visibilitychange', () => { if (!document.hidden && late > 0n) { const v = late; late = 0n; receivedCard(amountText(v), localStorage.getItem(HIDE) === '1'); } });
  if (/[?&]preview=received/.test(location.search)) setTimeout(() => receivedCard('1,234.50', false), 900); // look at the card without receiving coins
  $('m-hide').onclick = () => { localStorage.setItem(HIDE, localStorage.getItem(HIDE) === '1' ? '0' : '1'); render(); };
  $('m-bal').onclick = () => {
    if (!W || localStorage.getItem(HIDE) === '1' || SHOWN === null) return;
    navigator.clipboard?.writeText(fromBase(SHOWN)).then(() => { $('m-gain').textContent = 'Copied'; $('m-gain').style.opacity = 1; clearTimeout(gainOff); gainOff = setTimeout(() => { $('m-gain').style.opacity = 0; }, 2000); });
  };
}
function balanceClear() {
  cancelAnimationFrame(anim); clearTimeout(gainOff); PUB = PEAK = SHOWN = null; late = 0n;
  for (const id of ['m-bal', 'm-priv', 'm-pub', 'm-gain', 'm-pend']) $(id).textContent = '';
}
function render() {
  balanceUi();
  const ad = W.address(); $('r-addr').textContent = ad; $('r-short').textContent = ad.slice(0, 20) + '…' + ad.slice(-12); $('r-acc').textContent = W.account_id();
  coinUi();
  dexAfterSync();
  stakeAfterSync();
  l2AfterSync();
  launchAfterSync(); filesAfterSync();
  purseAfterSync();
  notesUi();
}
// Payments that came with a private note (a shop's order number, for example). The note is the sender's text.
function notesUi() {
  const after = $('rq-box') || $('h-box'); if (!after) return;
  const own = new Set(['change', 'merge', 'coinbase']);
  const list = JSON.parse(W.notes()).filter(n => n.memo && n.memo.trim() && !own.has(n.memo)).sort((a, b) => b.height - a.height).slice(0, 10);
  let box = $('rx-memos');
  if (!list.length) return void box?.remove();
  if (!box) {
    box = document.createElement('details'); box.id = 'rx-memos'; box.className = 'card'; box.style.cssText = 'padding:14px;margin-bottom:14px';
    const s = document.createElement('summary'), b = document.createElement('b'); b.textContent = 'Payments received with a note'; s.append(b);
    box.append(s, document.createElement('ul'));
    after.insertAdjacentElement('afterend', box);
  }
  const ul = box.querySelector('ul'), hidden = localStorage.getItem(HIDE) === '1';
  ul.textContent = '';
  for (const n of list) {
    const li = document.createElement('li'), b = document.createElement('b'); li.className = 'small'; li.style.wordBreak = 'break-word';
    b.textContent = (hidden ? '••••' : '+' + String(n.value).replace(/\s*VEY$/i, '')) + ' VEY'; li.append(b, ' · ' + n.memo + ' · block ' + n.height); ul.append(li);
  }
}
// ---------- small coins ----------
// The payment proof takes at most 4 coins (16 from block 58 000). A mining wallet holds thousands of small rewards, so it can
// only send a little at once until they are combined (self-payments, chosen by the user).
const UNIT = 1000000000n;
const toBase = t => { const [w, f = ''] = String(t).replace(/[^0-9.]/g, '').split('.'); return BigInt(w || 0) * UNIT + BigInt((f + '000000000').slice(0, 9)); };
const fromBase = v => { const f = (v % UNIT).toString().padStart(9, '0').replace(/0+$/, ''); return (v / UNIT).toString() + (f ? '.' + f : ''); };
const feeBase = () => toBase(($('s-fee').value || '').trim() || String(MINFEE / 1e9));
const freeCoins = () => JSON.parse(W.notes()).filter(n => !n.spent && !n.pending).map(n => toBase(n.value)).filter(v => v > 0n).sort((a, b) => a < b ? 1 : a > b ? -1 : 0);
// How many coins one payment may spend now: 16 from mainnet block 58 000 (QIP-0039), 4 before. The wallet core knows.
const cap = () => { try { return W && W.input_cap ? Number(W.input_cap()) : 4; } catch (_) { return 4; } };
const top4 = coins => coins.slice(0, cap()).reduce((a, v) => a + v, 0n);
// Live line under the balance: how many coins, tidy or not, and the most one payment can move at once.
function coinsLive(c, most) {
  const el = $('m-coins'); if (!el) return;
  const hidden = localStorage.getItem(HIDE) === '1', tidy = c.length <= TIDY_KEEP + 4;
  el.className = 'small mut'; el.style.color = tidy ? 'var(--ok)' : '';
  el.textContent = c.length ? `Coins: ${c.length} (${tidy ? 'tidy' : 'not tidy yet' + (tidyOn() ? ', tidying in the background' : '')}) · Instant send up to ${hidden ? '••••' : fromBase(most > 0n ? most : 0n)} VEY` : '';
}
function coinUi() {
  const c = freeCoins(), most = top4(c) - feeBase();
  coinsLive(c, most);
  if ($('s-cap')) $('s-cap').textContent = String(cap());
  $('s-comb-box').classList.toggle('hidden', c.length <= cap() && !combining);
  $('s-max').textContent = c.length > cap() ? 'Largest single payment now: ' + fromBase(most > 0n ? most : 0n) + ' VEY' : '';
}
let combining = false, maxMode = false;
// MAX: send the whole free balance minus the fee. Small coins are merged first when needed.
function sendMax() {
  const c = freeCoins(), all = c.reduce((a, v) => a + v, 0n) - feeBase();
  if (all <= 0n) return err('s-err', 'Nothing to send after the network fee.');
  err('s-err'); err('s-ok'); maxMode = true; $('s-amt').value = fromBase(all);
  $('s-max').textContent = c.length > cap() ? `MAX: everything (${fromBase(all)} VEY). Your balance is in ${c.length} small coins, so they are merged first when you press Send (it can take a while).` : `MAX: everything (${fromBase(all)} VEY) minus the network fee.`;
}
// One-button payment to the Genesis Treasury (public account, no vey1 address): amount only, small coins merged first.
const TREASURY_MAINNET = '813943c93f1c7ffc67aee2ed0d2e2e4d7d724f977f1e4eb5bb5c44db74dc3853';
let trMax = false;
function treasuryUi() { const c = $('tr-card'); if (c) c.classList.toggle('hidden', chainId() !== 'veylon-mainnet'); }
async function sendTreasury() {
  err('tr-err'); err('tr-ok'); $('tr-msg').textContent = '';
  const typed = $('tr-amt').value.trim();
  if (!trMax && !(Number(typed) > 0)) return err('tr-err', 'Enter an amount greater than 0, or press MAX.');
  if (outboxBusy('tr-err')) return;
  $('tr-go').disabled = true;
  try {
    await sync();
    const fee = feeBase(), msg = t => { $('tr-msg').textContent = t; };
    let c = freeCoins(), most = top4(c) - fee;
    const all = c.reduce((a, v) => a + v, 0n), want = trMax ? null : toBase(typed);
    if (want !== null && want + fee > all) throw new Error(`not enough funds: you have ${fromBase(all)} VEY free right now (coins that wait for a block are not counted).`);
    if (c.length > cap() && (want === null || want > most)) {
      combining = true; $('s-comb').disabled = true;
      try { await mergeCoins(want, want === null ? cap() : 0, msg); } finally { combining = false; $('s-comb').disabled = false; }
      await sync(); c = freeCoins(); most = top4(c) - fee;
    }
    const amount = want === null ? most : want;
    if (amount <= 0n) throw new Error('nothing to send after the network fee.');
    if (amount > most) throw new Error(`the coins could not be merged enough yet; you can send up to ${fromBase(most > 0n ? most : 0n)} VEY right now. Try again in a few minutes.`);
    if (!confirm(`Send ${fromBase(amount)} VEY to the Genesis Treasury?\n\nThe amount of this payment becomes public. Network fee ${fromBase(fee)} VEY.`)) return;
    msg('Signing (post-quantum, a few seconds)...'); await pause(30);
    const tx = W.build_unshield_to(TREASURY_MAINNET, amount, fee);
    let r;
    try { r = await veyPost('/api/submit', tx); } catch (e) { W.clear_pending(); throw e; }
    leaving(amount + fee); await persist(); render();
    err('tr-ok', 'Sent ' + fromBase(amount) + ' VEY to the Treasury. Transaction ' + r.tx_hash.slice(0, 16) + '... is waiting for a block.');
    $('tr-amt').value = ''; trMax = false; msg('');
  } catch (e) { err('tr-err', e.message || String(e)); }
  finally { $('tr-go').disabled = false; coinUi(); }
}
const pause = ms => new Promise(r => setTimeout(r, ms));
// Merges are signed in a background worker (sign-worker.js) so the screen does not freeze for the seconds the proof takes.
// If the worker cannot start, the page signs itself, exactly as before. The worker's state is adopted only after the node
// accepted the transaction, and only if the wallet did not change meanwhile.
let SW = null, swId = 0; const swWait = new Map();
function swCall(msg) {
  if (typeof Worker === 'undefined') return Promise.reject(new Error('no worker'));
  if (!SW) {
    SW = new Worker(new URL('./sign-worker.js', import.meta.url), {type: 'module'});
    SW.onmessage = e => { const r = swWait.get(e.data.id); if (r) { swWait.delete(e.data.id); e.data.error ? r.rej(new Error(e.data.error)) : r.res(e.data); } };
    SW.onerror = () => { for (const r of swWait.values()) r.rej(new Error('background signer stopped')); swWait.clear(); SW = null; };
  }
  return new Promise((res, rej) => { const id = ++swId; swWait.set(id, {res, rej}); SW.postMessage({...msg, id}); });
}
// Stops a signature that is running in the worker (nothing was sent yet, so nothing is lost): the payment the user just
// pressed must not wait behind a background merge.
function swCancel() {
  if (!SW) return;
  try { SW.terminate(); } catch (_) {}
  SW = null;
  for (const r of swWait.values()) r.rej(new Error('cancelled'));
  swWait.clear();
}
const netName = () => DEV ? 'testnet' : VEY.testchain ? 'devnet' : 'mainnet';
let signing = 0;
async function signMerge(to, amount, fee, memo) {
  signing++;
  if (syncP) { try { await syncP; } catch (_) {} } // sign on a coin list that no longer changes
  const h = String(W.synced_height());
  try {
    const r = await swCall({network: netName(), addr: W.address(), seed: W.seed(), state: W.export_state(), to, amount, fee, memo: memo || ''});
    if (String(W.synced_height()) !== h) throw new Error('wallet changed');
    return r;
  } catch (e) {
    if (String(W.synced_height()) !== h || (e && e.message === 'cancelled')) throw e;
    return {tx: W.build_send(to, amount, fee, memo || ''), state: null}; // fallback: sign on the page
  } finally { signing--; }
}
// Merge small coins into bigger ones (self-payments, normal fee each). Stops when one payment can already move
// `need` (base units), when at most `keep` free coins are left, or when new coins arrive as fast as they are merged.
async function mergeCoins(need, keep, msg) {
  const fee = feeBase(), me = W.address();
  let total = 0, best = Infinity, stalled = 0;
  for (let round = 1; round <= 200; round++) {
    const c = freeCoins();
    if (need !== null && top4(c) - fee >= need) break;
    if (c.length <= keep) break;
    let sent = 0;
    while (sent < 25) {
      const group = freeCoins().slice(0, cap()), sum = top4(group);
      if (group.length < 2 || sum <= fee) break;
      msg(`Round ${round}: signing merge ${sent + 1} of up to 25 (a few seconds each), ${c.length} coins left to merge. Keep this page open.`);
      await pause(30);
      const r = await signMerge(me, fromBase(sum - fee), fromBase(fee));
      await veyPost('/api/submit', r.tx); if (r.state) W.import_state(r.state);
      sent++; total++; await persist(); coinUi();
    }
    if (!sent) break;
    let settled = false;
    for (let i = 0; i < 120 && !settled; i++) {
      msg(`Round ${round}: ${sent} merge(s) sent, waiting for the network to confirm (${total} so far). Keep this page open.`);
      await pause(5000); await sync();
      settled = JSON.parse(W.balance()).pending === '0 VEY';
    }
    if (!settled) throw new Error('the network is slow; the merges are sent and will finish by themselves. Check again in a few minutes.');
    const n = freeCoins().length;
    if (n < best) { best = n; stalled = 0; } else if (++stalled >= 3) break; // a miner pays into this wallet as fast as we merge
  }
  return total;
}
// Automatic tidying: while the wallet is open, visible and idle, merge the coins one transaction at a time until about
// TIDY_KEEP coins are left, so a big payment later needs no waiting. Never runs during a send, a manual combine, a pending
// payment, or when the user turned it off. Same merge (self-payment, normal fee) as the button, so protection is unchanged.
const TIDY_KEEP = 32, TIDY_EVERY_MS = 20000, TIDY_PER_TICK = 6;
let tidyBusy = false;
const tidyOn = () => localStorage.getItem('vey_autotidy') !== '0';
async function autoTidy() {
  if (!W || !tidyOn() || tidyBusy || combining || document.hidden || syncing || restoring) return;
  const main = $('v-main'); if (!main || main.classList.contains('hidden') || $('s-go').disabled) return;
  const note = t => { const e = $('s-auto'); if (e) e.textContent = t; };
  tidyBusy = true;
  try {
    if (JSON.parse(W.balance()).pending !== '0 VEY') {
      // our last merge waits for a block: look for new blocks, then decide again
      await sync();
      if (JSON.parse(W.balance()).pending !== '0 VEY') return;
    }
    const fee = feeBase(), me = W.address();
    let saved = true;
    for (let k = 0; k < TIDY_PER_TICK; k++) {
      if ($('s-go').disabled || combining || document.hidden) break;
      const c = freeCoins();
      if (c.length <= TIDY_KEEP) { if (!k) note(''); break; }
      const group = c.slice(0, cap()), sum = group.reduce((a, v) => a + v, 0n);
      if (group.length < 2 || sum <= fee) break;
      note(`Tidying your coins in the background: ${c.length} coins, goal about ${TIDY_KEEP}. You can keep using the wallet.`);
      const r = await signMerge(me, fromBase(sum - fee), fromBase(fee));
      await veyPost('/api/submit', r.tx); if (r.state) W.import_state(r.state);
      saved = false; coinUi();
    }
    if (!saved) await persist(); // once per round: saving encrypts the whole wallet, which is the slow part on a phone
  } catch (e) {
    if (e && e.message === 'cancelled') { note('Tidying paused for your payment.'); }
    else { try { W.clear_pending(); } catch (_) {} note('Automatic tidying paused: ' + (e.message || e)); }
  } finally { tidyBusy = false; }
}
function startAutoTidy() { setInterval(() => { autoTidy().catch(() => {}); }, TIDY_EVERY_MS); }
// The balance follows the chain by itself, so a payment shows up without pressing Refresh. Nothing is read while the wallet
// signs, sends or merges, so a signature never has its coin list change under it.
const LIVE_EVERY_MS = 5000;
let peeking = false;
const busyNow = () => !W || syncing || signing || tidyBusy || combining || flushing || document.hidden
  || $('v-main').classList.contains('hidden') || $('s-go').disabled;
async function live() {
  if (peeking || busyNow()) return;
  peeking = true;
  try {
    const height = Number((await veyApi('/api/status')).height);
    if (!busyNow() && height > Number(W.synced_height())) await sync();
  } catch (_) {} // the next turn tries again; a node that is gone is reported by the next action
  finally { peeking = false; }
}
async function combine() {
  if (outboxBusy('s-err') || combining) return; combining = true;
  const btn = $('s-comb'), msg = t => $('s-comb-msg').textContent = t;
  btn.disabled = true; $('s-go').disabled = true; err('s-err'); err('s-ok');
  let sent = 0;
  try {
    msg('Syncing...'); await sync();
    sent = await mergeCoins(null, 1, msg);
    msg(sent ? `Done: ${sent} merge transaction(s). One payment can now move ${fromBase(top4(freeCoins()))} VEY (before the fee).` : 'Nothing to combine right now.');
  } catch (e) {
    W.clear_pending(); msg((sent ? `Stopped after ${sent} transaction(s): ` : 'Not combined: ') + (e.message || e));
  } finally { combining = false; btn.disabled = false; $('s-go').disabled = false; render(); }
}

function feeUi() { $('s-fee').value = $('s-fee').value || (MINFEE / 1e9).toString(); $('s-feetxt').textContent = (MINFEE / 1e9) + ' VEY'; }

// ---------- views ----------
async function openMain() {
  show('v-main'); render(); feeUi(); sessionOpened();
  await loadOutbox();
  $('st-node').textContent = 'checking...';
  veyEndpoint().then(showNodeCount).catch(e => $('st-node').textContent = e.message);
  await sync();
  coins(); tokens(); refreshName();
  flushOutbox();
}
async function coins() {
  let s = null; try { s = await veyApi('/api/status'); } catch (_) {}
  const R = '../';
  if (DEV) return devCoins(s);
  if (APP && !(s && s.faucet)) return void ($('coins-body').innerHTML = `<p><b>Mainnet has no faucet and no premine.</b> New VEY are created only by mining (no sale, no dev fee).</p>
     <p>Ways to get VEY:</p><ol><li>Ask someone to send to your name or address (Receive tab).</li><li>Mine: the light miner in this app (slow, no promise of any reward), or Veylon Miner on a computer.</li></ol>
     <button class="btn block" type="button" data-go="miner">Open the miner</button>`);
  $('coins-body').innerHTML = (s && s.faucet) ? `<p>This node offers a test faucet.</p><button class="btn" id="fc-go">Get free test coins</button><p id="fc-msg" class="small mut"></p>` :
    `<p><b>Mainnet has no faucet and no premine.</b> New VEY are created only by mining (no sale, no dev fee). The easiest way to get VEY:</p>
     <ol><li>Install <a href="${R}download.html">Veylon Node &amp; Miner</a> on a computer (Windows or Linux, 4 GB RAM or more).</li>
     <li>Open <b>Veylon Miner</b>. It mines to the wallet inside your node folder.</li>
     <li>Or ask someone with VEY to send to your address (Receive tab).</li></ol>
     <p><a class="btn sec" href="mine.html">Mine on this phone (light miner)</a></p>
     <p class="small mut">Works only while the page is open and the screen is on. Slow next to a computer; no promise of any reward.</p>
     <p class="adv small mut">Mining payouts are shielded notes to the node wallet (<code>wallet.key</code> in the node folder). You can import that key here with "Restore" to see mined coins in this wallet.</p>`;
  const fb = $('fc-go'); if (fb) fb.onclick = async () => { fb.disabled = true; try { await veyPost('/api/faucet', {address: W.address()}); $('fc-msg').textContent = 'Test coins are on the way. They show in your balance after the next block.'; } catch (e) { $('fc-msg').textContent = e.message; } finally { fb.disabled = false; } };
}
// Test wallet only: ask the testnet faucet, then keep syncing until the coins show up.
async function devCoins(s) {
  const box = $('coins-body');
  if (!s || !s.faucet) { box.innerHTML = '<p>The testnet faucet is not answering right now. Try again in a minute.</p><button class="btn sec" id="fc-re">Try again</button>'; $('fc-re').onclick = coins; return; }
  let max = 20; try { const fi = await veyApi('/api/faucet'); if (fi && fi.max_amount) max = Math.max(1, Math.floor(Number(fi.max_amount) / 1e9)); } catch (_) {}
  box.innerHTML = `<p>These are test coins (tVEY), they have no value and live only in this test wallet. Choose how many you need. The faucet pays one request per address every 10 minutes.</p>
    <label for="fc-amt">How many tVEY</label>
    <input id="fc-amt" type="number" min="1" max="${max}" step="1" value="${Math.min(100, max)}" inputmode="numeric" style="width:100%;box-sizing:border-box">
    <div class="row" style="gap:6px;margin:8px 0">${[20, 100, 1000, 10000, 100000, 1000000].filter(n => n <= max).map(n => `<button type="button" class="btn sec" data-fc="${n}">${n.toLocaleString('en-US')}</button>`).join('')}<button type="button" class="btn sec" data-fc="${max}">Max ${max.toLocaleString('en-US')}</button></div>
    <p class="small mut">Most one request can give right now: ${max.toLocaleString('en-US')} tVEY (a quarter of what the faucet holds).</p>
    <button class="btn big block" id="fc-go">Get test coins</button><p id="fc-msg" class="small mut" role="status"></p>`;
  box.querySelectorAll('[data-fc]').forEach(b => b.onclick = () => { $('fc-amt').value = b.dataset.fc; });
  $('fc-go').onclick = async () => {
    const btn = $('fc-go'), msg = t => { $('fc-msg').textContent = t; };
    btn.disabled = true;
    try {
      msg('Asking the faucet. It builds a post-quantum transaction, this can take a minute...');
      await sync();
      const before = JSON.parse(W.balance()).spendable;
      const want = Math.floor(Number($('fc-amt').value));
      if (!(want >= 1) || want > max) throw new Error('Choose a whole number from 1 to ' + max.toLocaleString('en-US') + '.');
      const r = await veyPost('/api/faucet', {address: W.address(), amount: want});
      msg('Sent ' + fmtVey(r.amount) + ' (test coins). Transaction ' + r.tx_hash + '. Waiting for blocks...');
      for (let i = 0; i < 48; i++) {
        await new Promise(ok => setTimeout(ok, 5000));
        await sync();
        if (W && JSON.parse(W.balance()).spendable !== before) return msg('Received. Balance: ' + JSON.parse(W.balance()).spendable + ' (test coins). Transaction ' + r.tx_hash);
      }
      msg('Sent, not confirmed yet. Check the balance again in a few minutes. Transaction ' + r.tx_hash);
    } catch (e) { msg(e.message || String(e)); }
    finally { btn.disabled = false; }
  };
}
// Progress bar under the Send button: every step moves it, so a payment never looks stuck.
function sendBar(pct, text) {
  let b = $('s-bar');
  if (!b) {
    b = document.createElement('div'); b.id = 's-bar'; b.setAttribute('role', 'progressbar');
    b.style.cssText = 'height:8px;border-radius:4px;background:rgba(127,127,127,.25);margin-top:8px;overflow:hidden;display:none';
    const f = document.createElement('div'); f.style.cssText = 'height:100%;width:0;background:#2fb344;transition:width .4s'; b.appendChild(f);
    $('s-go').insertAdjacentElement('afterend', b);
  }
  b.style.display = pct == null ? 'none' : 'block';
  sendAnim(pct == null ? null : pct >= 100 ? 'done' : 'run', text);
  if (pct != null) { b.firstChild.style.width = pct + '%'; b.setAttribute('aria-valuenow', pct); b.title = text || ''; }
}
async function send() {
  err('s-err'); err('s-ok'); sendBar(null);
  const typed = $('s-to').value.trim(), fee = ($('s-fee').value || '').trim() || String(MINFEE / 1e9);
  let amt = $('s-amt').value.trim();
  if (!(Number(amt) > 0)) return err('s-err', 'Enter an amount greater than 0.');
  if (!typed) return err('s-err', 'Enter the recipient.');
  if (outboxBusy('s-err')) return;
  $('s-go').disabled = true; sendBar(5, 'Checking the network');
  try {
    // The quiet background tidying stops by itself once Send is pressed (it checks the button between merges).
    // Wait for the one merge that may still be signing, so that it cannot overwrite this payment's coin state.
    // A merge that is only being signed is stopped at once (nothing was sent); one that is already being sent ends in a moment.
    if (tidyBusy) { sendBar(5, 'Stopping the background coin merge'); swCancel(); }
    for (let w = 0; tidyBusy && w < 100; w++) { await new Promise(r => setTimeout(r, 100)); }
    await sync(); sendBar(15, 'Checking the recipient');
    const who = await recipient(typed); // a name is shown first and needs a second press
    if (!who) { sendBar(null); return; }
    const to = who.address; sendBar(25, 'Signing');
    $('s-go').textContent = 'Signing (post-quantum, a few seconds)...';
    let c = freeCoins(), most = top4(c) - feeBase();
    const msgc = t => { $('s-comb-box').classList.remove('hidden'); $('s-comb-msg').textContent = t; };
    if ((maxMode && c.length > cap()) || (c.length > cap() && toBase(amt) > most)) {
      const all = c.reduce((a, v) => a + v, 0n);
      if (!maxMode && toBase(amt) + feeBase() > all) throw new Error(`not enough funds: you have ${fromBase(all)} VEY free right now (coins that wait for a block are not counted).`);
      // One payment can use at most cap() coins: merge the small ones first, then send.
      combining = true; $('s-comb').disabled = true;
      try {
        $('s-go').textContent = 'Merging small coins first...'; sendBar(30, 'Merging small coins');
        await mergeCoins(maxMode ? null : toBase(amt), maxMode ? cap() : 0, msgc);
      } finally { combining = false; $('s-comb').disabled = false; }
      await sync(); c = freeCoins(); most = top4(c) - feeBase(); sendBar(45, 'Signing');
      if (!maxMode && toBase(amt) > most) throw new Error(`the coins could not be merged enough yet; you can send up to ${fromBase(most > 0n ? most : 0n)} VEY right now. Try again in a few minutes.`);
      $('s-go').textContent = 'Signing (post-quantum, a few seconds)...';
    }
    if (maxMode) {
      if (most <= 0n) throw new Error('nothing to send after the network fee.');
      amt = fromBase(most); $('s-amt').value = amt;
    }
    await new Promise(r => setTimeout(r, 30));
    // The proof is computed in the background worker, so the page stays alive; the seconds are counted so it never looks stuck.
    const t0 = Date.now(), tick = setInterval(() => {
      const sec = Math.round((Date.now() - t0) / 1000);
      $('s-go').textContent = `Signing (post-quantum)... ${sec} s`;
      sendBar(Math.min(75, 30 + sec), `Signing, ${sec} s. Keep this page open.`);
    }, 1000);
    let signed;
    try { signed = await signMerge(to, amt, fee, ($('s-memo').value || '')); } finally { clearInterval(tick); }
    const tx = signed.tx; if (signed.state) W.import_state(signed.state);
    sendBar(80, 'Broadcasting');
    $('s-go').textContent = 'Broadcasting...';
    let r;
    try { r = await veyPost('/api/submit', tx); }
    catch (e) {
      if (/unknown or expired anchor/i.test(e.message || '')) {
        // The wallet's list of coins differs from the network's (read from a node that keeps only recent blocks,
        // or the chain changed). Read everything again from a node with full history, then retry once.
        $('s-go').textContent = 'Reading the chain again...';
        const shown = setInterval(() => { const t = $('m-sync').textContent; $('s-go').textContent = 'Repairing your coin list: ' + t; sendBar(Math.max(5, Math.min(75, Math.round(parseFloat($('m-prog').style.width) || 0))), 'Reading the chain again. Keep this page open.'); }, 700);
        try {
          W.clear_pending(); W.reset_state(); await persist(); VEY.endpoint = null; treeChecked = true;
          await sync();
        } finally { clearInterval(shown); }
        $('s-go').textContent = 'Signing (post-quantum, a few seconds)...'; await pause(30);
        const again = await signMerge(to, amt, fee, ($('s-memo').value || '')); if (again.state) W.import_state(again.state);
        r = await veyPost('/api/submit', again.tx);
      } else {
        if (!APP || !netError(e)) throw e;
        OUT = {tx, to, amt, fee, memo: $('s-memo').value || '', payee: who.payee ? who.payee.name : '', at: Date.now()};
        leaving(toBase(amt) + toBase(fee)); await persist(); await saveOutbox(); render(); renderOutbox();
        rememberPaid(who.payee); addRecent(typed); clearCheck();
        $('s-to').value = ''; $('s-amt').value = ''; dropRequest();
        sendBar(null); return err('s-ok', 'Signed and saved on this device. It is sent when you are back online (see Home).');
      }
    }
    leaving(toBase(amt) + toBase(fee)); await persist(); render(); sendBar(90, 'Waiting for a block');
    rememberPaid(who.payee); addRecent(typed); clearCheck();
    err('s-ok', 'Sent' + (who.payee ? ' to ' + who.payee.name : '') + '. Transaction ' + r.tx_hash.slice(0, 16) + '... is waiting for a block.');
    $('s-to').value = ''; $('s-amt').value = ''; maxMode = false; dropRequest();
    waitTx(r.tx_hash);
  } catch (e) { sendBar(null); err('s-err', 'Not sent: ' + (APP && netError(e) && /^vey1@|\.vey$/i.test(typed) ? 'you are offline, and a name must be checked online. Paste the full address instead.' : e.message || e)); W.clear_pending(); clearCheck(); }
  finally { $('s-go').disabled = false; if ($('s-go').textContent.endsWith('...')) $('s-go').textContent = 'Send'; }
}
async function waitTx(h) {
  for (let i = 0; i < 240; i++) {
    await new Promise(r => setTimeout(r, 5000));
    try { const t = await veyApi('/api/tx/' + h); if (t.status === 'committed') { sendBar(100, 'Confirmed'); setTimeout(() => sendBar(null), 4000); err('s-ok', `Confirmed in block ${t.height}. Transaction ${h.slice(0, 16)}...`); sync(); return; } } catch (_) {}
  }
}
// ---------- Forge (tokens) ----------
async function tokens() {
  try {
    const mine = await veyApi('/api/tokens/' + W.account_id());
    $('tk-list').innerHTML = mine.length ? '<table><tr><th>Token</th><th>Balance (base units)</th></tr>' + mine.map(([id, sym, v]) => `<tr><td><b>${veyEsc(sym || '?')}</b> <span class="adv small k" style="word-break:break-all">${veyEsc(id)}</span></td><td>${veyEsc(v)}</td></tr>`).join('') + '</table>' : 'No tokens yet. Create one below.';
  } catch (e) { $('tk-list').textContent = 'Cannot load tokens: ' + e.message; }
}
// true once the node has the transaction; onDone runs when it is in a block
async function submitBuilt(build, okId, errId, label, onDone) {
  err(errId); err(okId);
  if (outboxBusy(errId)) return false;
  try {
    await sync();
    await new Promise(r => setTimeout(r, 30));
    const tx = build();
    const r = await veyPost('/api/submit', tx);
    await persist(); render();
    err(okId, label + ' submitted: transaction ' + r.tx_hash.slice(0, 16) + '... It appears after the next block.');
    (async () => { for (let i = 0; i < 120; i++) { await new Promise(z => setTimeout(z, 5000)); try { const t = await veyApi('/api/tx/' + r.tx_hash); if (t.status === 'committed') { const done = `${label} confirmed in block ${t.height}.`; err(okId, done); tokens(); sync(); if (onDone) onDone(done); return; } } catch (_) {} } })();
    return true;
  } catch (e) { W.clear_pending(); err(errId, label + ' failed: ' + (e.message || e)); return false; }
}
async function forgeCreate() {
  const sym = $('f-sym').value.toUpperCase().replace(/[^A-Z0-9]/g, ''), name = $('f-name').value.trim();
  const dec = parseInt($('f-dec').value, 10), sup = $('f-sup').value.trim();
  if (sym.length < 2 || sym.length > 12) return err('f-err', 'Symbol: 2-12 letters or digits.');
  if (!name) return err('f-err', 'Enter a name.');
  if (!(dec >= 0 && dec <= 18)) return err('f-err', 'Decimals: 0-18.');
  if (!/^[0-9]+$/.test(sup) || BigInt(sup) <= 0n) return err('f-err', 'Supply: a whole number greater than 0.');
  const base = BigInt(sup) * 10n ** BigInt(dec);
  if (base > 18446744073709551615n) return err('f-err', 'Supply x 10^decimals is too large (max 18446744073709551615 base units).');
  const cfee = Number(token_create_fee(chainId())), cfeeTxt = (cfee / 1e9) + ' VEY';
  let b = JSON.parse(W.balance());
  if (b.spendable_base < cfee + MINFEE) { try { await sync(); } catch (_) {} b = JSON.parse(W.balance()); }
  if (b.spendable_base < cfee + MINFEE && PUB && PUB >= BigInt(cfee + MINFEE)) return err('f-err', `Creating a token without a pool is paid from your private (hidden) coins, and you have ${b.spendable}. Your open coins are enough only with “Also open a trading pool” ticked, or move some coins to private first.`);
  if (b.spendable_base < cfee + MINFEE) return err('f-err', `Creating a token costs ${cfeeTxt} plus the network fee; your spendable balance is ${b.spendable}.`);
  $('f-go').disabled = true;
  submitBuilt(() => W.build_token_create(sym, name, dec, base.toString(), String((cfee + MINFEE) / 1e9)), 'f-ok', 'f-err', 'Token ' + sym).finally(() => $('f-go').disabled = false);
}
async function tokenSend() {
  let to = $('ts-to').value.trim();
  err('ts-err');
  if (asName(to)) {
    let v;
    $('ts-go').disabled = true;
    try { v = await resolveName(asName(to)); } catch (e) { return err('ts-err', e.message || String(e)); }
    finally { $('ts-go').disabled = false; }
    if (!v.active) return err('ts-err', v.name + ' was turned off by its owner. Do not pay it.');
    if (!confirm('Send the token to ' + v.name + '?\nSafety code ' + v.fingerprint + '\n\n' + review(v).lines.join('\n'))) return;
    rememberPaid(v);
    to = v.account;
  }
  submitBuilt(() => W.build_token_transfer($('ts-tok').value, to, $('ts-amt').value, String(MINFEE / 1e9)), 'ts-ok', 'ts-err', 'Token transfer');
}
// ---------- .vey domains (T7) ----------
const fmtVey = base => (Number(base) / 1e9).toLocaleString('en-US', {maximumFractionDigits: 9}) + ' VEY';
const chainId = () => (GEN && GEN.chain_id) || (DEV ? 'veylon-testnet-v3' : 'veylon-mainnet');
let DOM = null, domSeq = 0, domTimer = null;
// QIP-0023 flex domains (testnet): the slider runs from 1 day to forever and the price follows it live
const D_FOREVER = 4294967295;
const D_STEPS = [1, 2, 3, 7, 14, 30, 60, 90, 180, 365, 730, 1095, 1825, 3650, 7300, 18250, 36500, D_FOREVER];
let D_SPAN = 365;
let CHEIGHT = 0;
// the height the next block will have: rules such as QIP-0027 start at a block
const nextHeight = () => { let h = CHEIGHT; try { h = Math.max(h, Number(W.synced_height())); } catch (_) {} return h + 1; };
const domRules = () => { try { return JSON.parse(domain_rules(chainId(), nextHeight())); } catch (e) { return {flex: false}; } };
const domFlex = () => !!domRules().flex;
const domTerms = () => domFlex() ? D_SPAN : (parseInt($('d-terms').value, 10) || 1);
function domSpanText(t) {
  if (!domFlex()) return `${t} term${t > 1 ? 's' : ''}`;
  if (t === D_FOREVER) return 'forever';
  const y = t / 365;
  return `${t.toLocaleString('en-US')} day${t > 1 ? 's' : ''}` + (t >= 365 ? ` (about ${y >= 10 ? Math.round(y) : y.toFixed(1).replace(/\.0$/, '')} year${y >= 1.05 ? 's' : ''})` : '');
}
const domNever = rec => rec && Number(rec.expires_at_height) >= 1.8e19;
const domExp = rec => domNever(rec) ? 'never expires' : 'expires at block ' + veyEsc(rec.expires_at_height);
function domQuoteLocal(name, terms) {
  // WASM: the same normalize_domain / domain_price code the chain runs
  try { return JSON.parse(domain_quote_for(chainId(), nextHeight(), name, terms)); } catch (e) { throw new Error(String(e.message || e)); }
}
// JSON-RPC veylon_resolveDomain: an unregistered name is a normal answer (HTTP 200 + error object), not a 404
async function domResolve(label) {
  const j = await veyPost('/rpc', {jsonrpc: '2.0', id: 1, method: 'veylon_resolveDomain', params: [label]});
  if (j.result) return j.result;
  if (j.error && /not registered/.test(j.error.message || '')) return null;
  throw new Error((j.error && j.error.message) || 'bad RPC answer');
}
async function domCheck() {
  const seq = ++domSeq, name = $('d-name').value.trim(), terms = domTerms(), flex = domFlex();
  err('d-err'); err('d-ok'); err('d-warn'); DOM = null; $('d-go').disabled = true; $('d-before').classList.add('hidden');
  if (flex) domIntro();
  const path = name.toLowerCase().replace(/\.vey$/, ''), sub = path.includes('.');
  $('d-sub').classList.add('hidden'); $('d-rm').classList.add('hidden'); $('d-rm').disabled = false; $('d-dur').classList.toggle('hidden', sub);
  if (!name) { $('d-res').classList.add('hidden'); $('d-go').textContent = 'Register'; return; }
  if (sub) return domSubCheck(path, seq);
  let q; try { q = domQuoteLocal(name, terms); } catch (e) { $('d-res').classList.add('hidden'); return err('d-err', e.message); }
  $('d-res').classList.remove('hidden');
  $('d-label').textContent = q.label + '.vey'; $('d-price').textContent = fmtVey(q.price_base); domNetFee(q);
  $('d-split').textContent = flex
    ? `${domSpanText(terms)} · entry ${fmtVey(q.entry_base)} + rent ${fmtVey(q.rent_base)}` + (q.premium ? ' · premium short name' : '') + (Number(q.to_treasury_base) > 0 ? ' · all ' + fmtVey(q.to_treasury_base) + ' goes whole to the Genesis Treasury, nothing burned' : ` · ${fmtVey(q.burned_base)} burned`)
    : `${terms} term${terms > 1 ? 's' : ''} · ` + (Number(q.to_treasury_base) > 0 ? fmtVey(q.to_treasury_base) + ' goes whole to the Genesis Treasury, nothing burned' : `${fmtVey(q.burned_base)} burned · ${fmtVey(q.price_base - Number(q.burned_base))} to the reward reserve`);
  $('d-state').textContent = 'checking...'; $('d-state').className = 'pill'; $('d-owner').classList.add('hidden');
  try {
    const [p, rec] = await Promise.all([
      veyApi(`/api/domain-price/${encodeURIComponent(q.label)}?` + (flex ? (terms === D_FOREVER ? 'forever=1' : 'days=' + terms) : 'terms=' + terms)),
      domResolve(q.label)]);
    if (seq !== domSeq) return;
    if (Number(p.price) !== Number(q.price_base)) throw new Error('price mismatch between this wallet and the node (' + p.price + ' vs ' + q.price_base + ')');
    if (p.phishing_warning) err('d-warn', 'Warning: ' + p.phishing_warning);
    const cut = Number(p.to_treasury) > 0 ? ` · all ${veyEsc(p.to_treasury)} base units to the Genesis Treasury, nothing burned` : ` · burned ${veyEsc(p.burned)} · reserve ${veyEsc(p.to_reward_reserve)}`;
    $('d-adv').innerHTML = p.rules === 'flex'
      ? `Rules: QIP-0023 · 1 day = ${Number(p.day_blocks).toLocaleString('en-US')} blocks · ${p.forever ? 'never expires' : Number(p.blocks).toLocaleString('en-US') + ' blocks'} · price ${veyEsc(p.price)} base units (entry ${veyEsc(p.entry)} + rent ${veyEsc(p.rent)})` + cut
      : `Term: ${Number(p.term_blocks).toLocaleString('en-US')} blocks · price ${veyEsc(p.price)} base units` + cut;
    const mine = !!rec && rec.owner === W.account_id();
    if (rec && !mine && rec.held_until_height) {
      $('d-state').textContent = 'Held'; $('d-state').className = 'pill warn';
      $('d-owner').innerHTML = `Expired, still held for its previous owner until block ${veyEsc(rec.held_until_height)}`; $('d-owner').classList.remove('hidden');
      return;
    }
    if (rec && rec.active !== false && !mine) {
      $('d-state').textContent = 'Taken'; $('d-state').className = 'pill warn';
      $('d-owner').innerHTML = `Owner account <code>${veyEsc(rec.owner.slice(0, 16))}…</code> · ${domExp(rec)}`; $('d-owner').classList.remove('hidden');
      return;
    }
    if (rec) { $('d-owner').innerHTML = (mine ? 'Yours' : 'Expired') + ` · ${domExp(rec)}`; $('d-owner').classList.remove('hidden'); }
    if (mine) domPayHint(seq);
    if (mine && domNever(rec)) { $('d-state').textContent = 'Yours forever'; $('d-state').className = 'pill ok'; return; }
    $('d-state').textContent = mine ? 'Yours (renew)' : 'Available'; $('d-state').className = 'pill ok';
    DOM = {label: q.label, terms, price: Number(q.price_base), available: true};
    $('d-go').textContent = (mine ? 'Renew ' : 'Register ') + q.label + '.vey for ' + fmtVey(q.price_base);
    await domBefore(seq, q, terms, mine ? rec : null, p);
    if (seq === domSeq) $('d-go').disabled = false;
  } catch (e) { if (seq === domSeq) { $('d-state').textContent = 'unknown'; err('d-err', 'Cannot check the name: ' + (e.message || e)); } }
}
const domFeeBase = () => Math.round(Number(($('d-fee').value || '').trim() || MINFEE / 1e9) * 1e9);
// the total, then what it is made of, so the fee that is shown is the fee that is paid
function domNetFee(q) {
  const fee = domFeeBase(), pr = Number(q && q.price_base) || 0;
  $('d-netfee-row').classList.remove('hidden'); $('d-total-row').classList.remove('hidden');
  $('d-netfee').textContent = fmtVey(fee);
  $('d-total-top').textContent = fmtVey(pr + fee) + ' (name ' + fmtVey(pr) + ' + network fee ' + fmtVey(fee) + ')';
}
// The same numbers the transaction will carry: price, fee under it, total, and where each part goes.
function domTotal(priceBase, q) {
  const fee = domFeeBase(), price = Number(priceBase);
  $('d-b-name').textContent = fmtVey(price); $('d-b-fee').textContent = fmtVey(fee);
  $('d-b-total').textContent = fmtVey(price + fee);
  // the node's price answer says to_treasury and burned, the wallet's own quote adds _base
  const toT = Number(q && (q.to_treasury ?? q.to_treasury_base)) || 0, burned = Number(q && (q.burned ?? q.burned_base)) || 0;
  $('d-b-money').innerHTML = toT > 0
    ? `<b>${fmtVey(toT)}</b> goes whole to the <b>Genesis Treasury</b>: a public address with no private key. Nothing is burned.`
    : burned > 0
      ? `<b>${fmtVey(burned)}</b> is destroyed and <b>${fmtVey(price - burned)}</b> goes to the mining reward reserve.`
      : `<b>${fmtVey(price)}</b> goes whole to the mining reward reserve. Nothing is burned.`;
}
const blockSeconds = () => VEY.net === 'mainnet' ? 10 : (GEN && GEN.params && GEN.params.target_block_ms / 1000) || 15;
// "Before you pay": the same facts the chain applies, shown above the button
async function domBefore(seq, q, terms, renewing, p) {
  const s = await veyApi('/api/status');
  if (seq !== domSeq) return;
  if (p && p.rules === 'flex') {
    const blockSec = (Number(s.block_time_ms) || 5000) / 1000, forever = terms === D_FOREVER;
    domTotal(q.price_base, p);
    $('d-b-days').textContent = forever ? 'ever' : domSpanText(terms) + (renewing ? ' more' : '');
    $('d-b-untilw').classList.toggle('hidden', forever);
    if (!forever) {
      // a late renewal (in the grace period) is counted from now
      const end = (renewing ? Math.max(Number(renewing.expires_at_height), Number(s.height)) : Number(s.height)) + Number(p.blocks);
      $('d-b-until').textContent = new Date(Date.now() + (end - Number(s.height)) * blockSec * 1000).toLocaleDateString('en-GB', {day: 'numeric', month: 'long', year: 'numeric'}) + ' (block ' + end.toLocaleString('en-US') + ')';
    }
    $('d-b-perm').textContent = forever ? 'It is permanent: it never expires, and it cannot be renewed or extended again.' : 'It is not permanent; move the slider to the end (Forever) for a permanent name.';
    const grace = domRules().subdomains ? domRules().grace_days : 0;
    $('d-b-grace').textContent = forever ? 'There is no end date.' : grace
      ? `After that date it is held for you for ${grace} days: it stops working, only you can renew it, then anyone can register it.`
      : 'After that date there is no grace period: anyone can register it. Only you can renew it, and only before it expires.';
    $('d-before').classList.remove('hidden');
    return;
  }
  $('d-b-perm').textContent = 'It is not permanent, and a permanent name cannot be bought today.';
  $('d-b-untilw').classList.remove('hidden');
  const len = 525600 * terms, blockSec = blockSeconds();
  const end = (renewing ? Number(renewing.expires_at_height) : Number(s.height)) + len;
  const days = Math.round(len * blockSec / 86400);
  domTotal(q.price_base, p);
  $('d-b-days').textContent = (renewing ? days + ' more days' : 'about ' + days + ' days');
  $('d-b-until').textContent = new Date(Date.now() + (end - Number(s.height)) * blockSec * 1000).toLocaleDateString('en-GB', {day: 'numeric', month: 'long', year: 'numeric'}) + ' (block ' + end.toLocaleString('en-US') + ')';
  $('d-before').classList.remove('hidden');
}
// A .vey name pays its owner's short name, so an owner without one cannot be paid on it yet.
async function domPayHint(seq) {
  try {
    const [a, s] = await Promise.all([veyApi('/api/account/' + W.account_id()), veyApi('/api/status')]);
    if (seq === domSeq && !a.handle && s.handles && s.handles.enabled && !$('d-warn').textContent)
      err('d-warn', 'Nobody can pay this name yet, because your wallet has no short name. Get one on the Receive tab, it is free.');
  } catch (_) {}
}
// After a confirmed name payment, show what is true now. Without this the screen still offers "Register"
// and a second press pays again.
const domRecheck = typed => msg => { if ($('d-name').value === typed) { domCheck(); err('d-ok', msg); } };
// Names under a name (pay.alice.vey): no name price, only the network fee (QIP-0027)
const domLabelOk = p => /^[a-z0-9-]{1,100}$/.test(p) && !p.startsWith('-') && !p.endsWith('-') && p.slice(2, 4) !== '--';
function domTarget(text) {
  const v = text.trim().toLowerCase();
  if (!v) return W.account_id();
  if (/^[0-9a-f]{64}$/.test(v)) return v;
  if (/^vey100[0-9a-f]{2504}$/.test(v)) return v.slice(70, 134);
  throw new Error('Points to: paste a Veylon address (vey1...) or an account id (64 characters), or leave it empty for yourself.');
}
async function domSubCheck(path, seq) {
  const r = domRules(), parts = path.split('.'), label = parts[0], parent = parts.slice(1).join('.');
  if (!r.subdomains) { $('d-res').classList.add('hidden'); return err('d-err', 'Names under a name (like pay.yourname.vey) are not open on this network yet.'); }
  if (parts.length > r.max_depth || !parts.every(domLabelOk)) { $('d-res').classList.add('hidden'); return err('d-err', `Use a-z, 0-9 and hyphens, at most ${r.max_depth} parts before .vey.`); }
  $('d-res').classList.remove('hidden'); $('d-owner').classList.add('hidden'); $('d-adv').textContent = '';
  $('d-label').textContent = path + '.vey'; $('d-price').textContent = 'network fee only: ' + fmtVey(domFeeBase()); $('d-netfee-row').classList.add('hidden');
  $('d-split').textContent = `This is the network fee. There is no name price. It lives as long as ${parent}.vey.`;
  $('d-state').textContent = 'checking...'; $('d-state').className = 'pill'; $('d-go').textContent = 'Open ' + path + '.vey';
  const say = (state, cls, text) => {
    $('d-state').textContent = state; $('d-state').className = 'pill ' + cls;
    if (text) { $('d-owner').innerHTML = text; $('d-owner').classList.remove('hidden'); }
  };
  try {
    const [up, rec] = await Promise.all([domResolve(parent), domResolve(path)]);
    if (seq !== domSeq) return;
    const me = W.account_id(), mineUp = !!up && up.active !== false && up.owner === me, live = !!rec && rec.active !== false;
    const points = live ? `Points to account <code>${veyEsc(rec.owner.slice(0, 16))}…</code>` : '';
    if (!up || up.active === false) return say('Not available', 'warn', `${veyEsc(parent)}.vey is not registered. Register it first.`);
    if (!mineUp && !(live && rec.owner === me)) return say(live ? 'Taken' : 'Closed', 'warn', (points ? points + '. ' : '') + `Only the owner of ${veyEsc(parent)}.vey can open names under it.`);
    say(live ? (mineUp ? 'Yours' : 'Points to you') : 'Available', 'ok', points);
    DOM = {sub: true, parent, label, path};
    $('d-rm').classList.toggle('hidden', !live); $('d-rm').textContent = 'Remove ' + path + '.vey';
    if (mineUp) {
      $('d-sub').classList.remove('hidden');
      $('d-go').textContent = (live ? 'Change ' : 'Open ') + path + '.vey';
      $('d-go').disabled = false;
    }
  } catch (e) { if (seq === domSeq) { $('d-state').textContent = 'unknown'; err('d-err', 'Cannot check the name: ' + (e.message || e)); } }
}
// Some things are paid from the public balance (names, offline purses). Coins that are still private
// (mined or received) are moved there first, only after the owner says yes, because the moved amount
// becomes visible.
async function domFunds(need, why = 'Names are paid from your public balance.', say = t => err('d-ok', t)) {
  let a = await veyApi('/api/account/' + W.account_id());
  const have = Number(a.available || 0);
  if (have >= need) return a;
  const move = need - have, spare = 100 * MINFEE; // a little extra, so later fees do not need another move
  let free = 0;
  for (let i = 0; i < 36; i++) {
    while (syncing) await new Promise(z => setTimeout(z, 300)); // a running sync would make ours return at once
    await sync();
    const b = JSON.parse(W.balance());
    free = Number(b.spendable_base);
    if (free >= move + MINFEE || b.pending === '0 VEY') break;
    say('Your coins are still being confirmed, waiting...');
    await new Promise(z => setTimeout(z, 5000));
  }
  say('');
  if (free < move + MINFEE) throw new Error(`needs ${fmtVey(need)}; your public balance is ${fmtVey(have)} and your private balance cannot cover the rest. If you just received coins, try again after a few blocks.`);
  const amount = Math.min(move + spare, free - MINFEE);
  if (!confirm(`${why}\n\nMove ${fmtVey(amount)} there from your private balance first (network fee ${fmtVey(MINFEE)})? The moved amount becomes visible to everyone.`)) throw new Error('you did not confirm the move, nothing was paid');
  try {
    await veyPost('/api/submit', W.build_unshield(BigInt(amount), BigInt(MINFEE)));
    await persist(); render();
  } catch (e) { W.clear_pending(); throw e; }
  say('Moving ' + fmtVey(amount) + ' to your public balance. It continues by itself after the next block.');
  for (let i = 0; i < 120; i++) {
    await new Promise(z => setTimeout(z, 5000));
    a = await veyApi('/api/account/' + W.account_id());
    if (Number(a.available || 0) >= need) { await sync(); return a; }
  }
  throw new Error('the move is still waiting to be mined; try again in a few minutes');
}
async function domSubSend(remove) {
  const d = DOM;
  if (!d || !d.sub) return;
  err('d-err'); err('d-ok');
  const fee = ($('d-fee').value || '').trim() || String(MINFEE / 1e9);
  if (remove && !confirm('Remove ' + d.path + '.vey and every name under it?')) return;
  $('d-go').disabled = true; $('d-rm').disabled = true;
  const typed = $('d-name').value;
  let sent = false;
  try {
    const target = remove ? '' : domTarget($('d-target').value);
    const a = await domFunds(Math.round(Number(fee) * 1e9));
    sent = await submitBuilt(() => W.build_domain_sub(d.parent, d.label, target, fee, BigInt(a.nonce || 0)), 'd-ok', 'd-err', (remove ? 'Removal of ' : '') + d.path + '.vey', domRecheck(typed));
  } catch (e) { err('d-err', 'Not sent: ' + (e.message || e)); }
  finally { $('d-go').disabled = sent; $('d-rm').disabled = sent; }
}
async function domRegister() {
  if (!DOM) return;
  if (DOM.sub) return domSubSend(false);
  err('d-err'); err('d-ok');
  const fee = ($('d-fee').value || '').trim() || String(MINFEE / 1e9), d = DOM;
  $('d-go').disabled = true;
  const typed = $('d-name').value;
  let sent = false;
  try {
    const a = await domFunds(d.price + Math.round(Number(fee) * 1e9));
    const nonce = BigInt(a.nonce || 0);
    sent = await submitBuilt(() => W.build_domain_register(d.label, d.terms, fee, nonce, nextHeight()), 'd-ok', 'd-err', d.label + '.vey', domRecheck(typed));
  } catch (e) { err('d-err', 'Not registered: ' + (e.message || e)); }
  finally { $('d-go').disabled = sent; }
}
function domIntro() {
  const r = domRules();
  $('d-name').maxLength = r.subdomains ? (r.max_len + 1) * r.max_depth + 3 : r.max_len + 4;
  const test = chainId() !== 'veylon-mainnet';
  let toVault = false; try { toVault = Number(domQuoteLocal('sample', 1).to_treasury_base) > 0; } catch (e) {}
  $('d-intro').innerHTML = 'Register a human-readable <b>.vey</b> name for this wallet. Names are on-chain records on ' + (test ? 'the Veylon <b>testnet</b>' : 'Veylon mainnet') + ': 1-100 characters (a-z, 0-9, hyphen) for any period from 1 day to forever. 1 and 2 characters are premium names. ' + (toVault ? 'Every payment goes whole to the <b>Genesis Treasury</b>: nothing is burned.' : 'Half of the price is burned, half returns to the mining reward reserve.')
    + (r.subdomains ? ' <b>Names under your name</b> (like pay.yourname.vey): type the whole name; you pay only the network fee.' : '');
}
function domFlexInit(later) {
  const r = domRules();
  domIntro();
  $('d-terms').min = 0; $('d-terms').max = D_STEPS.length - 1; $('d-terms').value = D_STEPS.indexOf(365);
  $('d-days').max = r.max_days;
  $('d-forever').classList.remove('hidden');
  // price table: entry by length, rent per day = entry / 60, forever = entry + 20 years of rent
  const tiers = [['1 character (premium)', 'a'], ['2 characters (premium)', 'ab'], ['3 characters', 'abc'], ['4 characters', 'abcd'], ['5-100 characters', 'abcde']];
  $('d-tiers-h').innerHTML = '<b>Prices</b>' + (chainId() === 'veylon-mainnet' ? '' : ' (testnet)') + ': entry fee by length, plus rent per day. Forever = entry + 20 years of rent, and no period costs more than that. The network fee is added. The live price is shown above.';
  $('d-tiers').innerHTML = tiers.map(([t, n]) => {
    const one = domQuoteLocal(n, 1), yr = domQuoteLocal(n, 365), fv = domQuoteLocal(n, D_FOREVER);
    return `<div><b>${veyEsc(fmtVey(one.entry_base))}</b>${veyEsc(t)}<br><span class="mut">1 day ${veyEsc(fmtVey(one.price_base))} · 1 year ${veyEsc(fmtVey(yr.price_base))} · forever ${veyEsc(fmtVey(fv.price_base))}</span></div>`;
  }).join('');
  const live = fromDays => {
    if (!fromDays) { D_SPAN = D_STEPS[parseInt($('d-terms').value, 10) || 0]; $('d-days').value = D_SPAN === D_FOREVER ? '' : D_SPAN; }
    $('d-forever-cb').checked = D_SPAN === D_FOREVER;
    $('d-terms-out').textContent = D_SPAN === D_FOREVER ? 'Forever' : domSpanText(D_SPAN);
    $('d-days-note').textContent = '';
    const name = $('d-name').value.trim(); DOM = null; $('d-go').disabled = true; $('d-before').classList.add('hidden');
    if (name) { try { $('d-price').textContent = fmtVey(domQuoteLocal(name, D_SPAN).price_base); } catch (e) {} }
    later();
  };
  $('d-terms').oninput = () => live(false);
  $('d-days').oninput = () => {
    const d = parseInt($('d-days').value, 10);
    if (!(d > 0)) return;
    if (d > r.max_days) { $('d-days-note').textContent = `maximum is ${r.max_days.toLocaleString('en-US')} days; choose Forever for longer`; return; }
    D_SPAN = d;
    let i = D_STEPS.findIndex(x => x >= d); if (i < 0) i = D_STEPS.length - 2;
    $('d-terms').value = i; live(true);
  };
  $('d-forever-cb').onchange = () => { if ($('d-forever-cb').checked) { $('d-terms').value = D_STEPS.length - 1; live(false); } else { $('d-terms').value = D_STEPS.indexOf(365); live(false); } };
  live(false);
}
function domInit() {
  $('d-fee').value = (MINFEE / 1e9).toString();
  const later = () => { clearTimeout(domTimer); domTimer = setTimeout(domCheck, 350); };
  $('d-name').oninput = later; $('d-fee').oninput = later; $('d-go').onclick = domRegister; $('d-rm').onclick = () => domSubSend(true);
  if (domFlex()) return domFlexInit(later);
  const termDays = () => 525600 * blockSeconds() / 86400;
  // live: the duration text and the price follow the slider or the typed days before the node answers
  const live = fromDays => {
    const n = parseInt($('d-terms').value, 10) || 1, days = Math.round(n * termDays());
    $('d-terms-out').textContent = `${days} days (${n} term${n > 1 ? 's' : ''})`;
    if (!fromDays) $('d-days').value = days;
    const want = parseInt($('d-days').value, 10) || 0;
    $('d-days-note').textContent = want > Math.round(10 * termDays()) ? `maximum is ${Math.round(10 * termDays())} days` : want && want < days ? `rounded up to ${days}` : '';
    const name = $('d-name').value.trim(); DOM = null; $('d-go').disabled = true; $('d-before').classList.add('hidden');
    if (name) { try { $('d-price').textContent = fmtVey(domQuoteLocal(name, n).price_base); } catch (e) {} }
    later();
  };
  $('d-terms').oninput = () => live(false);
  $('d-days').oninput = () => { const d = parseInt($('d-days').value, 10); if (!(d > 0)) return; $('d-terms').value = Math.min(10, Math.max(1, Math.ceil((d - 0.5) / termDays()))); live(true); };
  live(false);
}
window.__veyDomain = {check: domCheck, register: domRegister, state: () => DOM};
function showTab(name) {
  if (name === 'launch') name = 'tokens'; // Launch and Tokens are one tab: the Launchpad sits inside Tokens
  document.querySelectorAll('.tabs button').forEach(x => x.classList.toggle('on', x.dataset.t === name));
  document.querySelectorAll('.pane').forEach(p => p.classList.toggle('on', p.id === 't-' + name || (name === 'tokens' && p.id === 't-launch')));
  if (name === 'dex' && W) setTimeout(() => dexEnter(), 0);
  if (name === 'stake' && W) setTimeout(() => stakeEnter(), 0);
  if (name === 'l2' && W) setTimeout(() => l2Enter(), 0);
  if (name === 'tokens' && W) setTimeout(() => launchEnter(), 0);
  if (name === 'files' && W) setTimeout(() => filesEnter(), 0);
  if (name === 'purse' && W) setTimeout(() => purseEnter(), 0);
}
function tabs() {
  // one Tokens tab: the Launchpad pane moves in, right after the plain token form and before "Send a token"
  const tk = $('t-tokens'), ln = $('t-launch'), snd = $('ts-go') && $('ts-go').closest('.card');
  if (tk && ln && ln.parentNode !== tk) { ln.style.paddingTop = '0'; tk.insertBefore(ln, snd || null); }
  document.querySelectorAll('.tabs button').forEach(b => b.onclick = () => openTab(b.dataset.t));
}
// The session module decides when; this drops the keys. A soft lock keeps the page (a running miner),
// otherwise the page is reloaded right after and nothing of the unlocked wallet survives.
function lockKeys(soft) {
  clearBackupViews();
  if (!soft) return;
  W.free(); W = AES = null;
  balanceClear();
  for (const id of ['st-out', 'r-short', 'r-addr', 'r-acc']) $(id).textContent = '';
  $('st-out').classList.add('hidden');
  const s = JSON.parse(localStorage.getItem(KEY));
  $('u-addr').textContent = 'Address ' + s.addr.slice(0, 22) + '\u2026' + s.addr.slice(-8); show('v-unlock');
}
function forget() {
  if (!confirm('Remove this wallet from this device? Without your recovery key the coins are lost forever.')) return;
  localStorage.removeItem(KEY); Promise.all([dropState(KEY), dropState(outboxKey)]).finally(() => location.reload());
}
async function main() {
  // a flaky first fetch (page just reloaded, service worker switching, slow link) must not look like a broken browser: retry twice
  try { for (let i = 0; ; i++) { try {
    const wasmUrl = new URL('./pkg/veylon_wasm_bg.wasm', import.meta.url);
    const wasmStop = new AbortController();
    const wasmTimer = setTimeout(() => wasmStop.abort(), 20000);
    const bytes = await (await fetch(wasmUrl, {cache: 'no-store', signal: wasmStop.signal})).arrayBuffer();
    clearTimeout(wasmTimer);
    await init(bytes);
    break;
  } catch (e) { if (i >= 2) throw e; await new Promise(r => setTimeout(r, 1200 * (i + 1))); } } }
  catch (e) { $('v-loading').innerHTML = '<h3>This browser cannot run the wallet engine</h3><p class="mut">WebAssembly failed to load: ' + veyEsc(e.message || e) + '</p>'; return; }
  set_network(DEV ? 'testnet' : VEY.testchain ? 'devnet' : 'mainnet');
  if (VEY.testchain) { document.querySelector('#v-main .pill').textContent = 'Local test chain \u00b7 no value'; document.title = 'Veylon Blockchain Wallet (test chain)'; }
  initNames({wallet: () => W, chain: chainId, key: KEY, test: DEV || !!VEY.testchain, sync});
  initBook({key: KEY, test: DEV || !!VEY.testchain});
  if ($('t-dex')) initDex({getWallet: () => W, api: veyApi, post: veyPost, sync, esc: veyEsc, minFee: () => MINFEE, endpoint: veyEndpoint, spending: rebaseBalance});
  if ($('t-stake')) initStake({getWallet: () => W, api: veyApi, post: veyPost, sync, minFee: () => MINFEE, publicFunds: domFunds, spending: rebaseBalance});
  if ($('l2-send')) initL2({getWallet: () => W, api: veyApi, post: veyPost, minFee: () => MINFEE, publicFunds: domFunds});
  if ($('f-pool')) initLaunch({chainId,getWallet: () => W, api: veyApi, post: veyPost, sync, esc: veyEsc, minFee: () => MINFEE, tokenFee: () => Number(token_create_fee(chainId())), submitBuilt, openTab, publicFunds: domFunds});
  if ($('ff-go')) initFiles({getWallet: () => W, api: veyApi, post: veyPost, sync, esc: veyEsc, minFee: () => MINFEE, endpoint: veyEndpoint});
  if ($('pu-op-go')) initPurse({getWallet: () => W, api: veyApi, post: veyPost, sync, esc: veyEsc, minFee: () => MINFEE, chain: chainId, publicFunds: domFunds});
  tabs(); balanceInit();
  initSession({isUnlocked: () => !!W, tab: showTab, lock: lockKeys});
  // a new node is picked up in place: reloading would ask for the password again
  window.veyKeepPage = () => { if (!W) return false; sync(); return true; };
  if (!DEV && 'serviceWorker' in navigator && isSecureContext) navigator.serviceWorker.register('sw.js').catch(() => {});
  const os = veyOS();
  $('install-hint').textContent = DEV ? '' : os === 'ios' ? 'Install as an app: tap Share, then "Add to Home Screen".' : 'Tip: in Chrome or Edge you can install this wallet as an app (install icon in the address bar).';
  // Android: the app itself, straight from this site
  if (!DEV && os === 'android' && location.hostname !== 'appassets.androidplatform.net') {
    const hint = $('install-hint');
    hint.textContent = '';
    veyPackage('android').then(p => {
      const a = Object.assign(document.createElement('a'), {className: 'btn sec big block', href: p.url, textContent: 'Download the Android app'});
      a.setAttribute('download', '');
      hint.replaceChildren(a, veySafety(p));
    }).catch(() => { hint.innerHTML = `The Android app is on the <a href="${VEY.root}download.html">download page</a>.`; });
  }
  $('b-create').onclick = () => { restoring = false; $('c-restore-box').classList.add('hidden'); show('v-create'); };
  $('b-restore').onclick = () => { restoring = true; $('c-restore-box').classList.remove('hidden'); show('v-create'); };
  $('c-back').onclick = () => show('v-welcome');
  $('c-go').onclick = async () => {
    err('c-err'); const pw = $('c-pw').value;
    if (pw.length < 8) return err('c-err', 'Password must have at least 8 characters.');
    if (pw !== $('c-pw2').value) return err('c-err', 'Passwords do not match.');
    try {
      if (restoring) { const s = await parseRestoreInput($('c-seed').value); W = WebWallet.from_seed(s); if (DEV && usesMainnetKeys(W.address())) { W = null; $('c-seed').value = ''; return err('c-err', SHARED_KEYS); } }
      else W = new WebWallet();
      const salt = crypto.getRandomValues(new Uint8Array(16)); AES = {key: await deriveKey(pw, salt), salt: b64(salt)};
      await persist(); $('c-pw').value = $('c-pw2').value = $('c-seed').value = '';
      if (restoring) { restoring = false; return openMain(); }
      BK = await makeBackup(W.seed()); renderWords('bk-words', BK.words); $('bk-seed').textContent = BK.hex; $('bk-msg').textContent = ''; $('bk-ok').checked = false; $('bk-go').disabled = true; show('v-backup');
    } catch (e) { err('c-err', e.message || String(e)); }
  };
  $('bk-ok').onchange = () => $('bk-go').disabled = !$('bk-ok').checked;
  $('bk-go').onclick = askBackupWords;
  $('bk-back').onclick = () => showBackupStep(false);
  $('bk-verify').onclick = () => {
    if (!BK) return;
    const words = BK.words.split(' ');
    if (!BKQ.every((n, i) => $('bk-w' + (i + 1)).value.trim().toLowerCase() === words[n])) return err('bk-err', 'These words do not match. Check the numbers, or show the words again.');
    clearBackupViews(); openMain();
  };
  $('bk-copy').addEventListener('click', async () => { if (!BK) return; $('bk-msg').textContent = (await copyText(BK.words)) ? 'Copied the 24 words. Clear your clipboard afterwards.' : 'Copy failed: write the words down or use Save.'; });
  $('bk-save').addEventListener('click', () => { if (!BK) return; saveBackupFile(BK); $('bk-msg').textContent = 'Saved ' + BACKUP_FILE + ' on this device (nothing was uploaded). Move it to a safe offline place.'; });
  $('st-copy').addEventListener('click', async () => { if (!ST) return; $('st-msg').textContent = (await copyText(ST.words)) ? 'Copied the 24 words. Clear your clipboard afterwards.' : 'Copy failed: write the words down or use Save.'; });
  $('st-save').addEventListener('click', () => { if (!ST) return; saveBackupFile(ST); $('st-msg').textContent = 'Saved ' + BACKUP_FILE + ' on this device (nothing was uploaded).'; });
  $('st-hide').addEventListener('click', () => { ST = null; $('st-words').textContent = ''; $('st-hex').textContent = ''; $('st-msg').textContent = ''; $('st-seed-box').classList.add('hidden'); });
  $('u-go').onclick = async () => { err('u-err'); $('u-go').disabled = true; try { await unlock($('u-pw').value); $('u-pw').value = ''; openMain(); } catch (e) { err('u-err', e.message); } $('u-go').disabled = false; };
  $('u-pw').onkeydown = e => { if (e.key === 'Enter') $('u-go').click(); };
  $('u-forget').onclick = forget; $('st-del').onclick = forget;
  $('m-refresh').onclick = sync; $('m-lock').onclick = lockNow; $('st-lock').onclick = lockNow;
  $('r-full-b').onclick = () => { const h = $('r-addr').classList.toggle('hidden'); $('r-full-b').textContent = h ? 'Show full address' : 'Hide full address'; };
  $('tr-go').onclick = sendTreasury; $('tr-max').onclick = () => { trMax = true; $('tr-amt').value = 'MAX'; }; $('tr-amt').addEventListener('input', () => { trMax = false; }); $('s-go').onclick = send; $('s-comb').onclick = combine; $('s-amt').addEventListener('input', () => { maxMode = false; }); if ($('s-maxbtn')) $('s-maxbtn').onclick = sendMax; $('s-fee').onchange = coinUi; $('f-go').onclick = forgeCreate; domInit(); $('ts-go').onclick = tokenSend;
  $('st-node-b').onclick = () => veyRpcDialog();
  if (APP) {
    $('ob-send').onclick = flushOutbox; $('ob-del').onclick = dropOutbox;
    addEventListener('online', () => { if (W) { VEY.bad.clear(); VEY.endpoint = null; sync().then(() => { flushOutbox(); refreshName(); }); } });
    setInterval(() => { if (!document.hidden) flushOutbox(); }, 20000);
  }
  $('st-seed-b').onclick = async () => { const pw = prompt('Enter your wallet password to show the recovery phrase'); if (!pw) return; try { const s = JSON.parse(localStorage.getItem(KEY)); await deriveKey(pw, unb64(s.salt), kdfOf(s)).then(k => crypto.subtle.decrypt({name: 'AES-GCM', iv: unb64(s.iv)}, k, unb64(s.ct))); ST = await makeBackup(W.seed()); renderWords('st-words', ST.words); $('st-hex').textContent = ST.hex; $('st-msg').textContent = ''; $('st-seed-box').classList.remove('hidden'); } catch (_) { alert('Wrong password.'); } };
  $('st-vk').onclick = () => { const o = $('st-out'); o.textContent = W.viewing_key(); o.classList.remove('hidden'); };
  $('st-notes').onclick = () => { const o = $('st-out'); o.textContent = JSON.stringify(JSON.parse(W.notes()), null, 1); o.classList.remove('hidden'); };
  $('st-resync').onclick = async () => { W.reset_state(); await sync(); };
  if ($('st-autotidy')) { $('st-autotidy').checked = tidyOn(); $('st-autotidy').onchange = e => { localStorage.setItem('vey_autotidy', e.target.checked ? '1' : '0'); if (!e.target.checked && $('s-auto')) $('s-auto').textContent = ''; }; }
  startAutoTidy();
  setInterval(live, LIVE_EVERY_MS);
  const s = JSON.parse(localStorage.getItem(KEY) || 'null');
  if (!DEV && !s && localStorage.getItem(OLD_TESTNET_KEY)) $('legacy-hint').classList.remove('hidden');
  if (s) { $('u-addr').textContent = 'Address ' + s.addr.slice(0, 22) + '…' + s.addr.slice(-8); show('v-unlock'); } else show('v-welcome');
  // A test wallet must never share keys with the mainnet wallet of this browser, whichever was made first.
  if (DEV && s && usesMainnetKeys(s.addr)) { err('u-err', 'This test wallet uses the same keys as your mainnet wallet. It stays locked. Remove it below and create a new test wallet.'); $('u-go').disabled = true; $('u-pw').disabled = true; }
  window.__veyWalletReady = true;
}
main();
