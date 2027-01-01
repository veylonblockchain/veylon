// BTC <-> VEY swap screen, end to end: a real headless browser, the real wasm wallet, a local Veylon
// node, and Bitcoin Core in regtest mode behind a small stand-in for the public Bitcoin data services.
// Two wallets swap in both directions, one swap is refunded and one offer is cancelled.
// Run from a folder where puppeteer-core is installed:
//   BITCOIN_BIN=<bitcoin/bin> NODE_BIN=<veylon-node> SITE_DIR=<website-v2> node swap-ui-e2e.mjs
import puppeteer from 'puppeteer-core';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {spawn, execFileSync} from 'node:child_process';

const BITCOIN_BIN = process.env.BITCOIN_BIN;
const NODE_BIN = process.env.NODE_BIN;
const SITE_DIR = path.resolve(process.env.SITE_DIR || 'website-v2');
const BROWSER = process.env.BROWSER || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const SHOTS = process.env.SHOTS || '';
const PORT = Number(process.env.PORT || 18840);
const RPC = `http://127.0.0.1:${PORT}`, BTC_PORT = PORT + 2;
const SHIM_PORT = PORT + 3, SITE_PORT = PORT + 4;
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'vey-swap-ui-'));
const PASSWORD = 'swap-e2e-password';
const U = 10n ** 9n;
const started = Date.now();
let pass = 0, fail = 0;
const log = m => console.log(`[${((Date.now() - started) / 1000).toFixed(0).padStart(4)} s] ${m}`);
const ok = (c, m) => { if (c) { pass++; log('PASS ' + m); } else { fail++; log('FAIL ' + m); } };
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function waitFor(fn, ms, label) {
  const t0 = Date.now(); let last;
  while (Date.now() - t0 < ms) { try { last = await fn(); if (last) return last; } catch (e) { last = e; } await sleep(700); }
  throw new Error('timeout waiting for ' + label + ' (' + ((last && last.message) || last || '') + ')');
}
const children = [];
const stop = () => { for (const c of children) { try { c.kill(); } catch (_) {} } };
process.on('exit', stop);
function run(name, bin, args, env = {}) {
  const out = fs.openSync(path.join(DIR, name + '.log'), 'a');
  const child = spawn(bin, args, {stdio: ['ignore', out, out], env: {...process.env, ...env}});
  children.push(child);
  return child;
}

// ---------- Bitcoin Core ----------
const btcDir = path.join(DIR, 'btc');
fs.mkdirSync(btcDir);
async function rpc(method, params = [], wallet = '') {
  const cookie = fs.readFileSync(path.join(btcDir, 'regtest', '.cookie'), 'utf8');
  const r = await fetch(`http://127.0.0.1:${BTC_PORT}/${wallet ? 'wallet/' + wallet : ''}`, {
    method: 'POST', headers: {authorization: 'Basic ' + Buffer.from(cookie).toString('base64')},
    body: JSON.stringify({jsonrpc: '1.0', id: 1, method, params}),
  });
  const j = await r.json();
  if (j.error) throw new Error(method + ': ' + j.error.message);
  return j.result;
}
const coins = (method, ...params) => rpc(method, params, 'w');
let MINE_TO = '';
const mine = n => rpc('generatetoaddress', [n, MINE_TO]);
const newAddress = () => coins('getnewaddress');
const received = async address => Math.round((await coins('getreceivedbyaddress', address, 1)) * 1e8);

// ---------- stand-in for the public Bitcoin data services ----------
const blocks = [];
async function chainBlocks() {
  const tip = await rpc('getblockcount');
  for (let h = blocks.length; h <= tip; h++) blocks[h] = await rpc('getblock', [await rpc('getblockhash', [h]), 2]);
  return blocks.slice(0, tip + 1);
}
async function allTx() {
  const out = [];
  for (const block of await chainBlocks()) for (const tx of block.tx) out.push({tx, block});
  for (const id of await rpc('getrawmempool')) { try { out.push({tx: await rpc('getrawtransaction', [id, true]), block: null}); } catch (_) {} }
  return out;
}
const statusOf = block => (block ? {confirmed: true, block_height: block.height} : {confirmed: false});
const sha256d = b => crypto.createHash('sha256').update(crypto.createHash('sha256').update(b).digest()).digest();
const flip = hex => Buffer.from(hex, 'hex').reverse();
function merkleProof(ids, pos) {
  let level = ids.map(flip), at = pos;
  const branch = [];
  while (level.length > 1) {
    if (level.length % 2) level.push(level[level.length - 1]);
    branch.push(Buffer.from(level[at ^ 1]).reverse().toString('hex'));
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(Buffer.concat([level[i], level[i + 1]])));
    level = next;
    at >>= 1;
  }
  return branch;
}
async function shim(method, url, body) {
  let m;
  if (method === 'POST' && url === '/tx') return rpc('sendrawtransaction', [body]);
  if (url === '/blocks/tip/height') return String(await rpc('getblockcount'));
  if ((m = url.match(/^\/block-height\/(\d+)$/))) return rpc('getblockhash', [Number(m[1])]);
  if ((m = url.match(/^\/block\/([0-9a-f]{64})\/header$/))) return rpc('getblockheader', [m[1], false]);
  if ((m = url.match(/^\/blocks\/(\d+)$/))) {
    const out = [];
    for (let h = Number(m[1]); h >= 0 && out.length < 10; h--) {
      const b = await rpc('getblockheader', [await rpc('getblockhash', [h])]);
      out.push({id: b.hash, height: b.height, version: b.version, previousblockhash: b.previousblockhash || null, merkle_root: b.merkleroot, timestamp: b.time, bits: parseInt(b.bits, 16), nonce: b.nonce});
    }
    return out;
  }
  if ((m = url.match(/^\/tx\/([0-9a-f]{64})\/hex$/))) return rpc('getrawtransaction', [m[1], false]);
  if ((m = url.match(/^\/tx\/([0-9a-f]{64})\/merkle-proof$/))) {
    for (const b of await chainBlocks()) {
      const ids = b.tx.map(t => t.txid), pos = ids.indexOf(m[1]);
      if (pos >= 0) return {block_height: b.height, merkle: merkleProof(ids, pos), pos};
    }
    return null;
  }
  if ((m = url.match(/^\/tx\/([0-9a-f]{64})\/outspend\/(\d+)$/))) {
    for (const {tx, block} of await allTx()) {
      const vin = tx.vin.findIndex(i => i.txid === m[1] && i.vout === Number(m[2]));
      if (vin >= 0) return {spent: true, txid: tx.txid, vin, status: statusOf(block)};
    }
    return {spent: false};
  }
  if ((m = url.match(/^\/address\/([0-9a-z]+)\/txs$/))) {
    return (await allTx()).filter(({tx}) => tx.vout.some(o => o.scriptPubKey.address === m[1])).map(({tx, block}) => ({
      txid: tx.txid, vout: tx.vout.map(o => ({scriptpubkey_address: o.scriptPubKey.address, value: Math.round(o.value * 1e8)})), status: statusOf(block),
    }));
  }
  if (url === '/fee-estimates') return {'2': 3};
  return null;
}
const shimServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', d => { body += d; });
  req.on('end', async () => {
    const head = {'access-control-allow-origin': '*', 'cache-control': 'no-store'};
    try {
      const out = await shim(req.method, req.url.split('?')[0], body);
      if (out === null) { res.writeHead(404, head); return res.end('not found'); }
      res.writeHead(200, head);
      res.end(typeof out === 'string' ? out : JSON.stringify(out));
    } catch (e) { res.writeHead(400, head); res.end(String(e.message)); }
  });
});
const MIME = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.wasm': 'application/wasm', '.png': 'image/png', '.webp': 'image/webp', '.svg': 'image/svg+xml'};
const siteServer = http.createServer((req, res) => {
  let p = path.join(SITE_DIR, decodeURIComponent(new URL(req.url, 'http://x').pathname));
  if (!p.startsWith(SITE_DIR)) { res.writeHead(403); return res.end(); }
  try { if (fs.statSync(p).isDirectory()) p = path.join(p, 'index.html'); } catch (_) { res.writeHead(404); return res.end(); }
  fs.readFile(p, (e, b) => {
    if (e) { res.writeHead(404); return res.end(); }
    res.writeHead(200, {'content-type': MIME[path.extname(p).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-store'});
    res.end(b);
  });
});

// ---------- Veylon ----------
const jget = async p => { const r = await fetch(RPC + p); if (!r.ok) throw new Error(p + ' HTTP ' + r.status); return r.json(); };
const available = async account => BigInt((await jget('/api/account/' + account)).available || 0);
async function faucet(account) {
  const tx = await waitFor(async () => {
    const r = await fetch(RPC + '/api/faucet', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({account})});
    const j = await r.json();
    if (!r.ok) throw new Error(j.error);
    return j.tx_hash;
  }, 240000, 'faucet payout');
  await waitFor(async () => (await jget('/api/tx/' + tx)).status === 'committed', 120000, 'faucet block');
}

// ---------- the wallet in the browser ----------
const errors = [];
const SITE = `http://127.0.0.1:${SITE_PORT}/wallet/?testchain=${encodeURIComponent(RPC)}&btcapi=${encodeURIComponent('http://127.0.0.1:' + SHIM_PORT)}`;
const text = (page, sel) => page.$eval(sel, e => e.textContent.replace(/\s+/g, ' ').trim());
const has = (page, sel, re, ms = 120000, label = sel) => waitFor(async () => { const t = await text(page, sel); return re.test(t) ? t : null; }, ms, label + ' ' + re).catch(async e => {
  throw new Error(e.message + ' | screen: ' + await page.$eval('[data-view="btc"]', el => el.innerText.replace(/\s+/g, ' ').slice(0, 1500)).catch(() => '?'));
});
const click = async (page, sel) => { await page.waitForSelector(sel, {visible: true, timeout: 90000}); await page.$eval(sel, e => e.click()); };
async function fill(page, sel, value) {
  await page.waitForSelector(sel, {visible: true, timeout: 90000});
  await page.$eval(sel, (e, v) => { e.value = v; e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); }, value);
}
async function openBtcTab(page) {
  await page.waitForFunction(() => /^synced \d+/.test(document.getElementById('m-sync').textContent), {timeout: 120000}).catch(async e => {
    throw new Error('wallet did not sync: ' + await page.evaluate(() => ['m-sync', 'm-err'].map(i => (document.getElementById(i) || {}).textContent).join(' | ')));
  });
  await click(page, '.tabs button[data-t=dex]');
  await click(page, '#t-dex [data-dx=btc]');
}
async function wallet(context, name) {
  const page = await context.newPage();
  await page.setViewport({width: 1100, height: 1400});
  page.on('pageerror', e => errors.push(name + ' pageerror: ' + e.message));
  page.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource/i.test(m.text())) errors.push(name + ': ' + m.text()); });
  await page.goto(SITE, {waitUntil: 'load', timeout: 60000});
  await page.waitForFunction(() => window.__veyWalletReady === true, {timeout: 90000});
  await click(page, '#b-restore');
  await page.type('#c-pw', PASSWORD);
  await page.type('#c-pw2', PASSWORD);
  await page.$eval('#c-seed', (el, s) => { el.value = s; }, crypto.randomBytes(32).toString('hex'));
  await click(page, '#c-go');
  await page.waitForFunction(() => !document.getElementById('v-main').classList.contains('hidden'), {timeout: 120000});
  const account = (await text(page, '#r-acc'));
  await openBtcTab(page);
  return {page, account, context};
}
async function reload(w, name) {
  await w.page.reload({waitUntil: 'load'});
  await w.page.waitForFunction(() => window.__veyWalletReady === true, {timeout: 90000});
  await fill(w.page, '#u-pw', PASSWORD);
  await click(w.page, '#u-go');
  await w.page.waitForFunction(() => !document.getElementById('v-main').classList.contains('hidden'), {timeout: 120000});
  await openBtcTab(w.page);
  log(name + ' reloaded the wallet and unlocked it again');
}
// drawing the screen again is what the user gets by coming back to the tab
async function look(page) {
  await page.$eval('#t-dex [data-dx=swap]', e => e.click());
  await page.$eval('#t-dex [data-dx=btc]', e => e.click());
}
async function shot(page, name) {
  if (!SHOTS) return;
  fs.mkdirSync(SHOTS, {recursive: true});
  const el = await page.$('#t-dex');
  await el.screenshot({path: path.join(SHOTS, name + '.png')});
}
async function offer(maker, direction, vey, btc, address) {
  const p = maker.page;
  await look(p);
  await has(p, '#bx-state', /Bitcoin block [\d,]+ checked/);
  await p.select('#bx-dir', direction);
  await fill(p, '#bx-vey', vey);
  await fill(p, '#bx-btc', btc);
  await fill(p, '#bx-addr', address);
  await click(p, '[data-bx=offer]');
  await has(p, '#bx-note', /published/);
}
async function take(taker, vey, address) {
  const p = taker.page;
  const row = await waitFor(async () => {
    await look(p);
    await sleep(2500);
    return p.$$eval('#bx-board .bx-offer', (rows, amount) => { const r = rows.find(x => x.textContent.includes(amount + ' VEY')); return r ? r.dataset.offer : null; }, vey);
  }, 120000, 'the offer on the board');
  await click(p, `#bx-board [data-bx=open][data-id="${row}"]`);
  await fill(p, `input[data-k="take-${row}"]`, address);
  await click(p, `[data-bx=take][data-id="${row}"]`);
  await has(p, '#bx-note', /^Sent\./);
  return row;
}
async function acceptTake(maker) {
  const p = maker.page;
  await look(p);
  await click(p, '#bx-mine [data-bx=accept]');
  await has(p, '#bx-note', /^Accepted\./);
}
const ownOffers = page => text(page, '#bx-own').catch(() => '');
async function swapStatus(w, re, ms, label) {
  // the newest swap is listed first: once it is over, waiting longer changes nothing
  let seen = '';
  const out = await waitFor(async () => {
    const list = await w.page.$$eval('#bx-mine [data-swap] .bx-status', els => els.map(e => e.textContent));
    const errs = await w.page.$$eval('#bx-mine [data-swap] .vx-why', els => els.map(e => e.textContent));
    const toast = await w.page.$eval('#vx-toast-text', e => e.textContent).catch(() => '');
    const now = list.join(' / ') + ' | ' + errs.join(' / ') + ' | ' + toast;
    if (now !== seen) { seen = now; if (process.env.TRACE) log(label + ' sees: ' + now); }
    const hit = list.find(t => re.test(t));
    if (hit) return {hit};
    if (list.length && /^(Stopped|A deadline passed)/.test(list[0])) return {over: now};
    throw new Error(now);
  }, ms, label + ': ' + re);
  if (out.over) throw new Error(label + ' ended instead of ' + re + ': ' + out.over);
  return out.hit;
}
async function payBox(w, label) {
  await swapStatus(w, /^Your turn: pay the Bitcoin/, 900000, label);
  await w.page.waitForSelector('#bx-pay-address', {visible: true, timeout: 90000});
  return text(w.page, '#bx-pay-address');
}

let exit = 1, btcMiner = null, browser = null;
try {
  run('bitcoind', path.join(BITCOIN_BIN, process.platform === 'win32' ? 'bitcoind.exe' : 'bitcoind'), [
    '-regtest', '-server=1', '-listen=0', '-fallbackfee=0.0001', '-txindex=1', `-datadir=${btcDir}`, `-rpcport=${BTC_PORT}`]);
  await waitFor(() => rpc('getblockcount').then(() => true), 60000, 'bitcoind');
  await rpc('createwallet', ['w']);
  MINE_TO = await newAddress();
  await mine(110);
  shimServer.listen(SHIM_PORT, '127.0.0.1');
  siteServer.listen(SITE_PORT, '127.0.0.1');

  const env = {QV_NO_UPDATE_CHECK: '1', QV_NO_LAN: '1', QV_FAUCET: '1'};
  const veylon = args => execFileSync(NODE_BIN, args, {env: {...process.env, ...env}, stdio: 'pipe'});
  veylon(['pow-genesis', '--chain-id', 'veylon-devnet-swap-ui', '--fast', '--out', path.join(DIR, 'g.json')]);
  // mainnet has hashlocks switched on; a fresh devnet does not
  const genesis = JSON.parse(fs.readFileSync(path.join(DIR, 'g.json'), 'utf8'));
  genesis.pow.bridges_enabled = true;
  fs.writeFileSync(path.join(DIR, 'g.json'), JSON.stringify(genesis));
  veylon(['init', '--make-wallet', '--network', 'devnet', '--genesis', path.join(DIR, 'g.json'), '--dir', path.join(DIR, 'n'), '--name', 'swap-ui', '--rpc', `127.0.0.1:${PORT}`, '--force']);
  run('veylon-node', NODE_BIN, ['mine', '--dir', path.join(DIR, 'n'), '--no-default-bootnodes', '--no-onion'], env);
  await waitFor(() => jget('/api/status'), 90000, 'the node');
  ok(Array.isArray((await jget('/api/swap/offers')).sell), 'node serves the swap messages');

  browser = await puppeteer.launch({executablePath: BROWSER, headless: 'new', protocolTimeout: 1200000, args: ['--no-sandbox', '--disable-gpu', '--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--edge-skip-compat-layer-relaunch',
    // nothing but this computer: the test never talks to a public node
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
  const A = await wallet(await browser.createBrowserContext(), 'A');
  const B = await wallet(await browser.createBrowserContext(), 'B');
  ok(true, 'two wallets restored in two separate browser profiles');
  await faucet(A.account);
  await faucet(B.account);
  log(`trading balances: A ${Number(await available(A.account)) / 1e9} VEY, B ${Number(await available(B.account)) / 1e9} VEY`);
  await has(B.page, '#bx-state', /Bitcoin block [\d,]+ checked/);
  ok(true, 'Bitcoin headers checked in the browser: ' + await text(B.page, '#bx-state'));
  btcMiner = setInterval(() => mine(1).catch(() => {}), 12000);

  // ---- 1: B buys VEY with BTC ----
  log('swap 1: B pays BTC, receives VEY');
  const aGets = await newAddress(), bBack = await newAddress();
  const bBefore = await available(B.account);
  await offer(A, 'btc', '5', '0.001', aGets);
  await take(B, '5', bBack);
  await acceptTake(A);
  const pay1 = await payBox(B, 'B');
  ok(/^bcrt1q[0-9a-z]{50,}$/.test(pay1), 'B is shown a lock address to pay');
  await shot(B.page, '1-pay');
  await coins('sendtoaddress', pay1, 0.001);
  ok(true, 'B: ' + await swapStatus(B, /^Done\. You received 5 VEY/, 900000, 'B'));
  ok(true, 'A: ' + await swapStatus(A, /^Done\. You received 0\.001 BTC/, 900000, 'A'));
  await look(A.page);
  ok(!(await ownOffers(A.page)).includes('5 VEY'), 'the used offer is gone from A\'s own offers');
  const gotVey = (await available(B.account)) - bBefore;
  ok(gotVey > 4n * U && gotVey <= 5n * U, `B's trading balance grew by ${Number(gotVey) / 1e9} VEY (5 less the network fee)`);
  const gotBtc = await waitFor(() => received(aGets), 60000, 'BTC at A');
  ok(gotBtc > 99000 && gotBtc < 100000, `A's Bitcoin address received ${gotBtc} sats of 100000 (the rest is the miner fee)`);

  // ---- 2: B sells VEY for BTC, with a reload in the middle ----
  log('swap 2: A pays BTC, B pays VEY');
  const bGets = await newAddress(), aBack = await newAddress();
  const aBefore = await available(A.account);
  await offer(A, 'vey', '3', '0.0005', aBack);
  await take(B, '3', bGets);
  await acceptTake(A);
  await swapStatus(B, /Your lock is on its way|Your coins are locked|confirmations of their lock/, 240000, 'B');
  await sleep(4000);
  await reload(B, 'B');
  const pay2 = await payBox(A, 'A');
  ok(/^bcrt1q[0-9a-z]{50,}$/.test(pay2) && pay2 !== pay1, 'A is shown a new lock address after B locked VEY');
  await coins('sendtoaddress', pay2, 0.0005);
  ok(true, 'B: ' + await swapStatus(B, /^Done\. You received 0\.0005 BTC/, 900000, 'B'));
  ok(true, 'A: ' + await swapStatus(A, /^Done\. You received 3 VEY/, 900000, 'A'));
  const gotBtc2 = await waitFor(() => received(bGets), 60000, 'BTC at B');
  ok(gotBtc2 > 49000 && gotBtc2 < 50000, `B's Bitcoin address received ${gotBtc2} sats of 50000`);
  const gotVey2 = (await available(A.account)) - aBefore;
  ok(gotVey2 > 2n * U && gotVey2 <= 3n * U, `A's trading balance grew by ${Number(gotVey2) / 1e9} VEY`);

  // ---- 3: the maker disappears, the taker gets the BTC back ----
  log('swap 3: A accepts and closes the wallet; B pays and must be refunded');
  const aGets3 = await newAddress(), bBack3 = await newAddress();
  await offer(A, 'btc', '2', '0.0003', aGets3);
  await take(B, '2', bBack3);
  await acceptTake(A);
  await A.page.close();
  const pay3 = await payBox(B, 'B');
  await coins('sendtoaddress', pay3, 0.0003);
  await swapStatus(B, /Your coins are locked|Your lock is on its way/, 240000, 'B');
  await sleep(20000);
  await mine(150);
  ok(true, 'B: ' + await swapStatus(B, /^Stopped\. Your coins are back/, 600000, 'B'));
  const back = await waitFor(() => received(bBack3), 60000, 'refund at B');
  ok(back > 29000 && back < 30000, `B's refund address received ${back} sats of 30000`);
  await shot(B.page, '3-after-refund');

  // ---- 4: an offer is cancelled ----
  const A2 = await A.context.newPage();
  await A2.setViewport({width: 390, height: 1400});
  A2.on('pageerror', e => errors.push('A2 pageerror: ' + e.message));
  await A2.goto(SITE, {waitUntil: 'load'});
  await A2.waitForFunction(() => window.__veyWalletReady === true, {timeout: 90000});
  await fill(A2, '#u-pw', PASSWORD);
  await click(A2, '#u-go');
  await A2.waitForFunction(() => !document.getElementById('v-main').classList.contains('hidden'), {timeout: 120000});
  await openBtcTab(A2);
  // the maker comes back after the refund: the wallet must not lock anything for that dead swap
  const beforeReturn = await available(A.account);
  const A2w = {page: A2};
  ok(true, 'A, back late: ' + await swapStatus(A2w, /^Stopped/, 240000, 'A back'));
  await sleep(30000);
  ok(await available(A.account) === beforeReturn, 'A locked nothing after coming back late');
  const small = {page: A2};
  await offer(small, 'vey', '1', '0.0002', await newAddress());
  await waitFor(async () => { await look(B.page); await sleep(2500); return (await text(B.page, '#bx-board')).includes('1 VEY for 0.0002 BTC'); }, 120000, 'offer visible to B');
  // the offer of the swap that stopped is listed too: cancel the new one
  await waitFor(() => A2.$$eval('#bx-own .vx-between', rows => {
    const b = rows.find(r => r.textContent.includes('1 VEY for 0.0002 BTC'))?.querySelector('[data-bx=cancel]');
    if (b) b.click();
    return !!b;
  }), 90000, 'the cancel button of the new offer');
  await waitFor(async () => { await look(B.page); await sleep(2500); return !(await text(B.page, '#bx-board')).includes('1 VEY for 0.0002 BTC'); }, 120000, 'offer gone for B');
  ok(true, 'a cancelled offer leaves the board of the other wallet');
  ok((await ownOffers(A2)).includes('back on the list in'), 'the offer of the stopped swap says when others see it again');
  await shot(A2, '4-phone');
  const overflow = await A2.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  ok(overflow <= 1, 'no sideways scrolling on a 390 px screen (extra ' + overflow + ' px)');

  ok(errors.length === 0, 'no page errors' + (errors.length ? ': ' + errors.slice(0, 5).join(' | ') : ''));
  exit = fail ? 1 : 0;
} catch (e) {
  fail++;
  log('FAIL ' + (e.stack || e.message || e));
  if (errors.length) log('page errors: ' + errors.slice(0, 8).join(' | '));
} finally {
  if (btcMiner) clearInterval(btcMiner);
  if (browser) await browser.close().catch(() => {});
  try { await rpc('stop'); } catch (_) {}
  shimServer.close(); siteServer.close();
  stop();
  console.log(`${pass} passed, ${fail} failed. Logs: ${DIR}`);
  process.exit(exit);
}
