// Private pools (QIP-0044) through the real pages on two local test nodes: the creator uses node A, a friend
// uses node B. The friend joins by invite link, the creator approves, both mine, then node A is stopped.
// Needs puppeteer-core (UI_DEPS=<dir with node_modules>) and a browser (CHROME=<path>).
// Usage: node pools-card-e2e.mjs <node A url> <node B url> <veylon-miner program> <node A process id>
// Both nodes are on a devnet chain, peers of each other, serve website-v2 and vote for the pool rule
// (node.toml [mining] signal_bits = 4096), so the chain saves pool records once the vote passes.
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
const require = createRequire((process.env.UI_DEPS || process.cwd()) + '/');
const puppeteer = require('puppeteer-core');
const [A, B, MINER, PID_A] = process.argv.slice(2);
if (!PID_A) { console.error('usage: node pools-card-e2e.mjs <node A url> <node B url> <veylon-miner> <node A pid>'); process.exit(2); }
const PASSWORD = 'e2e-only-password';
const AFTER_MS = Number(process.env.AFTER_MS || 180000);

let failed = 0;
const ok = (c, m) => { console.log((c ? 'PASS ' : 'FAIL ') + m); if (!c) failed++; };
const t0 = Date.now();
const note = (m) => console.log('.... ' + Math.round((Date.now() - t0) / 1000) + 's ' + m);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const get = async (url) => { const r = await fetch(url, {signal: AbortSignal.timeout(10000), cache: 'no-store'}); if (!r.ok) throw new Error('HTTP ' + r.status + ' ' + url); return r.json(); };
async function until(what, fn, ms = 60000, every = 1000) {
  const end = Date.now() + ms; let last;
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v; } catch (e) { last = e.message; }
    await sleep(every);
  }
  throw new Error('timed out: ' + what + (last ? ' (' + last + ')' : ''));
}
const text = (page, sel) => page.$eval(sel, (e) => e.textContent);
const msg = (page, re, ms = 120000) => until('message ' + re, async () => { const t = await text(page, '#pl-msg'); return re.test(t) && t; }, ms, 500);

const browser = await puppeteer.launch({executablePath: process.env.CHROME || '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox', '--disable-gpu']});
const errors = [];
async function open(url, who) {
  const context = await browser.createBrowserContext();
  const page = await context.newPage();
  page.on('pageerror', (e) => errors.push(who + ': ' + e.message));
  page.on('dialog', (d) => d.accept());
  await page.goto(url, {waitUntil: 'load'});
  return page;
}
const ready = (page) => page.waitForFunction(() => document.getElementById('pl-state') && document.getElementById('pl-state').textContent !== 'checking…', {timeout: 60000});
// A new empty wallet on this "device", stored the way the wallet screen stores one.
async function makeWallet(page) {
  const address = await page.evaluate(async (password) => {
    const m = await import(new URL('pkg/veylon_wasm.js', location.href).href);
    await m.default();
    m.set_network('devnet');
    const seed = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('');
    const W = m.WebWallet.from_seed(seed);
    const addr = W.address(); W.free();
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256'}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt']);
    const ct = new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, new TextEncoder().encode(JSON.stringify({seed}))));
    const b64 = (u) => btoa(String.fromCharCode(...u));
    localStorage.setItem('vey.wallet.testchain', JSON.stringify({v: 1, addr, salt: b64(salt), iv: b64(iv), ct: b64(ct)}));
    return addr;
  }, PASSWORD);
  await page.reload({waitUntil: 'load'});
  return address;
}
// Press a button that signs; type the wallet password if the card asks for it.
async function signWith(page, button, done) {
  await page.waitForSelector(button, {visible: true, timeout: 60000});
  await page.click(button);
  let said = '';
  await until('signature', async () => {
    if (await page.$eval('#pl-dlg', (d) => d.open)) {
      const busy = await page.$eval('#pl-pw-ok', (b) => b.disabled);
      if (!busy && !(await page.$eval('#pl-pw', (i) => i.value))) { await page.type('#pl-pw', PASSWORD); await page.click('#pl-pw-ok'); }
    }
    said = await text(page, '#pl-msg');
    return done.test(said);
  }, 180000, 500).catch((e) => { throw new Error(e.message + '; the card says: ' + JSON.stringify(said)); });
}
const openInvite = async (page, link) => {
  await page.goto('about:blank');
  await page.goto(B + '/wallet/mine.html?testchain=' + B + link.slice(link.indexOf('#')), {waitUntil: 'load'});
  await until('invite shown', async () => /invited to/.test(await text(page, '#pl-invited-text')), 90000);
};

let miner = null;
try {
  // ---- the creator on node A ----
  const pageA = await open(A + '/wallet/mine.html?testchain=' + A, 'creator');
  const addrA = await makeWallet(pageA);
  await ready(pageA);
  ok((await pageA.$$('#pl-root details')).length === 3, 'the card has create, invite and miner program sections');
  await pageA.evaluate(() => { document.getElementById('pl-create').open = true; document.getElementById('pl-name').value = 'e2e'; });
  const startCreate = Date.now();
  await signWith(pageA, '#pl-make', /is ready/);
  const pool = await pageA.evaluate(() => JSON.parse(localStorage.getItem('vey.pool.current.test')));
  ok(!!pool && /^[0-9a-f]{64}$/.test(pool.id), 'pool created with a name and a fee only, in ' + ((Date.now() - startCreate) / 1000).toFixed(1) + ' s (password included)');
  await until('pool on node B', async () => (await get(B + '/api/pool?pool=' + pool.id)).id === pool.id, 90000);
  ok(true, 'the pool record reached node B by itself');

  miner = spawn(MINER, ['--pool', A, '--pool-id', pool.id, '--address', addrA, '--worker', 'creator', '--threads', '1', '--cpu-percent', '30'], {stdio: 'ignore'});

  await signWith(pageA, '[data-pl-act="invite"]', /Invite ready/);
  const link = await text(pageA, '#pl-link');
  ok(/#p=[0-9a-f]{64}\.[0-9a-f]{32}$/.test(link), 'invite link made (' + link.length + ' letters)');
  ok(!!(await pageA.$('#pl-qr svg')), 'invite shown as a QR code');

  // ---- a friend on node B ----
  const pageB = await open(B + '/wallet/mine.html?testchain=' + B, 'friend');
  const addrB = await makeWallet(pageB);
  await ready(pageB);
  await openInvite(pageB, link);
  ok(!(await pageB.evaluate(() => location.hash)), 'the invite code left the address bar');
  await pageB.click('#pl-join');
  await msg(pageB, /Request sent/);
  ok(true, 'friend asked to join with one tap');

  await until('request at the creator', async () => await pageA.$('[data-pl-act="approve"]'), 120000);
  await signWith(pageA, '[data-pl-act="approve"]', /Approved/);
  ok(true, 'creator approved with one tap');
  await until('member on node B', async () => (await get(B + '/api/pools?account=' + addrB)).pools.some((p) => p.id === pool.id), 90000);

  // a used invite is refused for a second device
  const pageC = await open(B + '/wallet/mine.html?testchain=' + B, 'second friend');
  await makeWallet(pageC);
  await ready(pageC);
  await openInvite(pageC, link);
  await pageC.click('#pl-join');
  const refused = await until('refusal', async () => { const t = await text(pageC, '#pl-msg'); return t && !/Signing/.test(t) && t; }, 60000, 500);
  ok(!/Request sent/.test(refused), 'the same invite does not work twice: ' + refused);
  await pageC.browserContext().close();

  // ---- both mine in the pool ----
  await pageB.click('[data-mode="pool"]');
  await until('start button', async () => !(await pageB.$eval('#go', (b) => b.disabled)), 90000);
  await pageB.click('#go');
  const shares = () => pageB.$eval('#st-acc', (e) => Number(e.textContent) || 0);
  await until('friend shares', async () => (await shares()) >= 1, 240000);
  ok(true, 'friend mines in the pool from the page (browser miner)');
  const view = () => get(B + '/api/pool?pool=' + pool.id + '&address=' + addrB);
  const first = await until('both in the share table', async () => { const v = await view(); return v.members.length === 2 && v.members.every((m) => Number(m.shares) > 0) && v; }, 240000);
  ok(true, 'both members have shares: ' + first.members.map((m) => (m.owner ? 'owner ' : 'friend ') + m.share_pct + '%').join(', '));

  // ---- the creator's node stops ----
  const accounts = Object.fromEntries(first.members.map((m) => [m.owner ? 'owner' : 'friend', m.account]));
  const balances = async () => Object.fromEntries(await Promise.all(Object.entries(accounts).map(async ([k, a]) => [k, await get(B + '/api/account/' + a)])));
  const before = {height: (await get(B + '/api/status')).height, shares: await shares(), bal: await balances()};
  process.kill(Number(PID_A));
  if (miner) { miner.kill(); miner = null; }
  await sleep(2000);
  let dead = false; try { await get(A + '/api/status'); } catch (_) { dead = true; }
  ok(dead, 'node A (the creator) is stopped; height ' + before.height);
  note('mining on for ' + Math.round(AFTER_MS / 1000) + ' s with node A stopped; account: ' + JSON.stringify(before.bal.owner).slice(0, 300));
  await sleep(AFTER_MS);
  const after = {height: (await get(B + '/api/status')).height, shares: await shares(), bal: await balances(), view: await view()};
  const amount = (x) => BigInt(x.available ?? 0);
  ok(after.shares > before.shares, 'shares keep being accepted: ' + before.shares + ' -> ' + after.shares);
  ok(after.height > before.height, 'blocks keep coming: ' + before.height + ' -> ' + after.height);
  ok(amount(after.bal.friend) > amount(before.bal.friend), 'the friend keeps being paid: ' + amount(before.bal.friend) + ' -> ' + amount(after.bal.friend));
  ok(amount(after.bal.owner) > amount(before.bal.owner), 'the stopped creator keeps being paid for earlier work: ' + amount(before.bal.owner) + ' -> ' + amount(after.bal.owner));
  note('pool view after: ' + JSON.stringify(after.view.members.map((m) => ({owner: m.owner, share_pct: m.share_pct, owed: m.owed}))));

  // ---- the public pool of node B keeps working ----
  await pageB.click('#go');
  const mining = (body) => pageB.evaluate(async (b) => { const r = await fetch('/api/mining', b ? {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(b)} : {cache: 'no-store'}); return Object.assign({status: r.status}, await r.json().catch(() => ({}))); }, body);
  const set = await mining({enabled: true, pool: 'public', address: addrB, threads: 1, cpu_percent: 30});
  ok(set.status === 200, 'node B mines in the public pool: ' + (set.error || 'set'));
  const pub = await until('public pool share', async () => { const m = await mining(); return m.shares_found > 0 && m; }, 240000, 3000);
  ok(pub.mining_pool === 'public', 'public pool keeps working with node A stopped: ' + pub.shares_found + ' shares');
  // blocks keep coming from node B: the vote passes and the pool record goes into the chain
  const saved = await until('pool record in the chain', async () => { const v = await view(); return v.in_chain_seq === v.seq && v; }, 360000, 3000).catch(() => view());
  ok(saved.in_chain_seq === saved.seq, 'the pool record is saved in the chain: version ' + saved.in_chain_seq + ' of ' + saved.seq + ' at height ' + saved.height);
  await mining({enabled: false});

  // ---- the desktop dashboard and the phone page ----
  const desk = await open(B + '/app.html?testchain=' + B, 'desktop');
  await desk.waitForSelector('#m-pools', {visible: true, timeout: 60000});
  await until('pool card script', async () => await desk.$('#pl-state'), 30000);
  await desk.click('#m-pools');
  ok(await desk.$eval('#pl-root', (e) => !e.classList.contains('hidden')), 'Pools button on the desktop dashboard opens the card');
  await ready(desk);
  const app = await open(B + '/app/index.html?testchain=' + B, 'phone page');
  await ready(app);
  ok(true, 'the card loads on /app/index.html');
} catch (e) {
  ok(false, e.message);
} finally {
  if (miner) miner.kill();
  ok(errors.length === 0, 'no JS errors ' + errors.slice(0, 5).join(' | '));
  await browser.close();
  console.log(failed ? failed + ' checks failed' : 'all checks passed');
  process.exit(failed ? 1 : 0);
}
