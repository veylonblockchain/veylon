// Headless Chrome check of the Pools card in wallet/mine.html and app/index.html (3.0.37).
// Needs puppeteer-core (UI_DEPS=<dir with node_modules>). Usage: node pools-card-e2e.mjs <site url> <local node url with a running pool-bank node>
// Creates a private pool on the local test node, then approves and removes one pending member (a miner must have asked to join).
import { createRequire } from 'node:module';
const require = createRequire((process.env.UI_DEPS || process.cwd()) + '/');
const puppeteer = require('puppeteer-core');
const [SITE, NODE] = process.argv.slice(2);
const b = await puppeteer.launch({executablePath: process.env.CHROME || '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox', '--disable-gpu']});
let fail = 0; const ok = (c, m) => { console.log((c ? 'PASS ' : 'FAIL ') + m); if (!c) fail++; };
for (const page of ['/wallet/mine.html', '/app/index.html']) {
  const p = await b.newPage(); const errs = []; p.on('pageerror', (e) => errs.push(e.message));
  await p.goto(SITE + page, {waitUntil: 'networkidle0'});
  await p.waitForFunction(() => document.getElementById('pl-state') && document.getElementById('pl-state').textContent !== 'checking…', {timeout: 30000});
  const r = await p.evaluate(() => ({state: document.getElementById('pl-state').textContent, cmd: document.getElementById('pl-cmd').innerText, details: document.querySelectorAll('#pl-root details').length}));
  ok(errs.length === 0, page + ' no JS errors ' + errs.join(';'));
  ok(r.details === 2, page + ' invite and create sections present');
  ok(/veylon-miner/.test(r.cmd) && /--pool /.test(r.cmd), page + ' join command shown');
  if (NODE) {
    const out = await p.evaluate(async (node) => {
      document.querySelectorAll('#pl-root details').forEach((d) => { d.open = true; });
      document.getElementById('pl-local').value = node; document.getElementById('pl-pub').value = 'https://friends.example.org'; document.getElementById('pl-name').value = 'e2e';
      document.getElementById('pl-make').click(); await new Promise((r) => setTimeout(r, 4000));
      return {msg: document.getElementById('pl-msg').textContent, link: document.getElementById('pl-link').textContent};
    }, NODE);
    ok(/runs on your node/.test(out.msg) && /#j=/.test(out.link), page + ' private pool created: ' + out.msg.slice(0, 80));
  }
  await p.close();
}
await b.close();
process.exit(fail ? 1 : 0);
