
import { chromium } from '/usr/local/lib/pnpm/5/.pnpm/playwright-core@1.59.1/node_modules/playwright-core/index.mjs';
const base = process.argv[2];
const pages = ['index.html','wallet/','pool.html','download.html','explorer.html','app.html','docs.html','forge.html','technology.html','roadmap.html','dex.html','rwa.html'];
const browser = await chromium.launch({executablePath: '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox','--disable-gpu']});
const ctx = await browser.newContext();
await ctx.addInitScript(() => { document.addEventListener('securitypolicyviolation', e => { (window.__csp = window.__csp || []).push(e.violatedDirective + ' ' + e.blockedURI); }); });
let total = 0, jsTotal = 0;
for (const p of pages) {
  const pg = await ctx.newPage(); const v = []; const jserr = [];
  pg.on('console', m => { const t = m.text(); if (/Content Security Policy|Refused to/i.test(t)) v.push(t.slice(0,200)); });
  pg.on('pageerror', e => jserr.push(String(e).slice(0,160)));
  await pg.goto(base + p, {waitUntil: 'networkidle', timeout: 45000}).catch(e => jserr.push('nav ' + e.message.slice(0,100)));
  await pg.waitForTimeout(2500);
  const ev = await pg.evaluate(() => ({csp: window.__csp || [], meta: !!document.querySelector('meta[http-equiv="Content-Security-Policy"]'), ref: (document.querySelector('meta[name=referrer]')||{}).content, dom: typeof window.__veyDomain}));
  const n = v.length + ev.csp.length; total += n; jsTotal += jserr.length;
  console.log((n || jserr.length ? 'FAIL ' : 'PASS ') + p + ' csp_violations=' + n + ' meta=' + ev.meta + ' referrer=' + ev.ref + ' jsErrors=' + jserr.length + (p==='wallet/' ? ' walletModuleLoaded=' + (ev.dom === 'object') : '') + (n ? ' ' + JSON.stringify(v.concat(ev.csp)).slice(0,300) : '') + (jserr.length ? ' ' + JSON.stringify(jserr).slice(0,200) : ''));
  await pg.close();
}
await browser.close();
console.log('TOTAL_CSP_VIOLATIONS=' + total + ' TOTAL_JS_ERRORS=' + jsTotal);
