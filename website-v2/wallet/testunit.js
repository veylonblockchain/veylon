// Test wallet only (dev/wallet.html): every amount here is a test coin, so the unit reads "tVEY", never "VEY".
// One place relabels all text the wallet, DEX, Launchpad, L2 and offline-purse modules write, now and later.
if (document.body && document.body.dataset.dev === '1') {
  const RE = /(^|[^A-Za-z0-9_])VEY(?![A-Za-z0-9_])/g;
  const SKIP = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'INPUT', 'CODE', 'PRE']);
  const fix = n => {
    if (n.nodeType === 3) {
      const p = n.parentNode;
      if (p && SKIP.has(p.nodeName) && p.nodeName !== 'CODE') return;
      if (RE.test(n.nodeValue)) { RE.lastIndex = 0; n.nodeValue = n.nodeValue.replace(RE, '$1tVEY'); }
      RE.lastIndex = 0;
    } else if (n.nodeType === 1 && !['SCRIPT', 'STYLE'].includes(n.nodeName)) {
      for (const a of ['placeholder', 'title', 'aria-label']) {
        const v = n.getAttribute && n.getAttribute(a);
        if (v && /(^|[^A-Za-z0-9_])VEY(?![A-Za-z0-9_])/.test(v)) n.setAttribute(a, v.replace(RE, '$1tVEY'));
        RE.lastIndex = 0;
      }
      for (const c of n.childNodes) fix(c);
    }
  };
  const run = () => { fix(document.body); document.title = document.title.replace(RE, '$1tVEY'); };
  new MutationObserver(ms => {
    for (const m of ms) {
      if (m.type === 'characterData') fix(m.target);
      else if (m.type === 'attributes') fix(m.target);
      else m.addedNodes.forEach(fix);
    }
  }).observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['placeholder', 'title', 'aria-label']});
  run();
}
