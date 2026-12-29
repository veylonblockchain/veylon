// The website's other pages are not inside the extension: hide the site menu and open such links on the public site.
document.documentElement.classList.add('vey-ext');
(() => {
  const SITE = 'https://aegisai-sol.github.io/veylon-site/';
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href]');
    if (!a) return;
    const u = new URL(a.getAttribute('href'), location.href);
    if (u.origin !== location.origin || u.pathname === location.pathname) return;
    if (/^\/wallet\/(index\.html|mine\.html)?$/.test(u.pathname)) {
      if (u.pathname.endsWith('/')) { e.preventDefault(); location.href = 'index.html' + u.hash; }
      return;
    }
    e.preventDefault();
    open(SITE + u.pathname.slice(1) + u.hash, '_blank', 'noopener');
  }, true);
})();
