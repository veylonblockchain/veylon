// Copy buttons for command boxes (<div class="cmdbox"><pre>...</pre><button class="cmdcopy">). Copies exactly the text shown.
(function () {
  'use strict';
  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (ok, no) {
      var t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', ''); t.style.cssText = 'position:fixed;top:-1000px;opacity:0';
      document.body.appendChild(t); t.select();
      try { document.execCommand('copy') ? ok() : no(new Error('copy refused')); } catch (e) { no(e); } finally { t.remove(); }
    });
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('.cmdcopy'); if (!b) return;
    var box = b.closest('.cmdbox'), pre = box && box.querySelector('pre'); if (!pre) return;
    var old = b.dataset.label || (b.dataset.label = b.textContent);
    copy(pre.textContent.replace(/\s+$/, '')).then(function () { b.textContent = 'Copied'; }, function () { b.textContent = 'Select and copy'; });
    clearTimeout(b._t); b._t = setTimeout(function () { b.textContent = old; }, 2000);
  });
})();
