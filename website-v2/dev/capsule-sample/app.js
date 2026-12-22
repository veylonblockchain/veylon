'use strict';
let total = 0;
document.querySelectorAll('button[data-price]').forEach(b => b.onclick = () => {
  total += Number(b.dataset.price);
  document.getElementById('total').textContent = total;
});
document.getElementById('alive').textContent = 'Running inside a sandbox: this page has no network access and no access to your keys.';
