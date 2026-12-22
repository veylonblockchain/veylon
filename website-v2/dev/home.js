'use strict';
devShell('');
(async function load() {
  const $ = id => document.getElementById(id);
  try {
    const s = await veyApi('/api/status');
    $('k-chain').textContent = s.chain_id;
    $('k-height').textContent = Number(s.height).toLocaleString('en-US');
    const tip = await veyApi('/api/blocks/latest?limit=1');
    const b = tip[0];
    $('k-last').textContent = b ? devAgo(b.timestamp_ms) : 'none yet';
    const f = s.faucet ? await veyApi('/api/faucet') : null;
    $('k-faucet').textContent = f ? veyFmt(f.spendable) : 'off';
  } catch (e) { $('k-msg').textContent = 'The test node is not answering: ' + e.message; }
  setTimeout(load, 15000);
})();
