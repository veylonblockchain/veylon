'use strict';
devShell('faucet.html');
const $ = id => document.getElementById(id);
try {
  const w = JSON.parse(localStorage.getItem('vey.wallet.devtest'));
  if (w && /^veyt1/.test(w.addr)) { $('f-addr').value = w.addr; $('f-hint').textContent = 'Filled in with the address of your test wallet in this browser.'; }
} catch (_) {}
async function info() {
  try {
    const f = await veyApi('/api/faucet');
    if (f.max_amount) { $('f-amt').max = Math.floor(f.max_amount / 1e9); }
    $('f-info').textContent = `Pays ${veyFmt(f.amount)} by default, up to ${veyFmt(f.max_amount || f.amount)} on request. Ready to pay out now: ${veyFmt(f.spendable)}. ${f.note || ''}`;
  } catch (e) { $('f-info').textContent = e.message; }
}
async function watch(hash) {
  for (let i = 0; i < 60; i++) {
    await new Promise(ok => setTimeout(ok, 5000));
    try {
      const t = await veyApi('/api/tx/' + hash);
      if (t && t.height !== undefined && t.height !== null) {
        $('f-msg').innerHTML = `Confirmed in block ${Number(t.height)}. <a href="explorer.html?q=${veyEsc(hash)}">See the transaction</a>. Your test wallet shows it after one more block.`;
        return info();
      }
    } catch (_) {}
  }
  $('f-msg').textContent = 'Sent, but no block yet. Look up the transaction in the Explorer in a few minutes: ' + hash;
}
$('f-go').onclick = async () => {
  const address = $('f-addr').value.replace(/\s+/g, '');
  if (!address.startsWith('veyt1')) return void ($('f-msg').textContent = address.startsWith('vey1') ? 'That is a mainnet address. The faucet only pays test addresses (veyt1...).' : 'Paste a test address that starts with veyt1.');
  $('f-go').disabled = true;
  $('f-msg').textContent = 'Asking the faucet. It builds a post-quantum transaction, this can take a minute...';
  try {
    const want = Math.floor(Number($('f-amt').value)); if (!(want >= 1)) throw new Error('Choose a whole number of tVEY, 1 or more.');
    const r = await veyPost('/api/faucet', {address, amount: want});
    $('f-msg').innerHTML = `Sent ${veyEsc(veyFmt(r.amount))} (test). Transaction <span class="hash">${veyEsc(r.tx_hash)}</span>. Waiting for a block...`;
    await watch(r.tx_hash);
  } catch (e) { $('f-msg').textContent = e.message; }
  finally { $('f-go').disabled = false; }
};
info();
