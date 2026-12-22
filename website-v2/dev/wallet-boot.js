'use strict';
devShell('wallet.html');
// Going to the real wallet is one tap plus a clear confirmation, and only offered here.
document.querySelectorAll('[data-mainnet]').forEach(b => b.onclick = () => {
  const d = document.createElement('dialog'); d.className = 'devgate';
  d.innerHTML = `<h3>Leave the test network?</h3><p>You are opening the <b>mainnet</b> wallet. Coins there can have real value. The two wallets have separate keys and separate addresses.</p>
    <div class="row"><button type="button" class="btn" data-a="stay">Stay on testnet</button><button type="button" class="btn sec" data-a="go">Open mainnet wallet</button></div>`;
  d.querySelector('[data-a=stay]').onclick = () => d.close();
  d.querySelector('[data-a=go]').onclick = () => devExit('wallet/');
  d.onclose = () => d.remove();
  document.body.append(d); d.showModal();
});
