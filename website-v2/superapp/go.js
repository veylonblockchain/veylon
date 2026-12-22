// The old SuperApp is now the wallet. Developer Mode opens the test wallet, otherwise the real one.
(function () {
  var dev = false; try { dev = sessionStorage.getItem('vey.dev') === '1'; } catch (_) {}
  var to = dev ? '../dev/wallet.html' : '../wallet/';
  location.replace(to + location.hash);
})();
