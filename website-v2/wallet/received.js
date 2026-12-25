// Coins received: a short animated card (about 4.5 seconds) with a spinning coin and a burst of sparks.
// Everything is built with DOM calls and textContent (no HTML strings), and styled in dex-mm.css.
let timer = 0, raf = 0;
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

export function receivedCard(amountText, hidden) {
  const old = document.getElementById('rcv'); if (old) old.remove();
  clearTimeout(timer); cancelAnimationFrame(raf);
  const card = document.createElement('div'); card.id = 'rcv'; card.className = 'rcv'; card.setAttribute('role', 'status'); card.setAttribute('aria-live', 'polite');
  const burst = document.createElement('div'); burst.className = 'rcv-burst'; burst.setAttribute('aria-hidden', 'true');
  for (let i = 0; i < 16; i++) {
    const s = document.createElement('i'); const a = (360 / 16) * i + (i % 2 ? 8 : -8);
    s.style.setProperty('--a', a + 'deg'); s.style.setProperty('--d', (62 + (i % 3) * 16) + 'px'); s.style.animationDelay = (i % 4) * 40 + 'ms';
    burst.appendChild(s);
  }
  const coin = document.createElement('div'); coin.className = 'rcv-coin'; coin.setAttribute('aria-hidden', 'true'); coin.textContent = 'V';
  const txt = document.createElement('div'); txt.className = 'rcv-txt';
  const t = document.createElement('b'); t.textContent = 'Coins received';
  const amt = document.createElement('span'); amt.className = 'rcv-amt';
  amt.textContent = hidden ? 'Open your wallet to see how much' : '+' + amountText + ' VEY';
  txt.append(t, amt);
  card.append(burst, coin, txt);
  document.body.appendChild(card);
  try { if (!hidden && navigator.vibrate) navigator.vibrate([50, 40, 50]); } catch (_) {}
  const close = () => { clearTimeout(timer); card.classList.add('rcv-out'); setTimeout(() => card.remove(), 450); };
  card.addEventListener('click', close);
  timer = setTimeout(close, reduced() ? 5000 : 4500);
}
