// "Scan QR code" for the Send screen: opens the camera (or reads a photo) and puts the scanned name into the Recipient box.
// Everything runs inside this page: no picture and no result is sent anywhere. The decoder (jsqr.js, Apache-2.0) is only
// loaded when the button is pressed. Browsers that can read QR codes themselves (BarcodeDetector) use that instead.
(function () {
  'use strict';
  const BASE = document.currentScript ? document.currentScript.src.replace(/[^/]*$/, '') : '';
  const to = document.getElementById('s-to');
  if (!to || document.getElementById('s-scan')) return;
  const row = document.createElement('p');
  row.className = 'small mut'; row.style.margin = '4px 0';
  row.innerHTML = '<button type="button" class="btn sec" id="s-scan">Scan QR code</button> ' +
    '<label class="h-file">or read a QR from a photo<input type="file" id="s-scan-file" accept="image/*"></label>' +
    '<span id="s-scan-msg" role="status" style="display:block;margin-top:4px"></span>';
  to.insertAdjacentElement('afterend', row);
  const msg = t => { document.getElementById('s-scan-msg').textContent = t || ''; };
  let stream = null, overlay = null, timer = 0, busy = false;

  function loadDecoder() {
    if (window.jsQR) return Promise.resolve(window.jsQR);
    return new Promise((res, rej) => {
      const s = document.createElement('script'); s.src = BASE + 'jsqr.js';
      s.onload = () => window.jsQR ? res(window.jsQR) : rej(new Error('decoder missing'));
      s.onerror = () => rej(new Error('could not load the QR reader'));
      document.head.appendChild(s);
    });
  }
  let detector = null;
  async function makeDetector() {
    if (detector !== null) return detector;
    detector = false;
    try {
      if ('BarcodeDetector' in window) {
        const f = await window.BarcodeDetector.getSupportedFormats();
        if (f.includes('qr_code')) detector = new window.BarcodeDetector({formats: ['qr_code']});
      }
    } catch (_) { detector = false; }
    return detector;
  }
  // One picture (video frame, canvas or image) to text, or '' when no QR code is seen.
  async function decode(source, w, h, canvas) {
    const d = await makeDetector();
    if (d) { try { const r = await d.detect(source); if (r.length && r[0].rawValue) return r[0].rawValue; } catch (_) {} }
    const jq = await loadDecoder();
    const c = canvas || document.createElement('canvas');
    const k = Math.min(1, 900 / Math.max(w, h));
    c.width = Math.max(1, Math.round(w * k)); c.height = Math.max(1, Math.round(h * k));
    const x = c.getContext('2d', {willReadFrequently: true});
    x.drawImage(source, 0, 0, c.width, c.height);
    const img = x.getImageData(0, 0, c.width, c.height);
    const r = jq(img.data, c.width, c.height, {inversionAttempts: 'attemptBoth'});
    return r && r.data ? r.data : '';
  }
  // A QR may hold a bare name/address, or "veylon:<name>?amount=1.5".
  function use(text) {
    let t = String(text || '').trim(), amount = '';
    // a payment request link: only its fields are read (session.js), the page does not go to that address
    const h = t.indexOf('#pay=');
    if (h >= 0 && /^https?:\/\//i.test(t)) { location.hash = t.slice(h + 1); msg('Scanned. Check who and how much, then press Send.'); return true; }
    t = t.replace(/^(veylon|vey):\/{0,2}/i, '');
    const q = t.indexOf('?');
    if (q >= 0) { const p = new URLSearchParams(t.slice(q + 1)); amount = (p.get('amount') || '').trim(); t = t.slice(0, q); }
    if (!t || t.length > 20000) { msg('That QR code does not hold a Veylon address or name.'); return false; }
    to.value = t; to.dispatchEvent(new Event('input', {bubbles: true})); to.dispatchEvent(new Event('change', {bubbles: true}));
    const a = document.getElementById('s-amt');
    if (amount && /^\d+(\.\d{1,9})?$/.test(amount) && a && !a.value) { a.value = amount; a.dispatchEvent(new Event('input', {bubbles: true})); }
    msg('Scanned. Check the safety code below before you send.');
    return true;
  }
  function stop() {
    clearInterval(timer); timer = 0; busy = false;
    if (stream) { stream.getTracks().forEach(t => t.stop()); stream = null; }
    if (overlay) { overlay.remove(); overlay = null; }
    document.removeEventListener('keydown', onKey);
  }
  function onKey(e) { if (e.key === 'Escape') stop(); }

  // take(text) returns true when the camera can close, or a line to show under the picture.
  const takeName = t => use(t) || 'That QR code is not a Veylon address. Try another.';
  async function open(take = takeName, first = 'Point the camera at the QR code.', say = msg) {
    say('');
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      return say('This browser cannot open the camera here. Use "read a QR from a photo", or open the wallet in Safari or Chrome.');
    }
    overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;background:#000;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;padding:12px';
    overlay.innerHTML = '<video playsinline muted autoplay style="max-width:100%;max-height:70vh;border-radius:12px;background:#111"></video>' +
      '<div style="color:#fff;font:15px system-ui,sans-serif;text-align:center" id="s-scan-hint"></div>' +
      '<button type="button" class="btn sec" id="s-scan-close">Close</button>';
    document.body.appendChild(overlay);
    document.getElementById('s-scan-close').onclick = stop;
    document.addEventListener('keydown', onKey);
    const video = overlay.querySelector('video'), hint = document.getElementById('s-scan-hint');
    hint.textContent = first;
    try {
      stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: {ideal: 'environment'}}, audio: false});
    } catch (e) {
      stop();
      const n = e && e.name;
      return say(n === 'NotAllowedError' || n === 'SecurityError'
        ? 'The camera is blocked. Allow the camera for this page in the browser settings, then try again. Or use "read a QR from a photo".'
        : n === 'NotFoundError' ? 'No camera found. Use "read a QR from a photo".' : 'The camera could not be opened: ' + (e && e.message || e));
    }
    if (!overlay) { stream.getTracks().forEach(t => t.stop()); stream = null; return; }
    video.srcObject = stream;
    try { await video.play(); } catch (_) {}
    const canvas = document.createElement('canvas');
    timer = setInterval(async () => {
      if (busy || !video.videoWidth) return;
      busy = true;
      try {
        const t = await decode(video, video.videoWidth, video.videoHeight, canvas);
        if (t && overlay) { const r = take(t); if (r === true) stop(); else if (r) hint.textContent = r; }
      } catch (e) { hint.textContent = String(e && e.message || e); }
      busy = false;
    }, 150);
  }

  async function fromFile(file) {
    msg('');
    if (!file) return;
    let url = '';
    try {
      url = URL.createObjectURL(file);
      const img = new Image(); img.src = url; await img.decode();
      const t = await decode(img, img.naturalWidth, img.naturalHeight);
      if (!t) return msg('No QR code found in that photo. Try a sharper one, with the whole code in view.');
      use(t);
    } catch (e) { msg('The photo could not be read: ' + (e && e.message || e)); }
    finally { if (url) URL.revokeObjectURL(url); }
  }
  document.getElementById('s-scan').onclick = () => open();
  document.getElementById('s-scan-file').onchange = e => { fromFile(e.target.files[0]); e.target.value = ''; };
  window.addEventListener('pagehide', stop);
  window.VeyScan = {camera: open};
})();
