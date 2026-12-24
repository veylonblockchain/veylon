// Opens a file that someone shared from VeilOS. The link is: share.html?n=<network>&b=<blob id>#k=<key in hex>.
// The key stays in the part after '#', which a browser never sends to a server: the node only ever holds encrypted bytes.
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const fail = t => { $('m').textContent = t; $('m').className = 'err'; };
  const fromHex = h => { const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); return o; };
  const b64 = s => { const bin = atob(s), u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
  (async () => {
    try {
      const q = new URLSearchParams(location.search), h = new URLSearchParams(location.hash.slice(1));
      const id = q.get('b') || '', net = q.get('n') === 'testnet' ? 'testnet' : 'mainnet', key = h.get('k') || '';
      if (!/^[0-9a-f]{16,64}$/i.test(id) || !/^[0-9a-f]{64}$/i.test(key)) return fail('This link is incomplete. Ask the sender for the whole link.');
      if (!window.VeylonMesh) return fail('The network helper could not be loaded.');
      const bundle = await window.VeylonMesh.fetchWithFailover('/api/veilos/blob/' + encodeURIComponent(id), {net: net, timeoutMs: 40000, init: {}});
      if (!bundle || !bundle.ciphertext_b64 || !bundle.iv_hex) return fail('The file was not found. The sender may have stopped sharing it.');
      const k = await crypto.subtle.importKey('raw', fromHex(key), {name: 'AES-GCM'}, false, ['decrypt']);
      let plain;
      try { plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: fromHex(bundle.iv_hex)}, k, b64(bundle.ciphertext_b64)); }
      catch (_) { return fail('The key in this link does not open this file. Ask the sender for the whole link.'); }
      const name = String(bundle.filename || 'file').replace(/^\.veilos-share-/, '');
      const mime = bundle.mime_type || 'application/octet-stream';
      const url = URL.createObjectURL(new Blob([plain], {type: mime}));
      $('t').textContent = name; document.title = name + ' · Veylon VeilOS';
      $('m').textContent = (plain.byteLength / 1048576).toFixed(2) + ' MB · decrypted on this device';
      const box = $('v'); box.hidden = false;
      let el = null;
      if (mime.startsWith('image/')) { el = document.createElement('img'); el.src = url; el.alt = name; }
      else if (mime.startsWith('video/')) { el = document.createElement('video'); el.src = url; el.controls = true; el.playsInline = true; }
      else if (mime.startsWith('audio/')) { el = document.createElement('audio'); el.src = url; el.controls = true; }
      if (el) box.appendChild(el);
      const a = document.createElement('a'); a.className = 'btn'; a.href = url; a.download = name; a.textContent = 'Download';
      box.appendChild(a);
    } catch (e) { fail('Could not open the file: ' + (e && e.message || e)); }
  })();
})();
