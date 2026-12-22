// Veylon Explorer 3D scene (QL-39). Pure <canvas> 2D with a software 3D perspective projection:
// no WebGL, no external libraries, CSP-safe. Everything drawn is derived from live node data passed to update().
'use strict';
(function () {
  const TAU = Math.PI * 2, SLOTS = 32, DIST = 5.5;
  const COL = {core: [124, 58, 237], cyan: [34, 211, 238], violet: [167, 139, 250], teal: [45, 212, 191], blue: [147, 197, 253], pink: [244, 114, 182], amber: [251, 191, 36], green: [52, 211, 153], red: [248, 113, 113], grey: [148, 163, 184], white: [240, 235, 255]};
  const rgba = (c, a) => 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + Math.max(0, Math.min(1, a)).toFixed(3) + ')';
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const lerp = (a, b, t) => a + (b - a) * t;
  const easeOutBack = t => { const c = 1.7; t = clamp(t, 0, 1); return 1 + (c + 1) * Math.pow(t - 1, 3) + c * Math.pow(t - 1, 2); };
  const sprites = {};
  function sprite(c) {
    const k = c.join(',');
    if (!sprites[k]) { const s = document.createElement('canvas'); s.width = s.height = 64; const g = s.getContext('2d'); const gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
      gr.addColorStop(0, rgba(c, 1)); gr.addColorStop(.22, rgba(c, .5)); gr.addColorStop(.55, rgba(c, .12)); gr.addColorStop(1, rgba(c, 0)); g.fillStyle = gr; g.fillRect(0, 0, 64, 64); sprites[k] = s; }
    return sprites[k];
  }
  function hash32(str) { let h = 2166136261; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
  function rnd(seed) { let s = Math.imul((seed >>> 0) + 0x9e3779b9, 2654435761) >>> 0 || 1; for (let i = 0; i < 6; i++) { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; } return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; }; }
  // icosahedron (core) and octahedron (inner)
  const PHI = (1 + Math.sqrt(5)) / 2;
  const ICO = []; for (const a of [-1, 1]) for (const b of [-PHI, PHI]) { ICO.push([0, a, b], [a, b, 0], [b, 0, a]); }
  const ICO_E = []; for (let i = 0; i < 12; i++) for (let j = i + 1; j < 12; j++) { const d = Math.hypot(ICO[i][0] - ICO[j][0], ICO[i][1] - ICO[j][1], ICO[i][2] - ICO[j][2]); if (Math.abs(d - 2) < .01) ICO_E.push([i, j]); }
  const OCT = [[1, 0, 0], [-1, 0, 0], [0, 1, 0], [0, -1, 0], [0, 0, 1], [0, 0, -1]];
  const OCT_E = [[0, 2], [0, 3], [0, 4], [0, 5], [1, 2], [1, 3], [1, 4], [1, 5], [2, 4], [2, 5], [3, 4], [3, 5]];
  const CUBE = []; for (const x of [-1, 1]) for (const y of [-1, 1]) for (const z of [-1, 1]) CUBE.push([x, y, z]);
  const CUBE_E = []; for (let i = 0; i < 8; i++) for (let j = i + 1; j < 8; j++) { let d = 0; for (let k = 0; k < 3; k++) d += CUBE[i][k] !== CUBE[j][k] ? 1 : 0; if (d === 1) CUBE_E.push([i, j]); }
  const CUBE_F = [[0, 1, 3, 2], [4, 5, 7, 6], [0, 1, 5, 4], [2, 3, 7, 6], [0, 2, 6, 4], [1, 3, 7, 5]];

  function blockColors(kinds) {
    const k = kinds || [];
    const has = f => k.some(f);
    if (has(x => x === 'shielded' || x === 'unshield')) return {main: COL.violet, edge: COL.cyan, label: 'shielded'};
    if (has(x => x === 'transfer' || x === 'token_transfer')) return {main: COL.blue, edge: COL.blue, label: 'transparent'};
    if (k.length && k.every(x => x === 'coinbase')) return {main: COL.teal, edge: COL.teal, label: 'coinbase only'};
    if (!k.length) return {main: COL.teal, edge: COL.teal, label: 'coinbase only'};
    return {main: COL.pink, edge: COL.pink, label: 'contract / other'};
  }

  function create(canvas, wrap, tipEl, opts) {
    opts = opts || {};
    const x = canvas.getContext('2d');
    const RM = !!opts.reducedMotion;
    let W = 300, H = 300, dpr = 1, small = false;
    let yawAuto = 0.6, yawUser = 0, pitch = 0.72, pitchT = 0.72, velYaw = 0, dragging = false, moved = 0, lastX = 0, lastY = 0;
    let t = 0, last = performance.now(), dirty = true, frames = 0, running = true;
    let cy_, sy_, cp_, sp_, F;
    const S = {blocks: new Map(), peers: new Map(), seeds: [], height: 0, hashrate: 0, mempool: 0, l2: 0, tokens: 0, first: true, waits: true, shocks: [], act: 0, actT: 0, pAct: 0, mem: 0, tipH: 0};
    let hits = [], hover = null, pinned = null, pinUntil = 0;
    const stars = Array.from({length: 130}, (_, i) => { const r = rnd(1000 + i); const th = r() * TAU, ph = Math.acos(2 * r() - 1), rad = 3.4 + r() * 3.2; return [rad * Math.sin(ph) * Math.cos(th), rad * Math.cos(ph), rad * Math.sin(ph) * Math.sin(th), .15 + r() * .35]; });
    const ringParts = Array.from({length: 90}, (_, i) => { const r = rnd(77 + i); return {ph: r() * TAU, dr: (r() - .5) * .16, dy: (r() - .5) * .14, sp: .6 + r() * .8, c: r() < .6 ? COL.cyan : COL.violet, sz: .6 + r() * .7}; });

    function setCam() { cy_ = Math.cos(yawAuto + yawUser); sy_ = Math.sin(yawAuto + yawUser); cp_ = Math.cos(pitch); sp_ = Math.sin(pitch); F = DIST * Math.min(W, H) / 4.9; }
    function P(px, py, pz) { const X = px * cy_ + pz * sy_; let Z = -px * sy_ + pz * cy_; const Y = py * cp_ - Z * sp_; Z = py * sp_ + Z * cp_; const d = DIST - Z; const s = F / d; return {x: W / 2 + X * s, y: H / 2 - Y * s, s, d}; }
    function rotY(v, a) { const c = Math.cos(a), s = Math.sin(a); return [v[0] * c + v[2] * s, v[1], -v[0] * s + v[2] * c]; }
    function rotX(v, a) { const c = Math.cos(a), s = Math.sin(a); return [v[0], v[1] * c - v[2] * s, v[1] * s + v[2] * c]; }
    const fade = d => clamp(1.25 - (d - (DIST - 2.4)) / 5.2, .22, 1);

    function resize() {
      W = Math.max(120, wrap.clientWidth); H = Math.max(120, wrap.clientHeight);
      dpr = Math.min(2, window.devicePixelRatio || 1); small = W < 460;
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr); x.setTransform(dpr, 0, 0, dpr, 0, 0); dirty = true;
    }
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resize) : null; if (ro) ro.observe(wrap); else addEventListener('resize', resize); resize();

    // ---------- data ----------
    function update(d) {
      const now = performance.now();
      const newHeight = d.height > S.tipH;
      if (!S.first && newHeight) S.shocks.push({t0: now, big: true});
      S.tipH = Math.max(S.tipH, d.height); S.height = d.height; S.hashrate = d.hashrate || 0; S.mempool = d.mempool || 0; S.l2 = d.l2 || 0; S.tokens = d.tokens || 0; S.waits = !!d.wait;
      S.actT = clamp(Math.log10(1 + S.hashrate) / 6, 0, 1);
      const seen = new Set();
      (d.blocks || []).forEach((b, idx) => {
        seen.add(b.hash); let n = S.blocks.get(b.hash);
        if (!n) { n = {h: b.height, hash: b.hash, ts: b.timestamp_ms, n: b.tx_count || 0, kinds: b.tx_kinds || [], size: b.size_bytes, born: S.first ? now - 2500 - idx * 40 : now, intro: S.first ? now + idx * 35 : now, fresh: !S.first}; S.blocks.set(b.hash, n); }
        n.kinds = b.tx_kinds || n.kinds; n.n = b.tx_count != null ? b.tx_count : n.n; n.col = blockColors(n.kinds);
      });
      for (const [k, n] of S.blocks) if (!seen.has(k)) S.blocks.delete(k);
      // peers
      const ids = new Set();
      (d.peers || []).slice(0, 24).forEach(p => { ids.add(p.id); let n = S.peers.get(p.id);
        if (!n) { const r = rnd(hash32(p.id)); n = {id: p.id, r: 1.65 + r() * .55, inc: (r() - .5) * 1.7, ph: r() * TAU, sp: (.10 + r() * .16) * (r() < .5 ? 1 : -1), az: r() * TAU, born: now}; S.peers.set(p.id, n); }
        n.name = p.name || p.id; n.up = p.up !== false; n.inbound = !!p.inbound; n.age = p.age; n.height = p.height; });
      for (const k of [...S.peers.keys()]) if (!ids.has(k)) S.peers.delete(k);
      S.peerTotal = d.peerTotal || S.peers.size;
      S.seeds = (d.seeds || []).slice(0, 4).map((s, i) => ({name: s.name, up: !!s.up, height: s.height, active: !!s.active, i, n: (d.seeds || []).length}));
      S.first = false; dirty = true;
    }

    // ---------- scene ----------
    function frame(now) {
      if (!running) return; requestAnimationFrame(frame);
      if (RM && !dirty) return;
      let dt = Math.min(.05, (now - last) / 1000); last = now; if (RM) dt = 0;
      if (document.hidden) return;
      t += dt;
      S.act = lerp(S.act, S.actT, 1 - Math.exp(-dt * 1.5)); S.mem = lerp(S.mem, Math.min(30, S.mempool), 1 - Math.exp(-dt * 2));
      const spin = .05 + .24 * S.act + Math.min(.08, S.mem * .004);
      if (!dragging) { yawAuto += spin * dt * 0.6; yawUser += velYaw * dt; velYaw *= Math.exp(-dt * 2.2); pitch = lerp(pitch, pitchT, 1 - Math.exp(-dt * 4)); }
      setCam();
      const items = []; const add = (d, f) => items.push({d, f}); hits = [];
      const ringSpin = t * (.05 + .22 * S.act);
      const R = 1.2, tilt = .3, tNow = performance.now();
      const ringPos = (ang, wave) => { let v = [Math.cos(ang) * R, wave, Math.sin(ang) * R]; v = rotX(v, tilt); return rotY(v, ringSpin); };
      const speedMul = .35 + 1.6 * S.act + S.mem * .03;

      // stars (dust)
      for (const s of stars) { const p = P(s[0], s[1], s[2]); add(p.d + 4, () => { x.globalAlpha = s[3] * fade(p.d); x.drawImage(sprite(COL.white), p.x - 4, p.y - 4, 8, 8); }); }
      // core
      const cb = (S.waits ? .5 + .5 * Math.sin(t * 1.1) : .5 + .5 * Math.sin(t * 1.9)); const coreR = .26 * (1 + .07 * cb) * (S.waits ? 1.06 : 1);
      const c0 = P(0, 0, 0);
      add(c0.d, () => {
        const g = coreR * c0.s;
        x.globalAlpha = .55 + .25 * cb; x.drawImage(sprite(COL.core), c0.x - g * 4.2, c0.y - g * 4.2, g * 8.4, g * 8.4);
        x.globalAlpha = .6; x.drawImage(sprite(COL.cyan), c0.x - g * 2.2, c0.y - g * 2.2, g * 4.4, g * 4.4);
        x.globalAlpha = .9; x.drawImage(sprite(COL.white), c0.x - g * .9, c0.y - g * .9, g * 1.8, g * 1.8);
        const ang = t * .5;
        const pv = ICO.map(v => { let w = rotY(v, ang); w = rotX(w, .45 + Math.sin(t * .3) * .1); const k = coreR / 1.9; return P(w[0] * k, w[1] * k, w[2] * k); });
        x.lineWidth = 1.1; x.strokeStyle = rgba(COL.cyan, .6 + .2 * cb); x.globalAlpha = 1; x.beginPath(); for (const [i, j] of ICO_E) { x.moveTo(pv[i].x, pv[i].y); x.lineTo(pv[j].x, pv[j].y); } x.stroke();
        const ov = OCT.map(v => { let w = rotY(v, -ang * 1.7); w = rotX(w, .8); const k = coreR * .5; return P(w[0] * k, w[1] * k, w[2] * k); });
        x.strokeStyle = rgba(COL.violet, .85); x.beginPath(); for (const [i, j] of OCT_E) { x.moveTo(ov[i].x, ov[i].y); x.lineTo(ov[j].x, ov[j].y); } x.stroke();
        // billboard V (the Veylon veil mark)
        const r = g * .62; x.save(); x.translate(c0.x, c0.y + r * .05); x.lineCap = 'round'; x.lineWidth = Math.max(1.4, r * .13);
        const gr = x.createLinearGradient(-r, -r, r, r); gr.addColorStop(0, rgba(COL.violet, 1)); gr.addColorStop(1, rgba(COL.cyan, 1)); x.strokeStyle = gr; x.globalAlpha = .95;
        x.beginPath(); x.moveTo(-r * .78, -r * .62); x.bezierCurveTo(-r * .3, -r * .5, -r * .25, r * .2, 0, r * .72); x.moveTo(r * .78, -r * .62); x.bezierCurveTo(r * .3, -r * .5, r * .25, r * .2, 0, r * .72); x.stroke(); x.restore();
        hits.push({x: c0.x, y: c0.y, r: Math.max(14, g * 1.4), z: 0, info: S.height === 0 ? ['Veylon Genesis core', 'Genesis block is ready. Waiting for the first mined block (#1).'] : ['Veylon core', 'Chain tip: block #' + S.height.toLocaleString('en-US')]});
      });
      // ring guide (polyline)
      { const pts = []; for (let i = 0; i <= 72; i++) { const v = ringPos(i / 72 * TAU, 0); pts.push(P(v[0], v[1], v[2])); }
        add(c0.d + .01, () => { x.globalAlpha = 1; x.strokeStyle = rgba(COL.cyan, S.height ? .16 : .12); x.lineWidth = 1; x.beginPath(); pts.forEach((p, i) => i ? x.lineTo(p.x, p.y) : x.moveTo(p.x, p.y)); x.stroke(); }); }
      // ghost slot for the next block
      { const slot = (S.height + 1) % SLOTS, ang = slot * TAU / SLOTS; const v = ringPos(ang, Math.sin(ang * 2 + t * .4) * .06); const p = P(v[0], v[1], v[2]); const pul = .5 + .5 * Math.sin(t * 2.2);
        add(p.d, () => { x.globalAlpha = .35 + .4 * pul; { const gq = .16 * p.s; x.drawImage(sprite(S.waits ? COL.amber : COL.cyan), p.x - gq, p.y - gq, gq * 2, gq * 2); }
          x.globalAlpha = .7; x.strokeStyle = rgba(S.waits ? COL.amber : COL.cyan, .6 + .3 * pul); x.setLineDash([3, 3]); x.lineWidth = 1; const q = .07 * p.s; x.strokeRect(p.x - q, p.y - q, q * 2, q * 2); x.setLineDash([]);
          x.globalCompositeOperation = 'source-over'; x.fillStyle = rgba(COL.white, .75); x.font = '600 ' + (small ? 10 : 11) + 'px system-ui,sans-serif'; x.textAlign = 'center'; x.fillText('#' + (S.height + 1), p.x, p.y - q - 6); x.globalCompositeOperation = 'lighter';
          hits.push({x: p.x, y: p.y, r: q + 8, info: ['Next block slot #' + (S.height + 1).toLocaleString('en-US'), S.waits ? 'Waiting for the first miner to find block #1.' : 'Waiting for a miner to find this block.']}); }); }
      // block nodes
      const blocks = [...S.blocks.values()].sort((a, b) => b.h - a.h); const newest = blocks[0];
      let prev = null;
      blocks.slice().sort((a, b) => a.h - b.h).forEach(n => {
        const age = (tNow - n.intro) / 1000; if (age < 0) return; const sp = easeOutBack(age / 1.3); const alpha = clamp(age / .6, 0, 1);
        const ang = (n.h % SLOTS) * TAU / SLOTS; const fin = ringPos(ang, Math.sin(ang * 2 + t * .4) * .06); const e = clamp(age / 1.3, 0, 1); const ee = 1 - Math.pow(1 - e, 3);
        const pos = [fin[0] * ee, fin[1] * ee, fin[2] * ee]; const p = P(pos[0], pos[1], pos[2]);
        const size = (.06 + .013 * Math.min(8, n.n)) * Math.max(.01, sp); const rt = t * .7 + n.h;
        const verts = CUBE.map(v => { let w = rotY([v[0] * size, v[1] * size, v[2] * size], rt); w = rotX(w, .5); return P(pos[0] + w[0], pos[1] + w[1], pos[2] + w[2]); });
        const isNew = n === newest; const fl = isNew ? .5 + .5 * Math.sin(t * 3) : 0;
        if (prev && prev.p) { const a = prev.p, b = p; add((a.d + b.d) / 2 + .02, () => { x.globalAlpha = .38 * alpha * fade(p.d); x.strokeStyle = rgba(COL.cyan, 1); x.lineWidth = 1.2; x.beginPath(); x.moveTo(a.x, a.y); x.lineTo(b.x, b.y); x.stroke(); }); }
        prev = {p};
        add(p.d, () => {
          const gs = size * p.s * 3.8; x.globalAlpha = (.55 + .3 * fl) * alpha * fade(p.d); x.drawImage(sprite(n.col.main), p.x - gs, p.y - gs, gs * 2, gs * 2);
          x.globalAlpha = .17 * alpha; x.fillStyle = rgba(n.col.main, 1); for (const f of CUBE_F) { x.beginPath(); f.forEach((vi, i) => i ? x.lineTo(verts[vi].x, verts[vi].y) : x.moveTo(verts[vi].x, verts[vi].y)); x.closePath(); x.fill(); }
          x.globalAlpha = (.9) * alpha * fade(p.d); x.strokeStyle = rgba(n.col.edge, 1); x.lineWidth = isNew ? 1.8 : 1.1; x.beginPath(); for (const [i, j] of CUBE_E) { x.moveTo(verts[i].x, verts[i].y); x.lineTo(verts[j].x, verts[j].y); } x.stroke();
          if (isNew) { x.globalCompositeOperation = 'source-over'; x.globalAlpha = 1; x.fillStyle = rgba(COL.white, .95); x.font = '700 ' + (small ? 10 : 12) + 'px system-ui,sans-serif'; x.textAlign = 'center'; x.fillText('#' + n.h.toLocaleString('en-US'), clamp(p.x, 24, W - 24), Math.max(16, p.y - size * p.s * 2.2 - 8)); x.globalCompositeOperation = 'lighter'; }
          hits.push({x: p.x, y: p.y, r: Math.max(10, size * p.s * 2.4), blk: n, info: null});
        });
        // energy arc core -> newest blocks
        if (n === newest || age < 3) {
          const A = [0, 0, 0], B = pos, C = [B[0] * .5, B[1] * .5 + .55, B[2] * .5]; const segs = 22, pts = [];
          for (let i = 0; i <= segs; i++) { const u = i / segs, w0 = (1 - u) * (1 - u), w1 = 2 * (1 - u) * u, w2 = u * u; const q = P(A[0] * w0 + C[0] * w1 + B[0] * w2, A[1] * w0 + C[1] * w1 + B[1] * w2, A[2] * w0 + C[2] * w1 + B[2] * w2); pts.push(q); }
          const hot = age < 3 ? 1 - age / 3 : 0; const head = (t * (.5 + S.act)) % 1.4;
          add(p.d + .03, () => { x.lineWidth = 1.4; for (let i = 0; i < segs; i++) { const u = i / segs; const pulse = Math.max(0, 1 - Math.abs(u - head) * 5); x.globalAlpha = clamp((.14 + .7 * hot) * (.35 + pulse) * alpha, 0, 1); x.strokeStyle = rgba(i % 2 ? COL.cyan : COL.violet, 1); x.beginPath(); x.moveTo(pts[i].x, pts[i].y); x.lineTo(pts[i + 1].x, pts[i + 1].y); x.stroke(); } });
        }
      });
      // peers + seeds
      const pn = []; let pi = 0;
      for (const n of S.peers.values()) { n.ph += n.sp * dt * (.5 + 1.6 * S.act + .3); const v0 = [Math.cos(n.ph) * n.r, 0, Math.sin(n.ph) * n.r]; let v = rotX(v0, n.inc); v = rotY(v, n.az); v = rotY(v, t * .02 * 0); n.pos = v; n.p = P(v[0], v[1], v[2]); pn.push(n); pi++; }
      const sn = S.seeds.map(s => { const a = s.i / Math.max(1, s.n) * TAU + t * .09 * (.5 + S.act) + .9; let v = [Math.cos(a) * 2.05, Math.sin(a * 2 + 1) * .55, Math.sin(a) * 2.05]; s.pos = v; s.p = P(v[0], v[1], v[2]); return s; });
      // lattice (nearest neighbours)
      for (let i = 0; i < pn.length; i++) { const a = pn[i]; const ds = []; for (let j = 0; j < pn.length; j++) if (j !== i) ds.push([Math.hypot(a.pos[0] - pn[j].pos[0], a.pos[1] - pn[j].pos[1], a.pos[2] - pn[j].pos[2]), j]); ds.sort((u, v) => u[0] - v[0]);
        for (const [dd, j] of ds.slice(0, 2)) if (j > i || ds.findIndex(q => q[1] === j) >= 0) { if (dd > 2.2 || j < i) continue; const b = pn[j]; add((a.p.d + b.p.d) / 2 + .05, () => { x.globalAlpha = .1 * fade(a.p.d); x.strokeStyle = rgba(COL.violet, 1); x.lineWidth = 1; x.beginPath(); x.moveTo(a.p.x, a.p.y); x.lineTo(b.p.x, b.p.y); x.stroke(); }); } }
      const beam = (n, col, w, a0, seed) => { const ph = hash32(n.id || n.name || 'x') / 4294967296;
        add(n.p.d + .04, () => { x.globalAlpha = a0 * fade(n.p.d); x.strokeStyle = rgba(col, 1); x.lineWidth = w; x.beginPath(); x.moveTo(c0.x, c0.y); x.lineTo(n.p.x, n.p.y); x.stroke();
          const k = seed ? 2 : 1; for (let q = 0; q < k; q++) { const u = ((t * (.18 + .5 * S.act + .06) + ph + q / k) % 1); const px = lerp(n.p.x, c0.x, u), py = lerp(n.p.y, c0.y, u); const gs = (seed ? 7 : 5); x.globalAlpha = .85 * fade(n.p.d) * Math.sin(u * Math.PI); x.drawImage(sprite(col), px - gs, py - gs, gs * 2, gs * 2); } }); };
      for (const n of pn) { beam(n, n.up ? COL.cyan : COL.grey, 1, .13, false);
        add(n.p.d, () => { const born = clamp((tNow - n.born) / 900, 0, 1); const gs = .1 * n.p.s * born; x.globalAlpha = .75 * fade(n.p.d); x.drawImage(sprite(n.up ? COL.violet : COL.grey), n.p.x - gs * 1.6, n.p.y - gs * 1.6, gs * 3.2, gs * 3.2);
          x.globalAlpha = fade(n.p.d); x.strokeStyle = rgba(n.up ? COL.cyan : COL.grey, .9); x.lineWidth = 1; x.beginPath(); x.arc(n.p.x, n.p.y, Math.max(2, gs * .38), 0, TAU); x.stroke();
          hits.push({x: n.p.x, y: n.p.y, r: Math.max(9, gs), info: ['Node', (n.inbound ? 'Connected to this node (inbound)' : 'This node connects to it (outbound)') + (n.up ? '' : ' - not responding'), n.height != null ? 'Reports height #' + n.height : 'Height not reported']}); }); }
      for (const s of sn) { const col = s.up ? COL.green : COL.red; beam({id: s.name, name: s.name, p: s.p}, col, 1.4, s.up ? .3 : .08, true);
        add(s.p.d, () => { const gs = .16 * s.p.s; x.globalAlpha = .9 * fade(s.p.d); x.drawImage(sprite(col), s.p.x - gs * 1.8, s.p.y - gs * 1.8, gs * 3.6, gs * 3.6);
          x.globalAlpha = fade(s.p.d); x.strokeStyle = rgba(col, 1); x.lineWidth = s.active ? 2.2 : 1.3; x.beginPath(); for (let q = 0; q < 6; q++) { const a = q / 6 * TAU + t * .3; const px = s.p.x + Math.cos(a) * gs * .55, py = s.p.y + Math.sin(a) * gs * .55; q ? x.lineTo(px, py) : x.moveTo(px, py); } x.closePath(); x.stroke();
          x.globalCompositeOperation = 'source-over'; x.fillStyle = rgba(COL.white, .9); x.font = '600 ' + (small ? 10 : 11) + 'px system-ui,sans-serif'; x.textAlign = 'center'; { const lab = s.active ? 'node • reading' : 'node', tw = x.measureText(lab).width / 2 + 6; x.fillText(lab, clamp(s.p.x, tw, W - tw), clamp(s.p.y + gs * .9 + 12, 14, H - 30)); } x.globalCompositeOperation = 'lighter';
          hits.push({x: s.p.x, y: s.p.y, r: Math.max(12, gs), info: ['Node', s.up ? 'Online' + (s.height != null ? ' - height #' + s.height : '') : 'Not reachable right now', s.active ? 'This Explorer is reading from it' : 'Backup data source']}); }); }
      // L2 satellites (only real counts)
      const l2n = Math.min(12, S.l2 + S.tokens);
      for (let i = 0; i < l2n; i++) { const a = i / l2n * TAU + t * .25; let v = rotX([Math.cos(a) * 1.45, 0, Math.sin(a) * 1.45], -.5); const p = P(v[0], v[1], v[2]); add(p.d, () => { x.globalAlpha = .8 * fade(p.d); x.drawImage(sprite(COL.violet), p.x - 7, p.y - 7, 14, 14); }); }
      // ring particles (flow speed follows hashrate + mempool)
      const np = small ? 45 : 90;
      for (let i = 0; i < np; i++) { const q = ringParts[i]; q.ph += dt * speedMul * q.sp * .9; const ang = q.ph; const v = ringPos(ang, q.dy + Math.sin(ang * 2 + t * .4) * .06); const w = [v[0] * (1 + q.dr), v[1], v[2] * (1 + q.dr)]; const p = P(w[0], w[1], w[2]); add(p.d, () => { x.globalAlpha = (.3 + .5 * S.act + .15) * fade(p.d); const g = 4 * q.sz * p.s / 80; x.drawImage(sprite(q.c), p.x - g, p.y - g, g * 2, g * 2); }); }
      // pending-transaction motes: peers -> core (real mempool count)
      const motes = Math.round(S.mem); if (motes > 0 && pn.length) for (let i = 0; i < motes; i++) { const n = pn[i % pn.length]; const u = (t * .22 + i * .37) % 1; const px = lerp(n.p.x, c0.x, u), py = lerp(n.p.y, c0.y, u); add(n.p.d, () => { x.globalAlpha = .9 * Math.sin(u * Math.PI); x.drawImage(sprite(COL.amber), px - 5, py - 5, 10, 10); }); }
      // shockwaves
      S.shocks = S.shocks.filter(s => tNow - s.t0 < 2200);
      for (const s of S.shocks) { const k = (tNow - s.t0) / 2200, r = .15 + k * 2.5, al = Math.pow(1 - k, 1.6);
        const mk = (fn) => { const pts = []; for (let i = 0; i <= 64; i++) { const a = i / 64 * TAU; const v = fn(a, r); pts.push(P(v[0], v[1], v[2])); } return pts; };
        const ringP = mk((a, rr) => rotY(rotX([Math.cos(a) * rr, 0, Math.sin(a) * rr], tilt), ringSpin)), vert = mk((a, rr) => [Math.cos(a) * rr, Math.sin(a) * rr, 0]);
        add(c0.d - .05, () => { x.lineWidth = 2.4 * (1 - k) + .8; for (const [pts, col] of [[ringP, COL.cyan], [vert, COL.violet]]) { x.globalAlpha = al * .85; x.strokeStyle = rgba(col, 1); x.beginPath(); pts.forEach((p, i) => i ? x.lineTo(p.x, p.y) : x.moveTo(p.x, p.y)); x.stroke(); } const g = coreR * c0.s * (3 + k * 5); x.globalAlpha = al * .5; x.drawImage(sprite(COL.cyan), c0.x - g, c0.y - g, g * 2, g * 2); }); }
      if (!S.blocks.size && S.waits) { const k = (t * .45) % 1; const pts = []; for (let i = 0; i <= 64; i++) { const a = i / 64 * TAU; const v = rotY(rotX([Math.cos(a) * (.2 + k * .8), 0, Math.sin(a) * (.2 + k * .8)], tilt), ringSpin); pts.push(P(v[0], v[1], v[2])); }
        add(c0.d - .05, () => { x.globalAlpha = (1 - k) * .35; x.strokeStyle = rgba(COL.violet, 1); x.lineWidth = 1.2; x.beginPath(); pts.forEach((p, i) => i ? x.lineTo(p.x, p.y) : x.moveTo(p.x, p.y)); x.stroke(); }); }

      // ---------- paint ----------
      x.setTransform(dpr, 0, 0, dpr, 0, 0); x.clearRect(0, 0, W, H); x.globalCompositeOperation = 'lighter';
      items.sort((a, b) => b.d - a.d); for (const it of items) it.f();
      x.globalCompositeOperation = 'source-over'; x.globalAlpha = 1;
      frames++; canvas.dataset.frames = frames; dirty = false;
      if (pinned && tNow > pinUntil) { pinned = null; showTip(null); }
      if (hover || pinned) refreshTip();
    }

    // ---------- tooltip + pointer ----------
    function pick(mx, my) { let best = null, bd = 1e9; for (const h of hits) { const d = Math.hypot(h.x - mx, h.y - my); if (d <= h.r + 6 && d < bd) { bd = d; best = h; } } return best; }
    function describe(h) {
      if (h.blk) { const b = h.blk; const tipH = S.height; const conf = tipH - b.h + 1; const counts = {}; (b.kinds || []).forEach(k => counts[k] = (counts[k] || 0) + 1);
        const kinds = Object.keys(counts).map(k => counts[k] + ' ' + k.replace(/_/g, ' ')).join(', ') || 'no transactions listed';
        return ['Block #' + b.h.toLocaleString('en-US'), b.n + ' transaction' + (b.n === 1 ? '' : 's') + ' (' + kinds + ')', new Date(b.ts).toISOString().replace('T', ' ').slice(0, 19) + ' UTC', (b.h === tipH ? 'Latest block' : conf + ' confirmations') + ' · ' + b.col.label]; }
      return h.info;
    }
    function showTip(h, mx, my) {
      if (!h) { tipEl.style.display = 'none'; return; }
      const lines = describe(h); tipEl.textContent = ''; lines.forEach((l, i) => { const e = document.createElement(i ? 'span' : 'b'); e.textContent = l; tipEl.appendChild(e); });
      tipEl.style.display = 'block'; const w = tipEl.offsetWidth, hh = tipEl.offsetHeight; let lx = mx + 14, ly = my + 14; if (lx + w > W - 4) lx = mx - w - 14; if (ly + hh > H - 4) ly = my - hh - 14; tipEl.style.left = Math.max(4, lx) + 'px'; tipEl.style.top = Math.max(4, ly) + 'px';
    }
    let lastPtr = {x: 0, y: 0};
    function refreshTip() { const h = pinned ? pick(pinned.x, pinned.y) : pick(lastPtr.x, lastPtr.y); if (h) showTip(h, lastPtr.x, lastPtr.y); else if (!pinned) showTip(null); }
    const loc = e => { const r = canvas.getBoundingClientRect(); return {x: (e.clientX - r.left) * (W / r.width), y: (e.clientY - r.top) * (H / r.height)}; };
    canvas.addEventListener('pointerdown', e => { dragging = true; moved = 0; const p = loc(e); lastX = p.x; lastY = p.y; velYaw = 0; try { canvas.setPointerCapture(e.pointerId); } catch (_) {} });
    canvas.addEventListener('pointermove', e => { const p = loc(e); lastPtr = p;
      if (dragging) { const dx = p.x - lastX, dy = p.y - lastY; moved += Math.abs(dx) + Math.abs(dy); lastX = p.x; lastY = p.y; yawUser -= dx * .008; velYaw = -dx * .008 * 30; if (e.pointerType !== 'touch') pitchT = pitch = clamp(pitch + dy * .006, -.15, 1.25); showTip(null); dirty = true; }
      else { const h = pick(p.x, p.y); hover = h; canvas.style.cursor = h ? 'pointer' : ''; if (h) showTip(h, p.x, p.y); else if (!pinned) showTip(null); dirty = true; } });
    const up = e => { if (!dragging) return; dragging = false; if (moved < 6) { const p = loc(e); lastPtr = p; const h = pick(p.x, p.y); if (h) { pinned = {x: p.x, y: p.y}; pinUntil = performance.now() + 5000; showTip(h, p.x, p.y); } else { pinned = null; showTip(null); } } dirty = true; };
    canvas.addEventListener('pointerup', up); canvas.addEventListener('pointercancel', () => { dragging = false; });
    canvas.addEventListener('pointerleave', () => { hover = null; if (!pinned) showTip(null); });
    canvas.addEventListener('keydown', e => { if (e.key === 'ArrowLeft') { yawUser -= .2; dirty = true; } else if (e.key === 'ArrowRight') { yawUser += .2; dirty = true; } else if (e.key === 'ArrowUp') { pitchT = clamp(pitchT - .1, -.15, 1.25); dirty = true; } else if (e.key === 'ArrowDown') { pitchT = clamp(pitchT + .1, -.15, 1.25); dirty = true; } else if (e.key === 'Home') reset(); });
    function reset() { yawUser = 0; velYaw = 0; pitchT = .72; dirty = true; }
    requestAnimationFrame(frame);
    return {update, reset, state: S, info: () => ({W, H, dpr, cw: canvas.width, ch: canvas.height, frames, hits: hits.length, blocks: S.blocks.size, peers: S.peers.size, seeds: S.seeds.length, act: S.act, shocks: S.shocks.length}), pickAt: (px, py) => { const h = pick(px, py); return h ? describe(h) : null; }, hitsNow: () => hits.map(h => ({x: h.x, y: h.y, r: h.r, blk: !!h.blk})), stop: () => { running = false; }};
  }
  window.VeyViz = {create};
})();
