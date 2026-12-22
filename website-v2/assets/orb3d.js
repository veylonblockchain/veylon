// The home orb: a small 3D scene on a plain 2D canvas, no libraries.
// A glass sphere with orbit rings, a turning tesseract (4D cube) and the Veil V inside.
// Drag or swipe turns it all the way round, with inertia; untouched it turns slowly by itself.
// Bright points are nodes connected to the node we read from; a new block sends a ring outwards.
// Runs at 30 frames a second (60 while being turned), stops when hidden or off screen,
// and stays still for people who ask for reduced motion (dragging still works).
'use strict';
const VeyOrb = {
  create(box, canvas, links) {
    const none = {setPeers() {}, pulse() {}};
    const x = canvas.getContext && canvas.getContext('2d');
    if (!x || !window.Path2D || !window.PointerEvent) {  // very old browser: show the artwork instead
      const img = new Image(); img.src = 'assets/veylon-orb-art.webp'; img.alt = 'Veylon orb'; box.prepend(img); box.classList.add('flat');
      return none;
    }
    const still = !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
    const perf = /[?&]perf\b/.test(location.search);
    const TAU = Math.PI * 2, D = 3.4, HOME_PITCH = .22, AUTO = .00013;  // radians per millisecond

    // ---- the fixed shapes, in units of the sphere radius ----
    const DOTS = Array.from({length: 190}, (_, i) => {  // evenly spread over the glass
      const y = 1 - (i + .5) * 2 / 190, r = Math.sqrt(1 - y * y), a = i * 2.399963;
      return [Math.cos(a) * r, y, Math.sin(a) * r];
    });
    const circle = (radius, tiltX, tiltZ, n = 72) => Array.from({length: n + 1}, (_, i) => {
      const a = i / n * TAU, px = Math.cos(a) * radius, pz = Math.sin(a) * radius;
      const y1 = -pz * Math.sin(tiltX), z1 = pz * Math.cos(tiltX);
      return [px * Math.cos(tiltZ) - y1 * Math.sin(tiltZ), px * Math.sin(tiltZ) + y1 * Math.cos(tiltZ), z1];
    });
    const RINGS = [
      {pts: circle(1.0, 0, 0), colour: '139,92,246', alpha: .34},
      {pts: circle(1.13, .42, .30), colour: '34,211,238', alpha: .55},
      {pts: circle(1.19, -.50, -.42), colour: '167,139,250', alpha: .45}
    ];
    const SHARDS = Array.from({length: 16}, (_, i) => ({ring: 1 + i % 2, a: i * 2.39996, v: (.35 + (i * 7 % 10) / 22) * (i % 2 ? -1 : 1), s: 2.2 + i * 5 % 4}));
    const V16 = Array.from({length: 16}, (_, i) => [i & 1 ? 1 : -1, i & 2 ? 1 : -1, i & 4 ? 1 : -1, i & 8 ? 1 : -1]);
    const EDGES = [];
    for (let i = 0; i < 16; i++) for (const bit of [1, 2, 4, 8]) if (!(i & bit)) EDGES.push([i, i | bit]);
    // the veiled V, traced over the artwork (centre 610,622; half width 236)
    const VEIL = [
      'M374 414L610 835L846 414',
      'M374 414C439 429 489 469 507 523C524 576 554 607 610 607C666 607 696 576 713 523C731 469 781 429 846 414',
      'M426 433C429 491 459 541 519 581C564 616 594 661 610 709C626 661 656 616 701 581C761 541 791 491 794 433',
      'M449 551C499 564 529 607 610 607C691 607 721 564 771 551'
    ].map(d => new Path2D(d));

    const sprite = (stops) => {  // a soft light, drawn once and reused (cheaper than canvas shadows)
      const c = document.createElement('canvas'); c.width = c.height = 64;
      const g = c.getContext('2d'), gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
      for (const [at, colour] of stops) gr.addColorStop(at, colour);
      g.fillStyle = gr; g.fillRect(0, 0, 64, 64); return c;
    };
    const GLOW = sprite([[0, 'rgba(255,255,255,.95)'], [.2, 'rgba(165,243,252,.6)'], [.55, 'rgba(139,92,246,.2)'], [1, 'rgba(139,92,246,0)']]);

    let W = 0, dpr = 1, cx = 0, cy = 0, R = 1, back = null, front = null;
    let yaw = .5, pitch = HOME_PITCH, spin = 0, time = 0, peers = 0, pulses = [];
    let dragging = false, moved = 0, lastX = 0, lastY = 0, lastMove = 0, pointer = null, swallow = false, held = false, aim = null;
    let raf = 0, last = 0, visible = true, cost = 0, frames = 0, since = 0, hud = '';

    function layer(paint) {
      const c = document.createElement('canvas'); c.width = canvas.width; c.height = canvas.height;
      const g = c.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); paint(g); return c;
    }
    function size() {
      const w = box.clientWidth; if (!w) return;
      dpr = Math.min(2, window.devicePixelRatio || 1); if (w < 520) dpr = Math.min(1.75, dpr);
      W = w; cx = cy = W / 2; R = W * .385;
      canvas.width = canvas.height = Math.round(W * dpr);
      back = layer(g => {  // halo and the dark glass
        let gr = g.createRadialGradient(cx, cy, R * .72, cx, cy, R * 1.3);
        gr.addColorStop(0, 'rgba(124,58,237,.30)'); gr.addColorStop(.45, 'rgba(34,211,238,.09)'); gr.addColorStop(1, 'rgba(34,211,238,0)');
        g.fillStyle = gr; g.fillRect(0, 0, W, W);
        gr = g.createRadialGradient(cx - R * .3, cy - R * .35, R * .1, cx, cy, R);
        gr.addColorStop(0, '#1d1145'); gr.addColorStop(.62, '#0e0825'); gr.addColorStop(.92, '#1a0f45'); gr.addColorStop(1, '#2c1a6b');
        g.fillStyle = gr; g.beginPath(); g.arc(cx, cy, R, 0, TAU); g.fill();
      });
      front = layer(g => {  // rim and reflections of the glass, drawn over everything inside
        const rim = g.createLinearGradient(cx - R, cy - R, cx + R, cy + R);
        rim.addColorStop(0, 'rgba(196,181,253,.95)'); rim.addColorStop(.45, 'rgba(139,92,246,.35)'); rim.addColorStop(1, 'rgba(34,211,238,.95)');
        g.strokeStyle = rim; g.lineWidth = 1.6; g.beginPath(); g.arc(cx, cy, R, 0, TAU); g.stroke();
        g.lineCap = 'round';
        g.strokeStyle = 'rgba(245,243,255,.20)'; g.lineWidth = R * .035; g.beginPath(); g.arc(cx, cy, R * .9, Math.PI * 1.1, Math.PI * 1.38); g.stroke();
        g.strokeStyle = 'rgba(103,232,249,.16)'; g.lineWidth = R * .022; g.beginPath(); g.arc(cx, cy, R * .92, Math.PI * .12, Math.PI * .36); g.stroke();
      });
      draw();
    }

    // turn a point by the current view and place it on the screen: [x, y, depth, scale]
    let sy = 0, cyw = 1, sp = 0, cp = 1;
    const place = (px, py, pz) => {
      const x1 = px * cyw + pz * sy, z1 = pz * cyw - px * sy;
      const y2 = py * cp - z1 * sp, z2 = py * sp + z1 * cp;
      const f = D / (D - z2) * .955;
      return [cx + x1 * R * f, cy - y2 * R * f, z2, f];
    };
    const glow = (px, py, r, a) => { x.globalAlpha = a; x.drawImage(GLOW, px - r, py - r, r * 2, r * 2); x.globalAlpha = 1; };

    function rings(projected, inFront) {
      RINGS.forEach((ring, i) => {
        const pts = projected[i];
        x.strokeStyle = `rgba(${ring.colour},${inFront ? ring.alpha : ring.alpha * .3})`; x.lineWidth = inFront ? 1.3 : 1;
        x.beginPath(); let pen = false;
        for (let j = 0; j < pts.length; j++) {
          const p = pts[j];
          if ((p[2] >= 0) === inFront) { if (pen) x.lineTo(p[0], p[1]); else x.moveTo(p[0], p[1]); pen = true; }
          else pen = false;
        }
        x.stroke();
      });
    }
    function dots(projected, inFront) {
      x.fillStyle = inFront ? 'rgba(196,181,253,.55)' : 'rgba(139,92,246,.24)';
      for (const p of projected) if ((p[2] >= 0) === inFront) { const s = (inFront ? 1.7 : 1.2) * p[3]; x.fillRect(p[0] - s / 2, p[1] - s / 2, s, s); }
    }
    function tesseract(flash) {
      const a = time * .00021, b = time * .00013, ca = Math.cos(a), sa = Math.sin(a), cb = Math.cos(b), sb = Math.sin(b);
      const pts = V16.map(([vx, vy, vz, vw]) => {
        const x1 = vx * ca - vw * sa, w1 = vx * sa + vw * ca, z1 = vz * cb - w1 * sb, w2 = vz * sb + w1 * cb;
        const k = .9 / (3.05 - w2);  // the fourth direction shrinks what is farther away in it
        const p = place(x1 * k, vy * k, z1 * k); p.push(w2); return p;
      });
      x.lineWidth = 1;
      for (const [i, j] of EDGES) {
        const p = pts[i], q = pts[j], near = (p[4] + q[4]) / 2, depth = (p[2] + q[2]) / 2;
        const alpha = Math.max(.12, Math.min(.8, .36 + near * .16 + depth * .35 + flash * .3));
        x.strokeStyle = near > 0 ? `rgba(34,211,238,${alpha})` : `rgba(167,139,250,${alpha})`;
        x.beginPath(); x.moveTo(p[0], p[1]); x.lineTo(q[0], q[1]); x.stroke();
      }
      for (const p of pts) glow(p[0], p[1], R * .026 * p[3], .55);
    }
    function veil(flash) {  // always faces the viewer, so the mark stays readable
      const k = R * .50 / 236, breath = still ? .5 : .5 + .5 * Math.sin(time / 1500);
      x.save(); x.translate(cx, cy); x.scale(k, k); x.translate(-610, -622);
      x.lineCap = 'round'; x.lineJoin = 'round';
      const g = x.createLinearGradient(374, 414, 846, 700);
      g.addColorStop(0, '#a855f7'); g.addColorStop(.5, '#e9d5ff'); g.addColorStop(1, '#22d3ee');
      x.strokeStyle = g;
      for (const [w, a] of [[34, .10 + breath * .07 + flash * .2], [15, .24 + flash * .25], [5.5, .98]]) {
        x.globalAlpha = Math.min(1, a); x.lineWidth = w;
        VEIL.forEach((path, i) => { if (i < 2 || w < 16) x.stroke(path); });
      }
      x.restore(); x.globalAlpha = 1;
    }
    function nodesAndShards(shards, nodes, inFront) {
      for (const [p, s] of shards) if ((p[2] >= 0) === inFront) {
        const r = s.s * p[3] * (W / 560), t = time * .0006 * (s.v > 0 ? 1 : -1) + s.a;
        x.fillStyle = inFront ? 'rgba(103,232,249,.75)' : 'rgba(167,139,250,.32)'; x.beginPath();
        x.moveTo(p[0] + Math.cos(t) * r * 1.7, p[1] + Math.sin(t) * r * 1.7);
        x.lineTo(p[0] + Math.cos(t + 2.3) * r, p[1] + Math.sin(t + 2.3) * r);
        x.lineTo(p[0] + Math.cos(t + 4.1) * r * .7, p[1] + Math.sin(t + 4.1) * r * .7); x.fill();
      }
      for (const p of nodes) if ((p[2] >= 0) === inFront) {
        glow(p[0], p[1], R * .075 * p[3], inFront ? .95 : .4);
        x.fillStyle = inFront ? '#cffafe' : 'rgba(103,232,249,.45)'; x.beginPath(); x.arc(p[0], p[1], 2.4 * p[3], 0, TAU); x.fill();
      }
    }
    function placeLinks() {
      for (const l of links) {
        const lat = Number(l.dataset.lat) * Math.PI / 180, lon = Number(l.dataset.lon) * Math.PI / 180;
        const p = place(Math.cos(lat) * Math.sin(lon), Math.sin(lat), Math.cos(lat) * Math.cos(lon));
        const near = Math.max(0, Math.min(1, (p[2] + .35) / .7));  // 0 behind the glass, 1 in front
        l.style.transform = `translate(${p[0].toFixed(1)}px,${p[1].toFixed(1)}px) translate(-50%,-50%) scale(${(.82 + near * .18).toFixed(3)})`;
        l.style.opacity = (.34 + near * .66).toFixed(2);
        l.style.zIndex = near > .5 ? 3 : 1;
      }
    }

    function draw(now = performance.now()) {
      if (!W) return;
      const started = performance.now();
      sy = Math.sin(yaw); cyw = Math.cos(yaw); sp = Math.sin(pitch); cp = Math.cos(pitch);
      pulses = pulses.filter(p => now - p < 1900);
      const flash = pulses.length ? Math.max(0, 1 - (now - pulses[pulses.length - 1]) / 1100) : 0;
      x.setTransform(1, 0, 0, 1, 0, 0); x.clearRect(0, 0, canvas.width, canvas.height); x.drawImage(back, 0, 0);
      x.setTransform(dpr, 0, 0, dpr, 0, 0); x.globalCompositeOperation = 'lighter';
      const ringPts = RINGS.map(r => r.pts.map(p => place(p[0], p[1], p[2])));
      const dotPts = DOTS.map(p => place(p[0], p[1], p[2]));
      const shardPts = SHARDS.map(s => {
        const pts = RINGS[s.ring].pts, n = pts.length - 1, at = ((s.a + time * .00011 * s.v) / TAU % 1 + 1) % 1 * n, i = Math.floor(at), f = at - i;
        const a = pts[i], b = pts[i + 1];
        return [place(a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f), s];
      });
      const nodePts = Array.from({length: peers}, (_, i) => {
        const y = peers === 1 ? 0 : (1 - (i + .5) * 2 / peers) * .82, r = Math.sqrt(1 - y * y), a = i * 2.399963 + time * .00006;
        return place(Math.cos(a) * r * .86, y * .86, Math.sin(a) * r * .86);
      });
      rings(ringPts, false); dots(dotPts, false); nodesAndShards(shardPts, nodePts, false);
      tesseract(flash);
      x.globalCompositeOperation = 'source-over'; veil(flash); x.globalCompositeOperation = 'lighter';
      nodesAndShards(shardPts, nodePts, true); dots(dotPts, true); rings(ringPts, true);
      for (const p of pulses) {
        const t = Math.max(0, (now - p) / 1900), r = R * (.42 + t * .78);
        x.beginPath(); x.arc(cx, cy, r, 0, TAU);
        x.strokeStyle = `rgba(34,211,238,${.26 * (1 - t)})`; x.lineWidth = R * .11 * (1 - t * .6); x.stroke();
        x.strokeStyle = `rgba(207,250,254,${.85 * (1 - t)})`; x.lineWidth = 2.2 * (1 - t * .5); x.stroke();
      }
      x.globalCompositeOperation = 'source-over';
      x.setTransform(1, 0, 0, 1, 0, 0); x.drawImage(front, 0, 0);
      placeLinks();
      if (perf) {
        cost += performance.now() - started; frames++;
        if (now - since > 1000) { hud = `draw ${(cost / frames).toFixed(2)} ms · ${frames} frames/s · canvas ${canvas.width}px`; cost = frames = 0; since = now; box.dataset.perf = hud; }
      }
    }

    function step(dt) {
      if (!dragging) {
        if (aim !== null) {  // a name got keyboard focus: bring it to the front
          const d = Math.atan2(Math.sin(aim - yaw), Math.cos(aim - yaw)); yaw += d * Math.min(1, dt / 220);
          if (Math.abs(d) < .01) aim = null;
        }
        yaw += spin * dt; spin *= Math.exp(-dt / 700);
        if (!held && Math.abs(spin) < AUTO && !still) yaw += AUTO * dt;
        pitch += (HOME_PITCH - pitch) * Math.min(1, dt / 2600);
      }
      if (!still) time += dt;
    }
    function frame(now) {
      raf = requestAnimationFrame(frame);
      const busy = dragging || Math.abs(spin) > .0004 || aim !== null;
      if (!busy && now - last < 31) return;  // 30 frames a second is enough for slow motion
      const dt = Math.min(80, now - (last || now)); last = now;
      step(dt); draw(now);
    }
    const run = () => { cancelAnimationFrame(raf); raf = 0; last = 0; if (!still && visible && !document.hidden) raf = requestAnimationFrame(frame); };

    box.addEventListener('pointerdown', e => {
      if (e.button > 0 || pointer !== null) return;
      pointer = e.pointerId; dragging = true; moved = 0; spin = 0; aim = null; lastX = e.clientX; lastY = e.clientY; lastMove = e.timeStamp;
    });
    box.addEventListener('pointermove', e => {
      if (e.pointerId !== pointer) return;
      const dx = e.clientX - lastX, dy = e.clientY - lastY, dt = Math.max(8, e.timeStamp - lastMove);
      lastX = e.clientX; lastY = e.clientY; lastMove = e.timeStamp; moved += Math.abs(dx) + Math.abs(dy);
      if (moved > 6 && !box.hasPointerCapture(pointer)) { box.setPointerCapture(pointer); box.classList.add('turning'); }
      yaw += dx / R;
      if (e.pointerType !== 'touch') pitch = Math.max(-.9, Math.min(.9, pitch + dy / R));  // on touch, up and down scrolls the page
      spin = spin * .5 + (dx / R / dt) * .5;
      if (still) draw();
    });
    const release = e => {
      if (e.pointerId !== pointer) return;
      pointer = null; dragging = false; box.classList.remove('turning');
      if (e.timeStamp - lastMove > 90 || still) spin = 0;
      spin = Math.max(-.012, Math.min(.012, spin));
      if (moved > 6) { swallow = true; setTimeout(() => { swallow = false; }, 60); }
    };
    box.addEventListener('pointerup', release); box.addEventListener('pointercancel', release);
    box.addEventListener('lostpointercapture', release);
    box.addEventListener('click', e => { if (swallow) { e.preventDefault(); e.stopPropagation(); } }, true);
    box.addEventListener('dragstart', e => e.preventDefault());
    for (const l of links) {
      l.addEventListener('pointerenter', e => { if (e.pointerType === 'mouse') held = true; });
      l.addEventListener('pointerleave', () => { held = false; });
      l.addEventListener('focus', () => { if (!l.matches(':focus-visible')) return; held = true; aim = -Number(l.dataset.lon) * Math.PI / 180; if (still) { yaw = aim; aim = null; draw(); } });
      l.addEventListener('blur', () => { held = false; });
    }
    size(); let resizeT = 0; addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => { if (box.clientWidth !== W) size(); }, 150); });
    document.addEventListener('visibilitychange', run);
    addEventListener('pageshow', run);
    if ('IntersectionObserver' in window) new IntersectionObserver(es => { visible = es[0].isIntersecting; run(); }).observe(box);
    box.classList.add('ready');
    run();
    return {
      setPeers(n) { peers = Math.max(0, Math.min(40, n | 0)); if (still) draw(); },
      pulse() { if (!still) pulses.push(performance.now()); }
    };
  }
};
