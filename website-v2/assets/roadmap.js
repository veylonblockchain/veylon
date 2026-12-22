// The roadmap as one living line. roadmap.json is the single status source; milestones that the chain
// itself can prove (field "live") light up from the node's status the moment they happen.
'use strict';
const VEY_ICONS = {
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.6 3.6 5.6 3.6 9S14.600 18.400 12 21c-2.600-2.600-3.600-5.600-3.600-9S9.400 5.600 12 3z"/>',
  chain: '<path d="M10 14l4-4M8.5 11l-2 2a3.5 3.5 0 005 5l2-2M15.500 13l2-2a3.500 3.500 0 00-5-5l-2 2"/>',
  name: '<circle cx="12" cy="12" r="4"/><path d="M16 8v5.500a2.500 2.500 0 005 0V12a9 9 0 10-3.500 7.100"/>',
  nodes: '<circle cx="12" cy="5" r="2.500"/><circle cx="5" cy="18" r="2.500"/><circle cx="19" cy="18" r="2.500"/><path d="M10.800 7.200L6.200 15.800M13.200 7.200l4.600 8.600M7.500 18h9"/>',
  layers: '<path d="M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5"/>',
  shield: '<path d="M12 3l7.500 3v5.500c0 4.600-3.100 8-7.500 9.500-4.400-1.500-7.500-4.900-7.500-9.500V6L12 3zM8.800 12l2.300 2.300 4.300-4.600"/>',
  swap: '<path d="M4 8h14M14 4l4 4-4 4M20 16H6M10 12l-4 4 4 4"/>'
};
function veyRoadmap(box, opts = {}) {
  let data = null, chain = {}, shown = '';
  const render = () => {
    if (!data) return;
    let current = false;
    const items = data.milestones.map(m => {
      const done = m.done || (m.live === 'handles' && !!(chain.handles && chain.handles.enabled));
      // "build": work that runs in parallel; lit as being built without taking the place of the current step
      const state = done ? 'done' : m.build ? 'now' : current ? 'next' : (current = true, 'now');
      return {...m, state, text: done && m.doneNote ? m.doneNote : m.note};
    });
    const key = items.map(m => m.id + m.state).join();
    if (key === shown) return; shown = key;
    const word = {done: 'done', now: 'now', next: 'next'};
    box.innerHTML = `<ol class="road${opts.compact ? ' compact' : ''}">${items.map(m => `<li class="${m.state}"><a href="${veyEsc(m.link)}" title="${veyEsc(m.text)}">
      <i class="rd" aria-hidden="true"><svg viewBox="0 0 24 24">${VEY_ICONS[m.icon] || ''}</svg></i>
      <span class="rt"><b>${veyEsc(m.title)}</b><em>${m.build && m.state === 'now' ? 'being built' : word[m.state]}</em>${opts.compact ? '' : `<small>${veyEsc(m.text)}</small>`}</span></a></li>`).join('')}</ol>`;
  };
  document.addEventListener('vey-status', e => { chain = e.detail || {}; render(); });
  fetch(VEY.root + 'roadmap.json', {cache: 'no-store'}).then(r => r.json()).then(d => {
    data = d; render(); if (opts.updated) opts.updated.textContent = 'Updated ' + d.updated + '.';
  }).catch(() => { box.textContent = 'The roadmap could not be loaded.'; });
}
