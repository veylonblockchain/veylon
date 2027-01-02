// The public numbers page. The table comes from numbers.json (written by
// scripts/measure-numbers.py); the button times the private payment on this device.
'use strict';
(function () {
  const $ = id => document.getElementById(id);
  const cell = (tr, text, tag) => { const c = document.createElement(tag || 'td'); c.textContent = text; tr.appendChild(c); return c; };

  fetch('./numbers.json', {cache: 'no-store'}).then(r => { if (!r.ok) throw new Error(r.status); return r.json(); }).then(n => {
    $('meta').textContent = 'Measured ' + n.measured + ', version ' + n.version + '. ' + n.machine;
    for (const row of n.rows) {
      const tr = document.createElement('tr'); tr.dataset.id = row.id;
      cell(tr, row.what); cell(tr, row.value); cell(tr, row.how);
      $('rows').appendChild(tr);
    }
    // the node count is the one number that changes by the minute: count it again, now
    const live = $('rows').querySelector('tr[data-id="nodes"]');
    if (live) veyNodeCounts().then(c => {
      if (!c.total) return;
      live.cells[1].textContent = c.up + ' connected, ' + c.down + ' not answering';
      live.cells[2].textContent = 'Counted just now by this page from the peer lists of the public nodes, each node once.';
    }).catch(() => {});
  }).catch(() => { $('meta').textContent = 'The numbers file could not be loaded. Reload the page.'; });

  let result = '';
  $('run').onclick = () => {
    const btn = $('run'), state = $('state'), table = $('mine');
    btn.disabled = true; $('copy').hidden = true;
    while (table.rows.length > 1) table.deleteRow(1);
    table.hidden = true; result = '';
    let big = '';
    state.textContent = 'Loading the proof code\u2026';
    const w = new Worker('./assets/numbers-worker.js?v=3.0.52', {type: 'module'});
    const done = text => { state.textContent = text; btn.disabled = false; w.terminate(); };
    w.onerror = () => done('This browser could not run the test. Try the newest version of it.');
    w.onmessage = e => {
      const m = e.data;
      if (m.kind === 'progress') { state.textContent = m.text; return; }
      if (m.kind === 'error') { done('The test failed: ' + m.text); return; }
      if (m.kind === 'skip') {
        const tr = document.createElement('tr'), text = 'not used on this device (needs 8 GB of memory); the wallet merges coins instead';
        cell(tr, m.label); const td = document.createElement('td'); td.colSpan = 4; td.textContent = text; tr.appendChild(td);
        table.appendChild(tr); table.hidden = false;
        result += m.label + ': ' + text + '\n';
        return;
      }
      if (m.kind === 'row') {
        if (m.label.includes('16 coins')) big = ' (the 16-coin payment: 1 run)';
        const tr = document.createElement('tr');
        const prove = Math.round(m.prove) + ' ms', verify = m.verify.toFixed(1) + ' ms', size = (m.bytes / 1024).toFixed(1) + ' KiB';
        const memory = (m.memory / 1048576).toFixed(0) + ' MiB';
        cell(tr, m.label); cell(tr, prove); cell(tr, verify); cell(tr, size); cell(tr, memory);
        table.appendChild(tr); table.hidden = false;
        result += m.label + ': prove ' + prove + ', check ' + verify + ', proof ' + size + ', memory ' + memory + '\n';
        return;
      }
      result = 'Veylon private payment, ' + m.system + ', median of ' + m.runs + ' runs' + big + '\n' + result + navigator.userAgent + '\n';
      $('copy').hidden = false;
      done('Done. Median of ' + m.runs + ' runs' + big + ', one processor core.');
    };
    w.postMessage({runs: 5});
  };

  $('copy').onclick = () => {
    navigator.clipboard.writeText(result).then(() => { $('state').textContent = 'Copied.'; })
      .catch(() => { $('state').textContent = 'Copying is blocked in this browser. Select the table by hand.'; });
  };
})();
