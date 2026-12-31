// Times the private payment proof away from the page, so the screen does not freeze.
import init, {ShieldedBench} from '../bench/pkg/veylon_bench_wasm.js';

const median = v => { const s = [...v].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };

onmessage = async e => {
  try {
    await init();
    const runs = Math.max(1, Math.min(20, e.data.runs | 0));
    for (const [inputs, label] of [[1, '1 coin in, 2 out'], [2, '2 coins in, 2 out']]) {
      const bench = new ShieldedBench(inputs);
      bench.prove(); // the first run also warms the browser up, so it is not counted
      const tp = [], tv = [];
      let bytes = 0;
      for (let i = 0; i < runs; i++) {
        postMessage({kind: 'progress', text: label + ': run ' + (i + 1) + ' of ' + runs + '\u2026'});
        let t = performance.now();
        const proof = bench.prove();
        tp.push(performance.now() - t);
        if (!proof.length) throw new Error('no proof');
        t = performance.now();
        const ok = bench.verify(proof);
        tv.push(performance.now() - t);
        if (!ok) throw new Error('the proof was not accepted');
        bytes = Math.max(bytes, proof.length);
      }
      postMessage({kind: 'row', label, prove: median(tp), verify: median(tv), bytes});
      bench.free();
    }
    postMessage({kind: 'done', system: ShieldedBench.system(), runs});
  } catch (err) {
    postMessage({kind: 'error', text: String(err && err.message || err)});
  }
};
