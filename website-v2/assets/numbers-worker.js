// Times the private payment proof away from the page, so the screen does not freeze.
import init, {ShieldedBench} from '../bench/pkg/veylon_bench_wasm.js?v=3.0.47';

const median = v => { const s = [...v].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };

onmessage = async e => {
  try {
    const wasm = await init({module_or_path: '../bench/pkg/veylon_bench_wasm_bg.wasm?v=3.0.47'});
    const runs = Math.max(1, Math.min(20, e.data.runs | 0));
    let system = [];
    // the last shape (a large payment from 16 coins) is slow, so it is proven once and not warmed up
    for (const [inputs, zk, label] of [[1, false, '1 coin in, 2 out'], [1, true, 'Zero-knowledge, 1 coin in, 2 out'],
        [2, true, 'Zero-knowledge, 2 coins in, 2 out'], [16, true, 'Zero-knowledge, 16 coins in, 2 out']]) {
      // the wallet builds the 16-coin proof only on a device that reports 8 GB or more of memory; so does this page
      if (inputs > 4 && !(navigator.deviceMemory >= 8)) {
        postMessage({kind: 'skip', label});
        continue;
      }
      const bench = new ShieldedBench(inputs, zk), times = inputs > 4 ? 1 : runs;
      if (times > 1) bench.prove(); // the first run also warms the browser up, so it is not counted
      const tp = [], tv = [];
      let bytes = 0;
      for (let i = 0; i < times; i++) {
        postMessage({kind: 'progress', text: label + ': run ' + (i + 1) + ' of ' + times + '\u2026'});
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
      // WebAssembly memory only grows, so this is the most any proof up to here has needed
      postMessage({kind: 'row', label, prove: median(tp), verify: median(tv), bytes, memory: wasm.memory.buffer.byteLength});
      system.push(bench.system().split(' ')[0]);
      bench.free();
    }
    postMessage({kind: 'done', system: [...new Set(system)].join(', '), runs});
  } catch (err) {
    postMessage({kind: 'error', text: String(err && err.message || err)});
  }
};
