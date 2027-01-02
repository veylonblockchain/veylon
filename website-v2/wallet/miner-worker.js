// Hashing thread of the light miner. The 256 MB epoch cache lives here; the page does all
// network traffic and only passes text in and out.
import init, {LightMiner} from './miner-pkg/veylon_miner.js';

let miner = null, running = false, duty = 0.5, looping = false, batch = 4, asked = '';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const ready = (async () => {
  await init();
  const s = crypto.getRandomValues(new Uint32Array(2));
  miner = new LightMiner(s[0], s[1]);
})();

async function loop() {
  if (looping) return;
  looping = true;
  try {
    while (running) {
      if (!miner.has_job()) { await sleep(150); continue; }
      if (miner.need_cache()) {
        postMessage({t: 'preparing', mib: miner.cache_mib()});
        await sleep(30);
        const t0 = performance.now();
        miner.build_cache();
        postMessage({t: 'prepared', ms: performance.now() - t0});
        continue;
      }
      if (miner.need_state()) {
        const id = miner.wanted_state();
        if (asked !== id) { asked = id; postMessage({t: 'need-state', q: miner.state_query()}); }
        await sleep(150);
        continue;
      }
      const t0 = performance.now();
      const before = miner.hashes();
      const body = miner.mine(batch);
      const ms = performance.now() - t0;
      postMessage({t: 'work', n: miner.hashes() - before});
      if (body) postMessage({t: 'found', body});
      // keep one slice near 150 ms so Stop and new jobs are picked up quickly
      batch = Math.max(1, Math.min(512, Math.round(batch * 150 / Math.max(ms, 1))));
      await sleep(Math.min(2000, ms * (1 - duty) / duty));
    }
  } catch (e) {
    running = false;
    postMessage({t: 'fatal', msg: String(e && e.message || e)});
  }
  looping = false;
}

onmessage = async ({data: d}) => {
  try {
    await ready;
    if (d.t === 'job') miner.set_job(d.text);
    else if (d.t === 'pooljob') {
      // a pool job is checked before any hashing: it must pay this address, as the pool says
      try { postMessage({t: 'pool-ok', pct: miner.set_pool_job(d.text, d.address, d.worker, d.key, d.chain)}); }
      catch (e) { asked = ''; postMessage({t: 'refused', msg: String(e && e.message || e)}); }
    }
    // one part of the state at a time: false means ask for the next one
    else if (d.t === 'state') { if (!miner.take_state(new Uint8Array(d.bytes))) asked = ''; }
    else if (d.t === 'state-failed') setTimeout(() => { asked = ''; }, 3000);
    else if (d.t === 'duty') duty = d.v;
    else if (d.t === 'run') { duty = d.v; miner.drop_job(); asked = ''; running = true; loop(); }
    else if (d.t === 'pause') running = false;
  } catch (e) {
    asked = '';
    postMessage({t: 'error', msg: String(e && e.message || e)});
  }
};
ready.then(() => postMessage({t: 'loaded'}), e => postMessage({t: 'fatal', msg: String(e && e.message || e)}));
