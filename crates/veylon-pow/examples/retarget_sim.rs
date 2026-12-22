//! Consensus-function simulation of difficulty retargeting under hashrate shocks.
//! It runs the REAL `veylon_pow::next_difficulty` / `median_time_past` (and the candidate
//! `required_difficulty_at` stall decay) against a seeded hashrate model. It is NOT real hash
//! mining: block finding is a Poisson process (hashes / difficulty per second).
//!
//! cargo run --release -p veylon-pow --example retarget_sim -- [seed]
use veylon_pow::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^= z >> 31;
        ((z >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stamp {
    Honest,
    /// even blocks stamped now+max_future, odd blocks stamped at the lowest legal value
    Attacker,
}

struct Chain {
    p: PowParams,
    decay: Option<StallDecay>,
    hist: Vec<Sample>,
    now_ms: f64,
    last_real_ms: f64,
    rng: Rng,
    k: u64,
}

struct Blk {
    real_s: f64,
}

const BASE_H: f64 = 1.0e6; // hashes per second at "1x"

impl Chain {
    fn new(p: PowParams, decay: Option<StallDecay>, seed: u64) -> Chain {
        let t = p.target_block_ms;
        let d0 = (BASE_H * t as f64 / 1000.0) as u64;
        let mut hist = vec![];
        for i in 0..60u64 {
            hist.push(Sample { ts_ms: 1_000_000 + i * t, difficulty: d0 });
        }
        let now = 1_000_000.0 + 59.0 * t as f64;
        Chain { p, decay, hist, now_ms: now, last_real_ms: now, rng: Rng(seed), k: 0 }
    }
    fn window(&self) -> &[Sample] {
        let n = self.hist.len();
        &self.hist[n.saturating_sub(47)..]
    }
    /// mine one block while the hashrate is `mult(real_time_s)` x BASE_H; returns real interval.
    fn mine(&mut self, mult: &dyn Fn(f64) -> f64, style: Stamp, start_s: f64) -> Blk {
        self.k += 1;
        let parent_ts = self.hist.last().unwrap().ts_ms;
        let tss: Vec<u64> = self.hist.iter().map(|s| s.ts_ms).collect();
        let mtp = median_time_past(&tss);
        let fut = self.p.max_future_ms;
        let attacker_hi = style == Stamp::Attacker && self.k % 2 == 1;
        let attacker_lo = style == Stamp::Attacker && self.k % 2 == 0;
        let base = next_difficulty(&self.p, Algo::Cpu, self.window());
        loop {
            // stamp the miner would put in the header right now
            let stamp = if attacker_lo {
                (mtp + 1).max(parent_ts + 1)
            } else if attacker_hi {
                self.now_ms as u64 + fut
            } else {
                self.now_ms as u64
            };
            let d = match self.decay {
                Some(dc) => apply_stall_decay(base, stamp as i64 - parent_ts as i64, dc),
                None => base,
            }
            .max(1);
            let h = BASE_H * mult(self.now_ms / 1000.0 - start_s);
            let lam = h / d as f64 / 1000.0; // finds per ms
            let dt = (0.1 / lam).clamp(1.0, 1000.0);
            if self.rng.next() < 1.0 - (-lam * dt).exp() {
                // legal? (ts > MTP and ts <= now + max_future)
                if stamp > mtp && stamp <= self.now_ms as u64 + fut {
                    self.hist.push(Sample { ts_ms: stamp, difficulty: d });
                    let real = (self.now_ms - self.last_real_ms) / 1000.0;
                    self.last_real_ms = self.now_ms;
                    return Blk { real_s: real };
                }
            }
            self.now_ms += dt;
        }
    }
}

struct Stats {
    p50: f64,
    p95: f64,
    max: f64,
    mean: f64,
}
fn stats(v: &[f64]) -> Stats {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |x: f64| s[((s.len() - 1) as f64 * x) as usize];
    Stats { p50: q(0.5), p95: q(0.95), max: *s.last().unwrap(), mean: s.iter().sum::<f64>() / s.len() as f64 }
}
/// blocks until the rolling mean of 10 blocks is inside [5,20] s (None = never within `v`)
fn recovery(v: &[f64]) -> Option<usize> {
    for i in 10..=v.len() {
        let m: f64 = v[i - 10..i].iter().sum::<f64>() / 10.0;
        if (5.0..=20.0).contains(&m) {
            return Some(i);
        }
    }
    None
}

struct Variant {
    name: &'static str,
    max_down: u64,
    decay: Option<StallDecay>,
}

fn variants() -> Vec<Variant> {
    vec![
        Variant { name: "R0 current rule (down<=10%/block)", max_down: 10, decay: None },
        Variant { name: "R1 down<=50%/block", max_down: 50, decay: None },
        Variant { name: "R2 stall decay grace 120s half-life 40s, down<=10%", max_down: 10, decay: Some(StallDecay { grace_ms: 120_000, half_life_ms: 40_000 }) },
        Variant { name: "R3 stall decay grace 60s half-life 30s, down<=50%", max_down: 50, decay: Some(StallDecay { grace_ms: 60_000, half_life_ms: 30_000 }) },
        Variant { name: "R4 stall decay grace 30s half-life 20s, down<=50%", max_down: 50, decay: Some(StallDecay { grace_ms: 30_000, half_life_ms: 20_000 }) },
    ]
}

fn mk(v: &Variant, seed: u64) -> Chain {
    let mut p = PowParams::mainnet_final();
    p.max_down_pct = v.max_down;
    Chain::new(p, v.decay, seed)
}

fn main() {
    let seed: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20261222);
    let cap_s = 3.0 * 86400.0;
    println!("# retarget simulation (consensus-function model, not real mining) seed={seed} target=10 s");
    println!("| scenario | rule | blocks | p50 s | p95 s | max s | mean s | recovered in blocks | mean s after block 150 | note |");
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for v in variants() {
        // A: x1000 step up, hold 500 blocks (after 200 warm-up blocks at x1)
        {
            let mut c = mk(&v, seed);
            for _ in 0..200 {
                c.mine(&|_| 1.0, Stamp::Honest, 0.0);
            }
            let t0 = c.now_ms / 1000.0;
            let mut iv = vec![];
            for _ in 0..500 {
                iv.push(c.mine(&|_| 1000.0, Stamp::Honest, t0).real_s);
            }
            row("A x1000 up", v.name, &iv, "first 100 blocks after the step", &iv[..100.min(iv.len())]);
        }
        // B: x1000 equilibrium, then sudden exit to x1 (permanent)
        for (tag, st) in [("B x1000 exit", Stamp::Honest), ("D B + timestamp games", Stamp::Attacker)] {
            let mut c = mk(&v, seed + 1);
            for _ in 0..300 {
                c.mine(&|_| 1000.0, Stamp::Honest, 0.0);
            }
            let t0 = c.now_ms / 1000.0;
            let mut iv = vec![];
            let mut elapsed = 0.0;
            while iv.len() < 500 && elapsed < cap_s {
                let b = c.mine(&|_| 1.0, st, t0);
                elapsed += b.real_s;
                iv.push(b.real_s);
            }
            let first = iv[0];
            row(tag, v.name, &iv, &format!("first block after exit {:.0} s, total {:.1} h", first, elapsed / 3600.0), &iv);
        }
        // C: x100 oscillation every 50 blocks, 10 cycles
        {
            let mut c = mk(&v, seed + 2);
            for _ in 0..200 {
                c.mine(&|_| 1.0, Stamp::Honest, 0.0);
            }
            let mut iv = vec![];
            for cyc in 0..10 {
                let m = if cyc % 2 == 0 { 100.0 } else { 1.0 };
                let t0 = c.now_ms / 1000.0;
                for _ in 0..50 {
                    iv.push(c.mine(&|_| m, Stamp::Honest, t0).real_s);
                }
            }
            row("C x100 oscillation", v.name, &iv, "10 x 50 blocks", &iv);
        }
        // D2: constant hashrate x1, timestamp games vs honest: does the attacker mine faster than 10 s?
        {
            let mut a = mk(&v, seed + 3);
            let mut h = mk(&v, seed + 3);
            for _ in 0..200 {
                a.mine(&|_| 1.0, Stamp::Honest, 0.0);
                h.mine(&|_| 1.0, Stamp::Honest, 0.0);
            }
            let (ta, th) = (a.now_ms / 1000.0, h.now_ms / 1000.0);
            let mut ia = vec![];
            let mut ih = vec![];
            for _ in 0..2000 {
                ia.push(a.mine(&|_| 1.0, Stamp::Attacker, ta).real_s);
                ih.push(h.mine(&|_| 1.0, Stamp::Honest, th).real_s);
            }
            let (sa, sh) = (stats(&ia), stats(&ih));
            println!("| D2 steady x1 timestamp games | {} | 2000 | {:.1} | {:.1} | {:.1} | {:.2} | - | - | honest mean {:.2} s; attacker/honest = {:.3} (1.000 = no gain) |", v.name, sa.p50, sa.p95, sa.max, sa.mean, sh.mean, sa.mean / sh.mean);
        }
    }
}

fn row(tag: &str, name: &str, all: &[f64], note: &str, rec_src: &[f64]) {
    let s = stats(all);
    let r = recovery(rec_src).map(|n| n.to_string()).unwrap_or_else(|| "NEVER".into());
    let tail = if all.len() > 150 { stats(&all[150..]).mean } else { f64::NAN };
    println!("| {} | {} | {} | {:.1} | {:.1} | {:.0} | {:.1} | {} | {:.1} | {} |", tag, name, all.len(), s.p50, s.p95, s.max, s.mean, r, tail, note);
}
