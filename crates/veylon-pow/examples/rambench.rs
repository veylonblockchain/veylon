//! cargo run --release -p veylon-pow --example rambench -- [mainnet|devnet] [threads]
use veylon_pow::ram::*;
use std::sync::Arc;
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let p = match a.get(1).map(|s| s.as_str()) {
        Some("devnet") => RamParams::devnet(),
        // same walk, dataset small enough to sit in L2 cache: isolates the compute cost per access
        Some("incache") => RamParams { cache_mib: 1, dataset_mib: 1, ..RamParams::mainnet() },
        _ => RamParams::mainnet(),
    };
    let threads: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    println!("params: cache {} MiB, dataset {} MiB, {} accesses, state read every {}", p.cache_mib, p.dataset_mib, p.accesses, p.state_every);
    let t = Instant::now();
    let c = Arc::new(Cache::new(&[42; 32], &p));
    println!("cache build (1 thread): {:.2?}", t.elapsed());
    let state: Arc<Vec<[u8; 32]>> = Arc::new((0..1_000_000u32).map(|i| blake3::hash(&i.to_le_bytes()).into()).collect());
    let light = RamInput { src: Arc::new(Source::Light(c.clone())), state: state.clone() };
    let t = Instant::now();
    let n = 50;
    for i in 0..n { hash(&p, &light, &[1; 32], i); }
    println!("light-mode verify: {:.2?} per hash (RAM = cache only)", t.elapsed() / n as u32);
    let t = Instant::now();
    let d = Arc::new(Dataset::new(&c, &p, threads));
    println!("dataset build ({threads} threads): {:.2?} ({} MiB)", t.elapsed(), d.bytes() >> 20);
    let full = RamInput { src: Arc::new(Source::Full(d)), state };
    assert_eq!(hash(&p, &full, &[1; 32], 3), hash(&p, &light, &[1; 32], 3));
    for th in [1usize, threads] {
        let t = Instant::now();
        let per = 20_000u64;
        std::thread::scope(|s| {
            for k in 0..th {
                let full = full.clone();
                let p = p.clone();
                s.spawn(move || { for i in 0..per { hash(&p, &full, &[2; 32], (k as u64) << 40 | i); } });
            }
        });
        let el = t.elapsed().as_secs_f64();
        println!("fast-mode mining, {th} thread(s): {:.0} H/s total ({:.0} H/s per thread, {:.1} us/hash)", (per * th as u64) as f64 / el, per as f64 / el, el * 1e6 / per as f64);
    }
}
