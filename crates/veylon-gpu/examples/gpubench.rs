//! cargo run --release -p veylon-gpu --example gpubench -- [mainnet|devnet] [batch]
use veylon_pow::ram::*;
use std::sync::Arc;
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let p = if a.get(1).map(|s| s.as_str()) == Some("mainnet") { RamParams::mainnet() } else { RamParams::devnet() };
    let batch: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(16384);
    let c = Arc::new(Cache::new(&[1; 32], &p));
    let d = Arc::new(Dataset::new(&c, &p, 8));
    let state: Vec<[u8; 32]> = (0..100_000u32).map(|i| blake3::hash(&i.to_le_bytes()).into()).collect();
    let mut g = veylon_gpu::GpuMiner::new(&p, &d, &state, batch, 0).expect("OpenCL");
    println!("device: {}  dataset {} MiB  batch {batch}", g.device_name, d.bytes() >> 20);
    g.search(&[0; 32], 0, u64::MAX).unwrap();
    let t = Instant::now();
    let rounds = 5;
    for r in 0..rounds { g.search(&[0; 32], (r as u64 + 1) * batch as u64, u64::MAX).unwrap(); }
    let el = t.elapsed().as_secs_f64();
    println!("OpenCL qv-ram-v1: {:.0} H/s", (rounds * batch) as f64 / el);
}
