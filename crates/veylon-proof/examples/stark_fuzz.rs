//! Single-bit-flip fuzz of the STARK verifier on a real proof:
//!   cargo run --release -p veylon-proof --example stark_fuzz [sample N | all | info]
//! 'sample N' (default N = 20000) flips N pseudo-random bits; 'all' flips every bit.
use veylon_crypto::hash::random32;
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_proof::{InputWitness, ShieldedProofSystem, StarkProofSystem, Statement, Witness};
use std::io::Write;
fn main() {
    let (ask, nk) = (random32(), random32());
    let mut tree = CommitmentTree::new();
    let n = Note { value: 1000, owner_tag: owner_tag(&ask, &nk), rho: random32(), r: random32() };
    let pos = tree.append(n.commitment());
    let nf = n.nullifier(&nk);
    let o = Note { value: 900, owner_tag: random32(), rho: derive_rho(&nf, 0), r: random32() };
    let st = Statement { anchor: tree.root(), nullifiers: vec![nf], output_cms: vec![o.commitment()], fee: 100, public_out: 0, binding_pk_hash: random32() };
    let w = Witness { inputs: vec![InputWitness { path: tree.path(pos).unwrap(), note: n, ask, nk }], outputs: vec![o] };
    let proof = StarkProofSystem.prove(&st, &w).unwrap();
    let panics = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pc = panics.clone();
    std::panic::set_hook(Box::new(move |i| { pc.fetch_add(1, std::sync::atomic::Ordering::SeqCst); eprintln!("caught panic inside winterfell: {i}"); }));
    println!("len {}", proof.len());
    let pr = winterfell::Proof::from_bytes(&proof).unwrap();
    use winter_utils::Serializable;
    println!("ctx len {} commitments len {}", pr.context.to_bytes().len(), pr.commitments.to_bytes().len());
    println!("bytes 30..48 {:?}", &proof[30..48]);
    if std::env::args().nth(1).as_deref() == Some("info") { return; }
    let mode = std::env::args().nth(1).unwrap_or_else(|| "sample".into());
    if mode == "sample" {
        let n: usize = std::env::args().nth(2).and_then(|x| x.parse().ok()).unwrap_or(20000);
        let mut seed = random32();
        let t0 = std::time::Instant::now();
        for _ in 0..n {
            seed = veylon_crypto::hash::hash("fuzz", &[&seed]);
            let bitpos = (u64::from_le_bytes(seed[..8].try_into().unwrap()) as usize) % (proof.len() * 8);
            let mut p = proof.clone();
            p[bitpos / 8] ^= 1 << (bitpos % 8);
            assert!(!StarkProofSystem.verify(&st, &p));
        }
        println!("sample: {n} random single-bit flips rejected in {:.1} s; panics caught inside winterfell: {}", t0.elapsed().as_secs_f64(), panics.load(std::sync::atomic::Ordering::SeqCst));
        return;
    }
    for pos in 0..proof.len() {
        for bit in 0..8 {
            let mut p = proof.clone();
            p[pos] ^= 1 << bit;
            if bit == 0 && pos % 4096 == 0 { print!("\r{pos} "); std::io::stdout().flush().unwrap(); }

            assert!(!StarkProofSystem.verify(&st, &p));
        }
    }
    println!("\nall {} single-bit flips rejected; panics caught inside winterfell: {}", proof.len() * 8, panics.load(std::sync::atomic::Ordering::SeqCst));
}
