//! Release benchmark of the WIDE (16-input) shielded-transfer STARK, next to the 4-input one (QIP-0039):
//!   cargo run --release -p veylon-proof --example wide_bench [runs]
use std::time::Instant;
use veylon_crypto::hash::{hash, random32};
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_crypto::merkle::TREE_DEPTH;
use veylon_proof::stark16::{security_bits, BLOWUP, FRI_FOLDING, GRINDING_BITS, NUM_QUERIES, TRACE_LEN, TRACE_WIDTH};
use veylon_proof::{InputWitness, ShieldedProofSystem, Stark16ProofSystem, StarkProofSystem, Statement, Witness};

fn fixture(in_vals: &[u64], out_vals: &[u64], fee: u64) -> (Statement, Witness) {
    let (ask, nk) = (random32(), random32());
    let tag = owner_tag(&ask, &nk);
    let mut tree = CommitmentTree::new();
    for k in 0..200u64 {
        tree.append(hash("decoy", &[&k.to_le_bytes()]));
    }
    let mut notes = vec![];
    for v in in_vals {
        let n = Note { value: *v, owner_tag: tag, rho: random32(), r: random32() };
        let pos = tree.append(n.commitment());
        notes.push((n, pos));
    }
    let anchor = tree.root();
    let mut inputs = vec![];
    let mut nfs = vec![];
    for (n, pos) in notes {
        nfs.push(n.nullifier(&nk));
        inputs.push(InputWitness { path: tree.path(pos).unwrap(), note: n, ask, nk });
    }
    let outputs: Vec<Note> = out_vals.iter().enumerate().map(|(j, v)| Note { value: *v, owner_tag: random32(), rho: derive_rho(&nfs[0], j as u32), r: random32() }).collect();
    let st = Statement { anchor, nullifiers: nfs, output_cms: outputs.iter().map(|o| o.commitment()).collect(), fee, public_out: 0, binding_pk_hash: random32() };
    (st, Witness { inputs, outputs })
}

fn main() {
    let runs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(50);
    println!("params: tree depth {TREE_DEPTH}, trace {TRACE_LEN}x{TRACE_WIDTH}, f128 + quadratic extension, blowup {BLOWUP}, queries {NUM_QUERIES}, grinding {GRINDING_BITS} bits, FRI folding {FRI_FOLDING}, BLAKE3-256 commitments, single thread, runs {runs}");
    let mk = |n: usize| -> (Vec<u64>, Vec<u64>) { let ins: Vec<u64> = (0..n).map(|i| 1_000_000 + i as u64).collect(); let t: u64 = ins.iter().sum(); (ins, vec![t / 2, t / 2 - 100]) };
    let mut cases: Vec<(String, bool, Vec<u64>, Vec<u64>)> = vec![];
    for (wide, n) in [(false, 1usize), (false, 4), (true, 1), (true, 4), (true, 5), (true, 8), (true, 16)] {
        let (i, o) = mk(n);
        cases.push((format!("{} {n}-in/2-out", if wide { "wide(v3)" } else { "old (v2)" }), wide, i, o));
    }
    for (name, wide, ins, outs) in cases {
        let fee = ins.iter().sum::<u64>() - outs.iter().sum::<u64>();
        let (st, w) = fixture(&ins, &outs, fee);
        let pr = |st: &Statement, w: &Witness| if wide { Stark16ProofSystem.prove(st, w) } else { StarkProofSystem.prove(st, w) };
        let vf = |st: &Statement, p: &[u8]| if wide { Stark16ProofSystem.verify(st, p) } else { StarkProofSystem.verify(st, p) };
        // warm-up (constants, allocator)
        let p = pr(&st, &w).unwrap();
        assert!(vf(&st, &p));
        let (mut tp, mut tv, mut size) = (vec![], vec![], 0usize);
        for _ in 0..runs {
            let t0 = Instant::now();
            let proof = pr(&st, &w).unwrap();
            tp.push(t0.elapsed().as_secs_f64() * 1e3);
            let t1 = Instant::now();
            assert!(vf(&st, &proof));
            tv.push(t1.elapsed().as_secs_f64() * 1e3);
            size = size.max(proof.len());
        }
        let avg = |v: &Vec<f64>| v.iter().sum::<f64>() / v.len() as f64;
        let mn = |v: &Vec<f64>| v.iter().cloned().fold(f64::MAX, f64::min);
        let mx = |v: &Vec<f64>| v.iter().cloned().fold(0.0, f64::max);
        let (conj, ldr, udr) = security_bits(&p).unwrap();
        println!("{name}: prove avg {:.2} ms (min {:.2}, max {:.2}) | verify avg {:.3} ms (min {:.3}, max {:.3}) | proof {} bytes (max over runs) | conjectured {} bits, proven LDR {} / UDR {} bits", avg(&tp), mn(&tp), mx(&tp), avg(&tv), mn(&tv), mx(&tv), size, conj, ldr, udr);
    }
}
