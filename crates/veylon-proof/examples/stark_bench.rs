//! Release benchmark for the shielded-transfer STARK:
//!   cargo run --release -p veylon-proof --example stark_bench [runs] [--zk]
//! --zk measures the zero-knowledge form (veylon-stark-v3-zk, QIP-0043).
use std::time::Instant;
use veylon_crypto::hash::{hash, random32};
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_crypto::merkle::TREE_DEPTH;
use veylon_proof::{stark, stark_zk, InputWitness, ShieldedProofSystem, StarkProofSystem, StarkZkProofSystem, Statement, Witness};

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
    let zk = std::env::args().any(|a| a == "--zk");
    let system: &dyn ShieldedProofSystem = if zk { &StarkZkProofSystem } else { &StarkProofSystem };
    let security_bits = if zk { stark_zk::security_bits } else { stark::security_bits };
    let (id, len, width, blowup, queries, grinding, folding) = if zk {
        (veylon_proof::STARK_ZK_ID, stark_zk::TRACE_LEN, stark_zk::TRACE_WIDTH, stark_zk::BLOWUP, stark_zk::NUM_QUERIES, stark_zk::GRINDING_BITS, stark_zk::FRI_FOLDING)
    } else {
        (veylon_proof::STARK_ID, stark::TRACE_LEN, stark::TRACE_WIDTH, stark::BLOWUP, stark::NUM_QUERIES, stark::GRINDING_BITS, stark::FRI_FOLDING)
    };
    println!("proof system {id}: tree depth {TREE_DEPTH}, trace {len}x{width}, f128 + quadratic extension, blowup {blowup}, queries {queries}, grinding {grinding} bits, FRI folding {folding}, BLAKE3-256 commitments, single thread, runs {runs}");
    for (name, ins, outs) in [("1-in/2-out", vec![1_000_000u64], vec![600_000u64, 300_000]), ("2-in/2-out", vec![700_000, 300_000], vec![650_000, 250_000]), ("4-in/4-out", vec![4, 5, 6, 1_000_000], vec![1, 2, 3, 900_000])] {
        let fee = ins.iter().sum::<u64>() - outs.iter().sum::<u64>();
        let (st, w) = fixture(&ins, &outs, fee);
        // warm-up (constants, allocator)
        let p = system.prove(&st, &w).unwrap();
        assert!(system.verify(&st, &p));
        let (mut tp, mut tv, mut size) = (vec![], vec![], 0usize);
        for _ in 0..runs {
            let t0 = Instant::now();
            let proof = system.prove(&st, &w).unwrap();
            tp.push(t0.elapsed().as_secs_f64() * 1e3);
            let t1 = Instant::now();
            assert!(system.verify(&st, &proof));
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
