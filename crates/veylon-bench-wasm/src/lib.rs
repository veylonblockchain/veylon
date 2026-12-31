//! The shielded proof, timed on the device that opens the public numbers page. It builds a
//! made-up transfer in memory (no wallet, no keys of anyone), then proves and verifies it with
//! the same code the wallet uses. The page takes the time with the browser's own clock.

use veylon_crypto::hash::{hash, random32};
use veylon_crypto::merkle::TREE_DEPTH;
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_proof::{InputWitness, ShieldedProofSystem, StarkProofSystem, Statement, Witness};
use wasm_bindgen::prelude::*;

fn fixture(in_vals: &[u64], out_vals: &[u64]) -> (Statement, Witness) {
    let (ask, nk) = (random32(), random32());
    let tag = owner_tag(&ask, &nk);
    let mut tree = CommitmentTree::new();
    for k in 0..200u64 {
        tree.append(hash("decoy", &[&k.to_le_bytes()]));
    }
    let notes: Vec<(Note, _)> = in_vals
        .iter()
        .map(|v| {
            let n = Note { value: *v, owner_tag: tag, rho: random32(), r: random32() };
            let pos = tree.append(n.commitment());
            (n, pos)
        })
        .collect();
    let anchor = tree.root();
    let mut inputs = vec![];
    let mut nfs = vec![];
    for (n, pos) in notes {
        nfs.push(n.nullifier(&nk));
        inputs.push(InputWitness { path: tree.path(pos).expect("appended above"), note: n, ask, nk });
    }
    let outputs: Vec<Note> = out_vals
        .iter()
        .enumerate()
        .map(|(j, v)| Note { value: *v, owner_tag: random32(), rho: derive_rho(&nfs[0], j as u32), r: random32() })
        .collect();
    let fee = in_vals.iter().sum::<u64>() - out_vals.iter().sum::<u64>();
    let st = Statement {
        anchor,
        nullifiers: nfs,
        output_cms: outputs.iter().map(|o| o.commitment()).collect(),
        fee,
        public_out: 0,
        binding_pk_hash: random32(),
    };
    (st, Witness { inputs, outputs })
}

/// One prepared transfer: `inputs` notes in (1 or 2), two notes out.
#[wasm_bindgen]
pub struct ShieldedBench {
    st: Statement,
    w: Witness,
}

#[wasm_bindgen]
impl ShieldedBench {
    #[wasm_bindgen(constructor)]
    pub fn new(inputs: u32) -> ShieldedBench {
        let ins: &[u64] = if inputs >= 2 { &[700_000, 300_000] } else { &[1_000_000] };
        let (st, w) = fixture(ins, &[600_000, 300_000]);
        ShieldedBench { st, w }
    }

    /// The proof bytes, or an empty list if proving failed.
    pub fn prove(&self) -> Vec<u8> {
        StarkProofSystem.prove(&self.st, &self.w).unwrap_or_default()
    }

    pub fn verify(&self, proof: &[u8]) -> bool {
        StarkProofSystem.verify(&self.st, proof)
    }

    pub fn system() -> String {
        format!("{} (tree depth {TREE_DEPTH})", StarkProofSystem.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_and_verifies_both_shapes() {
        for inputs in [1, 2] {
            let b = ShieldedBench::new(inputs);
            let p = b.prove();
            assert!(p.len() > 10_000, "a real proof, got {} bytes", p.len());
            assert!(b.verify(&p));
            let mut bad = p.clone();
            let i = bad.len() / 2;
            bad[i] ^= 1;
            assert!(!b.verify(&bad), "a changed proof must be refused");
        }
    }
}
