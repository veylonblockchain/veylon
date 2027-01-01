//! The shielded proof, timed on the device that opens the public numbers page. It builds a
//! made-up transfer in memory (no wallet, no keys of anyone), then proves and verifies it with
//! the same code the wallet uses. The page takes the time with the browser's own clock.

use veylon_crypto::hash::{hash, random32};
use veylon_crypto::merkle::TREE_DEPTH;
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_proof::{InputWitness, ShieldedProofSystem, Stark16ProofSystem, StarkProofSystem, StarkZk16ProofSystem, StarkZkProofSystem, Statement, Witness, MAX_INPUTS};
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

/// One prepared transfer: 1 to 16 notes in, two notes out, with or without zero-knowledge.
#[wasm_bindgen]
pub struct ShieldedBench {
    st: Statement,
    w: Witness,
    system: Box<dyn ShieldedProofSystem>,
}

#[wasm_bindgen]
impl ShieldedBench {
    /// The same choice of proof system the wallet makes: more than 4 inputs need the wide one.
    #[wasm_bindgen(constructor)]
    pub fn new(inputs: u32, zk: bool) -> ShieldedBench {
        let n = inputs.clamp(1, 16) as usize;
        let each = 1_000_000 / n as u64;
        let mut ins = vec![each; n];
        ins[0] += 1_000_000 - each * n as u64;
        let (st, w) = fixture(&ins, &[600_000, 300_000]);
        let system: Box<dyn ShieldedProofSystem> = match (zk, n > MAX_INPUTS) {
            (false, false) => Box::new(StarkProofSystem),
            (false, true) => Box::new(Stark16ProofSystem),
            (true, false) => Box::new(StarkZkProofSystem),
            (true, true) => Box::new(StarkZk16ProofSystem),
        };
        ShieldedBench { st, w, system }
    }

    /// The proof bytes, or an empty list if proving failed.
    pub fn prove(&self) -> Vec<u8> {
        self.system.prove(&self.st, &self.w).unwrap_or_default()
    }

    pub fn verify(&self, proof: &[u8]) -> bool {
        self.system.verify(&self.st, proof)
    }

    pub fn system(&self) -> String {
        format!("{} (tree depth {TREE_DEPTH})", self.system.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_and_verifies_all_shapes() {
        for (inputs, zk) in [(1, false), (2, false), (1, true), (2, true), (16, true)] {
            let b = ShieldedBench::new(inputs, zk);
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
