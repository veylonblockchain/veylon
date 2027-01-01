//! Proof-system interface for shielded transfers.
//!
//! `ShieldedProofSystem` is the seam between wallets (prove) and consensus (verify). Consensus
//! accepts four real Winterfell STARKs (FRI + BLAKE3, no trusted setup), all enforcing the same
//! relation as `check_relation` in-circuit (membership, nullifier, ownership, opening, rho,
//! ranges, balance):
//!
//! * `stark` ("veylon-stark-v2-rp128", up to 4 inputs) and `stark16` (up to 16, QIP-0039): not
//!   zero-knowledge; always valid.
//! * `stark_zk` ("veylon-stark-v3-zk") and `stark_zk16` ("veylon-stark-v3-zk-in16"): the same
//!   circuits with witness hiding; valid only while the miners' vote `shielded-zk` is active and
//!   `shielded-zk-off` is not (QIP-0043). The hiding argument and its limits: stark_zk.rs and
//!   docs/REAL-STARK-PLAN.md. No external audit.
//! The former hash-only placeholder proof was removed in T5.
//!
//! `stark_demo` contains a small toy winterfell STARK kept as a toolchain smoke test.
#![forbid(unsafe_code)]
use veylon_crypto::hash::{hash, H256};
use veylon_crypto::merkle::MerklePath;
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_types::{binding_pk_hash, ShieldedBundle};
use std::collections::HashSet;

mod framing;
pub mod salted;
pub mod stark;
pub mod stark16;
pub mod stark_zk;
pub mod stark_zk16;
#[cfg(feature = "stark-demo")]
pub mod stark_demo;

pub use stark::{StarkProofSystem, STARK_ID};
pub use stark16::{Stark16ProofSystem, STARK_ID as STARK16_ID};
pub use stark_zk::{StarkZkProofSystem, STARK_ID as STARK_ZK_ID};
pub use stark_zk16::{StarkZk16ProofSystem, STARK_ID as STARK_ZK16_ID};

/// Public inputs of the shielded-transfer relation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub anchor: H256,
    pub nullifiers: Vec<H256>,
    pub output_cms: Vec<H256>,
    pub fee: u64,
    pub public_out: u64,
    pub binding_pk_hash: H256,
}

impl Statement {
    pub fn from_bundle(b: &ShieldedBundle) -> Self {
        Statement {
            anchor: b.anchor,
            nullifiers: b.nullifiers.clone(),
            output_cms: b.output_cms(),
            fee: b.fee,
            public_out: b.public_out,
            binding_pk_hash: binding_pk_hash(&b.binding_pk),
        }
    }
    pub fn digest(&self) -> H256 {
        hash(
            "veylon.statement.v0",
            &[
                &self.anchor,
                &self.nullifiers.concat(),
                &self.output_cms.concat(),
                &self.fee.to_le_bytes(),
                &self.public_out.to_le_bytes(),
                &self.binding_pk_hash,
            ],
        )
    }
}

#[derive(Clone, Debug)]
pub struct InputWitness {
    pub note: Note,
    pub path: MerklePath,
    pub ask: H256,
    pub nk: H256,
}

#[derive(Clone, Debug)]
pub struct Witness {
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
}

pub trait ShieldedProofSystem {
    fn id(&self) -> &'static str;
    fn prove(&self, st: &Statement, w: &Witness) -> Result<Vec<u8>, String>;
    fn verify(&self, st: &Statement, proof: &[u8]) -> bool;
}

pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 4;
/// Inputs per transaction of the wide scheme (`stark16`, QIP-0039).
pub const MAX_INPUTS_WIDE: usize = 16;

/// The relation R(statement, witness) a real STARK circuit must enforce.
pub fn check_relation(st: &Statement, w: &Witness) -> Result<(), String> {
    check_relation_cap(st, w, MAX_INPUTS)
}

/// The same relation with an explicit cap on the number of inputs (4 for `stark`, 16 for `stark16`).
pub fn check_relation_cap(st: &Statement, w: &Witness, max_inputs: usize) -> Result<(), String> {
    if w.inputs.is_empty() || w.inputs.len() > max_inputs || w.inputs.len() != st.nullifiers.len() {
        return Err("bad input count".into());
    }
    if w.outputs.len() > MAX_OUTPUTS || w.outputs.len() != st.output_cms.len() {
        return Err("bad output count".into());
    }
    let mut seen = HashSet::new();
    let mut sum_in: u128 = 0;
    for (i, inp) in w.inputs.iter().enumerate() {
        if owner_tag(&inp.ask, &inp.nk) != inp.note.owner_tag {
            return Err(format!("input {i}: not owner"));
        }
        let cm = inp.note.commitment();
        if inp.path.compute_root(&cm) != Some(st.anchor) {
            return Err(format!("input {i}: merkle path does not match anchor"));
        }
        let nf = inp.note.nullifier(&inp.nk);
        if nf != st.nullifiers[i] || !seen.insert(nf) {
            return Err(format!("input {i}: bad/duplicate nullifier"));
        }
        sum_in += inp.note.value as u128;
    }
    let mut sum_out: u128 = st.fee as u128 + st.public_out as u128;
    for (j, o) in w.outputs.iter().enumerate() {
        if o.commitment() != st.output_cms[j] {
            return Err(format!("output {j}: commitment mismatch"));
        }
        if o.rho != derive_rho(&st.nullifiers[0], j as u32) {
            return Err(format!("output {j}: rho not derived from first nullifier"));
        }
        sum_out += o.value as u128;
    }
    if sum_in != sum_out {
        return Err(format!("value not balanced: in {sum_in} != out {sum_out}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_zk;
#[cfg(test)]
mod tests_wide;
