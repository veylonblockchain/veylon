//! Zero-knowledge form of the wide (16-input, QIP-0039) shielded STARK, proof system
//! "veylon-stark-v3-zk-in16". Same AIR, masking and FRI options as stark_zk.rs (one shared
//! source, stark_zk_body.rs); only the number of input slots and the trace length differ.
use crate::{check_relation_cap, InputWitness, ShieldedProofSystem, Statement, Witness, MAX_OUTPUTS};
pub use crate::stark16::PubInputs;

/// Inputs per transaction in this scheme.
pub const MAX_INPUTS: usize = 16;
pub const STARK_ID: &str = "veylon-stark-v3-zk-in16";
pub const NUM_CYCLES: usize = 1024;

fn check_relation(st: &Statement, w: &Witness) -> Result<(), String> {
    check_relation_cap(st, w, MAX_INPUTS)
}

/// Fewer, larger-blowup queries than the 2-input form: the wide trace opens more data per query.
pub const NUM_QUERIES: usize = 22;
pub const BLOWUP: usize = 32;
pub const GRINDING_BITS: u32 = 20;
pub const FRI_FOLDING: usize = 8;
pub const FRI_REMAINDER_MAX_DEGREE: usize = 255;

include!("stark_zk_body.rs");

/// Name used by wallets and consensus for this scheme.
pub use self::StarkZkProofSystem as StarkZk16ProofSystem;
