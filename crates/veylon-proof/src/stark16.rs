//! Wide variant of the production STARK: up to 16 inputs per transaction (proof system
//! "veylon-stark-v3-in16-rp128", QIP-0039).
//!
//! Exactly the same AIR, field, hash, FRI options and security level as `stark.rs`
//! (they share one source file, `stark_body.rs`). The only differences:
//! * the fixed cycle schedule has 16 input slots of 37 cycles + 4 output slots of 4 cycles + padding
//!   = 609 used cycles, so the trace is 1024 cycles x 16 rows = 16384 rows (4x longer);
//! * the relation check allows 1..=16 inputs (`check_relation_cap`);
//! * consensus accepts it only from the activation height of QIP-0039 (veylon_types::wide).
//! A transaction with 4 or fewer inputs keeps using `stark.rs` (cheaper to prove); the wider
//! scheme is for consolidating many small notes and for paying large amounts in one transaction.
use crate::{check_relation_cap, InputWitness, ShieldedProofSystem, Statement, Witness, MAX_OUTPUTS};

/// Inputs per transaction in this scheme (not the crate-wide default of 4).
pub const MAX_INPUTS: usize = 16;
pub const STARK_ID: &str = "veylon-stark-v3-in16-rp128";
pub const NUM_CYCLES: usize = 1024;

fn check_relation(st: &Statement, w: &Witness) -> Result<(), String> {
    check_relation_cap(st, w, MAX_INPUTS)
}

include!("stark_body.rs");

/// Name used by wallets and consensus for this scheme.
pub use self::StarkProofSystem as Stark16ProofSystem;
