//! Zero-knowledge Winterfell STARK for Veylon shielded transfers (proof system
//! "veylon-stark-v3-zk"). Mainnet v2.0.0 genesis enables shielded transactions (owner decision 2026-12-12, no external audit).
//!
//! Same relation and same Rescue-Prime circuit as "veylon-stark-v2-rp128" (stark.rs), plus
//! witness hiding built INSIDE the AIR, because winterfell 0.13's Prover/verifier has no native
//! zero-knowledge mode (no trace randomizer rows, no composition / DEEP masking polynomial,
//! unsalted Merkle leaves). See docs/REAL-STARK-PLAN.md for the full argument and its limits.
//!
//! 1. Free randomizer rows: every constraint except the cycle wiring is multiplied by a public
//!    full-length selector 'act' that is 1 only on the active cycles 1..=164 (rows 16..2639).
//!    The 1472 padding rows (cycle 0 and cycles 165..255) are therefore unconstrained and are
//!    filled with fresh uniform field elements in EVERY column (except the 5 cells of row 2640
//!    that the last active transition pins: BAL and the 4 registers). The balance assertions
//!    move to rows 16 and 2640. For any set of k <= 1400 evaluation points outside the trace
//!    domain, the map (random cells) -> (column evaluations) is a Cauchy matrix, hence full rank,
//!    so trace openings (28 queries, OOD z and z*g, and the neighbour rows the composition
//!    openings depend on) are uniform and independent of the witness.
//! 2. Composition masking: columns M1..M4 are uniform random and W = sum_k a_k^4 * M_k row by
//!    row (a_k: public pseudo-random full-length periodic columns). The degree-5 constraint
//!    sum_k a_k^4 M_k - W = 0 adds alpha * Q(M) to the composition polynomial, where Q is a
//!    linear function of 4*4096 random field elements of degree <= 16380, i.e. it spans the
//!    whole 4-segment composition space: the opened segment values h_i(x_q), h_i(z) are masked.
//! 3. DEEP / FRI masking: column M0 is uniform random and unconstrained; its DEEP terms add a
//!    uniformly random polynomial of degree <= n-2 to the FRI input, so FRI layer values and the
//!    remainder are independent of the witness.
//! 4. Salted Merkle commitments (salted.rs): leaf = BLAKE3(row_digest || 32-byte OS-RNG salt).
//! 5. Every proof uses fresh OS randomness: proofs of the same statement never repeat.
//!
//! Honest limits: (2) and the extension-field part of (1) rest on generic full-rank arguments,
//! not on a machine-checked or peer-reviewed proof; the ZK is honest-verifier statistical ZK in
//! the random-oracle model as sketched in REAL-STARK-PLAN.md, pending the T12 external audit.
//! Public inputs (n_in, n_out, fee, public_out, nullifiers, anchor, output commitments) are
//! public by design and are not hidden.
use crate::{check_relation, InputWitness, ShieldedProofSystem, Statement, Witness, MAX_INPUTS, MAX_OUTPUTS};
pub use crate::stark::PubInputs;

pub const STARK_ID: &str = "veylon-stark-v3-zk";
pub const NUM_CYCLES: usize = 256;

/// 128 bits conjectured, 75 proven (list decoding), 45 proven (unique decoding).
pub const NUM_QUERIES: usize = 28;
pub const BLOWUP: usize = 16;
pub const GRINDING_BITS: u32 = 20;
pub const FRI_FOLDING: usize = 8;
pub const FRI_REMAINDER_MAX_DEGREE: usize = 127;

include!("stark_zk_body.rs");
