//! Real Winterfell STARK for Veylon shielded transfers (proof system "veylon-stark-v2-rp128").
//!
//! Transparent, hash-based and post-quantum: FRI over BLAKE3 Merkle commitments, no trusted
//! setup. Field: p = 2^128 - 45*2^40 + 1 with a quadratic extension for the composition / DEEP
//! / FRI challenges.
//!
//! ## What the AIR enforces (Phase 2: full spend soundness)
//! For a transaction with n_in inputs and n_out outputs (1 <= n_in <= 4, 0 <= n_out <= 4), with
//! every hash being the Rescue-Prime permutation of crates/veylon-crypto/src/rescue.rs:
//! For every spent input i (public: nullifier nf_i, anchor):
//! 1. ownership: owner_tag = RP_own(ask, nk) with ask, nk private;
//! 2. nullifier: RP_nf(nk, rho) == nf_i (the same nk and rho as everywhere else: held in
//!    register columns that may only change at the start of an input slot);
//! 3. opening: inner = RP_inner(owner_tag, rho ; r) and cm = RP_cm(v, inner);
//! 4. membership: a 32-level Merkle path from cm to the public anchor, one RP_mkl compression
//!    per level, direction bits constrained boolean (b * (b - 1) = 0) and used to select
//!    (cur, sib) vs (sib, cur), so left/right ordering cannot be cheated.
//!
//! For every output j (public: cm_j): rho_j = RP_rho(nf_0, j) (faerie-gold protection),
//! inner_j = RP_inner(owner_j, rho_j ; r_j), cm_j = RP_cm(v_j, inner_j).
//! For every input and output value: 64-bit range check (16 nibbles = 64 boolean bits,
//! recomposed), and value conservation sum(in) == sum(out) + fee + public_out (at most 8
//! terms < 2^64, so the field identity equals the integer identity).
//! All public inputs (counts, fee, public_out, nullifiers, anchor, output cms, statement digest
//! incl. binding key hash) are absorbed into the Fiat-Shamir transcript (no replay).
//!
//! Not provided: zero-knowledge. Winterfell 0.13 does not mask the trace, so proofs may leak
//! witness information. Rescue-Prime parameters and this AIR await the T12 external audit.
//!
//! ## Trace layout (width 18, length 4096 = 256 cycles x 16 rows)
//! Every cycle is one Rescue-Prime permutation (15 rounds; row 15 holds the output). The
//! cycle schedule is FIXED: cycle 0 padding; 4 input slots of 37 cycles (NF, OWN, INNER1,
//! INNER2, CM, 32 x MERKLE); 4 output slots of 4 cycles (RHO, INNER1', INNER2, CM); padding.
//! Unused slots carry dummy data with no public assertions and zero balance weight. How each
//! cycle's initial state is wired to earlier outputs / registers is enforced at row 15 of the
//! previous cycle with full-length periodic selector columns.
//! Columns: s0..s5 state, b0..b3 nibble bits, acc, v, bal, bit (Merkle direction), r0..r3
//! registers (nk, rho of the current input).
use crate::{check_relation, InputWitness, ShieldedProofSystem, Statement, Witness, MAX_INPUTS, MAX_OUTPUTS};

pub const STARK_ID: &str = "veylon-stark-v2-rp128";
pub const NUM_CYCLES: usize = 256;

include!("stark_body.rs");
