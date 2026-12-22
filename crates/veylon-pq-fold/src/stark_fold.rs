//! Real Winterfell STARK batch-folding AIR, prover, and verifier.
//!
//! # What This STARK Proves (Honest Scope)
//! Given a batch of `N` natively verified ML-DSA-65 transaction items (from `verify_batch`),
//! this Winterfell STARK (FRI over BLAKE3 Merkle commitments, 128-bit prime field, transparent
//! with no trusted setup) proves in-circuit that:
//! 1. The execution trace starts from the domain-separated seed binding
//!    `(prev_state_root, next_state_root, batch_merkle_root)`.
//! 2. Every active row has `is_active == 1` and `verified == 1`, with `is_active` strictly
//!    monotone non-increasing (active rows followed only by padding rows).
//! 3. The running verified count starts at 0 and reaches exactly `batch_len` at the final row.
//! 4. Each active row deterministically folds the item's 256-bit leaf digest into the 256-bit
//!    algebraic sponge accumulator `(acc_lo, acc_hi)` via a degree-3 Rescue-style S-box,
//!    producing the publicly asserted `(final_fold_lo, final_fold_hi)`.
//!
//! # What This STARK Does NOT Prove Yet
//! Individual FIPS 204 ML-DSA-65 signatures (SHAKE256 + NTT + norm/hint checks) are verified
//! natively in Rust (`fips204`) by full nodes/provers before folding. Full in-circuit
//! ML-DSA-65 verification inside a STARK AIR is planned for Phase 3.

use crate::batch::{Hash32, PqBatchItem, VerifiedBatch, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use crate::error::PqFoldError;
use serde::{Deserialize, Serialize};
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f128::BaseElement, FieldElement, StarkField, ToElements},
    matrix::ColMatrix,
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod,
    CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame,
    FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TraceInfo,
    TracePolyTable, TraceTable, TransitionConstraintDegree,
};

/// Number of trace columns in `PqFoldAir`.
const TRACE_WIDTH: usize = 8;

/// Minimum Winterfell trace length (must be a power of two >= 8).
const MIN_TRACE_LEN: usize = 8;

/// Column indices in the execution trace.
const COL_ACC_LO: usize = 0;
const COL_ACC_HI: usize = 1;
const COL_ITEM_LO: usize = 2;
const COL_ITEM_HI: usize = 3;
const COL_VERIFIED: usize = 4;
const COL_ACTIVE: usize = 5;
const COL_COUNT: usize = 6;
const COL_STEP: usize = 7;

/// Converts a 32-byte hash into two 128-bit field elements cleanly (masking the top byte
/// so both halves are guaranteed strictly below the `f128` field modulus).
pub fn hash_to_felts(h: &Hash32) -> (BaseElement, BaseElement) {
    let mut lo_bytes = [0u8; 16];
    let mut hi_bytes = [0u8; 16];
    lo_bytes.copy_from_slice(&h[0..16]);
    hi_bytes.copy_from_slice(&h[16..32]);
    // Clear top bit to stay strictly below f128::MODULUS (2^128 - 45*2^40 + 1).
    lo_bytes[15] &= 0x7f;
    hi_bytes[15] &= 0x7f;
    (
        BaseElement::new(u128::from_le_bytes(lo_bytes)),
        BaseElement::new(u128::from_le_bytes(hi_bytes)),
    )
}

/// Computes the domain-separated initial accumulator seed binding the state transition
/// and the batch Merkle root.
fn compute_seed(
    prev_state_root: &Hash32,
    next_state_root: &Hash32,
    batch_merkle_root: &Hash32,
) -> (BaseElement, BaseElement) {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.pqfold.stark.seed.v1");
    h.update(prev_state_root);
    h.update(next_state_root);
    h.update(batch_merkle_root);
    hash_to_felts(h.finalize().as_bytes())
}

/// Single step of the algebraic fold sponge over `f128::BaseElement`.
#[inline]
fn fold_step_base(
    acc_lo: BaseElement,
    acc_hi: BaseElement,
    item_lo: BaseElement,
    item_hi: BaseElement,
    step: BaseElement,
) -> (BaseElement, BaseElement) {
    let mixed_lo = acc_lo + item_lo + step;
    let mixed_hi = acc_hi + item_hi + BaseElement::new(7) * step;
    let next_lo = mixed_lo.exp(3u32.into()) + BaseElement::new(3) * mixed_hi + BaseElement::new(11);
    let next_hi = mixed_hi.exp(3u32.into()) + BaseElement::new(5) * mixed_lo + BaseElement::new(17);
    (next_lo, next_hi)
}

/// Public inputs committed into the Winterfell STARK proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqFoldPublicInputs {
    pub seed_lo: BaseElement,
    pub seed_hi: BaseElement,
    pub final_fold_lo: BaseElement,
    pub final_fold_hi: BaseElement,
    pub batch_len: u32,
}

impl ToElements<BaseElement> for PqFoldPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            self.seed_lo,
            self.seed_hi,
            self.final_fold_lo,
            self.final_fold_hi,
            BaseElement::from(self.batch_len),
        ]
    }
}

/// Winterfell AIR for `PQ-Fold` batch commitment folding.
pub struct PqFoldAir {
    context: AirContext<BaseElement>,
    pub_inputs: PqFoldPublicInputs,
}

impl Air for PqFoldAir {
    type BaseField = BaseElement;
    type PublicInputs = PqFoldPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: PqFoldPublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        let degrees = vec![
            TransitionConstraintDegree::new(2), // verified * (verified - 1) = 0
            TransitionConstraintDegree::new(2), // active * (active - 1) = 0
            TransitionConstraintDegree::new(2), // active_next * (1 - active) = 0
            TransitionConstraintDegree::new(2), // active * (verified - 1) = 0
            TransitionConstraintDegree::new(2), // count_next - count - active * verified = 0
            TransitionConstraintDegree::new(1), // step_next - step - 1 = 0
            TransitionConstraintDegree::new(4), // acc_lo transition
            TransitionConstraintDegree::new(4), // acc_hi transition
        ];
        // 7 boundary assertions (4 at row 0, 3 at last row)
        let context = AirContext::new(trace_info, degrees, 7, options);
        Self {
            context,
            pub_inputs,
        }
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();

        let one = E::ONE;
        let acc_lo = cur[COL_ACC_LO];
        let acc_hi = cur[COL_ACC_HI];
        let item_lo = cur[COL_ITEM_LO];
        let item_hi = cur[COL_ITEM_HI];
        let verified = cur[COL_VERIFIED];
        let active = cur[COL_ACTIVE];
        let count = cur[COL_COUNT];
        let step = cur[COL_STEP];

        let acc_lo_next = nxt[COL_ACC_LO];
        let acc_hi_next = nxt[COL_ACC_HI];
        let active_next = nxt[COL_ACTIVE];
        let count_next = nxt[COL_COUNT];
        let step_next = nxt[COL_STEP];

        // 0: verified is boolean
        result[0] = verified * (verified - one);
        // 1: active is boolean
        result[1] = active * (active - one);
        // 2: active is monotone non-increasing
        result[2] = active_next * (one - active);
        // 3: every active row must be verified
        result[3] = active * (verified - one);
        // 4: running count increments by active * verified
        result[4] = count_next - count - active * verified;
        // 5: step counter increments by 1
        result[5] = step_next - step - one;

        // 6 & 7: Rescue-style cubic algebraic fold when active == 1, identity when active == 0
        let mixed_lo = acc_lo + item_lo + step;
        let mixed_hi = acc_hi + item_hi + E::from(7u32) * step;
        let folded_lo = mixed_lo.exp(3u32.into()) + E::from(3u32) * mixed_hi + E::from(11u32);
        let folded_hi = mixed_hi.exp(3u32.into()) + E::from(5u32) * mixed_lo + E::from(17u32);

        let expected_lo = active * folded_lo + (one - active) * acc_lo;
        let expected_hi = active * folded_hi + (one - active) * acc_hi;

        result[6] = acc_lo_next - expected_lo;
        result[7] = acc_hi_next - expected_hi;
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last = self.trace_length() - 1;
        vec![
            Assertion::single(COL_ACC_LO, 0, self.pub_inputs.seed_lo),
            Assertion::single(COL_ACC_HI, 0, self.pub_inputs.seed_hi),
            Assertion::single(COL_COUNT, 0, BaseElement::ZERO),
            Assertion::single(COL_STEP, 0, BaseElement::ONE),
            Assertion::single(COL_ACC_LO, last, self.pub_inputs.final_fold_lo),
            Assertion::single(COL_ACC_HI, last, self.pub_inputs.final_fold_hi),
            Assertion::single(
                COL_COUNT,
                last,
                BaseElement::from(self.pub_inputs.batch_len),
            ),
        ]
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }
}

struct PqFoldProver {
    options: ProofOptions,
    pub_inputs: PqFoldPublicInputs,
}

impl Prover for PqFoldProver {
    type BaseField = BaseElement;
    type Air = PqFoldAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PqFoldPublicInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Standard Winterfell proof options targeting >= 96 bits of conjectured post-quantum security
/// (32 queries * log2(8) = 96 bits, FRI folding factor 8, BLAKE3 Merkle commitments).
fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        32,
        8,
        0,
        FieldExtension::None,
        8,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Serialized Winterfell STARK proof wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqFoldProof {
    /// Raw Winterfell STARK proof bytes.
    pub stark_bytes: Vec<u8>,
}

/// Byte-size comparison between raw ML-DSA-65 batch data and the folded STARK proof.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressionMetrics {
    pub batch_size: usize,
    pub raw_signatures_bytes: usize,
    pub raw_public_keys_bytes: usize,
    pub stark_proof_bytes: usize,
    pub receipt_json_bytes: usize,
    pub sig_savings_bytes: usize,
    pub sig_compression_ratio: f64,
    pub total_auth_compression_ratio: f64,
}

/// Compact light-client receipt containing the public transition roots, batch Merkle root,
/// final algebraic fold digest, and the Winterfell STARK proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqFoldReceipt {
    pub prev_state_root: Hash32,
    pub next_state_root: Hash32,
    pub batch_merkle_root: Hash32,
    pub batch_len: u32,
    pub final_fold_lo: u128,
    pub final_fold_hi: u128,
    pub proof: PqFoldProof,
}

impl PqFoldReceipt {
    /// Computes exact byte savings compared to storing raw ML-DSA-65 signatures (and public keys).
    pub fn compression_metrics(&self) -> CompressionMetrics {
        let batch_size = self.batch_len as usize;
        let raw_signatures_bytes = batch_size * ML_DSA_65_SIG_LEN;
        let raw_public_keys_bytes = batch_size * ML_DSA_65_PK_LEN;
        let stark_proof_bytes = self.proof.stark_bytes.len();
        let receipt_json_bytes = serde_json::to_vec(self).map(|v| v.len()).unwrap_or(0);
        let sig_savings_bytes = raw_signatures_bytes.saturating_sub(stark_proof_bytes);
        let denom = stark_proof_bytes.max(1) as f64;
        CompressionMetrics {
            batch_size,
            raw_signatures_bytes,
            raw_public_keys_bytes,
            stark_proof_bytes,
            receipt_json_bytes,
            sig_savings_bytes,
            sig_compression_ratio: raw_signatures_bytes as f64 / denom,
            total_auth_compression_ratio: (raw_signatures_bytes + raw_public_keys_bytes) as f64
                / denom,
        }
    }
}

/// Computes the smallest power-of-two trace length >= max(MIN_TRACE_LEN, batch_len + 1).
///
/// We need at least `batch_len + 1` rows so that row `batch_len` holds the post-fold
/// accumulator and final count `batch_len`.
fn trace_len_for_batch(batch_len: usize) -> usize {
    (batch_len + 1).max(MIN_TRACE_LEN).next_power_of_two()
}

/// Verifies a batch of ML-DSA-65 signatures and folds them into a Winterfell STARK receipt.
pub fn verify_and_fold(
    prev_state_root: Hash32,
    next_state_root: Hash32,
    items: &[PqBatchItem],
) -> Result<PqFoldReceipt, PqFoldError> {
    let verified = crate::batch::verify_batch(items)?;
    fold_verified_batch(prev_state_root, next_state_root, &verified)
}

/// Folds an already-verified batch into a Winterfell STARK receipt.
pub fn fold_verified_batch(
    prev_state_root: Hash32,
    next_state_root: Hash32,
    verified: &VerifiedBatch,
) -> Result<PqFoldReceipt, PqFoldError> {
    if verified.leaf_hashes.is_empty() {
        return Err(PqFoldError::EmptyBatch);
    }

    let batch_len = verified.leaf_hashes.len();
    let trace_len = trace_len_for_batch(batch_len);
    let (seed_lo, seed_hi) = compute_seed(
        &prev_state_root,
        &next_state_root,
        &verified.batch_merkle_root,
    );

    let item_felts: Vec<(BaseElement, BaseElement)> =
        verified.leaf_hashes.iter().map(hash_to_felts).collect();

    let mut trace = TraceTable::new(TRACE_WIDTH, trace_len);
    trace.fill(
        |state| {
            state[COL_ACC_LO] = seed_lo;
            state[COL_ACC_HI] = seed_hi;
            state[COL_ITEM_LO] = item_felts[0].0;
            state[COL_ITEM_HI] = item_felts[0].1;
            state[COL_VERIFIED] = BaseElement::ONE;
            state[COL_ACTIVE] = BaseElement::ONE;
            state[COL_COUNT] = BaseElement::ZERO;
            state[COL_STEP] = BaseElement::ONE;
        },
        |row, state| {
            // `row` is the index of the current row whose transition produces row + 1.
            let active = state[COL_ACTIVE];
            let verified_flag = state[COL_VERIFIED];
            if active == BaseElement::ONE {
                let (next_lo, next_hi) = fold_step_base(
                    state[COL_ACC_LO],
                    state[COL_ACC_HI],
                    state[COL_ITEM_LO],
                    state[COL_ITEM_HI],
                    state[COL_STEP],
                );
                state[COL_ACC_LO] = next_lo;
                state[COL_ACC_HI] = next_hi;
            }
            state[COL_COUNT] += active * verified_flag;
            state[COL_STEP] += BaseElement::ONE;

            let next_row = row + 1;
            if next_row < batch_len {
                state[COL_ITEM_LO] = item_felts[next_row].0;
                state[COL_ITEM_HI] = item_felts[next_row].1;
                state[COL_VERIFIED] = BaseElement::ONE;
                state[COL_ACTIVE] = BaseElement::ONE;
            } else {
                state[COL_ITEM_LO] = BaseElement::ZERO;
                state[COL_ITEM_HI] = BaseElement::ZERO;
                state[COL_VERIFIED] = BaseElement::ZERO;
                state[COL_ACTIVE] = BaseElement::ZERO;
            }
        },
    );

    let last = trace_len - 1;
    let final_fold_lo = trace.get(COL_ACC_LO, last);
    let final_fold_hi = trace.get(COL_ACC_HI, last);

    let pub_inputs = PqFoldPublicInputs {
        seed_lo,
        seed_hi,
        final_fold_lo,
        final_fold_hi,
        batch_len: batch_len as u32,
    };

    let prover = PqFoldProver {
        options: default_proof_options(),
        pub_inputs,
    };
    let proof = prover
        .prove(trace)
        .map_err(|e| PqFoldError::StarkProvingFailed(e.to_string()))?;

    Ok(PqFoldReceipt {
        prev_state_root,
        next_state_root,
        batch_merkle_root: verified.batch_merkle_root,
        batch_len: batch_len as u32,
        final_fold_lo: final_fold_lo.as_int(),
        final_fold_hi: final_fold_hi.as_int(),
        proof: PqFoldProof {
            stark_bytes: proof.to_bytes(),
        },
    })
}

/// Verifies a `PqFoldReceipt` using the Winterfell STARK verifier.
///
/// Checks that the STARK proof meets >= 95-bit conjectured security and binds
/// `prev_state_root`, `next_state_root`, `batch_merkle_root`, `batch_len`, and the
/// final algebraic fold digest.
pub fn verify_fold_receipt(receipt: &PqFoldReceipt) -> bool {
    if receipt.batch_len == 0 || (receipt.batch_len as usize) > crate::batch::MAX_BATCH_SIGS {
        return false;
    }
    let Ok(proof) = Proof::from_bytes(&receipt.proof.stark_bytes) else {
        return false;
    };
    let (seed_lo, seed_hi) = compute_seed(
        &receipt.prev_state_root,
        &receipt.next_state_root,
        &receipt.batch_merkle_root,
    );
    let pub_inputs = PqFoldPublicInputs {
        seed_lo,
        seed_hi,
        final_fold_lo: BaseElement::new(receipt.final_fold_lo),
        final_fold_hi: BaseElement::new(receipt.final_fold_hi),
        batch_len: receipt.batch_len,
    };

    winterfell::verify::<
        PqFoldAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(
        proof,
        pub_inputs,
        &AcceptableOptions::MinConjecturedSecurity(95),
    )
    .is_ok()
}
