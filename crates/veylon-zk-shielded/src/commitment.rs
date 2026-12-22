//! Randomized witness blinding, salted value commitments, and Fiat-Shamir balance checks.
//!
//! # Security Boundary (Honest Audit Note)
//! - `BlindedValueCommitment` hides individual note values behind 256-bit OS-random
//!   blinding factors using domain-separated BLAKE3 commitments.
//! - `BlindedConservationProof` binds the blinded commitments, public transaction fields,
//!   and network domain into a randomized BLAKE3 Fiat-Shamir transcript and verifies
//!   exact `u128` value conservation and range bounds during proving.
//! - Because BLAKE3 is not additively homomorphic, `BlindedConservationProof` alone does
//!   NOT let a verifier check hidden-value arithmetic without the prover; trustless
//!   zero-knowledge verification of hidden arithmetic is provided by pairing this envelope
//!   with `veylon_proof::StarkZkProofSystem` (`"veylon-stark-v3-zk"`), which enforces
//!   membership, nullifiers, ownership, range bits, and balance conservation inside a
//!   Winterfell STARK AIR.

use crate::domain::NetworkDomain;
use crate::error::ShieldedError;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain tag for salted value commitments.
pub const VALUE_COMMIT_TAG: &[u8] = b"veylon.zk.val_commit.v3";
/// Domain tag for randomized masking commitments in the Fiat-Shamir transcript.
pub const MASK_COMMIT_TAG: &[u8] = b"veylon.zk.mask_commit.v3";
/// Domain tag for the Fiat-Shamir transcript challenge.
pub const FS_TRANSCRIPT_TAG: &[u8] = b"veylon.zk.fs_transcript.v3";

/// Maximum permitted value for any single shielded note, fee, or public output.
///
/// Capped at `(1 << 62) - 1` so up to 4 inputs or outputs cannot overflow `u64`
/// even before `u128` checked arithmetic is applied.
pub const MAX_SHIELDED_VALUE: u64 = (1u64 << 62) - 1;

/// Sample 32 fresh random bytes from the operating system CSPRNG.
pub fn sample_blinding() -> Result<[u8; 32], ShieldedError> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|e| ShieldedError::RandomnessFailure(e.to_string()))?;
    Ok(buf)
}

/// Secret opening of a `BlindedValueCommitment`, automatically zeroed on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ValueOpening {
    pub value: u64,
    pub blinding: [u8; 32],
}

/// Public salted BLAKE3 commitment to a shielded note value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedValueCommitment(pub [u8; 32]);

impl BlindedValueCommitment {
    /// Commit to `value` with a fresh OS-random 32-byte blinding factor under `domain`.
    pub fn commit_random(
        domain: &NetworkDomain,
        value: u64,
    ) -> Result<(Self, ValueOpening), ShieldedError> {
        if value > MAX_SHIELDED_VALUE {
            return Err(ShieldedError::ValueOverflow);
        }
        let blinding = sample_blinding()?;
        let cm = Self::commit_with_blinding(domain, value, &blinding)?;
        Ok((cm, ValueOpening { value, blinding }))
    }

    /// Deterministically compute a value commitment from explicit `(value, blinding)`.
    pub fn commit_with_blinding(
        domain: &NetworkDomain,
        value: u64,
        blinding: &[u8; 32],
    ) -> Result<Self, ShieldedError> {
        if value > MAX_SHIELDED_VALUE {
            return Err(ShieldedError::ValueOverflow);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(VALUE_COMMIT_TAG);
        hasher.update(&domain.canonical_bytes());
        hasher.update(&value.to_le_bytes());
        hasher.update(blinding);
        Ok(Self(*hasher.finalize().as_bytes()))
    }

    /// Verify that a secret opening matches this commitment under `domain`.
    pub fn verify_opening(&self, domain: &NetworkDomain, opening: &ValueOpening) -> bool {
        Self::commit_with_blinding(domain, opening.value, &opening.blinding)
            .map(|c| c == *self)
            .unwrap_or(false)
    }
}

/// Public context bound into the Fiat-Shamir transcript.
pub struct TranscriptContext<'a> {
    pub domain: &'a NetworkDomain,
    pub anchor: &'a [u8; 32],
    pub state_root: &'a [u8; 32],
    pub nullifiers: &'a [[u8; 32]],
    pub output_cms: &'a [[u8; 32]],
    pub fee: u64,
    pub public_out: u64,
    pub binding_pk_hash: &'a [u8; 32],
}

/// Randomized witness-blinding and Fiat-Shamir transcript binding for a shielded transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedConservationProof {
    /// Salted value commitments for each input note (hiding raw input amounts).
    pub input_value_commitments: Vec<BlindedValueCommitment>,
    /// Salted value commitments for each output note (hiding raw output amounts).
    pub output_value_commitments: Vec<BlindedValueCommitment>,
    /// Per-proof fresh randomizer commitment ensuring two proofs for the same
    /// statement never produce identical bytes.
    pub witness_mask_commitment: [u8; 32],
    /// BLAKE3 Fiat-Shamir transcript digest binding all public fields, domain, and commitments.
    pub transcript_challenge: [u8; 32],
}

/// Check exact `u128` value conservation and range bounds without overflow.
pub fn check_value_conservation(
    input_values: &[u64],
    output_values: &[u64],
    fee: u64,
    public_out: u64,
) -> Result<(), ShieldedError> {
    if fee > MAX_SHIELDED_VALUE || public_out > MAX_SHIELDED_VALUE {
        return Err(ShieldedError::ValueOverflow);
    }

    let mut total_in: u128 = 0;
    for &v in input_values {
        if v > MAX_SHIELDED_VALUE {
            return Err(ShieldedError::ValueOverflow);
        }
        total_in = total_in
            .checked_add(u128::from(v))
            .ok_or(ShieldedError::ValueOverflow)?;
    }

    let mut total_out: u128 = 0;
    for &v in output_values {
        if v > MAX_SHIELDED_VALUE {
            return Err(ShieldedError::ValueOverflow);
        }
        total_out = total_out
            .checked_add(u128::from(v))
            .ok_or(ShieldedError::ValueOverflow)?;
    }
    total_out = total_out
        .checked_add(u128::from(fee))
        .and_then(|x| x.checked_add(u128::from(public_out)))
        .ok_or(ShieldedError::ValueOverflow)?;

    if total_in != total_out {
        return Err(ShieldedError::BalanceConservationViolation {
            total_in,
            total_out,
        });
    }
    Ok(())
}

fn compute_transcript_challenge(
    ctx: &TranscriptContext<'_>,
    input_cms: &[BlindedValueCommitment],
    output_cms: &[BlindedValueCommitment],
    mask_cm: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FS_TRANSCRIPT_TAG);
    hasher.update(&ctx.domain.canonical_bytes());
    hasher.update(ctx.anchor);
    hasher.update(ctx.state_root);
    hasher.update(&(ctx.nullifiers.len() as u64).to_le_bytes());
    for nf in ctx.nullifiers {
        hasher.update(nf);
    }
    hasher.update(&(ctx.output_cms.len() as u64).to_le_bytes());
    for cm in ctx.output_cms {
        hasher.update(cm);
    }
    hasher.update(&ctx.fee.to_le_bytes());
    hasher.update(&ctx.public_out.to_le_bytes());
    hasher.update(ctx.binding_pk_hash);
    hasher.update(&(input_cms.len() as u64).to_le_bytes());
    for c in input_cms {
        hasher.update(&c.0);
    }
    hasher.update(&(output_cms.len() as u64).to_le_bytes());
    for c in output_cms {
        hasher.update(&c.0);
    }
    hasher.update(mask_cm);
    *hasher.finalize().as_bytes()
}

impl BlindedConservationProof {
    /// Construct a randomized blinded conservation proof after checking strict value
    /// conservation and 62-bit range bounds.
    pub fn prove(
        ctx: &TranscriptContext<'_>,
        input_values: &[u64],
        output_values: &[u64],
    ) -> Result<Self, ShieldedError> {
        check_value_conservation(input_values, output_values, ctx.fee, ctx.public_out)?;

        let mut input_value_commitments = Vec::with_capacity(input_values.len());
        let mut mask_hasher = blake3::Hasher::new();
        mask_hasher.update(MASK_COMMIT_TAG);
        mask_hasher.update(&ctx.domain.canonical_bytes());

        for &v in input_values {
            let (cm, opening) = BlindedValueCommitment::commit_random(ctx.domain, v)?;
            mask_hasher.update(&opening.blinding);
            input_value_commitments.push(cm);
        }

        let mut output_value_commitments = Vec::with_capacity(output_values.len());
        for &v in output_values {
            let (cm, opening) = BlindedValueCommitment::commit_random(ctx.domain, v)?;
            mask_hasher.update(&opening.blinding);
            output_value_commitments.push(cm);
        }

        let fresh_salt = sample_blinding()?;
        mask_hasher.update(&fresh_salt);
        let witness_mask_commitment = *mask_hasher.finalize().as_bytes();

        let transcript_challenge = compute_transcript_challenge(
            ctx,
            &input_value_commitments,
            &output_value_commitments,
            &witness_mask_commitment,
        );

        Ok(Self {
            input_value_commitments,
            output_value_commitments,
            witness_mask_commitment,
            transcript_challenge,
        })
    }

    /// Verify arity, range limits on public values, and the Fiat-Shamir transcript binding.
    pub fn verify(&self, ctx: &TranscriptContext<'_>) -> Result<(), ShieldedError> {
        if ctx.fee > MAX_SHIELDED_VALUE || ctx.public_out > MAX_SHIELDED_VALUE {
            return Err(ShieldedError::ValueOverflow);
        }
        if self.input_value_commitments.len() != ctx.nullifiers.len()
            || self.output_value_commitments.len() != ctx.output_cms.len()
        {
            return Err(ShieldedError::InvalidConservationProof);
        }
        let expected = compute_transcript_challenge(
            ctx,
            &self.input_value_commitments,
            &self.output_value_commitments,
            &self.witness_mask_commitment,
        );
        if expected != self.transcript_challenge {
            return Err(ShieldedError::InvalidConservationProof);
        }
        Ok(())
    }
}
