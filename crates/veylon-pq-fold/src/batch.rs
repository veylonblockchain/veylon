//! Native FIPS 204 ML-DSA-65 batch verification and deterministic BLAKE3 Merkle commitment.
//!
//! # Honest Cryptographic Scope
//! Individual ML-DSA-65 signatures are verified natively in Rust via the `fips204` crate
//! before being folded into the Winterfell STARK transition proof. Full in-circuit
//! ML-DSA-65 verification (SHAKE256 + NTT + norm/hint checks inside a STARK AIR) is a
//! Phase 3 prover milestone and is not claimed here.

use crate::error::PqFoldError;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::{Deserialize, Serialize};

/// Exact byte length of a FIPS 204 ML-DSA-65 public key.
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1,952 bytes

/// Exact byte length of a FIPS 204 ML-DSA-65 signature.
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3,309 bytes

/// Hard DoS bound on the number of signatures in a single folded batch.
pub const MAX_BATCH_SIGS: usize = 1024;

/// FIPS 204 context string matching `veylon-crypto::mldsa`.
pub const VEYLON_MLDSA_CTX: &[u8] = b"Veylon/v0";

/// 32-byte digest type.
pub type Hash32 = [u8; 32];

/// A single signed transaction item submitted for batch verification and folding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqBatchItem {
    /// Transaction identifier hash.
    pub tx_hash: Hash32,
    /// Domain-separated BLAKE3 hash of the signer's ML-DSA-65 public key.
    pub signer_pk_hash: Hash32,
    /// Message digest signed by the signer's ML-DSA-65 key.
    pub msg_hash: Hash32,
    /// Raw ML-DSA-65 public key bytes (must be exactly 1,952 bytes).
    pub public_key: Vec<u8>,
    /// Raw ML-DSA-65 signature bytes (must be exactly 3,309 bytes).
    pub ml_dsa_65_sig: Vec<u8>,
}

/// Output of verifying a batch of ML-DSA-65 signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBatch {
    /// Leaf commitments in canonical batch order:
    /// `BLAKE3("veylon.pqfold.leaf.v1" || tx_hash || signer_pk_hash || msg_hash || [1u8])`.
    pub leaf_hashes: Vec<Hash32>,
    /// Deterministic BLAKE3 binary Merkle root over `leaf_hashes`.
    pub batch_merkle_root: Hash32,
    /// Number of verified signatures in the batch.
    pub count: usize,
}

/// Computes the domain-separated BLAKE3 hash of a raw ML-DSA-65 public key.
pub fn hash_public_key(public_key: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.pqfold.pk.v1");
    h.update(public_key);
    *h.finalize().as_bytes()
}

/// Computes the deterministic leaf commitment for a batch item.
pub fn compute_leaf_hash(
    tx_hash: &Hash32,
    signer_pk_hash: &Hash32,
    msg_hash: &Hash32,
    verified: bool,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.pqfold.leaf.v1");
    h.update(tx_hash);
    h.update(signer_pk_hash);
    h.update(msg_hash);
    h.update(&[u8::from(verified)]);
    *h.finalize().as_bytes()
}

/// Computes a deterministic domain-separated BLAKE3 binary Merkle root over `leaves`.
///
/// For odd-length levels, the final node is duplicated to form a balanced pair.
pub fn compute_merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return *blake3::hash(b"veylon.pqfold.empty_root.v1").as_bytes();
    }
    let mut level: Vec<Hash32> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            let mut h = blake3::Hasher::new();
            h.update(b"veylon.pqfold.node.v1");
            h.update(left);
            h.update(right);
            next.push(*h.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// Validates and verifies a single `PqBatchItem` against FIPS 204 ML-DSA-65.
fn verify_single_item(index: usize, item: &PqBatchItem) -> Result<Hash32, PqFoldError> {
    if item.public_key.len() != ML_DSA_65_PK_LEN {
        return Err(PqFoldError::InvalidPublicKeyLength {
            index,
            got: item.public_key.len(),
            expected: ML_DSA_65_PK_LEN,
        });
    }
    if item.ml_dsa_65_sig.len() != ML_DSA_65_SIG_LEN {
        return Err(PqFoldError::InvalidSignatureLength {
            index,
            got: item.ml_dsa_65_sig.len(),
            expected: ML_DSA_65_SIG_LEN,
        });
    }
    let computed_pk_hash = hash_public_key(&item.public_key);
    if computed_pk_hash != item.signer_pk_hash {
        return Err(PqFoldError::SignerHashMismatch { index });
    }

    let pk_arr: [u8; ML_DSA_65_PK_LEN] =
        item.public_key
            .as_slice()
            .try_into()
            .map_err(|_| PqFoldError::InvalidPublicKeyLength {
                index,
                got: item.public_key.len(),
                expected: ML_DSA_65_PK_LEN,
            })?;
    let sig_arr: [u8; ML_DSA_65_SIG_LEN] =
        item.ml_dsa_65_sig.as_slice().try_into().map_err(|_| {
            PqFoldError::InvalidSignatureLength {
                index,
                got: item.ml_dsa_65_sig.len(),
                expected: ML_DSA_65_SIG_LEN,
            }
        })?;

    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| PqFoldError::MalformedPublicKey { index })?;

    if !pk.verify(&item.msg_hash, &sig_arr, VEYLON_MLDSA_CTX) {
        return Err(PqFoldError::InvalidSignature { index });
    }

    Ok(compute_leaf_hash(
        &item.tx_hash,
        &item.signer_pk_hash,
        &item.msg_hash,
        true,
    ))
}

/// Verifies a batch of ML-DSA-65 signatures with hard DoS bounds and parallel worker threads.
///
/// Rejects the entire batch if any item has an invalid length, mismatched `signer_pk_hash`,
/// malformed public key, or invalid ML-DSA-65 signature.
pub fn verify_batch(items: &[PqBatchItem]) -> Result<VerifiedBatch, PqFoldError> {
    if items.is_empty() {
        return Err(PqFoldError::EmptyBatch);
    }
    if items.len() > MAX_BATCH_SIGS {
        return Err(PqFoldError::BatchTooLarge {
            count: items.len(),
            max: MAX_BATCH_SIGS,
        });
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(items.len());

    let leaf_hashes: Vec<Hash32> = if workers <= 1 || items.len() < 8 {
        let mut leaves = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            leaves.push(verify_single_item(idx, item)?);
        }
        leaves
    } else {
        let chunk_size = items.len().div_ceil(workers);
        let chunk_results: Vec<Result<Vec<Hash32>, PqFoldError>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (chunk_idx, chunk) in items.chunks(chunk_size).enumerate() {
                let base_idx = chunk_idx * chunk_size;
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(chunk.len());
                    for (offset, item) in chunk.iter().enumerate() {
                        out.push(verify_single_item(base_idx + offset, item)?);
                    }
                    Ok(out)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("batch verification worker panicked"))
                .collect()
        });

        let mut leaves = Vec::with_capacity(items.len());
        for res in chunk_results {
            leaves.extend(res?);
        }
        leaves
    };

    let batch_merkle_root = compute_merkle_root(&leaf_hashes);
    Ok(VerifiedBatch {
        count: leaf_hashes.len(),
        leaf_hashes,
        batch_merkle_root,
    })
}
