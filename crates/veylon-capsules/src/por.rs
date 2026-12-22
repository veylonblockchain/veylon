//! Proof-of-Retrievability (PoR) challenge-response protocol for Veylon Capsules.
//!
//! A verifier holding ONLY the compact on-chain `CapsuleManifest` issues a fresh random
//! `(chunk_index, shard_index, nonce)` challenge. A storage node holding the shard returns a
//! `PorResponse` containing:
//! - the keyed `BLAKE3` proof over the shard bytes bound to `(capsule_id, chunk_index, shard_index, nonce)`,
//! - the challenged shard bytes,
//! - the shard-to-chunk `BLAKE3` Merkle inclusion proof, and
//! - the chunk-to-capsule `BLAKE3` Merkle inclusion proof.
//!
//! A cheating node that discarded the shard bytes or holds corrupted bytes cannot forge a valid
//! response, and old responses cannot be replayed across nonces.

use serde::{Deserialize, Serialize};

use crate::chunker::EncodedCapsule;
use crate::error::CapsuleError;
use crate::manifest::{CapsuleManifest, ChunkCommitment, Hash};

const CTX_POR_KEY: &str = "veylon capsule v1 por challenge key";

/// Challenge sent by a verifier to a storage node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorChallenge {
    pub capsule_id: Hash,
    pub chunk_index: u32,
    pub shard_index: u32,
    pub nonce: Hash,
}

impl PorChallenge {
    /// Generate a fresh random PoR challenge for a given manifest, chunk, and shard index.
    pub fn generate(
        manifest: &CapsuleManifest,
        chunk_index: u32,
        shard_index: u32,
    ) -> Result<Self, CapsuleError> {
        manifest.verify()?;
        if chunk_index >= manifest.chunk_count {
            return Err(CapsuleError::InvalidParams(format!(
                "chunk_index {} >= chunk_count {}",
                chunk_index, manifest.chunk_count
            )));
        }
        if shard_index >= u32::from(manifest.total_shards) {
            return Err(CapsuleError::InvalidParams(format!(
                "shard_index {} >= total_shards {}",
                shard_index, manifest.total_shards
            )));
        }
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
        Ok(Self {
            capsule_id: manifest.capsule_id,
            chunk_index,
            shard_index,
            nonce,
        })
    }
}

/// Storage node's cryptographic response to a `PorChallenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PorResponse {
    pub challenge: PorChallenge,
    pub shard_bytes: Vec<u8>,
    pub keyed_proof: Hash,
    pub shard_merkle_proof: Vec<Hash>,
    pub chunk_commitment: ChunkCommitment,
    pub chunk_merkle_proof: Vec<Hash>,
}

fn derive_por_key(challenge: &PorChallenge) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_POR_KEY);
    h.update(&challenge.capsule_id);
    h.update(&challenge.chunk_index.to_le_bytes());
    h.update(&challenge.shard_index.to_le_bytes());
    h.update(&challenge.nonce);
    *h.finalize().as_bytes()
}

/// Compute the keyed BLAKE3 Proof-of-Retrievability MAC over `shard_bytes`.
pub fn compute_por_mac(challenge: &PorChallenge, shard_bytes: &[u8]) -> Hash {
    let key = derive_por_key(challenge);
    *blake3::keyed_hash(&key, shard_bytes).as_bytes()
}

/// Answer a `PorChallenge` from an `EncodedCapsule` store.
pub fn answer_por_challenge(
    capsule: &EncodedCapsule,
    challenge: &PorChallenge,
) -> Result<PorResponse, CapsuleError> {
    if capsule.manifest.capsule_id != challenge.capsule_id {
        return Err(CapsuleError::InvalidPor(
            "challenge capsule_id does not match stored capsule".to_string(),
        ));
    }
    let chunk = capsule
        .chunks
        .get(challenge.chunk_index as usize)
        .ok_or_else(|| CapsuleError::InvalidPor("chunk_index out of range".to_string()))?;
    let shard = chunk
        .shards
        .get(challenge.shard_index as usize)
        .ok_or_else(|| CapsuleError::InvalidPor("shard_index out of range".to_string()))?;

    let keyed_proof = compute_por_mac(challenge, shard);
    let shard_merkle_proof = chunk.storage_manifest.proof(challenge.shard_index as usize);
    let chunk_merkle_proof =
        veylon_storage::merkle_proof(capsule.chunk_leaves(), challenge.chunk_index as usize);

    Ok(PorResponse {
        challenge: challenge.clone(),
        shard_bytes: shard.clone(),
        keyed_proof,
        shard_merkle_proof,
        chunk_commitment: chunk.commitment(),
        chunk_merkle_proof,
    })
}

/// Verify a storage node's `PorResponse` against ONLY the compact on-chain `CapsuleManifest`.
pub fn verify_por_response(
    manifest: &CapsuleManifest,
    challenge: &PorChallenge,
    response: &PorResponse,
) -> Result<(), CapsuleError> {
    manifest.verify()?;

    if response.challenge != *challenge {
        return Err(CapsuleError::InvalidPor(
            "response challenge does not match issued challenge".to_string(),
        ));
    }
    if manifest.capsule_id != challenge.capsule_id {
        return Err(CapsuleError::InvalidPor(
            "challenge capsule_id does not match manifest".to_string(),
        ));
    }
    if challenge.chunk_index >= manifest.chunk_count {
        return Err(CapsuleError::InvalidPor(
            "chunk_index out of manifest bounds".to_string(),
        ));
    }
    if challenge.shard_index >= u32::from(manifest.total_shards) {
        return Err(CapsuleError::InvalidPor(
            "shard_index out of manifest bounds".to_string(),
        ));
    }
    if response.chunk_commitment.chunk_index != challenge.chunk_index {
        return Err(CapsuleError::InvalidPor(
            "chunk_commitment index mismatch".to_string(),
        ));
    }

    // 1. Verify the keyed BLAKE3 proof binds the shard bytes to this exact challenge nonce.
    let expected_mac = compute_por_mac(challenge, &response.shard_bytes);
    if response.keyed_proof != expected_mac {
        return Err(CapsuleError::InvalidPor(
            "BLAKE3 keyed proof mismatch (corrupted shard or replayed nonce)".to_string(),
        ));
    }

    // 2. Verify shard inclusion into the chunk's BLAKE3 shard Merkle root.
    let shard_leaf = veylon_storage::leaf_hash(challenge.shard_index, &response.shard_bytes);
    if !veylon_storage::verify_merkle(
        &response.chunk_commitment.shard_merkle_root,
        &shard_leaf,
        challenge.shard_index as usize,
        usize::from(manifest.total_shards),
        &response.shard_merkle_proof,
    ) {
        return Err(CapsuleError::InvalidPor(
            "shard Merkle inclusion proof failed".to_string(),
        ));
    }

    // 3. Verify chunk commitment inclusion into the L1 CapsuleManifest chunks_merkle_root.
    let chunk_leaf = response.chunk_commitment.leaf_hash();
    if !veylon_storage::verify_merkle(
        &manifest.chunks_merkle_root,
        &chunk_leaf,
        challenge.chunk_index as usize,
        manifest.chunk_count as usize,
        &response.chunk_merkle_proof,
    ) {
        return Err(CapsuleError::InvalidPor(
            "chunk Merkle inclusion proof failed".to_string(),
        ));
    }

    Ok(())
}
