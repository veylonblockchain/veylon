//! Compact on-chain L1 `CapsuleManifest` (~1 KB record for arbitrary multi-GB payloads).

use fips203::ml_kem_768;
use serde::{Deserialize, Serialize};
use veylon_storage::MAX_TOTAL_SHARDS;

use crate::error::CapsuleError;

/// Current `CapsuleManifest` wire version.
pub const CAPSULE_MANIFEST_VERSION: u32 = 1;

/// Minimum allowed chunk size (1 KiB).
pub const MIN_CHUNK_SIZE: u32 = 1024;

/// Default streaming chunk size (256 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;

/// Maximum allowed chunk size (4 MiB) to keep streaming random-access responsive.
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// Maximum allowed `content_type` string length in bytes.
pub const MAX_CONTENT_TYPE_LEN: usize = 128;

/// Expected byte length of an AEAD-wrapped 256-bit content key (32-byte key + 16-byte Poly1305 tag).
pub const WRAPPED_CONTENT_KEY_LEN: usize = 48;

const CTX_CAPSULE_ID: &str = "veylon capsule v1 manifest id";
const CTX_CHUNK_LEAF: &str = "veylon capsule v1 chunk leaf";

/// 32-byte BLAKE3 digest.
pub type Hash = [u8; 32];

/// Access control mode for a Veylon Capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessMode {
    /// Publicly readable capsule (plaintext chunks, integrity-protected by BLAKE3 Merkle trees).
    Public,
    /// Private capsule encrypted with per-capsule ChaCha20-Poly1305 content key wrapped via
    /// FIPS 203 ML-KEM-768 to the recipient's encapsulation key.
    PrivateMlKem768 {
        /// ML-KEM-768 ciphertext (1,088 bytes).
        encapsulated_ct: Vec<u8>,
        /// ChaCha20-Poly1305 encrypted 32-byte content key + 16-byte tag (48 bytes).
        encrypted_key: Vec<u8>,
    },
}

/// Compact L1 on-chain Capsule manifest.
///
/// Regardless of whether the underlying payload is 1 MiB or 10 GiB, the on-chain L1 record
/// remains fixed-size (~160-240 bytes for public capsules in canonical wire encoding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleManifest {
    /// Domain-separated BLAKE3 digest committing to all manifest fields below.
    pub capsule_id: Hash,
    /// Manifest format version (`CAPSULE_MANIFEST_VERSION`).
    pub version: u32,
    /// Exact byte length of the original plaintext payload.
    pub total_bytes: u64,
    /// Fixed plaintext chunk size in bytes (last chunk may be shorter).
    pub chunk_size: u32,
    /// Number of chunks in this capsule.
    pub chunk_count: u32,
    /// Reed-Solomon data shard count `N` per chunk.
    pub data_shards: u16,
    /// Reed-Solomon total shard count `K` per chunk (`N <= K <= 256`).
    pub total_shards: u16,
    /// BLAKE3 Merkle root committing to every chunk's holographic storage manifest.
    pub chunks_merkle_root: Hash,
    /// MIME media type (e.g., `video/mp4`, `application/vnd.veylon.site`).
    pub content_type: String,
    /// Public or ML-KEM-768 private access mode.
    pub access_mode: AccessMode,
    /// BLAKE3 hash of the capsule owner's public key.
    pub owner_pk_hash: Hash,
}

/// Per-chunk commitment hashed into `CapsuleManifest::chunks_merkle_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkCommitment {
    pub chunk_index: u32,
    pub plaintext_len: u32,
    pub payload_hash: Hash,
    pub shard_merkle_root: Hash,
    pub storage_manifest_root: Hash,
}

impl ChunkCommitment {
    /// Compute the domain-separated BLAKE3 Merkle leaf hash for this chunk commitment.
    pub fn leaf_hash(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_CHUNK_LEAF);
        h.update(&self.chunk_index.to_le_bytes());
        h.update(&self.plaintext_len.to_le_bytes());
        h.update(&self.payload_hash);
        h.update(&self.shard_merkle_root);
        h.update(&self.storage_manifest_root);
        *h.finalize().as_bytes()
    }
}

impl CapsuleManifest {
    /// Construct a new `CapsuleManifest` and compute its canonical `capsule_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        total_bytes: u64,
        chunk_size: u32,
        chunk_count: u32,
        data_shards: u16,
        total_shards: u16,
        chunks_merkle_root: Hash,
        content_type: String,
        access_mode: AccessMode,
        owner_pk_hash: Hash,
    ) -> Result<Self, CapsuleError> {
        let mut manifest = Self {
            capsule_id: [0u8; 32],
            version: CAPSULE_MANIFEST_VERSION,
            total_bytes,
            chunk_size,
            chunk_count,
            data_shards,
            total_shards,
            chunks_merkle_root,
            content_type,
            access_mode,
            owner_pk_hash,
        };
        manifest.capsule_id = manifest.compute_capsule_id();
        manifest.verify()?;
        Ok(manifest)
    }

    /// Recompute the domain-separated BLAKE3 `capsule_id` from all canonical body fields.
    pub fn compute_capsule_id(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_CAPSULE_ID);
        h.update(&self.version.to_le_bytes());
        h.update(&self.total_bytes.to_le_bytes());
        h.update(&self.chunk_size.to_le_bytes());
        h.update(&self.chunk_count.to_le_bytes());
        h.update(&self.data_shards.to_le_bytes());
        h.update(&self.total_shards.to_le_bytes());
        h.update(&self.chunks_merkle_root);
        h.update(&(self.content_type.len() as u16).to_le_bytes());
        h.update(self.content_type.as_bytes());
        match &self.access_mode {
            AccessMode::Public => {
                h.update(&[0u8]);
            }
            AccessMode::PrivateMlKem768 {
                encapsulated_ct,
                encrypted_key,
            } => {
                h.update(&[1u8]);
                h.update(&(encapsulated_ct.len() as u32).to_le_bytes());
                h.update(encapsulated_ct);
                h.update(&(encrypted_key.len() as u32).to_le_bytes());
                h.update(encrypted_key);
            }
        }
        h.update(&self.owner_pk_hash);
        *h.finalize().as_bytes()
    }

    /// Serialize the manifest into its compact canonical binary L1 wire representation.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.capsule_id);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.total_bytes.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.chunk_count.to_le_bytes());
        out.extend_from_slice(&self.data_shards.to_le_bytes());
        out.extend_from_slice(&self.total_shards.to_le_bytes());
        out.extend_from_slice(&self.chunks_merkle_root);
        out.extend_from_slice(&(self.content_type.len() as u16).to_le_bytes());
        out.extend_from_slice(self.content_type.as_bytes());
        match &self.access_mode {
            AccessMode::Public => out.push(0u8),
            AccessMode::PrivateMlKem768 {
                encapsulated_ct,
                encrypted_key,
            } => {
                out.push(1u8);
                out.extend_from_slice(&(encapsulated_ct.len() as u16).to_le_bytes());
                out.extend_from_slice(encapsulated_ct);
                out.extend_from_slice(&(encrypted_key.len() as u16).to_le_bytes());
                out.extend_from_slice(encrypted_key);
            }
        }
        out.extend_from_slice(&self.owner_pk_hash);
        out
    }

    /// Byte length of the canonical on-chain L1 manifest wire encoding.
    pub fn encoded_size_bytes(&self) -> usize {
        self.to_canonical_bytes().len()
    }

    /// Validate all structural bounds and verify `capsule_id`.
    pub fn verify(&self) -> Result<(), CapsuleError> {
        if self.version != CAPSULE_MANIFEST_VERSION {
            return Err(CapsuleError::InvalidManifest(format!(
                "unsupported version {}",
                self.version
            )));
        }
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(CapsuleError::InvalidManifest(format!(
                "chunk_size {} outside [{}, {}]",
                self.chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
            )));
        }
        if self.data_shards == 0
            || self.total_shards < self.data_shards
            || (self.total_shards as usize) > MAX_TOTAL_SHARDS
        {
            return Err(CapsuleError::InvalidManifest(format!(
                "invalid shard parameters N={}, K={}",
                self.data_shards, self.total_shards
            )));
        }
        if self.content_type.is_empty() || self.content_type.len() > MAX_CONTENT_TYPE_LEN {
            return Err(CapsuleError::InvalidManifest(format!(
                "content_type length {} invalid",
                self.content_type.len()
            )));
        }
        if self.chunk_count == 0 {
            return Err(CapsuleError::InvalidManifest(
                "chunk_count must be >= 1".to_string(),
            ));
        }
        let expected_chunks = if self.total_bytes == 0 {
            1u64
        } else {
            self.total_bytes.div_ceil(u64::from(self.chunk_size))
        };
        if u64::from(self.chunk_count) != expected_chunks {
            return Err(CapsuleError::InvalidManifest(format!(
                "chunk_count {} does not match total_bytes {} / chunk_size {}",
                self.chunk_count, self.total_bytes, self.chunk_size
            )));
        }
        if let AccessMode::PrivateMlKem768 {
            encapsulated_ct,
            encrypted_key,
        } = &self.access_mode
        {
            if encapsulated_ct.len() != ml_kem_768::CT_LEN {
                return Err(CapsuleError::InvalidManifest(format!(
                    "ML-KEM-768 ciphertext length {} != {}",
                    encapsulated_ct.len(),
                    ml_kem_768::CT_LEN
                )));
            }
            if encrypted_key.len() != WRAPPED_CONTENT_KEY_LEN {
                return Err(CapsuleError::InvalidManifest(format!(
                    "wrapped content key length {} != {}",
                    encrypted_key.len(),
                    WRAPPED_CONTENT_KEY_LEN
                )));
            }
        }
        let expected_id = self.compute_capsule_id();
        if self.capsule_id != expected_id {
            return Err(CapsuleError::InvalidManifest(
                "capsule_id mismatch".to_string(),
            ));
        }
        Ok(())
    }
}
