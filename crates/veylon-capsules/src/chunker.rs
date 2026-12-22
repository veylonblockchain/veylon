//! Chunked streaming holographic encoder and random-access decoder.
//!
//! Splits arbitrary payloads into fixed-size chunks, optionally encrypts each chunk with
//! ChaCha20-Poly1305 under an OS-random 256-bit content key wrapped via FIPS 203 ML-KEM-768,
//! and erasure-codes every chunk into N-of-K Reed-Solomon `GF(2^8)` shards using
//! `veylon_storage`. Any single chunk `i` can be reconstructed and verified independently
//! from any `N` of its `K` shards without downloading other chunks.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use serde::{Deserialize, Serialize};
use veylon_storage::{Manifest as StorageManifest, MAX_TOTAL_SHARDS};
use zeroize::Zeroizing;

use crate::error::CapsuleError;
use crate::manifest::{
    AccessMode, CapsuleManifest, ChunkCommitment, Hash, MAX_CHUNK_SIZE, MAX_CONTENT_TYPE_LEN,
    MIN_CHUNK_SIZE,
};

const CTX_WRAP_KEY: &str = "veylon capsule v1 kem wrap key";
const CTX_WRAP_NONCE: &str = "veylon capsule v1 kem wrap nonce";
const CTX_CHUNK_NONCE: &str = "veylon capsule v1 chunk nonce";

/// FIPS 203 ML-KEM-768 keypair for private Veylon Capsules.
#[derive(Clone)]
pub struct MlKemKeypair {
    /// Encapsulation (public) key bytes (`ml_kem_768::EK_LEN` = 1,184 bytes).
    pub encaps_key: Vec<u8>,
    /// Decapsulation (secret) key bytes (`ml_kem_768::DK_LEN` = 2,400 bytes), zeroized on drop.
    decaps_key: Zeroizing<Vec<u8>>,
}

impl MlKemKeypair {
    /// Generate a fresh ML-KEM-768 keypair from OS cryptographic randomness.
    pub fn generate() -> Result<Self, CapsuleError> {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *d)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
        getrandom::getrandom(&mut *z)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
        Ok(Self {
            encaps_key: ek.into_bytes().to_vec(),
            decaps_key: Zeroizing::new(dk.into_bytes().to_vec()),
        })
    }

    /// Borrow the raw ML-KEM-768 decapsulation key bytes.
    pub fn decaps_key_bytes(&self) -> &[u8] {
        &self.decaps_key
    }
}

/// Configuration for encoding a Veylon Capsule.
#[derive(Debug, Clone)]
pub struct CapsuleConfig {
    pub chunk_size: u32,
    pub data_shards: u16,
    pub total_shards: u16,
    pub content_type: String,
    pub owner_pk_hash: Hash,
}

impl CapsuleConfig {
    /// Validate configuration parameters before encoding.
    pub fn validate(&self) -> Result<(), CapsuleError> {
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(CapsuleError::InvalidParams(format!(
                "chunk_size {} outside [{}, {}]",
                self.chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
            )));
        }
        if self.data_shards == 0
            || self.total_shards < self.data_shards
            || (self.total_shards as usize) > MAX_TOTAL_SHARDS
        {
            return Err(CapsuleError::InvalidParams(format!(
                "invalid shard parameters N={}, K={}",
                self.data_shards, self.total_shards
            )));
        }
        if self.content_type.is_empty() || self.content_type.len() > MAX_CONTENT_TYPE_LEN {
            return Err(CapsuleError::InvalidParams(format!(
                "content_type length {} invalid",
                self.content_type.len()
            )));
        }
        Ok(())
    }
}

/// Storage-layer data for a single chunk of an encoded Capsule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncodedChunk {
    pub chunk_index: u32,
    pub plaintext_len: u32,
    pub storage_manifest: StorageManifest,
    pub shards: Vec<Vec<u8>>,
}

impl EncodedChunk {
    /// Build the canonical `ChunkCommitment` for this chunk.
    pub fn commitment(&self) -> ChunkCommitment {
        ChunkCommitment {
            chunk_index: self.chunk_index,
            plaintext_len: self.plaintext_len,
            payload_hash: self.storage_manifest.payload_hash,
            shard_merkle_root: self.storage_manifest.shard_merkle_root,
            storage_manifest_root: self.storage_manifest.manifest_root,
        }
    }
}

/// Proof bundle enabling random-access streaming reconstruction of a single chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkStreamProof {
    pub chunk_index: u32,
    pub plaintext_len: u32,
    pub storage_manifest: StorageManifest,
    pub chunk_merkle_proof: Vec<Hash>,
}

/// Complete encoded Capsule: compact L1 `CapsuleManifest` plus all chunk holographic shards.
#[derive(Debug, Clone)]
pub struct EncodedCapsule {
    pub manifest: CapsuleManifest,
    pub chunks: Vec<EncodedChunk>,
    chunk_leaves: Vec<Hash>,
}

impl EncodedCapsule {
    /// Build a `ChunkStreamProof` for random-access streaming of chunk `chunk_index`.
    pub fn stream_proof(&self, chunk_index: u32) -> Result<ChunkStreamProof, CapsuleError> {
        let idx = chunk_index as usize;
        let chunk = self
            .chunks
            .get(idx)
            .ok_or_else(|| CapsuleError::NotFound(format!("chunk {chunk_index} out of range")))?;
        let chunk_merkle_proof = veylon_storage::merkle_proof(&self.chunk_leaves, idx);
        Ok(ChunkStreamProof {
            chunk_index: chunk.chunk_index,
            plaintext_len: chunk.plaintext_len,
            storage_manifest: chunk.storage_manifest.clone(),
            chunk_merkle_proof,
        })
    }

    /// Borrow all chunk Merkle leaf hashes.
    pub fn chunk_leaves(&self) -> &[Hash] {
        &self.chunk_leaves
    }
}

fn derive_wrap_key_and_nonce(
    shared_secret: &[u8; 32],
    ct: &[u8],
) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut kh = blake3::Hasher::new_derive_key(CTX_WRAP_KEY);
    kh.update(shared_secret);
    kh.update(ct);
    let key = Zeroizing::new(*kh.finalize().as_bytes());

    let mut nh = blake3::Hasher::new_derive_key(CTX_WRAP_NONCE);
    nh.update(shared_secret);
    nh.update(ct);
    let nonce_full = nh.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_full.as_bytes()[..12]);
    (key, nonce)
}

pub(crate) fn derive_chunk_nonce(content_key: &[u8; 32], chunk_index: u32) -> [u8; 12] {
    let mut nh = blake3::Hasher::new_derive_key(CTX_CHUNK_NONCE);
    nh.update(content_key);
    nh.update(&chunk_index.to_le_bytes());
    let full = nh.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&full.as_bytes()[..12]);
    nonce
}

pub(crate) fn chunk_aad(owner_pk_hash: &Hash, chunk_index: u32, plaintext_len: u32) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..32].copy_from_slice(owner_pk_hash);
    aad[32..36].copy_from_slice(&chunk_index.to_le_bytes());
    aad[36..40].copy_from_slice(&plaintext_len.to_le_bytes());
    aad
}

/// Encode an arbitrary payload into a public Veylon Capsule.
pub fn encode_public_capsule(
    payload: &[u8],
    config: &CapsuleConfig,
) -> Result<EncodedCapsule, CapsuleError> {
    encode_capsule_inner(payload, config, None)
}

/// Encode an arbitrary payload into a private ML-KEM-768 + ChaCha20-Poly1305 Veylon Capsule.
pub fn encode_private_capsule(
    payload: &[u8],
    config: &CapsuleConfig,
    recipient_encaps_key: &[u8],
) -> Result<EncodedCapsule, CapsuleError> {
    encode_capsule_inner(payload, config, Some(recipient_encaps_key))
}

fn encode_capsule_inner(
    payload: &[u8],
    config: &CapsuleConfig,
    recipient_ek: Option<&[u8]>,
) -> Result<EncodedCapsule, CapsuleError> {
    config.validate()?;

    let (access_mode, content_key): (AccessMode, Option<Zeroizing<[u8; 32]>>) =
        if let Some(ek_bytes) = recipient_ek {
            let ek_arr = <[u8; ml_kem_768::EK_LEN]>::try_from(ek_bytes).map_err(|_| {
                CapsuleError::Crypto(format!(
                    "invalid ML-KEM-768 encaps key length {} (expected {})",
                    ek_bytes.len(),
                    ml_kem_768::EK_LEN
                ))
            })?;
            let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|e| {
                CapsuleError::Crypto(format!("invalid ML-KEM-768 encaps key: {e:?}"))
            })?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|e| CapsuleError::Crypto(format!("ML-KEM-768 encaps failed: {e:?}")))?;
            let ss_bytes = Zeroizing::new(ss.into_bytes());
            let ct_bytes = ct.into_bytes().to_vec();

            let mut ck = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut *ck)
                .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;

            let (wrap_key, wrap_nonce) = derive_wrap_key_and_nonce(&ss_bytes, &ct_bytes);
            let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
            let encrypted_key = cipher
                .encrypt(
                    Nonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: &*ck,
                        aad: &config.owner_pk_hash,
                    },
                )
                .map_err(|_| CapsuleError::Crypto("content key wrapping failed".to_string()))?;

            (
                AccessMode::PrivateMlKem768 {
                    encapsulated_ct: ct_bytes,
                    encrypted_key,
                },
                Some(ck),
            )
        } else {
            (AccessMode::Public, None)
        };

    let chunk_size = config.chunk_size as usize;
    let slices: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(chunk_size).collect()
    };

    let mut chunks = Vec::with_capacity(slices.len());
    let mut chunk_leaves = Vec::with_capacity(slices.len());

    for (idx, plain_slice) in slices.iter().enumerate() {
        let chunk_index = u32::try_from(idx)
            .map_err(|_| CapsuleError::InvalidParams("chunk count exceeds u32::MAX".to_string()))?;
        let plaintext_len = u32::try_from(plain_slice.len())
            .map_err(|_| CapsuleError::InvalidParams("chunk exceeds u32::MAX".to_string()))?;

        let stored_bytes: Vec<u8> = if let Some(ck) = &content_key {
            let nonce = derive_chunk_nonce(ck, chunk_index);
            let aad = chunk_aad(&config.owner_pk_hash, chunk_index, plaintext_len);
            let cipher = ChaCha20Poly1305::new((&**ck).into());
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: plain_slice,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    CapsuleError::Crypto(format!("chunk {chunk_index} encryption failed"))
                })?
        } else {
            plain_slice.to_vec()
        };

        let label = format!("capsule-chunk-{chunk_index}");
        let (storage_manifest, shards) = veylon_storage::encode(
            &label,
            &stored_bytes,
            usize::from(config.data_shards),
            usize::from(config.total_shards),
        )?;

        let encoded = EncodedChunk {
            chunk_index,
            plaintext_len,
            storage_manifest,
            shards,
        };
        chunk_leaves.push(encoded.commitment().leaf_hash());
        chunks.push(encoded);
    }

    let chunks_merkle_root = veylon_storage::merkle_root(&chunk_leaves);
    let chunk_count = u32::try_from(chunks.len())
        .map_err(|_| CapsuleError::InvalidParams("chunk count exceeds u32::MAX".to_string()))?;

    let manifest = CapsuleManifest::build(
        payload.len() as u64,
        config.chunk_size,
        chunk_count,
        config.data_shards,
        config.total_shards,
        chunks_merkle_root,
        config.content_type.clone(),
        access_mode,
        config.owner_pk_hash,
    )?;

    Ok(EncodedCapsule {
        manifest,
        chunks,
        chunk_leaves,
    })
}

/// Unwrap the 32-byte ChaCha20-Poly1305 content key from a private ML-KEM-768 `CapsuleManifest`.
pub fn unwrap_content_key(
    manifest: &CapsuleManifest,
    recipient_dk: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CapsuleError> {
    let (encapsulated_ct, encrypted_key) = match &manifest.access_mode {
        AccessMode::PrivateMlKem768 {
            encapsulated_ct,
            encrypted_key,
        } => (encapsulated_ct, encrypted_key),
        AccessMode::Public => {
            return Err(CapsuleError::Crypto(
                "cannot unwrap key for a public capsule".to_string(),
            ));
        }
    };

    let dk_arr = <[u8; ml_kem_768::DK_LEN]>::try_from(recipient_dk).map_err(|_| {
        CapsuleError::Crypto(format!(
            "invalid ML-KEM-768 decaps key length {} (expected {})",
            recipient_dk.len(),
            ml_kem_768::DK_LEN
        ))
    })?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 decaps key: {e:?}")))?;
    let ct_arr = <[u8; ml_kem_768::CT_LEN]>::try_from(encapsulated_ct.as_slice())
        .map_err(|_| CapsuleError::Crypto("invalid ML-KEM-768 ciphertext length".to_string()))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 ciphertext: {e:?}")))?;

    let ss = dk
        .try_decaps(&ct)
        .map_err(|e| CapsuleError::Crypto(format!("ML-KEM-768 decaps failed: {e:?}")))?;
    let ss_bytes = Zeroizing::new(ss.into_bytes());
    let (wrap_key, wrap_nonce) = derive_wrap_key_and_nonce(&ss_bytes, encapsulated_ct);

    let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
    let plain_key = cipher
        .decrypt(
            Nonce::from_slice(&wrap_nonce),
            Payload {
                msg: encrypted_key.as_slice(),
                aad: &manifest.owner_pk_hash,
            },
        )
        .map_err(|_| {
            CapsuleError::Crypto(
                "ML-KEM-768 content key decryption failed (wrong key or tampered)".to_string(),
            )
        })?;

    let key_arr: [u8; 32] = plain_key
        .try_into()
        .map_err(|_| CapsuleError::Crypto("decrypted content key has wrong length".to_string()))?;
    Ok(Zeroizing::new(key_arr))
}

/// Random-access streaming reconstruction of a single chunk `i` from any `N` of its `K` shards.
///
/// Verifies the L1 `CapsuleManifest`, the chunk's Merkle inclusion into `chunks_merkle_root`,
/// the chunk's Reed-Solomon storage manifest, and (for private capsules) ML-KEM-768 +
/// ChaCha20-Poly1305 decryption.
pub fn reconstruct_chunk(
    manifest: &CapsuleManifest,
    proof: &ChunkStreamProof,
    shards: Vec<Option<Vec<u8>>>,
    recipient_dk: Option<&[u8]>,
) -> Result<Vec<u8>, CapsuleError> {
    manifest.verify()?;

    if proof.chunk_index >= manifest.chunk_count {
        return Err(CapsuleError::InvalidProof(format!(
            "chunk_index {} >= chunk_count {}",
            proof.chunk_index, manifest.chunk_count
        )));
    }
    if proof.storage_manifest.data_shards != u32::from(manifest.data_shards)
        || proof.storage_manifest.total_shards != u32::from(manifest.total_shards)
    {
        return Err(CapsuleError::InvalidProof(
            "chunk storage manifest shard params do not match capsule manifest".to_string(),
        ));
    }
    proof.storage_manifest.verify()?;

    let commitment = ChunkCommitment {
        chunk_index: proof.chunk_index,
        plaintext_len: proof.plaintext_len,
        payload_hash: proof.storage_manifest.payload_hash,
        shard_merkle_root: proof.storage_manifest.shard_merkle_root,
        storage_manifest_root: proof.storage_manifest.manifest_root,
    };
    let leaf = commitment.leaf_hash();
    if !veylon_storage::verify_merkle(
        &manifest.chunks_merkle_root,
        &leaf,
        proof.chunk_index as usize,
        manifest.chunk_count as usize,
        &proof.chunk_merkle_proof,
    ) {
        return Err(CapsuleError::InvalidProof(format!(
            "chunk {} merkle proof failed against chunks_merkle_root",
            proof.chunk_index
        )));
    }

    let (stored_bytes, _used_indices) =
        veylon_storage::reconstruct(&proof.storage_manifest, shards)?;

    match &manifest.access_mode {
        AccessMode::Public => {
            if stored_bytes.len() != proof.plaintext_len as usize {
                return Err(CapsuleError::InvalidProof(
                    "reconstructed chunk length mismatch".to_string(),
                ));
            }
            Ok(stored_bytes)
        }
        AccessMode::PrivateMlKem768 { .. } => {
            let dk = recipient_dk.ok_or_else(|| {
                CapsuleError::Crypto(
                    "recipient decapsulation key required for private capsule".to_string(),
                )
            })?;
            let ck = unwrap_content_key(manifest, dk)?;
            let nonce = derive_chunk_nonce(&ck, proof.chunk_index);
            let aad = chunk_aad(
                &manifest.owner_pk_hash,
                proof.chunk_index,
                proof.plaintext_len,
            );
            let cipher = ChaCha20Poly1305::new((&*ck).into());
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: stored_bytes.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    CapsuleError::Crypto(format!(
                        "chunk {} AEAD decryption failed",
                        proof.chunk_index
                    ))
                })?;
            if plaintext.len() != proof.plaintext_len as usize {
                return Err(CapsuleError::Crypto(
                    "decrypted chunk length does not match committed plaintext_len".to_string(),
                ));
            }
            Ok(plaintext)
        }
    }
}

/// Reconstruct the entire payload across all chunks (using all available shards per chunk).
pub fn reconstruct_full_capsule(
    capsule: &EncodedCapsule,
    recipient_dk: Option<&[u8]>,
) -> Result<Vec<u8>, CapsuleError> {
    capsule.manifest.verify()?;
    let mut out = Vec::with_capacity(capsule.manifest.total_bytes as usize);
    for chunk in &capsule.chunks {
        let proof = capsule.stream_proof(chunk.chunk_index)?;
        let shards: Vec<Option<Vec<u8>>> = chunk.shards.iter().cloned().map(Some).collect();
        let plain = reconstruct_chunk(&capsule.manifest, &proof, shards, recipient_dk)?;
        out.extend_from_slice(&plain);
    }
    if out.len() as u64 != capsule.manifest.total_bytes {
        return Err(CapsuleError::InvalidManifest(format!(
            "reconstructed total bytes {} != manifest total_bytes {}",
            out.len(),
            capsule.manifest.total_bytes
        )));
    }
    Ok(out)
}
