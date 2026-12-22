//! Holographic Streaming Range-Shards (`HSRS v1`) for Veylon VeilOS L2.
//!
//! Enables arbitrary random-access byte-range streaming (MP4/WebM `moov` seek, MP3/FLAC frames,
//! PDF xref/page jumps) directly from distributed Reed-Solomon `GF(2^8)` holographic shards.
//!
//! Only the chunks covering the requested byte range are fetched. Every shard is verified against
//! its BLAKE3 Merkle inclusion proof committed inside the L1 `CapsuleManifest` before RS
//! reconstruction; tampered or corrupted shards are rejected and skipped automatically in favor
//! of valid shards, tolerating up to `K - N` missing or corrupted shards per chunk.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chunker::{chunk_aad, derive_chunk_nonce, ChunkStreamProof, EncodedChunk};
use crate::error::CapsuleError;
use crate::manifest::{AccessMode, CapsuleManifest, ChunkCommitment, Hash};

/// Half-open byte range `[start, end_exclusive)` within a Capsule's plaintext payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    /// Inclusive starting byte offset.
    pub start: u64,
    /// Exclusive ending byte offset.
    pub end_exclusive: u64,
}

/// Deterministic chunk-level execution plan for reading a `ByteRange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRangePlan {
    /// First chunk index (inclusive) overlapping the requested range.
    pub first_chunk: u32,
    /// Last chunk index (inclusive) overlapping the requested range.
    pub last_chunk: u32,
    /// Number of leading bytes to skip in `first_chunk`.
    pub head_skip: usize,
    /// Number of bytes from offset 0 to take from `last_chunk` (exclusive end offset within `last_chunk`).
    pub tail_take: usize,
    /// Total exact byte length expected from the range read.
    pub expected_len: usize,
}

impl ByteRange {
    /// Create a validated half-open byte range `[start, end_exclusive)`.
    pub fn new(start: u64, end_exclusive: u64) -> Result<Self, CapsuleError> {
        if start >= end_exclusive {
            return Err(CapsuleError::InvalidParams(format!(
                "invalid byte range [{start}..{end_exclusive}): start must be < end_exclusive"
            )));
        }
        Ok(Self {
            start,
            end_exclusive,
        })
    }

    /// Length of the range in bytes.
    pub fn len(&self) -> u64 {
        self.end_exclusive.saturating_sub(self.start)
    }

    /// Returns true if the range is empty (`start >= end_exclusive`).
    pub fn is_empty(&self) -> bool {
        self.start >= self.end_exclusive
    }

    /// Deterministically map `[start, end_exclusive)` onto
    /// `(first_chunk..=last_chunk, head_skip, tail_take)` for a payload of `total_bytes`
    /// split into `chunk_size`-byte chunks.
    pub fn plan(&self, total_bytes: u64, chunk_size: u32) -> Result<ChunkRangePlan, CapsuleError> {
        if chunk_size == 0 {
            return Err(CapsuleError::InvalidParams(
                "chunk_size must be non-zero".to_string(),
            ));
        }
        if self.start >= self.end_exclusive {
            return Err(CapsuleError::InvalidParams(format!(
                "empty or inverted byte range [{}..{})",
                self.start, self.end_exclusive
            )));
        }
        if self.end_exclusive > total_bytes {
            return Err(CapsuleError::InvalidParams(format!(
                "byte range [{}..{}) exceeds total_bytes {}",
                self.start, self.end_exclusive, total_bytes
            )));
        }

        let cs = u64::from(chunk_size);
        let first_u64 = self.start / cs;
        let last_u64 = (self.end_exclusive - 1) / cs;

        let first_chunk = u32::try_from(first_u64).map_err(|_| {
            CapsuleError::InvalidParams("first_chunk exceeds u32::MAX".to_string())
        })?;
        let last_chunk = u32::try_from(last_u64).map_err(|_| {
            CapsuleError::InvalidParams("last_chunk exceeds u32::MAX".to_string())
        })?;

        let head_skip = (self.start % cs) as usize;
        let tail_take = (((self.end_exclusive - 1) % cs) + 1) as usize;
        let expected_len = usize::try_from(self.end_exclusive - self.start).map_err(|_| {
            CapsuleError::InvalidParams("requested range exceeds usize::MAX".to_string())
        })?;

        Ok(ChunkRangePlan {
            first_chunk,
            last_chunk,
            head_skip,
            tail_take,
            expected_len,
        })
    }
}

/// Detailed telemetry returned alongside the reconstructed byte slice from `HsrsStreamReader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HsrsReadReport {
    /// Exact plaintext bytes for the requested `ByteRange`.
    pub bytes: Vec<u8>,
    /// Chunk indices fetched and reconstructed (strictly `first_chunk..=last_chunk`).
    pub chunks_fetched: Vec<u32>,
    /// Number of shards that passed BLAKE3 Merkle inclusion verification.
    pub shards_verified: usize,
    /// Number of tampered or corrupted shards rejected by Merkle verification and skipped.
    pub shards_rejected: usize,
    /// Number of unavailable (`None`) shard slots encountered while scanning.
    pub shards_missing: usize,
}

/// Compute the BLAKE3 Merkle inclusion proof for shard `shard_idx` within an `EncodedChunk`.
pub fn chunk_shard_merkle_proof(
    chunk: &EncodedChunk,
    shard_idx: usize,
) -> Result<Vec<Hash>, CapsuleError> {
    if shard_idx >= chunk.storage_manifest.shard_hashes.len() {
        return Err(CapsuleError::InvalidParams(format!(
            "shard_idx {shard_idx} out of range (total_shards={})",
            chunk.storage_manifest.shard_hashes.len()
        )));
    }
    Ok(veylon_storage::merkle_proof(
        &chunk.storage_manifest.shard_hashes,
        shard_idx,
    ))
}

/// Random-access holographic streaming reader (`HSRS v1`).
///
/// Fetches, Merkle-verifies, Reed-Solomon reconstructs, and (for private capsules) decrypts
/// ONLY the chunks overlapping a requested `ByteRange`, entirely in RAM.
pub struct HsrsStreamReader {
    manifest: CapsuleManifest,
    content_key: Option<Zeroizing<[u8; 32]>>,
}

impl HsrsStreamReader {
    /// Construct a new `HsrsStreamReader` for a verified `CapsuleManifest`.
    ///
    /// For `AccessMode::PrivateMlKem768`, a 32-byte `content_key` (unwrapped either from the
    /// manifest via `unwrap_content_key` or from a `PqKeyring`) must be supplied.
    /// For `AccessMode::Public`, `content_key` must be `None`.
    pub fn new(
        manifest: CapsuleManifest,
        content_key: Option<[u8; 32]>,
    ) -> Result<Self, CapsuleError> {
        manifest.verify()?;
        match (&manifest.access_mode, &content_key) {
            (AccessMode::PrivateMlKem768 { .. }, None) => {
                return Err(CapsuleError::Crypto(
                    "content_key is required for private capsule streaming".to_string(),
                ));
            }
            (AccessMode::Public, Some(_)) => {
                return Err(CapsuleError::InvalidParams(
                    "content_key must be None for public capsule streaming".to_string(),
                ));
            }
            _ => {}
        }
        Ok(Self {
            manifest,
            content_key: content_key.map(Zeroizing::new),
        })
    }

    /// Borrow the verified `CapsuleManifest`.
    pub fn manifest(&self) -> &CapsuleManifest {
        &self.manifest
    }

    /// Read the exact plaintext slice for `range`, fetching only the chunks overlapping `range`.
    pub fn read_range<FP, FS>(
        &self,
        range: ByteRange,
        proof_provider: FP,
        shard_provider: FS,
    ) -> Result<Vec<u8>, CapsuleError>
    where
        FP: FnMut(u32) -> Result<ChunkStreamProof, CapsuleError>,
        FS: FnMut(u32, u16) -> Result<Option<(Vec<u8>, Vec<Hash>)>, CapsuleError>,
    {
        Ok(self
            .read_range_with_report(range, proof_provider, shard_provider)?
            .bytes)
    }

    /// Read the exact plaintext slice for `range` and return verification telemetry.
    pub fn read_range_with_report<FP, FS>(
        &self,
        range: ByteRange,
        mut proof_provider: FP,
        mut shard_provider: FS,
    ) -> Result<HsrsReadReport, CapsuleError>
    where
        FP: FnMut(u32) -> Result<ChunkStreamProof, CapsuleError>,
        FS: FnMut(u32, u16) -> Result<Option<(Vec<u8>, Vec<Hash>)>, CapsuleError>,
    {
        let plan = range.plan(self.manifest.total_bytes, self.manifest.chunk_size)?;
        if plan.last_chunk >= self.manifest.chunk_count {
            return Err(CapsuleError::InvalidManifest(format!(
                "planned last_chunk {} >= manifest chunk_count {}",
                plan.last_chunk, self.manifest.chunk_count
            )));
        }

        let need_shards = usize::from(self.manifest.data_shards);
        let total_shards = self.manifest.total_shards;

        let mut output = Vec::with_capacity(plan.expected_len);
        let mut chunks_fetched =
            Vec::with_capacity((plan.last_chunk - plan.first_chunk + 1) as usize);
        let mut shards_verified = 0usize;
        let mut shards_rejected = 0usize;
        let mut shards_missing = 0usize;

        for chunk_idx in plan.first_chunk..=plan.last_chunk {
            let proof = proof_provider(chunk_idx)?;
            self.verify_chunk_proof(chunk_idx, &proof)?;

            let mut slots: Vec<Option<Vec<u8>>> = vec![None; usize::from(total_shards)];
            let mut valid_count = 0usize;

            for shard_idx in 0..total_shards {
                if valid_count >= need_shards {
                    break;
                }
                match shard_provider(chunk_idx, shard_idx)? {
                    None => {
                        shards_missing += 1;
                    }
                    Some((shard_bytes, shard_proof)) => {
                        match proof.storage_manifest.verify_shard(
                            usize::from(shard_idx),
                            &shard_bytes,
                            &shard_proof,
                        ) {
                            Ok(()) => {
                                slots[usize::from(shard_idx)] = Some(shard_bytes);
                                valid_count += 1;
                                shards_verified += 1;
                            }
                            Err(_) => {
                                // Tampered or corrupted shard failed BLAKE3 Merkle verification;
                                // reject and continue searching for another valid shard.
                                shards_rejected += 1;
                            }
                        }
                    }
                }
            }

            if valid_count < need_shards {
                return Err(CapsuleError::Storage(format!(
                    "chunk {chunk_idx}: only {valid_count} valid shards available (need {need_shards}, rejected={shards_rejected}, missing={shards_missing})"
                )));
            }

            let (stored_bytes, _used) =
                veylon_storage::reconstruct(&proof.storage_manifest, slots)?;

            let plain_chunk = Zeroizing::new(self.decrypt_if_private(&proof, stored_bytes)?);
            let slice_start = if chunk_idx == plan.first_chunk {
                plan.head_skip
            } else {
                0
            };
            let slice_end = if chunk_idx == plan.last_chunk {
                plan.tail_take
            } else {
                plain_chunk.len()
            };

            if slice_start > slice_end || slice_end > plain_chunk.len() {
                return Err(CapsuleError::InvalidProof(format!(
                    "chunk {chunk_idx} slice [{slice_start}..{slice_end}) out of bounds (len={})",
                    plain_chunk.len()
                )));
            }

            output.extend_from_slice(&plain_chunk[slice_start..slice_end]);
            chunks_fetched.push(chunk_idx);
        }

        if output.len() != plan.expected_len {
            return Err(CapsuleError::InvalidProof(format!(
                "reconstructed range length {} != expected {}",
                output.len(),
                plan.expected_len
            )));
        }

        Ok(HsrsReadReport {
            bytes: output,
            chunks_fetched,
            shards_verified,
            shards_rejected,
            shards_missing,
        })
    }

    fn verify_chunk_proof(
        &self,
        expected_chunk_idx: u32,
        proof: &ChunkStreamProof,
    ) -> Result<(), CapsuleError> {
        if proof.chunk_index != expected_chunk_idx {
            return Err(CapsuleError::InvalidProof(format!(
                "chunk proof index {} != expected {}",
                proof.chunk_index, expected_chunk_idx
            )));
        }
        if proof.chunk_index >= self.manifest.chunk_count {
            return Err(CapsuleError::InvalidProof(format!(
                "chunk_index {} >= chunk_count {}",
                proof.chunk_index, self.manifest.chunk_count
            )));
        }
        if proof.storage_manifest.data_shards != u32::from(self.manifest.data_shards)
            || proof.storage_manifest.total_shards != u32::from(self.manifest.total_shards)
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
            &self.manifest.chunks_merkle_root,
            &leaf,
            proof.chunk_index as usize,
            self.manifest.chunk_count as usize,
            &proof.chunk_merkle_proof,
        ) {
            return Err(CapsuleError::InvalidProof(format!(
                "chunk {} merkle proof failed against chunks_merkle_root",
                proof.chunk_index
            )));
        }
        Ok(())
    }

    fn decrypt_if_private(
        &self,
        proof: &ChunkStreamProof,
        stored_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, CapsuleError> {
        match &self.manifest.access_mode {
            AccessMode::Public => {
                if stored_bytes.len() != proof.plaintext_len as usize {
                    return Err(CapsuleError::InvalidProof(
                        "reconstructed chunk length mismatch".to_string(),
                    ));
                }
                Ok(stored_bytes)
            }
            AccessMode::PrivateMlKem768 { .. } => {
                let ck = self.content_key.as_ref().ok_or_else(|| {
                    CapsuleError::Crypto("missing content_key for private capsule".to_string())
                })?;
                let nonce = derive_chunk_nonce(ck, proof.chunk_index);
                let aad = chunk_aad(
                    &self.manifest.owner_pk_hash,
                    proof.chunk_index,
                    proof.plaintext_len,
                );
                let cipher = ChaCha20Poly1305::new((&**ck).into());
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
}
