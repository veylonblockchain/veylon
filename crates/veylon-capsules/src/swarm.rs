//! Watch-to-Carry Bounded Swarm Cache (`SwarmCarryCache`) and 64-byte `SamplingPoR`.
//!
//! - **`SwarmCarryCache`:** Memory-bounded LRU ring cache (`max_bytes`) allowing viewers to
//!   temporarily carry verified encrypted shards and RLNC droplets as they stream content,
//!   automatically evicting least-recently-used items when over budget, tracking peer credit
//!   metrics, and emitting fresh recoded RLNC droplets for other peers.
//! - **`SamplingPoR`:** Ultra-compact 64-byte Proof-of-Retrievability challenge and BLAKE3
//!   keyed response verifying that a peer actually holds the raw shard bytes at a random offset
//!   without transferring the shard over the wire.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::CapsuleError;
use crate::fountain::{recode_droplets, FountainDroplet};
use crate::manifest::Hash;

/// Exact wire size of `SamplingPorChallenge` in bytes (32 + 16 + 4 + 4 + 8 = 64 bytes).
pub const SAMPLING_POR_CHALLENGE_LEN: usize = 64;

const CTX_SAMPLING_POR_SHARD: &str = "Veylon/SamplingPoR/Shard/v1";
const CTX_SAMPLING_POR_RESP: &str = "Veylon/SamplingPoR/Resp/v1";

/// Peer credit and memory telemetry tracked by `SwarmCarryCache`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmStats {
    /// Current total bytes resident in the bounded cache.
    pub bytes_cached: usize,
    /// Cumulative bytes served to requesting peers (shards + recoded droplets).
    pub bytes_served: u64,
    /// Cumulative RLNC droplets recoded and emitted for other peers.
    pub droplets_recoded: u64,
    /// Cumulative LRU evictions triggered by `max_bytes` cap.
    pub evictions: u64,
}

#[derive(Debug, Clone)]
enum CacheItem {
    Shard(Vec<u8>),
    Droplet(FountainDroplet),
}

impl CacheItem {
    fn byte_len(&self) -> usize {
        match self {
            CacheItem::Shard(b) => b.len(),
            CacheItem::Droplet(d) => d.approx_size_bytes(),
        }
    }
}

/// Memory-bounded LRU Watch-to-Carry swarm cache for encrypted shards and RLNC droplets.
#[derive(Debug, Clone)]
pub struct SwarmCarryCache {
    max_bytes: usize,
    entries: BTreeMap<Hash, CacheItem>,
    lru_order: VecDeque<Hash>,
    stats: SwarmStats,
}

impl SwarmCarryCache {
    /// Construct a new bounded `SwarmCarryCache` capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Result<Self, CapsuleError> {
        if max_bytes == 0 {
            return Err(CapsuleError::InvalidParams(
                "SwarmCarryCache max_bytes must be > 0".to_string(),
            ));
        }
        Ok(Self {
            max_bytes,
            entries: BTreeMap::new(),
            lru_order: VecDeque::new(),
            stats: SwarmStats::default(),
        })
    }

    /// Configured memory cap in bytes.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Number of entries currently cached.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borrow current swarm telemetry statistics.
    pub fn stats(&self) -> &SwarmStats {
        &self.stats
    }

    /// Insert or refresh a verified encrypted shard under `shard_id`.
    /// Automatically evicts oldest LRU entries if needed to stay within `max_bytes`.
    pub fn put_shard(&mut self, shard_id: Hash, data: Vec<u8>) -> Result<(), CapsuleError> {
        self.insert_item(shard_id, CacheItem::Shard(data))
    }

    /// Retrieve a cached shard by `shard_id`, promoting it to MRU and crediting `bytes_served`.
    pub fn get_shard(&mut self, shard_id: &Hash) -> Option<Vec<u8>> {
        let bytes = match self.entries.get(shard_id) {
            Some(CacheItem::Shard(b)) => b.clone(),
            _ => return None,
        };
        self.promote_mru(shard_id);
        self.stats.bytes_served = self.stats.bytes_served.saturating_add(bytes.len() as u64);
        Some(bytes)
    }

    /// Insert or refresh a verified `FountainDroplet` under `droplet_key`.
    pub fn put_droplet(
        &mut self,
        droplet_key: Hash,
        droplet: FountainDroplet,
    ) -> Result<(), CapsuleError> {
        self.insert_item(droplet_key, CacheItem::Droplet(droplet))
    }

    /// Watch-to-Carry P2P recoding: combine `>= 2` cached droplets belonging to `commitment`
    /// into a brand-new recoded `FountainDroplet` for another peer without decoding.
    pub fn serve_recoded_droplet(
        &mut self,
        commitment: &Hash,
        recode_seed: &[u8; 32],
    ) -> Result<FountainDroplet, CapsuleError> {
        let matching_keys: Vec<Hash> = self
            .entries
            .iter()
            .filter_map(|(k, v)| match v {
                CacheItem::Droplet(d) if &d.commitment == commitment => Some(*k),
                _ => None,
            })
            .collect();

        if matching_keys.len() < 2 {
            return Err(CapsuleError::NotFound(format!(
                "need >= 2 cached droplets for commitment to recode (have {})",
                matching_keys.len()
            )));
        }

        let refs: Vec<&FountainDroplet> = matching_keys
            .iter()
            .filter_map(|k| match self.entries.get(k) {
                Some(CacheItem::Droplet(d)) => Some(d),
                _ => None,
            })
            .collect();

        let recoded = recode_droplets(&refs, recode_seed)?;
        for k in &matching_keys {
            self.promote_mru(k);
        }
        self.stats.droplets_recoded = self.stats.droplets_recoded.saturating_add(1);
        self.stats.bytes_served = self
            .stats
            .bytes_served
            .saturating_add(recoded.payload.len() as u64);
        Ok(recoded)
    }

    fn insert_item(&mut self, key: Hash, item: CacheItem) -> Result<(), CapsuleError> {
        let item_size = item.byte_len();
        if item_size > self.max_bytes {
            return Err(CapsuleError::InvalidParams(format!(
                "cache item size {item_size} exceeds max_bytes {}",
                self.max_bytes
            )));
        }

        // Remove existing entry for same key first so accounting stays exact
        if let Some(prev) = self.entries.remove(&key) {
            self.stats.bytes_cached = self.stats.bytes_cached.saturating_sub(prev.byte_len());
            self.remove_from_lru(&key);
        }

        // Evict oldest entries until item fits within max_bytes
        while self.stats.bytes_cached.saturating_add(item_size) > self.max_bytes {
            let Some(oldest_key) = self.lru_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&oldest_key) {
                self.stats.bytes_cached = self
                    .stats
                    .bytes_cached
                    .saturating_sub(evicted.byte_len());
                self.stats.evictions = self.stats.evictions.saturating_add(1);
            }
        }

        self.entries.insert(key, item);
        self.lru_order.push_back(key);
        self.stats.bytes_cached = self.stats.bytes_cached.saturating_add(item_size);
        Ok(())
    }

    fn promote_mru(&mut self, key: &Hash) {
        self.remove_from_lru(key);
        self.lru_order.push_back(*key);
    }

    fn remove_from_lru(&mut self, key: &Hash) {
        if let Some(pos) = self.lru_order.iter().position(|k| k == key) {
            self.lru_order.remove(pos);
        }
    }
}

/// Compact 64-byte Proof-of-Retrievability sampling challenge (`SamplingPoR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplingPorChallenge {
    /// Target shard identifier (32 bytes).
    pub shard_id: Hash,
    /// Fresh random challenge nonce (16 bytes).
    pub nonce: [u8; 16],
    /// Byte offset inside the shard where sampling begins (4 bytes).
    pub sample_offset: u32,
    /// Number of bytes to sample from `sample_offset` (4 bytes).
    pub sample_len: u32,
    /// Epoch counter binding the challenge in time (8 bytes).
    pub epoch: u64,
}

/// Convenience alias within `veylon_capsules::swarm`.
pub type PorChallenge = SamplingPorChallenge;

impl SamplingPorChallenge {
    /// Generate a fresh 64-byte `SamplingPorChallenge` with OS-random nonce and random offset
    /// inside a shard of `shard_len` bytes.
    pub fn generate(
        shard_id: Hash,
        shard_len: usize,
        sample_len: u32,
        epoch: u64,
    ) -> Result<Self, CapsuleError> {
        if sample_len == 0 || (sample_len as usize) > shard_len {
            return Err(CapsuleError::InvalidParams(format!(
                "invalid sample_len {sample_len} for shard_len {shard_len}"
            )));
        }
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;

        let max_offset = shard_len - (sample_len as usize);
        let sample_offset = if max_offset == 0 {
            0u32
        } else {
            let mut rnd = [0u8; 4];
            getrandom::getrandom(&mut rnd)
                .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
            (u32::from_le_bytes(rnd) as usize % (max_offset + 1)) as u32
        };

        Ok(Self {
            shard_id,
            nonce,
            sample_offset,
            sample_len,
            epoch,
        })
    }

    /// Serialize this challenge to its exact 64-byte canonical wire representation.
    pub fn to_bytes(&self) -> [u8; SAMPLING_POR_CHALLENGE_LEN] {
        let mut out = [0u8; SAMPLING_POR_CHALLENGE_LEN];
        out[0..32].copy_from_slice(&self.shard_id);
        out[32..48].copy_from_slice(&self.nonce);
        out[48..52].copy_from_slice(&self.sample_offset.to_le_bytes());
        out[52..56].copy_from_slice(&self.sample_len.to_le_bytes());
        out[56..64].copy_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Deserialize a 64-byte canonical `SamplingPorChallenge`.
    pub fn from_bytes(bytes: &[u8; SAMPLING_POR_CHALLENGE_LEN]) -> Self {
        let mut shard_id = [0u8; 32];
        shard_id.copy_from_slice(&bytes[0..32]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[32..48]);
        let sample_offset = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        let sample_len = u32::from_le_bytes([bytes[52], bytes[53], bytes[54], bytes[55]]);
        let epoch = u64::from_le_bytes([
            bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63],
        ]);
        Self {
            shard_id,
            nonce,
            sample_offset,
            sample_len,
            epoch,
        }
    }
}

/// Compact proof returned by a peer answering a 64-byte `SamplingPorChallenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplingPorProof {
    /// Target shard identifier.
    pub shard_id: Hash,
    /// Domain-separated BLAKE3 digest of the full shard bytes.
    pub shard_digest: Hash,
    /// Keyed BLAKE3 proof over the exact sampled slice bound to the 64-byte challenge.
    pub response_mac: Hash,
}

/// Convenience alias within `veylon_capsules::swarm`.
pub type PorProof = SamplingPorProof;

/// Compute the domain-separated BLAKE3 digest of a shard for `SamplingPoR`.
pub fn sampling_por_shard_digest(shard_bytes: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_SAMPLING_POR_SHARD);
    h.update(&(shard_bytes.len() as u64).to_le_bytes());
    h.update(shard_bytes);
    *h.finalize().as_bytes()
}

fn compute_sampling_mac(
    challenge: &SamplingPorChallenge,
    shard_digest: &Hash,
    sample_slice: &[u8],
) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_SAMPLING_POR_RESP);
    h.update(&challenge.to_bytes());
    h.update(shard_digest);
    h.update(sample_slice);
    *h.finalize().as_bytes()
}

/// Answer a 64-byte `SamplingPorChallenge` using the local shard bytes.
pub fn answer_sampling_por(
    shard_bytes: &[u8],
    challenge: &SamplingPorChallenge,
) -> Result<SamplingPorProof, CapsuleError> {
    let start = challenge.sample_offset as usize;
    let len = challenge.sample_len as usize;
    let end = start
        .checked_add(len)
        .ok_or_else(|| CapsuleError::InvalidPor("sampling range overflow".to_string()))?;
    if len == 0 || end > shard_bytes.len() {
        return Err(CapsuleError::InvalidPor(format!(
            "sampling range [{start}..{end}) out of bounds for shard len {}",
            shard_bytes.len()
        )));
    }
    let shard_digest = sampling_por_shard_digest(shard_bytes);
    let response_mac = compute_sampling_mac(challenge, &shard_digest, &shard_bytes[start..end]);
    Ok(SamplingPorProof {
        shard_id: challenge.shard_id,
        shard_digest,
        response_mac,
    })
}

/// Verify a `SamplingPorProof` against the expected full shard bytes.
pub fn verify_sampling_por(
    challenge: &SamplingPorChallenge,
    proof: &SamplingPorProof,
    expected_shard_bytes: &[u8],
) -> bool {
    let start = challenge.sample_offset as usize;
    let len = challenge.sample_len as usize;
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    if len == 0 || end > expected_shard_bytes.len() {
        return false;
    }
    let expected_digest = sampling_por_shard_digest(expected_shard_bytes);
    verify_sampling_por_with_slice(
        challenge,
        proof,
        &expected_shard_bytes[start..end],
        &expected_digest,
    )
}

/// Verify a `SamplingPorProof` given only the expected sampled slice and precomputed shard digest.
pub fn verify_sampling_por_with_slice(
    challenge: &SamplingPorChallenge,
    proof: &SamplingPorProof,
    expected_slice: &[u8],
    expected_shard_digest: &Hash,
) -> bool {
    if proof.shard_id != challenge.shard_id
        || &proof.shard_digest != expected_shard_digest
        || expected_slice.len() != challenge.sample_len as usize
    {
        return false;
    }
    let expected_mac = compute_sampling_mac(challenge, expected_shard_digest, expected_slice);
    proof.response_mac == expected_mac
}
