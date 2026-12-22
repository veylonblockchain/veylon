//! Layer 3 (Discovery): QV-Kademlia 256-bit XOR routing table with Argon2id memory-hard
//! epoch PoW PeerID admission, `/16`/`/48`/ASN Eclipse diversity caps, deterministic
//! `chain_work`-weighted peer scoring, and persistent `anchors.json` storage.

use crate::nat_relay::leading_zero_bits;
use crate::{MeshError, PeerId};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

/// Network prefix grouping for Eclipse resistance (`/16` IPv4, `/48` IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubnetPrefix {
    Ipv4Slash16([u8; 2]),
    Ipv6Slash48([u8; 6]),
}

impl SubnetPrefix {
    /// Extract the `/16` IPv4 or `/48` IPv6 prefix from an IP address.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::Ipv4Slash16([o[0], o[1]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::Ipv6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

/// Configuration for memory-hard Argon2id epoch PoW PeerID admission.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PowAdmissionConfig {
    /// Epoch duration in seconds (default: 7 days = 604,800s).
    pub epoch_secs: u64,
    /// Required leading zero bits on the Argon2id work hash (default: 8).
    pub difficulty_bits: u32,
    /// Argon2id memory cost in KiB (default: 16,384 KiB = 16 MiB).
    pub mem_kib: u32,
    /// Argon2id time cost / passes (default: 1).
    pub passes: u32,
}

impl Default for PowAdmissionConfig {
    fn default() -> Self {
        Self {
            epoch_secs: 604_800,
            difficulty_bits: 8,
            mem_kib: 16_384,
            passes: 1,
        }
    }
}

/// Epoch-bound memory-hard PoW admission proof for a 256-bit PeerID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowAdmissionTicket {
    pub peer_id: PeerId,
    pub epoch: u64,
    pub nonce: u64,
    pub work_hash: [u8; 32],
}

impl PowAdmissionTicket {
    /// Compute the epoch index for `unix_secs`.
    pub fn epoch_for_time(unix_secs: u64, epoch_secs: u64) -> u64 {
        unix_secs / epoch_secs.max(1)
    }

    /// Evaluate the memory-hard Argon2id QV-RAM admission hash for a candidate nonce.
    pub fn compute_work_hash(
        genesis_hash: &[u8; 32],
        mldsa_pk: &[u8],
        epoch: u64,
        nonce: u64,
        cfg: &PowAdmissionConfig,
    ) -> Result<[u8; 32], MeshError> {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.dht.admit.v1");
        h.update(genesis_hash);
        h.update(mldsa_pk);
        h.update(&epoch.to_be_bytes());
        h.update(&nonce.to_be_bytes());
        let challenge = *h.finalize().as_bytes();

        let mut salt = [0u8; 16];
        salt[..8].copy_from_slice(&epoch.to_be_bytes());
        salt[8..16].copy_from_slice(&genesis_hash[..8]);

        let params = Params::new(cfg.mem_kib.max(8), cfg.passes.max(1), 1, Some(32))
            .map_err(|e| MeshError::InvalidPow(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon2
            .hash_password_into(&challenge, &salt, &mut out)
            .map_err(|e| MeshError::InvalidPow(e.to_string()))?;
        Ok(out)
    }

    /// Mine a valid epoch PoW admission ticket for `mldsa_pk`.
    pub fn mine(
        genesis_hash: &[u8; 32],
        mldsa_pk: &[u8],
        now_secs: u64,
        cfg: &PowAdmissionConfig,
    ) -> Result<Self, MeshError> {
        let peer_id = PeerId::from_mldsa_pk(mldsa_pk);
        let epoch = Self::epoch_for_time(now_secs, cfg.epoch_secs);
        let mut nonce = 0u64;
        loop {
            let work_hash = Self::compute_work_hash(genesis_hash, mldsa_pk, epoch, nonce, cfg)?;
            if leading_zero_bits(&work_hash) >= cfg.difficulty_bits {
                return Ok(Self {
                    peer_id,
                    epoch,
                    nonce,
                    work_hash,
                });
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    /// Verify that this admission ticket matches `mldsa_pk`, is for the current epoch,
    /// and meets the required Argon2id memory-hard PoW difficulty.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        mldsa_pk: &[u8],
        now_secs: u64,
        cfg: &PowAdmissionConfig,
    ) -> Result<(), MeshError> {
        let expected_peer = PeerId::from_mldsa_pk(mldsa_pk);
        if self.peer_id != expected_peer {
            return Err(MeshError::InvalidPow(
                "PeerId does not match ML-DSA-65 public key".to_string(),
            ));
        }
        let current_epoch = Self::epoch_for_time(now_secs, cfg.epoch_secs);
        if self.epoch != current_epoch {
            return Err(MeshError::InvalidPow(format!(
                "expired or future PoW epoch: expected {current_epoch}, got {}",
                self.epoch
            )));
        }
        let recomputed =
            Self::compute_work_hash(genesis_hash, mldsa_pk, self.epoch, self.nonce, cfg)?;
        if recomputed != self.work_hash {
            return Err(MeshError::InvalidPow("work_hash mismatch".to_string()));
        }
        if leading_zero_bits(&self.work_hash) < cfg.difficulty_bits {
            return Err(MeshError::InvalidPow(
                "insufficient PoW difficulty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Deterministic, cryptographically verifiable peer scoring metrics.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct PeerMetrics {
    /// Cumulative verified PoW chain work reported by this peer's headers.
    pub chain_work: u128,
    /// Count of valid consensus messages delivered.
    pub valid_messages: u64,
    /// Count of duplicate or junk messages delivered.
    pub duplicate_messages: u64,
    /// Observed continuous uptime in seconds.
    pub uptime_secs: u64,
    /// Observed median RTT in milliseconds.
    pub rtt_ms: u32,
}

impl PeerMetrics {
    /// Deterministic work-weighted retention score.
    ///
    /// Cumulative `chain_work` dominates; valid-to-duplicate ratio, uptime, and low RTT
    /// break ties among peers at the same tip.
    pub fn score(&self) -> u128 {
        let total = self.valid_messages.saturating_add(self.duplicate_messages);
        let quality_bps: u128 = if total == 0 {
            5_000
        } else {
            (u128::from(self.valid_messages) * 10_000) / u128::from(total)
        };
        let rtt_bonus = u128::from(1_000u32.saturating_sub(self.rtt_ms.min(1_000)));
        self.chain_work
            .saturating_mul(1_000_000)
            .saturating_add(quality_bps * 100)
            .saturating_add(u128::from(self.uptime_secs.min(86_400)))
            .saturating_add(rtt_bonus)
    }
}

/// Verified peer entry stored in a QV-Kademlia k-bucket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub peer_id: PeerId,
    pub mldsa_pk: Vec<u8>,
    pub addr: SocketAddr,
    pub asn: u32,
    pub pow_ticket: PowAdmissionTicket,
    pub metrics: PeerMetrics,
}

/// Configuration for the Eclipse-proof QV-Kademlia routing table.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct KademliaConfig {
    /// Maximum peers per XOR k-bucket (default: 20).
    pub k_bucket_size: usize,
    /// Max peers per `/16` IPv4 or `/48` IPv6 prefix per k-bucket (default: 2).
    pub max_per_subnet_per_bucket: usize,
    /// Max peers per ASN per k-bucket (default: 2).
    pub max_per_asn_per_bucket: usize,
    /// Table-wide cap per `/16` IPv4 or `/48` IPv6 prefix (default: 2).
    pub max_per_subnet_total: usize,
    /// Table-wide cap per ASN (default: 2).
    pub max_per_asn_total: usize,
    /// Epoch PoW admission parameters.
    pub pow: PowAdmissionConfig,
}

impl Default for KademliaConfig {
    fn default() -> Self {
        Self {
            k_bucket_size: 20,
            max_per_subnet_per_bucket: 2,
            max_per_asn_per_bucket: 2,
            max_per_subnet_total: 2,
            max_per_asn_total: 2,
            pow: PowAdmissionConfig::default(),
        }
    }
}

/// 256-bit XOR Kademlia routing table hardened against Sybil and Eclipse attacks.
pub struct QvKademliaTable {
    local_id: PeerId,
    genesis_hash: [u8; 32],
    config: KademliaConfig,
    buckets: BTreeMap<usize, Vec<PeerRecord>>,
}

impl QvKademliaTable {
    pub fn new(local_id: PeerId, genesis_hash: [u8; 32], config: KademliaConfig) -> Self {
        Self {
            local_id,
            genesis_hash,
            config,
            buckets: BTreeMap::new(),
        }
    }

    /// Total number of verified peers in the routing table.
    pub fn len(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }

    /// Returns true if the routing table contains no peers.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Count peers currently stored from `subnet`.
    pub fn count_subnet(&self, subnet: SubnetPrefix) -> usize {
        self.buckets
            .values()
            .flat_map(|b| b.iter())
            .filter(|p| SubnetPrefix::from_ip(p.addr.ip()) == subnet)
            .count()
    }

    /// Count peers currently stored from `asn`.
    pub fn count_asn(&self, asn: u32) -> usize {
        self.buckets
            .values()
            .flat_map(|b| b.iter())
            .filter(|p| p.asn == asn)
            .count()
    }

    /// Insert or update a peer after verifying its Argon2id epoch PoW ticket and
    /// enforcing `/16`/`/48` subnet and ASN Eclipse caps.
    pub fn insert(&mut self, record: PeerRecord, now_secs: u64) -> Result<(), MeshError> {
        if record.peer_id == self.local_id {
            return Err(MeshError::InvalidPeerId(
                "cannot insert local PeerId".to_string(),
            ));
        }

        record.pow_ticket.verify(
            &self.genesis_hash,
            &record.mldsa_pk,
            now_secs,
            &self.config.pow,
        )?;

        let bucket_idx = self.local_id.common_prefix_len(&record.peer_id).min(255);
        let subnet = SubnetPrefix::from_ip(record.addr.ip());

        // If peer already exists in this bucket, update in place.
        if let Some(bucket) = self.buckets.get_mut(&bucket_idx) {
            if let Some(existing) = bucket.iter_mut().find(|p| p.peer_id == record.peer_id) {
                *existing = record;
                return Ok(());
            }
        }

        // Enforce table-wide /16, /48, and ASN caps.
        if self.count_subnet(subnet) >= self.config.max_per_subnet_total {
            return Err(MeshError::DiversityCap(format!(
                "table-wide subnet cap ({}) reached",
                self.config.max_per_subnet_total
            )));
        }
        if self.count_asn(record.asn) >= self.config.max_per_asn_total {
            return Err(MeshError::DiversityCap(format!(
                "table-wide ASN cap ({}) reached for AS{}",
                self.config.max_per_asn_total, record.asn
            )));
        }

        let bucket = self.buckets.entry(bucket_idx).or_default();

        // Enforce per-bucket /16, /48, and ASN caps.
        let bucket_subnet_count = bucket
            .iter()
            .filter(|p| SubnetPrefix::from_ip(p.addr.ip()) == subnet)
            .count();
        if bucket_subnet_count >= self.config.max_per_subnet_per_bucket {
            return Err(MeshError::DiversityCap(
                "per-bucket subnet cap reached".to_string(),
            ));
        }
        let bucket_asn_count = bucket.iter().filter(|p| p.asn == record.asn).count();
        if bucket_asn_count >= self.config.max_per_asn_per_bucket {
            return Err(MeshError::DiversityCap(
                "per-bucket ASN cap reached".to_string(),
            ));
        }

        // If bucket is full, deterministically evict the lowest chain_work-scored peer
        // only if the new peer strictly outscores it.
        if bucket.len() >= self.config.k_bucket_size {
            if let Some((worst_idx, worst_peer)) = bucket
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.metrics.score())
            {
                if record.metrics.score() > worst_peer.metrics.score() {
                    bucket.swap_remove(worst_idx);
                } else {
                    return Err(MeshError::DiversityCap(
                        "k-bucket full and candidate chain_work score is lower".to_string(),
                    ));
                }
            }
        }

        bucket.push(record);
        Ok(())
    }

    /// Look up a peer by 256-bit PeerID.
    pub fn get(&self, peer_id: &PeerId) -> Option<&PeerRecord> {
        let bucket_idx = self.local_id.common_prefix_len(peer_id).min(255);
        self.buckets
            .get(&bucket_idx)
            .and_then(|b| b.iter().find(|p| &p.peer_id == peer_id))
    }

    /// Return up to `count` peers closest to `target` by 256-bit XOR distance.
    pub fn closest_peers(&self, target: &PeerId, count: usize) -> Vec<PeerRecord> {
        let mut all: Vec<PeerRecord> = self
            .buckets
            .values()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.sort_by_key(|p| p.peer_id.xor_distance(target));
        all.truncate(count);
        all
    }
}

/// Persistent anchor peer entry written to `anchors.json` on clean shutdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    pub peer_id: PeerId,
    pub addr: SocketAddr,
    pub asn: u32,
    pub last_chain_work: u128,
}

/// Persistent anchor peer list defeating reboot-time Eclipse floods.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorStore {
    pub anchors: Vec<AnchorRecord>,
}

impl AnchorStore {
    /// Save anchor peers as formatted JSON to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), MeshError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Load anchor peers from `path`.
    pub fn load_from_path(path: &Path) -> Result<Self, MeshError> {
        let text = std::fs::read_to_string(path)?;
        serde_json::from_str(&text).map_err(|e| MeshError::Serialization(e.to_string()))
    }
}
