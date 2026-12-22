//! Veylon PQ-Mesh v1: Four-layer post-quantum and AI-resistant decentralized P2P mesh.
//!
//! - **Layer 1** (`handshake`, `ratchet`, `transport`): `VEYPQ/2` hybrid X25519 + ML-KEM-768
//!   key exchange, mutual ML-DSA-65 authentication, 256-bit BLAKE3 `PeerId`, stateless anti-DoS
//!   retry cookies, and forward-secure BLAKE3 AEAD key ratcheting over async framed streams.
//! - **Layer 2** (`nat_relay`): Consent-based UPnP/NAT-PMP port mapping with hostile-LAN AutoNAT
//!   verification, DCUtR simultaneous UDP hole-punch coordination, and PoW-stamped Rotating
//!   Community Relay Ring with strict TTL and byte caps.
//! - **Layer 3** (`kademlia`, `dandelion`, `padding`): `QV-Kademlia` 256-bit XOR routing table
//!   with Argon2id memory-hard epoch PoW PeerID admission, `/16`/`/48`/ASN Eclipse caps,
//!   persistent `anchors.json`, deterministic `chain_work` scoring, Dandelion++ stem/fluff
//!   routing with embargo fallback, fixed-bucket frame padding, and selective transaction jitter.
//! - **Layer 4** (`webrtc_bridge`): Pure-Rust WASM-compatible WebRTC-Direct SDP-lite / ICE
//!   signaling descriptor with `certhash` verification and inner `VEYPQ/2` DataChannel framing.

pub mod dandelion;
pub mod handshake;
pub mod kademlia;
pub mod nat_relay;
pub mod padding;
pub mod ratchet;
pub mod transport;
pub mod webrtc_bridge;

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use veylon_crypto::mldsa;

/// Domain separation string for deriving full 256-bit Veylon v2 PeerIDs.
pub const PEER_ID_DOMAIN: &str = "veylon-peer-id-v2";

/// Full 256-bit cryptographic PeerID: `BLAKE3_derive_key("veylon-peer-id-v2", ml_dsa_pk)`.
///
/// Fixes `VEYPQ/1`'s 64-bit truncation by preserving all 256 bits for DHT XOR routing,
/// peer pinning, and quantum-safe collision resistance.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Derive a 256-bit PeerID from an ML-DSA-65 public key.
    pub fn from_mldsa_pk(pk: &[u8]) -> Self {
        Self(blake3::derive_key(PEER_ID_DOMAIN, pk))
    }

    /// Raw 32-byte representation.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Full 64-character lowercase hex encoding.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Short 16-character hex label for human display only (never used for routing).
    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..8])
    }

    /// Parse a 64-character hex string into a PeerId.
    pub fn from_hex(s: &str) -> Result<Self, MeshError> {
        let bytes = hex::decode(s).map_err(|e| MeshError::InvalidPeerId(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| MeshError::InvalidPeerId("expected 32 bytes".to_string()))?;
        Ok(Self(arr))
    }

    /// Compute 256-bit XOR distance to another PeerId.
    pub fn xor_distance(&self, other: &PeerId) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.0[i] ^ other.0[i];
        }
        out
    }

    /// Count leading zero bits in the XOR distance (0..=256).
    /// Returns 256 iff `self == other`.
    pub fn common_prefix_len(&self, other: &PeerId) -> usize {
        let dist = self.xor_distance(other);
        let mut bits = 0usize;
        for b in dist {
            if b == 0 {
                bits += 8;
            } else {
                bits += b.leading_zeros() as usize;
                break;
            }
        }
        bits
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.short_hex())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Long-term post-quantum node identity backed by ML-DSA-65 (FIPS 204).
pub struct NodeIdentity {
    signing_key: mldsa::SigningKey,
    peer_id: PeerId,
}

impl NodeIdentity {
    /// Generate a fresh random ML-DSA-65 node identity.
    pub fn generate() -> Self {
        let signing_key = mldsa::SigningKey::generate();
        let peer_id = PeerId::from_mldsa_pk(signing_key.public_key());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Deterministically derive a node identity from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = mldsa::SigningKey::from_seed(seed);
        let peer_id = PeerId::from_mldsa_pk(signing_key.public_key());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Full 256-bit PeerID derived from this identity's ML-DSA-65 public key.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Raw ML-DSA-65 public key bytes (1,952 bytes).
    pub fn public_key(&self) -> &[u8] {
        self.signing_key.public_key()
    }

    /// Sign a message using ML-DSA-65.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg)
    }
}

/// Unified error type across all four PQ-Mesh layers.
#[derive(Debug, Error)]
pub enum MeshError {
    #[error("invalid peer id: {0}")]
    InvalidPeerId(String),
    #[error("random number generation failed: {0}")]
    Rng(String),
    #[error("bad protocol magic")]
    BadMagic,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported cipher suite: {0}")]
    UnsupportedSuite(u8),
    #[error("genesis hash mismatch")]
    GenesisMismatch,
    #[error("invalid or expired anti-DoS retry cookie")]
    InvalidCookie,
    #[error("malformed cryptographic key or ciphertext")]
    BadCryptoMaterial,
    #[error("invalid ML-DSA-65 signature")]
    InvalidSignature,
    #[error("pinned peer mismatch: expected {expected}, got {got}")]
    PeerMismatch { expected: PeerId, got: PeerId },
    #[error("replay or out-of-order frame: expected epoch {expected_epoch} seq {expected_seq}, got epoch {got_epoch} seq {got_seq}")]
    Replay {
        expected_epoch: u32,
        expected_seq: u64,
        got_epoch: u32,
        got_seq: u64,
    },
    #[error("ratchet epoch jump too large: current {current}, got {got}")]
    EpochJumpTooLarge { current: u32, got: u32 },
    #[error("AEAD encryption or decryption failed")]
    AeadFailed,
    #[error("frame length {0} exceeds maximum allowed")]
    FrameTooLarge(usize),
    #[error("unexpected handshake wire tag: {0}")]
    UnexpectedTag(u8),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid or expired PoW admission proof: {0}")]
    InvalidPow(String),
    #[error("routing table diversity cap reached: {0}")]
    DiversityCap(String),
    #[error("relay reservation rejected: {0}")]
    RelayRejected(String),
    #[error("NAT hole-punch error: {0}")]
    HolePunch(String),
    #[error("invalid padded frame: {0}")]
    InvalidPadding(String),
    #[error("WebRTC-Direct bridge error: {0}")]
    WebRtc(String),
}

/// Fill a fixed-size array with OS cryptographic randomness.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], MeshError> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| MeshError::Rng(e.to_string()))?;
    Ok(buf)
}

/// Current Unix timestamp in seconds.
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
