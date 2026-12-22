//! Error types for `veylon-capsules`.

use std::fmt;

/// Errors returned by Veylon Capsule encoding, streaming reconstruction,
/// Proof-of-Retrievability verification, and `.vey` gateway resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleError {
    /// Invalid configuration or coding parameters.
    InvalidParams(String),
    /// Manifest failed structural or cryptographic integrity checks.
    InvalidManifest(String),
    /// Underlying `veylon-storage` Reed-Solomon / Merkle error.
    Storage(String),
    /// Cryptographic encapsulation, decapsulation, AEAD, or RNG failure.
    Crypto(String),
    /// Merkle inclusion proof failed for a chunk or shard.
    InvalidProof(String),
    /// Proof-of-Retrievability challenge verification failed.
    InvalidPor(String),
    /// Invalid `.vey` domain name.
    InvalidDomain(String),
    /// Rejected HTTP path (e.g., path traversal, null byte, or malformed path).
    PathTraversal(String),
    /// Requested `.vey` domain or static asset was not found.
    NotFound(String),
    /// Corrupted or invalid static site bundle encoding.
    InvalidBundle(String),
}

impl fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CapsuleError::InvalidParams(s) => write!(f, "invalid capsule parameters: {s}"),
            CapsuleError::InvalidManifest(s) => write!(f, "invalid capsule manifest: {s}"),
            CapsuleError::Storage(s) => write!(f, "holographic storage error: {s}"),
            CapsuleError::Crypto(s) => write!(f, "cryptographic error: {s}"),
            CapsuleError::InvalidProof(s) => write!(f, "invalid merkle proof: {s}"),
            CapsuleError::InvalidPor(s) => write!(f, "proof-of-retrievability failed: {s}"),
            CapsuleError::InvalidDomain(s) => write!(f, "invalid .vey domain: {s}"),
            CapsuleError::PathTraversal(s) => write!(f, "rejected unsafe path: {s}"),
            CapsuleError::NotFound(s) => write!(f, "not found: {s}"),
            CapsuleError::InvalidBundle(s) => write!(f, "invalid site bundle: {s}"),
        }
    }
}

impl std::error::Error for CapsuleError {}

impl From<veylon_storage::StorageError> for CapsuleError {
    fn from(err: veylon_storage::StorageError) -> Self {
        CapsuleError::Storage(err.to_string())
    }
}
