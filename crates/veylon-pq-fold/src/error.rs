//! Error types for `veylon-pq-fold`.

use core::fmt;

/// Errors returned by ML-DSA-65 batch verification and STARK folding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqFoldError {
    /// Batch contains zero items.
    EmptyBatch,
    /// Batch exceeds the hard DoS limit (`MAX_BATCH_SIGS`).
    BatchTooLarge { count: usize, max: usize },
    /// Public key byte length does not match FIPS 204 ML-DSA-65 (1,952 bytes).
    InvalidPublicKeyLength {
        index: usize,
        got: usize,
        expected: usize,
    },
    /// Signature byte length does not match FIPS 204 ML-DSA-65 (3,309 bytes).
    InvalidSignatureLength {
        index: usize,
        got: usize,
        expected: usize,
    },
    /// Public key bytes could not be parsed as a valid ML-DSA-65 public key.
    MalformedPublicKey { index: usize },
    /// Provided `signer_pk_hash` does not match `hash_public_key(public_key)`.
    SignerHashMismatch { index: usize },
    /// ML-DSA-65 signature failed cryptographic verification.
    InvalidSignature { index: usize },
    /// Winterfell STARK proving failed.
    StarkProvingFailed(String),
    /// Proof or receipt deserialization failed.
    InvalidProofEncoding(String),
}

impl fmt::Display for PqFoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => write!(f, "batch must contain at least one signature"),
            Self::BatchTooLarge { count, max } => {
                write!(f, "batch size {count} exceeds maximum allowed {max}")
            }
            Self::InvalidPublicKeyLength {
                index,
                got,
                expected,
            } => write!(
                f,
                "item {index}: invalid ML-DSA-65 public key length {got} (expected {expected})"
            ),
            Self::InvalidSignatureLength {
                index,
                got,
                expected,
            } => write!(
                f,
                "item {index}: invalid ML-DSA-65 signature length {got} (expected {expected})"
            ),
            Self::MalformedPublicKey { index } => {
                write!(f, "item {index}: malformed ML-DSA-65 public key")
            }
            Self::SignerHashMismatch { index } => {
                write!(f, "item {index}: signer_pk_hash does not match public key")
            }
            Self::InvalidSignature { index } => {
                write!(f, "item {index}: ML-DSA-65 signature verification failed")
            }
            Self::StarkProvingFailed(msg) => write!(f, "STARK proving failed: {msg}"),
            Self::InvalidProofEncoding(msg) => write!(f, "invalid proof encoding: {msg}"),
        }
    }
}

impl std::error::Error for PqFoldError {}
