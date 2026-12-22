//! Error types for the Veylon BLAKE3 binary Merkle state trie.

use core::fmt;

/// Errors returned by state trie verification and header transition checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateTrieError {
    /// Proof exceeds the maximum possible 256-bit trie depth.
    ProofDepthExceeded { depth: usize, max: usize },
    /// Header height did not advance by exactly one block.
    NonSequentialHeight { expected: u64, actual: u64 },
    /// Header previous state root does not match the prior commitment's state root.
    PrevRootMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Serialized payload exceeded the configured DoS bound.
    PayloadTooLarge { size: usize, max: usize },
}

impl fmt::Display for StateTrieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProofDepthExceeded { depth, max } => {
                write!(f, "state proof depth {depth} exceeds maximum {max}")
            }
            Self::NonSequentialHeight { expected, actual } => {
                write!(
                    f,
                    "non-sequential state header height: expected {expected}, got {actual}"
                )
            }
            Self::PrevRootMismatch { .. } => {
                write!(
                    f,
                    "state header prev_state_root does not match prior state_root"
                )
            }
            Self::PayloadTooLarge { size, max } => {
                write!(
                    f,
                    "serialized proof size {size} exceeds maximum {max} bytes"
                )
            }
        }
    }
}

impl std::error::Error for StateTrieError {}
