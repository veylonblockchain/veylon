//! Block header state-root commitment helper for non-breaking consensus integration.

use crate::error::StateTrieError;
use crate::hash::HEADER_COMMITMENT_TAG;
use serde::{Deserialize, Serialize};

/// Canonical state-root commitment designed for block header inclusion.
///
/// Light clients verify `StateProof` objects against `state_root` after checking
/// the block header's PoW / chain work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateHeaderCommitment {
    /// Block height at which `state_root` was computed.
    pub height: u64,
    /// State root of the parent block (`empty_hash()` at genesis).
    pub prev_state_root: [u8; 32],
    /// State root after applying all state transitions in this block.
    pub state_root: [u8; 32],
    /// Number of active key-value entries in the state trie at `height`.
    pub entry_count: u64,
}

impl StateHeaderCommitment {
    /// Construct a new header state commitment.
    pub fn new(
        height: u64,
        prev_state_root: [u8; 32],
        state_root: [u8; 32],
        entry_count: u64,
    ) -> Self {
        Self {
            height,
            prev_state_root,
            state_root,
            entry_count,
        }
    }

    /// Compute the domain-separated BLAKE3 digest of this header commitment.
    pub fn commitment_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(HEADER_COMMITMENT_TAG);
        hasher.update(&self.height.to_le_bytes());
        hasher.update(&self.prev_state_root);
        hasher.update(&self.state_root);
        hasher.update(&self.entry_count.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Verify that `self` is a valid sequential transition immediately following `prev`.
    pub fn verify_transition(&self, prev: &StateHeaderCommitment) -> Result<(), StateTrieError> {
        let expected_height = prev.height.saturating_add(1);
        if self.height != expected_height || prev.height == u64::MAX {
            return Err(StateTrieError::NonSequentialHeight {
                expected: expected_height,
                actual: self.height,
            });
        }
        if self.prev_state_root != prev.state_root {
            return Err(StateTrieError::PrevRootMismatch {
                expected: prev.state_root,
                actual: self.prev_state_root,
            });
        }
        Ok(())
    }
}
