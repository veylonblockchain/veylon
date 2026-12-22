//! Compact inclusion and exclusion Merkle proofs for trustless light clients.

use crate::error::StateTrieError;
use crate::hash::{
    empty_hash, internal_hash, key_bit, keys_share_prefix, leaf_hash, leaf_hash_from_value_hash,
    MAX_TRIE_DEPTH,
};
use serde::{Deserialize, Serialize};

/// Compact Merkle proof for either inclusion or exclusion of a 32-byte key.
///
/// Sibling hashes are ordered top-down from depth `0` (root's child) to `depth - 1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateProof {
    /// Proves that `key` is present in the trie with the expected value.
    Inclusion {
        /// Sibling hashes along the bit path from root (depth 0) down to the leaf.
        siblings: Vec<[u8; 32]>,
    },
    /// Proves that `key` is absent because its bit path terminates at an empty slot.
    ExclusionEmpty {
        /// Sibling hashes along the bit path from root (depth 0) down to the empty slot.
        siblings: Vec<[u8; 32]>,
    },
    /// Proves that `key` is absent because its bit path terminates at a single
    /// distinct leaf `other_key != key` sharing the same prefix.
    ///
    /// Only `other_value_hash` (32 bytes) is disclosed, avoiding unnecessary exposure
    /// of another account's raw value bytes.
    ExclusionLeaf {
        /// The distinct key occupying this collapsed subtree.
        other_key: [u8; 32],
        /// Domain-separated BLAKE3 hash of `other_key`'s value.
        other_value_hash: [u8; 32],
        /// Sibling hashes along the shared bit path from root (depth 0) down to `other_key`.
        siblings: Vec<[u8; 32]>,
    },
}

impl StateProof {
    /// Return the sibling slice of this proof.
    pub fn siblings(&self) -> &[[u8; 32]] {
        match self {
            Self::Inclusion { siblings }
            | Self::ExclusionEmpty { siblings }
            | Self::ExclusionLeaf { siblings, .. } => siblings,
        }
    }

    /// Return the depth (number of sibling hashes) of this proof.
    pub fn depth(&self) -> usize {
        self.siblings().len()
    }

    /// Validate structural DoS bounds without needing the root.
    pub fn validate_bounds(&self) -> Result<(), StateTrieError> {
        let depth = self.depth();
        if depth > MAX_TRIE_DEPTH {
            return Err(StateTrieError::ProofDepthExceeded {
                depth,
                max: MAX_TRIE_DEPTH,
            });
        }
        Ok(())
    }
}

/// Fold a starting node hash up to the root along `key`'s MSB-first bit path.
fn fold_siblings(key: &[u8; 32], mut current: [u8; 32], siblings: &[[u8; 32]]) -> [u8; 32] {
    for (depth, sibling) in siblings.iter().enumerate().rev() {
        current = if key_bit(key, depth) {
            internal_hash(sibling, &current)
        } else {
            internal_hash(&current, sibling)
        };
    }
    current
}

/// Standalone, stateless verification of a `StateProof` against a trusted `state_root`.
///
/// - When `expected_value` is `Some(v)`, verifies an **inclusion** proof that `key -> v`.
/// - When `expected_value` is `None`, verifies an **exclusion** proof that `key` is not in the trie.
///
/// Suitable for trustless mobile, browser, and WASM light clients.
pub fn verify_proof(
    root: &[u8; 32],
    key: &[u8; 32],
    expected_value: Option<&[u8]>,
    proof: &StateProof,
) -> bool {
    if proof.validate_bounds().is_err() {
        return false;
    }

    match (expected_value, proof) {
        (Some(val), StateProof::Inclusion { siblings }) => {
            let start = leaf_hash(key, val);
            let computed = fold_siblings(key, start, siblings);
            computed == *root
        }
        (None, StateProof::ExclusionEmpty { siblings }) => {
            let start = empty_hash();
            let computed = fold_siblings(key, start, siblings);
            computed == *root
        }
        (
            None,
            StateProof::ExclusionLeaf {
                other_key,
                other_value_hash,
                siblings,
            },
        ) => {
            if other_key == key {
                return false;
            }
            if !keys_share_prefix(key, other_key, siblings.len()) {
                return false;
            }
            let start = leaf_hash_from_value_hash(other_key, other_value_hash);
            let computed = fold_siblings(key, start, siblings);
            computed == *root
        }
        // Reject type confusion (inclusion proof for exclusion query or vice versa).
        _ => false,
    }
}
