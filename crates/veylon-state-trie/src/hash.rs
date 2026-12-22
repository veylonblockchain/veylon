//! Domain-separated BLAKE3 hashing primitives for the binary Merkle state trie.
//!
//! Every node type (empty, leaf value, leaf node, internal branch, key derivation,
//! and header commitment) uses an explicit, non-overlapping domain tag so cross-type
//! second-preimage or node-substitution attacks are cryptographically impossible.

/// Domain tag for the canonical empty subtree hash.
pub const EMPTY_NODE_TAG: &[u8] = b"veylon.state_trie.empty.v1";
/// Domain tag for hashing a leaf's raw value bytes.
pub const LEAF_VALUE_TAG: &[u8] = b"veylon.state_trie.value.v1";
/// Domain tag for a leaf node hash committing to (key, value_hash).
pub const LEAF_NODE_TAG: &[u8] = b"veylon.state_trie.leaf.v1";
/// Domain tag for an internal binary branch node committing to (left, right).
pub const INTERNAL_NODE_TAG: &[u8] = b"veylon.state_trie.internal.v1";
/// Domain tag for deriving a uniform 32-byte trie key from an arbitrary address or storage key.
pub const ACCOUNT_KEY_TAG: &[u8] = b"veylon.state_trie.key.v1";
/// Domain tag for hashing a `StateHeaderCommitment`.
pub const HEADER_COMMITMENT_TAG: &[u8] = b"veylon.state_header.v1";

/// Maximum depth of a 256-bit binary state trie.
pub const MAX_TRIE_DEPTH: usize = 256;

/// Canonical hash of an empty subtree.
#[inline]
pub fn empty_hash() -> [u8; 32] {
    *blake3::hash(EMPTY_NODE_TAG).as_bytes()
}

/// Hash a leaf's raw value bytes with length framing.
#[inline]
pub fn value_hash(value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEAF_VALUE_TAG);
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

/// Compute a leaf node hash from its 32-byte key and precomputed `value_hash`.
#[inline]
pub fn leaf_hash_from_value_hash(key: &[u8; 32], val_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEAF_NODE_TAG);
    hasher.update(key);
    hasher.update(val_hash);
    *hasher.finalize().as_bytes()
}

/// Compute a leaf node hash directly from its 32-byte key and raw value bytes.
#[inline]
pub fn leaf_hash(key: &[u8; 32], value: &[u8]) -> [u8; 32] {
    let vh = value_hash(value);
    leaf_hash_from_value_hash(key, &vh)
}

/// Compute an internal branch node hash from its left and right child hashes.
#[inline]
pub fn internal_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INTERNAL_NODE_TAG);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Derive a uniform 32-byte trie key from an arbitrary address or storage identifier.
#[inline]
pub fn account_key(address: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ACCOUNT_KEY_TAG);
    hasher.update(&(address.len() as u64).to_le_bytes());
    hasher.update(address);
    *hasher.finalize().as_bytes()
}

/// Extract bit `depth` (0..256) of a 32-byte key in MSB-first canonical order.
/// Returns `false` for 0 (left) and `true` for 1 (right).
#[inline]
pub fn key_bit(key: &[u8; 32], depth: usize) -> bool {
    debug_assert!(depth < MAX_TRIE_DEPTH);
    let byte = key[depth / 8];
    let shift = 7 - (depth % 8);
    ((byte >> shift) & 1) == 1
}

/// Check whether two 32-byte keys share the exact same first `prefix_bits` MSB-first bits.
#[inline]
pub fn keys_share_prefix(a: &[u8; 32], b: &[u8; 32], prefix_bits: usize) -> bool {
    if prefix_bits > MAX_TRIE_DEPTH {
        return false;
    }
    let full_bytes = prefix_bits / 8;
    if a[..full_bytes] != b[..full_bytes] {
        return false;
    }
    let rem_bits = prefix_bits % 8;
    if rem_bits > 0 {
        let mask = !0u8 << (8 - rem_bits);
        if (a[full_bytes] & mask) != (b[full_bytes] & mask) {
            return false;
        }
    }
    true
}
