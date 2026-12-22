//! Canonical, order-independent BLAKE3 binary Merkle state trie.

use crate::hash::{
    empty_hash, internal_hash, key_bit, leaf_hash_from_value_hash, value_hash, MAX_TRIE_DEPTH,
};
use crate::proof::StateProof;

/// A single mutation in a batch state update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateBatchOp {
    /// Insert or overwrite `key` with `value`.
    Put { key: [u8; 32], value: Vec<u8> },
    /// Remove `key` if present.
    Delete { key: [u8; 32] },
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Leaf {
        key: [u8; 32],
        value: Vec<u8>,
        val_hash: [u8; 32],
        hash: [u8; 32],
    },
    Branch {
        left: Box<Node>,
        right: Box<Node>,
        hash: [u8; 32],
    },
}

impl Node {
    #[inline]
    fn hash(&self) -> [u8; 32] {
        match self {
            Self::Empty => empty_hash(),
            Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
        }
    }

    fn make_leaf(key: [u8; 32], value: Vec<u8>) -> Self {
        let vh = value_hash(&value);
        let h = leaf_hash_from_value_hash(&key, &vh);
        Self::Leaf {
            key,
            value,
            val_hash: vh,
            hash: h,
        }
    }

    fn make_branch(left: Node, right: Node) -> Self {
        match (left, right) {
            (Self::Empty, Self::Empty) => Self::Empty,
            (leaf @ Self::Leaf { .. }, Self::Empty) => leaf,
            (Self::Empty, leaf @ Self::Leaf { .. }) => leaf,
            (l, r) => {
                let h = internal_hash(&l.hash(), &r.hash());
                Self::Branch {
                    left: Box::new(l),
                    right: Box::new(r),
                    hash: h,
                }
            }
        }
    }

    fn get(&self, key: &[u8; 32], depth: usize) -> Option<&[u8]> {
        match self {
            Self::Empty => None,
            Self::Leaf { key: k, value, .. } => {
                if k == key {
                    Some(value.as_slice())
                } else {
                    None
                }
            }
            Self::Branch { left, right, .. } => {
                if key_bit(key, depth) {
                    right.get(key, depth + 1)
                } else {
                    left.get(key, depth + 1)
                }
            }
        }
    }

    fn insert(self, key: [u8; 32], value: Vec<u8>, depth: usize) -> (Self, Option<Vec<u8>>) {
        match self {
            Self::Empty => (Self::make_leaf(key, value), None),
            Self::Leaf {
                key: existing_key,
                value: existing_val,
                val_hash: existing_vh,
                hash: existing_hash,
            } => {
                if existing_key == key {
                    (Self::make_leaf(key, value), Some(existing_val))
                } else {
                    debug_assert!(depth < MAX_TRIE_DEPTH, "distinct 256-bit keys must diverge");
                    let existing_leaf = Self::Leaf {
                        key: existing_key,
                        value: existing_val,
                        val_hash: existing_vh,
                        hash: existing_hash,
                    };
                    let new_leaf = Self::make_leaf(key, value);
                    (Self::split_two_leaves(existing_leaf, new_leaf, depth), None)
                }
            }
            Self::Branch { left, right, .. } => {
                if key_bit(&key, depth) {
                    let (new_right, old) = right.insert(key, value, depth + 1);
                    (Self::make_branch(*left, new_right), old)
                } else {
                    let (new_left, old) = left.insert(key, value, depth + 1);
                    (Self::make_branch(new_left, *right), old)
                }
            }
        }
    }

    fn split_two_leaves(a: Node, b: Node, depth: usize) -> Node {
        let (a_key, b_key) = match (&a, &b) {
            (Self::Leaf { key: ak, .. }, Self::Leaf { key: bk, .. }) => (*ak, *bk),
            _ => unreachable!("split_two_leaves only called with Leaf nodes"),
        };
        let a_bit = key_bit(&a_key, depth);
        let b_bit = key_bit(&b_key, depth);
        if a_bit != b_bit {
            if a_bit {
                Self::make_branch(b, a)
            } else {
                Self::make_branch(a, b)
            }
        } else {
            let child = Self::split_two_leaves(a, b, depth + 1);
            if a_bit {
                Self::make_branch(Self::Empty, child)
            } else {
                Self::make_branch(child, Self::Empty)
            }
        }
    }

    fn delete(self, key: &[u8; 32], depth: usize) -> (Self, Option<Vec<u8>>) {
        match self {
            Self::Empty => (Self::Empty, None),
            Self::Leaf {
                key: existing_key,
                value,
                val_hash,
                hash,
            } => {
                if &existing_key == key {
                    (Self::Empty, Some(value))
                } else {
                    (
                        Self::Leaf {
                            key: existing_key,
                            value,
                            val_hash,
                            hash,
                        },
                        None,
                    )
                }
            }
            Self::Branch { left, right, .. } => {
                if key_bit(key, depth) {
                    let (new_right, removed) = right.delete(key, depth + 1);
                    (Self::make_branch(*left, new_right), removed)
                } else {
                    let (new_left, removed) = left.delete(key, depth + 1);
                    (Self::make_branch(new_left, *right), removed)
                }
            }
        }
    }

    fn prove(&self, key: &[u8; 32], depth: usize, siblings: &mut Vec<[u8; 32]>) -> StateProof {
        match self {
            Self::Empty => StateProof::ExclusionEmpty {
                siblings: core::mem::take(siblings),
            },
            Self::Leaf {
                key: existing_key,
                val_hash,
                ..
            } => {
                if existing_key == key {
                    StateProof::Inclusion {
                        siblings: core::mem::take(siblings),
                    }
                } else {
                    StateProof::ExclusionLeaf {
                        other_key: *existing_key,
                        other_value_hash: *val_hash,
                        siblings: core::mem::take(siblings),
                    }
                }
            }
            Self::Branch { left, right, .. } => {
                if key_bit(key, depth) {
                    siblings.push(left.hash());
                    right.prove(key, depth + 1, siblings)
                } else {
                    siblings.push(right.hash());
                    left.prove(key, depth + 1, siblings)
                }
            }
        }
    }

    fn collect<'a>(&'a self, out: &mut Vec<(&'a [u8; 32], &'a [u8])>) {
        match self {
            Self::Empty => {}
            Self::Leaf { key, value, .. } => out.push((key, value.as_slice())),
            Self::Branch { left, right, .. } => {
                left.collect(out);
                right.collect(out);
            }
        }
    }
}

/// Quantum-safe, canonical, order-independent BLAKE3 binary Merkle state trie.
///
/// The root hash depends strictly on the mathematical set of `(key, value)` pairs
/// stored in the trie, completely independent of insertion, update, or deletion order.
#[derive(Clone, Debug)]
pub struct BinaryStateTrie {
    root: Node,
    len: usize,
}

impl Default for BinaryStateTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl BinaryStateTrie {
    /// Create a new empty state trie.
    pub fn new() -> Self {
        Self {
            root: Node::Empty,
            len: 0,
        }
    }

    /// Number of key-value entries currently stored in the trie.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the trie has no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the current deterministic 32-byte BLAKE3 state root.
    #[inline]
    pub fn state_root(&self) -> [u8; 32] {
        self.root.hash()
    }

    /// Look up the value associated with `key`.
    pub fn get(&self, key: &[u8; 32]) -> Option<&[u8]> {
        self.root.get(key, 0)
    }

    /// Insert or update `key` with `value`, returning the previous value if one existed.
    pub fn insert(&mut self, key: &[u8; 32], value: Vec<u8>) -> Option<Vec<u8>> {
        let root = core::mem::replace(&mut self.root, Node::Empty);
        let (new_root, old) = root.insert(*key, value, 0);
        self.root = new_root;
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    /// Delete `key` from the trie, returning its removed value if it existed.
    pub fn delete(&mut self, key: &[u8; 32]) -> Option<Vec<u8>> {
        let root = core::mem::replace(&mut self.root, Node::Empty);
        let (new_root, removed) = root.delete(key, 0);
        self.root = new_root;
        if removed.is_some() {
            self.len -= 1;
        }
        removed
    }

    /// Apply a sequence of puts and deletes and return the resulting `state_root`.
    pub fn apply_batch(&mut self, ops: &[StateBatchOp]) -> [u8; 32] {
        for op in ops {
            match op {
                StateBatchOp::Put { key, value } => {
                    self.insert(key, value.clone());
                }
                StateBatchOp::Delete { key } => {
                    self.delete(key);
                }
            }
        }
        self.state_root()
    }

    /// Generate a compact inclusion or exclusion proof for `key`.
    pub fn prove(&self, key: &[u8; 32]) -> StateProof {
        let mut siblings = Vec::new();
        self.root.prove(key, 0, &mut siblings)
    }

    /// Return all entries in canonical ascending key order.
    pub fn entries(&self) -> Vec<(&[u8; 32], &[u8])> {
        let mut out = Vec::with_capacity(self.len);
        self.root.collect(&mut out);
        out
    }
}
