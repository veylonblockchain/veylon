//! Fixed-depth (32) binary Merkle tree hashing for note commitments.
//! Phase 2: nodes are Rescue-Prime 2-to-1 compressions (rescue::merkle_node, domain
//! "veylon.mkl.v2") so the STARK proves membership in-circuit (one permutation per level).
use crate::hash::H256;
use crate::serde_hex::h256_vec;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const TREE_DEPTH: usize = 32;

pub fn node(l: &H256, r: &H256) -> H256 {
    crate::rescue::merkle_node(l, r)
}

/// `empty_roots()[d]` is the root of an empty subtree of height `d`.
pub fn empty_roots() -> &'static [H256] {
    static E: OnceLock<Vec<H256>> = OnceLock::new();
    E.get_or_init(|| {
        let mut v = vec![crate::rescue::empty_leaf()];
        for i in 0..TREE_DEPTH {
            let n = node(&v[i], &v[i]);
            v.push(n);
        }
        v
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePath {
    pub position: u64,
    #[serde(with = "h256_vec")]
    pub siblings: Vec<H256>,
}

impl MerklePath {
    pub fn compute_root(&self, leaf: &H256) -> Option<H256> {
        if self.siblings.len() != TREE_DEPTH {
            return None;
        }
        let mut cur = *leaf;
        let mut idx = self.position;
        for s in &self.siblings {
            cur = if idx & 1 == 0 { node(&cur, s) } else { node(s, &cur) };
            idx >>= 1;
        }
        Some(cur)
    }
}
