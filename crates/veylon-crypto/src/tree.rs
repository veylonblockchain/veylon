//! Append-only note-commitment Merkle tree (depth 32).
//! Keeps all leaves in memory. The root is kept up to date incrementally (one hash per level
//! and append), so applying a block costs the same at any chain height. Paths are still
//! recomputed on demand (O(n), wallets only). Clones share the leaf history (a node keeps one
//! state snapshot per reorg-safe block). TODO(M3): persistent node store.
use crate::hash::H256;
use crate::merkle::{empty_roots, node, MerklePath, TREE_DEPTH};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::Arc;

const CHUNK: usize = 1024;

/// Leaves in shared chunks: copying a tree copies pointers, and an append to a copy duplicates
/// only its last, partly filled chunk.
#[derive(Clone, Debug, Default)]
struct Leaves {
    chunks: Vec<Arc<Vec<H256>>>,
    len: usize,
}

impl Leaves {
    fn len(&self) -> usize {
        self.len
    }
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn get(&self, i: usize) -> Option<&H256> {
        self.chunks.get(i / CHUNK)?.get(i % CHUNK)
    }
    fn push(&mut self, leaf: H256) {
        if self.len % CHUNK == 0 {
            self.chunks.push(Arc::new(Vec::new()));
        }
        if let Some(last) = self.chunks.last_mut() {
            Arc::make_mut(last).push(leaf);
            self.len += 1;
        }
    }
    fn to_vec(&self) -> Vec<H256> {
        let mut v = Vec::with_capacity(self.len);
        for c in &self.chunks {
            v.extend_from_slice(c);
        }
        v
    }
}

/// Same wire and disk format as a plain list of hex strings.
impl Serialize for Leaves {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::serde_hex::h256_vec::serialize(&self.to_vec(), s)
    }
}

impl<'de> Deserialize<'de> for Leaves {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut l = Leaves::default();
        for leaf in crate::serde_hex::h256_vec::deserialize(d)? {
            l.push(leaf);
        }
        Ok(l)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CommitmentTree {
    leaves: Leaves,
    /// cache derived from `leaves`, never stored
    #[serde(skip)]
    frontier: Frontier,
}

/// Left siblings still waiting for a right neighbour, and the root over `n` leaves.
#[derive(Clone, Debug, Default)]
struct Frontier {
    n: usize,
    left: Vec<H256>,
    root: H256,
}

impl Frontier {
    fn push(&mut self, leaf: H256) {
        let e = empty_roots();
        if self.left.is_empty() {
            self.left = e[..TREE_DEPTH].to_vec();
        }
        let (mut idx, mut h) = (self.n, leaf);
        for d in 0..TREE_DEPTH {
            if idx & 1 == 0 {
                self.left[d] = h;
                h = node(&h, &e[d]);
            } else {
                h = node(&self.left[d], &h);
            }
            idx >>= 1;
        }
        self.root = h;
        self.n += 1;
    }

    /// From all leaves at once (after loading a snapshot): O(n) instead of 32 hashes per leaf.
    fn build(leaves: &[H256]) -> Frontier {
        let n = leaves.len();
        if n == 0 {
            return Frontier::default();
        }
        let mut left = empty_roots()[..TREE_DEPTH].to_vec();
        let mut layer = leaves.to_vec();
        for (d, slot) in left.iter_mut().enumerate() {
            if (n >> d) & 1 == 1 {
                *slot = layer[(n >> d) - 1];
            }
            layer = CommitmentTree::next_layer(&layer, d);
        }
        Frontier { n, left, root: layer[0] }
    }
}

impl CommitmentTree {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn append(&mut self, cm: H256) -> u64 {
        if self.frontier.n != self.leaves.len() {
            self.frontier = Frontier::build(&self.leaves.to_vec());
        }
        self.leaves.push(cm);
        self.frontier.push(cm);
        (self.leaves.len() - 1) as u64
    }
    /// Append without keeping the root up to date, for wallets: they need it only to spend, and
    /// rebuilding it after every load costs seconds on a long chain. `root` still answers, in full.
    pub fn append_leaf(&mut self, cm: H256) -> u64 {
        self.leaves.push(cm);
        (self.leaves.len() - 1) as u64
    }
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
    pub fn leaf(&self, pos: u64) -> Option<H256> {
        self.leaves.get(pos as usize).copied()
    }
    fn next_layer(layer: &[H256], d: usize) -> Vec<H256> {
        let e = empty_roots();
        layer
            .chunks(2)
            .map(|c| node(&c[0], c.get(1).unwrap_or(&e[d])))
            .collect()
    }
    pub fn root(&self) -> H256 {
        if self.leaves.is_empty() {
            return empty_roots()[TREE_DEPTH];
        }
        if self.frontier.n == self.leaves.len() {
            return self.frontier.root;
        }
        let mut layer = self.leaves.to_vec();
        for d in 0..TREE_DEPTH {
            layer = Self::next_layer(&layer, d);
        }
        layer[0]
    }
    #[allow(clippy::needless_range_loop)] // index loops mirror the spec layout; kept as-is for auditability
    pub fn path(&self, pos: u64) -> Option<MerklePath> {
        if pos >= self.len() {
            return None;
        }
        let e = empty_roots();
        let mut layer = self.leaves.to_vec();
        let mut idx = pos as usize;
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        for d in 0..TREE_DEPTH {
            siblings.push(*layer.get(idx ^ 1).unwrap_or(&e[d]));
            layer = Self::next_layer(&layer, d);
            idx >>= 1;
        }
        Some(MerklePath { position: pos, siblings })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash;
    #[test]
    fn merkle_paths_verify() {
        let mut t = CommitmentTree::new();
        let empty = t.root();
        let leaves: Vec<H256> = (0u32..13).map(|i| hash("test", &[&i.to_le_bytes()])).collect();
        let mut roots = vec![empty];
        for l in &leaves {
            t.append(*l);
            roots.push(t.root());
        }
        // every append changes the root
        for w in roots.windows(2) {
            assert_ne!(w[0], w[1]);
        }
        let root = t.root();
        for (i, l) in leaves.iter().enumerate() {
            let p = t.path(i as u64).unwrap();
            assert_eq!(p.compute_root(l), Some(root));
            // wrong leaf or wrong position fails
            assert_ne!(p.compute_root(&[0u8; 32]), Some(root));
            let mut p2 = p.clone();
            p2.position ^= 1;
            assert_ne!(p2.compute_root(l), Some(root));
        }
        assert!(t.path(13).is_none());
    }

    /// The incremental root is bit-for-bit the full recomputation (consensus value), also after
    /// a clone and after loading from disk.
    #[test]
    fn incremental_root_equals_full_recompute() {
        let full = |t: &CommitmentTree| CommitmentTree { leaves: t.leaves.clone(), frontier: Frontier::default() }.root();
        let leaf = |i: u32| hash("test", &[&i.to_le_bytes()]);
        let mut t = CommitmentTree::new();
        for i in 0..130u32 {
            t.append(leaf(i));
            assert_eq!(t.root(), full(&t), "after {} leaves", i + 1);
            if [1, 2, 3, 31, 32, 63, 64, 100].contains(&i) {
                let mut loaded: CommitmentTree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
                assert_eq!(loaded.frontier.n, 0);
                assert_eq!(loaded.root(), t.root());
                let mut same = t.clone();
                loaded.append(leaf(1000 + i));
                same.append(leaf(1000 + i));
                assert_eq!(loaded.root(), same.root());
                assert_eq!(loaded.root(), full(&loaded));
            }
        }
    }

    #[test]
    fn wallet_appends_give_the_same_tree() {
        let leaf = |i: u32| hash("test", &[&i.to_le_bytes()]);
        let (mut node, mut wallet) = (CommitmentTree::new(), CommitmentTree::new());
        for i in 0..70u32 {
            node.append(leaf(i));
            wallet.append_leaf(leaf(i));
        }
        assert_eq!(wallet.root(), node.root());
        let p = wallet.path(33).unwrap();
        assert_eq!(p.compute_root(&leaf(33)), Some(node.root()));
        node.append(leaf(70));
        wallet.append(leaf(70));
        assert_eq!(wallet.root(), node.root());
    }

    #[test]
    fn copies_stay_independent_across_chunks() {
        let leaf = |i: u32| hash("test", &[&i.to_le_bytes()]);
        let mut a = CommitmentTree::new();
        for i in 0..(2 * CHUNK as u32 + 5) {
            a.append(leaf(i));
        }
        let mut b = a.clone();
        a.append(leaf(9001));
        b.append(leaf(9002));
        assert_eq!(a.len(), b.len());
        assert_ne!(a.root(), b.root());
        assert_eq!(a.leaf(a.len() - 1), Some(leaf(9001)));
        assert_eq!(b.leaf(b.len() - 1), Some(leaf(9002)));
        assert_eq!(a.leaf(CHUNK as u64), Some(leaf(CHUNK as u32)));
        let loaded: CommitmentTree = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(loaded.root(), a.root());
        assert_eq!(a.path(1500).unwrap().compute_root(&leaf(1500)), Some(a.root()));
    }
}
