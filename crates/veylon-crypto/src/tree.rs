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

/// Hash `flat` (pairs of 32-byte children) into one 32-byte parent per pair, the tree's own node function.
pub fn hash_pairs(flat: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(flat.len() / 2);
    for c in flat.chunks_exact(64) {
        let (l, r): (H256, H256) = (c[..32].try_into().unwrap(), c[32..].try_into().unwrap());
        out.extend_from_slice(&node(&l, &r));
    }
    out
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CommitmentTree {
    leaves: Leaves,
    /// cache derived from `leaves`, never stored
    #[serde(skip)]
    frontier: Frontier,
    /// Wallet cache of the inner nodes (see `Up`). Empty on a node; an old wallet file has none until `prepare` ran.
    #[serde(default, skip_serializing_if = "Up::is_empty")]
    up: Up,
    /// While true, `append_leaf` does not hash (a long first read hashes afterwards, in parallel: see `work` / `put_nodes`).
    #[serde(skip)]
    lazy: bool,
}

/// Every COMPLETE inner node of the tree: `up.0[d - 1]` holds the nodes of level `d` (level 0 = the leaves, level 32 = the
/// root) in order, i.e. the first `n >> d` of them for `n` leaves. A complete node never changes when leaves are appended,
/// so the cache only grows. With it a Merkle path costs about 60 hashes, not one hash per leaf of the whole chain
/// (a Rescue-Prime hash is ~100 us; the 62 906 notes of mainnet made ONE path take 16 s, a 16-coin payment minutes).
#[derive(Clone, Debug, Default)]
struct Up(Vec<Vec<H256>>);

impl Up {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

struct Level<'a>(&'a [H256]);
impl Serialize for Level<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::serde_hex::h256_vec::serialize(self.0, s)
    }
}
struct LevelOwned(Vec<H256>);
impl<'de> Deserialize<'de> for LevelOwned {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(LevelOwned(crate::serde_hex::h256_vec::deserialize(d)?))
    }
}
impl Serialize for Up {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|l| Level(l)))
    }
}
impl<'de> Deserialize<'de> for Up {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v: Vec<LevelOwned> = Vec::deserialize(d)?;
        Ok(Up(v.into_iter().map(|l| l.0).collect()))
    }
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
        // A cache that is complete stays complete (a leaf completes about one node on average); one that is missing or still
        // being built is left to `prepare`, so a long first sync never stops for a full build.
        let was_ready = self.cache_ready();
        self.leaves.push(cm);
        if was_ready && !self.lazy {
            self.prepare(usize::MAX);
        }
        (self.leaves.len() - 1) as u64
    }
    /// Leaves can be appended without hashing (see `work`); `false` again afterwards.
    pub fn set_lazy(&mut self, v: bool) {
        self.lazy = v;
    }
    /// The next hashes the cache still needs: (level, index of the first node, the children of up to `max` nodes as 64-byte
    /// pairs). The caller may hash the pairs anywhere (`hash_pairs`) and hand the result back with `put_nodes`.
    pub fn work(&self, max: usize) -> Option<(usize, usize, Vec<u8>)> {
        let n = self.leaves.len();
        let mut d = 1;
        while (n >> d) > 0 {
            let want = n >> d;
            let have = self.up.0.get(d - 1).map_or(0, |l| l.len());
            if have < want {
                let end = want.min(have + max);
                let mut v = Vec::with_capacity((end - have) * 64);
                for i in have..end {
                    v.extend_from_slice(&self.level_node(d - 1, 2 * i));
                    v.extend_from_slice(&self.level_node(d - 1, 2 * i + 1));
                }
                return Some((d, have, v));
            }
            d += 1;
        }
        None
    }
    /// Store hashed nodes of level `d`, starting at node `start`; refused unless they continue the cache exactly.
    pub fn put_nodes(&mut self, d: usize, start: usize, flat: &[u8]) -> Result<(), String> {
        if d == 0 || flat.len() % 32 != 0 {
            return Err("bad nodes".into());
        }
        let k = flat.len() / 32;
        if start + k > (self.leaves.len() >> d) {
            return Err("too many nodes".into());
        }
        while self.up.0.len() < d {
            self.up.0.push(Vec::new());
        }
        if self.up.0[d - 1].len() != start {
            return Err("nodes do not continue the cache".into());
        }
        if d > 1 && self.up.0[d - 2].len() < 2 * (start + k) {
            return Err("children missing".into());
        }
        for c in flat.chunks_exact(32) {
            self.up.0[d - 1].push(c.try_into().map_err(|_| "bad node".to_string())?);
        }
        Ok(())
    }
    /// Does the cache hold every complete inner node? (A tree without leaves is trivially ready.)
    pub fn cache_ready(&self) -> bool {
        let n = self.leaves.len();
        let mut d = 1;
        while (n >> d) > 0 {
            if self.up.0.get(d - 1).map(|l| l.len()) != Some(n >> d) {
                return false;
            }
            d += 1;
        }
        self.up.0.len() == d - 1
    }
    /// (nodes done, nodes needed) of the cache, for a progress bar.
    pub fn cache_progress(&self) -> (usize, usize) {
        let n = self.leaves.len();
        let (mut done, mut need, mut d) = (0, 0, 1);
        while (n >> d) > 0 {
            need += n >> d;
            done += self.up.0.get(d - 1).map_or(0, |l| l.len().min(n >> d));
            d += 1;
        }
        (done, need)
    }
    /// Build (or finish) the cache, at most `budget` hashes in this call. Returns true once it is complete, so a caller
    /// with a screen can call it again and again and show `cache_progress`. Existing entries are final (complete nodes
    /// never change), so it can stop and continue at any point.
    pub fn prepare(&mut self, mut budget: usize) -> bool {
        let n = self.leaves.len();
        let mut d = 1;
        while (n >> d) > 0 {
            let want = n >> d;
            if self.up.0.len() < d {
                self.up.0.push(Vec::new());
            }
            while self.up.0[d - 1].len() < want {
                if budget == 0 {
                    return false;
                }
                let i = self.up.0[d - 1].len();
                let (l, r) = (self.level_node(d - 1, 2 * i), self.level_node(d - 1, 2 * i + 1));
                let h = node(&l, &r);
                self.up.0[d - 1].push(h);
                budget -= 1;
            }
            d += 1;
        }
        self.up.0.truncate(d - 1);
        true
    }
    /// A stored node of level `d` (0 = leaf); the caller guarantees it exists.
    fn level_node(&self, d: usize, i: usize) -> H256 {
        if d == 0 {
            self.leaves.get(i).copied().unwrap_or_default()
        } else {
            self.up.0[d - 1][i]
        }
    }
    /// Node `i` of level `d` in a tree of `n` leaves, from the cache; only the one unfinished node per level on the
    /// right edge is hashed (at most about 2 x 32 hashes).
    fn cached_node(&self, d: usize, i: usize, n: usize) -> H256 {
        let e = empty_roots();
        if (i << d) >= n {
            return e[d];
        }
        if d == 0 {
            return self.leaves.get(i).copied().unwrap_or(e[0]);
        }
        if let Some(h) = self.up.0.get(d - 1).and_then(|l| l.get(i)) {
            return *h;
        }
        node(&self.cached_node(d - 1, 2 * i, n), &self.cached_node(d - 1, 2 * i + 1, n))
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
        if self.cache_ready() {
            return self.cached_node(TREE_DEPTH, 0, self.leaves.len());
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
        if self.cache_ready() {
            let n = self.leaves.len();
            let siblings = (0..TREE_DEPTH).map(|d| self.cached_node(d, ((pos >> d) ^ 1) as usize, n)).collect();
            return Some(MerklePath { position: pos, siblings });
        }
        self.path_slow(pos)
    }
    /// The original way, one hash per leaf of the whole tree: used when the cache is not built yet.
    #[allow(clippy::needless_range_loop)]
    fn path_slow(&self, pos: u64) -> Option<MerklePath> {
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
    fn lazy_append_then_outside_hashing_equals_eager() {
        let leaves: Vec<H256> = (0u32..1500).map(|i| hash("test", &[&i.to_le_bytes()])).collect();
        let mut eager = CommitmentTree::new();
        for l in &leaves {
            eager.append_leaf(*l);
        }
        let mut lazy = CommitmentTree::new();
        lazy.set_lazy(true);
        for l in &leaves {
            lazy.append_leaf(*l);
        }
        assert!(!lazy.cache_ready());
        while let Some((d, start, pairs)) = lazy.work(300) {
            let out = hash_pairs(&pairs);
            lazy.put_nodes(d, start, &out).unwrap();
        }
        assert!(lazy.put_nodes(1, 0, &[0u8; 32]).is_err(), "nodes that do not continue the cache are refused");
        assert!(lazy.prepare(usize::MAX));
        lazy.set_lazy(false);
        assert!(lazy.cache_ready());
        assert_eq!(lazy.root(), eager.root());
        for pos in [0u64, 1, 777, 1498, 1499] {
            assert_eq!(lazy.path(pos).unwrap().siblings, eager.path(pos).unwrap().siblings);
        }
        // and it goes on appending normally
        let more = hash("test", &[b"more"]);
        lazy.append_leaf(more);
        eager.append_leaf(more);
        assert_eq!(lazy.root(), eager.root());
    }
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
        let full = |t: &CommitmentTree| CommitmentTree { leaves: t.leaves.clone(), frontier: Frontier::default(), up: Up::default(), lazy: false }.root();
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

    /// The cached path and root are bit-for-bit the slow ones, for every size around the powers of two, also after a
    /// round trip through JSON, after resuming a half-built cache, and when leaves are appended to a ready cache.
    #[test]
    fn cached_paths_equal_slow_paths() {
        let leaf = |i: u32| hash("test", &[&i.to_le_bytes()]);
        for n in [0u32, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 129] {
            let mut slow = CommitmentTree::new();
            for i in 0..n {
                slow.append(leaf(i));
            }
            let mut fast = CommitmentTree::new();
            for i in 0..n {
                fast.append_leaf(leaf(i)); // a new tree keeps the cache from the first leaf
            }
            assert!(fast.cache_ready(), "n={n}");
            assert_eq!(fast.root(), slow.root(), "root n={n}");
            for p in 0..n as u64 {
                assert_eq!(fast.path(p), slow.path_slow(p), "path {p} of {n}");
            }
            // old wallet file: no cache, then prepare in small steps
            let mut old = CommitmentTree::new();
            for i in 0..n {
                old.leaves.push(leaf(i));
            }
            assert_eq!(old.cache_ready(), n < 2);
            let mut steps = 0;
            while !old.prepare(3) {
                steps += 1;
                assert!(steps < 1000);
            }
            assert!(old.cache_ready());
            assert_eq!(old.root(), slow.root());
            if n > 0 {
                let p = (n as u64) / 2;
                assert_eq!(old.path(p), slow.path_slow(p));
            }
            // JSON round trip keeps the cache
            let back: CommitmentTree = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
            assert_eq!(back.cache_ready(), true);
            assert_eq!(back.root(), slow.root());
            // growing a ready cache
            let mut grown = back.clone();
            let mut slow2 = slow.clone();
            for k in 0..9u32 {
                grown.append_leaf(leaf(5000 + k));
                slow2.append(leaf(5000 + k));
                assert!(grown.cache_ready());
                assert_eq!(grown.root(), slow2.root(), "grown n={n} k={k}");
            }
            for p in [0u64, (n as u64) / 3, n as u64 + 4] {
                assert_eq!(grown.path(p), slow2.path_slow(p), "grown path {p} n={n}");
            }
        }
    }

    #[test]
    fn a_wallet_file_without_cache_still_loads_and_a_wrong_size_cache_is_not_trusted() {
        let leaf = |i: u32| hash("test", &[&i.to_le_bytes()]);
        let mut t = CommitmentTree::new();
        for i in 0..40u32 {
            t.append_leaf(leaf(i));
        }
        let mut v: serde_json::Value = serde_json::to_value(&t).unwrap();
        v.as_object_mut().unwrap().remove("up");
        let mut bare: CommitmentTree = serde_json::from_value(v).unwrap();
        assert!(!bare.cache_ready());
        assert_eq!(bare.path(7), t.path_slow(7)); // slow way still answers
        // a cache with a missing level is "not ready", so it can never give a wrong path by being short
        bare.up.0 = vec![t.up.0[0].clone()];
        assert!(!bare.cache_ready());
        assert_eq!(bare.path(7), t.path_slow(7));
    }

    /// Run by hand: `cargo test --release -p veylon-crypto bench_mainnet_size -- --ignored --nocapture`.
    /// Mainnet had 62 906 notes on 2026-12-24; a path used to cost one hash per leaf.
    #[test]
    #[ignore]
    fn bench_mainnet_size() {
        let mut t = CommitmentTree::new();
        for i in 0u32..62_906 {
            t.leaves.push(hash("bench", &[&i.to_le_bytes()]));
        }
        let t0 = std::time::Instant::now();
        while !t.prepare(5000) {}
        println!("BUILD CACHE ONCE: {:?}", t0.elapsed());
        let t0 = std::time::Instant::now();
        let ps: Vec<_> = (0..16u64).map(|p| t.path(p * 3000).unwrap()).collect();
        println!("16 PATHS: {:?}", t0.elapsed());
        let t0 = std::time::Instant::now();
        let root = t.root();
        println!("ROOT: {:?}", t0.elapsed());
        assert_eq!(ps[3].compute_root(&t.leaf(9000).unwrap()), Some(root));
        let t0 = std::time::Instant::now();
        for i in 0..1000u32 {
            t.append_leaf(hash("more", &[&i.to_le_bytes()]));
        }
        println!("1000 APPENDS with cache: {:?}", t0.elapsed());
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
