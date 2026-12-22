//! QV-RAM v1 — "Proof of RAM" + state-bound mining (original Veylon PoW design).
//!
//! Only BLAKE3 (an existing, standard hash) is used as the cryptographic primitive; everything
//! here is a *work function* built around it, not new cryptography. See docs/v2/POW_QVRAM.md.
//!
//! 1. Epoch cache (default 256 MiB): filled sequentially then `CACHE_PASSES` data-dependent passes
//!    (Argon2d-like) from an epoch seed (hash of a block ~epoch_lag deep).
//! 2. Dataset (default 2 GiB): item i = BLAKE3 chain over `item_rounds` random cache items.
//!    Miners keep the whole dataset in RAM ("fast mode"); verifiers recompute only the items a
//!    hash touches from the cache ("light mode": 256 MiB, ~ms per hash -> RPi / phones).
//! 3. Hash: `accesses` *dependent* random 64-byte reads (the next address depends on the data just
//!    read), so a single hash cannot be parallelised and is bounded by DRAM latency.
//! 4. State-bound: every `state_every` reads the walk also mixes a pseudo-randomly chosen note
//!    commitment from the chain's commitment list (as of a deep ancestor). Without that list
//!    (~32 bytes per note ever created, only full nodes hold it) the hash cannot be computed.
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub type H256 = [u8; 32];
type Item = [u64; 8];

const CACHE_PASSES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamParams {
    /// light-verify cache size (power of two)
    pub cache_mib: u32,
    /// full mining dataset size (power of two)
    pub dataset_mib: u32,
    pub item_rounds: u32,
    /// dependent random reads per hash
    pub accesses: u32,
    /// one state (note commitment) read every N dataset reads; 0 = state binding off
    pub state_every: u32,
    /// blocks per seed epoch; the seed is the hash of the block at the epoch start minus `epoch_lag`
    pub epoch_blocks: u64,
    pub epoch_lag: u64,
    /// state view = commitments of all blocks up to height floor((h - 1 - state_lag) / state_epoch) * state_epoch
    pub state_epoch: u64,
    pub state_lag: u64,
}

impl RamParams {
    pub fn mainnet() -> RamParams {
        RamParams { cache_mib: 256, dataset_mib: 2048, item_rounds: 8, accesses: 2048, state_every: 16, epoch_blocks: 2048, epoch_lag: 64, state_epoch: 64, state_lag: 64 }
    }
    /// tiny sizes for local devnets / tests (same algorithm)
    pub fn devnet() -> RamParams {
        RamParams { cache_mib: 4, dataset_mib: 64, item_rounds: 8, accesses: 512, state_every: 16, epoch_blocks: 64, epoch_lag: 8, state_epoch: 8, state_lag: 4 }
    }
    pub fn cache_items(&self) -> usize {
        ((self.cache_mib.max(1) as usize) << 20) / 64
    }
    pub fn dataset_items(&self) -> usize {
        ((self.dataset_mib.max(1) as usize) << 20) / 64
    }
    pub fn validate(&self) -> Result<(), String> {
        if !self.cache_mib.is_power_of_two() || !self.dataset_mib.is_power_of_two() || self.dataset_mib < self.cache_mib {
            return Err("qv-ram: cache/dataset sizes must be powers of two and dataset >= cache".into());
        }
        if self.accesses == 0 || self.item_rounds == 0 || self.epoch_blocks == 0 || self.state_epoch == 0 {
            return Err("qv-ram: zero parameter".into());
        }
        Ok(())
    }
    /// Height whose block hash seeds the epoch of a block at `height` (0 = genesis).
    pub fn seed_height(&self, height: u64) -> u64 {
        (height.saturating_sub(self.epoch_lag + 1) / self.epoch_blocks) * self.epoch_blocks
    }
    /// Height up to which (inclusive) commitments form the state view of a block at `height`.
    pub fn state_height(&self, height: u64) -> u64 {
        (height.saturating_sub(self.state_lag + 1) / self.state_epoch) * self.state_epoch
    }
}

fn key(domain: &str) -> [u8; 32] {
    blake3::derive_key(domain, b"qv-ram-v1")
}

fn to_bytes(x: &Item) -> [u8; 64] {
    let mut b = [0u8; 64];
    for (i, w) in x.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

fn h64(k: &[u8; 32], data: &[u8]) -> Item {
    let mut out = [0u8; 64];
    blake3::Hasher::new_keyed(k).update(data).finalize_xof().fill(&mut out);
    let mut x = [0u64; 8];
    for (i, w) in x.iter_mut().enumerate() {
        *w = u64::from_le_bytes(out[i * 8..i * 8 + 8].try_into().unwrap());
    }
    x
}

fn xor(a: &Item, b: &Item) -> Item {
    let mut x = *a;
    for i in 0..8 {
        x[i] ^= b[i];
    }
    x
}

/// Light-mode cache for one epoch seed.
pub struct Cache {
    pub seed: H256,
    items: Vec<Item>,
    rounds: u32,
}

impl Cache {
    pub fn new(seed: &H256, p: &RamParams) -> Cache {
        let n = p.cache_items();
        let k = key("veylon qv-ram v1 cache");
        let mut c: Vec<Item> = Vec::with_capacity(n);
        let mut first = [0u8; 40];
        first[..32].copy_from_slice(seed);
        c.push(h64(&k, &first));
        for i in 1..n {
            let prev = to_bytes(&c[i - 1]);
            c.push(h64(&k, &prev));
        }
        let mask = n - 1;
        for _ in 0..CACHE_PASSES {
            for i in 0..n {
                let prev = c[(i + n - 1) & mask];
                let j = (prev[0] as usize) & mask;
                c[i] = h64(&k, &to_bytes(&xor(&prev, &c[j])));
            }
        }
        Cache { seed: *seed, items: c, rounds: p.item_rounds }
    }
    pub fn bytes(&self) -> usize {
        self.items.len() * 64
    }
    /// Dataset item `i`, computed from the cache.
    pub fn item(&self, i: u64) -> Item {
        let k = key("veylon qv-ram v1 item");
        let mask = self.items.len() - 1;
        let mut inp = [0u8; 72];
        inp[..8].copy_from_slice(&i.to_le_bytes());
        inp[8..].copy_from_slice(&to_bytes(&self.items[(i as usize) & mask]));
        let mut m = h64(&k, &inp);
        for r in 0..self.rounds as usize {
            let j = (m[r & 7] as usize) & mask;
            m = h64(&k, &to_bytes(&xor(&m, &self.items[j])));
        }
        m
    }
}

/// Full mining dataset (fast mode).
pub struct Dataset {
    pub seed: H256,
    items: Vec<Item>,
}

impl Dataset {
    /// Flat little-endian u64 words (8 per item) — e.g. for upload to a GPU.
    pub fn words(&self) -> &[u64] {
        self.items.as_flattened()
    }
    /// Build from a cache with `threads` threads (2 GiB: seconds on a desktop CPU).
    pub fn new(cache: &Cache, p: &RamParams, threads: usize) -> Dataset {
        let n = p.dataset_items();
        let mut items: Vec<Item> = vec![[0u64; 8]; n];
        let t = threads.max(1);
        let chunk = n.div_ceil(t);
        std::thread::scope(|s| {
            for (ci, part) in items.chunks_mut(chunk).enumerate() {
                s.spawn(move || {
                    let base = ci * chunk;
                    for (off, it) in part.iter_mut().enumerate() {
                        *it = cache.item((base + off) as u64);
                    }
                });
            }
        });
        Dataset { seed: cache.seed, items }
    }
    pub fn bytes(&self) -> usize {
        self.items.len() * 64
    }
}

pub enum Source {
    Full(Arc<Dataset>),
    Light(Arc<Cache>),
}

/// Inputs of one block's PoW besides the header: dataset/cache for its epoch and its state view.
#[derive(Clone)]
pub struct RamInput {
    pub src: Arc<Source>,
    /// note commitments of the state view (may be empty early in the chain)
    pub state: Arc<Vec<H256>>,
}

const MULT: u64 = 0x9E37_79B9_7F4A_7C15;

/// The QV-RAM v1 hash. `dataset_items` must equal `p.dataset_items()`.
/// Key constants (BLAKE3 keyed-mode keys) used by QV-RAM — exported for GPU kernels.
pub fn hash_keys() -> ([u8; 32], [u8; 32]) {
    (key("veylon qv-ram v1 hash"), key("veylon qv-ram v1 final"))
}

pub fn hash(p: &RamParams, inp: &RamInput, pre: &H256, nonce: u64) -> H256 {
    let n = p.dataset_items() as u64;
    let mask = n - 1;
    let mut seed_in = [0u8; 40];
    seed_in[..32].copy_from_slice(pre);
    seed_in[32..].copy_from_slice(&nonce.to_le_bytes());
    let mut s = h64(&key("veylon qv-ram v1 hash"), &seed_in);
    let st = &inp.state;
    let every = p.state_every as usize;
    for k in 0..p.accesses as usize {
        let idx = (s[k & 7] ^ s[(k + 3) & 7].rotate_left(23)) & mask;
        let it = match &*inp.src {
            Source::Full(d) => d.items[idx as usize],
            Source::Light(c) => c.item(idx),
        };
        let prev = s;
        for w in 0..8 {
            s[w] = (prev[w] ^ it[w] ^ prev[(w + 1) & 7].rotate_right(17)).wrapping_mul(MULT | 1).rotate_left(29 + w as u32);
        }
        if every > 0 && !st.is_empty() && k % every == every - 1 {
            let j = (s[1] % st.len() as u64) as usize;
            let leaf = &st[j];
            for w in 0..4 {
                let l = u64::from_le_bytes(leaf[w * 8..w * 8 + 8].try_into().unwrap());
                s[w] ^= l;
                s[w + 4] = s[w + 4].wrapping_add(l.rotate_left(13));
            }
        }
    }
    let mut out = [0u8; 32];
    blake3::Hasher::new_keyed(&key("veylon qv-ram v1 final")).update(&to_bytes(&s)).finalize_xof().fill(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> RamParams {
        RamParams { cache_mib: 1, dataset_mib: 4, accesses: 256, ..RamParams::devnet() }
    }

    #[test]
    fn light_and_full_agree_and_state_binds() {
        let p = tiny();
        p.validate().unwrap();
        let c = Arc::new(Cache::new(&[7; 32], &p));
        let d = Arc::new(Dataset::new(&c, &p, 4));
        let state = Arc::new((0..1000u32).map(|i| blake3::hash(&i.to_le_bytes()).into()).collect::<Vec<H256>>());
        let light = RamInput { src: Arc::new(Source::Light(c.clone())), state: state.clone() };
        let full = RamInput { src: Arc::new(Source::Full(d)), state: state.clone() };
        for nonce in 0..20 {
            assert_eq!(hash(&p, &light, &[1; 32], nonce), hash(&p, &full, &[1; 32], nonce));
        }
        // different state view -> different hash (cannot mine without the commitments)
        let mut other = (*state).clone();
        other[0][0] ^= 1;
        let mut differ = 0;
        let wrong = RamInput { src: light.src.clone(), state: Arc::new(other) };
        for nonce in 0..64 {
            if hash(&p, &light, &[1; 32], nonce) != hash(&p, &wrong, &[1; 32], nonce) {
                differ += 1;
            }
        }
        assert!(differ > 0, "changing one commitment changes some hashes");
        let empty = RamInput { src: light.src.clone(), state: Arc::new(vec![]) };
        assert_ne!(hash(&p, &light, &[1; 32], 0), hash(&p, &empty, &[1; 32], 0));
        // different epoch seed -> different hash
        let c2 = Arc::new(Cache::new(&[8; 32], &p));
        let l2 = RamInput { src: Arc::new(Source::Light(c2)), state };
        assert_ne!(hash(&p, &light, &[1; 32], 0), hash(&p, &l2, &[1; 32], 0));
    }

    #[test]
    fn epoch_and_state_heights() {
        let p = RamParams::mainnet();
        assert_eq!(p.seed_height(1), 0);
        assert_eq!(p.seed_height(2048 + 64), 0);
        assert_eq!(p.seed_height(2048 + 65), 2048);
        assert_eq!(p.state_height(64), 0);
        assert_eq!(p.state_height(129), 64);
        assert_eq!(p.state_height(128), 0);
        p.validate().unwrap();
        assert!(RamParams { cache_mib: 3, ..p }.validate().is_err());
    }
}
