//! Testnet prototype of pooled node resources and Veylon Capsule. No consensus code here: placement,
//! the node protocol, the sandbox for small tasks, chunk audits and the share-of-work arithmetic.
//!
//! A capsule is an owner-signed `.vey` site (see `veylon-vey`): any 4 of its 8 Reed-Solomon
//! fragments give it back. This is established erasure coding, not new cryptography.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod sandbox;

/// One audit asks for one chunk of this size.
pub const CHUNK: usize = 1024;
/// Largest capsule bundle in the public test.
pub const MAX_CAPSULE: usize = 256 * 1024;
/// Largest `task.wasm` a capsule may run.
pub const MAX_TASK: usize = 64 * 1024;
/// Browser (phone) nodes together hold at most this many of the 8 fragments, so that losing all of
/// them at once still leaves the 4 that rebuild the capsule.
pub const BROWSER_CAP: usize = 3;

pub fn hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    veylon_crypto::hash::hash(domain, parts)
}

// ------------------------------------------------------------------ audits

/// Hash of every chunk of a fragment. The coordinator keeps these, never the fragment.
pub fn chunk_hashes(fragment: &[u8]) -> Vec<[u8; 32]> {
    if fragment.is_empty() {
        return vec![hash("veylon.capsule.chunk.v1", &[b""])];
    }
    fragment.chunks(CHUNK).map(|c| hash("veylon.capsule.chunk.v1", &[c])).collect()
}

pub fn chunk_ok(hashes: &[[u8; 32]], index: usize, chunk: &[u8]) -> bool {
    hashes.get(index).is_some_and(|h| *h == hash("veylon.capsule.chunk.v1", &[chunk]))
}

// ------------------------------------------------------------------ placement

/// What placement needs to know about a node that is up right now.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: String,
    pub browser: bool,
    /// bytes still free under the owner's disk limit
    pub free: u64,
    /// capacity weight (the disk limit)
    pub weight: u64,
}

/// Weighted rendezvous score: every party computes the same order, bigger nodes win more often.
fn score(root: &str, idx: usize, c: &Candidate) -> f64 {
    let h = hash("veylon.capsule.place.v1", &[root.as_bytes(), &(idx as u32).to_le_bytes(), c.id.as_bytes()]);
    let u = (u64::from_le_bytes(h[..8].try_into().unwrap()) >> 11) as f64 / (1u64 << 53) as f64;
    -(c.weight.max(1) as f64) / u.max(f64::MIN_POSITIVE).ln()
}

/// Choose a node for every fragment in `missing`. `held` is what live nodes already have.
/// Rules in order: never the same node twice for one fragment, respect free space and the browser
/// cap, prefer the node with the fewest fragments of this capsule, then the rendezvous score.
pub fn place(root: &str, shard_len: u64, missing: &[usize], held: &[(usize, String)], nodes: &[Candidate]) -> Vec<(usize, String)> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut free: BTreeMap<&str, u64> = nodes.iter().map(|n| (n.id.as_str(), n.free)).collect();
    for (_, n) in held {
        *count.entry(n.as_str()).or_default() += 1;
    }
    let mut browser: BTreeSet<usize> = held.iter().filter(|(_, n)| nodes.iter().any(|c| c.browser && c.id == *n)).map(|(i, _)| *i).collect();
    let mut out = vec![];
    for &idx in missing {
        let best = nodes
            .iter()
            .filter(|c| free.get(c.id.as_str()).copied().unwrap_or(0) >= shard_len)
            .filter(|c| !c.browser || browser.len() < BROWSER_CAP)
            .filter(|c| !held.iter().any(|(i, n)| *i == idx && n == &c.id))
            .min_by(|a, b| {
                let (ca, cb) = (count.get(a.id.as_str()).copied().unwrap_or(0), count.get(b.id.as_str()).copied().unwrap_or(0));
                ca.cmp(&cb).then_with(|| score(root, idx, b).total_cmp(&score(root, idx, a)))
            });
        if let Some(c) = best {
            *count.entry(c.id.as_str()).or_default() += 1;
            *free.get_mut(c.id.as_str()).expect("candidate") -= shard_len;
            if c.browser {
                browser.insert(idx);
            }
            out.push((idx, c.id.clone()));
        }
    }
    out
}

/// A fragment held twice: the copy to drop is on the node with the most fragments of this capsule.
/// Returns nothing when dropping would not make the spread more even.
pub fn extra_copy(held: &[(usize, String)]) -> Option<(usize, String)> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut copies: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
    for (i, n) in held {
        *count.entry(n.as_str()).or_default() += 1;
        copies.entry(*i).or_default().push(n.as_str());
    }
    copies
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .filter_map(|(i, v)| v.into_iter().max_by_key(|n| (count[n], n.to_string())).map(|n| (count[n], i, n.to_string())))
        .max_by_key(|x| x.0)
        .map(|(_, i, n)| (i, n))
}

// ------------------------------------------------------------------ the node protocol

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    pub disk_kb: u64,
    /// sandbox fuel per minute, in millions
    pub cpu_mfuel_min: u64,
    pub net_kb_min: u64,
}

impl Limits {
    pub fn clamped(self) -> Limits {
        Limits { disk_kb: self.disk_kb.clamp(16, 1 << 20), cpu_mfuel_min: self.cpu_mfuel_min.min(100_000), net_kb_min: self.net_kb_min.clamp(64, 1 << 22) }
    }

    /// Whether the owner's connection limit still allows `more` bytes on top of `used` this minute.
    pub fn allows_net(&self, used: u64, more: u64) -> bool {
        used.saturating_add(more) <= self.net_kb_min.saturating_mul(1024)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hold {
    pub root: String,
    pub idx: usize,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum JobKind {
    Store { idx: usize, data: String },
    Send { idx: usize },
    Drop { idx: usize },
    Audit { idx: usize, chunk: usize },
    /// Test only: flip one byte of a stored fragment, to show that damage is caught.
    Tamper { idx: usize },
    Run { wasm: String, input: i32, fuel: u64, mem: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: u64,
    pub root: String,
    #[serde(flatten)]
    pub kind: JobKind,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct JobResult {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuel: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// ML-DSA signature over [`result_msg`] (native nodes, task results)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Poll {
    pub node: String,
    pub token: String,
    pub browser: bool,
    pub limits: Limits,
    #[serde(default)]
    pub pk: Option<String>,
    #[serde(default)]
    pub holds: Vec<Hold>,
    #[serde(default)]
    pub results: Vec<JobResult>,
    #[serde(default)]
    pub wait_ms: u64,
    /// Where this node's large-file store listens (`http://127.0.0.1:port`, server nodes only).
    #[serde(default)]
    pub blob: Option<String>,
}

pub fn node_id_ok(id: &str) -> bool {
    (3..=24).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// What a node signs when it returns a task result: the task, its input and the answer.
pub fn result_msg(node: &str, root: &str, wasm: &[u8], input: i32, output: Option<i32>, fuel: u64) -> [u8; 32] {
    let out = output.map(|o| o.to_le_bytes().to_vec()).unwrap_or_default();
    hash("veylon.capsule.result.v1", &[node.as_bytes(), root.as_bytes(), wasm, &input.to_le_bytes(), &out, &fuel.to_le_bytes()])
}

/// The answer at least two replicas gave. One replica alone is never enough.
pub fn majority(outputs: &[Option<i32>]) -> Option<i32> {
    let mut seen: BTreeMap<i32, usize> = BTreeMap::new();
    for o in outputs.iter().flatten() {
        *seen.entry(*o).or_default() += 1;
    }
    seen.into_iter().find(|(_, n)| *n >= 2 && *n * 2 > outputs.len()).map(|(o, _)| o)
}

// ------------------------------------------------------------------ share of work

/// Test points for proven work. They are not coins and have no value.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Work {
    /// KiB shown to still be held (passed audits)
    pub audit_kib: u64,
    /// KiB delivered to open a capsule
    pub serve_kib: u64,
    /// KiB stored or sent to rebuild lost fragments
    pub repair_kib: u64,
    /// sandbox fuel spent on accepted results, millions
    pub fuel_m: u64,
}

impl Work {
    pub fn points(&self) -> u64 {
        self.audit_kib + self.serve_kib + 2 * self.repair_kib + self.fuel_m
    }
}

/// Split `pool` in proportion to points; rounding remainders stay in the pool.
pub fn split_reward(pool: u64, points: &[u64]) -> Vec<u64> {
    let total: u128 = points.iter().map(|p| *p as u128).sum();
    points.iter().map(|p| if total == 0 { 0 } else { (pool as u128 * *p as u128 / total) as u64 }).collect()
}

/// Chance that a capsule is lost when every node fails independently with probability `p` and each of
/// the `total` fragments sits on its own node: more than `total - data` fragments must fail.
pub fn loss_probability(data: usize, total: usize, p: f64) -> f64 {
    let mut sum = 0.0;
    for lost in (total - data + 1)..=total {
        let mut c = 1.0;
        for i in 0..lost {
            c *= (total - i) as f64 / (i + 1) as f64;
        }
        sum += c * p.powi(lost as i32) * (1.0 - p).powi((total - lost) as i32);
    }
    sum
}

#[cfg(test)]
mod tests;
