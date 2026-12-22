//! Holographic N-of-K storage for Veylon.
//!
//! An archive blob (e.g. one epoch of serialized blocks) is split into `data_shards` (N) equal
//! data shards and extended with `total_shards - data_shards` (K-N) parity shards using a
//! systematic Reed-Solomon code over GF(2^8) (crate `reed-solomon-erasure`, Vandermonde-derived
//! generator matrix). ANY N of the K shards reconstruct the blob exactly.
//!
//! Every shard is committed by a domain-separated BLAKE3 leaf hash; the K leaf hashes form a BLAKE3
//! Merkle tree whose root, together with all coding parameters and the BLAKE3 digest of the
//! original payload, is hashed into the `manifest_root` (the manifest id). A shard is accepted
//! only if its leaf hash matches the manifest AND its Merkle path leads to the committed root, so
//! a corrupted or substituted shard is rejected before it can poison reconstruction.
//!
//! Shard assignment is deterministic: members are ordered by BLAKE3(manifest_root || member_id)
//! and shard i goes to the members at ranks (i + t*K) mod M for t in 0..replication (clamped so
//! no member receives the same shard twice). With M = K members and replication 1, every member
//! stores exactly one shard (1/K of the archive) while the network keeps 100% of the history.

use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};

pub const MANIFEST_VERSION: u32 = 1;
pub const MAX_TOTAL_SHARDS: usize = 256;
/// hard cap on the archive blob a manifest may describe (protects decoders against DoS manifests)
pub const MAX_PAYLOAD: u64 = 1 << 30;

const CTX_LEAF: &str = "veylon holo v1 shard leaf";
const CTX_NODE: &str = "veylon holo v1 merkle node";
const CTX_MANIFEST: &str = "veylon holo v1 manifest";
const CTX_PAYLOAD: &str = "veylon holo v1 payload";
const CTX_ASSIGN: &str = "veylon holo v1 assignment";

pub type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    BadParams(String),
    BadManifest(String),
    BadShard { index: usize, reason: String },
    NotEnoughShards { have: usize, need: usize },
    Codec(String),
    DigestMismatch,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::BadParams(s) => write!(f, "bad parameters: {s}"),
            StorageError::BadManifest(s) => write!(f, "bad manifest: {s}"),
            StorageError::BadShard { index, reason } => write!(f, "shard {index} rejected: {reason}"),
            StorageError::NotEnoughShards { have, need } => write!(f, "not enough valid shards: have {have}, need {need}"),
            StorageError::Codec(s) => write!(f, "reed-solomon: {s}"),
            StorageError::DigestMismatch => write!(f, "reconstructed payload does not match the committed BLAKE3 digest"),
        }
    }
}
impl std::error::Error for StorageError {}

mod hexh {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(h: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(h))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(&s).map_err(serde::de::Error::custom)?;
        v.try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}
mod hexv {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(hex::encode))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.iter()
            .map(|s| {
                let b = hex::decode(s).map_err(serde::de::Error::custom)?;
                b.try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes"))
            })
            .collect()
    }
}

/// Public, self-verifying description of one erasure-coded archive object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    /// free-form label, e.g. "veylon-devnet/epoch/3/blocks/97-128"
    pub label: String,
    pub data_shards: u32,
    pub total_shards: u32,
    pub shard_size: u64,
    pub payload_len: u64,
    #[serde(with = "hexh")]
    pub payload_hash: Hash,
    #[serde(with = "hexv")]
    pub shard_hashes: Vec<Hash>,
    #[serde(with = "hexh")]
    pub shard_merkle_root: Hash,
    #[serde(with = "hexh")]
    pub manifest_root: Hash,
}

/// A single shard plus its Merkle inclusion proof against `shard_merkle_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardEnvelope {
    #[serde(with = "hexh")]
    pub manifest_root: Hash,
    pub index: u32,
    /// hex-encoded shard bytes
    pub data: String,
    #[serde(with = "hexv")]
    pub proof: Vec<Hash>,
}

pub fn payload_hash(payload: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_PAYLOAD);
    h.update(payload);
    *h.finalize().as_bytes()
}

pub fn leaf_hash(index: u32, shard: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_LEAF);
    h.update(&index.to_le_bytes());
    h.update(&(shard.len() as u64).to_le_bytes());
    h.update(shard);
    *h.finalize().as_bytes()
}

fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_NODE);
    h.update(l);
    h.update(r);
    *h.finalize().as_bytes()
}

/// Merkle levels (level 0 = leaves). An odd last node is paired with itself.
fn levels(leaves: &[Hash]) -> Vec<Vec<Hash>> {
    let mut lv = vec![leaves.to_vec()];
    while lv.last().unwrap().len() > 1 {
        let cur = lv.last().unwrap();
        let next: Vec<Hash> = cur.chunks(2).map(|c| node_hash(&c[0], c.get(1).unwrap_or(&c[0]))).collect();
        lv.push(next);
    }
    lv
}

pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    levels(leaves).last().unwrap()[0]
}

pub fn merkle_proof(leaves: &[Hash], mut index: usize) -> Vec<Hash> {
    let lv = levels(leaves);
    let mut proof = Vec::new();
    for level in &lv[..lv.len() - 1] {
        let sib = if index.is_multiple_of(2) { index + 1 } else { index - 1 };
        proof.push(*level.get(sib).unwrap_or(&level[index]));
        index /= 2;
    }
    proof
}

pub fn verify_merkle(root: &Hash, leaf: &Hash, mut index: usize, n_leaves: usize, proof: &[Hash]) -> bool {
    if index >= n_leaves {
        return false;
    }
    let expected_depth = {
        let (mut d, mut n) = (0usize, n_leaves);
        while n > 1 {
            n = n.div_ceil(2);
            d += 1;
        }
        d
    };
    if proof.len() != expected_depth {
        return false;
    }
    let mut acc = *leaf;
    for sib in proof {
        acc = if index.is_multiple_of(2) { node_hash(&acc, sib) } else { node_hash(sib, &acc) };
        index /= 2;
    }
    &acc == root
}

fn manifest_root_of(m: &Manifest) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_MANIFEST);
    h.update(&m.version.to_le_bytes());
    h.update(&(m.label.len() as u64).to_le_bytes());
    h.update(m.label.as_bytes());
    h.update(&m.data_shards.to_le_bytes());
    h.update(&m.total_shards.to_le_bytes());
    h.update(&m.shard_size.to_le_bytes());
    h.update(&m.payload_len.to_le_bytes());
    h.update(&m.payload_hash);
    h.update(&m.shard_merkle_root);
    *h.finalize().as_bytes()
}

fn check_params(n: usize, k: usize) -> Result<(), StorageError> {
    if n == 0 || k <= n || k > MAX_TOTAL_SHARDS {
        return Err(StorageError::BadParams(format!("need 1 <= N < K <= {MAX_TOTAL_SHARDS}, got N={n} K={k}")));
    }
    Ok(())
}

impl Manifest {
    pub fn id_hex(&self) -> String {
        hex::encode(self.manifest_root)
    }
    pub fn parity_shards(&self) -> usize {
        (self.total_shards - self.data_shards) as usize
    }
    /// Recompute every commitment; a manifest that passes is internally consistent and its
    /// `manifest_root` binds all parameters, the payload digest and every shard hash.
    pub fn verify(&self) -> Result<(), StorageError> {
        let bad = |s: &str| Err(StorageError::BadManifest(s.into()));
        if self.version != MANIFEST_VERSION {
            return bad("unsupported version");
        }
        check_params(self.data_shards as usize, self.total_shards as usize).map_err(|e| StorageError::BadManifest(e.to_string()))?;
        if self.payload_len > MAX_PAYLOAD {
            return bad("payload too large");
        }
        let need = self.payload_len.div_ceil(self.data_shards as u64).max(1);
        if self.shard_size != need {
            return bad("shard_size does not match payload_len / data_shards");
        }
        if self.shard_hashes.len() != self.total_shards as usize {
            return bad("shard hash count != total_shards");
        }
        if merkle_root(&self.shard_hashes) != self.shard_merkle_root {
            return bad("shard merkle root mismatch");
        }
        if manifest_root_of(self) != self.manifest_root {
            return bad("manifest root mismatch");
        }
        Ok(())
    }

    /// Verify one shard against this manifest: length, leaf hash and Merkle path to the root.
    pub fn verify_shard(&self, index: usize, data: &[u8], proof: &[Hash]) -> Result<(), StorageError> {
        let rej = |r: &str| Err(StorageError::BadShard { index, reason: r.into() });
        if index >= self.total_shards as usize {
            return rej("index out of range");
        }
        if data.len() as u64 != self.shard_size {
            return rej("wrong length");
        }
        let leaf = leaf_hash(index as u32, data);
        if leaf != self.shard_hashes[index] {
            return rej("BLAKE3 leaf hash mismatch (corrupted or substituted shard)");
        }
        if !verify_merkle(&self.shard_merkle_root, &leaf, index, self.total_shards as usize, proof) {
            return rej("Merkle proof does not lead to the committed shard root");
        }
        Ok(())
    }

    pub fn proof(&self, index: usize) -> Vec<Hash> {
        merkle_proof(&self.shard_hashes, index)
    }

    pub fn envelope(&self, index: usize, data: &[u8]) -> ShardEnvelope {
        ShardEnvelope { manifest_root: self.manifest_root, index: index as u32, data: hex::encode(data), proof: self.proof(index) }
    }

    /// Decode + verify a shard envelope received from an (untrusted) peer.
    pub fn open_envelope(&self, env: &ShardEnvelope) -> Result<(usize, Vec<u8>), StorageError> {
        let index = env.index as usize;
        if env.manifest_root != self.manifest_root {
            return Err(StorageError::BadShard { index, reason: "envelope is for a different manifest".into() });
        }
        if env.data.len() as u64 != self.shard_size.saturating_mul(2) {
            return Err(StorageError::BadShard { index, reason: "wrong length".into() });
        }
        let data = hex::decode(&env.data).map_err(|_| StorageError::BadShard { index, reason: "bad hex".into() })?;
        self.verify_shard(index, &data, &env.proof)?;
        Ok((index, data))
    }
}

/// Encode `payload` into K = `total_shards` shards (N = `data_shards` of them suffice).
pub fn encode(label: &str, payload: &[u8], data_shards: usize, total_shards: usize) -> Result<(Manifest, Vec<Vec<u8>>), StorageError> {
    check_params(data_shards, total_shards)?;
    if payload.len() as u64 > MAX_PAYLOAD {
        return Err(StorageError::BadParams("payload too large".into()));
    }
    let shard_size = payload.len().div_ceil(data_shards).max(1);
    let mut shards: Vec<Vec<u8>> = (0..total_shards).map(|_| vec![0u8; shard_size]).collect();
    for (i, chunk) in payload.chunks(shard_size).enumerate() {
        shards[i][..chunk.len()].copy_from_slice(chunk);
    }
    let rs = ReedSolomon::new(data_shards, total_shards - data_shards).map_err(|e| StorageError::Codec(format!("{e:?}")))?;
    rs.encode(&mut shards).map_err(|e| StorageError::Codec(format!("{e:?}")))?;
    let shard_hashes: Vec<Hash> = shards.iter().enumerate().map(|(i, s)| leaf_hash(i as u32, s)).collect();
    let mut m = Manifest {
        version: MANIFEST_VERSION,
        label: label.to_string(),
        data_shards: data_shards as u32,
        total_shards: total_shards as u32,
        shard_size: shard_size as u64,
        payload_len: payload.len() as u64,
        payload_hash: payload_hash(payload),
        shard_merkle_root: merkle_root(&shard_hashes),
        shard_hashes,
        manifest_root: [0u8; 32],
    };
    m.manifest_root = manifest_root_of(&m);
    Ok((m, shards))
}

/// Reconstruct the exact original payload from any >= N shards. `shards[i]` is `Some` only for
/// shards the caller has; every present shard is re-verified against the manifest first and any
/// shard that fails is DISCARDED (reported in the returned list) rather than trusted.
pub fn reconstruct(m: &Manifest, shards: Vec<Option<Vec<u8>>>) -> Result<(Vec<u8>, Vec<usize>), StorageError> {
    m.verify()?;
    let k = m.total_shards as usize;
    let n = m.data_shards as usize;
    if shards.len() != k {
        return Err(StorageError::BadParams(format!("expected {k} shard slots, got {}", shards.len())));
    }
    let mut rejected = Vec::new();
    let mut slots: Vec<Option<Vec<u8>>> = Vec::with_capacity(k);
    for (i, s) in shards.into_iter().enumerate() {
        match s {
            Some(d) if m.verify_shard(i, &d, &m.proof(i)).is_ok() => slots.push(Some(d)),
            Some(_) => {
                rejected.push(i);
                slots.push(None)
            }
            None => slots.push(None),
        }
    }
    let have = slots.iter().filter(|s| s.is_some()).count();
    if have < n {
        return Err(StorageError::NotEnoughShards { have, need: n });
    }
    if slots[..n].iter().any(|s| s.is_none()) {
        let rs = ReedSolomon::new(n, k - n).map_err(|e| StorageError::Codec(format!("{e:?}")))?;
        rs.reconstruct_data(&mut slots).map_err(|e| StorageError::Codec(format!("{e:?}")))?;
    }
    let mut out = Vec::with_capacity(m.payload_len as usize);
    for s in slots.iter().take(n) {
        out.extend_from_slice(s.as_ref().expect("data shard present after reconstruct"));
    }
    out.truncate(m.payload_len as usize);
    if payload_hash(&out) != m.payload_hash {
        return Err(StorageError::DigestMismatch);
    }
    Ok((out, rejected))
}

/// Deterministic shard -> member assignment. Returns, for each shard index, the member ids that
/// must store it. Every node computes the same answer from (manifest_root, member list).
pub fn assign(manifest_root: &Hash, members: &[String], total_shards: usize, replication: usize) -> Vec<Vec<String>> {
    let mut ms: Vec<&String> = members.iter().collect();
    ms.sort();
    ms.dedup();
    if ms.is_empty() {
        return vec![Vec::new(); total_shards];
    }
    let mut ranked: Vec<(Hash, &String)> = ms
        .iter()
        .map(|id| {
            let mut h = blake3::Hasher::new_derive_key(CTX_ASSIGN);
            h.update(manifest_root);
            h.update(id.as_bytes());
            (*h.finalize().as_bytes(), *id)
        })
        .collect();
    ranked.sort();
    let m = ranked.len();
    let r = replication.clamp(1, m);
    (0..total_shards)
        .map(|i| {
            let mut v: Vec<String> = Vec::new();
            for t in 0..r {
                let id = ranked[(i + t * total_shards) % m].1.clone();
                if !v.contains(&id) {
                    v.push(id);
                }
            }
            // if (i + t*K) mod M collided (M < K*r), fill with the next distinct ranks
            let mut j = i;
            while v.len() < r {
                j += 1;
                let id = ranked[j % m].1.clone();
                if !v.contains(&id) {
                    v.push(id);
                }
            }
            v
        })
        .collect()
}

/// Shard indices member `me` must keep (empty member list = full archive node: keep all).
pub fn assigned_to(manifest_root: &Hash, members: &[String], me: &str, total_shards: usize, replication: usize) -> Vec<usize> {
    if members.is_empty() || !members.iter().any(|m| m == me) {
        return (0..total_shards).collect();
    }
    assign(manifest_root, members, total_shards, replication)
        .iter()
        .enumerate()
        .filter(|(_, ids)| ids.iter().any(|x| x == me))
        .map(|(i, _)| i)
        .collect()
}

/// T6b light-client helpers: account-balance Merkle proofs (BLAKE3, domain-separated leaves).
pub mod light {
    use super::{merkle_root, verify_merkle, Hash};
    use serde::{Deserialize, Serialize};
    const CTX_ACCOUNT: &str = "veylon light v1 account leaf";

    pub fn account_leaf(id: &Hash, available: u64, nonce: u64) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_ACCOUNT);
        h.update(id);
        h.update(&available.to_le_bytes());
        h.update(&nonce.to_le_bytes());
        *h.finalize().as_bytes()
    }

    pub fn accounts_root(leaves: &[Hash]) -> Hash {
        merkle_root(leaves)
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AccountProof {
        pub height: u64,
        #[serde(with = "super::hexh")]
        pub accounts_root: Hash,
        #[serde(with = "super::hexh")]
        pub id: Hash,
        pub available: u64,
        pub nonce: u64,
        pub index: u32,
        pub n_leaves: u32,
        #[serde(with = "super::hexv")]
        pub proof: Vec<Hash>,
    }

    impl AccountProof {
        /// true only if the claimed (id, balance, nonce) is a leaf of the TRUSTED accounts root
        pub fn verify(&self, trusted_root: &Hash) -> bool {
            &self.accounts_root == trusted_root && verify_merkle(trusted_root, &account_leaf(&self.id, self.available, self.nonce), self.index as usize, self.n_leaves as usize, &self.proof)
        }
    }
}

#[cfg(test)]
mod tests;
