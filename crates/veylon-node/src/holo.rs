//! T6 holographic N-of-K archive storage wired into the testnet-v2 (PoW) node.
//!
//! Every confirmed epoch of `epoch_blocks` best-chain blocks is serialized deterministically
//! (JSON array of PowBlock), Reed-Solomon encoded into K shards (any N reconstruct) and committed
//! by a BLAKE3 Merkle manifest (crate veylon-storage). All nodes derive the SAME manifest from the
//! same chain, and each member keeps only the shards deterministically assigned to it. Shards are
//! served to peers over the normal P2P handler (HTTP, ws and pq:// transports all reach it) and any
//! node or a fresh client with no data can rebuild the archive from any N surviving peers.
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use veylon_net::{Request, Response};
use veylon_storage::{Manifest, ShardEnvelope};
use veylon_types::PowBlock;

fn d_true() -> bool {
    true
}
fn d_n() -> u32 {
    4
}
fn d_k() -> u32 {
    6
}
fn d_epoch() -> u64 {
    32
}
// deeper than the maximum reorg (100 blocks), so an archived epoch never changes
fn d_conf() -> u64 {
    100
}
fn d_disk() -> u64 {
    2048
}
fn d_rep() -> u32 {
    1
}
fn d_target() -> u32 {
    3
}
fn d_secs() -> u64 {
    10
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HoloConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_n")]
    pub data_shards: u32,
    #[serde(default = "d_k")]
    pub total_shards: u32,
    #[serde(default = "d_epoch")]
    pub epoch_blocks: u64,
    /// only archive an epoch once its last block has this many confirmations
    #[serde(default = "d_conf")]
    pub confirmations: u64,
    /// storage members (node names). Empty = this node is a full archive node (keeps all shards).
    #[serde(default)]
    pub members: Vec<String>,
    /// copies of each shard across members
    #[serde(default = "d_rep")]
    pub replication: u32,
    /// disk cap for shard files, MiB
    #[serde(default = "d_disk")]
    pub max_disk_mb: u64,
    /// shards kept per epoch when `members` is empty (0 = all of them)
    #[serde(default)]
    pub shards_per_node: u32,
    /// self-selected holders: every shard index of an epoch should be kept by at least this many nodes
    #[serde(default = "d_target")]
    pub target_holders: u32,
    /// look at peers, audit their claims, repair thin shards, drop extra shards only when proven safe
    #[serde(default = "d_true")]
    pub maintain: bool,
    /// seconds between maintenance rounds
    #[serde(default = "d_secs")]
    pub maintain_secs: u64,
}
impl Default for HoloConfig {
    fn default() -> Self {
        HoloConfig { enabled: true, data_shards: d_n(), total_shards: d_k(), epoch_blocks: d_epoch(), confirmations: d_conf(), members: vec![], replication: d_rep(), max_disk_mb: d_disk(), shards_per_node: 0, target_holders: d_target(), maintain: true, maintain_secs: d_secs() }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Held {
    pub epoch: u64,
    pub from: u64,
    pub to: u64,
    pub manifest: Manifest,
    pub held: Vec<usize>,
    /// shards this node rebuilt on purpose to keep the archive alive (never trimmed)
    #[serde(default)]
    pub keep: Vec<usize>,
}

#[derive(Default)]
pub struct Stats {
    pub encoded_epochs: AtomicU64,
    pub encode_us: AtomicU64,
    pub encoded_bytes: AtomicU64,
    pub shards_served: AtomicU64,
    pub restores: AtomicU64,
    pub last_restore: Mutex<Value>,
    /// epochs whose shards were reduced or dropped because of the disk cap
    pub capped: AtomicU64,
    /// epochs this node could not archive because it no longer holds their blocks
    pub skipped: AtomicU64,
    /// peer claims fetched and checked against the manifest / of those, claims that were false
    pub audited: AtomicU64,
    pub audit_failed: AtomicU64,
    /// shards this node rebuilt from other shards because too few nodes held them
    pub repaired: AtomicU64,
    pub repair_failed: AtomicU64,
    /// extra shards deleted after the network proved enough other holders
    pub trimmed: AtomicU64,
    /// gauges from the last round: peers seen, (epoch, shard) pairs below target, lowest holder count + 1 (0 = unknown)
    pub peers_seen: AtomicU64,
    pub under_replicated: AtomicU64,
    pub min_holders_p1: AtomicU64,
}

pub struct HoloStore {
    pub cfg: HoloConfig,
    pub me: String,
    pub dir: PathBuf,
    pub chain_id: String,
    pub held: Mutex<BTreeMap<u64, Held>>,
    pub stats: Stats,
    checks: Mutex<Checks>,
    auto: Mutex<Auto>,
}

/// What the background check has found so far. Status reads this instead of the disk.
#[derive(Default)]
struct Checks {
    /// next (epoch, shard index) to look at
    cursor: (u64, usize),
    /// shards looked at since start (stops counting once every held shard was seen)
    seen: usize,
    /// (epoch, manifest id, shard index) of shards that are missing or do not match
    bad: BTreeSet<(u64, String, usize)>,
}

/// shards the background thread verifies per second
const CHECKS_PER_TICK: usize = 8;

static HOLO: OnceLock<Arc<HoloStore>> = OnceLock::new();
pub fn store() -> Option<Arc<HoloStore>> {
    HOLO.get().cloned()
}

/// Make the record match the disk after a restart: forget shards whose files are gone and delete
/// files the record does not list, so the disk cap counts what is really stored.
fn reconcile(dir: &Path, h: &mut Held) {
    let size = h.manifest.shard_size;
    h.held.retain(|i| std::fs::metadata(dir.join(format!("shard-{i}.bin"))).map(|m| m.len() == size).unwrap_or(false));
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for f in rd.flatten() {
        let name = f.file_name().to_string_lossy().into_owned();
        let idx = name.strip_prefix("shard-").and_then(|n| n.strip_suffix(".bin")).and_then(|n| n.parse::<usize>().ok());
        if idx.is_some_and(|i| !h.held.contains(&i)) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

pub fn epoch_payload(blocks: &[&PowBlock]) -> Vec<u8> {
    serde_json::to_vec(blocks).expect("serialize blocks")
}

impl HoloStore {
    fn mdir(&self, m: &Manifest) -> PathBuf {
        self.dir.join(m.id_hex())
    }
    fn stored_bytes(&self) -> u64 {
        self.held.lock().unwrap().values().map(|h| h.held.len() as u64 * h.manifest.shard_size).sum()
    }

    /// Which shards of this epoch to keep. Under disk pressure a node first keeps fewer shards
    /// (two), then none: it degrades instead of filling the disk.
    fn choose(&self, root: &[u8; 32], shard_size: u64) -> Vec<usize> {
        let k = self.cfg.total_shards as usize;
        let mut keep = if !self.cfg.members.is_empty() {
            veylon_storage::assigned_to(root, &self.cfg.members, &self.me, k, self.cfg.replication as usize)
        } else if self.cfg.shards_per_node == 0 || self.cfg.shards_per_node as usize >= k {
            (0..k).collect()
        } else {
            own_shards(root, &self.me, k, self.cfg.shards_per_node as usize)
        };
        let cap = self.cfg.max_disk_mb.saturating_mul(1024 * 1024);
        let used = self.stored_bytes();
        let fits = |n: usize| used.saturating_add(n as u64 * shard_size) <= cap;
        let want = keep.len();
        if keep.len() > 2 && (!fits(keep.len()) || used > cap / 2) {
            keep = own_shards(root, &self.me, k, 2);
        }
        if !fits(keep.len()) {
            keep.clear();
        }
        if keep.len() < want {
            self.stats.capped.fetch_add(1, Ordering::Relaxed);
        }
        keep
    }

    pub fn load(cfg: HoloConfig, me: String, data_dir: &Path, chain_id: String) -> Arc<HoloStore> {
        let dir = data_dir.join("holo");
        let _ = std::fs::create_dir_all(&dir);
        let mut held = BTreeMap::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if let Ok(s) = std::fs::read(e.path().join("meta.json")) {
                    if let Ok(h) = serde_json::from_slice::<Held>(&s) {
                        if h.manifest.verify().is_ok() {
                            let mut h = h;
                            reconcile(&e.path(), &mut h);
                            held.insert(h.epoch, h);
                        }
                    }
                }
            }
        }
        Arc::new(HoloStore { cfg, me, dir, chain_id, held: Mutex::new(held), stats: Stats::default(), checks: Mutex::default(), auto: Mutex::default() })
    }

    /// Encode one epoch and persist ONLY the shards assigned to this member.
    pub fn archive_epoch(&self, epoch: u64, from: u64, to: u64, payload: &[u8]) -> Result<Held, String> {
        let label = format!("{}/epoch/{epoch}/blocks/{from}-{to}", self.chain_id);
        let t = Instant::now();
        let (m, shards) = veylon_storage::encode(&label, payload, self.cfg.data_shards as usize, self.cfg.total_shards as usize).map_err(|e| e.to_string())?;
        self.stats.encode_us.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        self.stats.encoded_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
        self.stats.encoded_epochs.fetch_add(1, Ordering::Relaxed);
        // A re-archived epoch (reorg) replaces the old one: free its files before measuring space.
        let old = self.held.lock().unwrap().remove(&epoch);
        if let Some(old) = old {
            let _ = std::fs::remove_dir_all(self.mdir(&old.manifest));
        }
        let keep = self.choose(&m.manifest_root, m.shard_size);
        let d = self.mdir(&m);
        std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        for &i in &keep {
            std::fs::write(d.join(format!("shard-{i}.bin")), &shards[i]).map_err(|e| e.to_string())?;
        }
        let h = Held { epoch, from, to, manifest: m, held: keep, keep: vec![] };
        std::fs::write(d.join("meta.json"), serde_json::to_vec_pretty(&h).unwrap()).map_err(|e| e.to_string())?;
        self.held.lock().unwrap().insert(epoch, h.clone());
        Ok(h)
    }

    fn read_shard(&self, root_hex: &str, idx: usize) -> Option<(Manifest, Vec<u8>)> {
        // the lock is not held while the file is read, so one slow disk cannot stall the others
        let m = {
            let held = self.held.lock().unwrap();
            let h = held.values().find(|h| h.manifest.id_hex() == root_hex)?;
            if !h.held.contains(&idx) {
                return None;
            }
            h.manifest.clone()
        };
        let data = std::fs::read(self.mdir(&m).join(format!("shard-{idx}.bin"))).ok()?;
        Some((m, data))
    }

    /// Verify the next `count` held shards, going round. Disk reads happen without any lock.
    fn verify_step(&self, count: usize) {
        let from = self.checks.lock().unwrap().cursor;
        let (todo, total) = {
            let held = self.held.lock().unwrap();
            let total: usize = held.values().map(|h| h.held.len()).sum();
            let todo: Vec<(u64, usize, Manifest)> = held
                .range(from.0..)
                .chain(held.range(..from.0))
                .flat_map(|(&e, h)| h.held.iter().filter(move |&&i| (e, i) >= from || e < from.0).map(move |&i| (e, i, h.manifest.clone())))
                .take(count.min(total))
                .collect();
            (todo, total)
        };
        let Some(&(last_epoch, last_idx, _)) = todo.last() else {
            // nothing left after the cursor: start the next round from the beginning
            self.checks.lock().unwrap().cursor = (0, 0);
            return;
        };
        for (epoch, i, m) in &todo {
            let good = std::fs::read(self.mdir(m).join(format!("shard-{i}.bin"))).map(|d| m.verify_shard(*i, &d, &m.proof(*i)).is_ok()).unwrap_or(false);
            let key = (*epoch, m.id_hex(), *i);
            let mut c = self.checks.lock().unwrap();
            if good {
                c.bad.remove(&key);
            } else {
                c.bad.insert(key);
            }
        }
        let mut c = self.checks.lock().unwrap();
        c.cursor = (last_epoch, last_idx + 1);
        c.seen = (c.seen + todo.len()).min(total);
    }

    /// Manifests from epoch `from` on, one bounded page at a time; `next` is the following page.
    pub fn listing(&self, from: u64) -> Value {
        let held = self.held.lock().unwrap();
        let mut rest = held.range(from..);
        let page: Vec<&Held> = rest.by_ref().take(LISTING_PAGE).map(|(_, h)| h).collect();
        let next = rest.next().map(|(epoch, _)| *epoch);
        json!({"member": self.me, "manifests": page, "next": next})
    }

    /// Cheap and public: built from the records in memory, never from the shard files. Damaged
    /// shards are found by the background check (`verify_step`).
    pub fn status(&self) -> Value {
        let held = self.held.lock().unwrap();
        let (mut archive, mut stored, mut shards) = (0u64, 0u64, 0usize);
        for h in held.values() {
            archive += h.manifest.payload_len;
            shards += h.held.len();
            stored += h.held.len() as u64 * h.manifest.shard_size;
        }
        let (corrupt, checked) = {
            let c = self.checks.lock().unwrap();
            let still_held = |(e, id, i): &&(u64, String, usize)| held.get(e).is_some_and(|h| h.held.contains(i) && h.manifest.id_hex() == *id);
            (c.bad.iter().filter(still_held).count(), c.seen.min(shards))
        };
        let enc_us = self.stats.encode_us.load(Ordering::Relaxed).max(1);
        let enc_b = self.stats.encoded_bytes.load(Ordering::Relaxed);
        json!({
            "enabled": self.cfg.enabled, "member": self.me, "members": self.cfg.members,
            "scheme": format!("{}-of-{} Reed-Solomon GF(2^8), BLAKE3 Merkle manifests", self.cfg.data_shards, self.cfg.total_shards),
            "data_shards": self.cfg.data_shards, "total_shards": self.cfg.total_shards, "replication": self.cfg.replication,
            "epoch_blocks": self.cfg.epoch_blocks, "epochs": held.len(), "shards_held": shards, "shards_corrupt_local": corrupt, "shards_checked": checked,
            "archive_bytes": archive, "stored_bytes": stored, "saved_bytes": archive.saturating_sub(stored),
            "stored_ratio": if archive > 0 { stored as f64 / archive as f64 } else { 0.0 },
            "encode_mb_s": enc_b as f64 / enc_us as f64, "encoded_epochs": self.stats.encoded_epochs.load(Ordering::Relaxed),
            "shards_served": self.stats.shards_served.load(Ordering::Relaxed), "restores": self.stats.restores.load(Ordering::Relaxed),
            "last_restore": self.stats.last_restore.lock().unwrap().clone(),
            "disk_cap_bytes": self.cfg.max_disk_mb.saturating_mul(1024 * 1024), "epochs_capped": self.stats.capped.load(Ordering::Relaxed),
            "epochs_skipped": self.stats.skipped.load(Ordering::Relaxed), "shards_per_node": self.cfg.shards_per_node,
            "confirmations": self.cfg.confirmations,
            "target_holders": self.cfg.target_holders, "maintain": self.cfg.maintain,
            "peers_seen": self.stats.peers_seen.load(Ordering::Relaxed), "under_replicated": self.stats.under_replicated.load(Ordering::Relaxed),
            "min_holders": self.stats.min_holders_p1.load(Ordering::Relaxed).checked_sub(1),
            "audited": self.stats.audited.load(Ordering::Relaxed), "audit_failed": self.stats.audit_failed.load(Ordering::Relaxed),
            "repaired": self.stats.repaired.load(Ordering::Relaxed), "repair_failed": self.stats.repair_failed.load(Ordering::Relaxed),
            "trimmed_shards": self.stats.trimmed.load(Ordering::Relaxed),
        })
    }
}

/// `count` distinct shard indexes picked by this node's name, spread around the ring.
pub(crate) fn own_shards(root: &[u8; 32], me: &str, k: usize, count: usize) -> Vec<usize> {
    let mut h = blake3::Hasher::new_derive_key("veylon holo own shards v1");
    h.update(root);
    h.update(me.as_bytes());
    let start = h.finalize().as_bytes()[0] as usize;
    let count = count.min(k);
    let mut out: Vec<usize> = (0..count).map(|i| (start + i * k / count.max(1)) % k).collect();
    out.sort_unstable();
    out
}

/// background: archive every confirmed, not-yet-archived epoch
pub fn start(node: Shared, cfg: HoloConfig, me: String, data_dir: &Path, chain_id: String) {
    let st = HoloStore::load(cfg, me, data_dir, chain_id);
    let _ = HOLO.set(st.clone());
    if !st.cfg.enabled {
        return;
    }
    if st.cfg.maintain {
        let m = st.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(m.cfg.maintain_secs.max(1)));
            m.maintain_step();
        });
    }
    std::thread::spawn(move || {
        let mut cursor = 0u64;
        loop {
        std::thread::sleep(Duration::from_millis(1000));
        st.verify_step(CHECKS_PER_TICK);
        let e_len = st.cfg.epoch_blocks.max(1);
        loop {
            let next = st.held.lock().unwrap().keys().next_back().map(|e| e + 1).unwrap_or(0).max(cursor);
            let (from, to) = (next * e_len + 1, (next + 1) * e_len);
            let payload = {
                let n = node.lock().unwrap();
                if n.chain.height() < to + st.cfg.confirmations {
                    break;
                }
                let blocks: Vec<&PowBlock> = (from..=to).filter_map(|h| n.chain.block_at(h)).collect();
                if blocks.len() as u64 != e_len {
                    // pruned or light node: these bodies are gone, other nodes hold them
                    st.stats.skipped.fetch_add(1, Ordering::Relaxed);
                    cursor = next + 1;
                    continue;
                }
                epoch_payload(&blocks)
            };
            match st.archive_epoch(next, from, to, &payload) {
                Ok(h) => log(&st.me, &format!("holo: epoch {next} (blocks {from}-{to}, {} B) -> manifest {} | keeping shards {:?} of {}", payload.len(), &h.manifest.id_hex()[..16], h.held, h.manifest.total_shards)),
                Err(e) => {
                    // storage trouble (full or read-only disk) must never stop the chain
                    log(&st.me, &format!("holo: epoch {next} not stored: {e}; trying again in 5 minutes"));
                    std::thread::sleep(Duration::from_secs(300));
                    break;
                }
            }
        }
        }
    });
}

/// GET /p2p/shards | /p2p/manifest/<root> | /p2p/shard/<root>/<index>
pub fn p2p(req: &Request) -> Option<Response> {
    if req.method != "GET" || !(req.path == "/p2p/shards" || req.path == "/p2p/holders" || req.path.starts_with("/p2p/shard/") || req.path.starts_with("/p2p/manifest/")) {
        return None;
    }
    let Some(st) = store() else { return Some(Response::error(404, "holographic storage disabled")) };
    if req.path == "/p2p/holders" {
        return Some(Response::json(&st.holders_page(req.query.get("from").and_then(|v| v.parse().ok()).unwrap_or(0))));
    }
    if req.path == "/p2p/shards" {
        return Some(Response::json(&st.listing(req.query.get("from").and_then(|v| v.parse().ok()).unwrap_or(0))));
    }
    if let Some(r) = req.path.strip_prefix("/p2p/manifest/") {
        let held = st.held.lock().unwrap();
        return Some(match held.values().find(|h| h.manifest.id_hex() == r) {
            Some(h) => Response::json(&h.manifest),
            None => Response::error(404, "unknown manifest"),
        });
    }
    let rest = &req.path["/p2p/shard/".len()..];
    let mut it = rest.split('/');
    let (Some(root), Some(idx)) = (it.next(), it.next().and_then(|x| x.parse::<usize>().ok())) else { return Some(Response::error(400, "use /p2p/shard/<manifest_root>/<index>")) };
    Some(match st.read_shard(root, idx) {
        // served as stored; the RECEIVER verifies against the manifest (never trust the sender)
        Some((m, data)) => {
            st.stats.shards_served.fetch_add(1, Ordering::Relaxed);
            Response::json(&m.envelope(idx, &data))
        }
        None => Response::error(404, "shard not held"),
    })
}

#[derive(Deserialize)]
struct Listing {
    member: String,
    manifests: Vec<Held>,
    #[serde(default)]
    next: Option<u64>,
}

/// About 1.7 MiB of JSON, well inside every transport limit.
const LISTING_PAGE: usize = 2000;
const MAX_LISTING_PAGES: usize = 100;

fn fetch_listing(peer: &str, to: Duration) -> Result<Listing, String> {
    let mut all: Option<Listing> = None;
    let mut from = 0u64;
    for _ in 0..MAX_LISTING_PAGES {
        let (status, body) = veylon_net::request(peer, "GET", &format!("/p2p/shards?from={from}"), None, to)?;
        if status != 200 {
            return Err(format!("HTTP {status}"));
        }
        let page: Listing = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        // A peer is not trusted: an honest page never holds more than this.
        if page.manifests.len() > LISTING_PAGE {
            return Err("listing page too large".into());
        }
        let next = page.next;
        match &mut all {
            Some(a) => a.manifests.extend(page.manifests),
            None => all = Some(page),
        }
        match next {
            Some(n) if n > from => from = n,
            _ => break,
        }
    }
    all.ok_or_else(|| "empty listing".into())
}

/// A manifest and the peers (with their shard indexes) that advertise it.
type ManifestSources = (Held, Vec<(String, Vec<usize>)>);

/// Rebuild every archived epoch from peers (any N valid shards each). `local` shards are used
/// first when present. Writes epoch-<e>.json files into `out` when given. No central server: the
/// only inputs are the peer list and the self-verifying manifests the peers advertise; a manifest
/// is accepted only when every advertising peer agrees on its root for that epoch label.
#[allow(clippy::needless_range_loop)] // index loops mirror the spec layout; kept as-is for auditability
pub fn restore(peers: &[String], local: Option<&HoloStore>, out: Option<&Path>) -> Value {
    let t_all = Instant::now();
    let to = Duration::from_secs(5);
    let mut manifests: BTreeMap<u64, Vec<ManifestSources>> = BTreeMap::new();
    let mut peer_report = vec![];
    let mut conflicts = 0u64;
    for p in peers {
        match fetch_listing(p, to) {
            Ok(l) => {
                peer_report.push(json!({"peer": p, "member": l.member, "ok": true, "epochs": l.manifests.len()}));
                for h in l.manifests {
                    if h.manifest.verify().is_err() {
                        conflicts += 1;
                        continue;
                    }
                    let e = manifests.entry(h.epoch).or_default();
                    match e.iter_mut().find(|c| c.0.manifest.manifest_root == h.manifest.manifest_root) {
                        Some(c) => c.1.push((p.clone(), h.held)),
                        None => {
                            conflicts += u64::from(!e.is_empty());
                            let held = h.held.clone();
                            e.push((h, vec![(p.clone(), held)]));
                        }
                    }
                }
            }
            Err(err) => peer_report.push(json!({"peer": p, "ok": false, "error": err})),
        }
    }
    let mut epochs = vec![];
    let (mut ok_n, mut fail_n, mut rejected_total, mut verify_us, mut verified, mut bytes_total) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut prev_tip: Option<(u64, String)> = None;
    let mut chain_ok = true;
    for (epoch, candidates) in &manifests {
        let mut order: Vec<&ManifestSources> = candidates.iter().collect();
        order.sort_by_key(|c| std::cmp::Reverse(c.1.len()));
        let mut bad_candidates = 0u64;
        for (tried, (h, holders)) in order.iter().enumerate() {
        let last = tried + 1 == order.len();
        let t = Instant::now();
        let m = &h.manifest;
        let (n, k) = (m.data_shards as usize, m.total_shards as usize);
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; k];
        let mut have = 0usize;
        let mut rejected: Vec<Value> = vec![];
        let mut fetched_from: Vec<Value> = vec![];
        if let Some(ls) = local {
            for i in 0..k {
                if let Some((_, d)) = ls.read_shard(&m.id_hex(), i) {
                    if m.verify_shard(i, &d, &m.proof(i)).is_ok() {
                        slots[i] = Some(d);
                        have += 1;
                    }
                }
            }
        }
        'outer: for (peer, idxs) in holders {
            for &i in idxs {
                if have >= n {
                    break 'outer;
                }
                if i >= k || slots[i].is_some() {
                    continue;
                }
                let r = veylon_net::request(peer, "GET", &format!("/p2p/shard/{}/{i}", m.id_hex()), None, to);
                let Ok((200, body)) = r else { continue };
                let Ok(env) = serde_json::from_slice::<ShardEnvelope>(&body) else { continue };
                let tv = Instant::now();
                let res = m.open_envelope(&env);
                verify_us += tv.elapsed().as_micros() as u64;
                verified += 1;
                match res {
                    Ok((idx, d)) if idx == i => {
                        slots[i] = Some(d);
                        have += 1;
                        fetched_from.push(json!({"index": i, "peer": peer}));
                    }
                    Ok(_) => rejected.push(json!({"index": i, "peer": peer, "reason": "index mismatch"})),
                    Err(e) => rejected.push(json!({"index": i, "peer": peer, "reason": e.to_string()})),
                }
            }
        }
        rejected_total += rejected.len() as u64;
        let res = veylon_storage::reconstruct(m, slots);
        // a candidate that does not fit the chain restored so far is a lie: try the next one
        if !last && !res.as_ref().is_ok_and(|(p, _)| links(p, h.from, &prev_tip)) {
            bad_candidates += 1;
            continue;
        }
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        match res {
            Ok((payload, _)) => {
                // structural check: blocks decode, heights contiguous, parents link across epochs
                let mut link = "ok".to_string();
                match serde_json::from_slice::<Vec<PowBlock>>(&payload) {
                    Ok(bs) => {
                        for (j, b) in bs.iter().enumerate() {
                            if b.header.height != h.from + j as u64 {
                                link = format!("height gap at {}", b.header.height);
                            }
                            if let Some((ph, ref phash)) = prev_tip {
                                if b.header.height == ph + 1 && &veylon_crypto::hash::to_hex(&b.header.parent) != phash {
                                    link = format!("parent mismatch at {}", b.header.height);
                                }
                            }
                            prev_tip = Some((b.header.height, veylon_crypto::hash::to_hex(&b.hash())));
                        }
                    }
                    Err(e) => link = format!("decode: {e}"),
                }
                if link != "ok" {
                    chain_ok = false;
                }
                if let Some(o) = out {
                    let _ = std::fs::create_dir_all(o);
                    let _ = std::fs::write(o.join(format!("epoch-{epoch}.json")), &payload);
                }
                bytes_total += payload.len() as u64;
                ok_n += 1;
                epochs.push(json!({"epoch": epoch, "blocks": [h.from, h.to], "manifest": m.id_hex(), "ok": true, "bytes": payload.len(),
                    "blake3": hex::encode(blake3::hash(&payload).as_bytes()), "payload_digest_verified": true, "chain_links": link,
                    "fetched": fetched_from, "rejected": rejected, "other_manifests_refused": bad_candidates, "ms": ms}));
            }
            Err(e) => {
                fail_n += 1;
                chain_ok = false;
                epochs.push(json!({"epoch": epoch, "manifest": m.id_hex(), "ok": false, "error": e.to_string(), "rejected": rejected, "ms": ms}));
            }
        }
        break;
        }
    }
    let total_ms = t_all.elapsed().as_secs_f64() * 1000.0;
    let rep = json!({"peers": peer_report, "manifest_conflicts": conflicts, "epochs_total": manifests.len(), "epochs_ok": ok_n, "epochs_failed": fail_n,
        "shards_rejected": rejected_total, "shards_verified": verified, "shard_verify_avg_us": if verified > 0 { verify_us as f64 / verified as f64 } else { 0.0 },
        "bytes_restored": bytes_total, "chain_links_ok": chain_ok && ok_n > 0, "total_ms": total_ms, "epochs": epochs});
    if let Some(ls) = local {
        ls.stats.restores.fetch_add(1, Ordering::Relaxed);
        *ls.stats.last_restore.lock().unwrap() = json!({"epochs_ok": ok_n, "epochs_failed": fail_n, "shards_rejected": rejected_total, "total_ms": total_ms});
    }
    rep
}

/// Do these bytes decode to blocks that continue the chain restored so far?
fn links(payload: &[u8], from: u64, prev: &Option<(u64, String)>) -> bool {
    let Ok(blocks) = serde_json::from_slice::<Vec<PowBlock>>(payload) else { return false };
    let mut tip = prev.clone();
    for (j, b) in blocks.iter().enumerate() {
        if b.header.height != from + j as u64 {
            return false;
        }
        if tip.as_ref().is_some_and(|(h, hash)| b.header.height == h + 1 && &veylon_crypto::hash::to_hex(&b.header.parent) != hash) {
            return false;
        }
        tip = Some((b.header.height, veylon_crypto::hash::to_hex(&b.hash())));
    }
    !blocks.is_empty()
}

/// Full consensus check of restored epochs: replay every block (proof of work included) from
/// genesis. This needs no trust in any peer, only the genesis file.
/// With `blocks_out`, every block that passed is also written there in the node's own block-log format.
pub fn replay(genesis: veylon_types::Genesis, dir: &Path, now_ms: u64, blocks_out: Option<&Path>) -> Result<Value, String> {
    let mut log = String::new();
    let t = Instant::now();
    let mut chain = veylon_chain::PowChain::new(genesis)?;
    let mut epoch = 0u64;
    while let Ok(bytes) = std::fs::read(dir.join(format!("epoch-{epoch}.json"))) {
        let blocks: Vec<PowBlock> = serde_json::from_slice(&bytes).map_err(|e| format!("epoch {epoch}: {e}"))?;
        for b in blocks {
            let h = b.header.height;
            if blocks_out.is_some() {
                log.push_str(&serde_json::to_string(&b).map_err(|e| e.to_string())?);
                log.push('\n');
            }
            chain.add_block(b, now_ms, true).map_err(|e| format!("block {h} refused: {e}"))?;
            if chain.height() != h {
                return Err(format!("block {h} does not extend the chain"));
            }
        }
        epoch += 1;
    }
    if epoch == 0 {
        return Err("no epoch files to replay".into());
    }
    // written only after every block passed; never over an existing chain
    if let Some(p) = blocks_out {
        if std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false) {
            return Err(format!("{} already holds blocks; use a new node folder", p.display()));
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(p, log).map_err(|e| e.to_string())?;
    }
    Ok(json!({"epochs": epoch, "height": chain.height(), "tip": veylon_crypto::hash::to_hex(&chain.tip()), "proof_of_work_checked": true, "seconds": t.elapsed().as_secs_f64()}))
}

/// Raw epoch archive bytes straight from the local full chain (for byte-for-byte comparison).
pub fn local_epoch_bytes(node: &Shared, epoch: u64) -> Option<Vec<u8>> {
    let st = store()?;
    let e = st.cfg.epoch_blocks.max(1);
    let n = node.lock().unwrap();
    let blocks: Vec<&PowBlock> = (epoch * e + 1..=(epoch + 1) * e).filter_map(|h| n.chain.block_at(h)).collect();
    (blocks.len() as u64 == e).then(|| epoch_payload(&blocks))
}

/// Fragments of one arbitrary file: manifest.json plus shard-<i>.bin.
pub fn split_file(file: &Path, out: &Path, n: usize, k: usize) -> Result<Value, String> {
    let payload = std::fs::read(file).map_err(|e| e.to_string())?;
    let name = file.file_name().and_then(|x| x.to_str()).unwrap_or("file");
    let (m, shards) = veylon_storage::encode(&format!("file/{name}"), &payload, n, k).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    std::fs::write(out.join("manifest.json"), serde_json::to_vec_pretty(&m).unwrap()).map_err(|e| e.to_string())?;
    for (i, s) in shards.iter().enumerate() {
        std::fs::write(out.join(format!("shard-{i}.bin")), s).map_err(|e| e.to_string())?;
    }
    Ok(json!({"manifest_root": m.id_hex(), "bytes": payload.len(), "fragments": k, "needed": n, "fragment_bytes": m.shard_size}))
}

/// What the publisher signs: the manifest root, which already binds length, N, K and every fragment.
fn publisher_msg(root: &[u8; 32]) -> Vec<u8> {
    [b"veylon holo publisher v1".as_slice(), root].concat()
}

/// Sign the manifest in `out` with a node's permanent ML-DSA-65 identity.
pub fn sign_manifest(out: &Path, data_dir: &Path) -> Result<String, String> {
    let m: Manifest = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).map_err(|e| e.to_string())?).map_err(|e| format!("manifest: {e}"))?;
    let address = crate::pow_cli::permanent_address(data_dir)?;
    let key = veylon_crypto::mldsa::SigningKey::from_seed(&crate::config::read_seed(&data_dir.join("node_identity.key"))?);
    let sig = json!({"publisher": address, "node_pk": hex::encode(key.public_key()), "sig": hex::encode(key.sign(&publisher_msg(&m.manifest_root)))});
    std::fs::write(out.join("manifest.sig.json"), serde_json::to_vec_pretty(&sig).unwrap()).map_err(|e| e.to_string())?;
    Ok(address)
}

/// The signature in `dir` is by the key behind the permanent address the reader trusts.
fn check_signer(dir: &Path, m: &Manifest, signer: &str) -> Result<(), String> {
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.sig.json")).map_err(|_| "this manifest is not signed".to_string())?).map_err(|e| format!("signature: {e}"))?;
    let field = |k: &str| v[k].as_str().and_then(|x| hex::decode(x).ok()).ok_or_else(|| "signature: bad file".to_string());
    let (pk, sig) = (field("node_pk")?, field("sig")?);
    let id = crate::seeds::node_address_id(&pk);
    if signer.trim_end_matches('/').rsplit('/').next() != Some(id.as_str()) {
        return Err("signed by a different node than the one you trust".into());
    }
    if !veylon_crypto::mldsa::verify(&pk, &publisher_msg(&m.manifest_root), &sig) {
        return Err("bad publisher signature".into());
    }
    Ok(())
}

pub fn join_file(dir: &Path, out: &Path, root: Option<&str>, signer: Option<&str>) -> Result<Value, String> {
    let m: Manifest = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).map_err(|e| e.to_string())?).map_err(|e| format!("manifest: {e}"))?;
    m.verify().map_err(|e| e.to_string())?;
    if root.is_some_and(|r| !r.eq_ignore_ascii_case(&m.id_hex())) {
        return Err(format!("this manifest ({}) is not the one you trust", m.id_hex()));
    }
    if let Some(s) = signer {
        check_signer(dir, &m, s)?;
    }
    let (mut good, mut bad) = (0u32, 0u32);
    let slots: Vec<Option<Vec<u8>>> = (0..m.total_shards as usize)
        .map(|i| {
            let d = std::fs::read(dir.join(format!("shard-{i}.bin"))).ok()?;
            if m.verify_shard(i, &d, &m.proof(i)).is_ok() {
                good += 1;
                Some(d)
            } else {
                bad += 1;
                None
            }
        })
        .collect();
    let (payload, _) = veylon_storage::reconstruct(&m, slots).map_err(|e| format!("{e} ({good} good, {bad} rejected)"))?;
    std::fs::write(out, &payload).map_err(|e| e.to_string())?;
    Ok(json!({"manifest_root": m.id_hex(), "bytes": payload.len(), "good_fragments": good, "rejected_fragments": bad}))
}

/// throughput benchmark for the report
pub fn bench(mb: usize, n: usize, k: usize, rounds: usize) -> Result<Value, String> {
    let len = mb * 1024 * 1024;
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let p: Vec<u8> = (0..len).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect();
    let (mut enc, mut dec, mut ver) = (vec![], vec![], vec![]);
    let mut last = None;
    for _ in 0..rounds {
        let t = Instant::now();
        let (m, shards) = veylon_storage::encode("bench", &p, n, k).map_err(|e| e.to_string())?;
        enc.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        for (i, s) in shards.iter().enumerate() {
            m.verify_shard(i, s, &m.proof(i)).map_err(|e| e.to_string())?;
        }
        ver.push(t.elapsed().as_secs_f64() / k as f64);
        // worst case: lose K-N DATA shards so decoding must really solve the RS system
        let slots: Vec<Option<Vec<u8>>> = shards.into_iter().enumerate().map(|(i, s)| if i < k - n { None } else { Some(s) }).collect();
        let t = Instant::now();
        let (out, _) = veylon_storage::reconstruct(&m, slots).map_err(|e| e.to_string())?;
        dec.push(t.elapsed().as_secs_f64());
        if out != p {
            return Err("bench mismatch".into());
        }
        last = Some(m.shard_size);
    }
    let med = |v: &mut Vec<f64>| { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] };
    let (e, d, vv) = (med(&mut enc), med(&mut dec), med(&mut ver));
    Ok(json!({"payload_mb": mb, "scheme": format!("{n}-of-{k}"), "rounds": rounds, "encode_s_median": e, "encode_mb_s": mb as f64 / e,
        "decode_lost_data_shards": k - n, "decode_s_median": d, "decode_mb_s": mb as f64 / d, "shard_size_bytes": last,
        "shard_verify_ms_median": vv * 1000.0, "per_node_storage_ratio_r1": 1.0 / k as f64, "network_overhead_ratio": k as f64 / n as f64,
        "note": "decode includes re-verifying every present shard (BLAKE3 leaf + Merkle) and the payload digest"}))
}

// ---------------------------------------------------------------------------------------------
// Self-selected holders: no member list, no registry, no main node.
//
// Every node picks its own shard indexes of each epoch (`own_shards`, from its name) and keeps
// only those. To keep the whole history alive without any coordinator, each node also runs a
// small maintenance round (all local policy, nothing here is a consensus rule):
//   1. LOOK   - ask one peer per round which (epoch, shard index) pairs it holds (`/p2p/holders`);
//   2. AUDIT  - fetch one claimed shard and check it against the manifest. Wrong bytes mean the
//               peer is not trusted for an hour; a missing shard only removes that claim;
//   3. REPAIR - when an (epoch, index) has fewer than `target_holders` holders, the nodes with the
//               lowest hash(root, index, name) that do not hold it rebuild it from any 4 verified
//               shards and keep it. Every node computes the same answer, so no one coordinates;
//   4. TRIM   - a node that keeps more shards than it wants drops an extra shard only after it
//               fetched that shard from `target_holders` other nodes and verified every byte.
// ---------------------------------------------------------------------------------------------
type PeersFn = Box<dyn Fn() -> Vec<String> + Send + Sync>;
static PEERS: OnceLock<PeersFn> = OnceLock::new();

/// Called once by the node after the network is up: where to find the peers to look at.
pub fn set_peers(f: impl Fn() -> Vec<String> + Send + Sync + 'static) {
    let _ = PEERS.set(Box::new(f));
}

const HOLDERS_PAGE: usize = 5000;
const HOLDERS_PAGES_MAX: usize = 12;
const FULL_REFRESH: Duration = Duration::from_secs(1800);
const DISTRUST_FOR: Duration = Duration::from_secs(3600);
const MAX_PEERS: usize = 32;

#[derive(Default, Clone)]
struct PeerView {
    member: String,
    full_at: Option<Instant>,
    next_from: u64,
    /// epoch -> (manifest id hex, shard indexes the peer says it holds)
    epochs: BTreeMap<u64, (String, Vec<usize>)>,
}

#[derive(Default)]
pub(crate) struct Auto {
    views: BTreeMap<String, PeerView>,
    distrust: BTreeMap<String, Instant>,
    rr: usize,
    tick: u64,
    repair_cursor: u64,
    trim_cursor: u64,
}

#[derive(Deserialize)]
struct HoldersPage {
    member: String,
    items: Vec<(u64, String, Vec<usize>)>,
    #[serde(default)]
    next: Option<u64>,
}

enum Fetch {
    Ok(Vec<u8>),
    /// the peer sent bytes that do not match the manifest: it lied or is damaged
    Bad(String),
    /// the peer answered "not held": its claim was stale
    Missing,
    Unreachable,
}

fn rank(root: &[u8; 32], i: usize, member: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("veylon holo repair rank v1");
    h.update(root);
    h.update(&(i as u64).to_le_bytes());
    h.update(member.as_bytes());
    *h.finalize().as_bytes()
}

/// The `need` nodes (out of `candidates`, which do not hold the shard) that must rebuild it.
/// Same answer on every node, whatever the order of the list.
pub(crate) fn responsible(root: &[u8; 32], i: usize, candidates: &[String], need: usize) -> Vec<String> {
    let mut v: Vec<(&String, [u8; 32])> = candidates.iter().map(|c| (c, rank(root, i, c))).collect();
    v.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(b.0)));
    v.dedup_by(|a, b| a.0 == b.0);
    v.into_iter().take(need).map(|x| x.0.clone()).collect()
}

/// Rebuild one shard from any `data_shards` verified shards (all others may be missing).
pub(crate) fn rebuild_shard(m: &Manifest, slots: Vec<Option<Vec<u8>>>, index: usize) -> Result<Vec<u8>, String> {
    let (payload, _) = veylon_storage::reconstruct(m, slots).map_err(|e| e.to_string())?;
    let (m2, mut shards) = veylon_storage::encode(&m.label, &payload, m.data_shards as usize, m.total_shards as usize).map_err(|e| e.to_string())?;
    if m2.manifest_root != m.manifest_root || index >= shards.len() {
        return Err("rebuilt manifest differs from the original".into());
    }
    Ok(shards.swap_remove(index))
}

impl HoloStore {
    /// Compact list for peers: (epoch, manifest id, shard indexes held), one bounded page.
    pub fn holders_page(&self, from: u64) -> Value {
        let held = self.held.lock().unwrap();
        let mut rest = held.range(from..);
        let items: Vec<Value> = rest.by_ref().take(HOLDERS_PAGE).map(|(e, h)| json!([e, h.manifest.id_hex(), h.held])).collect();
        let next = rest.next().map(|(e, _)| *e);
        json!({"member": self.me, "items": items, "next": next})
    }

    fn fetch_shard(&self, peer: &str, m: &Manifest, i: usize) -> Fetch {
        match veylon_net::request(peer, "GET", &format!("/p2p/shard/{}/{i}", m.id_hex()), None, Duration::from_secs(6)) {
            Err(_) => Fetch::Unreachable,
            Ok((404, _)) => Fetch::Missing,
            Ok((200, body)) => match serde_json::from_slice::<ShardEnvelope>(&body) {
                Err(e) => Fetch::Bad(format!("bad envelope: {e}")),
                Ok(env) => match m.open_envelope(&env) {
                    Ok((idx, d)) if idx == i => Fetch::Ok(d),
                    Ok(_) => Fetch::Bad("index mismatch".into()),
                    Err(e) => Fetch::Bad(e.to_string()),
                },
            },
            Ok(_) => Fetch::Unreachable,
        }
    }

    fn distrust(&self, peer: &str, why: &str) {
        log(&self.me, &format!("holo: peer not trusted for an hour: {why}"));
        self.auto.lock().unwrap().distrust.insert(peer.to_string(), Instant::now() + DISTRUST_FOR);
    }

    fn drop_claim(&self, peer: &str, epoch: u64, i: usize) {
        if let Some(v) = self.auto.lock().unwrap().views.get_mut(peer) {
            if let Some((_, idx)) = v.epochs.get_mut(&epoch) {
                idx.retain(|&x| x != i);
            }
        }
    }

    /// Members (names) that hold shard `i` of this epoch, me included. Untrusted peers do not count.
    fn holders_of(&self, a: &Auto, e: u64, root_hex: &str, i: usize, me_has: bool) -> BTreeSet<String> {
        let mut s = BTreeSet::new();
        if me_has {
            s.insert(self.me.clone());
        }
        let now = Instant::now();
        for (p, v) in &a.views {
            if a.distrust.get(p).is_some_and(|u| *u > now) {
                continue;
            }
            if let Some((r, idx)) = v.epochs.get(&e) {
                if r == root_hex && idx.contains(&i) {
                    s.insert(v.member.clone());
                }
            }
        }
        s
    }

    /// Trusted peers that advertise this manifest: (address, member, shard indexes).
    fn sources(&self, e: u64, root_hex: &str) -> Vec<(String, String, Vec<usize>)> {
        let a = self.auto.lock().unwrap();
        let now = Instant::now();
        a.views
            .iter()
            .filter(|(p, _)| !a.distrust.get(*p).is_some_and(|u| *u > now))
            .filter_map(|(p, v)| v.epochs.get(&e).filter(|(r, _)| r == root_hex).map(|(_, idx)| (p.clone(), v.member.clone(), idx.clone())))
            .collect()
    }

    pub fn maintain_step(&self) {
        let Some(f) = PEERS.get() else { return };
        let mut peers = f();
        peers.sort();
        peers.dedup();
        peers.truncate(MAX_PEERS);
        self.refresh_one(&peers);
        self.audit_one();
        self.repair_one();
        self.trim_one();
    }

    /// LOOK: one peer per round. A full list every 30 minutes, only the newest epochs in between.
    fn refresh_one(&self, peers: &[String]) {
        if peers.is_empty() {
            return;
        }
        let k = self.cfg.total_shards as usize;
        let (peer, from, full) = {
            let mut a = self.auto.lock().unwrap();
            a.views.retain(|p, _| peers.contains(p));
            a.rr = a.rr.wrapping_add(1);
            let peer = peers[a.rr % peers.len()].clone();
            let v = a.views.get(&peer);
            let full = v.is_none_or(|v| v.full_at.is_none_or(|t| t.elapsed() > FULL_REFRESH));
            let from = if full { 0 } else { v.map(|v| v.next_from).unwrap_or(0) };
            (peer, from, full)
        };
        let (mut items, mut member, mut cur, mut ok) = (vec![], String::new(), from, false);
        for _ in 0..HOLDERS_PAGES_MAX {
            let Ok((200, body)) = veylon_net::request(&peer, "GET", &format!("/p2p/holders?from={cur}"), None, Duration::from_secs(6)) else { break };
            let Ok(page) = serde_json::from_slice::<HoldersPage>(&body) else { break };
            // a peer is not trusted: an honest page never holds more than this
            if page.items.len() > HOLDERS_PAGE {
                break;
            }
            ok = true;
            member = page.member;
            items.extend(page.items);
            match page.next {
                Some(n) if n > cur => cur = n,
                _ => break,
            }
        }
        let mut a = self.auto.lock().unwrap();
        let v = a.views.entry(peer).or_default();
        if !ok {
            // no holographic storage there, or no answer: look again later
            if v.epochs.is_empty() {
                v.full_at = Some(Instant::now());
            }
            return;
        }
        if member.is_empty() || member.len() > 64 || member == self.me {
            v.epochs.clear();
            v.full_at = Some(Instant::now());
            return;
        }
        if full {
            v.epochs.clear();
            v.next_from = 0;
            v.full_at = Some(Instant::now());
        }
        v.member = member;
        for (e, root, idxs) in items {
            if root.len() != 64 || !root.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let mut idxs: Vec<usize> = idxs.into_iter().filter(|&i| i < k).collect();
            idxs.sort_unstable();
            idxs.dedup();
            v.epochs.insert(e, (root.to_ascii_lowercase(), idxs));
            v.next_from = v.next_from.max(e);
        }
    }

    /// AUDIT: fetch one claimed shard and check every byte against my own copy of the manifest.
    fn audit_one(&self) {
        let pick = {
            let mut a = self.auto.lock().unwrap();
            a.tick += 1;
            let tick = a.tick as usize;
            let held = self.held.lock().unwrap();
            let now = Instant::now();
            let peers: Vec<&String> = a.views.iter().filter(|(p, v)| !v.epochs.is_empty() && !a.distrust.get(*p).is_some_and(|u| *u > now)).map(|(p, _)| p).collect();
            if peers.is_empty() {
                return;
            }
            let peer = peers[tick % peers.len()].clone();
            let v = &a.views[&peer];
            let cands: Vec<(u64, usize)> = v
                .epochs
                .iter()
                .filter(|(e, (r, idx))| !idx.is_empty() && held.get(e).is_some_and(|h| h.manifest.id_hex() == *r))
                .map(|(e, (_, idx))| (*e, idx[tick % idx.len()]))
                .collect();
            if cands.is_empty() {
                return;
            }
            let (e, i) = cands[tick.wrapping_mul(7919) % cands.len()];
            (peer, e, i, held[&e].manifest.clone())
        };
        let (peer, e, i, m) = pick;
        match self.fetch_shard(&peer, &m, i) {
            Fetch::Ok(_) => {
                self.stats.audited.fetch_add(1, Ordering::Relaxed);
            }
            Fetch::Bad(why) => {
                self.stats.audited.fetch_add(1, Ordering::Relaxed);
                self.stats.audit_failed.fetch_add(1, Ordering::Relaxed);
                self.distrust(&peer, &format!("epoch {e} shard {i}: {why}"));
            }
            Fetch::Missing => self.drop_claim(&peer, e, i),
            Fetch::Unreachable => {}
        }
    }

    /// First (epoch, index) that has too few holders and that THIS node is responsible for. Also
    /// refreshes the coverage gauges for the whole archive.
    fn plan_repair(&self) -> Option<(u64, usize, Manifest)> {
        let k = self.cfg.total_shards as usize;
        let target = self.cfg.target_holders as usize;
        let mut a = self.auto.lock().unwrap();
        let held = self.held.lock().unwrap();
        let (mut min_h, mut under, mut pick) = (usize::MAX, 0u64, None);
        let epochs: Vec<u64> = held.keys().copied().collect();
        let start = epochs.partition_point(|&e| e < a.repair_cursor);
        let now = Instant::now();
        for &e in epochs[start..].iter().chain(epochs[..start].iter()) {
            let h = &held[&e];
            let root_hex = h.manifest.id_hex();
            for i in 0..k {
                let me_has = h.held.contains(&i);
                let holders = self.holders_of(&a, e, &root_hex, i, me_has);
                min_h = min_h.min(holders.len());
                if holders.len() >= target {
                    continue;
                }
                under += 1;
                if pick.is_some() || me_has {
                    continue;
                }
                // capable nodes: they list this very manifest and do not hold the shard
                let mut cand = vec![self.me.clone()];
                for (p, v) in &a.views {
                    if a.distrust.get(p).is_some_and(|u| *u > now) {
                        continue;
                    }
                    if let Some((r, idx)) = v.epochs.get(&e) {
                        if *r == root_hex && !idx.contains(&i) && !holders.contains(&v.member) {
                            cand.push(v.member.clone());
                        }
                    }
                }
                if responsible(&h.manifest.manifest_root, i, &cand, target - holders.len()).contains(&self.me) {
                    pick = Some((e, i, h.manifest.clone()));
                }
            }
        }
        if let Some((e, _, _)) = &pick {
            a.repair_cursor = *e;
        }
        let seen = a.views.iter().filter(|(p, v)| !v.epochs.is_empty() && !a.distrust.get(*p).is_some_and(|u| *u > now)).count();
        self.stats.peers_seen.store(seen as u64, Ordering::Relaxed);
        self.stats.under_replicated.store(under, Ordering::Relaxed);
        self.stats.min_holders_p1.store(if min_h == usize::MAX { 0 } else { min_h as u64 + 1 }, Ordering::Relaxed);
        pick
    }

    /// REPAIR: rebuild one thin shard from any 4 verified shards, keep it.
    fn repair_one(&self) {
        let Some((e, i, m)) = self.plan_repair() else { return };
        let (n, k) = (m.data_shards as usize, m.total_shards as usize);
        let root_hex = m.id_hex();
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; k];
        let mut have = 0usize;
        for (j, slot) in slots.iter_mut().enumerate() {
            if let Some((_, d)) = self.read_shard(&root_hex, j) {
                if m.verify_shard(j, &d, &m.proof(j)).is_ok() {
                    *slot = Some(d);
                    have += 1;
                }
            }
        }
        'peers: for (peer, _, idxs) in self.sources(e, &root_hex) {
            for j in idxs {
                if have >= n {
                    break 'peers;
                }
                if j >= k || slots[j].is_some() {
                    continue;
                }
                match self.fetch_shard(&peer, &m, j) {
                    Fetch::Ok(d) => {
                        slots[j] = Some(d);
                        have += 1;
                    }
                    Fetch::Bad(why) => {
                        self.stats.audit_failed.fetch_add(1, Ordering::Relaxed);
                        self.distrust(&peer, &format!("epoch {e} shard {j}: {why}"));
                        continue 'peers;
                    }
                    Fetch::Missing => self.drop_claim(&peer, e, j),
                    Fetch::Unreachable => continue 'peers,
                }
            }
        }
        let fail = |why: String| {
            self.stats.repair_failed.fetch_add(1, Ordering::Relaxed);
            log(&self.me, &format!("holo: repair of epoch {e} shard {i} not done: {why}"));
        };
        if have < n {
            return fail(format!("only {have} of {n} verified shards reachable"));
        }
        match rebuild_shard(&m, slots, i).and_then(|d| self.keep_shard(e, i, &d)) {
            Ok(()) => {
                self.stats.repaired.fetch_add(1, Ordering::Relaxed);
                log(&self.me, &format!("holo: epoch {e} shard {i} was thin; rebuilt from {have} shards and kept"));
            }
            Err(why) => fail(why),
        }
    }

    /// Persist a rebuilt shard and remember that it is a repair copy (trim must not drop it).
    fn keep_shard(&self, e: u64, i: usize, data: &[u8]) -> Result<(), String> {
        let m = {
            let held = self.held.lock().unwrap();
            let h = held.get(&e).ok_or("epoch gone")?;
            if h.held.contains(&i) {
                return Ok(());
            }
            h.manifest.clone()
        };
        m.verify_shard(i, data, &m.proof(i)).map_err(|e| e.to_string())?;
        let cap = self.cfg.max_disk_mb.saturating_mul(1024 * 1024);
        if self.stored_bytes().saturating_add(m.shard_size) > cap {
            return Err("disk cap reached".into());
        }
        let d = self.mdir(&m);
        std::fs::write(d.join(format!("shard-{i}.bin")), data).map_err(|e| e.to_string())?;
        let mut held = self.held.lock().unwrap();
        let h = held.get_mut(&e).ok_or("epoch gone")?;
        if h.manifest.manifest_root != m.manifest_root {
            let _ = std::fs::remove_file(d.join(format!("shard-{i}.bin")));
            return Err("epoch was replaced meanwhile".into());
        }
        h.held.push(i);
        h.held.sort_unstable();
        h.held.dedup();
        h.keep.push(i);
        h.keep.sort_unstable();
        h.keep.dedup();
        std::fs::write(d.join("meta.json"), serde_json::to_vec_pretty(&*h).unwrap()).map_err(|e| e.to_string())
    }

    /// TRIM: drop shards beyond `shards_per_node` only after other nodes proved they hold them.
    fn trim_one(&self) {
        let spn = self.cfg.shards_per_node as usize;
        let k = self.cfg.total_shards as usize;
        if spn == 0 || spn >= k {
            return;
        }
        let target = self.cfg.target_holders as usize;
        let job = {
            let mut a = self.auto.lock().unwrap();
            let held = self.held.lock().unwrap();
            let epochs: Vec<u64> = held.keys().copied().collect();
            let start = epochs.partition_point(|&e| e < a.trim_cursor);
            let mut job = None;
            for &e in epochs[start..].iter().chain(epochs[..start].iter()) {
                let h = &held[&e];
                let mine = own_shards(&h.manifest.manifest_root, &self.me, k, spn);
                let extra: Vec<usize> = h.held.iter().copied().filter(|i| !mine.contains(i) && !h.keep.contains(i)).collect();
                if !extra.is_empty() {
                    job = Some((e, h.manifest.clone(), extra));
                    a.trim_cursor = e + 1;
                    break;
                }
            }
            job
        };
        let Some((e, m, extra)) = job else { return };
        let root_hex = m.id_hex();
        let sources = self.sources(e, &root_hex);
        let mut proven = vec![];
        for i in extra {
            let mut verified = BTreeSet::new();
            for (peer, member, idxs) in &sources {
                if verified.len() >= target {
                    break;
                }
                if !idxs.contains(&i) || verified.contains(member) {
                    continue;
                }
                match self.fetch_shard(peer, &m, i) {
                    Fetch::Ok(_) => {
                        verified.insert(member.clone());
                    }
                    Fetch::Bad(why) => {
                        self.stats.audit_failed.fetch_add(1, Ordering::Relaxed);
                        self.distrust(peer, &format!("epoch {e} shard {i}: {why}"));
                    }
                    Fetch::Missing => self.drop_claim(peer, e, i),
                    Fetch::Unreachable => {}
                }
            }
            self.stats.audited.fetch_add(verified.len() as u64, Ordering::Relaxed);
            if verified.len() >= target {
                proven.push(i);
            }
        }
        if proven.is_empty() {
            return;
        }
        let d = self.mdir(&m);
        let mut held = self.held.lock().unwrap();
        let Some(h) = held.get_mut(&e) else { return };
        if h.manifest.manifest_root != m.manifest_root {
            return;
        }
        for i in &proven {
            let _ = std::fs::remove_file(d.join(format!("shard-{i}.bin")));
        }
        h.held.retain(|i| !proven.contains(i));
        let _ = std::fs::write(d.join("meta.json"), serde_json::to_vec_pretty(&*h).unwrap());
        self.stats.trimmed.fetch_add(proven.len() as u64, Ordering::Relaxed);
    }
}


#[cfg(test)]
mod reconcile_tests {
    use super::*;

    #[test]
    fn restart_matches_record_to_disk() {
        let dir = std::env::temp_dir().join(format!("veylon-holo-reconcile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (m, shards) = veylon_storage::encode("t/epoch/0", &[7u8; 4096], 4, 6).unwrap();
        for i in [0usize, 1, 5] {
            std::fs::write(dir.join(format!("shard-{i}.bin")), &shards[i]).unwrap();
        }
        let mut h = Held { epoch: 0, from: 1, to: 32, manifest: m, held: vec![0, 1, 2], keep: vec![] };
        reconcile(&dir, &mut h);
        assert_eq!(h.held, vec![0, 1]);
        assert!(!dir.join("shard-5.bin").exists());
        assert!(dir.join("shard-0.bin").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn status_reads_no_files_and_the_background_check_finds_damage() {
        let dir = std::env::temp_dir().join(format!("veylon-holo-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let st = HoloStore::load(HoloConfig::default(), "me".into(), &dir, "t".into());
        let a = st.archive_epoch(0, 1, 32, &[7u8; 4096]).unwrap();
        st.archive_epoch(1, 33, 64, &[9u8; 4096]).unwrap();
        let bad = st.mdir(&a.manifest).join("shard-2.bin");
        let mut data = std::fs::read(&bad).unwrap();
        data[0] ^= 1;
        std::fs::write(&bad, &data).unwrap();

        let before = st.status();
        assert_eq!(before["shards_held"], 12);
        assert_eq!(before["shards_checked"], 0);
        assert_eq!(before["shards_corrupt_local"], 0);

        // small steps reach every shard, then go round again
        for _ in 0..4 {
            st.verify_step(5);
        }
        let after = st.status();
        assert_eq!(after["shards_checked"], 12);
        assert_eq!(after["shards_corrupt_local"], 1);

        data[0] ^= 1;
        std::fs::write(&bad, &data).unwrap();
        for _ in 0..6 {
            st.verify_step(5);
        }
        assert_eq!(st.status()["shards_corrupt_local"], 0);

        // the numbers come from memory: they stay when the files are gone
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(st.status()["stored_bytes"], before["stored_bytes"]);
    }
}
