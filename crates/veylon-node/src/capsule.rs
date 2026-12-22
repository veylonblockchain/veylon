//! Developer testnet only: pooled node resources and Veylon Capsule (prototype).
//!
//! `QV_CAPSULE=1` on a test chain turns this node into the **coordinator**: it keeps each capsule's
//! owner-signed record, its manifest and its chunk hashes, never the content. The content lives as
//! 8 Reed-Solomon fragments (any 4 rebuild it) on pooled nodes: `QV_CAPSULE_NODES` worker processes
//! on this machine, plus any browser that offers itself. One coordinator is a single point of
//! control; this prototype measures placement, audits, repair, sandboxed tasks and work accounting,
//! it is not a decentralised network and it changes no consensus rule.
//!
//! Routes:
//!   GET  /api/capsule                 state of the test (nodes, capsules, events)
//!   POST /api/capsule/publish         {record, bundle hex}: the name's owner only
//!   POST /api/capsule/poll            node protocol
//!   POST /api/capsule/control         {action: stop|start|stop-random|start-all|tamper, ...}
//!   POST /api/capsule/task            {name, input}: run the capsule's task.wasm on two nodes
//!   GET  /c/<name>.vey/<path>         the site, assembled from fragments, sandboxed

use crate::genesis_builder::now_ms;
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use veylon_capsule::{self as capsule, Candidate, Job, JobKind, JobResult, Limits, Poll, Work};
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_crypto::mldsa;
use veylon_net::{Request, Response};
use veylon_storage::Manifest;
use veylon_types::is_test_chain;
use veylon_vey::{self as vey, File, SiteRecord};

/// A node silent for this long is treated as gone.
const DOWN_AFTER: Duration = Duration::from_millis(5000);
const TICK: Duration = Duration::from_millis(300);
const AUDIT_EVERY: Duration = Duration::from_secs(12);
/// Fragments not here after this long: ask the other holders too.
const HEDGE_AFTER: Duration = Duration::from_millis(300);
const CAPSULE_LIFE_MS: u64 = 24 * 3600 * 1000;
const MAX_CAPSULES: usize = 30;
const MAX_NODES: usize = 64;
const PUBLISH_EVERY: Duration = Duration::from_secs(20);
const AUTO_RESTART: Duration = Duration::from_secs(300);
/// The L2 data lane this test writes content roots to.
const ROLLUP: u32 = 5_645_001;
const SERVER_LIMITS: Limits = Limits { disk_kb: 4096, cpu_mfuel_min: 2000, net_kb_min: 20_000 };
const TASK_FUEL: u64 = capsule::sandbox::DEFAULT_FUEL;
const MAX_TASK_INPUT: i64 = 200_000;
const POOL_POINTS: u64 = 1000;

struct Node {
    browser: bool,
    token: [u8; 32],
    pk: Option<Vec<u8>>,
    limits: Limits,
    seen: Instant,
    up: bool,
    queue: VecDeque<Job>,
    holds: BTreeMap<(String, usize), u64>,
    work: Work,
    strikes: u32,
    minute: Instant,
    net_used: u64,
    fuel_used_m: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Anchor {
    tx_hash: String,
    tx_bytes: usize,
    height: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Published {
    bundle_bytes: usize,
    record_bytes: usize,
    manifest_bytes: usize,
    fragment_bytes: u64,
    place_ms: u64,
}

#[derive(Clone, Serialize)]
struct RepairStats {
    lost: usize,
    silent_ms: u64,
    rebuild_ms: u64,
    bytes_in: u64,
    bytes_out: u64,
    at_ms: u64,
}

#[derive(Clone, Serialize)]
struct OpenStats {
    ms: u64,
    fragments: Vec<usize>,
    nodes: Vec<String>,
    refused: usize,
    at_ms: u64,
}

struct Capsule {
    record: SiteRecord,
    manifest: Manifest,
    chunks: Vec<Vec<[u8; 32]>>,
    files: Vec<(String, u64)>,
    published_ms: u64,
    anchor: Option<Anchor>,
    stats: Published,
    busy: bool,
    repairs: u64,
    last_repair: Option<RepairStats>,
    last_open: Option<OpenStats>,
    cache: Option<(Instant, Arc<Vec<File>>)>,
    status: String,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    record: SiteRecord,
    manifest: Manifest,
    chunks: Vec<Vec<String>>,
    files: Vec<(String, u64)>,
    published_ms: u64,
    anchor: Option<Anchor>,
    stats: Published,
}

enum Purpose {
    /// somebody waits for the answer
    Waited,
    Audit { root: String, idx: usize, chunk: usize },
    Quiet,
}

struct Pending {
    node: String,
    purpose: Purpose,
    at: Instant,
}

#[derive(Default)]
struct State {
    nodes: BTreeMap<String, Node>,
    capsules: BTreeMap<String, Capsule>,
    pending: HashMap<u64, Pending>,
    inbox: HashMap<u64, (JobResult, Instant)>,
    next_job: u64,
    events: VecDeque<(u64, String)>,
    children: BTreeMap<String, Child>,
    stopped: HashMap<String, Instant>,
    publish_at: HashMap<String, Instant>,
    tasks_run: u64,
    task_busy: bool,
}

struct Hub {
    dir: PathBuf,
    chain_id: String,
    url: String,
    local_nodes: usize,
    st: Mutex<State>,
    cv: Condvar,
}

static HUB: OnceLock<Arc<Hub>> = OnceLock::new();

pub fn enabled(chain_id: &str) -> bool {
    std::env::var("QV_CAPSULE").map(|v| v == "1" || v == "true").unwrap_or(false) && is_test_chain(chain_id)
}

impl State {
    fn event(&mut self, text: impl Into<String>) {
        self.events.push_front((now_ms(), text.into()));
        self.events.truncate(60);
    }

    fn queue(&mut self, node: &str, root: &str, kind: JobKind, purpose: Purpose) -> Option<u64> {
        self.next_job += 1;
        let id = self.next_job;
        let n = self.nodes.get_mut(node)?;
        let bytes = match &kind {
            JobKind::Store { data, .. } => data.len() as u64 / 2,
            JobKind::Send { idx } => n.holds.get(&(root.to_string(), *idx)).copied().unwrap_or(0),
            _ => 0,
        };
        n.net_used += bytes;
        n.queue.push_back(Job { id, root: root.to_string(), kind });
        self.pending.insert(id, Pending { node: node.to_string(), purpose, at: Instant::now() });
        Some(id)
    }

    /// Fragments of one capsule that nodes which are up say they have.
    fn held(&self, root: &str) -> Vec<(usize, String)> {
        let mut v = vec![];
        for (id, n) in self.nodes.iter().filter(|(_, n)| n.up) {
            for (r, i) in n.holds.keys() {
                if r == root {
                    v.push((*i, id.clone()));
                }
            }
        }
        v.sort();
        v
    }

    /// A phone that joined after publishing gets one fragment from a server node,
    /// while phones together stay under the cap.
    fn phone_share(&self, size: u64, held: &[(usize, String)]) -> Option<(usize, String, String)> {
        let phone = |n: &str| self.nodes.get(n).is_some_and(|x| x.browser);
        if held.iter().filter(|h| phone(&h.1)).count() >= capsule::BROWSER_CAP {
            return None;
        }
        let to = self.candidates().into_iter().find(|c| c.browser && c.free >= size && !held.iter().any(|h| h.1 == c.id))?.id;
        let (idx, from) = held.iter().find(|h| !phone(&h.1))?.clone();
        Some((idx, from, to))
    }

    /// Whether a node has been silent longer than a healthy node ever is between two polls.
    fn quiet(&self, node: &str) -> bool {
        self.nodes.get(node).is_none_or(|n| n.seen.elapsed() > Duration::from_millis(2200))
    }

    /// Whether a node may still send `bytes` this minute under its owner's connection limit.
    fn within_net(&self, node: &str, bytes: u64) -> bool {
        self.nodes.get(node).is_some_and(|n| n.limits.allows_net(n.net_used, bytes))
    }

    fn reachable(held: &[(usize, String)]) -> usize {
        held.iter().map(|h| h.0).collect::<HashSet<_>>().len()
    }

    fn candidates(&self) -> Vec<Candidate> {
        self.nodes
            .iter()
            .filter(|(_, n)| n.up && n.strikes < 3 && n.seen.elapsed() < Duration::from_millis(3500) && n.limits.allows_net(n.net_used, 1))
            .map(|(id, n)| Candidate { id: id.clone(), browser: n.browser, free: (n.limits.disk_kb * 1024).saturating_sub(n.holds.values().sum()), weight: n.limits.disk_kb })
            .collect()
    }

    fn name_of_root(&self, root: &str) -> Option<String> {
        self.capsules.iter().find(|(_, c)| c.record.root == root).map(|(n, _)| n.clone())
    }
}

impl Hub {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until every job has an answer or `enough` is satisfied, at most until `deadline`.
    fn wait(&self, ids: &[u64], deadline: Instant, enough: impl Fn(&HashMap<u64, (JobResult, Instant)>) -> bool) -> Vec<(u64, JobResult)> {
        let mut st = self.lock();
        loop {
            if ids.iter().all(|i| st.inbox.contains_key(i)) || enough(&st.inbox) {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            st = self.cv.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        ids.iter().filter_map(|i| st.inbox.remove(i).map(|(r, _)| (*i, r))).collect()
    }

    fn save(&self, st: &State) {
        let all: Vec<Saved> = st
            .capsules
            .values()
            .map(|c| Saved {
                record: c.record.clone(),
                manifest: c.manifest.clone(),
                chunks: c.chunks.iter().map(|f| f.iter().map(hex::encode).collect()).collect(),
                files: c.files.clone(),
                published_ms: c.published_ms,
                anchor: c.anchor.clone(),
                stats: c.stats.clone(),
            })
            .collect();
        if let Ok(b) = serde_json::to_vec(&all) {
            let tmp = self.dir.join("index.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(tmp, self.dir.join("index.json"));
            }
        }
    }

    fn load(&self) {
        let Ok(b) = std::fs::read(self.dir.join("index.json")) else { return };
        let Ok(all) = serde_json::from_slice::<Vec<Saved>>(&b) else { return };
        let mut st = self.lock();
        for s in all {
            let chunks = s.chunks.iter().map(|f| f.iter().filter_map(|h| from_hex32(h).ok()).collect()).collect();
            st.capsules.insert(
                s.record.name.clone(),
                Capsule { record: s.record, manifest: s.manifest, chunks, files: s.files, published_ms: s.published_ms, anchor: s.anchor, stats: s.stats, busy: false, repairs: 0, last_repair: None, last_open: None, cache: None, status: "waiting for nodes".into() },
            );
        }
    }

    fn spawn_node(&self, name: &str) -> Result<Child, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let l = SERVER_LIMITS;
        Command::new(exe)
            .args(["capsule-worker", "--url", &self.url, "--name", name, "--dir"])
            .arg(self.dir.join("nodes").join(name))
            .args(["--disk-kb", &l.disk_kb.to_string(), "--cpu-mfuel", &l.cpu_mfuel_min.to_string(), "--net-kb", &l.net_kb_min.to_string()])
            .env_remove("QV_CAPSULE")
            // the node owner's limits for large files (QV_BLOB_MB, QV_BLOB_NET_MB_MIN, QV_BLOB_INFLIGHT) pass through as they are
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())
    }

    fn stop(&self, st: &mut State, name: &str) -> bool {
        let Some(mut c) = st.children.remove(name) else { return false };
        let _ = c.kill();
        let _ = c.wait();
        st.stopped.insert(name.to_string(), Instant::now());
        st.event(format!("{name}: process killed (test button)"));
        true
    }

    fn start_node(&self, st: &mut State, name: &str) -> bool {
        if st.children.contains_key(name) || st.stopped.remove(name).is_none() {
            return false;
        }
        match self.spawn_node(name) {
            Ok(c) => {
                st.children.insert(name.to_string(), c);
                st.event(format!("{name}: started again"));
                true
            }
            Err(e) => {
                st.event(format!("{name}: could not start ({e})"));
                false
            }
        }
    }

    // -------------------------------------------------------------- gathering fragments

    /// Ask holders for fragments until 4 verified ones arrived. Bad ones are dropped at the source.
    fn gather(&self, root: &str) -> Result<(Vec<(usize, Vec<u8>)>, Vec<String>, usize, u64), String> {
        let (manifest, mut rest) = {
            let st = self.lock();
            let name = st.name_of_root(root).ok_or("unknown capsule")?;
            let manifest = st.capsules[&name].manifest.clone();
            // one holder per fragment, spread over the nodes
            let mut load: HashMap<String, usize> = HashMap::new();
            let mut pick: Vec<(usize, String)> = vec![];
            let held = st.held(root);
            for idx in 0..vey::TOTAL_SHARDS {
                if let Some((_, n)) = held.iter().filter(|h| h.0 == idx && st.within_net(&h.1, manifest.shard_size)).min_by_key(|h| (st.quiet(&h.1), load.get(&h.1).copied().unwrap_or(0))) {
                    *load.entry(n.clone()).or_default() += 1;
                    pick.push((idx, n.clone()));
                }
            }
            // nodes heard from lately first: one that was just switched off still counts as up
            pick.sort_by_key(|p| st.quiet(&p.1));
            (manifest, pick)
        };
        if rest.len() < vey::DATA_SHARDS {
            return Err(format!("only {} of the {} fragments needed are on nodes that are up and within their connection limit", rest.len(), vey::DATA_SHARDS));
        }
        let (mut good, mut from, mut refused, mut bytes) = (vec![], vec![], 0usize, 0u64);
        // hedged requests: ask one spare, and if 4 good ones are not here shortly, ask everyone else
        // while still listening to the first ones
        let mut waiting: HashMap<u64, (usize, String)> = HashMap::new();
        for (round, patience) in [(vey::DATA_SHARDS + 1, HEDGE_AFTER), (vey::TOTAL_SHARDS, Duration::from_millis(3000))] {
            let batch: Vec<(usize, String)> = rest.drain(..round.min(rest.len())).collect();
            {
                let mut st = self.lock();
                for (idx, node) in batch {
                    if let Some(id) = st.queue(&node, root, JobKind::Send { idx }, Purpose::Waited) {
                        waiting.insert(id, (idx, node));
                    }
                }
            }
            if waiting.is_empty() {
                break;
            }
            self.cv.notify_all();
            let ids: Vec<u64> = waiting.keys().copied().collect();
            let need = vey::DATA_SHARDS - good.len();
            let got = self.wait(&ids, Instant::now() + patience, |inbox| ids.iter().filter(|i| inbox.get(i).is_some_and(|r| r.0.ok)).count() >= need);
            for (id, r) in got {
                let Some((idx, node)) = waiting.remove(&id) else { continue };
                let Some(data) = r.data.filter(|_| r.ok).and_then(|d| hex::decode(d).ok()) else { continue };
                bytes += data.len() as u64;
                if manifest.verify_shard(idx, &data, &manifest.proof(idx)).is_ok() {
                    good.push((idx, data));
                    from.push(node);
                } else {
                    refused += 1;
                    self.reject(root, idx, &node);
                }
            }
            if good.len() >= vey::DATA_SHARDS {
                return Ok((good, from, refused, bytes));
            }
        }
        Err(format!("only {} good fragments answered ({refused} refused)", good.len()))
    }

    /// A fragment failed its hash: strike the node and have the copy dropped, so repair rebuilds it.
    fn reject(&self, root: &str, idx: usize, node: &str) {
        let mut st = self.lock();
        if let Some(n) = st.nodes.get_mut(node) {
            n.strikes += 1;
            n.holds.remove(&(root.to_string(), idx));
        }
        st.queue(node, root, JobKind::Drop { idx }, Purpose::Quiet);
        st.event(format!("{node}: fragment {} is damaged, refused and dropped", idx + 1));
        if let Some(name) = st.name_of_root(root) {
            if let Some(c) = st.capsules.get_mut(&name) {
                c.cache = None;
            }
        }
    }

    /// Read every reachable copy and check it against the published hashes.
    /// Returns how many answered and which nodes served a damaged one.
    fn scrub(&self, root: &str) -> Result<(usize, Vec<String>), String> {
        let mut waiting: HashMap<u64, (usize, String)> = HashMap::new();
        let manifest = {
            let mut st = self.lock();
            let name = st.name_of_root(root).ok_or("unknown capsule")?;
            for (idx, node) in st.held(root) {
                if st.quiet(&node) {
                    continue;
                }
                if let Some(id) = st.queue(&node, root, JobKind::Send { idx }, Purpose::Waited) {
                    waiting.insert(id, (idx, node));
                }
            }
            st.capsules[&name].manifest.clone()
        };
        self.cv.notify_all();
        let ids: Vec<u64> = waiting.keys().copied().collect();
        let (mut checked, mut bad) = (0, vec![]);
        for (id, r) in self.wait(&ids, Instant::now() + Duration::from_millis(3000), |_| false) {
            let Some((idx, node)) = waiting.remove(&id) else { continue };
            let Some(data) = r.data.filter(|_| r.ok).and_then(|d| hex::decode(d).ok()) else { continue };
            checked += 1;
            if manifest.verify_shard(idx, &data, &manifest.proof(idx)).is_err() {
                self.reject(root, idx, &node);
                bad.push(node);
            }
        }
        Ok((checked, bad))
    }

    fn files(&self, name: &str) -> Result<Arc<Vec<File>>, String> {
        let (record, manifest) = {
            let st = self.lock();
            let c = st.capsules.get(name).ok_or("no capsule under this name")?;
            if let Some((t, f)) = &c.cache {
                if t.elapsed() < Duration::from_secs(4) {
                    return Ok(f.clone());
                }
            }
            (c.record.clone(), c.manifest.clone())
        };
        let t0 = Instant::now();
        let (shards, nodes, refused, _) = self.gather(&record.root)?;
        let used: Vec<usize> = shards.iter().map(|s| s.0).collect();
        let kib: Vec<(String, u64)> = nodes.iter().zip(&shards).map(|(n, s)| (n.clone(), (s.1.len() as u64).div_ceil(1024))).collect();
        let (files, _) = vey::open_site(&record, &manifest, shards)?;
        let files = Arc::new(files);
        let mut st = self.lock();
        for (n, k) in kib {
            if let Some(n) = st.nodes.get_mut(&n) {
                n.work.serve_kib += k;
            }
        }
        if let Some(c) = st.capsules.get_mut(name) {
            c.cache = Some((Instant::now(), files.clone()));
            c.last_open = Some(OpenStats { ms: t0.elapsed().as_millis() as u64, fragments: used, nodes, refused, at_ms: now_ms() });
        }
        Ok(files)
    }

    // -------------------------------------------------------------- repair

    fn repair(&self, name: &str, silent_ms: u64) {
        let t0 = Instant::now();
        let root = match self.lock().capsules.get(name) {
            Some(c) => c.record.root.clone(),
            None => return,
        };
        let result: Result<(usize, u64, u64), String> = (|| {
            let (shards, _, _, bytes_in) = self.gather(&root)?;
            let manifest = {
                let st = self.lock();
                st.capsules.get(name).ok_or("gone")?.manifest.clone()
            };
            let mut slots: Vec<Option<Vec<u8>>> = vec![None; vey::TOTAL_SHARDS];
            for (i, d) in shards {
                slots[i] = Some(d);
            }
            let (bundle, _) = veylon_storage::reconstruct(&manifest, slots).map_err(|e| e.to_string())?;
            let (again, fragments) = vey::split(name, &bundle)?;
            if again.id_hex() != root {
                return Err("rebuilt content does not match the signed root".into());
            }
            let (ids, lost, bytes_out, who) = {
                let mut st = self.lock();
                let held = st.held(&root);
                let missing: Vec<usize> = (0..vey::TOTAL_SHARDS).filter(|i| !held.iter().any(|h| h.0 == *i)).collect();
                let plan = capsule::place(&root, manifest.shard_size, &missing, &held, &st.candidates());
                let (mut ids, mut out, mut who) = (vec![], 0u64, HashMap::new());
                for (idx, node) in plan {
                    out += fragments[idx].len() as u64;
                    if let Some(id) = st.queue(&node, &root, JobKind::Store { idx, data: hex::encode(&fragments[idx]) }, Purpose::Waited) {
                        ids.push(id);
                        who.insert(id, (node, idx));
                    }
                }
                (ids, missing.len(), out, who)
            };
            self.cv.notify_all();
            let done = self.wait(&ids, Instant::now() + Duration::from_secs(6), |_| false);
            let mut st = self.lock();
            let mut stored = 0;
            for (id, r) in done {
                let (node, idx) = &who[&id];
                if let Some(n) = st.nodes.get_mut(node).filter(|_| r.ok) {
                    n.holds.insert((root.clone(), *idx), manifest.shard_size);
                    n.work.repair_kib += manifest.shard_size.div_ceil(1024);
                    stored += 1;
                }
            }
            if stored == 0 {
                return Err("no node could take the rebuilt fragments".into());
            }
            Ok((lost.min(stored), bytes_in, bytes_out))
        })();
        let mut st = self.lock();
        let ms = t0.elapsed().as_millis() as u64;
        match result {
            Ok((lost, bytes_in, bytes_out)) => {
                if let Some(c) = st.capsules.get_mut(name) {
                    c.repairs += 1;
                    c.last_repair = Some(RepairStats { lost, silent_ms, rebuild_ms: ms, bytes_in, bytes_out, at_ms: now_ms() });
                }
                st.event(format!("{name}: rebuilt {lost} fragment(s) in {ms} ms"));
            }
            Err(e) => st.event(format!("{name}: repair waits ({e})")),
        }
        if let Some(c) = st.capsules.get_mut(name) {
            c.busy = false;
        }
    }

    /// Move one fragment to a phone: read it from a server node, check it, store it, then drop the original.
    fn give(&self, name: &str, idx: usize, from: &str, to: &str) -> Option<()> {
        let (root, manifest) = {
            let st = self.lock();
            let c = st.capsules.get(name)?;
            (c.record.root.clone(), c.manifest.clone())
        };
        let ask = |node: &str, kind: JobKind| -> Option<JobResult> {
            let id = self.lock().queue(node, &root, kind, Purpose::Waited)?;
            self.cv.notify_all();
            self.wait(&[id], Instant::now() + Duration::from_secs(3), |_| false).pop().map(|r| r.1).filter(|r| r.ok)
        };
        let data = hex::decode(ask(from, JobKind::Send { idx })?.data?).ok()?;
        manifest.verify_shard(idx, &data, &manifest.proof(idx)).ok()?;
        ask(to, JobKind::Store { idx, data: hex::encode(&data) })?;
        let mut st = self.lock();
        st.nodes.get_mut(to)?.holds.insert((root.clone(), idx), manifest.shard_size);
        if let Some(n) = st.nodes.get_mut(from) {
            n.holds.remove(&(root.clone(), idx));
        }
        st.queue(from, &root, JobKind::Drop { idx }, Purpose::Quiet);
        st.event(format!("{to}: now keeps fragment {}, moved from {from}", idx + 1));
        Some(())
    }

    // -------------------------------------------------------------- publish

    fn publish(&self, node: &Shared, record: SiteRecord, bundle: Vec<u8>) -> Result<Value, String> {
        let t0 = Instant::now();
        if bundle.len() > capsule::MAX_CAPSULE {
            return Err(format!("a capsule in this test is at most {} KiB", capsule::MAX_CAPSULE / 1024));
        }
        let name = vey::full_name(&record.name)?;
        let label = name.trim_end_matches(".vey");
        let owner = crate::vey::owner_of(node, label).filter(|o| o.active).ok_or("the name is not registered on the testnet (wait for its block)")?;
        record.verify(&self.chain_id, &name, &owner.current)?;
        let (manifest, fragments) = vey::split(&name, &bundle)?;
        if manifest.id_hex() != record.root || manifest.payload_len != record.size {
            return Err("the content does not match the signed record".into());
        }
        let files: Vec<(String, u64)> = vey::unpack(&bundle)?.iter().map(|f| (f.path.clone(), f.data.len() as u64)).collect();
        let root = record.root.clone();
        let stats = Published {
            bundle_bytes: bundle.len(),
            record_bytes: serde_json::to_vec(&record).map(|v| v.len()).unwrap_or(0),
            manifest_bytes: serde_json::to_vec(&manifest).map(|v| v.len()).unwrap_or(0),
            fragment_bytes: manifest.shard_size,
            place_ms: 0,
        };
        let chunks = fragments.iter().map(|f| capsule::chunk_hashes(f)).collect();
        let (ids, who) = {
            let mut st = self.lock();
            if let Some(old) = st.capsules.get(&name) {
                if old.record.seq >= record.seq {
                    return Err("a newer version of this capsule is already here".into());
                }
                if old.busy {
                    return Err("this capsule is being repaired; try again in a few seconds".into());
                }
            } else if st.capsules.len() >= MAX_CAPSULES {
                return Err("the test is full; capsules leave after 24 hours".into());
            }
            let plan = capsule::place(&root, manifest.shard_size, &(0..vey::TOTAL_SHARDS).collect::<Vec<_>>(), &[], &st.candidates());
            if plan.len() < vey::TOTAL_SHARDS {
                return Err("not enough nodes are up to take 8 fragments".into());
            }
            if let Some(old) = st.capsules.remove(&name) {
                for (idx, n) in st.held(&old.record.root) {
                    st.queue(&n, &old.record.root, JobKind::Drop { idx }, Purpose::Quiet);
                }
            }
            st.capsules.insert(
                name.clone(),
                Capsule { record, manifest, chunks, files, published_ms: now_ms(), anchor: None, stats, busy: true, repairs: 0, last_repair: None, last_open: None, cache: None, status: "placing fragments".into() },
            );
            let (mut ids, mut who) = (vec![], HashMap::new());
            for (idx, n) in plan {
                if let Some(id) = st.queue(&n, &root, JobKind::Store { idx, data: hex::encode(&fragments[idx]) }, Purpose::Waited) {
                    ids.push(id);
                    who.insert(id, (n, idx));
                }
            }
            (ids, who)
        };
        self.cv.notify_all();
        let done = self.wait(&ids, Instant::now() + Duration::from_secs(8), |_| false);
        let mut st = self.lock();
        let size = st.capsules.get(&name).map(|c| c.manifest.shard_size).unwrap_or(0);
        let mut placed = vec![];
        for (id, r) in done {
            let (n, idx) = &who[&id];
            if let Some(node) = st.nodes.get_mut(n).filter(|_| r.ok) {
                node.holds.insert((root.clone(), *idx), size);
                placed.push((*idx, n.clone()));
            }
        }
        if placed.len() < vey::DATA_SHARDS {
            st.capsules.remove(&name);
            return Err("the nodes did not store enough fragments; try again".into());
        }
        placed.sort();
        let ms = t0.elapsed().as_millis() as u64;
        if let Some(c) = st.capsules.get_mut(&name) {
            c.busy = false;
            c.stats.place_ms = ms;
        }
        st.event(format!("{name}: published, {} of 8 fragments stored in {ms} ms", placed.len()));
        self.save(&st);
        Ok(json!({"name": name, "root": root, "placed": placed, "ms": ms, "url": format!("/c/{name}/")}))
    }

    // -------------------------------------------------------------- tasks

    fn task(&self, name: &str, input: i64) -> Result<Value, String> {
        let t0 = Instant::now();
        if !(0..=MAX_TASK_INPUT).contains(&input) {
            return Err(format!("the number must be between 0 and {MAX_TASK_INPUT}"));
        }
        let input = input as i32;
        let files = self.files(name)?;
        let wasm = files.iter().find(|f| f.path == "task.wasm").ok_or("this capsule has no task.wasm")?.data.clone();
        if wasm.len() > capsule::MAX_TASK {
            return Err("task.wasm is too large".into());
        }
        let (root, mut order) = {
            let mut st = self.lock();
            let root = st.capsules.get(name).ok_or("gone")?.record.root.clone();
            st.tasks_run += 1;
            let salt = st.tasks_run;
            // native nodes only; one that just went silent is still picked, so a takeover can happen
            let mut order: Vec<([u8; 32], String)> = st
                .nodes
                .iter()
                .filter(|(_, n)| n.up && !n.browser && n.pk.is_some() && n.strikes < 3)
                .filter(|(_, n)| n.fuel_used_m + TASK_FUEL / 1_000_000 <= n.limits.cpu_mfuel_min)
                .map(|(id, _)| (capsule::hash("veylon.capsule.task.v1", &[root.as_bytes(), &salt.to_le_bytes(), id.as_bytes()]), id.clone()))
                .collect();
            order.sort();
            (root, order.into_iter().map(|x| x.1).collect::<VecDeque<_>>())
        };
        if order.len() < 2 {
            return Err("two nodes with free processor time are needed".into());
        }
        let (mut results, mut takeovers, mut outputs) = (vec![], vec![], vec![]);
        let mut wanted = 2;
        while outputs.len() < wanted {
            let batch: Vec<String> = (0..wanted - outputs.len()).filter_map(|_| order.pop_front()).collect();
            if batch.is_empty() {
                break;
            }
            let mut who = HashMap::new();
            {
                let mut st = self.lock();
                for n in &batch {
                    let kind = JobKind::Run { wasm: hex::encode(&wasm), input, fuel: TASK_FUEL, mem: capsule::sandbox::DEFAULT_MEM };
                    if let Some(id) = st.queue(n, &root, kind, Purpose::Waited) {
                        who.insert(id, n.clone());
                    }
                }
            }
            self.cv.notify_all();
            let ids: Vec<u64> = who.keys().copied().collect();
            let asked = Instant::now();
            let got = self.wait(&ids, asked + Duration::from_millis(4000), |_| false);
            let answered: HashSet<u64> = got.iter().map(|g| g.0).collect();
            let mut st = self.lock();
            for (id, n) in &who {
                if !answered.contains(id) {
                    takeovers.push(n.clone());
                    st.event(format!("{name}: {n} did not finish the task, another node takes over"));
                }
            }
            for (id, r) in got {
                let n = who[&id].clone();
                let fuel = r.fuel.unwrap_or(0);
                let msg = capsule::result_msg(&n, &root, &wasm, input, r.output, fuel);
                let signed = st
                    .nodes
                    .get(&n)
                    .and_then(|x| x.pk.as_ref())
                    .zip(r.sig.as_ref().and_then(|s| hex::decode(s).ok()))
                    .is_some_and(|(pk, sig)| mldsa::verify(pk, &msg, &sig));
                if let Some(x) = st.nodes.get_mut(&n) {
                    x.fuel_used_m += fuel.div_ceil(1_000_000);
                    if !signed {
                        x.strikes += 1;
                    }
                }
                results.push(json!({"node": n, "output": r.output, "fuel": fuel, "signed": signed, "error": r.error}));
                if signed {
                    outputs.push((n, r.output, fuel));
                }
            }
            drop(st);
            // two signed answers that differ: a third node decides
            if wanted == 2 && outputs.len() == 2 && outputs[0].1 != outputs[1].1 {
                wanted = 3;
            }
        }
        let answers: Vec<Option<i32>> = outputs.iter().map(|o| o.1).collect();
        let accepted = capsule::majority(&answers);
        let failed = accepted.is_none() && answers.len() >= 2 && answers.iter().all(|a| a.is_none());
        let mut st = self.lock();
        for (n, out, fuel) in &outputs {
            if let Some(x) = st.nodes.get_mut(n) {
                match accepted {
                    Some(a) if *out == Some(a) => x.work.fuel_m += fuel.div_ceil(1_000_000),
                    Some(_) => x.strikes += 1,
                    None => {}
                }
            }
        }
        let ms = t0.elapsed().as_millis() as u64;
        st.event(match accepted {
            Some(a) => format!("{name}: task({input}) = {a}, agreed by two nodes in {ms} ms"),
            None => format!("{name}: task({input}) gave no agreed answer"),
        });
        Ok(json!({"input": input, "output": accepted, "stopped_by_sandbox": failed, "replicas": results, "takeovers": takeovers, "ms": ms}))
    }

    // -------------------------------------------------------------- node protocol

    fn poll(&self, p: Poll, local: bool) -> Result<Value, (u16, String)> {
        if !capsule::node_id_ok(&p.node) {
            return Err((400, "bad node id".into()));
        }
        if !p.browser && !local {
            return Err((403, "only this machine's own processes join as server nodes".into()));
        }
        if p.browser && p.node.starts_with("node-") {
            return Err((400, "that name is reserved".into()));
        }
        let token = capsule::hash("veylon.capsule.token.v1", &[p.token.as_bytes()]);
        let wait = Duration::from_millis(p.wait_ms.min(2000));
        let pk = p.pk.as_ref().and_then(|k| hex::decode(k).ok()).filter(|k| k.len() == mldsa::PK_LEN);
        let limits = p.limits.clamped();
        let mut st = self.lock();
        if !st.nodes.contains_key(&p.node) {
            if st.nodes.len() >= MAX_NODES {
                // forget a browser that left long ago
                let old = st.nodes.iter().filter(|(_, n)| n.browser && !n.up).max_by_key(|(_, n)| n.seen.elapsed()).map(|(k, _)| k.clone());
                match old {
                    Some(k) => {
                        st.nodes.remove(&k);
                    }
                    None => return Err((429, "the test has no room for more nodes".into())),
                }
            }
            st.nodes.insert(
                p.node.clone(),
                Node { browser: p.browser, token, pk: pk.clone(), limits, seen: Instant::now(), up: false, queue: VecDeque::new(), holds: BTreeMap::new(), work: Work::default(), strikes: 0, minute: Instant::now(), net_used: 0, fuel_used_m: 0 },
            );
            st.event(format!("{}: joined ({} KB disk)", p.node, limits.disk_kb));
        }
        {
            let n = st.nodes.get_mut(&p.node).expect("node");
            if n.token != token || n.browser != p.browser {
                return Err((403, "this node name belongs to someone else".into()));
            }
            n.seen = Instant::now();
            n.limits = limits;
        }
        if local && !p.browser {
            crate::capsule_files::seen(&p.node, p.blob.as_deref(), &p.token);
        }
        if !st.nodes[&p.node].up {
            st.nodes.get_mut(&p.node).expect("node").up = true;
            st.event(format!("{}: is up", p.node));
        }
        // results first, then the list of what it holds
        for r in p.results {
            let Some(job) = st.pending.remove(&r.id) else { continue };
            if job.node != p.node {
                st.pending.insert(r.id, job);
                continue;
            }
            match job.purpose {
                Purpose::Waited => {
                    st.inbox.insert(r.id, (r, Instant::now()));
                }
                Purpose::Audit { root, idx, chunk } => {
                    let data = r.data.filter(|_| r.ok).and_then(|d| hex::decode(d).ok());
                    let name = st.name_of_root(&root);
                    let ok = name.as_ref().zip(data.as_ref()).is_some_and(|(n, d)| capsule::chunk_ok(&st.capsules[n].chunks[idx], chunk, d));
                    let kib = data.map(|d| (d.len() as u64).div_ceil(1024)).unwrap_or(0);
                    if let Some(n) = st.nodes.get_mut(&p.node) {
                        if ok {
                            // the whole fragment is credited: any chunk of it could have been asked
                            n.work.audit_kib += n.holds.get(&(root.clone(), idx)).copied().unwrap_or(kib * 1024).div_ceil(1024);
                        } else if name.is_some() {
                            n.strikes += 1;
                            n.holds.remove(&(root.clone(), idx));
                        }
                    }
                    if !ok && name.is_some() {
                        st.queue(&p.node, &root, JobKind::Drop { idx }, Purpose::Quiet);
                        st.event(format!("{}: failed the audit of fragment {}", p.node, idx + 1));
                    }
                }
                Purpose::Quiet => {}
            }
        }
        let known: HashSet<String> = st.capsules.values().map(|c| c.record.root.clone()).collect();
        let dropping: HashSet<(String, usize)> = st.nodes[&p.node].queue.iter().filter_map(|j| if let JobKind::Drop { idx } = j.kind { Some((j.root.clone(), idx)) } else { None }).collect();
        let mut stale = vec![];
        let mut holds = BTreeMap::new();
        for h in p.holds.iter().take(512) {
            if h.idx < vey::TOTAL_SHARDS && known.contains(&h.root) {
                if !dropping.contains(&(h.root.clone(), h.idx)) {
                    holds.insert((h.root.clone(), h.idx), h.bytes);
                }
            } else {
                stale.push((h.root.clone(), h.idx));
            }
        }
        st.nodes.get_mut(&p.node).expect("node").holds = holds;
        for (root, idx) in stale {
            st.queue(&p.node, &root, JobKind::Drop { idx }, Purpose::Quiet);
        }
        self.cv.notify_all();
        // hold the request until there is work, so jobs start at once
        let deadline = Instant::now() + wait;
        while st.nodes.get(&p.node).is_some_and(|n| n.queue.is_empty()) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            st = self.cv.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        let n = st.nodes.get_mut(&p.node).ok_or((404, "node removed".into()))?;
        n.seen = Instant::now();
        let jobs: Vec<Job> = n.queue.drain(..).collect();
        Ok(json!({"jobs": jobs}))
    }

    // -------------------------------------------------------------- housekeeping

    fn tick(self: &Arc<Self>, node: &Shared, last_audit: &mut Instant, last_anchor: &mut Instant, counter: &mut u64) {
        let now = now_ms();
        let mut repairs = vec![];
        let mut shares = vec![];
        {
            let mut st = self.lock();
            // who went silent
            let gone: Vec<(String, u64)> = st.nodes.iter().filter(|(_, n)| n.up && n.seen.elapsed() > DOWN_AFTER).map(|(k, n)| (k.clone(), n.seen.elapsed().as_millis() as u64)).collect();
            for (k, ms) in &gone {
                if let Some(n) = st.nodes.get_mut(k) {
                    n.up = false;
                    n.queue.clear();
                }
                st.event(format!("{k}: silent for {ms} ms, treated as down"));
            }
            let silent_ms = gone.iter().map(|g| g.1).max();
            // browsers that left an hour ago are forgotten
            st.nodes.retain(|_, n| !(n.browser && !n.up && n.seen.elapsed() > Duration::from_secs(3600)));
            for n in st.nodes.values_mut() {
                if n.minute.elapsed() >= Duration::from_secs(60) {
                    n.minute = Instant::now();
                    n.net_used = 0;
                    n.fuel_used_m = 0;
                }
            }
            st.pending.retain(|_, p| p.at.elapsed() < Duration::from_secs(20));
            st.inbox.retain(|_, r| r.1.elapsed() < Duration::from_secs(20));
            let expired: Vec<String> = st.capsules.iter().filter(|(_, c)| now.saturating_sub(c.published_ms) > CAPSULE_LIFE_MS).map(|(n, _)| n.clone()).collect();
            for name in &expired {
                st.capsules.remove(name);
                st.event(format!("{name}: expired after 24 hours"));
            }
            if !expired.is_empty() {
                self.save(&st);
            }
            let names: Vec<String> = st.capsules.keys().cloned().collect();
            for name in names {
                let (root, busy, size) = {
                    let c = &st.capsules[&name];
                    (c.record.root.clone(), c.busy, c.manifest.shard_size)
                };
                let held = st.held(&root);
                let reachable = State::reachable(&held);
                let status = if reachable < vey::DATA_SHARDS {
                    "unavailable"
                } else if busy {
                    "rebuilding"
                } else if reachable < vey::TOTAL_SHARDS {
                    "degraded"
                } else {
                    "healthy"
                };
                st.capsules.get_mut(&name).expect("capsule").status = status.into();
                if busy || reachable < vey::DATA_SHARDS {
                    continue;
                }
                if reachable < vey::TOTAL_SHARDS {
                    let missing: Vec<usize> = (0..vey::TOTAL_SHARDS).filter(|i| !held.iter().any(|h| h.0 == *i)).collect();
                    if !capsule::place(&root, size, &missing, &held, &st.candidates()).is_empty() {
                        let c = st.capsules.get_mut(&name).expect("capsule");
                        c.busy = true;
                        c.status = "rebuilding".into();
                        let ms = silent_ms.unwrap_or_else(|| c.last_repair.as_ref().map(|r| r.silent_ms).unwrap_or(0));
                        repairs.push((name.clone(), ms));
                    }
                } else if let Some((idx, n)) = capsule::extra_copy(&held) {
                    if let Some(x) = st.nodes.get_mut(&n) {
                        x.holds.remove(&(root.clone(), idx));
                    }
                    st.queue(&n, &root, JobKind::Drop { idx }, Purpose::Quiet);
                } else if let Some(m) = st.phone_share(size, &held) {
                    st.capsules.get_mut(&name).expect("capsule").busy = true;
                    shares.push((name.clone(), m));
                }
            }
            if last_audit.elapsed() >= AUDIT_EVERY {
                *last_audit = Instant::now();
                let seed = node.lock().unwrap().chain.tip();
                let list: Vec<(String, u64)> = st.capsules.values().map(|c| (c.record.root.clone(), c.manifest.shard_size)).collect();
                for (root, size) in list {
                    let held = st.held(&root);
                    for _ in 0..2.min(held.len()) {
                        *counter += 1;
                        let h = capsule::hash("veylon.capsule.audit.v1", &[&seed, root.as_bytes(), &counter.to_le_bytes()]);
                        let (idx, n) = held[u64::from_le_bytes(h[..8].try_into().unwrap()) as usize % held.len()].clone();
                        let chunk = u64::from_le_bytes(h[8..16].try_into().unwrap()) as usize % (size as usize).div_ceil(capsule::CHUNK).max(1);
                        st.queue(&n, &root, JobKind::Audit { idx, chunk }, Purpose::Audit { root: root.clone(), idx, chunk });
                    }
                }
            }
            let restart: Vec<String> = st.stopped.iter().filter(|(_, t)| t.elapsed() > AUTO_RESTART).map(|(k, _)| k.clone()).collect();
            for k in restart {
                self.start_node(&mut st, &k);
            }
        }
        self.cv.notify_all();
        for (name, ms) in repairs {
            let hub = self.clone();
            std::thread::spawn(move || hub.repair(&name, ms));
        }
        for (name, (idx, from, to)) in shares {
            let hub = self.clone();
            std::thread::spawn(move || {
                hub.give(&name, idx, &from, &to);
                if let Some(c) = hub.lock().capsules.get_mut(&name) {
                    c.busy = false;
                }
            });
        }
        if last_anchor.elapsed() >= Duration::from_secs(5) {
            *last_anchor = Instant::now();
            self.anchor_step(node);
        }
    }

    /// Write one not yet anchored root to L1, or find the block of one already sent.
    fn anchor_step(&self, node: &Shared) {
        let (todo, sent) = {
            let st = self.lock();
            let todo = st.capsules.iter().find(|(_, c)| c.anchor.is_none()).map(|(n, c)| (n.clone(), c.record.root.clone()));
            let sent: Vec<(String, String)> = st.capsules.iter().filter_map(|(n, c)| c.anchor.as_ref().filter(|a| a.height.is_none()).map(|a| (n.clone(), a.tx_hash.clone()))).collect();
            (todo, sent)
        };
        for (name, hash) in sent {
            let found = {
                let n = node.lock().unwrap();
                let tip = n.chain.height();
                (tip.saturating_sub(200).max(1)..=tip).rev().find(|h| n.chain.block_at(*h).is_some_and(|b| b.txs.iter().any(|t| to_hex(&t.hash()) == hash)))
            };
            if let Some(h) = found {
                let mut st = self.lock();
                if let Some(a) = st.capsules.get_mut(&name).and_then(|c| c.anchor.as_mut()) {
                    a.height = Some(h);
                }
                st.event(format!("{name}: content root written to L1 in block {h}"));
                self.save(&st);
            }
        }
        let Some((name, root)) = todo else { return };
        let Ok(r) = from_hex32(&root) else { return };
        match crate::faucet::anchor(node, ROLLUP, now_ms(), r, format!("capsule {name}").into_bytes()) {
            Ok(tx) => {
                let a = Anchor { tx_hash: to_hex(&tx.hash()), tx_bytes: serde_json::to_vec(&tx).map(|v| v.len()).unwrap_or(0), height: None };
                let mut st = self.lock();
                if let Some(c) = st.capsules.get_mut(&name) {
                    c.anchor = Some(a);
                }
                self.save(&st);
            }
            Err(e) => log("capsule", &format!("anchor of {name} waits: {e}")),
        }
    }

    // -------------------------------------------------------------- the page's view

    fn view(&self) -> Value {
        let st = self.lock();
        let points: Vec<u64> = st.nodes.values().map(|n| n.work.points()).collect();
        let shares = capsule::split_reward(POOL_POINTS, &points);
        let nodes: Vec<Value> = st
            .nodes
            .iter()
            .zip(shares)
            .map(|((id, n), share)| {
                json!({"id": id, "browser": n.browser, "up": n.up, "stopped": st.stopped.contains_key(id), "silent_ms": n.seen.elapsed().as_millis() as u64,
                    "fragments": n.holds.len(), "bytes": n.holds.values().sum::<u64>(), "limits": n.limits, "net_used_kb_min": n.net_used / 1024, "fuel_used_m_min": n.fuel_used_m,
                    "work": n.work, "points": n.work.points(), "reward_of_1000": share, "strikes": n.strikes})
            })
            .collect();
        let capsules: Vec<Value> = st
            .capsules
            .iter()
            .map(|(name, c)| {
                let held = st.held(&c.record.root);
                let fragments: Vec<Value> = (0..vey::TOTAL_SHARDS).map(|i| json!({"idx": i, "nodes": held.iter().filter(|h| h.0 == i).map(|h| &h.1).collect::<Vec<_>>()})).collect();
                json!({"name": name, "root": c.record.root, "size": c.record.size, "owner_key_id": to_hex(&veylon_crypto::keys::account_id(&hex::decode(&c.record.owner_pk).unwrap_or_default())),
                    "files": c.files, "published_ms": c.published_ms, "expires_ms": c.published_ms + CAPSULE_LIFE_MS, "url": format!("/c/{name}/"),
                    "status": c.status, "reachable": State::reachable(&held), "fragments": fragments, "repairs": c.repairs, "last_repair": c.last_repair, "last_open": c.last_open,
                    "publish": c.stats, "anchor": c.anchor})
            })
            .collect();
        json!({"enabled": true, "chain_id": self.chain_id, "now_ms": now_ms(), "need": vey::DATA_SHARDS, "total": vey::TOTAL_SHARDS, "max_bytes": capsule::MAX_CAPSULE,
            "browser_cap": capsule::BROWSER_CAP, "down_after_ms": DOWN_AFTER.as_millis() as u64, "rollup": ROLLUP, "local_nodes": self.local_nodes,
            "nodes": nodes, "capsules": capsules, "events": st.events.iter().map(|(t, e)| json!({"t": t, "text": e})).collect::<Vec<_>>(),
            "note": "testnet prototype; one coordinator; points are not coins"})
    }

    fn control(&self, body: &Value) -> Result<Value, String> {
        let mut damaged: Option<String> = None;
        let mut st = self.lock();
        let done: Vec<String> = match body["action"].as_str().unwrap_or("") {
            "stop" => {
                let id = body["id"].as_str().unwrap_or("").to_string();
                if !self.stop(&mut st, &id) {
                    return Err("only a running server node can be stopped here (switch a phone node off on the phone)".into());
                }
                vec![id]
            }
            "start" => {
                let id = body["id"].as_str().unwrap_or("").to_string();
                if !self.start_node(&mut st, &id) {
                    return Err("that node is not stopped".into());
                }
                vec![id]
            }
            "stop-random" => {
                let count = body["count"].as_u64().unwrap_or(1).min(16) as usize;
                let seed = veylon_crypto::hash::random32();
                let mut running: Vec<([u8; 32], String)> = st.children.keys().map(|k| (capsule::hash("veylon.capsule.stop.v1", &[&seed, k.as_bytes()]), k.clone())).collect();
                running.sort();
                running.into_iter().take(count).filter_map(|(_, k)| self.stop(&mut st, &k).then_some(k)).collect()
            }
            "start-all" => {
                let all: Vec<String> = st.stopped.keys().cloned().collect();
                all.into_iter().filter(|k| self.start_node(&mut st, k)).collect()
            }
            "tamper" => {
                let name = body["name"].as_str().unwrap_or("").to_string();
                let root = st.capsules.get(&name).ok_or("no capsule under this name")?.record.root.clone();
                let held = st.held(&root);
                if held.is_empty() {
                    return Err("no fragment is reachable".into());
                }
                let h = veylon_crypto::hash::random32();
                let (idx, node) = held[u64::from_le_bytes(h[..8].try_into().unwrap()) as usize % held.len()].clone();
                st.queue(&node, &root, JobKind::Tamper { idx }, Purpose::Quiet);
                st.event(format!("{node}: fragment {} of {name} was damaged on purpose (test button)", idx + 1));
                if let Some(c) = st.capsules.get_mut(&name) {
                    c.cache = None;
                }
                damaged = Some(root);
                vec![node]
            }
            _ => return Err("action: stop, start, stop-random, start-all or tamper".into()),
        };
        drop(st);
        self.cv.notify_all();
        match damaged {
            // the test button also runs the full check, so the result shows at once
            Some(root) => {
                let (checked, bad) = self.scrub(&root)?;
                Ok(json!({"ok": true, "nodes": done, "checked": checked, "bad": bad}))
            }
            None => Ok(json!({"ok": true, "nodes": done})),
        }
    }
}

/// Start the coordinator and its worker processes. `rpc_port` is where they reach this node.
pub fn start(node: Shared, data_dir: &std::path::Path, chain_id: String, rpc_port: u16) {
    if !enabled(&chain_id) {
        return;
    }
    let dir = data_dir.join("capsule");
    if std::fs::create_dir_all(dir.join("nodes")).is_err() {
        return;
    }
    let local_nodes = std::env::var("QV_CAPSULE_NODES").ok().and_then(|v| v.parse().ok()).unwrap_or(8usize).min(16);
    let hub = Arc::new(Hub { dir, chain_id, url: format!("http://127.0.0.1:{rpc_port}"), local_nodes, st: Mutex::new(State::default()), cv: Condvar::new() });
    hub.load();
    if HUB.set(hub.clone()).is_err() {
        return;
    }
    crate::capsule_files::start(node.clone(), hub.dir.clone());
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(2)); // the listener starts just after this
        for i in 1..=hub.local_nodes {
            let name = format!("node-{i}");
            match hub.spawn_node(&name) {
                Ok(c) => {
                    hub.lock().children.insert(name, c);
                }
                Err(e) => log("capsule", &format!("{name}: {e}")),
            }
        }
        log("capsule", &format!("coordinator on; {} worker processes", hub.local_nodes));
        let (mut audit, mut anchor, mut counter) = (Instant::now(), Instant::now(), 0u64);
        loop {
            std::thread::sleep(TICK);
            hub.tick(&node, &mut audit, &mut anchor, &mut counter);
        }
    });
}

pub fn api(node: &Shared, req: &Request) -> Response {
    if req.path.starts_with("/api/capsule/f/") {
        return crate::capsule_files::api(node, req);
    }
    let Some(hub) = HUB.get() else { return Response::error(404, "the capsule test is not switched on on this node") };
    let body =|| serde_json::from_slice::<Value>(&req.body).unwrap_or(Value::Null);
    let reply = |r: Result<Value, String>| match r {
        Ok(v) => Response::json(&v),
        Err(e) => Response::error(400, &e),
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/capsule") => Response::json(&hub.view()),
        ("POST", "/api/capsule/poll") => {
            let Ok(p) = serde_json::from_slice::<Poll>(&req.body) else { return Response::error(400, "bad poll") };
            match hub.poll(p, crate::pownode::is_local(req)) {
                Ok(v) => Response::json(&v),
                Err((code, e)) => Response::error(code, &e),
            }
        }
        ("POST", "/api/capsule/publish") => {
            let b = body();
            let Ok(record) = serde_json::from_value::<SiteRecord>(b["record"].clone()) else { return Response::error(400, "need {record, bundle}") };
            let Some(bundle) = b["bundle"].as_str().and_then(|s| hex::decode(s).ok()) else { return Response::error(400, "need {record, bundle}") };
            if !crate::pownode::is_local(req) {
                let ip = req.client_ip();
                let mut st = hub.lock();
                if st.publish_at.get(&ip).is_some_and(|t| t.elapsed() < PUBLISH_EVERY) {
                    return Response::error(429, "wait 20 seconds between uploads");
                }
                st.publish_at.retain(|_, t| t.elapsed() < PUBLISH_EVERY);
                st.publish_at.insert(ip, Instant::now());
            }
            reply(hub.publish(node, record, bundle))
        }
        ("POST", "/api/capsule/control") => reply(hub.control(&body())),
        ("POST", "/api/capsule/task") => {
            let b = body();
            let (Some(name), Some(input)) = (b["name"].as_str(), b["input"].as_i64()) else { return Response::error(400, "need {name, input}") };
            {
                let mut st = hub.lock();
                if st.task_busy {
                    return Response::error(429, "another task is running; try again");
                }
                st.task_busy = true;
            }
            let r = hub.task(name, input);
            hub.lock().task_busy = false;
            reply(r)
        }
        _ => Response::error(404, "unknown capsule endpoint"),
    }
}

/// `GET /c/<name>.vey/<path>`: the site, put together from fragments on the pooled nodes.
pub fn gateway(node: &Shared, req: &Request) -> Response {
    let Some(hub) = HUB.get() else { return Response::error(404, "the capsule test is not switched on on this node") };
    let rest = req.path.trim_start_matches("/c/");
    let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
    let Ok(name) = vey::full_name(name) else { return Response::error(400, "bad name") };
    let path = if path.is_empty() || path.ends_with('/') { format!("{path}index.html") } else { path.to_string() };
    let record = hub.lock().capsules.get(&name).map(|c| c.record.clone());
    let Some(record) = record else { return Response::error(404, "no capsule under this name") };
    // the name must still belong to the key that signed the content
    let owner = crate::vey::owner_of(node, name.trim_end_matches(".vey")).filter(|o| o.active);
    if owner.is_none_or(|o| record.verify(&hub.chain_id, &name, &o.current).is_err()) {
        return Response::error(410, "the name no longer belongs to the publisher");
    }
    let files = match hub.files(&name) {
        Ok(f) => f,
        Err(e) => return Response::error(503, &e),
    };
    let Some(f) = files.iter().find(|f| f.path == path) else { return Response::error(404, "no such file") };
    // Same sandbox as `.vey` sites: an empty origin of its own, only its own files, no network.
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    let host = if !host.is_empty() && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'-' | b'[' | b']')) { host } else { "invalid.invalid" };
    let own = format!("http://{host}/c/{name}/ https://{host}/c/{name}/");
    let csp = format!(
        "sandbox allow-scripts; default-src 'none'; script-src {own} 'unsafe-inline'; style-src {own} 'unsafe-inline'; img-src {own} data:; media-src {own} data:; font-src {own} data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    );
    Response::bytes(200, vey::content_type(&f.path), f.data.clone())
        .with_header("Content-Security-Policy", csp)
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header("Cache-Control", "no-store")
        .with_header("X-Capsule-Root", record.root)
        .with_header("Access-Control-Allow-Origin", "*")
}
