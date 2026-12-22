//! One pooled node as its own process (testnet prototype). It keeps fragments on its disk inside the
//! owner's limits, answers audits, runs sandboxed tasks and signs their results. Killing the process
//! is a real node failure: the coordinator only learns about it from the silence.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use veylon_capsule::{result_msg, sandbox, Hold, Job, JobKind, JobResult, Limits, Poll, CHUNK};
use veylon_crypto::mldsa::SigningKey;

/// Give up after this many failed polls in a row (the coordinator is gone).
const GIVE_UP: u32 = 60;

fn file(dir: &Path, root: &str, idx: usize) -> Option<PathBuf> {
    // the name comes over the network: only a hex root and a small number ever reach the disk
    (root.len() == 64 && root.bytes().all(|c| c.is_ascii_hexdigit()) && idx < 64).then(|| dir.join(format!("{root}-{idx}.frag")))
}

fn holds(dir: &Path) -> Vec<Hold> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<Hold> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (root, idx) = name.strip_suffix(".frag")?.split_once('-')?;
            Some(Hold { root: root.to_string(), idx: idx.parse().ok()?, bytes: e.metadata().ok()?.len() })
        })
        .collect();
    v.sort_by(|a, b| (&a.root, a.idx).cmp(&(&b.root, b.idx)));
    v
}

/// The node's own signing key and poll token; both survive a restart of the process.
fn identity(dir: &Path) -> Result<(SigningKey, String), String> {
    let path = dir.join("node.seed");
    let seed = match std::fs::read(&path).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(s) => s,
        None => {
            let s = veylon_crypto::hash::random32();
            std::fs::write(&path, s).map_err(|e| e.to_string())?;
            s
        }
    };
    let token = hex::encode(veylon_capsule::hash("veylon.capsule.token.v1", &[&seed]));
    Ok((SigningKey::from_seed(&seed), token))
}

fn work(dir: &Path, node: &str, key: &SigningKey, limits: &Limits, job: &Job) -> JobResult {
    let mut r = JobResult { id: job.id, ..Default::default() };
    let outcome: Result<(), String> = (|| {
        match &job.kind {
            JobKind::Store { idx, data } => {
                let path = file(dir, &job.root, *idx).ok_or("bad fragment name")?;
                let data = hex::decode(data).map_err(|_| "bad data")?;
                let used: u64 = holds(dir).iter().filter(|h| !(h.root == job.root && h.idx == *idx)).map(|h| h.bytes).sum();
                if used + data.len() as u64 > limits.disk_kb * 1024 {
                    return Err("over this node's disk limit".into());
                }
                std::fs::write(path, data).map_err(|e| e.to_string())?;
            }
            JobKind::Send { idx } => {
                let path = file(dir, &job.root, *idx).ok_or("bad fragment name")?;
                r.data = Some(hex::encode(std::fs::read(path).map_err(|_| "not here")?));
            }
            JobKind::Drop { idx } => {
                let path = file(dir, &job.root, *idx).ok_or("bad fragment name")?;
                let _ = std::fs::remove_file(path);
            }
            JobKind::Audit { idx, chunk } => {
                let path = file(dir, &job.root, *idx).ok_or("bad fragment name")?;
                let data = std::fs::read(path).map_err(|_| "not here")?;
                let part = data.chunks(CHUNK).nth(*chunk).ok_or("no such chunk")?;
                r.data = Some(hex::encode(part));
            }
            JobKind::Tamper { idx } => {
                let path = file(dir, &job.root, *idx).ok_or("bad fragment name")?;
                let mut data = std::fs::read(&path).map_err(|_| "not here")?;
                if let Some(b) = data.first_mut() {
                    *b ^= 0x01;
                }
                std::fs::write(path, data).map_err(|e| e.to_string())?;
            }
            JobKind::Run { wasm, input, fuel, mem } => {
                let wasm = hex::decode(wasm).map_err(|_| "bad task")?;
                let o = sandbox::run(&wasm, *input, (*fuel).min(limits.cpu_mfuel_min.saturating_mul(1_000_000)), *mem);
                let msg = result_msg(node, &job.root, &wasm, *input, o.output, o.fuel_used);
                r.sig = Some(hex::encode(key.sign(&msg)));
                r.output = o.output;
                r.fuel = Some(o.fuel_used);
                r.error = o.error;
            }
        }
        Ok(())
    })();
    match outcome {
        Ok(()) => r.ok = true,
        Err(e) => r.error = Some(e),
    }
    r
}

// ------------------------------------------------------------------ large-file store (Capsule v2)

/// One stored piece: `<capsule id, 32 hex>-<chunk>-<shard>`; nothing else ever reaches the disk.
fn blob_ok(name: &str) -> bool {
    let mut it = name.split('-');
    let (Some(id), Some(chunk), Some(idx), None) = (it.next(), it.next(), it.next(), it.next()) else { return false };
    id.len() == 32
        && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && chunk.len() <= 7
        && chunk.bytes().all(|c| c.is_ascii_digit())
        && idx.len() == 1
        && idx.bytes().all(|c| matches!(c, b'0'..=b'7'))
}

fn env_mb(key: &str, default: u64) -> u64 {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// The node owner's limits for the large-file store, with safe defaults.
struct BlobCaps {
    /// disk the owner gives to other people's pieces
    disk: u64,
    /// bytes in and out per minute
    net_min: u64,
    /// requests served at the same time; more get "busy, retry"
    inflight: usize,
}

struct BlobStore {
    dir: PathBuf,
    token: String,
    caps: BlobCaps,
    used: AtomicU64,
    busy: AtomicUsize,
    minute: Mutex<(Instant, u64)>,
}

impl BlobStore {
    fn scan(dir: &Path) -> u64 {
        std::fs::read_dir(dir).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
    }

    /// Count traffic against the owner's per-minute limit.
    fn traffic(&self, bytes: u64) -> bool {
        let mut m = self.minute.lock().unwrap_or_else(|e| e.into_inner());
        if m.0.elapsed() >= Duration::from_secs(60) {
            *m = (Instant::now(), 0);
        }
        if m.1 + bytes > self.caps.net_min {
            return false;
        }
        m.1 += bytes;
        true
    }

    fn handle(&self, req: veylon_net::Request) -> veylon_net::Response {
        use veylon_net::Response;
        if req.q("k") != Some(self.token.as_str()) {
            return Response::error(403, "not the coordinator");
        }
        if self.busy.fetch_add(1, Ordering::SeqCst) >= self.caps.inflight {
            self.busy.fetch_sub(1, Ordering::SeqCst);
            return Response::error(503, "busy; retry").with_header("Retry-After", "1");
        }
        let r = self.route(&req);
        self.busy.fetch_sub(1, Ordering::SeqCst);
        r
    }

    fn route(&self, req: &veylon_net::Request) -> veylon_net::Response {
        use veylon_net::Response;
        if req.path == "/blob-info" {
            return Response::json(&serde_json::json!({"used": self.used.load(Ordering::SeqCst), "disk": self.caps.disk, "net_min": self.caps.net_min, "inflight": self.caps.inflight}));
        }
        let (tamper, name) = match req.path.strip_prefix("/blob/") {
            Some(n) => (false, n),
            None => match req.path.strip_prefix("/tamper/") {
                Some(n) => (true, n),
                None => return Response::error(404, "unknown"),
            },
        };
        if !blob_ok(name) {
            return Response::error(400, "bad piece name");
        }
        let path = self.dir.join(name);
        match (req.method.as_str(), tamper) {
            ("POST", false) => {
                let n = req.body.len() as u64;
                let old = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                if self.used.load(Ordering::SeqCst).saturating_sub(old) + n > self.caps.disk {
                    return Response::error(507, "over this node owner's disk limit");
                }
                if !self.traffic(n) {
                    return Response::error(429, "over this node owner's traffic limit; retry later").with_header("Retry-After", "5");
                }
                let tmp = self.dir.join(format!("{name}.part"));
                if std::fs::write(&tmp, &req.body).and_then(|_| std::fs::rename(&tmp, &path)).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return Response::error(500, "disk write failed");
                }
                self.used.fetch_add(n, Ordering::SeqCst);
                self.used.fetch_sub(old.min(self.used.load(Ordering::SeqCst)), Ordering::SeqCst);
                Response::json(&serde_json::json!({"ok": true, "bytes": n}))
            }
            ("GET", false) => {
                let Ok(data) = std::fs::read(&path) else { return Response::error(404, "not here") };
                if !self.traffic(data.len() as u64) {
                    return Response::error(429, "over this node owner's traffic limit; retry later").with_header("Retry-After", "5");
                }
                Response::bytes(200, "application/octet-stream", data)
            }
            ("DELETE", false) => {
                let old = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                if std::fs::remove_file(&path).is_ok() {
                    self.used.fetch_sub(old.min(self.used.load(Ordering::SeqCst)), Ordering::SeqCst);
                }
                Response::json(&serde_json::json!({"ok": true}))
            }
            ("POST", true) => {
                // test button: flip one byte, as a disk fault or a dishonest node would
                let Ok(mut data) = std::fs::read(&path) else { return Response::error(404, "not here") };
                let mid = data.len() / 2;
                if let Some(b) = data.get_mut(mid) {
                    *b ^= 0x55;
                }
                let _ = std::fs::write(&path, data);
                Response::json(&serde_json::json!({"ok": true}))
            }
            _ => Response::error(405, "method"),
        }
    }
}

/// Start the store on a free port of this machine only. Returns its address.
fn start_blobs(dir: &Path, name: &str, token: &str) -> Option<String> {
    let dir = dir.join("blobs");
    std::fs::create_dir_all(&dir).ok()?;
    // leftovers of an interrupted write are never served
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().ends_with(".part") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let caps = BlobCaps { disk: env_mb("QV_BLOB_MB", 64) << 20, net_min: env_mb("QV_BLOB_NET_MB_MIN", 3000) << 20, inflight: env_mb("QV_BLOB_INFLIGHT", 6) as usize };
    let store = Arc::new(BlobStore { used: AtomicU64::new(BlobStore::scan(&dir)), dir, token: token.to_string(), caps, busy: AtomicUsize::new(0), minute: Mutex::new((Instant::now(), 0)) });
    let h = veylon_capsule::hash("veylon.capsule.blobport.v1", &[name.as_bytes(), &veylon_crypto::hash::random32()]);
    let first = 30_000 + (u16::from_le_bytes([h[0], h[1]]) % 20_000);
    for i in 0..200u16 {
        let port = 30_000 + (first - 30_000 + i * 97) % 20_000;
        let s = store.clone();
        if veylon_net::serve(&format!("127.0.0.1:{port}"), false, Arc::new(move |r| s.handle(r))).is_ok() {
            return Some(format!("http://127.0.0.1:{port}"));
        }
    }
    None
}

pub fn run(url: String, name: String, dir: PathBuf, limits: Limits) -> Result<(), String> {
    if !veylon_capsule::node_id_ok(&name) {
        return Err("node name: 3-24 characters a-z, 0-9 or -".into());
    }
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let (key, token) = identity(&dir)?;
    let limits = limits.clamped();
    let blob = start_blobs(&dir, &name, &token);
    let mut results: Vec<JobResult> = vec![];
    let mut failed = 0;
    loop {
        let poll = Poll { node: name.clone(), token: token.clone(), browser: false, limits, pk: Some(hex::encode(key.public_key())), holds: holds(&dir), results: results.clone(), wait_ms: 1500, blob: blob.clone() };
        match veylon_net::post_json::<serde_json::Value>(&url, "/api/capsule/poll", &poll) {
            Ok(v) => {
                failed = 0;
                let jobs: Vec<Job> = serde_json::from_value(v["jobs"].clone()).unwrap_or_default();
                results = jobs.iter().map(|j| work(&dir, &name, &key, &limits, j)).collect();
            }
            Err(e) => {
                failed += 1;
                if failed >= GIVE_UP {
                    return Err(format!("coordinator unreachable: {e}"));
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
}
