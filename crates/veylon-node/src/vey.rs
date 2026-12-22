//! Websites on `.vey` names inside the node: what it keeps, the resolver that signs answers about a
//! name, and the gateway that shows a site to an ordinary browser. The chain only says who owns a
//! name; nothing here changes consensus.
//!
//! Routes (public listener and local API alike):
//!   GET  /p2p/vey/resolve?name=&nonce=   signed answer: owner, proof, site record
//!   GET  /p2p/vey/sites                  site records this node knows
//!   GET  /p2p/vey/manifest?root=         fragment list of one site version
//!   GET  /p2p/vey/have?root=             which fragments this node holds
//!   GET  /p2p/vey/shard?root=&i=         one fragment (hex)
//!   GET  /p2p/vey/resolvers              nodes promoted by the trust rules, to ask as well
//!   POST /p2p/vey/publish                {record, bundle}: accepted only when the owner signed it
//!   GET  /g/<name>.vey/<path>            the site itself, sandboxed

use crate::genesis_builder::now_ms;
use crate::p2p::Net;
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_net::{get_json, Request, Response};
use veylon_storage::Manifest;
use veylon_types::{normalize_domain_path, Tx};
use veylon_vey::{self as vey, Answer, Body, File, OwnershipProof, SiteRecord};

const MAX_SITES: usize = 200;
/// Fragments of each site a node keeps (any [`vey::DATA_SHARDS`] rebuild it).
const SHARDS_PER_NODE: usize = 3;
/// With fewer neighbours than this a node keeps all fragments of every site (see `sync_once`).
const SMALL_NETWORK: usize = 6;
/// Sites kept rebuilt in memory for the gateway.
const OPEN_SITES: usize = 16;
/// Requests one source may make per guard window.
const PER_WINDOW: u32 = 600;
const MAX_PUBLISH: usize = 2 * vey::MAX_BUNDLE + 64 * 1024;

type Site = Arc<Vec<File>>;

struct Store {
    dir: PathBuf,
    chain_id: String,
    records: Mutex<BTreeMap<String, SiteRecord>>,
    open: Mutex<BTreeMap<String, Site>>,
}

static STORE: OnceLock<Arc<Store>> = OnceLock::new();

#[derive(Serialize, Deserialize)]
pub struct Publish {
    pub record: SiteRecord,
    /// the packed site, hex
    pub bundle: String,
}

/// Who controls `name.vey` right now.
pub(crate) struct Owner {
    registered: String,
    pub(crate) current: String,
    registered_height: u64,
    expires_at_height: u64,
    pub(crate) active: bool,
    height: u64,
    tip: String,
}

pub(crate) fn owner_of(node: &Shared, name: &str) -> Option<Owner> {
    let n = node.lock().unwrap();
    let d = n.chain.state.resolve_domain(name)?;
    let registered = d.record.owner.clone();
    let current = from_hex32(&registered).map(|a| to_hex(&n.chain.state.resolve_account(&a))).unwrap_or_else(|_| registered.clone());
    Some(Owner { registered, current, registered_height: d.record.registered_height, expires_at_height: d.record.expires_at_height, active: d.active, height: d.height, tip: to_hex(&n.chain.tip()) })
}

fn proof_of(node: &Shared, label: &str, height: u64) -> Option<OwnershipProof> {
    let n = node.lock().unwrap();
    let b = n.chain.block_at(height)?;
    let tx = b.txs.iter().find(|t| match t {
        Tx::DomainRegister { name, .. } => name == label,
        Tx::DomainSubdomain { parent, label: child, target, .. } => *target != [0u8; 32] && format!("{child}.{parent}") == label,
        _ => false,
    })?.clone();
    Some(OwnershipProof { height, header: b.header.clone(), tx_hashes: b.txs.iter().map(|t| hex::encode(t.hash())).collect(), tx })
}

fn root_ok(root: &str) -> bool {
    root.len() == 64 && root.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Store {
    fn content(&self, root: &str) -> PathBuf {
        self.dir.join(root)
    }

    fn record(&self, name: &str) -> Option<SiteRecord> {
        self.records.lock().unwrap().get(name).cloned()
    }

    fn manifest(&self, root: &str) -> Option<Manifest> {
        if !root_ok(root) {
            return None;
        }
        serde_json::from_slice(&std::fs::read(self.content(root).join("manifest.json")).ok()?).ok()
    }

    fn shard(&self, root: &str, i: usize) -> Option<Vec<u8>> {
        if !root_ok(root) || i >= vey::TOTAL_SHARDS {
            return None;
        }
        std::fs::read(self.content(root).join(format!("{i}.shard"))).ok()
    }

    /// Keep a record if the current owner of the name signed it and it is not older than ours.
    fn accept(&self, node: &Shared, record: &SiteRecord) -> Result<bool, String> {
        let label = normalize_domain_path(&record.name)?;
        if record.name != format!("{label}.vey") || !root_ok(&record.root) {
            return Err("site record: bad name or content id".into());
        }
        let owner = owner_of(node, &label).filter(|o| o.active).ok_or("the name is not registered")?;
        record.verify(&self.chain_id, &record.name, &owner.current)?;
        let mut records = self.records.lock().unwrap();
        match records.get(&record.name) {
            Some(old) if old == record => return Ok(false),
            // an older record loses only while its signer still owns the name
            Some(old) if old.seq >= record.seq && old.verify(&self.chain_id, &old.name, &owner.current).is_ok() => return Err("this node already has a newer record".into()),
            None if records.len() >= MAX_SITES => return Err("this node keeps no more sites".into()),
            _ => {}
        }
        let old = records.insert(record.name.clone(), record.clone());
        if let Some(old) = old.filter(|o| o.root != record.root && !records.values().any(|r| r.root == o.root)) {
            self.open.lock().unwrap().remove(&old.root);
            if root_ok(&old.root) {
                let _ = std::fs::remove_dir_all(self.content(&old.root));
            }
        }
        let bytes = serde_json::to_vec_pretty(&*records).map_err(|e| e.to_string())?;
        std::fs::write(self.dir.join("records.json"), bytes).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Names this operator will not show or host, one per line in `vey/refused.txt`. It changes only
    /// what this node does: ownership stays what the chain says, and other nodes decide for themselves.
    /// A line with only `*` turns website hosting off on this node.
    fn refused(&self, name: &str) -> bool {
        std::fs::read_to_string(self.dir.join("refused.txt")).is_ok_and(|t| t.lines().any(|l| l.trim() == "*" || vey::full_name(l.trim()).is_ok_and(|n| n == name)))
    }

    /// Store fragments of `record`; each must match the manifest the record names.
    fn keep(&self, record: &SiteRecord, m: &Manifest, shards: &[(usize, Vec<u8>)]) -> Result<(), String> {
        vey::check_manifest(m, record)?;
        let dir = self.content(&record.root);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("manifest.json"), serde_json::to_vec(m).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        for (i, d) in shards {
            m.verify_shard(*i, d, &m.proof(*i)).map_err(|e| e.to_string())?;
            std::fs::write(dir.join(format!("{i}.shard")), d).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Everyone this node can ask for records and fragments.
fn peers(net: &Net) -> Vec<String> {
    let mut v = net.trust.lock().unwrap().bootstrap();
    v.extend(net.peer_addrs());
    let mut seen = std::collections::BTreeSet::new();
    v.retain(|a| !a.starts_with("nat://") && seen.insert(a.clone()));
    v.truncate(16);
    v
}

fn fetch_manifest(peers: &[String], record: &SiteRecord) -> Option<Manifest> {
    peers.iter().find_map(|p| {
        let m: Manifest = get_json(p, &format!("/p2p/vey/manifest?root={}", record.root)).ok()?;
        vey::check_manifest(&m, record).ok().map(|_| m)
    })
}

/// Fragments out of `want`, at most `enough`. Each node is asked once what it holds, so a node that
/// is gone costs one failed connection and not one per fragment.
fn fetch_shards(peers: &[String], m: &Manifest, root: &str, want: &[usize], enough: usize) -> Vec<(usize, Vec<u8>)> {
    let mut got: Vec<(usize, Vec<u8>)> = Vec::new();
    for p in peers {
        if got.len() >= enough {
            break;
        }
        let Ok(have) = get_json::<Vec<usize>>(p, &format!("/p2p/vey/have?root={root}")) else { continue };
        for &i in want {
            if got.len() >= enough {
                break;
            }
            if !have.contains(&i) || got.iter().any(|(j, _)| *j == i) {
                continue;
            }
            let Ok(v) = get_json::<Value>(p, &format!("/p2p/vey/shard?root={root}&i={i}")) else { continue };
            let Some(d) = v["hex"].as_str().and_then(|h| hex::decode(h).ok()) else { continue };
            if m.verify_shard(i, &d, &m.proof(i)).is_ok() {
                got.push((i, d));
            }
        }
    }
    got
}

/// The site of `record`: own fragments first, then other nodes until enough are good.
fn gather(st: &Store, net: &Net, record: &SiteRecord) -> Result<Site, String> {
    if let Some(s) = st.open.lock().unwrap().get(&record.root) {
        return Ok(s.clone());
    }
    let others = peers(net);
    let m = st.manifest(&record.root).or_else(|| fetch_manifest(&others, record)).ok_or("no node has this site's fragment list")?;
    let mut have: Vec<(usize, Vec<u8>)> = (0..vey::TOTAL_SHARDS)
        .filter_map(|i| st.shard(&record.root, i).filter(|d| m.verify_shard(i, d, &m.proof(i)).is_ok()).map(|d| (i, d)))
        .collect();
    let local = have.len();
    let missing: Vec<usize> = (0..vey::TOTAL_SHARDS).filter(|i| !have.iter().any(|(j, _)| j == i)).collect();
    let need = vey::DATA_SHARDS.saturating_sub(have.len());
    have.extend(fetch_shards(&others, &m, &record.root, &missing, need));
    let got = have.len();
    let (files, _) = vey::open_site(record, &m, have)?;
    log(&net.name, &format!("vey: rebuilt {} from {got} fragments ({local} own)", record.name));
    let site: Site = Arc::new(files);
    let mut open = st.open.lock().unwrap();
    if open.len() >= OPEN_SITES {
        open.clear();
    }
    open.insert(record.root.clone(), site.clone());
    Ok(site)
}

/// The record for `name`: ours, or one another node has that the current owner signed.
fn find_record(st: &Store, node: &Shared, net: &Net, name: &str, owner: &str) -> Option<SiteRecord> {
    let good = |r: &SiteRecord| r.name == name && r.verify(&st.chain_id, name, owner).is_ok();
    if let Some(r) = st.record(name).filter(good) {
        return Some(r);
    }
    peers(net).iter().find_map(|p| {
        let all: Vec<SiteRecord> = get_json(p, "/p2p/vey/sites").ok()?;
        all.into_iter().find(good).filter(|r| st.accept(node, r).is_ok())
    })
}

fn sync_once(st: &Store, node: &Shared, net: &Net) {
    let others = peers(net);
    for p in &others {
        let Ok(all) = get_json::<Vec<SiteRecord>>(p, "/p2p/vey/sites") else { continue };
        for r in all.into_iter().take(MAX_SITES) {
            let _ = st.accept(node, &r);
        }
    }
    let records: Vec<SiteRecord> = st.records.lock().unwrap().values().cloned().collect();
    for r in &records {
        let Ok(root) = from_hex32(&r.root) else { continue };
        if st.refused(&r.name) {
            // the record stays (it is the owner's signed word), the files do not, unless another
            // name that is not refused has the same content
            if !records.iter().any(|x| x.root == r.root && !st.refused(&x.name)) {
                st.open.lock().unwrap().remove(&r.root);
                let _ = std::fs::remove_dir_all(st.content(&r.root));
            }
            continue;
        }
        // In a small network three fragments per node would leave a site short of the four it needs
        // (a site a lone node holds only 3 of could not be opened at all), so a node with few
        // neighbours keeps every fragment; a larger network spreads them.
        let want = if others.len() < SMALL_NETWORK {
            (0..vey::TOTAL_SHARDS).collect()
        } else {
            crate::holo::own_shards(&root, &net.node_id, vey::TOTAL_SHARDS, SHARDS_PER_NODE)
        };
        let missing: Vec<usize> = want.into_iter().filter(|&i| st.shard(&r.root, i).is_none()).collect();
        if missing.is_empty() {
            continue;
        }
        let Some(m) = st.manifest(&r.root).or_else(|| fetch_manifest(&others, &r)) else { continue };
        let got = fetch_shards(&others, &m, &r.root, &missing, missing.len());
        if !got.is_empty() && st.keep(&r, &m, &got).is_ok() {
            log(&net.name, &format!("vey: holding {} more fragment(s) of {}", got.len(), r.name));
        }
    }
}

pub fn start(node: Shared, net: Arc<Net>, data_dir: &Path, chain_id: String) {
    let dir = data_dir.join("vey");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let records = std::fs::read(dir.join("records.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let st = Arc::new(Store { dir, chain_id, records: Mutex::new(records), open: Default::default() });
    if STORE.set(st.clone()).is_err() {
        return;
    }
    let every = std::env::var("QV_VEY_SYNC_S").ok().and_then(|v| v.parse().ok()).unwrap_or(30u64).max(1);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(every));
        sync_once(&st, &node, &net);
    });
}

pub fn is_route(path: &str) -> bool {
    path.starts_with("/p2p/vey/") || path.starts_with("/g/")
}

pub fn handle(node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let Some(st) = STORE.get() else { return Response::error(503, "names are not ready yet") };
    if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
        if !net.guard.lock().unwrap().allow_up_to(&format!("vey:{who}"), now_ms(), PER_WINDOW) {
            return Response::error(429, "too many requests; slow down");
        }
    }
    if let Some(rest) = req.path.strip_prefix("/g/") {
        return gateway(st, node, net, req, rest);
    }
    let r = match (req.method.as_str(), &req.path["/p2p/vey/".len()..]) {
        ("GET", "resolve") => resolve(st, node, net, req),
        ("GET", "sites") => Response::json(&st.records.lock().unwrap().values().collect::<Vec<_>>()),
        ("GET", "resolvers") => {
            let me = net.node_id.clone();
            Response::json(&json!({"me": me, "resolvers": net.trust.lock().unwrap().bootstrap()}))
        }
        ("GET", "have") => {
            let root = req.q("root").unwrap_or("");
            Response::json(&(0..vey::TOTAL_SHARDS).filter(|&i| st.shard(root, i).is_some()).collect::<Vec<_>>())
        }
        ("GET", "manifest") => match req.q("root").and_then(|r| st.manifest(r)) {
            Some(m) => Response::json(&m),
            None => Response::error(404, "unknown content"),
        },
        ("GET", "shard") => {
            let i = req.q("i").and_then(|x| x.parse().ok());
            match req.q("root").zip(i).and_then(|(r, i)| st.shard(r, i).map(|d| (i, d))) {
                Some((i, d)) => Response::json(&json!({"i": i, "hex": hex::encode(d)})),
                None => Response::error(404, "fragment not held"),
            }
        }
        ("POST", "publish") => publish(st, node, net, req),
        _ => Response::error(404, "unknown name route"),
    };
    // public data, signed: any page may read it
    r.with_header("Access-Control-Allow-Origin", "*")
}

fn resolve(st: &Store, node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let Some(Ok(label)) = req.q("name").map(normalize_domain_path) else { return Response::error(400, "need ?name=<name>.vey&nonce=<random>") };
    let nonce = req.q("nonce").unwrap_or("").to_string();
    if nonce.len() > 64 {
        return Response::error(400, "nonce too long");
    }
    let name = format!("{label}.vey");
    let Some(o) = owner_of(node, &label) else { return Response::error(404, "name not registered") };
    let site = if o.active { find_record(st, node, net, &name, &o.current) } else { None };
    let body = Body {
        v: 1,
        chain_id: st.chain_id.clone(),
        name,
        nonce,
        height: o.height,
        tip: o.tip,
        owner: o.current,
        registered_owner: o.registered,
        registered_height: o.registered_height,
        expires_at_height: o.expires_at_height,
        active: o.active,
        site,
        proof: proof_of(node, &label, o.registered_height),
    };
    Response::json(&Answer::sign(&net.identity, &body))
}

fn publish(st: &Store, node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    if req.body.len() > MAX_PUBLISH {
        return Response::error(413, "site too large");
    }
    let Ok(p) = serde_json::from_slice::<Publish>(&req.body) else { return Response::error(400, "need {record, bundle}") };
    let done = (|| -> Result<(), String> {
        let bundle = hex::decode(&p.bundle).map_err(|_| "bundle is not hex".to_string())?;
        vey::unpack(&bundle)?;
        let (m, shards) = vey::split(&p.record.name, &bundle)?;
        vey::check_manifest(&m, &p.record)?;
        if st.refused(&p.record.name) {
            return Err("this node does not host this name".into());
        }
        st.accept(node, &p.record)?;
        st.keep(&p.record, &m, &shards.into_iter().enumerate().collect::<Vec<_>>())
    })();
    match done {
        Ok(()) => {
            log(&net.name, &format!("vey: published {} version {} ({} bytes)", p.record.name, p.record.seq, p.record.size));
            Response::json(&json!({"ok": true, "name": p.record.name, "root": p.record.root}))
        }
        Err(e) => Response::error(400, &e),
    }
}

fn gateway(st: &Store, node: &Shared, net: &Arc<Net>, req: &Request, rest: &str) -> Response {
    let (host_part, path) = rest.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((rest, None));
    let Ok(label) = normalize_domain_path(host_part) else { return Response::error(400, "not a .vey name") };
    let name = format!("{label}.vey");
    let Some(path) = path else { return Response::bytes(301, "text/plain", vec![]).with_header("Location", format!("{name}/")) };
    let path = if path.is_empty() || path.ends_with('/') { format!("{path}index.html") } else { path.to_string() };
    if st.refused(&name) {
        return Response::error(403, "this gateway does not serve this name");
    }
    let Some(o) = owner_of(node, &label).filter(|o| o.active) else { return Response::error(404, "name not registered") };
    let Some(record) = find_record(st, node, net, &name, &o.current) else { return Response::error(404, "no website published for this name") };
    let site = match gather(st, net, &record) {
        Ok(s) => s,
        Err(e) => return Response::error(503, &e),
    };
    let Some(f) = site.iter().find(|f| f.path == path) else { return Response::error(404, "no such page") };
    // The page runs in a sandbox with its own empty origin: it cannot read other sites, this node's
    // API or anything the browser stores, and it can load only its own files.
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    let host = if !host.is_empty() && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'-' | b'[' | b']')) { host } else { "invalid.invalid" };
    let mut own = format!("http://{host}/g/{name}/ https://{host}/g/{name}/");
    if st.chain_id != "veylon-mainnet" {
        // the test network is also reached under /testnet on a mainnet node's address
        own.push_str(&format!(" http://{host}/testnet/g/{name}/ https://{host}/testnet/g/{name}/"));
    }
    let csp = format!(
        "sandbox allow-scripts; default-src 'none'; script-src {own} 'unsafe-inline'; style-src {own} 'unsafe-inline'; img-src {own} data:; media-src {own} data:; font-src {own} data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    );
    let etag = format!("\"{}\"", record.root);
    let unchanged = req.headers.get("if-none-match").is_some_and(|v| *v == etag);
    let (status, body) = if unchanged { (304, vec![]) } else { (200, f.data.clone()) };
    Response::bytes(status, vey::content_type(&f.path), body)
        .with_header("ETag", etag)
        .with_header("Cache-Control", "public, max-age=30")
        .with_header("Content-Security-Policy", csp)
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header("X-Vey-Owner", o.current)
        .with_header("X-Vey-Content", record.root)
        // the sandboxed page has no origin of its own, so its fonts and modules need this
        .with_header("Access-Control-Allow-Origin", "*")
}

// ------------------------------------------------------------------ command line

#[derive(clap::Subcommand)]
pub enum VeyCmd {
    /// Put a website folder (with index.html) on your .vey name.
    Publish {
        folder: PathBuf,
        #[arg(long)]
        name: String,
        /// wallet key of the account that owns the name (stays on this computer)
        #[arg(long)]
        key: PathBuf,
        #[arg(long, required = true)]
        node: Vec<String>,
        #[arg(long, default_value = "veylon-mainnet")]
        chain: String,
    },
    /// Ask several nodes about a name, check every signature, and optionally download the site.
    Resolve {
        name: String,
        #[arg(long, required = true)]
        node: Vec<String>,
        /// independent nodes that must agree
        #[arg(long, default_value_t = 2)]
        need: usize,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "veylon-mainnet")]
        chain: String,
    },
}

fn read_folder(root: &Path, dir: &Path, out: &mut Vec<File>, size: &mut usize) -> Result<(), String> {
    for e in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let kind = e.file_type().map_err(|e| e.to_string())?;
        // hidden files and links stay on this computer
        if e.file_name().to_string_lossy().starts_with('.') || kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            read_folder(root, &e.path(), out, size)?;
            continue;
        }
        *size += e.metadata().map_err(|e| e.to_string())?.len() as usize;
        if *size > vey::MAX_BUNDLE || out.len() >= vey::MAX_FILES {
            return Err("the folder is too large for a .vey site (2 MB, 200 files)".into());
        }
        let path = e.path().strip_prefix(root).map_err(|e| e.to_string())?.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
        let data = std::fs::read(e.path()).map_err(|e| e.to_string())?;
        out.push(File { path, data });
    }
    Ok(())
}

pub fn run(cmd: VeyCmd) -> Result<(), String> {
    match cmd {
        VeyCmd::Publish { folder, name, key, node, chain } => {
            let name = vey::full_name(&name)?;
            let mut files = Vec::new();
            read_folder(&folder, &folder, &mut files, &mut 0)?;
            let count = files.len();
            let bundle = vey::pack(files)?;
            let (m, _) = vey::split(&name, &bundle)?;
            let key = veylon_crypto::keys::account_signing_key(&crate::config::read_seed(&key)?);
            let record = SiteRecord::sign(&key, &chain, &name, &m, now_ms(), now_ms());
            let body = Publish { record, bundle: hex::encode(&bundle) };
            println!("{name}: {count} files, {} bytes, content {}", bundle.len(), m.id_hex());
            let mut stored = 0;
            for n in &node {
                match veylon_net::post_json::<Value>(n, "/p2p/vey/publish", &body) {
                    Ok(_) => {
                        stored += 1;
                        println!("  stored by {n}");
                    }
                    Err(e) => println!("  refused by {n}: {e}"),
                }
            }
            if stored == 0 {
                return Err("no node accepted the site".into());
            }
        }
        VeyCmd::Resolve { name, node, need, out, chain } => {
            let name = vey::full_name(&name)?;
            let mut answers = Vec::new();
            for n in &node {
                let nonce = to_hex(&veylon_crypto::hash::random32())[..32].to_string();
                let got = get_json::<Answer>(n, &format!("/p2p/vey/resolve?name={name}&nonce={nonce}")).and_then(|a| a.verify(&chain, &name, &nonce));
                match got {
                    Ok(c) => {
                        println!("{n}: signed by node {}, owner {}{}", c.resolver_id, c.body.owner, if c.proven { ", registration signature checked" } else { "" });
                        answers.push(c);
                    }
                    Err(e) => println!("{n}: not accepted: {e}"),
                }
            }
            let best = vey::agree(&answers, need)?;
            println!("{name} belongs to {} (agreed by {} answer(s))", best.body.owner, answers.len());
            let Some(record) = &best.body.site else {
                println!("no website published for this name");
                return Ok(());
            };
            println!("site version {}, content {}", record.seq, record.root);
            let Some(out) = out else { return Ok(()) };
            // fragments may sit on nodes the reader never named; whatever they send is checked anyway
            let mut holders = node.clone();
            for n in &node {
                if let Ok(v) = get_json::<Value>(n, "/p2p/vey/resolvers") {
                    holders.extend(v["resolvers"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)));
                }
                if let Ok(v) = get_json::<Value>(n, "/p2p/pow/status") {
                    holders.extend(v["peers"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)));
                }
            }
            let mut seen = std::collections::BTreeSet::new();
            holders.retain(|a| !a.starts_with("nat://") && seen.insert(a.clone()));
            holders.truncate(32);
            let m = fetch_manifest(&holders, record).ok_or("no node gave a matching fragment list")?;
            let all: Vec<usize> = (0..vey::TOTAL_SHARDS).collect();
            let shards = fetch_shards(&holders, &m, &record.root, &all, vey::DATA_SHARDS);
            let (files, _) = vey::open_site(record, &m, shards)?;
            for f in &files {
                let path = out.join(&f.path);
                std::fs::create_dir_all(path.parent().unwrap_or(&out)).map_err(|e| e.to_string())?;
                std::fs::write(path, &f.data).map_err(|e| e.to_string())?;
            }
            println!("{} files written to {}", files.len(), out.display());
        }
    }
    Ok(())
}
