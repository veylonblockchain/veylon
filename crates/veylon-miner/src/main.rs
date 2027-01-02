//! Veylon Miner: standalone QV-RAM miner for rigs. Talks to a Veylon node over its HTTP API
//! (`/api/mining/template`, `/api/mining/state`, `/api/mining/submit`) — solo mining to your own
//! node. XMRig-style JSON config (veylon-miner.json) with CLI overrides.
//! Public pool with nothing to type: --pool auto (this computer's node, else a public one).
//! Pool mining: --pool <node-url> connects to a node that runs the built-in pool server
//! (veylon-node start --pool-enable): jobs from /pool/work, shares to /pool/submit, payouts directly in
//! the block coinbase (PPLNS). --light (cache only, no dataset) + --cpu-percent suit weak PCs,
//! Raspberry Pi and Android (Termux). The decentralized share chain (qvpool: invites) is joined by
//! the node itself: veylon-node mine --pool qvpool:...
#![forbid(unsafe_code)]
use clap::Parser;
use veylon_pow::ram::{Cache, Dataset, RamInput, RamParams, Source};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use veylon_types::pooljob::verify_pool_job;
use veylon_types::{PowBlock, Tx};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use veylon_pow::view::{self, ViewSync};

#[derive(Parser)]
#[command(name = "veylon-miner", version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("VEYLON_GIT_HASH"), ")"), about = "Veylon Miner (QV-RAM): solo to your node, or pool mining with --pool")]
struct Cli {
    /// JSON config file (written with defaults if missing)
    #[arg(long, short, default_value = "veylon-miner.json")]
    config: String,
    /// node API, e.g. http://127.0.0.1:8545
    #[arg(long, short)]
    url: Option<String>,
    /// payout address (vey1...)
    #[arg(long, short)]
    address: Option<String>,
    /// pool mode: `auto` = the public pool of the network (no address needed), or the URL of a node
    #[arg(long)]
    pool: Option<String>,
    /// your name for this machine, e.g. "laptop": your wallet history shows which machine mined each reward
    #[arg(long, short, alias = "name")]
    worker: Option<String>,
    /// mine in a private invite pool: its id from the Pools page (you must be a member)
    #[arg(long)]
    pool_id: Option<String>,
    /// access key of a private pool (the operator gives it to you; or set VEYLON_POOL_KEY)
    #[arg(long)]
    pool_key: Option<String>,
    /// accept pool jobs without checking that the block pays you (NOT recommended)
    #[arg(long)]
    pool_trust: bool,
    /// stop after N seconds (0 = run forever; for tests and scheduled runs)
    #[arg(long, default_value_t = 0)]
    duration: u64,
    #[arg(long, short)]
    threads: Option<usize>,
    /// 1-100: duty cycle per thread (lower = cooler / quieter)
    #[arg(long)]
    cpu_percent: Option<u64>,
    /// light mode: no 2 GiB dataset (≈20x slower; for low-RAM test machines)
    #[arg(long)]
    light: bool,
    /// print stats every N seconds
    #[arg(long)]
    print_time: Option<u64>,
    /// write the effective config to --config and exit
    #[arg(long)]
    save_config: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    url: String,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    worker: String,
    #[serde(default)]
    pool_key: String,
    #[serde(default)]
    pool_id: String,
    #[serde(default)]
    pool_trust: bool,
    address: String,
    threads: usize,
    cpu_percent: u64,
    light: bool,
    print_time: u64,
}

impl Default for Config {
    fn default() -> Self {
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
        Config { url: DEFAULT_URL.into(), pool: String::new(), worker: String::new(), pool_key: String::new(), pool_id: String::new(), pool_trust: false, address: String::new(), threads: (n / 2).max(1), cpu_percent: 100, light: false, print_time: 30 }
    }
}

struct Job {
    gen: u64,
    block: Value,
    pre: [u8; 32],
    difficulty: u64,
    height: u64,
    input: Arc<RamInput>,
    params: RamParams,
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    let v = hex::decode(s).map_err(|e| e.to_string())?;
    v.try_into().map_err(|_| "need 32 bytes".to_string())
}

fn split(url: &str) -> Result<(String, String), String> {
    let u = url.trim_end_matches('/');
    if let Some(rest) = u.strip_prefix("https://") {
        return Ok((format!("https://{}", rest.split('/').next().unwrap_or(rest)), String::new()));
    }
    let rest = u.strip_prefix("http://").unwrap_or(u);
    Ok((rest.split('/').next().unwrap_or(rest).to_string(), String::new()))
}

fn get(host: &str, path: &str) -> Result<Value, String> {
    get_within(host, path, Duration::from_secs(30))
}

fn get_within(host: &str, path: &str, timeout: Duration) -> Result<Value, String> {
    let (st, body) = veylon_net::request(host, "GET", path, None, timeout)?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("{path}: {e}"))?;
    if st != 200 {
        // the pool's own words first (for example "the pool owner must approve your address first"), without the long address in the path
        return Err(format!("{} (HTTP {st}, {})", v["error"].as_str().unwrap_or("no reason given"), path.split('?').next().unwrap_or(path)));
    }
    Ok(v)
}

/// The state view kept between two runs, next to the config file: a restart downloads only what is new.
fn load_view(file: &Path) -> ViewSync {
    let bytes = std::fs::read(file).unwrap_or_default();
    // a file cut short is still the start of the list, and the id of the view is checked either way
    ViewSync::with(bytes.chunks_exact(32).map(|c| c.try_into().unwrap()).collect())
}

/// Bring the held view up to the one the node works with: only the entries added since are downloaded.
/// What already arrived is kept when a request fails, so a slow or cut download continues where it stopped.
fn sync_state(host: &str, held: &mut ViewSync, file: &Path) -> Result<(String, Arc<Vec<[u8; 32]>>), String> {
    let started = Instant::now();
    let had = held.len();
    loop {
        let (st, body) = veylon_net::request(host, "GET", &format!("/api/mining/state?{}", held.query()), None, Duration::from_secs(60))?;
        if st != 200 {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            return Err(format!("{} (HTTP {st}, /api/mining/state)", v["error"].as_str().unwrap_or("no reason given")));
        }
        let done = match view::decode(&body) {
            Some(part) => {
                let (id, total) = (part.id, part.total);
                let list = held.part(part)?;
                if list.is_none() {
                    log(&format!("downloading the chain state the miner needs: {:.1} of {:.1} MB", held.len() as f64 * 32e-6, total as f64 * 32e-6));
                }
                list.map(|l| (id, l))
            }
            // a node that does not send parts: the whole list as JSON
            None => {
                let v: Value = serde_json::from_slice(&body).map_err(|e| format!("/api/mining/state: {e}"))?;
                let id = hex32(v["state_id"].as_str().unwrap_or(""))?;
                let list = v["state"].as_array().ok_or("bad state")?.iter().map(|x| hex32(x.as_str().unwrap_or(""))).collect::<Result<Vec<_>, _>>()?;
                Some((id, held.whole(&id, list)?))
            }
        };
        if let Some((id, list)) = done {
            if list.len() > had + view::CHUNK {
                log(&format!("chain state ready: {:.1} MB in {:.1?}", list.len() as f64 * 32e-6, started.elapsed()));
            }
            let _ = std::fs::write(file, list.concat());
            return Ok((hex::encode(id), Arc::new(list)));
        }
    }
}

const DEFAULT_URL: &str = "http://127.0.0.1:8545";
/// Where the main network node of this computer usually listens.
const LOCAL_NODE: &str = "127.0.0.1:9545";
/// `--pool auto`: the published lists of public nodes of the main network.
const SEED_LISTS: &[&str] = &[
    "https://aegisai-sol.github.io/veylon-site/seeds-mainnet.json",
    "https://raw.githubusercontent.com/aegisai-sol/veylon-site/main/seeds-mainnet.json",
];
/// A node this many blocks behind another one is not working on the newest block.
const BEHIND: u64 = 6;
const LOOK_AGAIN: Duration = Duration::from_secs(120);

/// The nodes of this computer: the one given with --url, then the usual main network port.
fn own_nodes(url: &str) -> Vec<String> {
    let mut v = vec![];
    if url != DEFAULT_URL {
        if let Ok((h, _)) = split(url) {
            v.push(h);
        }
    }
    if !v.iter().any(|h| h == LOCAL_NODE) {
        v.push(LOCAL_NODE.to_string());
    }
    v
}

/// The public nodes named in the published list (HTTPS only).
fn doors_in(list: &Value) -> Vec<String> {
    list["endpoints"].as_array().map(|a| a.iter().filter_map(Value::as_str).filter(|x| x.starts_with("https://")).take(32).map(str::to_string).collect()).unwrap_or_default()
}

fn public_doors() -> Vec<String> {
    for list in SEED_LISTS {
        let found = get_within(list, "", Duration::from_secs(20)).map(|v| doors_in(&v)).unwrap_or_default();
        if !found.is_empty() {
            return found;
        }
    }
    vec![]
}

/// Height of the public pool at `host`; None when it does not answer or serves no public pool.
fn public_pool_height(host: &str) -> Option<u64> {
    let v = get_within(host, "/api/pool", Duration::from_secs(8)).ok()?;
    (v["enabled"] == true && v["network_pool"] == true).then(|| v["height"].as_u64().unwrap_or(0))
}

/// Which of the nodes that answer is asked for jobs: the first one (this computer's node comes first)
/// that is not behind the newest. `failed` is taken only when nothing else answers.
fn choose(up: &[(String, u64)], failed: Option<&str>) -> Option<String> {
    let usable = |x: &&(String, u64)| Some(x.0.as_str()) != failed;
    match up.iter().filter(usable).map(|x| x.1).max() {
        Some(best) => up.iter().filter(usable).find(|x| x.1 + BEHIND >= best),
        None => up.first(),
    }
    .map(|x| x.0.clone())
}

fn find_public_pool(own: &[String], doors: &mut Vec<String>, failed: Option<&str>) -> Option<String> {
    if doors.is_empty() || failed.is_some() {
        let listed = public_doors();
        if !listed.is_empty() {
            *doors = listed;
        }
    }
    let n = doors.len();
    // different miners start at different doors, so they do not all load the same one
    let start = std::process::id() as usize % n.max(1);
    let order = own.iter().chain((0..n).map(|i| &doors[(start + i) % n]));
    let up: Vec<(String, u64)> = order.filter_map(|h| public_pool_height(h).map(|x| (h.clone(), x))).collect();
    choose(&up, failed)
}

/// What the miner says about where its jobs come from (never an address of somebody's node).
fn via(own: &[String], host: &str) -> &'static str {
    if own.iter().any(|h| h == host) { "this computer's node" } else { "a public node" }
}

fn without_address(e: &str, host: &str) -> String {
    let bare = host.trim_start_matches("https://").trim_start_matches("http://");
    let name = bare.rsplit_once(':').map(|x| x.0).unwrap_or(bare);
    e.replace(host, "the node").replace(bare, "the node").replace(name, "the node")
}

fn log(m: &str) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    println!("[{:02}:{:02}:{:02} UTC] {m}", (t / 3600) % 24, (t / 60) % 60, t % 60);
}

fn main() {
    let cli = Cli::parse();
    let mut cfg: Config = std::fs::read(&cli.config).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if let Some(v) = cli.url { cfg.url = v }
    if let Some(v) = cli.address { cfg.address = v }
    if let Some(v) = cli.pool { cfg.pool = v }
    if let Some(v) = cli.worker { cfg.worker = v }
    if let Some(v) = cli.pool_id { cfg.pool_id = v.trim().to_string() }
    if !cfg.pool_id.is_empty() && cfg.pool.is_empty() { cfg.pool = "auto".into() }
    let key_from_env = cli.pool_key.is_none() && std::env::var("VEYLON_POOL_KEY").is_ok();
    if let Some(v) = cli.pool_key.or_else(|| std::env::var("VEYLON_POOL_KEY").ok()) { cfg.pool_key = v }
    cfg.pool_trust |= cli.pool_trust;
    if let Some(v) = cli.threads { cfg.threads = v.max(1) }
    if let Some(v) = cli.cpu_percent { cfg.cpu_percent = v.clamp(1, 100) }
    if let Some(v) = cli.print_time { cfg.print_time = v.max(1) }
    cfg.light |= cli.light;
    if cli.save_config || !std::path::Path::new(&cli.config).exists() {
        // a pool key that arrived in the environment is used, never written to disk
        let mut saved = cfg.clone();
        if key_from_env { saved.pool_key = String::new(); }
        let _ = std::fs::write(&cli.config, serde_json::to_string_pretty(&saved).unwrap());
        if cli.save_config {
            println!("wrote {}", cli.config);
            return;
        }
    }
    if cli.duration > 0 {
        let d = cli.duration;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(d));
            log(&format!("--duration {d}s reached: exiting  (shares accepted {}, rejected {}, blocks {})", P_ACC.load(Ordering::Relaxed), P_REJ.load(Ordering::Relaxed), P_BLK.load(Ordering::Relaxed)));
            std::process::exit(0);
        });
    }
    let held = Path::new(&cli.config).with_extension("state");
    let r = if cfg.pool.is_empty() { run(cfg, &held) } else { run_pool(cfg, &held) };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cfg: Config, view_file: &Path) -> Result<(), String> {
    let (host, _) = split(&cfg.url)?;
    if cfg.address.is_empty() {
        return Err("no payout address: set \"address\" in veylon-miner.json or pass --address vey1...".into());
    }
    let st = get(&host, "/api/status")?;
    log(&format!("Veylon Miner v{} -> node {} ({}, height {})", env!("CARGO_PKG_VERSION"), cfg.url, st["chain_id"].as_str().unwrap_or("?"), st["height"]));
    log(&format!("threads {}  cpu {}%  mode {}  payout {}", cfg.threads, cfg.cpu_percent, if cfg.light { "light" } else { "fast (dataset)" }, &cfg.address[..cfg.address.len().min(24)]));
    let job: Arc<RwLock<Option<Arc<Job>>>> = Arc::new(RwLock::new(None));
    let hashes = Arc::new(AtomicU64::new(0));
    let found = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    for i in 0..cfg.threads {
        let (job, hashes, found, accepted, host, pct, address) = (job.clone(), hashes.clone(), found.clone(), accepted.clone(), host.clone(), cfg.cpu_percent, cfg.address.clone());
        std::thread::spawn(move || worker(i as u64, job, hashes, found, accepted, host, pct, address));
    }
    let mut gen = 0u64;
    let mut seed = [0u8; 32];
    let mut source: Option<Arc<Source>> = None;
    let mut state_id = String::new();
    let mut state: Arc<Vec<[u8; 32]>> = Arc::new(vec![]);
    let mut held = load_view(view_file);
    let mut last_print = Instant::now();
    let mut last_h = 0u64;
    let mut last_tip = String::new();
    loop {
        match get(&host, &format!("/api/mining/template?address={}&name={}", cfg.address, enc(&cfg.worker))) {
            Ok(t) => {
                let rp: RamParams = serde_json::from_value(t["pow"]["ram"].clone()).map_err(|_| "node is not a QV-RAM chain")?;
                let s = hex32(t["ram_seed"].as_str().ok_or("template without ram_seed (node too old?)")?)?;
                if source.is_none() || s != seed {
                    *job.write().unwrap() = None;
                    drop(source.take()); // free the old epoch's dataset first
                    let tt = Instant::now();
                    let c = Cache::new(&s, &rp);
                    let src = if cfg.light {
                        Source::Light(Arc::new(c))
                    } else {
                        log(&format!("building {} MiB dataset for epoch {}...", rp.dataset_mib, hex::encode(&s[..4])));
                        Source::Full(Arc::new(Dataset::new(&c, &rp, cfg.threads.max(2))))
                    };
                    log(&format!("epoch {} ready in {:.1?}", hex::encode(&s[..4]), tt.elapsed()));
                    source = Some(Arc::new(src));
                    seed = s;
                }
                let sid = t["state_id"].as_str().unwrap_or("").to_string();
                if sid != state_id {
                    // the job was made before the download: ask for a fresh one afterwards
                    match sync_state(&host, &mut held, view_file) {
                        Ok((id, list)) => {
                            (state_id, state) = (id, list);
                            if state_id != sid {
                                std::thread::sleep(Duration::from_millis(300));
                            }
                        }
                        Err(e) => {
                            log(&format!("no chain state yet: {e} (retrying)"));
                            std::thread::sleep(Duration::from_secs(2));
                        }
                    }
                    continue;
                }
                let tip = t["block"]["header"]["parent"].to_string();
                let height = t["height"].as_u64().unwrap_or(0);
                if tip != last_tip {
                    log(&format!("new job: height {height}  difficulty {}", t["difficulty"]));
                    last_tip = tip;
                }
                gen += 1;
                let j = Job {
                    gen,
                    pre: hex32(t["pre_hash"].as_str().unwrap_or(""))?,
                    difficulty: t["difficulty"].as_u64().unwrap_or(u64::MAX),
                    height,
                    block: t["block"].clone(),
                    input: Arc::new(RamInput { src: source.clone().unwrap(), state: state.clone() }),
                    params: rp,
                };
                *job.write().unwrap() = Some(Arc::new(j));
            }
            Err(e) => {
                log(&format!("node not reachable / no job: {e} (retrying)"));
                *job.write().unwrap() = None;
            }
        }
        if let Some(next) = job.read().unwrap().as_ref().map(|j| j.height) {
            recheck(&host, next, &accepted);
        }
        if last_print.elapsed().as_secs() >= cfg.print_time {
            let h = hashes.load(Ordering::Relaxed);
            log(&format!("speed {:.0} H/s   found {}   accepted {}   lost {}   earned {} VEY", (h - last_h) as f64 / last_print.elapsed().as_secs_f64(), found.load(Ordering::Relaxed), accepted.load(Ordering::Relaxed), LOST.load(Ordering::Relaxed), vey(EARNED.load(Ordering::Relaxed))));
            last_h = h;
            last_print = Instant::now();
        }
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

static SOLVED: AtomicU64 = AtomicU64::new(0);

/// A solved block pays only while it is part of the chain: two miners can solve the same height at
/// nearly the same moment and only one of the two blocks stays. `accepted` counts the blocks that are
/// in the chain, LOST the ones that are not, EARNED the reward of the accepted ones (base units).
static LOST: AtomicU64 = AtomicU64::new(0);
static EARNED: AtomicU64 = AtomicU64::new(0);
static SENT: Mutex<Vec<Sent>> = Mutex::new(Vec::new());
/// Look a sent block up again when this many blocks were built after its height.
const SETTLE: u64 = 6;

struct Sent {
    height: u64,
    id: String,
    reward: u64,
    counted: bool,
}

/// The node's answer to a submitted block: is it on the chain now?
fn on_chain(result: &str) -> bool {
    result == "Tip" || result.starts_with("Reorg")
}

/// Block id and the whole coinbase (reward and fees) of a solved block.
fn id_and_reward(block: &Value) -> (String, u64) {
    let Ok(b) = serde_json::from_value::<PowBlock>(block.clone()) else { return (String::new(), 0) };
    let reward = match b.txs.last() {
        Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(),
        _ => 0,
    };
    (veylon_crypto::hash::to_hex(&b.header.hash()), reward)
}

fn vey(base: u64) -> String {
    let s = format!("{}.{:09}", base / 1_000_000_000, base % 1_000_000_000);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn short(a: &str) -> String {
    format!("{}…{}", a.get(..12).unwrap_or(a), a.get(a.len().saturating_sub(6)..).unwrap_or(""))
}

/// Count one submitted block and remember it for the later look.
fn settle(sent: Sent, accepted: &AtomicU64) {
    if sent.counted {
        accepted.fetch_add(1, Ordering::Relaxed);
        EARNED.fetch_add(sent.reward, Ordering::Relaxed);
    } else {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
    if !sent.id.is_empty() {
        SENT.lock().unwrap().push(sent);
    }
}

/// The chain has moved on: ask which block stayed at the heights we sent a block for, and correct the counts.
fn recheck(host: &str, next_height: u64, accepted: &AtomicU64) {
    let due: Vec<Sent> = {
        let mut all = SENT.lock().unwrap();
        let (due, keep) = std::mem::take(&mut *all).into_iter().partition(|s| next_height > s.height + SETTLE);
        *all = keep;
        due
    };
    for s in due {
        let Ok(b) = get(host, &format!("/api/block/{}", s.height)) else {
            SENT.lock().unwrap().push(s); // ask again at the next round
            continue;
        };
        let stayed = b["hash"].as_str() == Some(s.id.as_str());
        if s.counted && !stayed {
            accepted.fetch_sub(1, Ordering::Relaxed);
            EARNED.fetch_sub(s.reward, Ordering::Relaxed);
            LOST.fetch_add(1, Ordering::Relaxed);
            log(&format!("block at height {} was replaced by another one: it pays nothing", s.height));
        } else if !s.counted && stayed {
            accepted.fetch_add(1, Ordering::Relaxed);
            EARNED.fetch_add(s.reward, Ordering::Relaxed);
            LOST.fetch_sub(1, Ordering::Relaxed);
            log(&format!("BLOCK FOUND at height {}: it stayed in the chain after all, {} VEY", s.height, vey(s.reward)));
        }
    }
}

fn worker(idx: u64, job: Arc<RwLock<Option<Arc<Job>>>>, hashes: Arc<AtomicU64>, found: Arc<AtomicU64>, accepted: Arc<AtomicU64>, host: String, pct: u64, address: String) {
    let mut nonce: u64 = (idx << 48) ^ ((std::process::id() as u64) << 32) ^ Instant::now().elapsed().subsec_nanos() as u64;
    let mut done_gen = 0u64;
    loop {
        let Some(j) = job.read().unwrap().clone() else {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        if j.gen == done_gen {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        loop {
            let tb = Instant::now();
            for _ in 0..8 {
                nonce = nonce.wrapping_add(1);
                let h = veylon_pow::ram::hash(&j.params, &j.input, &j.pre, nonce);
                if veylon_pow::meets(&h, j.difficulty) && SOLVED.swap(j.gen, Ordering::SeqCst) != j.gen {
                    found.fetch_add(1, Ordering::Relaxed);
                    let mut b = j.block.clone();
                    b["header"]["nonce"] = json!(nonce);
                    let (id, reward) = id_and_reward(&b);
                    let body = serde_json::to_vec(&json!({"block": b})).unwrap();
                    match veylon_net::request(&host, "POST", "/api/mining/submit", Some(&body), Duration::from_secs(30)) {
                        Ok((200, r)) => {
                            let result = serde_json::from_slice::<Value>(&r).ok().and_then(|v| v["result"].as_str().map(str::to_string)).unwrap_or_default();
                            let counted = on_chain(&result);
                            if counted {
                                log(&format!("BLOCK FOUND at height {}: {} VEY to {}", j.height, vey(reward), short(&address)));
                            } else {
                                log(&format!("block at height {} lost: another block was there first, this one pays nothing ({result})", j.height));
                            }
                            settle(Sent { height: j.height, id, reward, counted }, &accepted);
                        }
                        Ok((_, r)) => {
                            LOST.fetch_add(1, Ordering::Relaxed);
                            log(&format!("block at height {} rejected: {}", j.height, String::from_utf8_lossy(&r)));
                        }
                        Err(e) => {
                            LOST.fetch_add(1, Ordering::Relaxed);
                            log(&format!("submit failed: {e}"));
                        }
                    }
                    done_gen = j.gen; // wait for the next template
                    break;
                }
            }
            hashes.fetch_add(8, Ordering::Relaxed);
            if done_gen == j.gen {
                break;
            }
            if pct < 100 {
                std::thread::sleep(tb.elapsed() * (100 - pct) as u32 / pct as u32);
            }
            if SOLVED.load(Ordering::Relaxed) == j.gen || job.read().unwrap().as_ref().map(|x| x.gen) != Some(j.gen) {
                done_gen = j.gen.max(done_gen);
                break;
            }
        }
    }
}

// ------------------------------------------------------------------------------------- pool mode

static P_ACC: AtomicU64 = AtomicU64::new(0);
static P_REJ: AtomicU64 = AtomicU64::new(0);
static P_BLK: AtomicU64 = AtomicU64::new(0);

struct PoolJob {
    /// the node that made this job: its shares go back there
    host: String,
    gen: u64,
    job_id: String,
    pre: [u8; 32],
    share_diff: u64,
    height: u64,
    /// the block this job builds on, as the node wrote it
    parent: Option<String>,
    input: Arc<RamInput>,
    params: RamParams,
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn run_pool(cfg: Config, view_file: &Path) -> Result<(), String> {
    if cfg.address.is_empty() {
        return Err("no payout address: pass --address vey1...".into());
    }
    let auto = cfg.pool.eq_ignore_ascii_case("auto");
    let own = own_nodes(&cfg.url);
    let mut doors: Vec<String> = vec![];
    let mut host = if auto {
        loop {
            if let Some(h) = find_public_pool(&own, &mut doors, None) {
                break h;
            }
            log("the public pool does not answer yet: looking again in 10 s");
            std::thread::sleep(Duration::from_secs(10));
        }
    } else {
        split(&cfg.pool)?.0
    };
    let worker = if cfg.worker.is_empty() { "default".to_string() } else { cfg.worker.clone() };
    let st = get(&host, "/api/pool")?;
    if st["enabled"].as_bool() != Some(true) {
        return Err(format!("{}: pool server disabled on this node (the operator starts it with: veylon-node start --pool-enable)", cfg.pool));
    }
    if auto {
        log(&format!("Veylon Miner v{} -> public pool through {}", env!("CARGO_PKG_VERSION"), via(&own, &host)));
    } else {
        log(&format!("Veylon Miner v{} -> pool {} at {}", env!("CARGO_PKG_VERSION"), st["pool_id"].as_str().unwrap_or("?"), cfg.pool));
    }
    log(&format!("worker {}  threads {}  cpu {}%  mode {}  payout {}", worker, cfg.threads, cfg.cpu_percent, if cfg.light { "light (cache only, low RAM)" } else { "fast (dataset)" }, &cfg.address[..cfg.address.len().min(24)]));
    let job: Arc<RwLock<Option<Arc<PoolJob>>>> = Arc::new(RwLock::new(None));
    let hashes = Arc::new(AtomicU64::new(0));
    for i in 0..cfg.threads {
        let (job, hashes, pct, addr, w, key) = (job.clone(), hashes.clone(), cfg.cpu_percent, cfg.address.clone(), worker.clone(), cfg.pool_key.clone());
        std::thread::spawn(move || pool_worker(i as u64, job, hashes, pct, addr, w, key));
    }
    let mut gen = 0u64;
    let mut seed = [0u8; 32];
    let mut source: Option<Arc<Source>> = None;
    let mut state_id = String::new();
    let mut state: Arc<Vec<[u8; 32]>> = Arc::new(vec![]);
    let mut held = load_view(view_file);
    let mut ask_again = false;
    let mut last_print = Instant::now();
    let mut last_log = Instant::now();
    let mut last_h = 0u64;
    let mut rate = 0f64;
    let mut last_height = 0u64;
    let mut last_pct = -1.0f64;
    let mut last_pct_log: Option<Instant> = None;
    let mut fails = 0u32;
    let mut last_look = Instant::now();
    loop {
        // the public pool is on every node: when this one stops answering or falls behind, take another
        if auto && (fails >= 2 || (!own.contains(&host) && last_look.elapsed() >= LOOK_AGAIN)) {
            last_look = Instant::now();
            if let Some(h) = find_public_pool(&own, &mut doors, (fails >= 2).then_some(host.as_str())) {
                if h != host {
                    log(&format!("switched to {}", if own.contains(&h) { "this computer's node" } else { "another public node" }));
                    host = h;
                    *job.write().unwrap() = None;
                }
            }
            fails = 0;
        }
        let q = format!("/pool/work?address={}&worker={}{}{}", enc(&cfg.address), enc(&worker), if rate > 0.0 { format!("&hashrate={rate:.2}") } else { String::new() }, if cfg.pool_key.is_empty() { String::new() } else { format!("&key={}", enc(&cfg.pool_key)) });
        let q = if cfg.pool_id.is_empty() { q } else { format!("{q}&pool={}", enc(&cfg.pool_id)) };
        let mut round = || -> Result<(), String> {
            let t = get(&host, &q)?;
            if auto && t["header"]["chain_id"] != "veylon-mainnet" {
                return Err("this node is not on the main network".into());
            }
            if !cfg.pool_trust {
                match verify_pool_job(&t, &cfg.address) {
                    Ok(pct) => {
                        // A share-bank pool pays the others from its ledger, so this number changes with every block:
                        // say it at most once a minute, and say what it means.
                        if last_pct_log.map_or(true, |t| t.elapsed() >= Duration::from_secs(60)) && (last_pct_log.is_none() || (pct - last_pct).abs() > 0.005) {
                            log(&format!("pool job checked: if you find this block, it pays your address {pct:.2}% of the reward and the rest goes to other pool members; the pool never holds the coins"));
                            last_pct = pct;
                            last_pct_log = Some(Instant::now());
                        }
                    }
                    Err(e) => {
                        let hint = if e.contains("cannot be checked") || e.contains("hidden (shielded)") { " (--pool-trust skips this check: use it only with a pool you fully trust)" } else { "" };
                        return Err(format!("REFUSED pool job: {e}{hint}"));
                    }
                }
            }
            let rp: RamParams = serde_json::from_value(t["ram"].clone()).map_err(|_| "pool node is not a QV-RAM chain")?;
            let s = hex32(t["ram_seed"].as_str().ok_or("job without ram_seed")?)?;
            if source.is_none() || s != seed {
                *job.write().unwrap() = None;
                drop(source.take());
                let tt = Instant::now();
                let c = Cache::new(&s, &rp);
                let src = if cfg.light {
                    Source::Light(Arc::new(c))
                } else {
                    log(&format!("building {} MiB dataset for epoch {}...", rp.dataset_mib, hex::encode(&s[..4])));
                    Source::Full(Arc::new(Dataset::new(&c, &rp, cfg.threads.max(2))))
                };
                log(&format!("epoch {} ready in {:.1?} ({} MiB {})", hex::encode(&s[..4]), tt.elapsed(), if cfg.light { rp.cache_mib } else { rp.dataset_mib }, if cfg.light { "light cache" } else { "dataset" }));
                source = Some(Arc::new(src));
                seed = s;
            }
            let sid = t["state_id"].as_str().unwrap_or("").to_string();
            if sid != state_id {
                let (id, list) = sync_state(&host, &mut held, view_file)?;
                // this job was made before the download and may be old by now: ask for a fresh one at once
                ask_again = id == sid;
                (state_id, state) = (id, list);
                return Ok(());
            }
            let height = t["height"].as_u64().unwrap_or(0);
            if height != last_height {
                log(&format!("new job: height {height}  network difficulty {}  share difficulty {}", t["network_difficulty"], t["share_difficulty"]));
                last_height = height;
            }
            gen += 1;
            let j = PoolJob {
                host: host.clone(),
                gen,
                job_id: t["job_id"].as_str().unwrap_or("").to_string(),
                pre: hex32(t["header_pre_hex"].as_str().unwrap_or(""))?,
                share_diff: t["share_difficulty"].as_u64().unwrap_or(u64::MAX),
                height,
                parent: t["parent"].as_str().map(str::to_string),
                input: Arc::new(RamInput { src: source.clone().unwrap(), state: state.clone() }),
                params: rp,
            };
            *job.write().unwrap() = Some(Arc::new(j));
            Ok(())
        };
        match round() {
            Ok(()) => fails = 0,
            Err(e) => {
                fails += 1;
                *job.write().unwrap() = None;
                let e = if auto { without_address(&e, &host) } else { e };
                log(&format!("pool not reachable / no job: {e} (retrying)"));
                if e.starts_with("REFUSED") {
                    std::thread::sleep(Duration::from_secs(10));
                }
            }
        }
        if std::mem::take(&mut ask_again) {
            continue;
        }
        let el = last_print.elapsed().as_secs_f64();
        if el >= 5.0 {
            let h = hashes.load(Ordering::Relaxed);
            rate = (h - last_h) as f64 / el;
            last_h = h;
            last_print = Instant::now();
        }
        if last_log.elapsed().as_secs() >= cfg.print_time.max(5) {
            last_log = Instant::now();
            log(&format!("speed {rate:.1} H/s   shares accepted {}  rejected {}   blocks {}", P_ACC.load(Ordering::Relaxed), P_REJ.load(Ordering::Relaxed), P_BLK.load(Ordering::Relaxed)));
        }
        let parent = job.read().unwrap().as_ref().and_then(|j| j.parent.clone());
        wait_for_tip(&host, parent.as_deref());
    }
}

/// Wait until it is worth asking for a new pool job: at once when the chain tip of the pool's node
/// moves (work on the old tip is refused as stale), otherwise after `JOB_REFRESH` for new
/// transactions and weights. Without a job, or with a node that does not say its tip, wait 3 s.
fn wait_for_tip(host: &str, parent: Option<&str>) {
    const LOOK: Duration = Duration::from_millis(700);
    const JOB_REFRESH: Duration = Duration::from_secs(12);
    let Some(parent) = parent else { return std::thread::sleep(Duration::from_secs(3)) };
    let since = Instant::now();
    while since.elapsed() < JOB_REFRESH {
        std::thread::sleep(LOOK);
        match get_within(host, "/p2p/pow/status", Duration::from_secs(5)).ok().and_then(|v| v["tip"].as_str().map(str::to_string)) {
            Some(tip) if tip == parent => {}
            Some(_) => return,
            None => return std::thread::sleep(Duration::from_secs(3).saturating_sub(since.elapsed())),
        }
    }
}

fn pool_worker(idx: u64, job: Arc<RwLock<Option<Arc<PoolJob>>>>, hashes: Arc<AtomicU64>, pct: u64, address: String, worker: String, key: String) {
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let mut nonce: u64 = (idx << 56) ^ ((std::process::id() as u64) << 36) ^ (seed & 0xf_ffff_ffff);
    loop {
        let Some(j) = job.read().unwrap().clone() else {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        let tb = Instant::now();
        for _ in 0..4 {
            nonce = nonce.wrapping_add(1);
            let h = veylon_pow::ram::hash(&j.params, &j.input, &j.pre, nonce);
            if veylon_pow::meets(&h, j.share_diff) {
                let mut sub = json!({"job_id": j.job_id, "address": address, "worker": worker, "nonce": nonce});
                if !key.is_empty() {
                    sub["key"] = json!(key);
                }
                let body = serde_json::to_vec(&sub).unwrap();
                match veylon_net::request(&j.host, "POST", "/pool/submit", Some(&body), Duration::from_secs(30)) {
                    Ok((200, r)) => {
                        let v: Value = serde_json::from_slice(&r).unwrap_or(json!({}));
                        if v["accepted"].as_bool() == Some(true) {
                            P_ACC.fetch_add(1, Ordering::Relaxed);
                            if v["block"].as_bool() == Some(true) {
                                P_BLK.fetch_add(1, Ordering::Relaxed);
                                log(&format!("BLOCK FOUND at height {} (hash {}) - coinbase paid to {} pool address(es)", v["height"], v["hash"].as_str().unwrap_or("").chars().take(16).collect::<String>(), v["payouts"].as_array().map(|a| a.len()).unwrap_or(0)));
                            } else {
                                log(&format!("share accepted (height {}, diff {})  total {}", j.height, v["share_difficulty"], P_ACC.load(Ordering::Relaxed)));
                            }
                        } else {
                            P_REJ.fetch_add(1, Ordering::Relaxed);
                            let e = v["error"].as_str().unwrap_or("rejected").to_string();
                            log(&format!("share rejected: {e}"));
                            if e.contains("stale") || e.contains("unknown") || e.contains("expired") {
                                let g = j.gen;
                                while job.read().unwrap().as_ref().map(|x| x.gen) == Some(g) {
                                    std::thread::sleep(Duration::from_millis(200));
                                }
                                break;
                            }
                        }
                    }
                    Ok((st, r)) => {
                        P_REJ.fetch_add(1, Ordering::Relaxed);
                        log(&format!("submit HTTP {st}: {}", String::from_utf8_lossy(&r)));
                    }
                    Err(e) => log(&format!("submit failed: {}", without_address(&e, &j.host))),
                }
            }
        }
        hashes.fetch_add(4, Ordering::Relaxed);
        if pct < 100 {
            std::thread::sleep(tb.elapsed() * (100 - pct) as u32 / pct as u32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_crypto::keys::{set_addr_net, AddrNet, Address};
    use veylon_types::{tx_root, Payout, PowHeader};
    use veylon_wallet_core::Wallet;

    fn job(pay: &[(&str, u64)], shown: &[(&str, u64)], other_tx: bool) -> Value {
        let ad = |a: &str| Address::decode_for(a, AddrNet::Mainnet).unwrap();
        let cb = Tx::Coinbase { height: 5, outputs: vec![], extra: vec![], payouts: pay.iter().map(|(a, x)| Payout { account: ad(a).account_id, amount: *x }).collect() };
        let mut txs = vec![];
        if other_tx {
            txs.push(Tx::Coinbase { height: 4, outputs: vec![], extra: vec![1], payouts: vec![] });
        }
        txs.push(cb.clone());
        let header = PowHeader { chain_id: "veylon-mainnet".into(), version: 1, height: 5, parent: [7; 32], tx_root: tx_root(&txs), timestamp_ms: 9, algo: 0, difficulty: 100, nonce: 0 };
        json!({"header": header, "header_pre_hex": veylon_crypto::hash::to_hex(&header.pre_hash()), "height": 5,
            "tx_hashes": txs.iter().map(|t| veylon_crypto::hash::to_hex(&t.hash())).collect::<Vec<_>>(), "coinbase": cb,
            "payouts": shown.iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>()})
    }

    #[test]
    fn the_public_pool_is_found_without_typing_an_address() {
        let n = |h: &str, x: u64| (h.to_string(), x);
        // this computer's node first, unless it is clearly behind
        assert_eq!(choose(&[n("own", 100), n("a", 103)], None).as_deref(), Some("own"));
        assert_eq!(choose(&[n("own", 50), n("a", 103), n("b", 104)], None).as_deref(), Some("a"));
        // a node that just failed is taken only when it is the only one
        assert_eq!(choose(&[n("a", 103), n("b", 101)], Some("a")).as_deref(), Some("b"));
        assert_eq!(choose(&[n("a", 103)], Some("a")).as_deref(), Some("a"));
        assert_eq!(choose(&[], None), None);
        assert_eq!(doors_in(&json!({"endpoints": ["https://x.example", "ws://y.example", 5]})), vec!["https://x.example".to_string()]);
        assert_eq!(own_nodes(DEFAULT_URL), vec![LOCAL_NODE.to_string()]);
        assert_eq!(own_nodes("http://127.0.0.1:9999"), vec!["127.0.0.1:9999".to_string(), LOCAL_NODE.to_string()]);
        assert_eq!(without_address("tls name x.example: refused", "https://x.example"), "tls name the node: refused");
    }

    #[test]
    fn only_a_block_on_the_chain_counts_as_paid() {
        assert!(on_chain("Tip"));
        assert!(on_chain("Reorg { depth: 1 }"));
        for lost in ["Side", "Duplicate", "Orphan", ""] {
            assert!(!on_chain(lost), "{lost}");
        }
        let accepted = AtomicU64::new(0);
        settle(Sent { height: 1, id: String::new(), reward: 3_360_000_000, counted: true }, &accepted);
        settle(Sent { height: 2, id: String::new(), reward: 3_360_000_000, counted: false }, &accepted);
        assert_eq!((accepted.load(Ordering::Relaxed), LOST.load(Ordering::Relaxed), EARNED.load(Ordering::Relaxed)), (1, 1, 3_360_000_000));
        assert_eq!(vey(3_360_000_000), "3.36");
        assert_eq!(vey(84_350_000_001), "84.350000001");
        assert_eq!(vey(7_000_000_000), "7");
        assert_eq!(vey(0), "0");
    }

    #[test]
    fn miner_checks_that_the_block_pays_him() {
        set_addr_net(AddrNet::Mainnet);
        let me = Wallet::generate().address().unwrap();
        let other = Wallet::generate().address().unwrap();
        let third = Wallet::generate().address().unwrap();
        let pay = [(me.as_str(), 300u64), (other.as_str(), 700)];
        // honest job
        let pct = verify_pool_job(&job(&pay, &pay, true), &me).unwrap();
        assert!((pct - 30.0).abs() < 1e-9, "{pct}");
        // the block pays someone else only
        let e = verify_pool_job(&job(&[(other.as_str(), 1000)], &[(other.as_str(), 1000)], false), &me).unwrap_err();
        assert!(e.contains("pays nothing to your address"), "{e}");
        // the pool shows a list that is not what the block pays
        let e = verify_pool_job(&job(&pay, &[(me.as_str(), 700), (other.as_str(), 300)], false), &me).unwrap_err();
        assert!(e.contains("not what the block pays"), "{e}");
        let e = verify_pool_job(&job(&pay, &[(me.as_str(), 300), (third.as_str(), 700)], false), &me).unwrap_err();
        assert!(e.contains("not what the block pays"), "{e}");
        // a coinbase swapped after the header was built
        let mut j = job(&pay, &pay, true);
        let fake = job(&[(other.as_str(), 1000)], &pay, false);
        j["coinbase"] = fake["coinbase"].clone();
        let e = verify_pool_job(&j, &me).unwrap_err();
        assert!(e.contains("not the one inside the block"), "{e}");
        // a header that is not the job
        let mut j = job(&pay, &pay, false);
        j["header_pre_hex"] = json!(veylon_crypto::hash::to_hex(&[1u8; 32]));
        assert!(verify_pool_job(&j, &me).unwrap_err().contains("does not match"));
        // old pool node without the header
        let mut j = job(&pay, &pay, false);
        j.as_object_mut().unwrap().remove("header");
        assert!(verify_pool_job(&j, &me).unwrap_err().contains("did not send the block header"));
        // hidden (shielded) payouts cannot be checked
        let e = verify_pool_job(&job(&[], &[], false), &me).unwrap_err();
        assert!(e.contains("hidden (shielded)"), "{e}");
    }
}
