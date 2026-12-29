//! Veylon Miner: standalone QV-RAM miner for rigs. Talks to a Veylon node over its HTTP API
//! (`/api/mining/template`, `/api/mining/state`, `/api/mining/submit`) — solo mining to your own
//! node. XMRig-style JSON config (veylon-miner.json) with CLI overrides.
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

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
    /// pool mode: URL of a node running the built-in pool server, e.g. http://127.0.0.1:8545 or https://pool.example.org
    #[arg(long)]
    pool: Option<String>,
    /// worker name shown on the pool dashboard (letters, digits, - _ .)
    #[arg(long, short)]
    worker: Option<String>,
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
        Config { url: "http://127.0.0.1:8545".into(), pool: String::new(), worker: String::new(), pool_key: String::new(), pool_trust: false, address: String::new(), threads: (n / 2).max(1), cpu_percent: 100, light: false, print_time: 30 }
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
    let (st, body) = veylon_net::request(host, "GET", path, None, Duration::from_secs(30))?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("{path}: {e}"))?;
    if st != 200 {
        // the pool's own words first (for example "the pool owner must approve your address first"), without the long address in the path
        return Err(format!("{} (HTTP {st}, {})", v["error"].as_str().unwrap_or("no reason given"), path.split('?').next().unwrap_or(path)));
    }
    Ok(v)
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
    if let Some(v) = cli.pool_key.or_else(|| std::env::var("VEYLON_POOL_KEY").ok()) { cfg.pool_key = v }
    cfg.pool_trust |= cli.pool_trust;
    if let Some(v) = cli.threads { cfg.threads = v.max(1) }
    if let Some(v) = cli.cpu_percent { cfg.cpu_percent = v.clamp(1, 100) }
    if let Some(v) = cli.print_time { cfg.print_time = v.max(1) }
    cfg.light |= cli.light;
    if cli.save_config || !std::path::Path::new(&cli.config).exists() {
        let _ = std::fs::write(&cli.config, serde_json::to_string_pretty(&cfg).unwrap());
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
    let r = if cfg.pool.is_empty() { run(cfg) } else { run_pool(cfg) };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cfg: Config) -> Result<(), String> {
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
        let (job, hashes, found, accepted, host, pct) = (job.clone(), hashes.clone(), found.clone(), accepted.clone(), host.clone(), cfg.cpu_percent);
        std::thread::spawn(move || worker(i as u64, job, hashes, found, accepted, host, pct));
    }
    let mut gen = 0u64;
    let mut seed = [0u8; 32];
    let mut source: Option<Arc<Source>> = None;
    let mut state_id = String::new();
    let mut state: Arc<Vec<[u8; 32]>> = Arc::new(vec![]);
    let mut last_print = Instant::now();
    let mut last_h = 0u64;
    let mut last_tip = String::new();
    loop {
        match get(&host, &format!("/api/mining/template?address={}", cfg.address)) {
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
                    let v = get(&host, "/api/mining/state")?;
                    if v["state_id"].as_str() == Some(&sid) {
                        state = Arc::new(v["state"].as_array().ok_or("bad state")?.iter().map(|x| hex32(x.as_str().unwrap_or(""))).collect::<Result<_, _>>()?);
                        state_id = sid;
                    } else {
                        std::thread::sleep(Duration::from_millis(300));
                        continue; // tip moved between the two calls: retry
                    }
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
        if last_print.elapsed().as_secs() >= cfg.print_time {
            let h = hashes.load(Ordering::Relaxed);
            log(&format!("speed {:.0} H/s   found {}   accepted {}", (h - last_h) as f64 / last_print.elapsed().as_secs_f64(), found.load(Ordering::Relaxed), accepted.load(Ordering::Relaxed)));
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

fn worker(idx: u64, job: Arc<RwLock<Option<Arc<Job>>>>, hashes: Arc<AtomicU64>, found: Arc<AtomicU64>, accepted: Arc<AtomicU64>, host: String, pct: u64) {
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
                    let body = serde_json::to_vec(&json!({"block": b})).unwrap();
                    match veylon_net::request(&host, "POST", "/api/mining/submit", Some(&body), Duration::from_secs(30)) {
                        Ok((200, r)) => {
                            accepted.fetch_add(1, Ordering::Relaxed);
                            log(&format!("BLOCK FOUND at height {} -> {}", j.height, String::from_utf8_lossy(&r)));
                        }
                        Ok((_, r)) => log(&format!("block at height {} rejected: {}", j.height, String::from_utf8_lossy(&r))),
                        Err(e) => log(&format!("submit failed: {e}")),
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
    gen: u64,
    job_id: String,
    pre: [u8; 32],
    share_diff: u64,
    height: u64,
    input: Arc<RamInput>,
    params: RamParams,
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Check that the job the pool handed out is the block it says: the header matches `header_pre_hex`,
/// the coinbase is the last transaction of the header's `tx_root`, it pays exactly the list the pool
/// shows, and it pays OUR address. Returns our share of the reward in percent. A pool that pays
/// shielded notes cannot be checked (the recipient is encrypted), so such a job is refused.
fn verify_pool_job(t: &Value, my_address: &str) -> Result<f64, String> {
    use veylon_crypto::keys::{AddrNet, Address};
    use veylon_types::{verify_tx_inclusion, PowHeader, Tx};
    let header: PowHeader = serde_json::from_value(t["header"].clone()).map_err(|_| "the pool did not send the block header: it cannot be checked (older pool node, or use --pool-trust)".to_string())?;
    if veylon_crypto::hash::to_hex(&header.pre_hash()) != t["header_pre_hex"].as_str().unwrap_or("") {
        return Err("the header does not match the job the pool wants you to mine".into());
    }
    if header.height != t["height"].as_u64().unwrap_or(u64::MAX) {
        return Err("the header height does not match the job".into());
    }
    let hashes: Vec<[u8; 32]> = t["tx_hashes"].as_array().ok_or("no transaction list")?.iter().map(|x| hex32(x.as_str().unwrap_or(""))).collect::<Result<_, _>>()?;
    if hashes.is_empty() || hashes.len() > 5000 {
        return Err("bad transaction list".into());
    }
    let cb: Tx = serde_json::from_value(t["coinbase"].clone()).map_err(|_| "no coinbase in the job".to_string())?;
    if !verify_tx_inclusion(&header.tx_root, &hashes, hashes.len() - 1, &cb.hash()) {
        return Err("the coinbase shown is not the one inside the block the pool wants you to mine".into());
    }
    let Tx::Coinbase { payouts, outputs, .. } = &cb else { return Err("last transaction is not a coinbase".into()) };
    if payouts.is_empty() || !outputs.is_empty() {
        return Err("this pool pays hidden (shielded) notes, so the miner cannot check that it pays you; ask the operator for public payouts, or use --pool-trust".into());
    }
    let mine = [AddrNet::Mainnet, AddrNet::Testnet].iter().find_map(|n| Address::decode_for(my_address, *n).ok()).ok_or("your payout address is not valid")?;
    let total: u128 = payouts.iter().map(|p| p.amount as u128).sum();
    let my: u128 = payouts.iter().filter(|p| p.account == mine.account_id).map(|p| p.amount as u128).sum();
    if my == 0 || total == 0 {
        return Err("the block pays nothing to your address".into());
    }
    // what the pool shows must be what the block pays
    let shown = t["payouts"].as_array().ok_or("no payout list")?;
    let mut a: Vec<(String, u64)> = vec![];
    for p in shown {
        let ad = [AddrNet::Mainnet, AddrNet::Testnet].iter().find_map(|n| Address::decode_for(p["address"].as_str().unwrap_or(""), *n).ok()).ok_or("the pool shows a payout address that is not valid")?;
        a.push((veylon_crypto::hash::to_hex(&ad.account_id), p["amount"].as_u64().unwrap_or(0)));
    }
    let mut b: Vec<(String, u64)> = payouts.iter().map(|p| (veylon_crypto::hash::to_hex(&p.account), p.amount)).collect();
    a.sort();
    b.sort();
    if a != b {
        return Err("the payouts the pool shows are not what the block pays".into());
    }
    Ok(my as f64 * 100.0 / total as f64)
}

fn run_pool(cfg: Config) -> Result<(), String> {
    let (host, _) = split(&cfg.pool)?;
    if cfg.address.is_empty() {
        return Err("no payout address: pass --address vey1...".into());
    }
    let worker = if cfg.worker.is_empty() { "default".to_string() } else { cfg.worker.clone() };
    let st = get(&host, "/api/pool")?;
    if st["enabled"].as_bool() != Some(true) {
        return Err(format!("{}: pool server disabled on this node (the operator starts it with: veylon-node start --pool-enable)", cfg.pool));
    }
    log(&format!("Veylon Miner v{} -> pool {} at {}", env!("CARGO_PKG_VERSION"), st["pool_id"].as_str().unwrap_or("?"), cfg.pool));
    log(&format!("worker {}  threads {}  cpu {}%  mode {}  payout {}", worker, cfg.threads, cfg.cpu_percent, if cfg.light { "light (cache only, low RAM)" } else { "fast (dataset)" }, &cfg.address[..cfg.address.len().min(24)]));
    let job: Arc<RwLock<Option<Arc<PoolJob>>>> = Arc::new(RwLock::new(None));
    let hashes = Arc::new(AtomicU64::new(0));
    for i in 0..cfg.threads {
        let (job, hashes, host, pct, addr, w, key) = (job.clone(), hashes.clone(), host.clone(), cfg.cpu_percent, cfg.address.clone(), worker.clone(), cfg.pool_key.clone());
        std::thread::spawn(move || pool_worker(i as u64, job, hashes, host, pct, addr, w, key));
    }
    let mut gen = 0u64;
    let mut seed = [0u8; 32];
    let mut source: Option<Arc<Source>> = None;
    let mut state_id = String::new();
    let mut state: Arc<Vec<[u8; 32]>> = Arc::new(vec![]);
    let mut last_print = Instant::now();
    let mut last_log = Instant::now();
    let mut last_h = 0u64;
    let mut rate = 0f64;
    let mut last_height = 0u64;
    let mut last_pct = -1.0f64;
    let mut last_pct_log: Option<Instant> = None;
    loop {
        let q = format!("/pool/work?address={}&worker={}{}{}", enc(&cfg.address), enc(&worker), if rate > 0.0 { format!("&hashrate={rate:.2}") } else { String::new() }, if cfg.pool_key.is_empty() { String::new() } else { format!("&key={}", enc(&cfg.pool_key)) });
        match get(&host, &q) {
            Ok(t) => {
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
                            log(&format!("REFUSED pool job: {e}"));
                            *job.write().unwrap() = None;
                            std::thread::sleep(Duration::from_secs(10));
                            continue;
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
                    let v = get(&host, "/api/mining/state")?;
                    if v["state_id"].as_str() == Some(&sid) {
                        state = Arc::new(v["state"].as_array().ok_or("bad state")?.iter().map(|x| hex32(x.as_str().unwrap_or(""))).collect::<Result<_, _>>()?);
                        state_id = sid;
                    } else {
                        std::thread::sleep(Duration::from_millis(300));
                        continue;
                    }
                }
                let height = t["height"].as_u64().unwrap_or(0);
                if height != last_height {
                    log(&format!("new job: height {height}  network difficulty {}  share difficulty {}", t["network_difficulty"], t["share_difficulty"]));
                    last_height = height;
                }
                gen += 1;
                let j = PoolJob {
                    gen,
                    job_id: t["job_id"].as_str().unwrap_or("").to_string(),
                    pre: hex32(t["header_pre_hex"].as_str().unwrap_or(""))?,
                    share_diff: t["share_difficulty"].as_u64().unwrap_or(u64::MAX),
                    height,
                    input: Arc::new(RamInput { src: source.clone().unwrap(), state: state.clone() }),
                    params: rp,
                };
                *job.write().unwrap() = Some(Arc::new(j));
            }
            Err(e) => {
                log(&format!("pool not reachable / no job: {e} (retrying)"));
                *job.write().unwrap() = None;
            }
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
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn pool_worker(idx: u64, job: Arc<RwLock<Option<Arc<PoolJob>>>>, hashes: Arc<AtomicU64>, host: String, pct: u64, address: String, worker: String, key: String) {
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
                match veylon_net::request(&host, "POST", "/pool/submit", Some(&body), Duration::from_secs(30)) {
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
                    Err(e) => log(&format!("submit failed: {e}")),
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
    use veylon_types::{tx_root, Payout, PowHeader, Tx};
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
