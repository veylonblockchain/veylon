//! testnet-v2 node: proof-of-work full node, built-in miner, decentralized pool member, RPC + local
//! web UI. Modes: full node (verify + relay, no mining), full node + mining, pool member.
//! A full node that does not mine earns nothing (like Bitcoin) but is what keeps the network honest.
use crate::config::split_url;
use crate::genesis_builder::now_ms;
use crate::p2p::{handle_hello, start_discovery, Net};
use veylon_chain::pool::{PoolParams, Share, ShareAdded, ShareChain};
use veylon_chain::poolledger::Ledger;
use veylon_chain::{Added, Checkpoint, PendingView, PowChain};
use veylon_crypto::hash::{from_hex32, to_hex, H256};
use veylon_crypto::keys::Address;
use veylon_net::{get_json, post_json, Request, Response};
use veylon_pow::Algo;
use veylon_types::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MiningConfig {
    #[serde(default)]
    pub enabled: bool,
    /// the owner's name for this machine ("laptop"), shown in his wallet history
    #[serde(default)]
    pub machine: String,
    /// payout address (vey1...)
    #[serde(default)]
    pub address: String,
    /// a person gave that address (--address, or typed on the web page); the program did not fill it in
    #[serde(default)]
    pub address_chosen: bool,
    #[serde(default = "one")]
    pub threads: usize,
    /// "cpu" | "gpu" | "both"  (the GPU algorithm is mined by the CPU reference code in this build)
    #[serde(default = "cpu")]
    pub algo: String,
    /// duty cycle per thread, 1..=100
    #[serde(default = "hundred")]
    pub cpu_percent: u64,
    /// Linux only: mine only while the 1-minute load average (minus our threads) is < 0.5
    #[serde(default)]
    pub only_when_idle: bool,
    /// Linux only: pause while a battery is discharging
    #[serde(default = "yes")]
    pub pause_on_battery: bool,
    /// BIP9-style signal bits to set in mined blocks
    #[serde(default)]
    pub signal_bits: u32,
    /// do not signal for the modules this release supports (vey1@ names on mainnet)
    #[serde(default)]
    pub no_auto_signal: bool,
    /// mine into this private pool (QIP-0044 id, hex) instead of alone
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<String>,
    /// fast payments: take the reward as one public balance instead of shielded notes
    /// (only has an effect once the chain rule is active; off on mainnet until released)
    #[serde(default)]
    pub public_payout: bool,
    /// QIP-0029: treasury proposal ids this miner approves in the blocks it mines; empty by default
    #[serde(default)]
    pub treasury_yes: Vec<u32>,
}

/// The address of the key that older versions made by themselves in the node folder, if it is there.
pub fn own_key_address(node_dir: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(node_dir.join("wallet.addr")).ok().map(|a| a.trim().to_string()).filter(|a| !a.is_empty())
}

/// Mainnet rewards never go to that key unless somebody asked for exactly that address.
pub fn unchosen_own_key(chain_id: &str, mining: &MiningConfig, node_dir: &std::path::Path) -> bool {
    chain_id.contains("mainnet") && !mining.address_chosen && own_key_address(node_dir).is_some_and(|a| a == mining.address)
}

impl Default for MiningConfig {
    fn default() -> Self {
        MiningConfig { enabled: false, machine: String::new(), address: String::new(), address_chosen: false, threads: 1, algo: "cpu".into(), cpu_percent: 100, only_when_idle: false, pause_on_battery: true, signal_bits: 0, no_auto_signal: false, public_payout: false, treasury_yes: vec![], pool_id: None }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolConfig {
    pub pool_id: String,
    #[serde(default = "ratio")]
    pub ratio: u64,
    #[serde(default = "window")]
    pub window: usize,
}

fn one() -> usize {
    1
}
fn cpu() -> String {
    "cpu".into()
}
fn hundred() -> u64 {
    100
}
fn yes() -> bool {
    true
}
fn ratio() -> u64 {
    20
}
fn window() -> usize {
    60
}
fn confs() -> u64 {
    3
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowConfig {
    #[serde(default = "pow_mode")]
    pub consensus: String,
    pub name: String,
    pub data_dir: PathBuf,
    pub genesis: PathBuf,
    #[serde(default = "rpc_default")]
    pub rpc_listen: String,
    /// public ws(s) URL of this node if it accepts inbound connections; otherwise nat://<name>
    #[serde(default)]
    pub p2p_external: Option<String>,
    #[serde(default)]
    pub bootnodes: Vec<String>,
    /// HTTPS JSON seed lists (hints only)
    #[serde(default)]
    pub seed_urls: Vec<String>,
    #[serde(default)]
    pub web_root: Option<PathBuf>,
    #[serde(default = "yes")]
    pub cors: bool,
    /// wallets only see blocks with at least this many confirmations (reorg safety)
    #[serde(default = "confs")]
    pub scan_confirmations: u64,
    #[serde(default)]
    pub mining: MiningConfig,
    /// pause mining while isolated, behind or forked (on by default on mainnet and testnet)
    #[serde(default)]
    pub guard: crate::guard::GuardConfig,
    #[serde(default)]
    pub pool: Option<PoolConfig>,
    /// optional built-in pool server for external workers (absent = disabled, the default)
    #[serde(default)]
    pub pool_server: Option<crate::poolsrv::PoolServerConfig>,
    /// every full node serves the public pool without any setting; true = the operator turned it off
    /// (`--no-pool`)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_public_pool: bool,
    #[serde(default)]
    pub checkpoints: Vec<Checkpoint>,
    /// check the signed release manifest once a day and LOG if an update exists (never installs)
    #[serde(default = "yes")]
    pub update_check: bool,
    /// install a newer signed release by itself (mainnet only; needs `update_check`): download, verify the
    /// signed SHA-256, test the new program, swap, restart. `false` = only tell the operator.
    #[serde(default = "yes")]
    pub auto_update: bool,
    /// T6 holographic N-of-K archive storage (absent = disabled)
    #[serde(default)]
    pub storage: Option<crate::holo::HoloConfig>,
    /// T6 block storage mode: "archive" (default, keep every body) | "pruned" | "light"
    #[serde(default)]
    pub storage_mode: Option<String>,
    /// pruned mode: number of most recent full block bodies kept (default 2048)
    #[serde(default)]
    pub prune_keep_blocks: Option<u64>,
    /// extra listener that serves ONLY the peer protocol (/p2p/*), so any node can be a public
    /// entry point without exposing its wallet/mining API. Set p2p_external to its public URL.
    #[serde(default)]
    pub p2p_listen: Option<String>,
    /// ignore the compiled-in bootnodes, seed list mirrors and default seed URLs
    #[serde(default)]
    pub no_default_bootnodes: bool,
    /// peers the operator added by hand or by invite link (tried first)
    #[serde(default)]
    pub add_peers: Vec<String>,
    /// host names whose DNS records are public nodes (optionally host:port)
    #[serde(default)]
    pub dns_seeds: Vec<String>,
    /// SOCKS5 proxy for every outgoing connection (Tor: "socks5://127.0.0.1:9050")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// more addresses of this node for its advertisement (e.g. an .onion address)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alt_addresses: Vec<String>,
    /// extra mirrors of the signed seed list
    #[serde(default)]
    pub seed_list_urls: Vec<String>,
    /// false = never fetch a seed list from the internet or from peers
    #[serde(default = "yes")]
    pub remote_seed_list: bool,
    /// `start` and `mine` also run the other public chain (mainnet ↔ testnet v3) as a sibling
    /// process with its own keys, RPC and data, reachable under `/testnet` on this node's address.
    /// Devnet is never paired. On unless the operator writes false or sets QV_HOLD_BOTH=0.
    #[serde(default = "yes")]
    pub hold_both_chains: bool,
    /// One-time yes: this node opens an inbound internet door itself (listen + UPnP/IPv6)
    /// and advertises it. false = works normally, outbound-only (`nat://`), not a public door.
    #[serde(default)]
    pub public_door: bool,
    /// Separate yes: if native inbound is blocked, this node may open a tunnel from its own
    /// process. Default false — a tunnel is not opened unless the operator asks.
    #[serde(default)]
    pub public_tunnel: bool,
    /// Tor onion service for this node (needs the yes for the public door). None = automatic: only if
    /// no direct address can be opened. Some(true) = always. Some(false) = never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_onion: Option<bool>,
    /// Optional public payout address (`vey1...`) for headless node storage/relay rewards.
    /// When omitted, rewards route to the Public Protocol Treasury (`reward_mode: "public_protocol_treasury"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reward_address: Option<String>,
}

fn pow_mode() -> String {
    "pow".into()
}
fn rpc_default() -> String {
    "127.0.0.1:8545".into()
}

impl PowConfig {
    pub fn load(path: &Path) -> Result<PowConfig, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut c: PowConfig = toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [&mut c.data_dir, &mut c.genesis] {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        if let Some(p) = c.web_root.as_mut() {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        Ok(c)
    }
    pub fn save(&self, path: &Path) -> Result<(), String> {
        // `load` joins relative paths onto the folder of node.toml. Writing those joined paths back
        // would stack the folder again on the next start (`B\data` became `B\B\data`), so keep them relative.
        let base = path.parent().unwrap_or(Path::new("."));
        let mut c = self.clone();
        for p in [&mut c.data_dir, &mut c.genesis] {
            if let Ok(rel) = p.strip_prefix(base) {
                *p = rel.to_path_buf();
            }
        }
        if let Some(p) = c.web_root.as_mut() {
            if let Ok(rel) = p.strip_prefix(base) {
                *p = rel.to_path_buf();
            }
        }
        std::fs::write(path, toml::to_string_pretty(&c).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }
    pub fn store_mode(&self) -> Result<veylon_chain::prune::StoreMode, String> {
        use veylon_chain::prune::{StoreMode, DEFAULT_PRUNE_KEEP};
        match self.storage_mode.as_deref().unwrap_or("archive") {
            "archive" => Ok(StoreMode::Archive),
            "pruned" => Ok(StoreMode::Pruned { keep: self.prune_keep_blocks.unwrap_or(DEFAULT_PRUNE_KEEP) }),
            "light" => Ok(StoreMode::Light),
            m => Err(format!("unknown storage_mode {m} (archive | pruned | light)")),
        }
    }
    pub fn external(&self) -> String {
        self.p2p_external.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| format!("nat://{}", self.name))
    }
}

#[derive(Default)]
pub struct MinerStats {
    pub hashes: [AtomicU64; 2],
    pub blocks_found: AtomicU64,
    pub shares_found: AtomicU64,
    pub template_gen: AtomicU64,
    pub paused_reason: Mutex<String>,
    pub started: Mutex<Option<Instant>>,
    pub stop_all: AtomicBool,
    pub running_threads: AtomicU64,
    pub found: Mutex<Vec<Value>>,
}

/// The tip state with the mempool applied, and the hashes of what is in it.
struct Queue {
    view: PendingView,
    /// in mempool order, so that a rebuild does not have to hash every transaction again
    order: Vec<H256>,
    ids: HashSet<H256>,
}

impl Queue {
    /// Applies `waiting` to the tip state in order, leaving out `skip`, and says which of them still
    /// apply. `known` are their hashes, if the previous view had them.
    fn collect(chain: &PowChain, waiting: &[Tx], known: Option<&[H256]>, skip: Option<usize>) -> (Queue, Vec<bool>) {
        let known = known.filter(|k| k.len() == waiting.len());
        let mut q = Queue { view: chain.pending_view(), order: Vec::with_capacity(waiting.len()), ids: HashSet::with_capacity(waiting.len()) };
        let keep = waiting.iter().enumerate().map(|(i, t)| Some(i) != skip && q.push(t, known.map_or_else(|| t.hash(), |k| k[i])).is_ok()).collect();
        (q, keep)
    }

    fn push(&mut self, tx: &Tx, id: H256) -> Result<(), String> {
        self.view.push(tx)?;
        self.order.push(id);
        self.ids.insert(id);
        Ok(())
    }
}

fn retain_flagged(list: &mut Vec<Tx>, keep: Vec<bool>) {
    let mut keep = keep.into_iter();
    list.retain(|_| keep.next().unwrap_or(false));
}

pub struct PowNode {
    pub cfg: PowConfig,
    pub cfg_path: Option<PathBuf>,
    pub chain: PowChain,
    pub pool: Option<ShareChain>,
    pub pool_server: Option<crate::poolsrv::PoolServer>,
    /// the public pool's books, kept here when this node serves no public pool itself
    pub pool_book: Option<crate::poolsrv::PoolServer>,
    /// private invite pools: every node keeps them all (QIP-0044)
    pub private_pools: crate::privpool::PrivatePools,
    pub mempool: Vec<Tx>,
    /// the mempool already applied to the tip state, so a new transaction is judged on its own
    queue: Option<Queue>,
    /// transactions pushed out of a full mempool by better-paying ones
    pub evicted: u64,
    /// Transparent txs whose nonce is ahead of the account (an earlier tx is still in flight from another
    /// peer): held here and promoted as soon as the gap closes, instead of being rejected.
    pub future: Vec<Tx>,
    pub started: Instant,
    store: Option<std::fs::File>,
    share_store: Option<std::fs::File>,
    pub halted: Option<String>,
    /// T6 pruned / light store (None = legacy archive log)
    pub disk: Option<veylon_chain::prune::DiskStore>,
    /// fast-start checkpoint of the legacy archive log (None = pruned/light store)
    fast: Option<veylon_chain::prune::FastStart>,
    pub guard: crate::guard::Guard,
}

pub type Shared = Arc<Mutex<PowNode>>;

/// Read access to the local chain for the Node Trust Protocol: one lock per question.
struct ChainRead(Shared);

impl crate::trust::ChainView for ChainRead {
    fn snapshot(&self, probe: u64) -> (u64, H256, u128, Option<H256>) {
        let n = self.0.lock().unwrap();
        let c = &n.chain;
        (c.height(), c.tip(), c.tip_work(), c.hash_at(probe))
    }

    fn pair(&self, height: u64, probe: u64) -> (Option<H256>, Option<H256>) {
        let n = self.0.lock().unwrap();
        let c = &n.chain;
        (c.hash_at(height), c.hash_at(probe))
    }

    fn work_of(&self, block: &H256) -> Option<(u64, u128)> {
        let n = self.0.lock().unwrap();
        n.chain.get(block).map(|e| (e.height, e.work))
    }

    fn invalid(&self, block: &H256) -> bool {
        self.0.lock().unwrap().chain.is_invalid(block)
    }
}

/// Cut an unfinished last line off a line log (power cut in the middle of a write).
fn trim_torn_line(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::OpenOptions::new().read(true).write(true).open(path) else { return Ok(()) };
    let mut end = f.seek(SeekFrom::End(0))?;
    let mut buf = vec![0u8; 64 * 1024];
    let len = end;
    while end > 0 {
        let n = (end as usize).min(buf.len());
        f.seek(SeekFrom::Start(end - n as u64))?;
        f.read_exact(&mut buf[..n])?;
        if let Some(i) = buf[..n].iter().rposition(|&b| b == b'\n') {
            let keep = end - n as u64 + i as u64 + 1;
            if keep < len {
                f.set_len(keep)?;
            }
            return Ok(());
        }
        end -= n as u64;
    }
    f.set_len(0)
}

pub fn log(name: &str, msg: &str) {
    let ms = now_ms();
    let s = ms / 1000;
    println!("{:02}:{:02}:{:02}Z [{name}] {msg}", (s / 3600) % 24, (s / 60) % 60, s % 60);
    let _ = std::io::stdout().flush();
}

/// The pool a node serves to a caller: its own pool server when it runs one, else the network's
/// public pool, from the books every full node keeps (so every node serves it with no setup).
/// `public_only` (the public peer port) never reaches a private or hand-configured pool.
/// `--no-pool` turns the public pool off. (The node's fields come one by one, so the caller can read
/// the chain while it holds the pool.)
fn pick_pool<'a>(own: &'a mut Option<crate::poolsrv::PoolServer>, book: &'a mut Option<crate::poolsrv::PoolServer>, no_public_pool: bool, public_only: bool) -> Option<&'a mut crate::poolsrv::PoolServer> {
    let public_own = own.as_ref().is_some_and(|p| p.bank.is_some());
    match own.as_mut() {
        Some(p) if public_own || !public_only => Some(p),
        _ if no_public_pool => None,
        _ => book.as_mut().filter(|p| p.bank.is_some()),
    }
}

/// `mining.pool_id` of a node that mines in the public pool.
const PUBLIC_POOL: &str = "public";

/// The pool a request means: a private one by its id or by the job it holds, else the public one.
fn pool_for<'a>(n: &'a mut PowNode, pool: Option<&str>, job: Option<&str>, public_only: bool) -> Option<&'a mut crate::poolsrv::PoolServer> {
    let private = match (pool.filter(|p| !p.is_empty()), job) {
        (Some(id), _) => Some(id.to_string()),
        (None, Some(j)) => n.private_pools.pools.iter().find(|(_, e)| e.server.has_job(j)).map(|(id, _)| id.clone()),
        (None, None) => None,
    };
    match private {
        Some(id) => n.private_pools.pools.get_mut(&id).map(|e| &mut e.server),
        None => pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, public_only),
    }
}

/// The books of one pool, by the tag its shares carry: the public one or a private one.
fn books_of<'a>(n: &'a mut PowNode, net: &[u8; 6]) -> Option<&'a mut crate::poolsrv::PoolServer> {
    if *net == crate::sharebank::net_id(&n.chain.genesis.chain_id) {
        n.public_book()
    } else {
        n.private_pools.by_net(net).map(|e| &mut e.server)
    }
}

impl PowNode {
    /// The books of the network's public pool that this node keeps: its own public pool server, or a
    /// copy on a node that serves no pool (or a private one).
    pub fn public_book(&mut self) -> Option<&mut crate::poolsrv::PoolServer> {
        match self.pool_server.as_mut() {
            Some(p) if p.bank.is_some() => Some(p),
            _ => self.pool_book.as_mut(),
        }
    }

    pub fn new(cfg: PowConfig, cfg_path: Option<PathBuf>) -> Result<PowNode, String> {
        std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
        let gs = std::fs::read_to_string(&cfg.genesis).map_err(|e| format!("{}: {e}", cfg.genesis.display()))?;
        let genesis: Genesis = serde_json::from_str(&gs).map_err(|e| format!("genesis: {e}"))?;
        let mode = cfg.store_mode()?;
        let legacy_archive = mode == veylon_chain::prune::StoreMode::Archive && !cfg.data_dir.join("pow-snapshot.json").exists();
        let mut fast = None;
        let (mut chain, disk) = if legacy_archive {
            let (fs, rebuilt) = veylon_chain::prune::FastStart::load(&cfg.data_dir, &genesis);
            fast = Some(fs);
            match rebuilt {
                Some((c, h)) => {
                    log(&cfg.name, &format!("fast start: state restored from the checkpoint at block {h}"));
                    (c, None)
                }
                None => (PowChain::new(genesis)?, None),
            }
        } else {
            let (c, d) = veylon_chain::prune::DiskStore::open(&cfg.data_dir, mode, genesis)?;
            (c, Some(d))
        };
        if chain.is_light() && (cfg.mining.enabled || cfg.pool.is_some() || cfg.pool_server.is_some()) {
            return Err("a light node (--light-node) cannot mine or run a pool: it holds no block bodies or state".into());
        }
        for c in &cfg.checkpoints {
            chain.add_checkpoint(c.clone()).map_err(|e| format!("checkpoint {}: {e}", c.height))?;
        }
        if cfg.pool.is_some() && !chain.pp.shielded_enabled {
            return Err("pool mining is OFF on this network (needs shielded payouts; shielded transactions are switched off on this network); mine solo with veylon-node mine / veylon-miner".into());
        }
        let pool = cfg.pool.as_ref().map(|p| ShareChain::new(PoolParams { pool_id: p.pool_id.clone(), ratio: p.ratio, window: p.window, fee_bps: 0 }));
        if let Some(ps) = &cfg.pool_server {
            ps.validate()?;
        }
        let pool_server = cfg.pool_server.clone().map(|c| {
            let mut ps = crate::poolsrv::PoolServer::new(c, &chain.genesis.chain_id, &cfg.name);
            ps.attach_store(&cfg.data_dir);
            ps
        });
        chain.no_auto_signal = cfg.mining.no_auto_signal;
        chain.signal_bits = cfg.mining.signal_bits;
        chain.public_payout = cfg.mining.public_payout || cfg.pool_server.as_ref().map(|p| p.public_payout).unwrap_or(false);
        chain.treasury_yes = cfg.mining.treasury_yes.clone();
        let pool_book = (!chain.is_light() && !pool_server.as_ref().is_some_and(|p| p.bank.is_some())).then(|| {
            let mut b = crate::poolsrv::PoolServer::book(&chain.genesis.chain_id, &cfg.name);
            b.attach_bank(&cfg.data_dir, None);
            b
        });
        let private_pools = crate::privpool::PrivatePools::new(Some(cfg.data_dir.join("mining-pools")), &cfg.name);
        let mut n = PowNode { cfg, cfg_path, chain, pool, pool_server, pool_book, private_pools, mempool: vec![], queue: None, evicted: 0, future: vec![], started: Instant::now(), store: None, share_store: None, halted: None, disk, fast, guard: Default::default() };
        let public_chain = ["mainnet", "testnet"].iter().any(|k| n.chain.genesis.chain_id.contains(k));
        n.guard.configure(&n.cfg.guard, public_chain, Instant::now());
        n.replay()?;
        if !n.chain.is_light() {
            n.private_pools.load(&n.chain);
            n.private_pools.sync_chain(&n.chain);
        }
        Ok(n)
    }

    /// How this node sees its place in the network.
    pub fn health(&self) -> crate::guard::Health {
        let tip_time = self.chain.block_at(self.chain.height()).map(|b| b.header.timestamp_ms).unwrap_or(0);
        self.guard.assess(Instant::now(), self.chain.tip_work(), self.chain.height(), tip_time, now_ms())
    }

    /// May mining work be handed out now? The error is the reason, in plain words.
    pub fn mining_gate(&self) -> Result<(), String> {
        self.chain.pp.launch_gate(now_ms())?;
        let h = self.health();
        if h.mining_allowed {
            Ok(())
        } else {
            Err(format!("mining paused, {}", h.warning.unwrap_or_else(|| h.state.to_string())))
        }
    }

    fn blocks_path(&self) -> PathBuf {
        self.cfg.data_dir.join("pow-blocks.jsonl")
    }
    fn shares_path(&self) -> PathBuf {
        self.cfg.data_dir.join(format!("shares-{}.jsonl", self.cfg.pool.as_ref().map(|p| p.pool_id.as_str()).unwrap_or("none")))
    }

    fn replay(&mut self) -> Result<(), String> {
        let t = Instant::now();
        let mut n = 0;
        if let Some(d) = self.disk.as_ref() {
            log(&self.cfg.name, &format!("storage mode {:?}: restored height {} ({} bodies held)", d.mode, self.chain.height(), self.chain.bodies_kept()));
            return Ok(());
        }
        // a power cut can leave half a line: cut it off, or the next block is written onto it
        trim_torn_line(&self.blocks_path()).map_err(|e| format!("block log: {e}"))?;
        // old bodies stay on disk, so memory does not grow with the chain (off: QV_COLD_BODIES=0)
        if std::env::var_os("QV_COLD_BODIES").map_or(true, |v| v != "0") && self.blocks_path().exists() {
            self.use_body_log()?;
        }
        // read line by line: the whole log in memory would not fit next to the chain on a small host
        if let Ok(f) = std::fs::File::open(self.blocks_path()) {
            let total = f.metadata().map(|m| m.len()).unwrap_or(0).max(1);
            let mut read = 0u64;
            let mut seen = Instant::now();
            let mut f = std::io::BufReader::new(f);
            let mut line = Vec::new();
            loop {
                line.clear();
                let got = std::io::BufRead::read_until(&mut f, b'\n', &mut line).map_err(|e| format!("block log: {e}"))?;
                if got == 0 {
                    break;
                }
                let off = read;
                read += got as u64;
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                if let Ok(b) = serde_json::from_slice::<PowBlock>(&line) {
                    let h = b.hash();
                    if self.chain.known(&h) {
                        // already restored from the checkpoint as a header: an old body stays on
                        // disk, a recent one comes back into memory
                        if self.chain.adopt_cold(&b, off, line.len()) {
                            n += 1;
                        } else if self.chain.attach_body(b) {
                            self.chain.body_stored(h, off, line.len());
                            n += 1;
                        }
                    } else if self.chain.add_block(b, u64::MAX / 4, false).is_ok() {
                        // own storage: skip PoW re-verification (everything else is re-checked)
                        self.chain.body_stored(h, off, line.len());
                        n += 1;
                    }
                    self.chain.cool();
                }
                LOAD_HEIGHT.store(self.chain.height(), Ordering::Relaxed);
                LOAD_PERCENT.store((read * 100 / total).min(99), Ordering::Relaxed);
                if seen.elapsed() >= Duration::from_secs(5) {
                    seen = Instant::now();
                    log(&self.cfg.name, &format!("loading stored chain: {n} blocks ({}%)", (read * 100 / total).min(100)));
                }
            }
        }
        let shares_path = self.shares_path();
        if let Some(pool) = self.pool.as_mut() {
            if let Ok(s) = std::fs::read_to_string(shares_path) {
                for line in s.lines() {
                    if let Ok(sh) = serde_json::from_str::<Share>(line) {
                        let _ = pool.add_share(sh, &self.chain, false);
                    }
                }
            }
        }
        self.store = Some(std::fs::OpenOptions::new().create(true).append(true).open(self.blocks_path()).map_err(|e| e.to_string())?);
        // a new node has no log until this moment
        if std::env::var_os("QV_COLD_BODIES").map_or(true, |v| v != "0") && !self.chain.uses_body_log() {
            self.use_body_log()?;
        }
        if self.pool.is_some() {
            self.share_store = std::fs::OpenOptions::new().create(true).append(true).open(self.shares_path()).ok();
        }
        log(&self.cfg.name, &format!("replayed {n} stored blocks in {:?}; height {}", t.elapsed(), self.chain.height()));
        if std::env::var_os("VEYLON_LOG_STATE_DIGEST").is_some() {
            log(&self.cfg.name, &format!("state digest {}", to_hex(&veylon_chain::prune::state_digest(&self.chain.state))));
        }
        self.fast_checkpoint();
        Ok(())
    }

    fn use_body_log(&mut self) -> Result<(), String> {
        let keep = std::env::var("QV_HOT_BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(veylon_chain::HOT_BLOCKS);
        let path = self.blocks_path();
        self.chain.use_body_log(&path, keep).map_err(|e| format!("block log: {e}"))
    }

    /// Append one block line to the archive log and remember where it is.
    fn store_line(&mut self, hash: H256, line: &str) {
        let Some(f) = self.store.as_mut() else { return };
        let off = f.seek(std::io::SeekFrom::End(0));
        let written = writeln!(f, "{line}").is_ok();
        if let (Ok(off), true) = (off, written) {
            self.chain.body_stored(hash, off, line.len());
        }
    }

    /// Write the fast-start checkpoint when one is due (archive log only; cheap when not due).
    fn fast_checkpoint(&mut self) {
        let Some(fs) = self.fast.as_mut() else { return };
        let t = Instant::now();
        match fs.maybe_checkpoint(&mut self.chain) {
            Ok(true) => log(&self.cfg.name, &format!("fast start: checkpoint written at block {} in {:?}", fs.snap_height, t.elapsed())),
            Ok(false) => {}
            Err(e) => log(&self.cfg.name, &format!("fast start: checkpoint not written: {e}")),
        }
    }

    /// Add a block from the network / miner. Returns true if it changed our best chain.
    pub fn add_block(&mut self, b: PowBlock, verify_pow: bool) -> Result<Added, String> {
        if self.chain.is_light() {
            return Err("light node: full blocks are not stored (headers only)".into());
        }
        let line = serde_json::to_string(&b).unwrap_or_default();
        let h = b.header.height;
        let hash = b.hash();
        let bc = if self.disk.is_some() { Some(b.clone()) } else { None };
        let r = self.chain.add_block(b, now_ms(), verify_pow)?;
        if matches!(r, Added::Tip | Added::Side | Added::Reorg { .. }) {
            if self.disk.is_none() {
                self.store_line(hash, &line);
            } else if let (Some(d), Some(bc)) = (self.disk.as_mut(), bc.as_ref()) {
                if let Err(e) = d.append(&mut self.chain, bc) {
                    log(&self.cfg.name, &format!("storage: {e}"));
                }
            }
        }
        // Buffered children that this block connected must reach the log too, or a restart loses
        // them. Also the ones that went to a side branch: a later block can put them on the best
        // chain, and by then they are only in memory.
        for child in self.chain.take_adopted() {
            if let Some(d) = self.disk.as_mut() {
                if let Err(e) = d.append(&mut self.chain, &child) {
                    log(&self.cfg.name, &format!("storage: {e}"));
                }
                continue;
            }
            self.store_line(child.hash(), &serde_json::to_string(&child).unwrap_or_default());
        }
        if let Added::Reorg { depth } = r {
            log(&self.cfg.name, &format!("REORG depth {depth} -> height {}", self.chain.height()));
        }
        if matches!(r, Added::Tip | Added::Reorg { .. }) {
            self.fast_checkpoint();
            self.chain.cool();
            self.prune_mempool();
            if h.is_multiple_of(10) || h < 5 {
                log(&self.cfg.name, &format!("height {} tip {}", self.chain.height(), &to_hex(&self.chain.tip())[..12]));
            }
        }
        Ok(r)
    }

    /// Best-chain blocks an archive node knows by header only: their body never reached its log, so
    /// a start from the checkpoint cannot give it back. Empty on pruned and light nodes, where old
    /// bodies are absent by design.
    pub fn lost_bodies(&self, limit: usize) -> Vec<u64> {
        if self.disk.is_some() {
            return vec![];
        }
        self.chain.missing_bodies(limit)
    }

    /// Give such a block its body back and store it. The body is checked against the header this
    /// node already verified (same hash, same tx_root), so whoever sends it is not trusted.
    pub fn restore_body(&mut self, b: PowBlock) -> bool {
        if self.disk.is_some() {
            return false;
        }
        let line = serde_json::to_string(&b).unwrap_or_default();
        let h = b.header.height;
        let hash = b.hash();
        if !self.chain.attach_body(b) {
            return false;
        }
        self.store_line(hash, &line);
        self.chain.cool();
        log(&self.cfg.name, &format!("block {h} was missing from the block log and is restored"));
        true
    }

    pub fn add_share(&mut self, s: Share, verify: bool) -> Result<ShareAdded, String> {
        let line = serde_json::to_string(&s).unwrap_or_default();
        let pool = self.pool.as_mut().ok_or("not a pool member")?;
        let r = pool.add_share(s, &self.chain, verify)?;
        if r != ShareAdded::Duplicate {
            if let Some(f) = self.share_store.as_mut() {
                let _ = writeln!(f, "{line}");
            }
        }
        Ok(r)
    }

    fn prune_mempool(&mut self) {
        self.rebuild_queue();
        self.promote_future();
    }

    /// The mempool applied to the current tip, rebuilt if the tip or the list changed underneath.
    fn queue(&mut self) -> &mut Queue {
        let fresh = matches!(&self.queue, Some(q) if q.view.tip() == self.chain.tip() && q.order.len() == self.mempool.len());
        if !fresh {
            self.rebuild_queue();
        }
        self.queue.as_mut().expect("just built")
    }

    /// The waiting transaction with this hash. The queue knows the hashes, so nothing is hashed again.
    fn waiting(&self, h: &H256) -> Option<&Tx> {
        match &self.queue {
            Some(q) => self.mempool.get(q.order.iter().position(|x| x == h)?),
            None => self.mempool.iter().find(|t| t.hash() == *h),
        }
    }

    /// Applies the mempool to the tip again and drops what no longer applies.
    fn rebuild_queue(&mut self) {
        let known = self.queue.take().map(|q| q.order);
        let (queue, keep) = Queue::collect(&self.chain, &self.mempool, known.as_deref(), None);
        retain_flagged(&mut self.mempool, keep);
        self.queue = Some(queue);
    }

    /// "bad nonce N (expected M)" with M < N <= M + 64: the tx is valid-looking but early.
    fn future_gap(err: &str) -> bool {
        let Some(rest) = err.strip_prefix("bad nonce ") else { return false };
        let mut it = rest.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty());
        match (it.next().and_then(|x| x.parse::<u64>().ok()), it.next().and_then(|x| x.parse::<u64>().ok())) {
            (Some(n), Some(m)) => n > m && n - m <= 64,
            _ => false,
        }
    }

    /// Move held future-nonce txs into the mempool once their predecessors are known; drop stale/invalid ones.
    fn promote_future(&mut self) {
        loop {
            let mut progressed = false;
            let mut keep = vec![];
            for tx in std::mem::take(&mut self.future) {
                if self.mempool.len() >= MEMPOOL_MAX {
                    keep.push(tx);
                    continue;
                }
                let h = tx.hash();
                match self.queue().push(&tx, h) {
                    Ok(()) => {
                        self.mempool.push(tx);
                        progressed = true;
                    }
                    Err(e) if Self::future_gap(&e) => keep.push(tx),
                    Err(_) => {}
                }
            }
            self.future = keep;
            if !progressed || self.future.is_empty() {
                break;
            }
        }
    }

    /// Congestion fee floor: protocol minimum x clamp(waiting / target, 1, 16) once more than
    /// `MEMPOOL_CONGEST_TARGET` transactions wait; 0 (no extra rule) below that.
    pub fn fee_floor(&self) -> u64 {
        let len = self.mempool.len();
        if len <= MEMPOOL_CONGEST_TARGET {
            return 0;
        }
        let mult = (len / MEMPOOL_CONGEST_TARGET).clamp(1, CONGEST_MAX_MULT as usize) as u64;
        self.chain.genesis.params.min_fee.saturating_mul(mult)
    }

    /// Where a transaction with this fee would stand in the queue (1 = next block) and a rough
    /// wait in blocks, from the current mempool and the block size limit.
    pub fn queue_position(&self, fee: u64) -> (usize, u64) {
        let h = self.chain.height() + 1;
        let ahead = self.mempool.iter().filter(|t| t.miner_fee(&self.chain.genesis.chain_id, h) > fee).count();
        let per_block = (self.chain.genesis.params.max_block_txs as usize).max(1);
        (ahead + 1, (ahead / per_block) as u64 + 1)
    }

    pub fn submit_tx(&mut self, tx: Tx) -> Result<H256, String> {
        self.chain.pp.launch_gate(now_ms()).map_err(|e| format!("transactions refused: {e}"))?;
        let h = tx.hash();
        if self.queue().ids.contains(&h) {
            return Ok(h);
        }
        if matches!(tx, Tx::Coinbase { .. }) {
            return Err("coinbase cannot be submitted".into());
        }
        // Local off switch (QIP-0043): this node neither relays nor mines zero-knowledge payments. Blocks
        // from others are still judged by the chain's rules, so it never leaves the chain.
        if std::env::var("QV_NO_ZK").is_ok_and(|v| v == "1") && tx.bundle().is_some_and(|b| b.proof.system == veylon_proof::STARK_ZK_ID || b.proof.system == veylon_proof::STARK_ZK16_ID) {
            return Err("zero-knowledge payments are switched off on this node".into());
        }
        let fee = tx.miner_fee(&self.chain.genesis.chain_id, self.chain.height() + 1);
        let floor = self.fee_floor();
        if fee < floor {
            return Err(format!("network busy: fee at least {floor} needed now (waiting: {}, queue priority follows the fee)", self.mempool.len()));
        }
        if self.mempool.len() >= MEMPOOL_MAX {
            // full: a better-paying transaction takes the place of the cheapest one, and only a
            // valid one does; a refused one leaves the queue as it was
            // among equally cheap ones the newest goes: the older ones may carry the nonces after them
            let cheapest = self.mempool.iter().enumerate().rev().min_by_key(|(_, t)| t.miner_fee(&self.chain.genesis.chain_id, self.chain.height() + 1)).map(|(i, t)| (i, t.miner_fee(&self.chain.genesis.chain_id, self.chain.height() + 1)));
            let i = match cheapest {
                Some((i, f)) if fee > f => i,
                _ => return Err("mempool full: raise the fee to pass the queue".into()),
            };
            // judged first on the queue as it is: a forged or unpayable one costs almost nothing
            if let Err(e) = self.queue().push(&tx, h) {
                return self.hold_if_early(tx, h, e);
            }
            let order = self.queue.take().map(|q| q.order).unwrap_or_default();
            let (mut queue, keep) = Queue::collect(&self.chain, &self.mempool, order.get(..self.mempool.len()), Some(i));
            if queue.push(&tx, h).is_err() {
                // it only applies together with the one it would replace
                return Err("mempool full: raise the fee to pass the queue".into());
            }
            retain_flagged(&mut self.mempool, keep);
            self.queue = Some(queue);
            self.evicted += 1;
        } else if let Err(e) = self.queue().push(&tx, h) {
            return self.hold_if_early(tx, h, e);
        }
        self.mempool.push(tx);
        self.promote_future();
        Ok(h)
    }

    /// A refused transaction that is only ahead of its turn waits in `future`.
    fn hold_if_early(&mut self, tx: Tx, h: H256, e: String) -> Result<H256, String> {
        if Self::future_gap(&e) && self.future.len() < 1_000 {
            if !self.future.iter().any(|t| t.hash() == h) {
                self.future.push(tx);
            }
            return Ok(h);
        }
        Err(e)
    }

    pub fn status(&self) -> Value {
        let c = &self.chain;
        let s = &c.state;
        let storage_mode = match self.disk.as_ref().map(|d| &d.mode) {
            Some(veylon_chain::prune::StoreMode::Light) => "light",
            Some(veylon_chain::prune::StoreMode::Pruned { .. }) => "pruned",
            Some(veylon_chain::prune::StoreMode::Archive) | None => "archive",
        };
        let chain_disk_bytes = disk_bytes(&self.cfg.data_dir);
        let h = c.height();
        let estimated_light_bytes: u64 = 2 * 1024 * 1024;
        let base_pruned = h.saturating_mul(580).saturating_add(3 * 1024 * 1024);
        let estimated_pruned_bytes = if storage_mode == "pruned" && chain_disk_bytes > 0 {
            chain_disk_bytes
        } else {
            base_pruned
        };
        let base_archive = h.saturating_mul(2_600).saturating_add(4 * 1024 * 1024);
        let estimated_archive_bytes = if storage_mode == "archive" && chain_disk_bytes > 0 {
            chain_disk_bytes.max(base_archive)
        } else {
            base_archive
        };
        // a single on-demand test miner has no peers: "isolated, mining waits" would be false there
        let on_demand = crate::faucet::on_demand(&c.genesis.chain_id);
        let mut health = json!(self.health().json(c.height(), c.tip_work()));
        if on_demand {
            health["state"] = json!("on-demand");
            health["warning"] = Value::Null;
            health["stale_tip"] = json!(false);
        }
        let mut out = json!({
            "node": self.cfg.name, "consensus": "pow", "network": c.genesis.chain_id, "chain_id": c.genesis.chain_id,
            "genesis_hash": to_hex(&c.genesis_hash), "height": c.height(), "tip": to_hex(&c.tip()), "chain_work": c.tip_work().to_string(),
            "protocol_version": s.protocol_version, "supported_protocol_version": SUPPORTED_PROTOCOL_VERSION,
            "difficulty": { "cpu": c.next_difficulty(&c.tip(), Algo::Cpu), "gpu": c.next_difficulty(&c.tip(), Algo::Gpu) },
            "network_hashrate": { "cpu": c.hashrate(Algo::Cpu, 30), "gpu": c.hashrate(Algo::Gpu, 30) },
            "algorithms": c.pp.algos().iter().map(|a| c.pp.algo_name(*a)).collect::<Vec<_>>(), "pow": if c.pp.ram.is_some() { "qv-ram-v1 (Proof of RAM, state-bound)" } else { "dual-argon2 (legacy prototype)" },
            "target_block_ms": c.pp.target_block_ms, "block_time_ms": c.pp.target_block_ms,
            "next_subsidy": veylon_pow::subsidy(&c.pp, c.height() + 1, s.reward_reserve),
            "unmined_reserve": s.reward_reserve, "reward_reserve": s.reward_reserve, "mined_total": s.total_mined, "shielded_pool": s.shielded_pool,
            "notes": s.tree.len(), "nullifiers": s.nullifiers.len(), "mempool": self.mempool.len(), "mempool_future": self.future.len(),
            "tokens": s.tokens.len(), "rollups": s.rollups.len(), "reorgs": c.reorgs, "max_reorg_seen": c.max_reorg_seen,
            "recommended_confirmations": if on_demand { 1 } else { 10 }, "scan_confirmations": self.cfg.scan_confirmations,
            "checkpoints": c.checkpoints.len(), "deployments": s.deployments, "handles": { "enabled": s.handles_enabled(), "count": s.handles.len() },
            "pool": self.pool.as_ref().map(|p| json!({"pool_id": p.params.pool_id, "share_height": p.height(), "members": p.members().len()})),
            "health": health,
            "faucet": crate::faucet::faucet_enabled(&c.genesis.chain_id), "halted": self.halted, "uptime_s": self.started.elapsed().as_secs(),
            "proof_system": if s.zk_active() { veylon_proof::STARK_ZK_ID } else { veylon_proof::STARK_ID }, "role": "full-node",
        });
        out["zero_knowledge"] = s.zk_active().into(); // outside the macro above: it is at its recursion limit
        out["congestion"] = json!({ "waiting": self.mempool.len(), "capacity": MEMPOOL_MAX, "congest_target": MEMPOOL_CONGEST_TARGET, "min_fee_now": self.chain.genesis.params.min_fee.max(self.fee_floor()), "evicted": self.evicted });
        if let Some(obj) = out.as_object_mut() {
            let (level, conf, _) = security_level(&c);
            obj.insert("security_level".into(), json!(level));
            if !on_demand {
                obj.insert("recommended_confirmations".into(), json!(conf));
            }
            obj.insert("storage_mode".into(), json!(storage_mode));
            obj.insert("pruned".into(), json!(storage_mode != "archive"));
            obj.insert("full_history".into(), json!(storage_mode == "archive"));
            obj.insert("chain_disk_bytes".into(), json!(chain_disk_bytes));
            obj.insert("estimated_light_bytes".into(), json!(estimated_light_bytes));
            obj.insert("estimated_pruned_bytes".into(), json!(estimated_pruned_bytes));
            obj.insert("estimated_archive_bytes".into(), json!(estimated_archive_bytes));
            obj.insert(
                "storage".into(),
                json!({
                    "mode": storage_mode,
                    "disk_bytes": chain_disk_bytes,
                    "light_bytes": estimated_light_bytes,
                    "pruned_bytes": estimated_pruned_bytes,
                    "archive_bytes": estimated_archive_bytes,
                }),
            );
        }
        out
    }
}

/// How often the folder of the node is measured again.
const DISK_SIZE_EVERY: Duration = Duration::from_secs(600);

/// Bytes on disk under the node's folder, for `status`. Listing tens of thousands of files takes
/// half a minute on a cold disk and `status` runs under the node lock, so the walk has a thread of
/// its own. The caller gets the last finished walk; only the first call waits for it, and briefly.
fn disk_bytes(path: &Path) -> u64 {
    static SIZES: Mutex<BTreeMap<PathBuf, (Arc<AtomicU64>, Instant)>> = Mutex::new(BTreeMap::new());
    let (size, walk, first) = {
        let mut sizes = SIZES.lock().unwrap_or_else(|e| e.into_inner());
        match sizes.get_mut(path) {
            Some((size, at)) if at.elapsed() < DISK_SIZE_EVERY => (size.clone(), false, false),
            Some((size, at)) => {
                *at = Instant::now();
                (size.clone(), true, false)
            }
            None => {
                let size = Arc::new(AtomicU64::new(0));
                sizes.insert(path.to_path_buf(), (size.clone(), Instant::now()));
                (size, true, true)
            }
        }
    };
    if walk {
        let (done, wait) = std::sync::mpsc::channel();
        let (path, out) = (path.to_path_buf(), size.clone());
        std::thread::spawn(move || {
            out.store(dir_disk_bytes(&path, 3), Ordering::Relaxed);
            let _ = done.send(());
        });
        if first {
            let _ = wait.recv_timeout(Duration::from_millis(500));
        }
    }
    size.load(Ordering::Relaxed)
}

fn dir_disk_bytes(path: &Path, depth: u8) -> u64 {
    if depth == 0 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total: u64 = 0;
    for entry in rd.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_disk_bytes(&entry.path(), depth - 1));
        }
    }
    total
}

// ------------------------------------------------------------------------------------- mining

fn system_paused(cfg: &MiningConfig, own_threads: u64) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if cfg.pause_on_battery {
            if let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") {
                for e in rd.flatten() {
                    if std::fs::read_to_string(e.path().join("status")).map(|s| s.trim() == "Discharging").unwrap_or(false) {
                        return Some("on battery".into());
                    }
                }
            }
        }
        if cfg.only_when_idle {
            if let Ok(s) = std::fs::read_to_string("/proc/loadavg") {
                let l: f64 = s.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
                if l - own_threads as f64 > 0.5 {
                    return Some(format!("computer busy (load {l:.2})"));
                }
            }
        }
    }
    let _ = (cfg, own_threads);
    None
}

/// Start `threads` miner threads (they stop when stats.stop_all is set or mining is disabled).
pub fn start_miners(node: Shared, net: Arc<Net>, stats: Arc<MinerStats>) {
    let cfg = node.lock().unwrap().cfg.mining.clone();
    stats.stop_all.store(false, Ordering::SeqCst);
    *stats.started.lock().unwrap() = Some(Instant::now());
    // "both" needs at least one thread per algorithm
    let single = node.lock().unwrap().chain.pp.ram.is_some();
    let threads = cfg.threads.max(if cfg.algo == "both" && !single { 2 } else { 1 });
    for i in 0..threads {
        let algo = match cfg.algo.as_str() {
            // QV-RAM: one algorithm for all hardware (the GPU kernel mines the same qv-ram-v1)
            _ if single => Algo::Cpu,
            "gpu" => Algo::Gpu,
            "both" if i % 2 == 1 => Algo::Gpu,
            _ => Algo::Cpu,
        };
        let (node, net, stats) = (node.clone(), net.clone(), stats.clone());
        std::thread::spawn(move || miner_thread(i as u64, algo, node, net, stats));
    }
}

fn miner_thread(idx: u64, algo: Algo, node: Shared, net: Arc<Net>, stats: Arc<MinerStats>) {
    stats.running_threads.fetch_add(1, Ordering::SeqCst);
    let mut nonce: u64 = (idx << 48) ^ (veylon_crypto::hash::random32()[0] as u64) << 40;
    'outer: while !stats.stop_all.load(Ordering::SeqCst) {
        let (cfg, nthreads) = {
            let n = node.lock().unwrap();
            (n.cfg.mining.clone(), n.cfg.mining.threads as u64)
        };
        if !cfg.enabled {
            break;
        }
        if let Some(r) = system_paused(&cfg, nthreads) {
            *stats.paused_reason.lock().unwrap() = r;
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        let gate = node.lock().unwrap().mining_gate();
        if let Err(r) = gate {
            *stats.paused_reason.lock().unwrap() = r;
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        // developer testnet: rest while there is nothing to confirm
        if crate::faucet::on_demand(&node.lock().unwrap().chain.genesis.chain_id) && !crate::faucet::wants_block(&node) {
            *stats.paused_reason.lock().unwrap() = "waiting for a transaction (on-demand mining)".into();
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        stats.paused_reason.lock().unwrap().clear();
        let gen = stats.template_gen.load(Ordering::SeqCst);
        // build a template (solo block or pool share)
        let mut pool_job = None;
        let job = {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            let now = now_ms();
            let private = cfg.pool_id.as_deref().filter(|_| n.pool.is_none());
            match &n.pool {
                Some(p) => p.template(&n.chain, &cfg.address, &n.cfg.p2p_external.clone().unwrap_or_default(), algo, &n.mempool, now).map(|s| {
                    let sd = p.share_difficulty(s.block.header.difficulty);
                    (s.block.clone(), Some(s), sd)
                }),
                // "public": the network's public pool, from the books this node keeps; else a private pool id
                None if private.is_some() => {
                    let id = private.unwrap_or_default();
                    let server = if id == PUBLIC_POOL {
                        pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, true).ok_or(NO_POOL)
                    } else {
                        n.private_pools.pools.get_mut(id).map(|e| &mut e.server).ok_or("this private pool is not known here yet")
                    };
                    match server {
                        Ok(server) => {
                            let name = crate::poolsrv::clean_worker(Some(&cfg.machine)).ok();
                            server.new_job(&n.chain, &n.mempool, &cfg.address, name.as_deref(), None, now).and_then(|(job, _)| {
                                let (b, sd) = server.job_block(&job).ok_or("the pool job is gone")?;
                                pool_job = Some((job, id == PUBLIC_POOL));
                                Ok((b, None, sd))
                            })
                        }
                        Err(e) => Err(e.into()),
                    }
                }
                None => Address::decode(&cfg.address)
                    .and_then(|a| n.chain.template_named(&[(a.clone(), 1)], algo, &n.mempool, now, cfg.signal_bits, n.chain.public_payout, Some((&a, &cfg.machine))))
                    .map(|b| {
                        let d = b.header.difficulty;
                        (b, None, d)
                    }),
            }
        };
        let (mut block, share, target) = match job {
            Ok(j) => j,
            Err(e) => {
                *stats.paused_reason.lock().unwrap() = format!("cannot build template: {e}");
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let mut hasher = {
            let job = node.lock().unwrap().chain.ram_job(&block.header.parent, block.header.height);
            let ds = match job {
                Ok(Some(j)) => Some(dataset_for(&node, &j.seed, &stats)),
                _ => None,
            };
            match node.lock().unwrap().chain.miner_hasher(&block.header, ds) {
                Ok(h) => h,
                Err(e) => {
                    *stats.paused_reason.lock().unwrap() = format!("cannot build hasher: {e}");
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
        };
        let pre = block.header.pre_hash();
        // refresh the template (and so its timestamp) every 2 s: stale timestamps would make
        // solve times look shorter than they are and bias LWMA towards too-high difficulty
        let t0 = Instant::now();
        loop {
            let tb = Instant::now();
            for _ in 0..4 {
                nonce = nonce.wrapping_add(1);
                let hsh = hasher.hash(&pre, nonce);
                stats.hashes[algo as usize].fetch_add(1, Ordering::Relaxed);
                if veylon_pow::meets(&hsh, target) {
                    if let Some((job_id, public_pool)) = pool_job.take() {
                        let address = cfg.address.clone();
                        let worker = crate::poolsrv::clean_worker(Some(&cfg.machine)).unwrap_or_else(|_| "default".into());
                        let sub = crate::poolsrv::Submit { job_id, address, worker: Some(worker), nonce, key: None };
                        match pool_share(&node, &net, &stats, &sub, "local", Some(hsh), public_pool) {
                            Ok(out) if out["accepted"] == json!(true) => {
                                stats.shares_found.fetch_add(1, Ordering::SeqCst);
                            }
                            Ok(_) | Err(_) => {}
                        }
                        continue 'outer;
                    }
                    block.header.nonce = nonce;
                    let is_block = veylon_pow::meets(&hsh, block.header.difficulty);
                    submit_found(&node, &net, &stats, block.clone(), share.clone().map(|mut s| {
                        s.block.header.nonce = nonce;
                        s
                    }), is_block);
                    continue 'outer;
                }
            }
            let pct = cfg.cpu_percent.clamp(1, 100);
            if pct < 100 {
                std::thread::sleep(tb.elapsed() * (100 - pct) as u32 / pct as u32);
            }
            if stats.template_gen.load(Ordering::SeqCst) != gen || t0.elapsed() > Duration::from_secs(2) || stats.stop_all.load(Ordering::SeqCst) {
                continue 'outer;
            }
        }
    }
    stats.running_threads.fetch_sub(1, Ordering::SeqCst);
}

/// Short id of a QV-RAM state view (lets external miners cache it).
pub use veylon_pow::view::state_id;

/// `/api/mining/state`. Without `after` it is the whole view, as always. With `after=N` only the entries
/// from N on (the view only grows, so a miner that holds the first N needs no more); `limit` caps one
/// answer; `bin=1` sends the raw entries instead of hex in JSON, which is less than half the bytes.
fn state_reply(state: &[[u8; 32]], after: Option<&str>, limit: Option<&str>, bin: bool) -> Response {
    let id = state_id(state);
    let hex_of = |part: &[[u8; 32]]| part.iter().map(|c| to_hex(c)).collect::<Vec<_>>();
    let Some(after) = after else {
        return Response::json(&json!({"state_id": to_hex(&id), "state": hex_of(state)}));
    };
    let Ok(after) = after.parse::<usize>() else { return Response::error(400, "after must be a number") };
    let limit = limit.and_then(|l| l.parse().ok()).unwrap_or(usize::MAX);
    let r = veylon_pow::view::range(state.len(), after, limit);
    if bin {
        Response::bytes(200, "application/octet-stream", veylon_pow::view::encode(&id, state.len(), r.start, &state[r]))
    } else {
        Response::json(&json!({"state_id": to_hex(&id), "len": state.len(), "after": r.start, "state": hex_of(&state[r])}))
    }
}

/// QV-RAM fast-mode dataset shared by all miner threads (one per epoch seed; 2 GiB on mainnet).
static DATASET: Mutex<Option<Arc<veylon_pow::ram::Dataset>>> = Mutex::new(None);

fn dataset_for(node: &Shared, seed: &[u8; 32], stats: &Arc<MinerStats>) -> Arc<veylon_pow::ram::Dataset> {
    let mut g = DATASET.lock().unwrap();
    if let Some(d) = g.as_ref().filter(|d| d.seed == *seed) {
        return d.clone();
    }
    *g = None; // free the old epoch's dataset first
    let (cache, p, threads, name) = {
        let n = node.lock().unwrap();
        (n.chain.light_cache(seed), n.chain.pp.ram.clone().expect("ram"), n.cfg.mining.threads.max(1), n.cfg.name.clone())
    };
    *stats.paused_reason.lock().unwrap() = format!("building {} MiB mining dataset", p.dataset_mib);
    let t = Instant::now();
    let d = Arc::new(veylon_pow::ram::Dataset::new(&cache, &p, threads));
    log(&name, &format!("QV-RAM dataset for epoch {} built: {} MiB in {:.1?}", to_hex(&seed[..4]), d.bytes() >> 20, t.elapsed()));
    stats.paused_reason.lock().unwrap().clear();
    *g = Some(d.clone());
    d
}

fn submit_found(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, block: PowBlock, share: Option<Share>, is_block: bool) {
    let name = node.lock().unwrap().cfg.name.clone();
    if let Some(s) = share {
        let r = node.lock().unwrap().add_share(s.clone(), false);
        if let Ok(ShareAdded::Tip) = r {
            stats.shares_found.fetch_add(1, Ordering::SeqCst);
            net.mark_seen_pub(s.hash());
            net.post_all("/p2p/pow/share", serde_json::to_vec(&json!({"from": net.me(), "share": s})).unwrap(), None);
        }
        stats.template_gen.fetch_add(1, Ordering::SeqCst);
    }
    if is_block && node.lock().unwrap().mining_gate().is_ok() {
        let h = block.header.height;
        let bh = block.hash();
        let amount: u64 = match block.txs.last() {
            Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(),
            _ => 0,
        };
        let r = node.lock().unwrap().add_block(block.clone(), false);
        match r {
            Ok(Added::Tip) | Ok(Added::Reorg { .. }) => {
                stats.blocks_found.fetch_add(1, Ordering::SeqCst);
                let mut f = stats.found.lock().unwrap();
                f.push(json!({"height": h, "hash": to_hex(&bh), "algo": block.header.algo, "coinbase_total": amount, "ts_ms": now_ms()}));
                if f.len() > 100 {
                    f.remove(0);
                }
                drop(f);
                log(&name, &format!("FOUND BLOCK height {h} ({} to coinbase)", fmt_qvl(amount)));
                net.mark_seen_pub(bh);
                net.post_all("/p2p/pow/block", serde_json::to_vec(&json!({"from": net.me(), "block": block})).unwrap(), None);
            }
            Ok(_) => {}
            Err(e) => log(&name, &format!("own block rejected: {e}")),
        }
        stats.template_gen.fetch_add(1, Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------------------------- p2p

#[derive(Deserialize)]
struct BlockMsg {
    from: String,
    block: PowBlock,
}
#[derive(Deserialize)]
struct TxMsg {
    from: String,
    tx: Tx,
}
#[derive(Deserialize)]
struct ShareMsg {
    from: String,
    share: Share,
}

#[derive(Deserialize)]
struct PoolShareMsg {
    from: String,
    share: crate::sharebank::Receipt,
}

const MAX_MSG: usize = 4 * 1024 * 1024;
const POOL_SHARES_PER_SOURCE: u32 = 100;
const POOL_SHARES_PER_WINDOW: u32 = 300;
/// Missed shares are asked for in parts of this size.
const POOL_SHARES_PER_REQUEST: usize = 200;
const POOL_FETCHES_PER_WINDOW: u32 = 600;
/// Pool jobs and shares other computers may send per 10 s: one source (a few rigs behind one router)
/// and everybody together.
const POOL_JOBS_PER_SOURCE: u32 = 60;
const POOL_JOBS_PER_WINDOW: u32 = 600;
const POOL_SUBMITS_PER_SOURCE: u32 = 60;
const POOL_SUBMITS_PER_WINDOW: u32 = 300;
/// Shares of other computers checked at the same time (each check is one RAM-heavy hash).
const POOL_VERIFY_MAX: usize = 4;
static POOL_VERIFYING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Verifying;
impl Verifying {
    fn enter() -> Option<Verifying> {
        if POOL_VERIFYING.fetch_add(1, Ordering::SeqCst) >= POOL_VERIFY_MAX {
            POOL_VERIFYING.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Verifying)
    }
}
impl Drop for Verifying {
    fn drop(&mut self) {
        POOL_VERIFYING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A public-pool share from another node: cheap checks under the lock, the PoW hash outside it.
/// True = valid and new here (pass it on).
fn take_share(node: &Shared, r: crate::sharebank::Receipt) -> bool {
    let Tx::Coinbase { extra, .. } = &r.coinbase else { return false };
    let Some(pool_net) = crate::sharebank::tag_net(extra) else { return false };
    let (sd, ram) = {
        let mut g = node.lock().unwrap();
        let n = &mut *g;
        let Some(bank) = books_of(n, &pool_net).and_then(|p| p.bank.as_ref()) else { return false };
        if bank.has(&r) {
            return false;
        }
        let Ok(sd) = r.check(&n.chain, &pool_net) else { return false };
        let ram = match n.chain.ram_job(&r.header.parent, r.header.height) {
            Ok(Some(j)) => Some((n.chain.pp.ram.clone().unwrap(), veylon_pow::ram::RamInput { src: Arc::new(veylon_pow::ram::Source::Light(n.chain.light_cache(&j.seed))), state: j.state })),
            Ok(None) => None,
            Err(_) => return false,
        };
        (sd, ram)
    };
    let pow = match &ram {
        Some((rp, inp)) => veylon_pow::ram::hash(rp, inp, &r.header.pre_hash(), r.header.nonce),
        None => match node.lock().unwrap().chain.pow_of(&r.header) {
            Ok(h) => h,
            Err(_) => return false,
        },
    };
    veylon_pow::meets(&pow, sd) && books_of(&mut node.lock().unwrap(), &pool_net).is_some_and(|p| p.take_receipt(r))
}

/// Take a pool record (`object`) or a join request (`join`) and pass it on when it is new here.
fn pool_news(node: &Shared, net: &Arc<Net>, kind: &str, body: &Value, from: Option<&str>) -> Result<bool, String> {
    if kind == "object" {
        let o: veylon_types::miningpool::SignedPool = serde_json::from_value(body.clone()).map_err(|e| format!("bad pool record: {e}"))?;
        let new = {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            n.private_pools.accept(&n.chain, o)?
        };
        if new {
            anchor_pools(node, net);
            net.post_all("/p2p/pool/object", serde_json::to_vec(&json!({"from": net.me(), "object": body})).unwrap_or_default(), from);
        }
        Ok(new)
    } else {
        let j: crate::privpool::Join = serde_json::from_value(body.clone()).map_err(|e| format!("bad join request: {e}"))?;
        let new = {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            n.private_pools.join(&n.chain, j, now_ms())?
        };
        if new {
            net.post_all("/p2p/pool/join", serde_json::to_vec(&json!({"from": net.me(), "join": body})).unwrap_or_default(), from);
        }
        Ok(new)
    }
}

/// Queue the pool records the chain does not hold yet, and tell the peers.
fn anchor_pools(node: &Shared, net: &Arc<Net>) {
    let sent: Vec<Tx> = {
        let mut g = node.lock().unwrap();
        let n = &mut *g;
        let waiting = n.private_pools.anchors(&n.chain);
        waiting.into_iter().filter(|tx| n.submit_tx(tx.clone()).is_ok()).collect()
    };
    for tx in sent {
        if net.mark_seen_pub(tx.hash()) {
            net.post_all("/p2p/pow/tx", serde_json::to_vec(&json!({"from": net.me(), "tx": tx})).unwrap_or_default(), None);
        }
    }
}

/// Private pools are public records: any node can be asked, and the chain remembers them.
fn pool_records_sync(node: &Shared, net: &Arc<Net>) {
    {
        let mut g = node.lock().unwrap();
        let n = &mut *g;
        n.private_pools.sync_chain(&n.chain);
    }
    let mut wanted = POOL_RECORDS_PER_ROUND;
    for peer in net.peer_addrs().into_iter().take(8) {
        let Ok(v) = get_json::<Value>(&peer, "/p2p/pool/objects") else { continue };
        let theirs = v["objects"].as_array().into_iter().flatten().take(crate::privpool::MAX_POOLS).filter_map(|x| Some((x[0].as_str()?.to_string(), x[1].as_u64()?)));
        let newer: Vec<String> = {
            let g = node.lock().unwrap();
            theirs.filter(|(id, seq)| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()) && g.private_pools.pools.get(id).map_or(true, |e| u64::from(e.object.pool.seq) < *seq)).map(|x| x.0).collect()
        };
        for id in newer.into_iter().take(wanted) {
            wanted -= 1;
            if let Ok(o) = get_json::<Value>(&peer, &format!("/p2p/pool/object?id={id}")) {
                let _ = pool_news(node, net, "object", &o, Some(&peer));
            }
        }
    }
    anchor_pools(node, net);
}

/// Keep the books of every pool complete: the public one every round, the private ones in turn.
fn pool_sync(node: Shared, net: Arc<Net>) {
    std::thread::spawn(move || {
        let mut turn = 0usize;
        loop {
            std::thread::sleep(Duration::from_secs(10));
            pool_records_sync(&node, &net);
            books_sync(&node, &net, None);
            let ids: Vec<[u8; 6]> = node.lock().unwrap().private_pools.pools.values().map(|e| e.server.net).collect();
            for i in 0..ids.len().min(POOL_BOOKS_PER_ROUND) {
                books_sync(&node, &net, Some(ids[(turn + i) % ids.len()]));
            }
            turn = turn.wrapping_add(POOL_BOOKS_PER_ROUND);
        }
    });
}

/// One pool's books (None = the public pool): shares this node missed, and the settled books of a node
/// that has kept them longer.
fn books_sync(node: &Shared, net: &Arc<Net>, pool: Option<[u8; 6]>) {
    let public = pool.is_none();
    let (from, since, pool_net, q) = {
        let mut g = node.lock().unwrap();
        let n = &mut *g;
        let pool_net = pool.unwrap_or_else(|| crate::sharebank::net_id(&n.chain.genesis.chain_id));
        let q = match pool {
            Some(x) => match n.private_pools.by_net(&x) {
                Some(e) => format!("pool={}", e.server.pool_id),
                None => return,
            },
            None => String::new(),
        };
        let chain = &n.chain;
        let book = match pool {
            Some(x) => n.private_pools.by_net(&x).map(|e| &mut e.server),
            None => match n.pool_server.as_mut() {
                Some(p) if p.bank.is_some() => Some(p),
                _ => n.pool_book.as_mut(),
            },
        };
        let Some(p) = book else { return };
        p.refresh(chain);
        p.flush();
        let Some(b) = p.bank.as_ref() else { return }; // a chain without public pool payouts keeps no shared books
        (b.base_height, b.since, pool_net, q)
    };
    let with = |path: &str| if q.is_empty() { path.to_string() } else { format!("{path}{}{q}", if path.contains('?') { '&' } else { '?' }) };
    // A node older than private pools ignores `pool=` and answers with the public pool's books. Only an
    // answer that names the pool we asked for is about that pool.
    let about_it = |v: &Value| q.strip_prefix("pool=").map_or(true, |id| v["pool"].as_str() == Some(id));
    let mut older: Vec<String> = vec![];
    for peer in net.peer_addrs().into_iter().take(if public { 8 } else { 16 }) {
        let Ok(v) = get_json::<Value>(&peer, &with(&format!("/p2p/pool/shares?from={from}"))) else { continue };
        if !about_it(&v) {
            continue;
        }
        if v["since"].as_u64().is_some_and(|s| since.map_or(true, |mine| s < mine)) {
            older.push(peer.clone());
        }
        let ids: Vec<String> = v["ids"].as_array().into_iter().flatten().take(crate::sharebank::MAX_SYNC).filter_map(|x| x.as_str().map(String::from)).collect();
        let missing = books_of(&mut node.lock().unwrap(), &pool_net).and_then(|p| p.bank.as_ref()).map(|b| b.lacks(&ids)).unwrap_or_default();
        for chunk in missing.chunks(POOL_SHARES_PER_REQUEST) {
            let Ok(v) = post_json::<Value>(&peer, &with("/p2p/pool/shares/get"), &json!({"ids": chunk})) else { break };
            let shares = v["shares"].as_array().into_iter().flatten().take(POOL_SHARES_PER_REQUEST);
            let kept = shares.filter_map(|x| serde_json::from_value::<crate::sharebank::Receipt>(x.clone()).ok()).filter(|r| take_share(node, r.clone())).count();
            if kept == 0 {
                break; // nothing usable from this peer: do not spend more work on it
            }
        }
    }
    // (books, their block height, since, peers that gave them, one of them is trusted)
    let mut copies: Vec<(Ledger, u64, u64, usize, bool)> = vec![];
    for peer in older {
        let Ok(v) = get_json::<Value>(&peer, &with("/p2p/pool/book")) else { continue };
        if !about_it(&v) {
            continue;
        }
        let (Some(height), Some(s), Ok(book)) = (v["base_height"].as_u64(), v["since"].as_u64(), serde_json::from_value::<Ledger>(v["book"].clone())) else { continue };
        let ours = node.lock().unwrap().chain.best.get(height as usize).map(|h| to_hex(h));
        if ours.is_none() || ours.as_deref() != v["block"].as_str() {
            continue;
        }
        let trusted = net.peers.lock().unwrap().get(&peer).is_some_and(|i| matches!(i.source.as_str(), "builtin" | "config" | "manual"));
        match copies.iter_mut().find(|c| c.1 == height && c.0.digest() == book.digest()) {
            Some(c) => {
                c.3 += 1;
                c.4 |= trusted;
            }
            None => copies.push((book, height, s, 1, trusted)),
        }
    }
    let best = copies.into_iter().filter(|c| c.3 >= 2 || c.4).max_by_key(|c| (c.3, std::cmp::Reverse(c.2)));
    if let Some((book, height, s, peers, _)) = best {
        let mut n = node.lock().unwrap();
        let name = n.cfg.name.clone();
        if books_of(&mut n, &pool_net).and_then(|p| p.bank.as_mut()).is_some_and(|b| b.adopt(book, height, s)) {
            log(&name, &format!("copied the pool books kept since block {s} from {peers} node(s)"));
        }
    }
}

pub(crate) fn p2p_handler(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request) -> Response {
    if req.path.starts_with(veylon_net::RELAY_PREFIX) {
        return relay(net, req);
    }
    if req.path.starts_with("/p2p/punch/") {
        return crate::punch::handle(net, req);
    }
    // a peer asks for a token page bundle it lacks; it checks the hash itself
    if let Some(name) = req.path.strip_prefix(crate::dexmeta::P2P_PREFIX) {
        let Ok(h) = from_hex32(name) else { return Response::error(400, "bad hash") };
        if req.method != "GET" {
            return Response::error(405, "GET only");
        }
        let dir = node.lock().unwrap().cfg.data_dir.clone();
        return match crate::dexmeta::load(&dir, &h) {
            Some(b) => Response::bytes(200, "application/json", b),
            None => Response::error(404, "not here"),
        };
    }
    // names have their own limits (a published site is larger than a peer message)
    if crate::vey::is_route(&req.path) {
        return crate::vey::handle(node, net, req);
    }
    if req.body.len() > MAX_MSG {
        return Response::error(413, "message too large");
    }
    // a message in the binary encoding becomes the JSON it was made from; everything below is unchanged
    let plain;
    let req = if veylon_net::wire::is_wire(&req.body) {
        // real messages grow a few times when unpacked: a small one may not expand into the whole limit
        let cap = MAX_MSG.min((req.body.len() * 16).max(64 << 10));
        let decoded = veylon_net::wire::decode(&req.body, cap, Some(&net.wire_keys.lock().unwrap()));
        match decoded {
            Ok((json, _)) => {
                plain = Request { body: json, ..req.clone() };
                &plain
            }
            Err(veylon_net::wire::WireError::NeedKey) => return Response::error(409, "need the full sender key"),
            Err(e) => return Response::error(400, &e.to_string()),
        }
    } else {
        req
    };
    if let Some(r) = crate::holo::p2p(req) {
        return r;
    }
    if req.path.starts_with("/p2p/swap/") {
        return crate::swapbook::p2p(node, net, req);
    }
    if req.path.starts_with("/p2p/trust") {
        // signatures cost CPU: one source cannot ask without limit (this computer is not limited)
        if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
            if !net.guard.lock().unwrap().allow_up_to(&format!("trust:{who}"), crate::genesis_builder::now_ms(), TRUST_PER_WINDOW) {
                return Response::error(429, "too many trust requests; slow down");
            }
        }
        return crate::trust::handle(net, &ChainRead(node.clone()), req);
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/p2p/hello") => handle_hello(net, req),
        ("GET", "/p2p/dialback") => dialback(net, node, req),
        ("GET", "/p2p/pow/status") => {
            let n = node.lock().unwrap();
            Response::json(&json!({"height": n.chain.height(), "work": n.chain.tip_work().to_string(), "tip": to_hex(&n.chain.tip()), "wire": veylon_net::wire::VERSION,
                "genesis_hash": to_hex(&n.chain.genesis_hash), "pool_id": n.pool.as_ref().map(|p| p.params.pool_id.clone()), "pool_height": n.pool.as_ref().map(|p| p.height()), "peers": net.public_peers()}))
        }
        ("GET", "/p2p/pow/blocks") => {
            let Some(_turn) = crate::p2p::history_turn() else { return Response::error(503, "busy; ask again") };
            let from: u64 = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1);
            let limit: usize = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(100usize).min(500);
            // places under the lock; old blocks are read from disk and packed after it is released
            let refs: Vec<veylon_chain::BlockRef> = {
                let n = node.lock().unwrap();
                (from..from.saturating_add(limit as u64)).filter_map(|h| n.chain.block_ref(h)).collect()
            };
            let mut reader = veylon_chain::BodyReader::default();
            let v: Vec<PowBlock> = refs.into_iter().map_while(|r| reader.load(r)).collect();
            json_maybe_compressed(req, &v)
        }
        ("GET", "/p2p/pow/headers") => {
            let Some(_turn) = crate::p2p::history_turn() else { return Response::error(503, "busy; ask again") };
            let from: u64 = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1).max(1);
            let limit: u64 = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(500u64).min(2000);
            let refs: Vec<(veylon_chain::BlockRef, u64)> = {
                let mut n = node.lock().unwrap();
                let mut refs = vec![];
                for h in from..from.saturating_add(limit) {
                    let Some(r) = n.chain.block_ref(h) else { break };
                    refs.push((r, n.chain.cum_notes_at(h).unwrap_or(0)));
                }
                refs
            };
            let mut v = vec![];
            let mut reader = veylon_chain::BodyReader::default();
            for (r, cum) in refs {
                let Some(b) = reader.load(r) else { break };
                let notes = veylon_chain::prune::notes_of(&b);
                v.push(veylon_chain::prune::HeaderRec { header: b.header, cum_notes: cum, notes: notes.iter().map(|x| to_hex(x)).collect() });
            }
            json_maybe_compressed(req, &v)
        }
        ("GET", "/p2p/pow/snapshot") => {
            let Some(_turn) = crate::p2p::history_turn() else { return Response::error(503, "busy; ask again") };
            let (held, p) = {
                let n = node.lock().unwrap();
                (n.chain.snapshot(), n.cfg.data_dir.join("pow-snapshot.json"))
            };
            let snap = held.or_else(|| std::fs::read(&p).ok().and_then(|b| serde_json::from_slice(&b).ok()));
            match snap {
                Some(s) => match veylon_chain::fast_sync::AuthenticatedSnapshot::from_snapshot(s) {
                    Ok(auth) => json_maybe_compressed(req, &auth),
                    Err(e) => Response::error(500, &e),
                },
                None => Response::error(404, "no snapshot available yet"),
            }
        }
        ("GET", "/p2p/pow/shares") => {
            let from: u64 = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1);
            let n = node.lock().unwrap();
            match &n.pool {
                Some(p) => Response::json(&p.shares_from(from, 200)),
                None => Response::json(&Vec::<Share>::new()),
            }
        }
        ("GET", "/p2p/peers") => Response::json(&json!({"peers": net.public_peers()})),
        ("GET", "/p2p/ads") => Response::json(&net.shared_ads(req.q("id"))),
        ("GET", "/p2p/dht/find") => match throttled(net, req) {
            Some(r) => r,
            None => Response::json(&net.closest_ads(req.q("target").unwrap_or(""))),
        },
        ("POST", "/p2p/dht/store") => match throttled(net, req) {
            Some(r) => r,
            None => match serde_json::from_slice::<crate::seeds::Ad>(&req.body) {
                Ok(ad) => {
                    let who = requester(req);
                    Response::json(&json!({"stored": net.accept_ad(ad, &who)}))
                }
                Err(_) => Response::error(400, "bad advertisement"),
            },
        },
        ("GET", "/p2p/seedlist") => match net.disc.lock().unwrap().list.as_ref() {
            Some((signed, _)) => Response::json(signed),
            None => Response::error(404, "no seed list"),
        },
        ("POST", "/p2p/pow/block") => {
            let Ok(m) = serde_json::from_slice::<BlockMsg>(&req.body) else { return Response::error(400, "bad block msg") };
            let (n2, net2, st2, body) = (node.clone(), net.clone(), stats.clone(), req.body.clone());
            let started = crate::p2p::spawn_worker(move || {
                let h = m.block.hash();
                if !net2.mark_seen_pub(h) {
                    return;
                }
                net2.add_peer(&m.from, "");
                let r = {
                    let mut n = n2.lock().unwrap();
                    let far = !n.chain.known(&m.block.header.parent) && m.block.header.height > n.chain.height() + crate::backfill::ORPHAN_AHEAD;
                    if far { Ok(Added::Orphan) } else { n.add_block(m.block, true) }
                };
                if matches!(r, Ok(Added::Orphan) | Err(_)) {
                    net2.unmark_seen(h);
                }
                if let Err(e) = &r {
                    note_refusal(&n2.lock().unwrap(), e);
                } else {
                    n2.lock().unwrap().guard.contact(&m.from, Instant::now());
                }
                if let Ok(Added::Tip | Added::Reorg { .. } | Added::Side) = r {
                    st2.template_gen.fetch_add(1, Ordering::SeqCst);
                    net2.post_all("/p2p/pow/block", body, Some(&m.from));
                }
            });
            if started { Response::json(&json!({"ok": true})) } else { Response::error(503, "busy") }
        }
        ("POST", "/p2p/pow/blocks") => {
            let Ok(m) = serde_json::from_slice::<crate::backfill::Batch>(&req.body) else { return Response::error(400, "bad batch") };
            net.add_peer(&m.from, "");
            let r = crate::backfill::accept(node, m.blocks);
            match &r.error {
                Some(e) => note_refusal(&node.lock().unwrap(), e),
                None => node.lock().unwrap().guard.contact(&m.from, Instant::now()),
            }
            if r.added > 0 {
                stats.template_gen.fetch_add(1, Ordering::SeqCst);
                let tip = {
                    let n = node.lock().unwrap();
                    n.chain.block_at(n.chain.height()).map(Cow::into_owned)
                };
                if let Some(b) = tip {
                    net.mark_seen_pub(b.hash());
                    net.post_all("/p2p/pow/block", serde_json::to_vec(&json!({"from": net.me(), "block": b})).unwrap(), Some(&m.from));
                }
            }
            Response::json(&json!({"ok": r.error.is_none(), "height": r.height, "work": r.work.to_string(), "added": r.added, "error": r.error}))
        }
        ("POST", "/p2p/pow/tx") => {
            let Ok(m) = serde_json::from_slice::<TxMsg>(&req.body) else { return Response::error(400, "bad tx msg") };
            let h = m.tx.hash();
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                if !net.guard.lock().unwrap().allow_up_to(&format!("txg:{who}"), now_ms(), TX_GOSSIP_PER_WINDOW) {
                    return Response::error(429, "too many transactions from this source; slow down");
                }
            }
            if net.mark_seen_pub(h) && node.lock().unwrap().submit_tx(m.tx).is_ok() {
                net.post_all("/p2p/pow/tx", req.body.clone(), Some(&m.from));
            }
            Response::json(&json!({"ok": true}))
        }
        ("POST", "/p2p/pool/share") => {
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                let mut g = net.guard.lock().unwrap();
                if !g.allow_up_to(&format!("poolshare:{who}"), now_ms(), POOL_SHARES_PER_SOURCE) || !g.allow_up_to("poolshare:*", now_ms(), POOL_SHARES_PER_WINDOW) {
                    return Response::error(429, "too many pool shares; slow down");
                }
            }
            let Ok(m) = serde_json::from_slice::<PoolShareMsg>(&req.body) else { return Response::error(400, "bad pool share msg") };
            let (n2, net2, body) = (node.clone(), net.clone(), req.body.clone());
            let started = crate::p2p::spawn_worker(move || {
                let id = m.share.id();
                if m.share.header.height + crate::sharebank::GOSSIP_AGE <= n2.lock().unwrap().chain.height() || !net2.mark_seen_pub(id) {
                    return;
                }
                if take_share(&n2, m.share) {
                    net2.post_all("/p2p/pool/share", body, Some(&m.from));
                } else {
                    net2.unmark_seen(id); // the block under it may simply not be here yet
                }
            });
            if started { Response::json(&json!({"ok": true})) } else { Response::error(503, "busy") }
        }
        ("POST", "/p2p/pool/object") | ("POST", "/p2p/pool/join") => {
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                if !net.guard.lock().unwrap().allow_up_to(&format!("poolrec:{who}"), now_ms(), POOL_RECORDS_PER_SOURCE) {
                    return Response::error(429, "too many pool records; slow down");
                }
            }
            if req.body.len() > POOL_RECORD_MAX {
                return Response::error(413, "request too large");
            }
            let Ok(m) = serde_json::from_slice::<Value>(&req.body) else { return Response::error(400, "bad pool record") };
            let kind = if req.path.ends_with("join") { "join" } else { "object" };
            match pool_news(node, net, kind, &m[kind], m["from"].as_str()) {
                Ok(_) => Response::json(&json!({"ok": true})),
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", "/p2p/pool/objects") => {
            let v = {
                let n = node.lock().unwrap();
                n.private_pools.versions(&n.chain)
            };
            json_maybe_compressed(req, &json!({"objects": v}))
        }
        ("GET", "/p2p/pool/object") => {
            let v = node.lock().unwrap().private_pools.pools.get(req.q("id").unwrap_or("")).and_then(|e| serde_json::to_value(&e.object).ok());
            match v {
                Some(v) => json_maybe_compressed(req, &v),
                None => Response::error(404, "no such pool here"),
            }
        }
        ("GET", "/p2p/pool/shares") => {
            let from: u64 = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(0);
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            let book = match req.q("pool") {
                Some(id) => n.private_pools.pools.get(id).map(|e| &e.server),
                None => match n.pool_server.as_ref() {
                    Some(p) if p.bank.is_some() => Some(p),
                    _ => n.pool_book.as_ref(),
                },
            };
            let v = match book.and_then(|p| p.bank.as_ref()) {
                Some(b) => json!({"pool": req.q("pool"), "since": b.since, "ids": b.ids(&n.chain.best, from)}),
                None => json!({"pool": req.q("pool"), "since": null, "ids": []}),
            };
            drop(g);
            json_maybe_compressed(req, &v)
        }
        ("POST", "/p2p/pool/shares/get") => {
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                if !net.guard.lock().unwrap().allow_up_to(&format!("poolget:{who}"), now_ms(), POOL_FETCHES_PER_WINDOW) {
                    return Response::error(429, "too many requests");
                }
            }
            let Ok(ids) = serde_json::from_slice::<Value>(&req.body).map(|v| v["ids"].as_array().into_iter().flatten().take(POOL_SHARES_PER_REQUEST).filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()) else {
                return Response::error(400, "bad request");
            };
            let mut g = node.lock().unwrap();
            let book = match req.q("pool") {
                Some(id) => g.private_pools.pools.get_mut(id).map(|e| &mut e.server),
                None => g.public_book(),
            };
            let shares = book.and_then(|p| p.bank.as_ref()).map(|b| b.get(&ids)).unwrap_or_default();
            drop(g);
            json_maybe_compressed(req, &json!({"shares": shares}))
        }
        ("GET", "/p2p/pool/book") => {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            let book = match req.q("pool") {
                Some(id) => n.private_pools.pools.get_mut(id).map(|e| &mut e.server),
                None => n.public_book(),
            };
            let chain_block = book.and_then(|p| p.bank.as_ref()).map(|b| (b.base_height, b.since, b.base.clone()));
            let v = chain_block.and_then(|(h, since, book)| Some(json!({"pool": req.q("pool"), "base_height": h, "since": since?, "block": to_hex(n.chain.best.get(h as usize)?), "book": book})));
            drop(g);
            match v {
                Some(v) => json_maybe_compressed(req, &v),
                None => Response::error(404, "no pool books here"),
            }
        }
        ("POST", "/p2p/pow/share") => {
            let Ok(m) = serde_json::from_slice::<ShareMsg>(&req.body) else { return Response::error(400, "bad share msg") };
            let (n2, net2, st2, body) = (node.clone(), net.clone(), stats.clone(), req.body.clone());
            let started = crate::p2p::spawn_worker(move || {
                let sh = m.share.hash();
                if !net2.mark_seen_pub(sh) {
                    return;
                }
                let mut n = n2.lock().unwrap();
                if n.pool.as_ref().map(|p| p.params.pool_id != m.share.pool_id).unwrap_or(true) {
                    drop(n);
                    net2.post_all("/p2p/pow/share", body, Some(&m.from)); // relay for other pools
                    return;
                }
                let block = m.share.block.clone();
                let r = n.add_share(m.share, true);
                let main = n.chain.pow_of(&block.header).map(|h| veylon_pow::meets(&h, block.header.difficulty)).unwrap_or(false);
                if main {
                    let _ = n.add_block(block, false);
                }
                drop(n);
                if r.is_ok() {
                    st2.template_gen.fetch_add(1, Ordering::SeqCst);
                    net2.post_all("/p2p/pow/share", body, Some(&m.from));
                }
            });
            if started { Response::json(&json!({"ok": true})) } else { Response::error(503, "busy") }
        }
        _ => Response::error(404, "not found"),
    }
}

/// A heavier chain beyond the reorg limit was refused: say so, never switch silently.
fn note_refusal(n: &PowNode, error: &str) {
    if error.contains("refusing reorg") {
        n.guard.forked(error.to_string(), Instant::now());
    }
}

/// What a catch-up attempt brought.
pub(crate) enum Pulled {
    /// the peer's blocks were read to its end
    Done,
    /// the peer did not answer a block request
    NoAnswer,
    /// a block was rejected, or nothing connects to our chain
    Refused,
}

/// Fetch the peer's blocks from the last one we share, however far back the fork or the gap is.
/// `low` is the lower of the two heights: a heavier chain can be much shorter than ours.
pub(crate) fn pull(node: &Shared, stats: &Arc<MinerStats>, p: &str, low: u64) -> Pulled {
    let max_reorg = node.lock().unwrap().chain.pp.max_reorg_depth;
    let floor = low.saturating_sub(max_reorg * 2).max(1);
    let mut back = 20;
    let mut from = low.saturating_sub(back).max(floor);
    // Page size and patience adapt to the line: a page that cannot be read in time is asked again
    // smaller and with more time (a few heavy blocks are several MB each, so 200 of them are tens of
    // MB), and it grows back once pages arrive fast. The server side is unchanged, so old peers work.
    let mut limit: usize = 200;
    let mut wait = Duration::from_secs(10);
    let mut failures = 0;
    for _ in 0..2_000 {
        let asked = Instant::now();
        let got = veylon_net::get_bytes(p, &format!("/p2p/pow/blocks?from={from}&limit={limit}"), wait)
            .and_then(|(st, body)| if st == 200 { serde_json::from_slice::<Vec<PowBlock>>(&body).map_err(|e| e.to_string()) } else { Err(format!("HTTP {st}")) });
        let blocks = match got {
            Ok(b) => {
                failures = 0;
                b
            }
            Err(_) if failures < 5 && (limit > 1 || wait < Duration::from_secs(90)) => {
                failures += 1;
                limit = (limit / 4).max(1);
                wait = (wait * 2).min(Duration::from_secs(90));
                continue;
            }
            Err(_) => return Pulled::NoAnswer,
        };
        let Some(first) = blocks.first() else { break };
        if !node.lock().unwrap().chain.known(&first.header.parent) {
            if from <= floor {
                let n = node.lock().unwrap();
                log(&n.cfg.name, &format!("sync from {p}: no shared block within {} blocks", low - floor));
                return Pulled::Refused;
            }
            back *= 2;
            from = from.saturating_sub(back).max(floor);
            continue;
        }
        let k = blocks.len();
        for b in blocks {
            from = b.header.height + 1;
            // one lock per block: the API keeps answering during a long catch-up
            let mut n = node.lock().unwrap();
            if let Err(e) = n.add_block(b, true) {
                log(&n.cfg.name, &format!("sync from {p}: {e}"));
                note_refusal(&n, &e);
                return Pulled::Refused;
            }
        }
        node.lock().unwrap().guard.contact(p, Instant::now());
        stats.template_gen.fetch_add(1, Ordering::SeqCst);
        if k < limit {
            break;
        }
        if asked.elapsed() < wait / 4 {
            limit = (limit * 2).min(200);
            wait = (wait / 2).max(Duration::from_secs(10));
        }
    }
    Pulled::Done
}

/// Fetch the bodies this node lost (see `PowNode::lost_bodies`) from the first peer that has each.
/// Returns how many are back.
pub(crate) fn restore_lost(node: &Shared, peers: &[String]) -> usize {
    let mut lost = node.lock().unwrap().lost_bodies(16);
    let mut back = 0;
    for p in peers {
        // a peer that does not answer is asked only once a round, so it cannot stall the sync loop
        let mut answering = true;
        lost.retain(|h| {
            if !answering {
                return true;
            }
            let Ok((200, body)) = veylon_net::get_bytes(p, &format!("/p2p/pow/blocks?from={h}&limit=1"), Duration::from_secs(20)) else {
                answering = false;
                return true;
            };
            let got = serde_json::from_slice::<Vec<PowBlock>>(&body).ok().and_then(|v| v.into_iter().next());
            let restored = got.is_some_and(|b| node.lock().unwrap().restore_body(b));
            back += usize::from(restored);
            !restored
        });
    }
    back
}

/// Ask all peers for their status at the same time, so that one slow peer delays nobody.
fn peer_statuses(peers: &[String]) -> Vec<(String, Value)> {
    std::thread::scope(|s| {
        // a peer for which the system has no thread is asked in the next round
        let asked: Vec<_> = peers.iter().filter_map(|p| Some((p, std::thread::Builder::new().spawn_scoped(s, move || get_json::<Value>(p, "/p2p/pow/status").ok()).ok()?))).collect();
        asked.into_iter().filter_map(|(p, t)| Some((p.clone(), t.join().ok()??))).collect()
    })
}

fn sync_loop(node: Shared, net: Arc<Net>, stats: Arc<MinerStats>) {
    // when to ask again for lost bodies that no peer could give
    let mut ask_lost_at = Instant::now();
    std::thread::spawn(move || loop {
        let peers = net.peer_addrs();
        let (gh, name) = {
            let n = node.lock().unwrap();
            (to_hex(&n.chain.genesis_hash), n.cfg.name.clone())
        };
        let mut answers: Vec<(u128, u64, String, Value)> = vec![];
        for (p, s) in peer_statuses(&peers) {
            net.set_wire(&p, s["wire"].as_u64() == Some(veylon_net::wire::VERSION));
            if s["genesis_hash"].as_str() != Some(gh.as_str()) {
                continue;
            }
            let work: u128 = s["work"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0);
            let height = s["height"].as_u64().unwrap_or(0);
            node.lock().unwrap().guard.report(&p, work, height, Instant::now());
            answers.push((work, height, p, s));
        }
        // heaviest chain first
        answers.sort_by(|a, b| b.0.cmp(&a.0));
        if Instant::now() >= ask_lost_at {
            let with_chain: Vec<String> = answers.iter().map(|a| a.2.clone()).collect();
            if !with_chain.is_empty() && !node.lock().unwrap().lost_bodies(1).is_empty() && restore_lost(&node, &with_chain) == 0 {
                ask_lost_at = Instant::now() + Duration::from_secs(60);
            }
        }
        {
            let n = node.lock().unwrap();
            let h = n.health();
            if n.guard.changed(&h) {
                log(&name, &format!("network state: {}", h.warning.clone().unwrap_or_else(|| h.state.to_string())));
            }
        }
        for (peer_work, peer_h, p, s) in answers {
            let (my_h, my_work, my_pool) = {
                let n = node.lock().unwrap();
                (n.chain.height(), n.chain.tip_work(), n.pool.as_ref().map(|x| (x.params.pool_id.clone(), x.height())))
            };
            for a in s["peers"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).take(32) {
                if !a.starts_with("nat://") && !net.peers.lock().unwrap().contains_key(a) {
                    net.learn_from(a, "pex", &p);
                }
            }
            if peer_work < my_work && (peer_h + crate::backfill::MIN_LAG <= my_h || peer_h > my_h) {
                crate::backfill::spawn(node.clone(), net.clone(), p.clone(), peer_h);
            }
            if peer_work > my_work {
                let pulled = pull(&node, &stats, &p, my_h.min(peer_h));
                let trusted = net.peers.lock().unwrap().get(&p).is_some_and(|i| matches!(i.source.as_str(), "builtin" | "config" | "manual"));
                let n = node.lock().unwrap();
                let tip_known = s["tip"].as_str().and_then(|x| from_hex32(x).ok()).is_some_and(|t| n.chain.known(&t));
                let delivered = tip_known && n.chain.tip_work() >= peer_work;
                match pulled {
                    Pulled::Done if delivered => n.guard.proven(&p),
                    Pulled::Done => n.guard.unproven(&p, 4, Instant::now()),
                    Pulled::NoAnswer => n.guard.unproven(&p, 1, Instant::now()),
                    Pulled::Refused if trusted => n.guard.forked(format!("the chain of {p} is heavier and splits off too far back to switch"), Instant::now()),
                    Pulled::Refused => n.guard.unproven(&p, 4, Instant::now()),
                }
            }
            if let Some((pid, ph)) = my_pool {
                if s["pool_id"].as_str() == Some(pid.as_str()) && s["pool_height"].as_u64().unwrap_or(0) > ph {
                    if let Ok(shares) = get_json::<Vec<Share>>(&p, &format!("/p2p/pow/shares?from={}", ph.saturating_sub(20).max(1))) {
                        let mut n = node.lock().unwrap();
                        for sh in shares {
                            let _ = n.add_share(sh, true);
                        }
                        stats.template_gen.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        }
        // next round in 3 s, or at once when a new connection appears (reconnect)
        for _ in 0..12 {
            std::thread::sleep(Duration::from_millis(250));
            if net.peer_addrs().iter().any(|p| !peers.contains(p)) {
                break;
            }
        }
    });
}

/// An address another machine on the internet can be reached at (not private, loopback, link-local,
/// carrier-grade NAT, multicast or documentation space).
pub(crate) fn dialable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_documentation()
                || o[0] == 0 || o[0] >= 224 || (o[0] == 100 && (o[1] & 0xC0) == 64))
        }
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || v.to_ipv4_mapped().is_some())
        }
    }
}

/// "Can you reach me from outside?" A node that opened a port asks a peer to connect back to the
/// address this request came from. Only that address is dialled, only on the status path, with a short
/// timeout and small limits, so it cannot be used to scan other machines. Answer: reachable true/false,
/// or null when this peer cannot tell (the request came through a proxy or from a private address).
fn dialback(net: &Arc<Net>, node: &Shared, req: &Request) -> Response {
    static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let ip = req.peer.ip();
    let proxied = ["x-forwarded-for", "cf-connecting-ip", "x-real-ip"].iter().any(|h| req.headers.contains_key(*h));
    let lab = std::env::var("VEYLON_LAB_DIALBACK_LOCAL").is_ok();
    if proxied || !(dialable(ip) || lab) {
        return Response::json(&json!({"reachable": null, "error": "this request did not come straight from a public internet address"}));
    }
    let port: u16 = match req.q("port").and_then(|x| x.parse().ok()) {
        Some(p) if p >= 1024 => p,
        _ => return Response::error(400, "port must be 1024-65535"),
    };
    if !net.guard.lock().unwrap().allow_up_to(&format!("dialback:{ip}"), now_ms(), 4) {
        return Response::error(429, "too many dial-back requests; slow down");
    }
    if BUSY.fetch_add(1, Ordering::SeqCst) >= 4 {
        BUSY.fetch_sub(1, Ordering::SeqCst);
        return Response::error(503, "busy with other dial-back requests");
    }
    let host = match ip {
        std::net::IpAddr::V4(v) => format!("{v}:{port}"),
        std::net::IpAddr::V6(v) => format!("[{v}]:{port}"),
    };
    let ours = to_hex(&node.lock().unwrap().chain.genesis_hash);
    let reachable = get_json::<Value>(&host, "/p2p/pow/status").ok().and_then(|v| v["genesis_hash"].as_str().map(|g| g == ours)).unwrap_or(false);
    BUSY.fetch_sub(1, Ordering::SeqCst);
    Response::json(&json!({"reachable": reachable, "port": port}))
}

#[cfg(test)]
mod dialback_tests {
    use super::dialable;
    #[test]
    fn only_public_internet_addresses_are_dialled() {
        for ok in ["8.8.8.8", "34.170.11.113", "2001:4860:4860::8888"] {
            assert!(dialable(ok.parse().unwrap()), "{ok}");
        }
        for no in ["127.0.0.1", "10.1.2.3", "192.168.1.5", "172.16.0.9", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1"] {
            assert!(!dialable(no.parse().unwrap()), "{no}");
        }
    }
}

// ------------------------------------------------------------------------------------- rpc

pub(crate) fn is_local(req: &Request) -> bool {
    // A P2P WebSocket frame is a peer speaking, never the owner: a tunnel or local proxy makes
    // that peer look like 127.0.0.1.
    req.conn_id.is_none()
        && req.peer.ip().is_loopback()
        && !req.headers.contains_key("x-forwarded-for")
        && !req.headers.contains_key("cf-connecting-ip")
        && !req.headers.contains_key("x-real-ip")
        // A web page open in the owner's browser also connects from 127.0.0.1. Refuse foreign
        // origins, and foreign host names (a domain re-pointed at 127.0.0.1, "DNS rebinding").
        && req.headers.get("origin").map(|o| o.trim().split_once("://").is_some_and(|(_, rest)| local_host(rest))).unwrap_or(true)
        && req.headers.get("host").map(|h| local_host(h.trim())).unwrap_or(true)
}

/// "host" or "host:port" that can only mean this computer.
fn local_host(value: &str) -> bool {
    let host = match value.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => value.split(':').next().unwrap_or(""),
    };
    matches!(host.to_ascii_lowercase().as_str(), "localhost" | "127.0.0.1" | "::1" | "tauri.localhost")
}

/// Who is asking: the socket address, or the tunnel's client header when the tunnel is on this computer.
fn requester(req: &Request) -> String {
    let ip = req.peer.ip();
    if ip.is_loopback() {
        req.client_ip()
    } else {
        ip.to_string()
    }
}

/// Trust requests one source may make per rate window (10 s).
const TRUST_PER_WINDOW: u32 = 300;

/// Pool records and join requests one source may send per 10 s window.
const POOL_RECORDS_PER_SOURCE: u32 = 30;
/// Records fetched from peers in one sync round.
const POOL_RECORDS_PER_ROUND: usize = 20;
/// Private pools whose shares are compared with peers in one sync round.
const POOL_BOOKS_PER_ROUND: usize = 16;
/// A record with 64 members, 16 invites and its signature is far smaller than this.
const POOL_RECORD_MAX: usize = 64 * 1024;

/// Mempool bounds and congestion policy (node policy, not consensus; QIP-0038 companion).
pub const MEMPOOL_MAX: usize = 5_000;
/// Below this many waiting transactions the fee floor is the plain protocol minimum.
pub const MEMPOOL_CONGEST_TARGET: usize = 1_000;
/// Highest congestion multiplier of the minimum fee.
pub const CONGEST_MAX_MULT: u64 = 16;
/// Transactions one source may send per 10 s window: gossip and direct submit.
const TX_GOSSIP_PER_WINDOW: u32 = 400;
const TX_SUBMIT_PER_WINDOW: u32 = 200;

/// Relayed requests one source may make per rate window (10 s).
const RELAY_PER_WINDOW: u32 = 200;

/// `/p2p/relay/<node id>/p2p/...`: pass a peer request to a node behind NAT over the connection it
/// opened to us. Only peer paths, one hop, the body size limit of every peer message, and nothing is
/// read or changed: the node signs its answers and the asker checks them.
fn relay(net: &Arc<Net>, req: &Request) -> Response {
    let rest = &req.path[veylon_net::RELAY_PREFIX.len()..];
    let Some((id, path)) = rest.split_once('/') else { return Response::error(400, "bad relay path") };
    let path = format!("/{path}");
    if id.len() != 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) || !path.starts_with("/p2p/") || path.starts_with(veylon_net::RELAY_PREFIX) {
        return Response::error(400, "bad relay path");
    }
    if req.body.len() > MAX_MSG {
        return Response::error(413, "message too large");
    }
    if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
        if !net.guard.lock().unwrap().allow_up_to(&format!("relay:{who}"), crate::genesis_builder::now_ms(), RELAY_PER_WINDOW) {
            return Response::error(429, "too many relayed requests; slow down");
        }
    }
    let Some(conn) = veylon_net::ws::lookup(&crate::p2p::relay_key(&id.to_ascii_lowercase())) else {
        return Response::error(404, "that node is not connected here");
    };
    let mut query: Vec<String> = req.query.iter().filter(|(k, _)| k.as_str() != "relayed").map(|(k, v)| format!("{}={}", pct(k), pct(v))).collect();
    query.push("relayed=1".into());
    let target = format!("{path}?{}", query.join("&"));
    let body = (!req.body.is_empty() || req.method == "POST").then_some(req.body.as_slice());
    match conn.call(&req.method, &target, body, Duration::from_secs(20)) {
        Ok((status, bytes)) => Response::bytes(status, "application/json", bytes),
        Err(e) => Response::error(502, &format!("relay: {e}")),
    }
}

fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn throttled(net: &Arc<Net>, req: &Request) -> Option<Response> {
    let ok = net.guard.lock().unwrap().allow(&requester(req), crate::genesis_builder::now_ms());
    (!ok).then(|| Response::error(429, "too many lookups; slow down"))
}

/// An operator entry: a network address, or a permanent node address with an optional hint.
fn add_entry(net: &Arc<Net>, entry: &str) {
    use crate::seeds;
    if let Some((id, hint)) = seeds::parse_node(entry) {
        {
            let mut d = net.disc.lock().unwrap();
            if !d.wanted.contains(&id) {
                d.wanted.push(id.clone());
            }
        }
        if let Some(h) = hint {
            net.disc.lock().unwrap().expected.insert(h.clone(), id);
            net.learn_from(&h, "node", "operator");
        }
    } else if let Ok(a) = seeds::parse_peer(entry) {
        let mut d = net.disc.lock().unwrap();
        if !d.manual.contains(&a) {
            d.manual.push(a.clone());
        }
        drop(d);
        net.learn_from(&a, "manual", "operator");
    }
}

/// What the node knows about how to reach the network (for /api/peers and the desktop app).
/// The entry registry as this node sees it: every signed self-announcement it holds, with the
/// trust state it measured itself. No node is trusted because it is listed; clients check the
/// signatures and the chain on their own.
fn entry_registry(net: &Arc<Net>) -> Value {
    let mut ads: Vec<crate::seeds::Ad> = net.ads.lock().unwrap().values().cloned().collect();
    ads.extend(net.my_ad());
    let me = net.my_address();
    let trust = net.trust.lock().unwrap();
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let entries: Vec<Value> = ads
        .iter()
        .map(|a| {
            let id = crate::trust::id_of_pk(&a.node_pk);
            let state = if id == me { "SELF" } else { trust.records.get(&id).map(|r| r.status()).unwrap_or("UNTRUSTED") };
            *counts.entry(state).or_default() += 1;
            json!({"id": id, "state": state, "group": crate::trust::trust_group(&a.addr), "ad": a})
        })
        .collect();
    let expelled: Vec<Value> = trust.records.iter().filter(|(_, r)| r.banned()).take(256).map(|(id, r)| json!({"id": id, "reason": if r.evicted.is_empty() { &r.revoked } else { &r.evicted }})).collect();
    json!({"me": me, "counts": counts, "entries": entries, "expelled": expelled, "evidence": trust.proofs.len(), "params": trust.params})
}

fn discovery_status(net: &Arc<Net>) -> Value {
    use crate::seeds;
    let (builtin, list, manual, dns, wanted) = {
        let d = net.disc.lock().unwrap();
        (d.builtin.clone(), d.list.as_ref().map(|x| x.1.clone()), d.manual.clone(), d.dns_seeds.clone(), d.wanted.clone())
    };
    let me = net.my_address();
    let directory = net.ads.lock().unwrap().clone();
    let first = net.first_peer.lock().unwrap().clone();
    let book = net.peers.lock().unwrap();
    let entry = |b: &seeds::Bootnode, from: &str| {
        let p = book.get(&b.addr);
        let status = match p {
            Some(p) if p.up => "connected",
            Some(p) if p.fails > 0 => "unreachable",
            Some(p) if p.last_ok_ms > 0 => "reached before",
            _ => "not tried yet",
        };
        json!({"addr": b.addr, "operator": b.operator, "region": b.region, "from": from, "status": status, "last_ok_ms": p.map(|p| p.last_ok_ms).unwrap_or(0)})
    };
    let mut bootnodes: Vec<Value> = builtin.iter().map(|b| entry(b, "built-in")).collect();
    bootnodes.extend(list.iter().flat_map(|l| l.nodes.iter()).filter(|n| !builtin.iter().any(|b| b.addr == n.addr)).map(|n| entry(n, "signed seed list")));
    // A door that does not answer is not listed to anyone.
    bootnodes.retain(|b| b["status"] != "unreachable");
    let public = |a: &str| seeds::valid_address(a) && !seeds::is_private(a);
    // our own permanent address when we are public, else that of a public node we are connected to
    let me_url = net.me();
    let invite = if public(&me_url) {
        Some(seeds::node_link(&me, Some(&me_url)))
    } else {
        directory.iter().find(|(_, a)| public(&a.addr) && book.get(&a.addr).is_some_and(|p| p.up)).map(|(id, a)| seeds::node_link(id, Some(&a.addr)))
            .or_else(|| book.values().find(|p| p.up && public(&p.addr)).map(|p| format!("{}{}", seeds::INVITE, p.addr)))
    };
    let live = |id: &str, a: &seeds::Ad| {
        public(&a.addr)
            && !seeds::is_placeholder(&a.addr)
            && veylon_net::ws::is_alive(&a.addr)
            && book.get(&a.addr).is_some_and(|p| p.node_address == *id && (p.outbound || p.inbound))
    };
    let mut nodes: Vec<Value> = directory
        .iter()
        .filter(|(id, a)| live(id, a))
        .map(|(id, a)| json!({"node_address": seeds::node_link(id, None), "addr": a.addr, "height": a.height, "signed_ms": a.ts_ms, "connected": true}))
        .collect();
    nodes.truncate(100);
    json!({
        "address_book": {"total": book.len(), "reached": book.values().filter(|p| p.last_ok_ms > 0).count(), "anchors": book.values().filter(|p| p.anchor).count()},
        "bootnodes": bootnodes,
        "added_peers": manual,
        "dns_seeds": dns,
        "seed_list": list.map(|l| json!({"version": l.version, "expires": l.expires, "nodes": l.nodes.len()})),
        "node_address": seeds::node_link(&me, None),
        "public": public(&me_url),
        "advertisements": directory.len(),
        "public_dht": crate::rendezvous::status(),
        "tesseract": {
            "corner": crate::mesh::vertex(&me),
            "edges_covered": crate::mesh::vertex(&me).map(|v| crate::mesh::edges_covered(v, book.values().filter(|p| p.up && (p.outbound || p.inbound)).filter_map(|p| crate::mesh::vertex(&p.node_address)))),
        },
        "nodes": nodes,
        "wanted_nodes": wanted,
        "rejected": {"advertisements": net.rejected_ads.load(Ordering::Relaxed), "seed_lists": net.rejected_lists.load(Ordering::Relaxed)},
        "banned": net.guard.lock().unwrap().banned_count(crate::genesis_builder::now_ms()),
        "dht": {"lookups": net.dht_stats[0].load(Ordering::Relaxed), "found": net.dht_stats[1].load(Ordering::Relaxed), "nodes_asked": net.dht_stats[2].load(Ordering::Relaxed)},
        "proxy": veylon_net::proxy::enabled(),
        "reachability": crate::door::label(),
        "onion": crate::onion::current().is_some(),
        "first_peer": first.map(|(ms, addr, source)| json!({"after_ms": ms, "addr": addr, "source": source})),
        "invite": invite,
    })
}

fn pow_block_summary(b: &PowBlock, with_txs: bool) -> Value {
    let mut v = json!({
        "height": b.header.height, "hash": to_hex(&b.hash()), "parent": to_hex(&b.header.parent),
        "timestamp_ms": b.header.timestamp_ms, "algo": Algo::from_u8(b.header.algo).map(|a| a.name()).unwrap_or("?"),
        "difficulty": b.header.difficulty, "nonce": b.header.nonce, "version": b.header.version,
        "protocol_version": b.header.protocol_version(), "tx_count": b.txs.len(),
        "coinbase_total": match b.txs.last() { Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(), _ => 0 },
        "size_bytes": serde_json::to_vec(b).map(|x| x.len()).unwrap_or(0),
    });
    if with_txs {
        v["txs"] = json!(b.txs.iter().map(|t| crate::rpc::tx_summary_at(t, &b.header.chain_id, b.header.height)).collect::<Vec<_>>());
    } else {
        v["tx_kinds"] = json!(b.txs.iter().map(|t| t.kind()).collect::<Vec<_>>());
    }
    v
}

fn mining_status(n: &PowNode, stats: &MinerStats) -> Value {
    let el = stats.started.lock().unwrap().map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0).max(0.001);
    let hc = stats.hashes[0].load(Ordering::Relaxed);
    let hg = stats.hashes[1].load(Ordering::Relaxed);
    let my = (hc + hg) as f64 / el;
    let net_hr = n.chain.hashrate(Algo::Cpu, 30) + n.chain.hashrate(Algo::Gpu, 30);
    let sub = veylon_pow::subsidy(&n.chain.pp, n.chain.height() + 1, n.chain.state.reward_reserve);
    let blocks_per_day = 86_400_000.0 / n.chain.pp.target_block_ms as f64;
    let est = if net_hr > 0.0 { (my / net_hr).min(1.0) * blocks_per_day * sub as f64 } else { 0.0 };
    json!({
        "enabled": n.cfg.mining.enabled, "address": n.cfg.mining.address, "threads": n.cfg.mining.threads, "algo": n.cfg.mining.algo,
        "cpu_percent": n.cfg.mining.cpu_percent, "only_when_idle": n.cfg.mining.only_when_idle, "pause_on_battery": n.cfg.mining.pause_on_battery,
        "mining_pool": n.cfg.mining.pool_id,
        "running_threads": stats.running_threads.load(Ordering::SeqCst), "paused": *stats.paused_reason.lock().unwrap(),
        "hashrate": { "cpu": hc as f64 / el, "gpu": hg as f64 / el, "total": my }, "hashes": { "cpu": hc, "gpu": hg },
        "blocks_found": stats.blocks_found.load(Ordering::SeqCst), "shares_found": stats.shares_found.load(Ordering::SeqCst),
        "found": *stats.found.lock().unwrap(), "network_hashrate": net_hr, "est_qvl_per_day": est / UNIT as f64,
        "gpu_note": "this build mines the GPU algorithm with the CPU reference implementation; an OpenCL/CUDA kernel is a follow-up",
        "pool": n.pool.as_ref().map(|p| p.params.pool_id.clone()),
    })
}

fn metrics(n: &PowNode, stats: &MinerStats, peers: usize) -> String {
    let c = &n.chain;
    format!(
        "# HELP qv_height Best chain height\n# TYPE qv_height gauge\nqv_height {}\nqv_peers {}\nqv_mempool {}\nqv_reorgs_total {}\nqv_difficulty{{algo=\"cpu\"}} {}\nqv_difficulty{{algo=\"gpu\"}} {}\nqv_network_hashrate{{algo=\"cpu\"}} {:.3}\nqv_network_hashrate{{algo=\"gpu\"}} {:.3}\nqv_local_hashes_total{{algo=\"cpu\"}} {}\nqv_local_hashes_total{{algo=\"gpu\"}} {}\nqv_blocks_found_total {}\nqv_shares_found_total {}\nqv_unmined_reserve {}\nqv_uptime_seconds {}\n",
        c.height(), peers, n.mempool.len(), c.reorgs, c.next_difficulty(&c.tip(), Algo::Cpu), c.next_difficulty(&c.tip(), Algo::Gpu),
        c.hashrate(Algo::Cpu, 30), c.hashrate(Algo::Gpu, 30), stats.hashes[0].load(Ordering::Relaxed), stats.hashes[1].load(Ordering::Relaxed),
        stats.blocks_found.load(Ordering::SeqCst), stats.shares_found.load(Ordering::SeqCst), c.state.reward_reserve, n.started.elapsed().as_secs()
    )
}

pub(crate) fn api(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request) -> Response {
    if let Some(r) = private_pool_api(node, net, req) {
        return r;
    }
    if let Some(r) = t6_api(node, net, req) {
        return r;
    }
    if req.path == "/api/veilos" || req.path.starts_with("/api/veilos/") {
        let r = crate::veilos_rpc::api(node, req);
        // .vey names live on the chain: when the local VeilOS registry does not know a name, ask the chain.
        if req.method == "GET" && r.status == 404 {
            if let Some(name) = req.path.strip_prefix("/api/veilos/domain/") {
                let mut q = req.clone();
                q.path = format!("/api/domain/{name}");
                {
                    let c = api(node, net, stats, &q);
                    if c.status == 200 {
                        if let Ok(mut v) = serde_json::from_slice::<Value>(&c.body) {
                            v["ok"] = json!(true);
                            v["found"] = json!(true);
                            v["source"] = json!("chain");
                            return Response::json(&v);
                        }
                    }
                }
            }
        }
        if req.method == "GET" && req.path == "/api/veilos/domains" && r.status == 200 {
            let mut q = req.clone();
            q.path = "/api/domains".to_string();
            if let (Ok(mut v), Some(c)) = (serde_json::from_slice::<Value>(&r.body), Some(api(node, net, stats, &q))) {
                if let Ok(Value::Array(chain)) = serde_json::from_slice::<Value>(&c.body) {
                    if let Some(list) = v.get_mut("domains").and_then(|x| x.as_array_mut()) {
                        for d in chain {
                            let nm = d.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            if !list.iter().any(|e| e.get("name").and_then(|x| x.as_str()) == Some(nm.as_str())) {
                                list.push(d);
                            }
                        }
                        let n = list.len();
                        v["count"] = json!(n);
                        v["source"] = json!("local registry + chain");
                    }
                    return Response::json(&v);
                }
            }
        }
        return r;
    }
    if req.path == "/api/mesh" || req.path.starts_with("/api/mesh/") {
        return crate::veilos_rpc::mesh_api(node, net, req);
    }
    if req.path == "/api/protocol/transparency" || req.path == "/api/protocol/transparency/" {
        return crate::veilos_rpc::protocol_transparency_api(node, net, req);
    }
    if req.path == "/api/market" || req.path.starts_with("/api/market/") {
        return crate::veilos_rpc::market_api(node, req);
    }
    if req.path == "/api/testnet/faucet" || req.path == "/api/testnet/faucet/" {
        return crate::veilos_rpc::testnet_faucet_api(node, req);
    }
    if req.path == "/api/l2" || req.path.starts_with("/api/l2/") {
        return crate::l2seq::api(node, req);
    }
    if req.path == "/api/launchpad" || req.path.starts_with("/api/launchpad/") {
        return crate::veilos_rpc::launchpad_api(node, req);
    }
    if req.path == "/api/capsule" || req.path.starts_with("/api/capsule/") {
        return crate::capsule::api(node, req);
    }
    if req.path == "/api/storage" || req.path.starts_with("/api/storage/") {
        if req.path != "/api/storage" && !is_local(req) {
            return Response::error(403, "local only");
        }
        let Some(st) = crate::holo::store() else { return Response::json(&json!({"enabled": false})) };
        if req.path == "/api/storage" {
            return Response::json(&st.status());
        }
        if let Some(e) = req.path.strip_prefix("/api/storage/archive/") {
            let Ok(e) = e.parse::<u64>() else { return Response::error(400, "bad epoch") };
            return match crate::holo::local_epoch_bytes(node, e) {
                Some(b) => Response::bytes(200, "application/json", b),
                None => Response::error(404, "epoch not complete"),
            };
        }
        if req.path == "/api/storage/restore" && req.method == "POST" {
            let mut peers = net.peer_addrs();
            for p in net.shareable_peers() {
                if !peers.contains(&p) {
                    peers.push(p);
                }
            }
            let rep = crate::holo::restore(&peers, Some(&st), None);
            return Response::json(&rep);
        }
        return Response::error(404, "unknown storage endpoint");
    }
    if req.path.starts_with("/api/swap/") || req.path.starts_with("/api/htlc/") {
        return crate::swapbook::api(node, net, req);
    }
    let seg: Vec<&str> = req.path.trim_start_matches("/api/").split('/').collect();
    match (req.method.as_str(), seg.as_slice()) {
        ("GET", ["status"]) => {
            let mut s = status_snapshot(node);
            s["peers"] = json!(net.peer_addrs().len());
            let (o, i, k) = net.mesh_counts();
            s["p2p_outbound"] = json!(o);
            s["p2p_inbound"] = json!(i);
            s["p2p_known"] = json!(k);
            s["p2p"] = json!(net.me());
            s["reachability"] = json!(crate::door::label());
            s["onion"] = json!(crate::onion::current().is_some());
            Response::json(&s)
        }
        ("GET", ["security"]) => Response::json(&security_report(&node.lock().unwrap().chain)),
        ("GET", ["queue"]) => {
            let n = node.lock().unwrap();
            let fee = req.q("fee").and_then(|f| f.parse::<u64>().ok()).unwrap_or(n.chain.genesis.params.min_fee);
            let (pos, blocks) = n.queue_position(fee);
            let floor = n.fee_floor();
            Response::json(&json!({"waiting": n.mempool.len(), "fee": fee, "accepted_now": fee >= floor.max(n.chain.genesis.params.min_fee), "min_fee_now": n.chain.genesis.params.min_fee.max(floor), "queue_position": pos, "eta_blocks": blocks, "eta_seconds": blocks * n.chain.pp.target_block_ms / 1000}))
        }
        ("GET", ["genesis"]) => Response::json(&node.lock().unwrap().chain.genesis),
        ("GET", ["faucet"]) | ("POST", ["faucet"]) => {
            if !crate::faucet::faucet_enabled(&node.lock().unwrap().chain.genesis.chain_id) {
                return Response::error(404, "no faucet on this node");
            }
            let amount = crate::faucet::amount();
            if req.method == "GET" {
                return match crate::faucet::info(node) {
                    Ok(i) => Response::json(&json!({"enabled": true, "amount": amount, "max_amount": crate::faucet::max_ask(i.payable) * veylon_types::UNIT, "cooldown_s": crate::faucet::cooldown_s(),
                        "address": i.address, "spendable": i.spendable, "pending": i.pending, "note": "testnet coins have no value"})),
                    Err(e) => Response::error(503, &e),
                };
            }
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            // `account` pays the transparent balance (needed to register a name), `address` the private one
            // `amount` (whole test coins, optional) asks for more than the default; the faucet limits it
            let ask = match &body["amount"] {
                Value::Null => None,
                v => match v.as_u64().or_else(|| v.as_str().and_then(|t| t.trim().parse::<u64>().ok())) {
                    Some(n) => Some(n),
                    None => return Response::error(400, "amount must be a whole number of test coins"),
                },
            };
            let sent = if let Some(account) = body["account"].as_str() {
                let Ok(a) = from_hex32(account) else { return Response::error(400, "bad account id") };
                crate::faucet::pay_account(node, a, &req.client_ip()).map(|h| (h, amount))
            } else {
                let Some(address) = body["address"].as_str() else { return Response::error(400, "send {\"address\": \"veyt1...\"}") };
                crate::faucet::request(node, address.trim(), &req.client_ip(), ask)
            };
            match sent {
                Ok((h, paid)) => Response::json(&json!({"tx_hash": to_hex(&h), "amount": paid, "note": "testnet coins have no value"})),
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["scan"]) => {
            let from: u64 = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1);
            let limit: u64 = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(500u64).clamp(1, 2000);
            // An answer carries up to `limit` blocks and looks at no more than twice as many heights; a
            // wallet asks on from `to`. Under the lock only the places of the blocks are taken, all from
            // one state of the chain; old ones are read from disk after it is released.
            let Some(_turn) = crate::p2p::history_turn() else { return Response::error(503, "busy; ask again") };
            let (tip, reach, archive, zk, refs) = {
                let n = node.lock().unwrap();
                let tip = n.chain.height().saturating_sub(n.cfg.scan_confirmations);
                let reach = tip.min(from.saturating_add(2 * limit - 1));
                let refs: Vec<_> = (from..=reach).map(|h| (h, n.chain.block_ref(h))).collect();
                (tip, reach, n.disk.is_none(), n.chain.state.zk_active(), refs)
            };
            let mut blocks = vec![];
            let mut to = reach;
            let mut reader = veylon_chain::BodyReader::default();
            for (h, r) in refs {
                let Some(b) = r.and_then(|r| reader.load(r)) else {
                    // pruned and light nodes: wallets already recognise them and move on
                    if !archive || h == 0 {
                        continue;
                    }
                    // An archive node must never answer with a silent gap: a wallet that misses one
                    // block builds a wrong coin tree and syncs again for ever. An error sends it to
                    // another node.
                    return Response::error(503, &format!("this node is missing block {h}; ask another node"));
                };
                if let Some(c) = b.compact() {
                    blocks.push(c);
                    if blocks.len() as u64 >= limit {
                        to = h;
                        break;
                    }
                }
            }
            // `zk`: a wallet builds a zero-knowledge payment only while the miners' vote has it on (QIP-0043).
            Response::json(&json!({"from": from, "to": to, "tip": tip, "blocks": blocks, "zk": zk}))
        }
        ("GET", ["orphans"]) => {
            let limit: usize = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(50usize).min(200);
            let n = node.lock().unwrap();
            let (count, side) = n.chain.side_blocks(limit);
            let blocks: Vec<Value> = side
                .into_iter()
                .filter_map(|e| {
                    let mut v = pow_block_summary(&*n.chain.block_by_hash(&e.hash)?, false);
                    v["orphan_height"] = json!(e.height);
                    v["orphan_hash"] = json!(to_hex(&e.hash));
                    v["replaced_by"] = json!(n.chain.best.get(e.height as usize).map(|h| to_hex(h)));
                    Some(v)
                })
                .collect();
            Response::json(&json!({"count": count, "reason": "a heavier chain replaced these blocks; their rewards do not count", "blocks": blocks}))
        }
        ("GET", ["blocks", "latest"]) => {
            let limit: u64 = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(20u64).min(200);
            let n = node.lock().unwrap();
            let h = n.chain.height();
            let v: Vec<Value> = (h.saturating_sub(limit - 1).max(1)..=h).rev().filter_map(|x| n.chain.block_at(x)).map(|b| pow_block_summary(&b, false)).collect();
            Response::json(&v)
        }
        // full block as signed (handle proofs need the signatures)
        ("GET", ["raw-block", height]) => {
            let n = node.lock().unwrap();
            match height.parse::<u64>().ok().and_then(|h| n.chain.block_at(h)) {
                Some(b) => Response::json(&*b),
                None => Response::error(404, "block not found"),
            }
        }
        ("GET", ["block", id]) => {
            let n = node.lock().unwrap();
            let b = match id.parse::<u64>() {
                Ok(h) => n.chain.block_at(h),
                Err(_) => from_hex32(id).ok().and_then(|h| n.chain.block_by_hash(&h)),
            };
            match b {
                Some(b) => Response::json(&pow_block_summary(&b, true)),
                None => Response::error(404, "block not found"),
            }
        }
        // Fast receipt: this node's signed "I have this transaction, it conflicts with nothing I know"
        // (or "it is in block N"). Not final settlement; see veylon_types::fastpay.
        ("GET", ["tx", h, "receipt"]) => {
            let Ok(h) = from_hex32(h) else { return Response::error(400, "bad hash") };
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                if !net.guard.lock().unwrap().allow_up_to(&format!("receipt:{who}"), now_ms(), 600) {
                    return Response::error(429, "too many receipt requests; slow down");
                }
            }
            let (chain_id, height, committed) = {
                let n = node.lock().unwrap();
                let cid = n.chain.state.chain_id.clone();
                let tip = n.chain.height();
                if n.waiting(&h).is_some() {
                    (cid, tip, false)
                } else {
                    let mut found = None;
                    for height in (tip.saturating_sub(200).max(1)..=tip).rev() {
                        if n.chain.block_at(height).is_some_and(|b| b.txs.iter().any(|t| t.hash() == h)) {
                            found = Some(height);
                            break;
                        }
                    }
                    match found {
                        Some(bh) => (cid, bh, true),
                        None => return Response::error(404, "this node does not hold that transaction"),
                    }
                }
            };
            let pk = hex::encode(net.identity.public_key());
            let sig = hex::encode(net.identity.sign(&veylon_types::fastpay::receipt_msg(&chain_id, &h, height, committed)));
            Response::json(&veylon_types::fastpay::Receipt { chain_id, tx_hash: to_hex(&h), height, committed, node_id: crate::p2p::node_id_of(&pk), node_pk: pk, sig })
        }
        ("GET", ["tx", h]) => {
            let Ok(h) = from_hex32(h) else { return Response::error(400, "bad hash") };
            let n = node.lock().unwrap();
            if let Some(t) = n.waiting(&h) {
                let mut v = crate::rpc::tx_summary_at(t, &n.chain.state.chain_id, n.chain.height() + 1);
                v["status"] = json!("pending");
                return Response::json(&v);
            }
            let tip = n.chain.height();
            for height in (tip.saturating_sub(5_000).max(1)..=tip).rev() {
                if let Some(b) = n.chain.block_at(height) {
                    if let Some(i) = b.txs.iter().position(|t| t.hash() == h) {
                        let mut v = crate::rpc::tx_summary_at(&b.txs[i], &b.header.chain_id, height);
                        v["status"] = json!("committed");
                        v["height"] = json!(height);
                        v["confirmations"] = json!(tip - height + 1);
                        return Response::json(&v);
                    }
                }
            }
            Response::error(404, "unknown tx (or older than 5000 blocks)")
        }
        ("POST", ["submit"]) => {
            let tx: Tx = match serde_json::from_slice(&req.body) {
                Ok(t) => t,
                Err(e) => return Response::error(400, &format!("bad tx json: {e}")),
            };
            if let Some(who) = veylon_net::limits::source(req.peer.ip(), req.forwarded()) {
                if !net.guard.lock().unwrap().allow_up_to(&format!("txs:{who}"), now_ms(), TX_SUBMIT_PER_WINDOW) {
                    return Response::error(429, "too many transactions from this source; slow down");
                }
            }
            let r = node.lock().unwrap().submit_tx(tx.clone());
            match r {
                Ok(h) => {
                    net.mark_seen_pub(h);
                    net.post_all("/p2p/pow/tx", serde_json::to_vec(&json!({"from": net.me(), "tx": tx})).unwrap(), None);
                    stats.template_gen.fetch_add(1, Ordering::SeqCst);
                    Response::json(&json!({"tx_hash": to_hex(&h)}))
                }
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["supply"]) => {
            let n = node.lock().unwrap();
            let b = n.chain.state.supply_breakdown();
            let total: u128 = b.iter().map(|x| x.1 as u128).sum();
            Response::json(&json!({"breakdown": b, "total": total.to_string(), "invariant_ok": total == TOTAL_SUPPLY as u128, "premine": 0, "mined_total": n.chain.state.total_mined}))
        }
        // Plain-text single numbers for coin trackers (whole VEY with up to 9 decimals). circulating = total = coins mined so far; max = the hard cap.
        ("GET", ["supply", which]) if matches!(*which, "circulating" | "total" | "max") => {
            let v = if *which == "max" { TOTAL_SUPPLY as u128 } else { node.lock().unwrap().chain.state.total_mined as u128 };
            let txt = format!("{}.{:09}", v / 1_000_000_000, v % 1_000_000_000);
            let txt = txt.trim_end_matches('0').trim_end_matches('.').to_string();
            Response::bytes(200, "text/plain; charset=utf-8", txt.into_bytes())
        }
        ("GET", ["modules"]) => {
            let n = node.lock().unwrap();
            let st = &n.chain.state;
            let v: Vec<_> = veylon_types::modules::MODULES.iter().map(|m| {
                let live = match m.stage {
                    veylon_types::modules::Stage::Genesis => true,
                    veylon_types::modules::Stage::Deployable => st.deployments.values().any(|d| Some(d.name.as_str()) == m.deployment && d.status == "active"),
                    veylon_types::modules::Stage::Spec => false,
                };
                json!({"id": m.id, "version": m.version, "name": m.name, "stage": m.stage, "deployment": m.deployment, "qip": m.qip, "active": live})
            }).collect();
            // deployments that this binary knows but no registry module describes (e.g. new QIPs)
            let mut v = v;
            for d in st.deployments.values() {
                if !veylon_types::modules::MODULES.iter().any(|m| m.deployment == Some(d.name.as_str())) && d.name.starts_with("qip-") {
                    v.push(json!({"id": d.name, "version": 1, "name": d.name, "stage": "Deployable", "deployment": d.name, "active": d.status == "active", "status": d.status}));
                }
            }
            Response::json(&v)
        }
        // Module DEX v1 ("Veylon Pools"): every token on the chain is listed; a token with a pool shows its numbers.
        ("GET", ["dex"]) | ("GET", ["dex", "pools"]) => Response::json(&dex_info(&node.lock().unwrap().chain.state)),
        ("GET", ["dex", "token", id]) => {
            let n = node.lock().unwrap();
            market_page(&n.chain.state, id, req.q("frame").as_deref().unwrap_or("1m"))
        }
        // Token page text and picture, named on chain by their SHA-256 (see dexmeta.rs).
        ("GET", ["dex", "meta", hash]) => {
            let Ok(h) = from_hex32(hash) else { return Response::error(400, "hash must be 64 hex characters") };
            let (dir, named) = dex_meta_place(node, &h);
            if !named {
                return Response::error(404, "no token on this chain names this content");
            }
            let found = crate::dexmeta::load(&dir, &h).or_else(|| {
                let mut peers = net.peer_addrs();
                for p in net.shareable_peers() {
                    if !peers.contains(&p) {
                        peers.push(p);
                    }
                }
                crate::dexmeta::pull(&dir, &h, &peers)
            });
            match found {
                Some(b) => Response::bytes(200, "application/json", b),
                None => Response::error(404, "this node does not have it yet"),
            }
        }
        ("POST", ["dex", "meta"]) => {
            if req.body.len() > crate::dexmeta::MAX_META {
                return Response::error(413, "too large: 64 KB at most");
            }
            let h = crate::dexmeta::hash_of(&req.body);
            let (dir, named) = dex_meta_place(node, &h);
            if !named {
                return Response::error(404, "no token on this chain names this content: create the token first");
            }
            match crate::dexmeta::store(&dir, &req.body) {
                Ok(h) => Response::json(&json!({"hash": to_hex(&h)})),
                Err(e) => Response::error(400, e),
            }
        }
        ("GET", ["dex", "quote"]) => {
            let n = node.lock().unwrap();
            let s = &n.chain.state;
            let Some(token) = req.q("token").and_then(|x| from_hex32(&x).ok()) else { return Response::error(400, "token=<64 hex>") };
            let want_curve = matches!(req.q("curve").as_deref(), Some("1") | Some("true"));
            if want_curve {
                let Some(curve) = s.dex_curves.get(&to_hex(&token)) else { return Response::error(404, "this token is not on the curve") };
                if curve.graduated {
                    return Response::error(409, "this token has graduated: trade it in the pool");
                }
                let vey_in = matches!(req.q("vey_in").as_deref(), Some("1") | Some("true"));
                let Some(amount) = req.q("amount").and_then(|x| x.parse::<u64>().ok()) else { return Response::error(400, "amount=<base units>") };
                let q = if vey_in {
                    veylon_types::dex::curve_quote(curve.virtual_vey, curve.virtual_tok, amount)
                } else {
                    veylon_types::dex::curve_quote(curve.virtual_tok, curve.virtual_vey, amount)
                };
                return Response::json(&json!({
                    "enabled": veylon_types::dex::curve_active(&s.chain_id, s.height),
                    "kind": "curve",
                    "quote": q,
                    "reserve_vey": curve.real_vey,
                    "reserve_tok": curve.tokens_left,
                    "virtual_vey": curve.virtual_vey,
                    "virtual_tok": curve.virtual_tok,
                    "fee_bps": veylon_types::dex::CURVE_FEE_BPS as u64,
                }));
            }
            let Some(pool) = s.dex_pool(&token) else { return Response::error(404, "this token has no pool yet") };
            let vey_in = matches!(req.q("vey_in").as_deref(), Some("1") | Some("true"));
            let Some(amount) = req.q("amount").and_then(|x| x.parse::<u64>().ok()) else { return Response::error(400, "amount=<base units>") };
            let q = veylon_types::dex::quote(pool, vey_in, amount);
            Response::json(&json!({ "enabled": s.dex_enabled(), "quote": q, "reserve_vey": pool.reserve_vey, "reserve_tok": pool.reserve_tok, "max_in": (if vey_in { pool.reserve_vey } else { pool.reserve_tok }) as u128 * veylon_types::dex::DEX_MAX_TRADE_PERCENT / 100 }))
        }
        ("GET", ["dex", "positions", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            let n = node.lock().unwrap();
            let s = &n.chain.state;
            let rows: Vec<Value> = s
                .dex_positions_of(&a)
                .into_iter()
                .filter_map(|(t, sh)| {
                    let p = s.dex_pool(&t)?;
                    Some(json!({ "token": to_hex(&t), "symbol": s.tokens.get(&t).map(|x| x.symbol.clone()), "shares": sh, "of_total": p.shares,
                        "locked_shares": s.dex_lock_of(&t, &a).map(|l| l.0).unwrap_or(0), "locked_until": s.dex_lock_of(&t, &a).map(|l| l.1).unwrap_or(0),
                        "vey_value": (sh as u128 * p.reserve_vey as u128 / p.shares as u128) as u64, "token_value": (sh as u128 * p.reserve_tok as u128 / p.shares as u128) as u64 }))
                })
                .collect();
            Response::json(&json!({ "positions": rows }))
        }
        // Staking ("Resonance Vault", test chains only): the rules, the totals and one account's locks.
        ("GET", ["vault"]) => Response::json(&vault_info(&node.lock().unwrap().chain.state, None)),
        ("GET", ["vault", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            Response::json(&vault_info(&node.lock().unwrap().chain.state, Some(a)))
        }
        ("GET", ["tokens"]) => Response::json(&node.lock().unwrap().chain.state.tokens.values().cloned().collect::<Vec<_>>()),
        ("GET", ["tokens", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            Response::json(&node.lock().unwrap().chain.state.token_balances_of(&a))
        }
        ("GET", ["account", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            let n = node.lock().unwrap();
            let mut v = serde_json::to_value(n.chain.state.account_view(&a)).unwrap();
            v["tokens"] = json!(n.chain.state.token_balances_of(&a));
            v["handle"] = json!(n.chain.state.handle_of(&a).map(|r| &r.name));
            Response::json(&v)
        }
        // Module HANDLE v1 (vey1@ names). A wallet checks a resolved record against the signed
        // transaction `record.tx` (GET /api/tx/<hash>) and shows `fingerprint` before a first payment.
        // Module PURSE v1 (test chains): what a wallet caches while online to check payments offline.
        ("GET", ["purses", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            let n = node.lock().unwrap();
            let s = &n.chain.state;
            Response::json(&json!({
                "enabled": s.purses_enabled(), "chain_id": s.chain_id, "height": s.height,
                "min_fee": s.params.min_fee,
                "faults": s.purse_faults.get(&to_hex(&a)).copied().unwrap_or(0),
                "purses": s.purses_of(&a),
            }))
        }
        ("GET", ["purse", id]) => {
            let Ok(id) = from_hex32(id) else { return Response::error(400, "bad purse id") };
            let n = node.lock().unwrap();
            match n.chain.state.purse(&id) {
                Some(p) => Response::json(p),
                None => Response::error(404, "no such purse (or it is closed)"),
            }
        }
        ("GET", ["handle", name]) => {
            let n = node.lock().unwrap();
            // browsers send the "@" of vey1@name percent-encoded
            match n.chain.state.resolve_handle(&name.replace("%40", "@")) {
                Err(e) => Response::error(400, &e),
                Ok(Some(h)) => Response::json(&h),
                Ok(None) => Response::error(404, "no wallet has this handle"),
            }
        }
        ("GET", ["handle-params", acc]) => {
            let Ok(a) = from_hex32(acc) else { return Response::error(400, "bad account id") };
            let n = node.lock().unwrap();
            let s = &n.chain.state;
            let candidates: Vec<Value> = if s.handles_enabled() {
                s.handle_candidates(&a, 8).into_iter().map(|(counter, name)| json!({"counter": counter, "name": name})).collect()
            } else {
                vec![]
            };
            Response::json(&json!({
                "enabled": s.handles_enabled(), "chain_id": s.chain_id, "height": s.height,
                "anchor": s.anchors.back().map(|h| to_hex(h)),
                "tier": veylon_types::handle::open_tier(s.handles.len() as u64).id,
                "claimed": s.handles.len(), "pow_bits": s.handle_pow_bits_hint(),
                "current": s.handle_of(&a), "candidates": candidates,
            }))
        }
        ("GET", ["domain", name]) => {
            let n = node.lock().unwrap();
            let path = match normalize_domain_path(name) {
                Ok(p) => p,
                Err(e) => return Response::error(400, &e),
            };
            match n.chain.state.resolve_domain(&path) {
                Some(d) => {
                    let mut v = serde_json::to_value(&d).unwrap();
                    v["phishing_warning"] = json!(path.split('.').find_map(domain_phishing_warning));
                    Response::json(&v)
                }
                None => Response::error(404, "domain not registered"),
            }
        }
        ("GET", ["domains"]) => Response::json(&node.lock().unwrap().chain.state.domains.values().take(1000).cloned().collect::<Vec<_>>()),
        ("GET", ["domain-price", name]) => {
            let label = match normalize_domain(name) {
                Ok(l) => l,
                Err(e) => return Response::error(400, &e),
            };
            let (chain_id, height, block_ms) = {
                let n = node.lock().unwrap();
                (n.chain.state.chain_id.clone(), n.chain.state.height + 1, n.chain.state.params.block_time_ms.max(1))
            };
            let flex = domain_flex_active(&chain_id, height);
            // flex chains: ?days=N or ?forever=1 (terms is an alias of days there)
            let terms: u32 = if flex && req.q("forever").is_some_and(|v| v == "1" || v == "true") {
                DOMAIN_FOREVER
            } else {
                req.q("days").or_else(|| req.q("terms")).and_then(|x| x.parse().ok()).unwrap_or(1)
            };
            if let Err(e) = domain_label_check(&chain_id, height, &label) {
                return Response::error(400, &e);
            }
            match domain_price_at(&chain_id, height, &label, terms) {
                Some(p) if flex => {
                    let entry = domain_flex_entry(&label);
                    let day_blocks = 86_400_000 / block_ms;
                    let forever = terms == DOMAIN_FOREVER;
                    let split = domain_split(&chain_id, height, p);
                    Response::json(&json!({
                        "name": format!("{label}{DOMAIN_SUFFIX}"), "rules": "flex", "terms": terms,
                        "days": if forever { Value::Null } else { json!(terms) }, "forever": forever,
                        "blocks": if forever { Value::Null } else { json!(day_blocks * terms as u64) }, "day_blocks": day_blocks,
                        "price": p, "entry": entry, "rent": p - entry, "premium": label.len() <= 2,
                        "burned": split.0, "to_treasury": split.1, "to_reward_reserve": split.2,
                        "max_days": DOMAIN_FLEX_MAX_DAYS, "phishing_warning": domain_phishing_warning(&label),
                    }))
                }
                Some(p) => {
                    let (burned, to_treasury, reserve) = domain_split(&chain_id, height, p);
                    Response::json(&json!({"name": format!("{label}{DOMAIN_SUFFIX}"), "rules": "terms", "terms": terms, "term_blocks": DOMAIN_TERM_BLOCKS, "price": p, "burned": burned, "to_treasury": to_treasury, "to_reward_reserve": reserve, "phishing_warning": domain_phishing_warning(&label)}))
                }
                None => Response::error(400, &domain_terms_hint(&chain_id, height)),
            }
        }
        ("GET", ["treasury"]) => Response::json(&crate::treasury_api::info(&node.lock().unwrap().chain.state)),
        ("GET", ["treasury", "fragment", i]) => {
            let n = node.lock().unwrap();
            match i.parse::<usize>().ok().and_then(|i| crate::treasury_api::fragment(&n.chain.state, i)) {
                Some(v) => Response::json(&v),
                None => Response::error(404, "no such fragment (there are 6, from 0, once a snapshot exists)"),
            }
        }
        ("GET", ["treasury", "quote"]) => {
            let cents = req.q("cents").and_then(|x| x.parse().ok()).unwrap_or(0);
            match crate::treasury_api::quote(&node.lock().unwrap().chain.state, cents) {
                Ok(v) => Response::json(&v),
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["rollups"]) => Response::json(&node.lock().unwrap().chain.state.rollups.values().cloned().collect::<Vec<_>>()),
        ("POST", ["peers", "add"]) => {
            if !is_local(req) {
                return Response::error(403, "adding peers is only allowed from this computer");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let addr = match crate::seeds::parse_entry(v["peer"].as_str().unwrap_or("")) {
                Ok(a) => a,
                Err(e) => return Response::error(400, &e),
            };
            add_entry(net, &addr);
            let mut n = node.lock().unwrap();
            if !n.cfg.add_peers.contains(&addr) {
                n.cfg.add_peers.push(addr.clone());
                if let Some(p) = n.cfg_path.clone() {
                    let _ = n.cfg.save(&p);
                }
            }
            Response::json(&json!({"added": addr}))
        }
        ("GET", ["trust"]) => {
            let me = net.my_address();
            let trust = net.trust.lock().unwrap();
            Response::json(&json!({"me": me, "seen_by": trust.seen_by, "trust": trust.view(req.q("id"))}))
        }
        ("GET", ["entries"]) => Response::json(&entry_registry(net)),
        ("GET", ["network"]) | ("GET", ["peers"]) => {
            let (o, i, k) = net.mesh_counts();
            let mut peers: Vec<_> = net.peers.lock().unwrap().values().filter(|p| p.up || p.outbound || p.inbound).cloned().collect();
            peers.truncate(200);
            let waiting = node.lock().unwrap().chain.orphan_stats();
            Response::json(&json!({"self": net.me(), "node_id": net.node_id, "outbound": o, "inbound": i, "known_addresses": k,
                "limits": {"outbound": crate::p2p::MAX_OUTBOUND, "inbound": crate::p2p::MAX_INBOUND, "outbound_per_group": crate::p2p::MAX_OUT_PER_GROUP}, "pq_transport": veylon_net::pq::stats(), "pq_links": veylon_net::pqws::stats(), "ws_requests": {"running": veylon_net::ws::load().0, "refused_busy": veylon_net::ws::load().1}, "peers": peers, "discovery": discovery_status(net), "trust": net.trust.lock().unwrap().view(None), "overload": {"open_connections": veylon_net::limits::stats().0, "refused_connections": veylon_net::limits::stats().1, "rate_limited_requests": veylon_net::limits::stats().2, "waiting_blocks": waiting.0, "waiting_block_bytes": waiting.1}}))
        }
        ("GET", ["mining"]) => {
            let n = node.lock().unwrap();
            let mut s = mining_status(&n, stats);
            if is_local(req) {
                s["name"] = json!(n.cfg.mining.machine);
                if let Some(dir) = n.cfg_path.as_ref().and_then(|p| p.parent()) {
                    s["own_key"] = json!(own_key_address(dir));
                    s["needs_choice"] = json!(Address::decode(&n.cfg.mining.address).is_err() || unchosen_own_key(&n.chain.genesis.chain_id, &n.cfg.mining, dir));
                }
            }
            Response::json(&s)
        }
        ("POST", ["mining"]) => {
            if !is_local(req) {
                return Response::error(403, "mining control is only allowed from this computer");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let mut n = node.lock().unwrap();
            let was = n.cfg.mining.enabled;
            if let Some(a) = v["address"].as_str() {
                if Address::decode(a).is_err() {
                    return Response::error(400, "bad payout address");
                }
                n.cfg.mining.address = a.to_string();
                n.cfg.mining.address_chosen = true;
            }
            // QIP-0029: which treasury proposals the blocks mined here approve
            if let Some(list) = v["treasury_yes"].as_array() {
                let ids: Vec<u32> = list.iter().filter_map(|x| x.as_u64().and_then(|x| u32::try_from(x).ok())).take(4).collect();
                n.cfg.mining.treasury_yes = ids.clone();
                n.chain.treasury_yes = ids;
            }
            if let Some(name) = v["name"].as_str() {
                n.cfg.mining.machine = veylon_types::cbtag::clean_name(name);
            }
            // "pool": a private pool id or "public" to mine in, "" to mine alone again
            if let Some(id) = v["pool"].as_str() {
                n.cfg.mining.pool_id = Some(id.to_string()).filter(|x| !x.is_empty());
                stats.template_gen.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(t) = v["threads"].as_u64() {
                n.cfg.mining.threads = (t as usize).clamp(1, 256);
            }
            if let Some(p) = v["cpu_percent"].as_u64() {
                n.cfg.mining.cpu_percent = p.clamp(1, 100);
            }
            if let Some(a) = v["algo"].as_str() {
                if !["cpu", "gpu", "both"].contains(&a) {
                    return Response::error(400, "algo: cpu|gpu|both");
                }
                n.cfg.mining.algo = a.into();
            }
            for k in ["only_when_idle", "pause_on_battery"] {
                if let Some(b) = v[k].as_bool() {
                    if k == "only_when_idle" {
                        n.cfg.mining.only_when_idle = b
                    } else {
                        n.cfg.mining.pause_on_battery = b
                    }
                }
            }
            if let Some(e) = v["enabled"].as_bool() {
                // the payout is always the user's own choice: nothing is filled in for them
                let unchosen = n.cfg_path.as_ref().and_then(|p| p.parent()).is_some_and(|dir| unchosen_own_key(&n.chain.genesis.chain_id, &n.cfg.mining, dir));
                if e && (Address::decode(&n.cfg.mining.address).is_err() || unchosen) {
                    return Response::error(400, "set a payout address first");
                }
                n.cfg.mining.enabled = e;
            }
            if let Some(p) = n.cfg_path.clone() {
                let _ = n.cfg.save(&p);
            }
            let now = n.cfg.mining.enabled;
            let threads_changed = v.get("threads").is_some() || v.get("algo").is_some();
            drop(n);
            if now && (!was || threads_changed) {
                stats.stop_all.store(true, Ordering::SeqCst);
                let t = Instant::now();
                while stats.running_threads.load(Ordering::SeqCst) > 0 && t.elapsed() < Duration::from_secs(15) {
                    std::thread::sleep(Duration::from_millis(50));
                }
                for h in &stats.hashes {
                    h.store(0, Ordering::Relaxed);
                }
                start_miners(node.clone(), net.clone(), stats.clone());
            } else if !now {
                stats.stop_all.store(true, Ordering::SeqCst);
            }
            Response::json(&mining_status(&node.lock().unwrap(), stats))
        }
        // external miners (veylon-miner, solo): get a job, submit a solved block
        ("GET", ["mining", "template"]) => {
            let Some(a) = req.q("address") else { return Response::error(400, "need ?address=vey1...") };
            let algo = req.q("algo").and_then(Algo::parse).unwrap_or(Algo::Cpu);
            let n = node.lock().unwrap();
            if let Err(e) = n.mining_gate() {
                return Response::error(503, &e);
            }
            let name = req.q("name").unwrap_or("");
            let r = Address::decode(a).and_then(|ad| n.chain.template_named(&[(ad.clone(), 1)], algo, &n.mempool, now_ms(), 0, n.chain.public_payout, Some((&ad, name))));
            match r {
                Ok(b) => {
                    let mut v = json!({"block": b, "pre_hash": to_hex(&b.header.pre_hash()), "difficulty": b.header.difficulty, "height": b.header.height, "pow": n.chain.pp});
                    // QV-RAM: epoch seed (miner builds its dataset from it) + id of the state view
                    // (fetch the commitments from /api/mining/state only when the id changes)
                    if let Ok(Some(j)) = n.chain.ram_job(&b.header.parent, b.header.height) {
                        v["ram_seed"] = json!(to_hex(&j.seed));
                        v["state_id"] = json!(to_hex(&state_id(&j.state)));
                        v["state_len"] = json!(j.state.len());
                    }
                    Response::json(&v)
                }
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["mining", "state"]) => {
            // the node is free again before the answer is written: writing millions of bytes of it under
            // the lock held up every other request
            let job = {
                let n = node.lock().unwrap();
                let tip = n.chain.tip();
                let h = n.chain.height() + 1;
                n.chain.ram_job(&tip, h)
            };
            match job {
                Ok(Some(j)) => state_reply(&j.state, req.q("after"), req.q("limit"), req.q("bin") == Some("1")),
                Ok(None) => Response::error(400, "not a QV-RAM chain"),
                Err(e) => Response::error(400, &e),
            }
        }
        ("POST", ["mining", "submit"]) => {
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let Ok(b) = serde_json::from_value::<PowBlock>(v["block"].clone()) else { return Response::error(400, "need {\"block\": ...}") };
            if let Err(e) = node.lock().unwrap().mining_gate() {
                return Response::error(503, &e);
            }
            let r = node.lock().unwrap().add_block(b.clone(), true);
            match r {
                Ok(a) => {
                    if matches!(a, Added::Tip | Added::Reorg { .. }) {
                        net.mark_seen_pub(b.hash());
                        net.post_all("/p2p/pow/block", serde_json::to_vec(&json!({"from": net.me(), "block": b})).unwrap(), None);
                        stats.template_gen.fetch_add(1, Ordering::SeqCst);
                    }
                    Response::json(&json!({"result": format!("{a:?}")}))
                }
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["pool"]) => {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            let share_chain = n.pool.as_ref().map(|p| {
                let eps: Vec<String> = p.members().into_iter().map(|m| m.0).filter(|e| e.starts_with("ws") || e.starts_with("http")).collect();
                json!({"pool_id": p.params.pool_id, "share_height": p.height(), "shares_known": p.len(), "ratio": p.params.ratio, "window": p.params.window, "fee_bps": 0,
                    "members": p.members(), "miners": p.miners().into_iter().map(|(a, w)| json!({"address": a, "weight": w.to_string()})).collect::<Vec<_>>(), "invite": p.params.invite(&eps)})
            });
            let invite = share_chain.as_ref().and_then(|s| s["invite"].as_str().map(|x| x.to_string()));
            // a node with no pool server of its own serves the public pool
            let off = json!({"enabled": false, "mode": null, "pool_id": n.pool.as_ref().map(|p| p.params.pool_id.clone()), "invite": invite,
                "network_difficulty": n.chain.next_difficulty(&n.chain.tip(), Algo::Cpu), "height": n.chain.height(), "active_workers": 0, "blocks_found": 0, "total_shares": 0, "window_shares": 0, "workers": [],
                "note": "No pool is served by this node"});
            let mut v = match pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, false) {
                Some(ps) => {
                    ps.refresh(&n.chain);
                    ps.flush();
                    ps.status(&n.chain, invite, now_ms())
                }
                None => off,
            };
            v["share_chain"] = share_chain.unwrap_or(Value::Null);
            Response::json(&v)
        }
        ("GET", ["pool", "ledger"]) => {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            // ?network=1 = the public pool's books even when this node runs a private pool
            let network = req.q("network").is_some() || n.pool_server.is_none();
            let p = match n.pool_server.as_mut() {
                Some(p) if p.bank.is_some() || !network => Some(p),
                _ => n.pool_book.as_mut(),
            };
            match p.map(|p| {
                p.refresh(&n.chain);
                p.flush();
                p.ledger_view(req.q("address"))
            }) {
                Some(v) if !v.is_null() => Response::json(&v),
                _ => Response::error(404, "this pool does not use the share bank"),
            }
        }
        ("GET", ["pool", "members"]) => {
            if !is_local(req) {
                return Response::error(403, "the member list is only shown on this computer");
            }
            let n = node.lock().unwrap();
            match n.pool_server.as_ref() {
                Some(ps) => Response::json(&ps.members_view()),
                None => Response::error(404, "no pool server on this node"),
            }
        }
        ("POST", ["pool", "members"]) => {
            if !is_local(req) {
                return Response::error(403, "only the owner on this computer can change the members");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let list = |k: &str| -> Vec<String> { v[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).take(200).collect()).unwrap_or_default() };
            let mut n = node.lock().unwrap();
            let Some(ps) = n.pool_server.as_mut() else { return Response::error(404, "no pool server on this node") };
            let added = match ps.approve(&list("approve")) {
                Ok(c) => c,
                Err(e) => return Response::error(400, &e),
            };
            let removed = ps.remove_members(&list("remove"));
            Response::json(&json!({"ok": true, "approved": added, "removed": removed}))
        }
        ("POST", ["pool", "private"]) => {
            // create a private share-bank pool on THIS node: a key, an approved member list, fee 0 unless asked
            if !is_local(req) {
                return Response::error(403, "a private pool can only be created from this computer");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let mut n = node.lock().unwrap();
            if n.pool_server.is_some() {
                return Response::error(409, "this node already runs a pool server: stop it first (veylon-node start --no-pool)");
            }
            let name: String = v["name"].as_str().unwrap_or("friends").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(40).collect();
            let mut c = crate::poolsrv::PoolServerConfig { name: if name.is_empty() { "friends".into() } else { name }, ..Default::default() };
            c.bank_preset();
            c.members_only = true;
            c.access_key = to_hex(&veylon_crypto::hash::random32())[..32].to_string();
            if let Some(f) = v["fee_bps"].as_u64().filter(|f| *f > 0) {
                c.fee_bps = f;
                c.fee_address = v["fee_address"].as_str().unwrap_or("").to_string();
            }
            if let Err(e) = c.validate() {
                return Response::error(400, &e);
            }
            let key = c.access_key.clone();
            let mut ps = crate::poolsrv::PoolServer::new(c.clone(), &n.chain.genesis.chain_id, &n.cfg.name);
            ps.attach_store(&n.cfg.data_dir);
            if let Some(a) = v["owner"].as_str() {
                let _ = ps.approve(&[a.to_string()]);
            }
            let pool_id = ps.pool_id.clone();
            n.chain.public_payout = true;
            n.pool_server = Some(ps);
            n.cfg.pool_server = Some(c.clone());
            if let Some(p) = n.cfg_path.clone() {
                let _ = n.cfg.save(&p);
            }
            Response::json(&json!({"ok": true, "pool_id": pool_id, "name": c.name, "key": key, "fee_bps": c.fee_bps, "members_only": true, "note": "share the invite only with people you trust; approve each address in the member list"}))
        }
        ("POST", ["pool"]) => {
            // {"create": "<name>"} or {"join": "qvpool:<id>@endpoints"} or {"leave": true} — local only; restart required
            if !is_local(req) {
                return Response::error(403, "pool control is only allowed from this computer");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let mut n = node.lock().unwrap();
            let mut new_bootnodes = vec![];
            let id = if let Some(name) = v["create"].as_str() {
                let clean: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(40).collect();
                format!("{}-{}", if clean.is_empty() { "pool" } else { &clean }, &to_hex(&veylon_crypto::hash::random32())[..8])
            } else if let Some(inv) = v["join"].as_str() {
                match PoolParams::parse_invite(inv) {
                    Ok((id, eps)) => {
                        new_bootnodes = eps;
                        id
                    }
                    Err(e) => return Response::error(400, &e),
                }
            } else if v["leave"].as_bool() == Some(true) {
                n.cfg.pool = None;
                if let Some(p) = n.cfg_path.clone() {
                    let _ = n.cfg.save(&p);
                }
                return Response::json(&json!({"ok": true, "restart_required": true}));
            } else {
                return Response::error(400, "need create, join or leave");
            };
            n.cfg.pool = Some(PoolConfig { pool_id: id.clone(), ratio: 20, window: 60 });
            for b in new_bootnodes {
                if !n.cfg.bootnodes.contains(&b) {
                    n.cfg.bootnodes.push(b);
                }
            }
            if let Some(p) = n.cfg_path.clone() {
                let _ = n.cfg.save(&p);
            }
            let eps: Vec<String> = n.cfg.p2p_external.clone().into_iter().collect();
            Response::json(&json!({"ok": true, "pool_id": id, "invite": PoolParams::new(&id).invite(&eps), "restart_required": true}))
        }
        _ => Response::error(404, "unknown endpoint"),
    }
}

/// JSON-RPC 2.0 facade over the public REST API (for AI agents / scripts). Deliberately limited to
/// read-only queries plus submission of already-signed transactions: there is no admin, config,
/// code-upload or remote-execution method, and none can be added at runtime.
pub const JSONRPC_METHODS: &[&str] = &["veylon_status", "veylon_getGenesis", "veylon_getBlock", "veylon_getLatestBlocks", "veylon_getTx", "veylon_getAccount",
    "veylon_getTokens", "veylon_getTokenBalances", "veylon_getRollups", "veylon_getSupply", "veylon_getModules", "veylon_getTreasury", "veylon_getPeers", "veylon_getMining", "veylon_resolveDomain", "veylon_getDomainPrice", "veylon_submitTx", "rpc_methods",
    "eth_chainId", "net_version", "web3_clientVersion", "eth_blockNumber", "eth_getBalance", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash", "eth_gasPrice", "eth_syncing"];

fn jsonrpc_one(node: &Arc<Mutex<PowNode>>, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request, v: &serde_json::Value) -> serde_json::Value {
    let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let p = v.get("params").cloned().unwrap_or(serde_json::Value::Null);
    let arg = |i: usize| -> String {
        match p.get(i).cloned().unwrap_or(serde_json::Value::Null) {
            serde_json::Value::String(s) => s,
            serde_json::Value::Null => String::new(),
            o => o.to_string(),
        }
    };
    let enc = |s: String| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>();
    // a character that is not allowed stays visible as '_' so it can never turn into another name; a name
    // path is at most 4 labels of 100
    let enc_dom = |s: String| s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).take(512).collect::<String>();
    let mname = v["method"].as_str().unwrap_or("");
    if crate::ethrpc::is_eth_method(mname) {
        // E1: read-only Ethereum-compatible methods (privileged namespaces -> -32601)
        let n = node.lock().unwrap();
        return match crate::ethrpc::handle(&n.chain, &n.mempool, mname, &p) {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err((code, msg)) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}}),
        };
    }
    let mut q = std::collections::HashMap::new();
    let (method, path, body): (&str, String, Vec<u8>) = match v["method"].as_str().unwrap_or("") {
        "rpc_methods" => return json!({"jsonrpc": "2.0", "id": id, "result": {"methods": JSONRPC_METHODS, "access": "read-only queries + submission of signed transactions; no admin or remote-execution methods exist"}}),
        "veylon_status" => ("GET", "/api/status".into(), vec![]),
        "veylon_getGenesis" => ("GET", "/api/genesis".into(), vec![]),
        "veylon_getBlock" => ("GET", format!("/api/block/{}", enc(arg(0))), vec![]),
        "veylon_getLatestBlocks" => {
            q.insert("limit".to_string(), enc(arg(0)));
            ("GET", "/api/blocks/latest".into(), vec![])
        }
        "veylon_getTx" => ("GET", format!("/api/tx/{}", enc(arg(0))), vec![]),
        "veylon_getAccount" => ("GET", format!("/api/account/{}", enc(arg(0))), vec![]),
        "veylon_getTokens" => ("GET", "/api/tokens".into(), vec![]),
        "veylon_getTokenBalances" => ("GET", format!("/api/tokens/{}", enc(arg(0))), vec![]),
        "veylon_getRollups" => ("GET", "/api/rollups".into(), vec![]),
        "veylon_getSupply" => ("GET", "/api/supply".into(), vec![]),
        "veylon_getModules" => ("GET", "/api/modules".into(), vec![]),
        "veylon_getTreasury" => ("GET", "/api/treasury".into(), vec![]),
        "veylon_getPeers" => ("GET", "/api/peers".into(), vec![]),
        "veylon_getMining" => ("GET", "/api/mining".into(), vec![]),
        "veylon_resolveDomain" => ("GET", format!("/api/domain/{}", enc_dom(arg(0))), vec![]),
        "veylon_getDomainPrice" => {
            q.insert("terms".to_string(), enc(arg(1)));
            ("GET", format!("/api/domain-price/{}", enc_dom(arg(0))), vec![])
        }
        "veylon_submitTx" => ("POST", "/api/submit".into(), serde_json::to_vec(&p.get(0).cloned().unwrap_or(serde_json::Value::Null)).unwrap()),
        m => return json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("method not found: {m} (see rpc_methods)")}}),
    };
    let inner = Request { method: method.into(), path, body, query: q, ..req.clone() };
    let r = api(node, net, stats, &inner);
    let val: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
    if r.status == 200 {
        json!({"jsonrpc": "2.0", "id": id, "result": val})
    } else {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": val.get("error").cloned().unwrap_or(json!(format!("HTTP {}", r.status)))}})
    }
}

fn jsonrpc(node: &Arc<Mutex<PowNode>>, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request) -> Response {
    let v: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return Response::json(&json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}})),
    };
    match v {
        serde_json::Value::Array(a) => Response::json(&serde_json::Value::Array(a.iter().take(50).map(|x| jsonrpc_one(node, net, stats, req, x)).collect())),
        o => Response::json(&jsonrpc_one(node, net, stats, req, &o)),
    }
}

fn content_type(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "webmanifest" => "application/manifest+json",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// The network a chain id stands for. Every network label shown to a user follows it.
pub fn network_kind(chain_id: &str) -> &'static str {
    if chain_id.contains("mainnet") {
        "mainnet"
    } else if chain_id.contains("testnet") {
        "testnet"
    } else {
        "devnet"
    }
}

/// Body of "/" on a node that serves no web files.
fn root_info(chain_id: &str) -> Value {
    json!({"service": format!("Veylon {} node API", network_kind(chain_id)), "chain_id": chain_id, "see": "/api/status"})
}

/// Web pages are written for mainnet. A node on a test chain says so in the pages it serves:
/// it marks the page (the page script then switches to test mode) and names its coins as test coins.
fn label_page(html: &str, chain_id: &str) -> String {
    let net = network_kind(chain_id);
    if net == "mainnet" {
        return html.to_string();
    }
    html.replacen("<head>", &format!("<head><meta name=\"veylon-network\" content=\"{net}\">"), 1)
        .replace("<span class=\"coin\">VEY</span>", &format!("<span class=\"coin\">test VEY ({net} coins, no value)</span>"))
}

fn static_file(root: &Path, path: &str, chain_id: &str) -> Response {
    let rel = path.trim_start_matches('/');
    if rel.contains("..") {
        return Response::error(400, "bad path");
    }
    let mut p = root.join(if rel.is_empty() { "app.html" } else { rel });
    if rel.is_empty() && !p.exists() {
        p = root.join("index.html");
    }
    if p.is_dir() {
        p = p.join("index.html");
    }
    match std::fs::read(&p) {
        Ok(b) if content_type(&p).starts_with("text/html") && network_kind(chain_id) != "mainnet" => {
            Response::bytes(200, content_type(&p), label_page(&String::from_utf8_lossy(&b), chain_id).into_bytes())
        }
        Ok(b) => Response::bytes(200, content_type(&p), b),
        Err(_) => Response::error(404, "not found"),
    }
}

/// Progress of reading the stored chain at start (minutes on a long chain).
static LOAD_HEIGHT: AtomicU64 = AtomicU64::new(0);
static LOAD_PERCENT: AtomicU64 = AtomicU64::new(0);

/// The chain part of `/api/status`.
fn chain_status(n: &PowNode) -> Value {
    let mut s = n.status();
    let c = &n.chain;
    s["launch_tba"] = json!(c.pp.launch_tba);
    s["launch_time_ms"] = json!(c.pp.launch_time_ms);
    s["genesis_time_ms"] = json!(c.genesis.genesis_time_ms);
    s["shielded_enabled"] = json!(c.pp.shielded_enabled);
    s["evm_enabled"] = json!(c.pp.evm_enabled);
    s["bridges_enabled"] = json!(c.pp.bridges_enabled);
    s["bridge_committees"] = json!(c.pp.bridge_committees.len());
    s["version"] = json!(env!("CARGO_PKG_VERSION"));
    s["git_commit"] = json!(env!("VEYLON_GIT_HASH"));
    s["launch_gate"] = json!(c.pp.launch_gate(now_ms()).err());
    s["network_kind"] = json!(network_kind(&c.genesis.chain_id));
    s["total_burned"] = json!(c.state.total_burned);
    s
}

/// The last status computed, and when.
static STATUS_CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

/// QIP-0036 early warning: plain numbers only, no node names and no addresses. The miner of a block
/// is hidden on a shielded chain, so the share of one miner cannot be seen; what can be seen is a
/// sudden jump in total mining power, deep reorganisations and branches the guard held back.
/// Returns (level, confirmations to wait for a large payment, jump = short window / long window).
fn security_level(c: &veylon_chain::PowChain) -> (&'static str, u64, f64) {
    let short = c.hashrate(Algo::Cpu, 30);
    let long = c.hashrate(Algo::Cpu, 300);
    let jump = if long > 0.0 { short / long } else { 1.0 };
    let recent_hold = c.guard_held > 0 && c.height().saturating_sub(c.guard_held_at_height) <= 200;
    if jump >= 3.0 || (recent_hold && c.guard_held_deepest >= 6) {
        ("alert", 60, jump)
    } else if jump >= 1.5 || recent_hold || c.max_reorg_seen >= 6 {
        ("watch", 30, jump)
    } else {
        ("normal", 10, jump)
    }
}

fn security_report(c: &veylon_chain::PowChain) -> Value {
    let (level, conf, jump) = security_level(c);
    json!({
        "level": level, "recommended_confirmations": conf,
        "meaning": "normal: wait 10 confirmations for a large payment; watch: 30; alert: 60 and pause large deposits",
        "network_hashrate": { "last_30_blocks": c.hashrate(Algo::Cpu, 30), "last_300_blocks": c.hashrate(Algo::Cpu, 300), "jump": (jump * 100.0).round() / 100.0 },
        "reorgs": c.reorgs, "deepest_reorg_seen": c.max_reorg_seen, "max_reorg_allowed": c.pp.max_reorg_depth,
        "stall_decay": { "name": "QIP-0038 hashrate-shock protection", "active": c.height() + 1 >= c.stall_from(), "active_from_height": if c.stall_from() == u64::MAX { Value::Null } else { json!(c.stall_from()) }, "grace_s": veylon_chain::STALL_GRACE_MS / 1000, "half_life_s": veylon_chain::STALL_HALF_LIFE_MS / 1000, "min_down_pct": veylon_chain::STALL_MIN_DOWN_PCT },
        "guard": { "name": "QIP-0036 reorg guard", "active": c.guard_active(), "active_from_height": if c.guard_from() == u64::MAX { Value::Null } else { json!(c.guard_from()) },
                   "rule": "a branch replacing more than 2 blocks needs 10% more work for every block beyond 2", "held_branches": c.guard_held, "deepest_held": c.guard_held_deepest, "last_held_at_height": c.guard_held_at_height },
        "height": c.height(),
        "limits": "the miner of a block is hidden (shielded rewards), so one miner's share cannot be measured; only jumps in total power, deep reorgs and held branches are watched",
    })
}

fn status_snapshot(node: &Shared) -> Value {
    read_or_last(node, &STATUS_CACHE, chain_status)
}

/// Read behind a lock without waiting long for it: while blocks are applied or storage works, the
/// node lock can be held for seconds, and an updater reads silence as a dead node. A busy node
/// gives its last answer; after two minutes without a new one the caller waits for the lock.
fn read_or_last<T>(lock: &Mutex<T>, last: &Mutex<Option<(Instant, Value)>>, read: impl Fn(&T) -> Value) -> Value {
    let store = |v: Value| {
        *last.lock().unwrap() = Some((Instant::now(), v.clone()));
        v
    };
    for _ in 0..20 {
        match lock.try_lock() {
            Ok(g) => return store(read(&g)),
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(25)),
            Err(std::sync::TryLockError::Poisoned(_)) => break,
        }
    }
    let kept = last.lock().unwrap().as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(120)).map(|(_, v)| v.clone());
    match kept {
        Some(v) => v,
        None => {
            let g = lock.lock().unwrap();
            store(read(&g))
        }
    }
}

/// What the port says while the stored chain loads. This computer learns that the node is alive
/// (an updater would otherwise put the old version back); everyone else is told to come back later,
/// so that a node which cannot serve yet never passes for a working door.
fn loading_answer(req: &Request, chain_id: &str) -> Response {
    let percent = LOAD_PERCENT.load(Ordering::Relaxed);
    if req.path == "/api/status" && req.peer.ip().is_loopback() && req.forwarded().is_none() {
        // no genesis hash on purpose: nothing may mistake this for a node it can read from
        return Response::json(&json!({"loading": true, "loading_percent": percent, "height": LOAD_HEIGHT.load(Ordering::Relaxed), "chain_id": chain_id, "peers": 0, "halted": false}));
    }
    Response::error(503, &format!("the node is loading its stored chain ({percent}%)"))
}

/// Run a PoW node until the process is killed.
pub fn run(cfg: PowConfig, cfg_path: Option<PathBuf>) -> Result<(), String> {
    let identity_path = cfg.data_dir.join("node_identity.key");
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
    if !identity_path.exists() {
        std::fs::write(&identity_path, to_hex(&veylon_crypto::hash::random32())).map_err(|e| e.to_string())?;
    }
    let seed = crate::config::read_seed(&identity_path)?;
    // T4a: the same ML-DSA-65 node identity authenticates the post-quantum encrypted transport (pq://)
    veylon_net::pq::set_identity_seed(&seed);
    let mut cfg = cfg;
    if cfg.pool_server.is_none() && std::env::var("QV_POOL_ENABLE").map(|v| v == "1" || v == "true").unwrap_or(false) {
        // containers (Render / Railway): enable the built-in pool server from the environment
        cfg.pool_server = Some(crate::poolsrv::PoolServerConfig { name: std::env::var("QV_POOL_NAME").unwrap_or_else(|_| "veylon-pool".into()), ..Default::default() });
    }
    if let Some(p) = cfg.proxy.as_deref().filter(|p| !p.is_empty()) {
        veylon_net::proxy::set(p)?;
        log(&cfg.name, &format!("all outgoing connections go through the SOCKS5 proxy {p}; DNS seeds and LAN discovery are off"));
    }
    // developer testnet switches (both ignored on mainnet): a single on-demand miner has no peers to
    // wait for, and wallets should see a payment after one confirmation
    let chain_id = std::fs::read(&cfg.genesis).ok().and_then(|b| serde_json::from_slice::<veylon_types::Genesis>(&b).ok()).map(|g| g.chain_id).unwrap_or_default();
    if crate::faucet::on_demand(&chain_id) {
        cfg.guard.enabled = Some(false);
        cfg.scan_confirmations = 1;
    }
    if crate::faucet::faucet_enabled(&chain_id) || crate::l2seq::enabled(&chain_id) {
        match crate::pow_cli::test_chain_key(cfg.genesis.parent().unwrap_or(std::path::Path::new("."))) {
            Ok(key) => crate::faucet::set_key_file(key),
            Err(e) => log(&cfg.name, &format!("test faucet key: {e}")),
        }
    }
    // a key made by an older version never receives real coins until the user asks for it
    if cfg.mining.enabled && unchosen_own_key(&chain_id, &cfg.mining, cfg.genesis.parent().unwrap_or(std::path::Path::new("."))) {
        cfg.mining.enabled = false;
        log(&cfg.name, "mining is OFF until you choose where the rewards go: veylon-node mine --address <your address>. This folder holds a key that an older version made by itself; to keep mining to it, give the address written in wallet.addr.");
    }
    let consent = crate::door::prepare(&mut cfg, cfg_path.as_deref());
    let door_path = cfg_path.clone();
    // the port answers from the first second; the full API takes over when the chain is loaded
    let ready: Arc<OnceLock<veylon_net::Handler>> = Arc::new(OnceLock::new());
    let front: veylon_net::Handler = {
        let (ready, chain_id) = (ready.clone(), chain_id.clone());
        Arc::new(move |req: Request| match ready.get() {
            Some(full) => full(req),
            None => loading_answer(&req, &chain_id),
        })
    };
    veylon_net::serve_full(&cfg.rpc_listen, cfg.cors, front).map_err(|e| format!("rpc listen {}: {e}", cfg.rpc_listen))?;
    let node = PowNode::new(cfg.clone(), cfg_path)?;
    if let Some(ps) = &node.pool_server {
        log(&cfg.name, &format!("built-in pool server ON: {} (share diff {}, PPLNS window {}, fee {} bps) at {}/pool/work", ps.pool_id, if ps.cfg.share_diff > 0 { ps.cfg.share_diff.to_string() } else { "vardiff".into() }, ps.cfg.window, ps.cfg.fee_bps, cfg.rpc_listen));
    }
    let gh = to_hex(&node.chain.genesis_hash);
    log(&cfg.name, &format!("permanent node address: {}", crate::seeds::node_link(&crate::seeds::node_address_id(&veylon_crypto::mldsa::SigningKey::from_seed(&seed).public_key()), None)));
    log(&cfg.name, &format!("Veylon {} (PoW) node | chain {} | genesis {} | rpc {} | p2p {} | mining {}", network_kind(&node.chain.genesis.chain_id), node.chain.genesis.chain_id, &gh[..12], cfg.rpc_listen, cfg.external(), if cfg.mining.enabled { "ON" } else { "off (full node: verifies and relays, earns no rewards)" }));
    if cfg.update_check && std::env::var("QV_NO_UPDATE_CHECK").is_err() {
        let name = cfg.name.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            let urls: Vec<String> = crate::release::MANIFEST_URLS.iter().map(|s| s.to_string()).collect();
            match crate::release::update_check(&urls) {
                Ok(m) => log(&name, &m),
                Err(e) => log(&name, &format!("{e} (will retry in 24 h)")),
            }
            std::thread::sleep(Duration::from_secs(24 * 3600));
        });
        if cfg.auto_update && node.chain.genesis.chain_id.contains("mainnet") {
            crate::selfupdate::start(cfg.name.clone());
        }
    }
    // mainnet before launch: watch for the announced start time; once all sources agree, write the
    // derived genesis (no blocks exist yet, so nothing is lost) and exit 75 so the service manager
    // restarts the node on the real genesis. Operators can also pin it: QV_MAINNET_LAUNCH_MS=...
    if node.chain.pp.launch_tba && node.chain.genesis.chain_id.contains("mainnet") {
        let (gpath, name) = (cfg.genesis.clone(), cfg.name.clone());
        std::thread::spawn(move || loop {
            if let Some(t) = crate::pow_cli::fetch_mainnet_launch() {
                if let Ok(g) = crate::pow_cli::mainnet_genesis_for(t) {
                    if std::fs::write(&gpath, serde_json::to_string_pretty(&g).unwrap()).is_ok() {
                        log(&name, &format!("MAINNET START TIME ANNOUNCED ({t} unix ms): genesis {} written; restarting (exit 75)", to_hex(&g.hash())));
                        std::process::exit(75);
                    }
                }
            }
            let poll = std::env::var("QV_LAUNCH_POLL_S").ok().and_then(|v| v.parse().ok()).unwrap_or(600u64);
            std::thread::sleep(Duration::from_secs(if std::env::var("QV_MAINNET_LAUNCH_MS").is_ok() { 5 } else { poll.max(2) }));
        });
    }
    crate::pow_cli::network_banner(&node.chain.genesis.chain_id, node.chain.pp.launch_gate(now_ms()));
    let chain_id = node.chain.genesis.chain_id.clone();
    let shared: Shared = Arc::new(Mutex::new(node));
    if let Some(hc) = cfg.storage.clone() {
        log(&cfg.name, &format!("holographic storage: {}-of-{} RS, epoch {} blocks, members {:?}", hc.data_shards, hc.total_shards, hc.epoch_blocks, hc.members));
        crate::holo::start(shared.clone(), hc, cfg.name.clone(), &cfg.data_dir, chain_id.clone());
    }
    let net = Net::new(cfg.external(), cfg.name.clone(), gh, cfg.bootnodes.clone(), seed);
    {
        // holographic storage looks at the same peers the node already talks to (no list of its own)
        let n2 = net.clone();
        crate::holo::set_peers(move || {
            let mut p = n2.peer_addrs();
            for s in n2.shareable_peers() {
                if !p.contains(&s) {
                    p.push(s);
                }
            }
            p
        });
    }
    net.mesh.store(true, Ordering::SeqCst);
    let is_main = chain_id.contains("mainnet");
    net.mainnet.store(is_main, Ordering::SeqCst);
    *net.trust.lock().unwrap() = crate::trust::Store::open(&cfg.data_dir, &net.genesis_hex, is_main);
    *net.book_path.lock().unwrap() = Some(cfg.data_dir.join("peers.dat"));
    let mut boot_cfg = cfg.clone();
    let mainnet = chain_id.contains("mainnet");
    if cfg.no_default_bootnodes {
        boot_cfg.seed_urls.retain(|u| !crate::pow_cli::MAINNET_SEED_URLS.contains(&u.as_str()));
    }
    *net.seed_urls.lock().unwrap() = boot_cfg.seed_urls.clone();
    {
        use crate::seeds;
        let gh = net.genesis_hex.clone();
        let mut d = net.disc.lock().unwrap();
        d.allow_private = !mainnet;
        d.dns_port = if mainnet { 9546 } else { 8546 };
        d.keys = seeds::trusted_keys();
        if !mainnet {
            // test networks may name their own seed list key
            d.keys.extend(std::env::var("VEYLON_SEEDLIST_PK").ok().and_then(|k| hex::decode(k.trim()).ok()));
        }
        if !cfg.no_default_bootnodes {
            d.builtin = seeds::builtin(&gh);
            if mainnet {
                d.list_urls = seeds::SEEDLIST_URLS.iter().map(|s| s.to_string()).collect();
            }
        }
        d.list_urls.extend(cfg.seed_list_urls.clone());
        d.remote_list = cfg.remote_seed_list;
        d.list_path = Some(cfg.data_dir.join("seedlist.json"));
        d.dns_seeds = cfg.dns_seeds.clone();
        // a local DNS question would tell the network provider what the proxy hides
        if veylon_net::proxy::enabled() {
            d.dns_seeds.clear();
        }
    }
    *net.alt_addrs.lock().unwrap() = cfg.alt_addresses.iter().filter(|a| crate::seeds::valid_address(a)).cloned().collect();
    for entry in &cfg.add_peers {
        add_entry(&net, entry);
    }
    crate::punch::init(&net, cfg.public_door);
    crate::rendezvous::start(net.clone(), &chain_id, cfg.name.clone());
    let stats = Arc::new(MinerStats::default());
    let (n2, net2, st2) = (shared.clone(), net.clone(), stats.clone());
    let p2p: veylon_net::Handler = Arc::new(move |req: Request| p2p_handler(&n2, &net2, &st2, &req));
    veylon_net::ws::set_outbound_handler(p2p.clone());
    {
        let (n, net) = (shared.clone(), net.clone());
        std::thread::spawn(move || loop {
            let h = n.lock().unwrap().chain.height();
            net.height.store(h, Ordering::Relaxed);
            std::thread::sleep(Duration::from_secs(5));
        });
    }
    let peers_only = p2p.clone();
    let (pn, pnet, pstats) = (shared.clone(), net.clone(), stats.clone());
    let peers: veylon_net::Handler = Arc::new(move |req: Request| {
        if req.path.starts_with("/p2p/") || req.path.starts_with("/g/") {
            return peers_only(req);
        }
        public_pool_port(&pn, &pnet, &pstats, &req).unwrap_or_else(|| Response::error(404, "peer protocol and public pool only"))
    });
    if let Some(listen) = cfg.p2p_listen.clone().filter(|x| !x.is_empty()) {
        crate::door::serve_peers(&listen, peers.clone(), &cfg.name)?;
        log(&cfg.name, &format!("public peer port {listen} (peer protocol only, advertised as {})", cfg.external()));
    }
    start_discovery(net.clone());
    crate::trust::start(net.clone(), Arc::new(ChainRead(shared.clone())));
    crate::vey::start(shared.clone(), net.clone(), &cfg.data_dir, chain_id.clone());
    crate::swapbook::start_sync(shared.clone(), net.clone());
    if let Some(port) = cfg.rpc_listen.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()) {
        crate::capsule::start(shared.clone(), &cfg.data_dir, chain_id.clone(), port);
        crate::l2seq::start(shared.clone(), &cfg.data_dir, &chain_id);
    crate::veilos_rpc::start(&cfg.data_dir, cfg.reward_address.clone());
    }
    if std::env::var("QV_NO_LAN").is_err() && !veylon_net::proxy::enabled() {
        let lan = cfg.p2p_listen.clone().filter(|x| !x.is_empty()).unwrap_or_else(|| cfg.rpc_listen.clone());
        crate::p2p::start_lan_discovery(net.clone(), &lan);
    }
    crate::dual::start_hints(net.clone());
    crate::door::start(crate::door::Door { consent, cfg: cfg.clone(), cfg_path: door_path, net: net.clone(), node: shared.clone(), peers });
    if cfg.storage_mode.as_deref() == Some("light") {
        light_sync_loop(shared.clone(), net.clone());
    } else {
        sync_loop(shared.clone(), net.clone(), stats.clone());
        pool_sync(shared.clone(), net.clone());
    }
    if cfg.mining.enabled {
        start_miners(shared.clone(), net.clone(), stats.clone());
    }
    let (n3, net3, st3) = (shared.clone(), net.clone(), stats.clone());
    let web = cfg.web_root.clone();
    let web_chain = chain_id.clone();
    let handler: veylon_net::Handler = Arc::new(move |req: Request| -> Response {
        if req.path.starts_with("/p2p/") || req.path.starts_with("/g/") {
            p2p(req)
        } else if req.path.starts_with("/c/") {
            crate::capsule::gateway(&n3, &req)
        } else if req.path == "/metrics" {
            let n = n3.lock().unwrap();
            Response::bytes(200, "text/plain; version=0.0.4", metrics(&n, &st3, net3.peer_addrs().len()).into_bytes())
        } else if req.path.starts_with("/api/") {
            api(&n3, &net3, &st3, &req)
        } else if req.path == "/pool/work" || req.path == "/pool/submit" {
            pool_api(&n3, &net3, &st3, &req, false)
        } else if req.path == "/rpc" && req.method == "POST" {
            jsonrpc(&n3, &net3, &st3, &req)
        } else if let Some(root) = &web {
            static_file(root, &req.path, &web_chain)
        } else {
            Response::json(&root_info(&web_chain))
        }
    });
    // the first status is ready before the full API takes over, so none is ever missing
    status_snapshot(&shared);
    let _ = ready.set(handler);
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Private invite pools (QIP-0044). Every record and request is signed, so these routes are open to
/// anyone, like the public pool's.
fn private_pool_api(node: &Shared, net: &Arc<Net>, req: &Request) -> Option<Response> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/pools") => {
            let n = node.lock().unwrap();
            Some(Response::json(&json!({"chain_id": n.chain.genesis.chain_id, "height": n.chain.height(), "pools": n.private_pools.of(&n.chain, req.q("account").unwrap_or(""))})))
        }
        ("GET", "/api/pool") => {
            let id = req.q("pool").filter(|p| !p.is_empty())?;
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            Some(match n.private_pools.view(&n.chain, id, req.q("address"), now_ms()) {
                Some(v) => Response::json(&v),
                None => Response::error(404, "no such pool here"),
            })
        }
        ("POST", "/api/pool/object") | ("POST", "/api/pool/join") => {
            if !is_local(req) && !net.guard.lock().unwrap().allow_up_to(&format!("poolrec:{}", requester(req)), now_ms(), POOL_RECORDS_PER_SOURCE) {
                return Some(Response::error(429, "too many pool records; slow down"));
            }
            if req.body.len() > POOL_RECORD_MAX {
                return Some(Response::error(413, "request too large"));
            }
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else { return Some(Response::error(400, "bad pool record")) };
            let kind = if req.path.ends_with("join") { "join" } else { "object" };
            Some(match pool_news(node, net, kind, &body, None) {
                Ok(new) => Response::json(&json!({"ok": true, "new": new})),
                Err(e) => Response::error(400, &e),
            })
        }
        _ => None,
    }
}

const NO_POOL: &str = "this node serves no pool (it was started with --no-pool, or this chain has no public pool)";

/// What the public peer port answers about pools, and nothing else: a job, a share, the pool's
/// numbers, the mining state a job refers to and the signed records of private invite pools. A pool
/// locked with an access key is never reachable here.
fn public_pool_port(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request) -> Option<Response> {
    if let Some(r) = private_pool_api(node, net, req) {
        return Some(r);
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/pool/work") | ("POST", "/pool/submit") => Some(pool_api(node, net, stats, req, true)),
        ("GET", "/api/mining/state") => Some(api(node, net, stats, req)),
        ("GET", "/api/pool") | ("GET", "/api/pool/ledger") => {
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            let Some(p) = pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, true) else { return Some(Response::error(404, NO_POOL)) };
            p.refresh(&n.chain);
            p.flush();
            Some(if req.path == "/api/pool" { Response::json(&p.status(&n.chain, None, now_ms())) } else { Response::json(&p.ledger_view(req.q("address"))) })
        }
        _ => None,
    }
}

/// Pool jobs and shares. Every full node serves the public pool and the private ones it knows;
/// `public_only` is the peer port.
fn pool_api(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, req: &Request, public_only: bool) -> Response {
    if req.body.len() > 4096 {
        return Response::error(413, "request too large");
    }
    let other = !is_local(req);
    if other {
        let (kind, one, all) = if req.method == "GET" { ("pooljob", POOL_JOBS_PER_SOURCE, POOL_JOBS_PER_WINDOW) } else { ("poolsub", POOL_SUBMITS_PER_SOURCE, POOL_SUBMITS_PER_WINDOW) };
        let mut g = net.guard.lock().unwrap();
        if !g.allow_up_to(&format!("{kind}:{}", requester(req)), now_ms(), one) || !g.allow_up_to(&format!("{kind}:*"), now_ms(), all) {
            return Response::error(429, "too many pool requests; slow down");
        }
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/pool/work") => {
            let Some(a) = req.q("address") else { return Response::error(400, "need ?address=vey1...&worker=<name>") };
            let pool = req.q("pool");
            if !pool_for(&mut node.lock().unwrap(), pool, None, public_only).map(|p| p.cfg.key_ok(req.q("key"))).unwrap_or(true) {
                return Response::error(403, "this is a private pool: a valid key is needed (--pool-key)");
            }
            let hint = req.q("hashrate").and_then(|h| h.parse::<f64>().ok());
            let mut g = node.lock().unwrap();
            let n = &mut *g;
            if let Err(e) = n.mining_gate() {
                return Response::error(503, &e);
            }
            // the chain and the pools are different parts of the node: take the pool out of the way
            let chain_height = n.chain.height();
            let job = match pool.filter(|p| !p.is_empty()) {
                Some(id) => {
                    let Some(e) = n.private_pools.pools.get_mut(id) else { return Response::error(404, "no such pool here") };
                    e.server.new_job_from(&n.chain, &n.mempool, &req.client_ip(), a, req.q("worker"), hint, now_ms())
                }
                None => {
                    let Some(ps) = pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, public_only) else { return Response::error(404, NO_POOL) };
                    ps.new_job_from(&n.chain, &n.mempool, &req.client_ip(), a, req.q("worker"), hint, now_ms())
                }
            };
            debug_assert_eq!(chain_height, n.chain.height());
            match job {
                Ok((_, v)) => Response::json(&v),
                Err(e) => Response::error(400, &e),
            }
        }
        ("POST", "/pool/submit") => {
            let Ok(sub) = serde_json::from_slice::<crate::poolsrv::Submit>(&req.body) else { return Response::error(400, "need {\"job_id\", \"address\", \"worker\", \"nonce\"}") };
            let _slot = match other.then(Verifying::enter) {
                Some(None) => return Response::error(429, "busy checking shares; send it again"),
                s => s.flatten(),
            };
            match pool_share(node, net, stats, &sub, &req.client_ip(), None, public_only) {
                Ok(out) => Response::json(&out),
                Err(r) => r,
            }
        }
        _ => Response::error(405, "use GET /pool/work or POST /pool/submit"),
    }
}

/// One submitted share: checked, booked, passed on, and committed when it is also a block. `known` is
/// its PoW hash when this node's own miner found it.
fn pool_share(node: &Shared, net: &Arc<Net>, stats: &Arc<MinerStats>, sub: &crate::poolsrv::Submit, client: &str, known: Option<[u8; 32]>, public_only: bool) -> Result<Value, Response> {
    let job = sub.job_id.clone();
    let refused = |e: String| json!({"accepted": false, "error": e});
    // 1) cheap checks + light-mode PoW inputs under the lock
    let (pending, ram) = {
        let mut g = node.lock().unwrap();
        let n = &mut *g;
        let private = n.private_pools.pools.iter().find(|(_, e)| e.server.has_job(&job)).map(|(id, _)| id.clone());
        let prepared = match &private {
            Some(id) => {
                let Some(e) = n.private_pools.pools.get_mut(id) else { return Err(Response::error(404, "no such pool here")) };
                e.server.prepare_from(&n.chain, client, sub, now_ms())
            }
            None => {
                let Some(ps) = pick_pool(&mut n.pool_server, &mut n.pool_book, n.cfg.no_public_pool, public_only) else { return Err(Response::error(404, NO_POOL)) };
                if !ps.cfg.key_ok(sub.key.as_deref()) {
                    return Err(Response::error(403, "this is a private pool: a valid key is needed (--pool-key)"));
                }
                ps.prepare_from(&n.chain, client, sub, now_ms())
            }
        };
        let p = match prepared {
            Ok(p) => p,
            Err(e) => return Ok(refused(e)),
        };
        let ram = match n.chain.ram_job(&p.header.parent, p.header.height) {
            _ if known.is_some() => None,
            Ok(Some(j)) => Some((n.chain.pp.ram.clone().unwrap(), veylon_pow::ram::RamInput { src: Arc::new(veylon_pow::ram::Source::Light(n.chain.light_cache(&j.seed))), state: j.state })),
            Ok(None) => None,
            Err(e) => return Ok(refused(e)),
        };
        (p, ram)
    };
    // 2) the expensive hash without holding the node lock
    let pow = match (known, &ram) {
        (Some(h), _) => h,
        (None, Some((rp, inp))) => veylon_pow::ram::hash(rp, inp, &pending.header.pre_hash(), pending.header.nonce),
        (None, None) => match node.lock().unwrap().chain.pow_of(&pending.header) {
            Ok(h) => h,
            Err(e) => return Ok(refused(e)),
        },
    };
    // 3) record the share; commit the block if it also meets the network difficulty
    let (address, worker) = (sub.address.clone(), crate::poolsrv::clean_worker(sub.worker.as_deref()).unwrap_or_default());
    let mut g = node.lock().unwrap();
    let n = &mut *g;
    let Some(ps) = pool_for(n, None, Some(&job), public_only) else { return Err(Response::error(404, NO_POOL)) };
    let acc = match ps.finish(pending, &pow, now_ms()) {
        Ok(a) => a,
        Err(e) => return Ok(refused(e)),
    };
    let mut out = json!({"accepted": true, "share_difficulty": acc.share_diff, "network_difficulty": acc.network_diff, "block": false});
    if let Some(r) = &acc.receipt {
        net.mark_seen_pub(r.id());
        net.post_all("/p2p/pool/share", serde_json::to_vec(&json!({"from": net.me(), "share": r})).unwrap(), None);
    }
    if let Some(b) = acc.block.filter(|_| n.mining_gate().is_ok()) {
        let name = n.cfg.name.clone();
        match n.add_block(b.clone(), true) {
            Ok(Added::Tip) | Ok(Added::Reorg { .. }) => {
                if let Some(ps) = pool_for(n, None, Some(&job), public_only) {
                    ps.record_block(&b, &address, &worker, acc.payouts.clone(), now_ms());
                }
                drop(g);
                stats.blocks_found.fetch_add(1, Ordering::SeqCst);
                stats.template_gen.fetch_add(1, Ordering::SeqCst);
                log(&name, &format!("POOL BLOCK height {} found by {}/{}; coinbase split over {} address(es)", b.header.height, &address[..address.len().min(16)], worker, acc.payouts.len()));
                net.mark_seen_pub(b.hash());
                net.post_all("/p2p/pow/block", serde_json::to_vec(&json!({"from": net.me(), "block": b})).unwrap(), None);
                out["block"] = json!(true);
                out["height"] = json!(b.header.height);
                out["hash"] = json!(to_hex(&b.hash()));
                out["payouts"] = json!(acc.payouts.iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>());
            }
            Ok(other) => out["block_result"] = json!(format!("{other:?}")),
            Err(e) => out["block_error"] = json!(e),
        }
    }
    Ok(out)
}

/// Fetch a URL body (http(s)://...) — used by `init` to download genesis/seed files.
pub fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let (host, path) = split_url(url)?;
    let (st, body) = veylon_net::request(&host, "GET", &path, None, Duration::from_secs(30))?;
    if st != 200 {
        return Err(format!("{url}: HTTP {st}"));
    }
    Ok(body)
}

/// T6 endpoints: Merkle/inclusion proofs (full nodes) and light-node verification.
fn t6_api(node: &Shared, net: &Arc<Net>, req: &Request) -> Option<Response> {
    if let Some(x) = req.path.strip_prefix("/api/proof/tx/") {
        let Ok(h) = from_hex32(x) else { return Some(Response::error(400, "bad tx hash")) };
        let n = node.lock().unwrap();
        return Some(match n.chain.tx_proof(&h) {
            Some(p) => Response::json(&p),
            None => Response::error(404, "tx not found in held block bodies"),
        });
    }
    if let Some(x) = req.path.strip_prefix("/api/proof/account/") {
        let Ok(h) = from_hex32(x) else { return Some(Response::error(400, "bad account id (hex)")) };
        let n = node.lock().unwrap();
        return Some(match n.chain.account_proof(&h) {
            Some(p) => Response::json(&p),
            None => Response::error(404, "account not found"),
        });
    }
    if req.path == "/api/storage/mode" {
        let n = node.lock().unwrap();
        let mode = n.cfg.storage_mode.clone().unwrap_or_else(|| "archive".into());
        return Some(Response::json(&json!({"mode": mode, "height": n.chain.height(), "bodies_kept": n.chain.bodies_kept(),
            "disk_bytes": n.disk.as_ref().map(|d| d.disk_bytes()), "snapshot_height": n.disk.as_ref().map(|d| d.snap_height), "compactions": n.disk.as_ref().map(|d| d.compactions)})));
    }
    if let Some(x) = req.path.strip_prefix("/api/light/verify-tx/") {
        let Ok(h) = from_hex32(x) else { return Some(Response::error(400, "bad tx hash")) };
        for p in net.peer_addrs() {
            let Ok(pr) = get_json::<veylon_chain::prune::TxProof>(&p, &format!("/api/proof/tx/{}", to_hex(&h))) else { continue };
            let n = node.lock().unwrap();
            return Some(match n.chain.verify_tx_proof(&pr) {
                Ok(()) => Response::json(&json!({"verified": true, "height": pr.height, "block_hash": pr.block_hash, "from": p})),
                Err(e) => Response::json(&json!({"verified": false, "error": e, "from": p})),
            });
        }
        return Some(Response::error(404, "no peer served a proof"));
    }
    None
}

/// T6b light node: follow peers' header chains (headers + note commitments only, PoW verified).
pub fn light_sync_loop(node: Shared, net: Arc<Net>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        for p in net.peer_addrs() {
            loop {
                let from = node.lock().unwrap().chain.height() + 1;
                let Ok((200, body)) = veylon_net::get_bytes(&p, &format!("/p2p/pow/headers?from={from}&limit=500"), Duration::from_secs(10)) else { break };
                let Ok(hs) = serde_json::from_slice::<Vec<veylon_chain::prune::HeaderRec>>(&body) else { break };
                if hs.is_empty() {
                    break;
                }
                let k = hs.len();
                let mut n = node.lock().unwrap();
                let mut ok = true;
                for r in hs {
                    let notes: Vec<H256> = r.notes.iter().filter_map(|x| from_hex32(x).ok()).collect();
                    match n.chain.push_header_only(r.header, None, Some(notes.clone()), now_ms(), true) {
                        Ok(h) => {
                            let PowNode { chain, disk, .. } = &mut *n;
                            if let Some(d) = disk.as_mut() {
                                let _ = d.append_light(chain, &h, &notes);
                            }
                        }
                        Err(e) => {
                            log(&n.cfg.name, &format!("light sync from {p}: header rejected: {e}"));
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok || k < 500 {
                    break;
                }
            }
        }
    });
}

#[cfg(test)]
mod label_tests {
    use super::*;

    #[test]
    fn a_websocket_peer_is_never_the_owner() {
        let mut req = Request { method: "POST".into(), path: "/api/mining".into(), query: Default::default(), headers: Default::default(), body: vec![], peer: "127.0.0.1:1".parse().unwrap(), conn_id: None };
        assert!(is_local(&req), "the owner's own HTTP call");
        req.conn_id = Some(1);
        assert!(!is_local(&req), "a frame relayed by a tunnel on this computer");
    }

    const PAGE: &str = include_str!("../../../website-v2/app.html");

    #[test]
    fn mainnet_node_never_says_testnet() {
        let root = root_info("veylon-mainnet").to_string();
        assert_eq!(network_kind("veylon-mainnet"), "mainnet");
        assert!(root.contains("Veylon mainnet node API"), "{root}");
        assert!(!root.to_lowercase().contains("testnet"), "{root}");
        let page = label_page(PAGE, "veylon-mainnet").to_lowercase();
        assert!(page.contains("mining earns <span class=\"coin\">vey</span>"), "the dashboard lost its coin marker");
        for bad in ["testnet", "test vey", "test coin", "public beta"] {
            assert!(!page.contains(bad), "mainnet dashboard says {bad:?}");
        }
    }

    #[test]
    fn test_chains_say_so() {
        for (chain, net) in [("veylon-testnet-v2", "testnet"), ("veylon-devnet", "devnet")] {
            let root = root_info(chain).to_string();
            assert!(root.contains(&format!("Veylon {net} node API")), "{root}");
            let page = label_page(PAGE, chain);
            assert!(page.contains(&format!("<meta name=\"veylon-network\" content=\"{net}\">")));
            assert!(page.contains(&format!("test VEY ({net} coins, no value)")));
        }
    }
}

#[cfg(test)]
mod loading_tests {
    use super::*;

    fn ask(path: &str, peer: &str, proxy: Option<&str>) -> Response {
        let headers = proxy.map(|p| ("cf-connecting-ip".to_string(), p.to_string())).into_iter().collect();
        loading_answer(&Request { method: "GET".into(), path: path.into(), query: Default::default(), headers, body: vec![], peer: peer.parse().unwrap(), conn_id: None }, "veylon-mainnet")
    }

    #[test]
    fn only_this_computer_hears_that_a_loading_node_is_alive() {
        let local = ask("/api/status", "127.0.0.1:5000", None);
        let body: Value = serde_json::from_slice(&local.body).unwrap();
        assert_eq!((local.status, body["loading"].as_bool()), (200, Some(true)));
        assert!(body.get("genesis_hash").is_none());
        // the world, a tunnel that forwards the world, and every other path are told to come back
        assert_eq!(ask("/api/status", "203.0.113.7:5000", None).status, 503);
        assert_eq!(ask("/api/status", "127.0.0.1:5000", Some("203.0.113.7")).status, 503);
        assert_eq!(ask("/p2p/ads", "127.0.0.1:5000", None).status, 503);
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn the_folder_is_not_walked_on_every_status() {
        let dir = std::env::temp_dir().join(format!("veylon-size-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(dir.join("a").join("one"), [0u8; 100]).unwrap();
        assert_eq!(disk_bytes(&dir), 100);
        std::fs::write(dir.join("a").join("two"), [0u8; 50]).unwrap();
        assert_eq!(disk_bytes(&dir), 100, "the last walk is answered, no new one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_held_node_lock_does_not_silence_the_status() {
        let (lock, last) = (Arc::new(Mutex::new(1u64)), Mutex::new(None));
        let read = |v: &u64| json!({ "height": v });
        assert_eq!(read_or_last(&lock, &last, read)["height"], 1);
        let held = lock.clone();
        let t = std::thread::spawn(move || {
            let mut g = held.lock().unwrap();
            *g = 2;
            std::thread::sleep(Duration::from_secs(3));
        });
        std::thread::sleep(Duration::from_millis(200));
        let asked = Instant::now();
        assert_eq!(read_or_last(&lock, &last, read)["height"], 1);
        assert!(asked.elapsed() < Duration::from_secs(2));
        t.join().unwrap();
        assert_eq!(read_or_last(&lock, &last, read)["height"], 2);
    }
}

/// Serialize JSON and optionally gzip/deflate-compress when the peer advertises `Accept-Encoding`.
/// Older v2.8.6 peers omit `Accept-Encoding` and automatically receive plain JSON.
/// With `?wire=1` the same JSON goes in the binary encoding, gzipped only when that still saves 5 %.
pub fn json_maybe_compressed<T: serde::Serialize>(req: &Request, v: &T) -> Response {
    let raw = serde_json::to_vec(v).unwrap_or_default();
    let ae = req
        .headers
        .get("accept-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if req.q("wire") == Some("1") {
        if let Some((wire, _)) = veylon_net::wire::encode(&raw, None) {
            if ae.contains("gzip") {
                let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                if std::io::Write::write_all(&mut enc, &wire).is_ok() {
                    if let Ok(gz) = enc.finish() {
                        if gz.len() * 100 < wire.len() * 95 {
                            return Response::bytes(200, "application/x-veylon-wire", gz)
                                .with_header("Content-Encoding", "gzip")
                                .with_header("Vary", "Accept-Encoding");
                        }
                    }
                }
            }
            return Response::bytes(200, "application/x-veylon-wire", wire);
        }
    }
    if ae.contains("gzip") {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        if std::io::Write::write_all(&mut enc, &raw).is_ok() {
            if let Ok(gz) = enc.finish() {
                return Response::bytes(200, "application/json", gz)
                    .with_header("Content-Encoding", "gzip")
                    .with_header("Vary", "Accept-Encoding");
            }
        }
    } else if ae.contains("deflate") {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        if std::io::Write::write_all(&mut enc, &raw).is_ok() {
            if let Ok(df) = enc.finish() {
                return Response::bytes(200, "application/json", df)
                    .with_header("Content-Encoding", "deflate")
                    .with_header("Vary", "Accept-Encoding");
            }
        }
    }
    Response::bytes(200, "application/json", raw)
}

#[cfg(test)]
mod cfg_path_tests {
    use super::PowConfig;
    /// A node started with a relative `--dir` must keep its folder paths relative to node.toml after every save,
    /// otherwise the next start looks in `B/B/data` and the node never comes back.
    #[test]
    fn save_keeps_paths_relative_to_the_config_folder() {
        let root = std::env::temp_dir().join(format!("veylon-cfgpath-{}", std::process::id()));
        let dir = root.join("B");
        std::fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("node.toml");
        std::fs::write(&toml, "consensus = \"pow\"\nname = \"x\"\ndata_dir = \"data\"\ngenesis = \"genesis.json\"\n").unwrap();
        let c1 = PowConfig::load(&toml).unwrap();
        assert!(c1.data_dir.ends_with("B/data") || c1.data_dir.ends_with("B\\data"));
        c1.save(&toml).unwrap();
        let c2 = PowConfig::load(&toml).unwrap();
        c2.save(&toml).unwrap();
        let c3 = PowConfig::load(&toml).unwrap();
        assert_eq!(c1.data_dir, c3.data_dir);
        assert_eq!(c1.genesis, c3.genesis);
        let _ = std::fs::remove_dir_all(root);
    }
}


fn pct_text(bps: u64) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

fn share_text(v: Option<u64>) -> String {
    match v {
        Some(b) => pct_text(b),
        None => "shielded".into(),
    }
}

fn frame_ms(name: &str) -> u64 {
    match name {
        "5m" => 300_000,
        "1h" => 3_600_000,
        "1d" => 86_400_000,
        _ => 60_000,
    }
}

/// Price of one whole token in VEY, times 10^18 (`price_decimals`), so that very cheap tokens keep their digits.
fn price_e18(vey: u64, tok: u64, decimals: u8) -> u128 {
    if tok == 0 {
        return 0;
    }
    // VEY has 9 decimals: (vey / 1e9) / (tok / 10^decimals) * 1e18 = vey * 10^decimals * 1e9 / tok.
    let a = (vey as u128).saturating_mul(10u128.saturating_pow(decimals as u32));
    let tok = tok as u128;
    (a / tok).saturating_mul(1_000_000_000).saturating_add((a % tok).saturating_mul(1_000_000_000) / tok)
}

#[cfg(test)]
mod price_tests {
    #[test]
    fn cheap_tokens_keep_their_digits() {
        // 1 VEY for 1 whole token.
        assert_eq!(super::price_e18(1_000_000_000, 1_000_000_000, 9), 1_000_000_000_000_000_000);
        // 1 VEY for a billion tokens with 6 decimals: 0.000000001 VEY each.
        assert_eq!(super::price_e18(1_000_000_000, 1_000_000_000_000_000, 6), 1_000_000_000);
        assert_eq!(super::price_e18(1, 0, 6), 0);
    }

    #[test]
    fn candles_show_the_price_after_each_trade() {
        const V: u64 = 1_000_000_000;
        let tick = |time_ms, reserve_vey, reserve_tok, curve| veylon_types::dex::DexTick { height: 1, time_ms, vey: V, tok: V, buy: true, reserve_vey, reserve_tok, curve };
        // Two curve trades (real reserve, priced 4 VEY higher), then one pool trade in the next minute.
        let ticks = [tick(1_000, 2 * V, 100 * V, true), tick(2_000, 6 * V, 100 * V, true), tick(61_000, 5 * V, 100 * V, false)];
        let start = Some(super::price_e18(5 * V, 100 * V, 9));
        let rows = super::build_candles(&ticks, 60_000, 9, start);
        let e = |vey| super::price_e18(vey * V, 100 * V, 9).to_string();
        assert_eq!(rows.len(), 2);
        assert_eq!((&rows[0]["open"], &rows[0]["low"], &rows[0]["close"]), (&e(5).into(), &e(5).into(), &e(10).into()));
        assert_eq!((&rows[1]["open"], &rows[1]["high"], &rows[1]["close"]), (&e(10).into(), &e(10).into(), &e(5).into()));
        // Younger than a day: from the launch price (5) to the price now (5).
        assert_eq!(super::change_24h(&ticks, 61_000, 9, start), Some(0));
        // A day later only the last trade is inside the window: measured from the price before it (10).
        assert_eq!(super::change_24h(&ticks, 86_400_000 + 60_000, 9, start), Some(-5_000));
        // No trade for more than a day: the price did not move.
        assert_eq!(super::change_24h(&ticks, 3 * 86_400_000, 9, start), Some(0));
        assert_eq!(super::change_24h(&[], 61_000, 9, start), None);
    }

    #[test]
    fn a_hand_opened_pool_shows_the_move_of_its_first_trade() {
        const V: u64 = 1_000_000_000;
        let tick = |vey, tok, buy, reserve_vey, reserve_tok| veylon_types::dex::DexTick { height: 1, time_ms: 1_000, vey, tok, buy, reserve_vey, reserve_tok, curve: false };
        let spot = |vey, tok| super::price_e18(vey, tok, 9).to_string();
        // Pool of 4 VEY and 100 tokens; 1 VEY buys 20 of them.
        let buy = [tick(V, 20 * V, true, 5 * V, 80 * V)];
        let row = &super::build_candles(&buy, 60_000, 9, None)[0];
        assert_eq!((&row["open"], &row["close"]), (&spot(4 * V, 100 * V).into(), &spot(5 * V, 80 * V).into()));
        assert_eq!(super::change_24h(&buy, 2_000, 9, None), Some(5_625));
        // The same trade the other way round brings the price back down.
        let sell = [tick(V, 20 * V, false, 4 * V, 100 * V)];
        assert_eq!(super::change_24h(&sell, 2_000, 9, None), Some(-3_600));
    }
}

/// The price right after a trade. A curve trade records the real reserve; the curve prices with the
/// virtual one, which is larger by a fixed amount.
fn spot_e18(t: &veylon_types::dex::DexTick, decimals: u8) -> u128 {
    let extra = if t.curve { veylon_types::dex::CURVE_VIRTUAL_VEY - veylon_types::dex::CURVE_SEED_VEY } else { 0 };
    price_e18(t.reserve_vey.saturating_add(extra), t.reserve_tok, decimals)
}

/// The price just before a pool trade: undo the trade on the reserves it left behind. A token
/// whose pool was opened by hand has no launch price, so this is where its chart starts.
fn before_e18(t: &veylon_types::dex::DexTick, decimals: u8) -> Option<u128> {
    if t.curve {
        return None;
    }
    let (vey, tok) = if t.buy {
        (t.reserve_vey.checked_sub(t.vey)?, t.reserve_tok.checked_add(t.tok)?)
    } else {
        (t.reserve_vey.checked_add(t.vey)?, t.reserve_tok.checked_sub(t.tok)?)
    };
    Some(price_e18(vey, tok, decimals)).filter(|p| *p > 0)
}

/// Candles of the price after each anonymous trade, as `price_e18`. A candle opens where the one
/// before closed, so the last close is the price now. `start` is the price before the first trade,
/// when it is known.
fn build_candles(ticks: &[veylon_types::dex::DexTick], frame: u64, decimals: u8, start_price: Option<u128>) -> Vec<Value> {
    if ticks.is_empty() || frame == 0 {
        return Vec::new();
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut cur: Option<(u64, u128, u128, u128, u128, u128, u64, u64)> = None;
    let flush = |rows: &mut Vec<Value>, b: (u64, u128, u128, u128, u128, u128, u64, u64)| {
        rows.push(json!({
            "start_ms": b.0,
            "open": b.1.to_string(),
            "high": b.2.to_string(),
            "low": b.3.to_string(),
            "close": b.4.to_string(),
            "volume_vey": b.5.to_string(),
            "liquidity_vey": b.6,
            "liquidity_tok": b.7,
        }));
    };
    for t in ticks {
        if t.tok == 0 {
            continue;
        }
        let p = spot_e18(t, decimals);
        let start = t.time_ms / frame * frame;
        match cur {
            Some(b) if b.0 == start => {
                cur = Some((b.0, b.1, b.2.max(p), b.3.min(p), p, b.5 + t.vey as u128, t.reserve_vey, t.reserve_tok));
            }
            Some(b) => {
                flush(&mut rows, b);
                cur = Some((start, b.4, b.4.max(p), b.4.min(p), p, t.vey as u128, t.reserve_vey, t.reserve_tok));
            }
            None => {
                let open = start_price.or_else(|| before_e18(t, decimals)).unwrap_or(p);
                cur = Some((start, open, open.max(p), open.min(p), p, t.vey as u128, t.reserve_vey, t.reserve_tok));
            }
        }
    }
    if let Some(b) = cur {
        flush(&mut rows, b);
    }
    rows
}

/// The price a launch started at. Known only while no old trade was dropped from the list.
fn launch_price(s: &veylon_state::State, token: &str, decimals: u8) -> Option<u128> {
    let kept = s.dex_ticks.get(token).map_or(0, |v| v.len());
    s.dex_curves.get(token).filter(|_| kept < veylon_types::dex::DEX_TICK_KEEP).map(|c| {
        let on_curve = c.supply as u128 * 10_000u128.saturating_sub(c.creator_bps as u128) / 10_000;
        price_e18(veylon_types::dex::CURVE_VIRTUAL_VEY, on_curve as u64, decimals)
    })
}

/// One token page: reserves, anonymous candles, anonymous trades, holder percentages.
/// No account id is returned.
fn market_page(s: &veylon_state::State, id_hex: &str, frame_name: &str) -> Response {
    let Ok(id) = from_hex32(id_hex) else { return Response::error(400, "token id must be 64 hex characters") };
    let Some(info) = s.tokens.get(&id) else { return Response::error(404, "unknown token") };
    let frame = frame_ms(frame_name);
    let ticks = s.dex_ticks.get(&info.id).map(|v| v.as_slice()).unwrap_or(&[]);
    let start_price = launch_price(s, &info.id, info.decimals);
    let candles = build_candles(ticks, frame, info.decimals, start_price);
    let trades: Vec<Value> = ticks.iter().rev().take(50).map(|t| {
        json!({
            "time_ms": t.time_ms,
            "height": t.height,
            "vey": t.vey,
            "tok": t.tok,
            "buy": t.buy,
            "price": price_e18(t.vey, t.tok, info.decimals).to_string(),
        })
    }).collect();
    let shares = s.public_token_shares(&id);
    let holders = match shares {
        Some(h) => json!({
            "largest_holder": share_text(h.largest_bps),
            "top_5": share_text(h.top5_bps),
            "top_10": share_text(h.top10_bps),
            "creator_allocation": share_text(h.creator_bps),
            "locked_share": match h.locked_lp_bps { Some(b) => pct_text(b), None => "no pool yet".into() },
            "burned_share": match h.burned_bps {
                Some(0) if h.ledger_matches_supply => "0.00% (this token cannot be burned; the public ledger matches the supply)".to_string(),
                Some(b) => pct_text(b),
                None => "shielded".into(),
            },
            "pool_share": pct_text(h.pool_bps),
            "curve_share": pct_text(h.curve_bps),
            "note": "Percentages are from the public token ledger. No names. VEY balances stay shielded and are not in this list.",
        }),
        None => json!({
            "largest_holder": "shielded", "top_5": "shielded", "top_10": "shielded",
            "creator_allocation": "shielded", "locked_share": "shielded", "burned_share": "shielded",
            "pool_share": "shielded", "curve_share": "shielded",
            "note": "These figures cannot be shown without guessing. Nothing was invented.",
        }),
    };
    let pool = s.dex_pool(&id).map(|p| json!({
        "reserve_vey": p.reserve_vey, "reserve_tok": p.reserve_tok, "shares": p.shares, "swaps": p.swaps,
    }));
    let curve = s.dex_curves.get(&info.id).map(|c| {
        let left = c.created_height.saturating_add(veylon_types::dex::CURVE_SNIPER_BLOCKS).saturating_sub(s.height);
        json!({
            "real_vey": c.real_vey, "tokens_left": c.tokens_left, "graduated": c.graduated,
            "virtual_vey": c.virtual_vey, "virtual_tok": c.virtual_tok,
            "virtual_note": "Virtual reserves set the price. They are not coins anyone can withdraw.",
            "graduate_vey": veylon_types::dex::CURVE_GRADUATE_VEY,
            "creator_bps": c.creator_bps, "sniper": c.sniper, "max_trade_bps": c.max_trade_bps,
            "sniper_blocks_left": left,
            "logo_hash": veylon_crypto::hash::to_hex(&c.logo_hash),
        })
    });
    let external = json!([
        {"asset": "BTC", "reserve": null, "status": "no public reserve on this chain"},
        {"asset": "ETH", "reserve": null, "status": "no public reserve on this chain"},
        {"asset": "BNB", "reserve": null, "status": "no public reserve on this chain"},
        {"asset": "SOL", "reserve": null, "status": "no public reserve on this chain"},
        {"asset": "USDT", "reserve": null, "status": "no public reserve on this chain"},
        {"asset": "USDC", "reserve": null, "status": "no public reserve on this chain"}
    ]);
    Response::json(&json!({
        "symbol": info.symbol,
        "name": info.name,
        "decimals": info.decimals,
        "supply": info.supply,
        "frame": if frame_name == "5m" || frame_name == "1h" || frame_name == "1d" { frame_name } else { "1m" },
        "change_bps": change_24h(ticks, s.block_ts_ms, info.decimals, start_price),
        "price_decimals": 18,
        "candles": candles,
        "trades": trades,
        "trades_kept": ticks.len(),
        "trades_keep_max": veylon_types::dex::DEX_TICK_KEEP,
        "pool": pool,
        "curve": curve,
        "holders": holders,
        "external": external,
        "curve_enabled": veylon_types::dex::curve_active(&s.chain_id, s.height),
    }))
}

/// Where token page bundles live, and whether a curve on this chain names this one.
fn dex_meta_place(node: &Shared, hash: &[u8; 32]) -> (PathBuf, bool) {
    let n = node.lock().unwrap();
    let named = *hash != [0u8; 32] && n.chain.state.dex_curves.values().any(|c| c.logo_hash == *hash);
    (n.cfg.data_dir.clone(), named)
}

/// Price move over the last 24 hours of block time: the price then against the price now, both right
/// after a public trade. A launch younger than that is measured from its starting price. The token
/// list and the token page show this same figure.
fn change_24h(ticks: &[veylon_types::dex::DexTick], now_ms: u64, decimals: u8, start_price: Option<u128>) -> Option<i64> {
    let from = now_ms.saturating_sub(86_400_000);
    let (mut then, mut first, mut now) = (start_price, None, None);
    for t in ticks.iter().filter(|t| t.tok > 0) {
        let p = spot_e18(t, decimals);
        if t.time_ms < from {
            then = Some(p);
        } else {
            first = first.or(before_e18(t, decimals)).or(Some(p));
        }
        now = Some(p);
    }
    let (then, now) = (i128::try_from(then.or(first)?).ok()?, i128::try_from(now?).ok()?);
    (then > 0).then(|| ((now - then).saturating_mul(10_000) / then).clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

/// Staking: what the Stake screen shows. Amounts are base units; no rate is computed or promised.
fn vault_info(s: &veylon_state::State, account: Option<[u8; 32]>) -> Value {
    use veylon_types::vault::*;
    let v = &s.vault;
    let day = vault_blocks_per_day(&s.chain_id);
    let positions: Vec<Value> = account
        .map(|a| {
            s.vault_positions_of(&a)
                .into_iter()
                .map(|(id, p)| {
                    let exit_bps = vault_tier(p.days).map_or(0, |t| t.1);
                    let early = if s.height + 1 < p.unlock_height { (p.amount as u128 * exit_bps as u128 / 10_000) as u64 } else { 0 };
                    json!({ "id": id, "amount": p.amount, "days": p.days, "earning": p.earning, "leaving": p.release_height > 0,
                        "active_from": p.active_from, "unlock_height": p.unlock_height, "release_height": p.release_height,
                        "reward": v.reward_of(p), "early_exit_cost": if p.release_height > 0 { 0 } else { early } })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "chain_id": s.chain_id, "height": s.height, "enabled": s.vault_enabled(), "block_time_ms": s.params.block_time_ms,
        "blocks_per_day": day, "cut_bps": VAULT_CUT_BPS as u64, "min_lock": VAULT_MIN_LOCK, "exit_days": VAULT_EXIT_DAYS,
        "warmup_days": VAULT_WARMUP_DAYS, "max_positions": VAULT_MAX_POSITIONS,
        "tiers": VAULT_TIERS.iter().map(|(d, w, f)| json!({"days": d, "weight_bps": w, "early_exit_bps": f})).collect::<Vec<_>>(),
        "locked": v.locked, "pot": v.pot, "weight": v.weight, "earned": v.earned, "paid": v.paid, "exit_fees": v.exit_fees,
        "locks": v.positions.len(), "positions": positions,
    })
}

/// Module DEX v1: the list a wallet or the DEX page shows. Every token on the chain is listed
/// (automatically, at its creation); `pool` is null until someone opens its pool.
fn dex_info(s: &veylon_state::State) -> Value {
    let tid = veylon_types::treasury::treasury_id(&s.chain_id);
    let rows: Vec<Value> = s
        .tokens
        .values()
        .map(|t| {
            let id = veylon_crypto::hash::from_hex32(&t.id).unwrap_or([0u8; 32]);
            let pool = s.dex_pool(&id).map(|p| {
                let treasury_shares = s.dex_shares_of(&id, &tid);
                json!({
                    "reserve_vey": p.reserve_vey, "reserve_tok": p.reserve_tok, "shares": p.shares,
                    "price_vey_per_token": if p.reserve_tok == 0 { 0.0 } else { (p.reserve_vey as f64 / 1e9) / (p.reserve_tok as f64 / 10f64.powi(t.decimals as i32)) },
                    "tvl_vey": p.reserve_vey as u128 * 2, "swaps": p.swaps, "volume_vey": p.volume_vey.to_string(),
                    "created_height": p.created_height, "treasury_shares": treasury_shares, "locked_shares": veylon_types::dex::DEX_MIN_LIQUIDITY,
                })
            });
            let curve = s.dex_curves.get(&t.id).map(|c| json!({
                "real_vey": c.real_vey, "tokens_left": c.tokens_left, "graduated": c.graduated,
                "virtual_vey": c.virtual_vey, "virtual_tok": c.virtual_tok, "created_height": c.created_height,
                "creator_bps": c.creator_bps, "sniper": c.sniper, "max_trade_bps": c.max_trade_bps,
                "graduate_vey": veylon_types::dex::CURVE_GRADUATE_VEY, "logo_hash": veylon_crypto::hash::to_hex(&c.logo_hash),
            }));
            let ticks = s.dex_ticks.get(&t.id).map(|v| v.as_slice()).unwrap_or(&[]);
            json!({ "token": t.id, "symbol": t.symbol, "name": t.name, "decimals": t.decimals, "supply": t.supply, "creator": t.creator, "pool": pool, "curve": curve,
                "change_bps": change_24h(ticks, s.block_ts_ms, t.decimals, launch_price(s, &t.id, t.decimals)), "trades": ticks.len() })
        })
        .collect();
    json!({
        "chain_id": s.chain_id, "height": s.height, "enabled": s.dex_enabled(),
        "active_from": veylon_types::dex::dex_from(&s.chain_id).filter(|h| *h != u64::MAX),
        "fee_bps": veylon_types::dex::DEX_FEE_BPS as u64, "min_pool_vey": veylon_types::dex::DEX_MIN_POOL_VEY,
        "max_trade_percent": veylon_types::dex::DEX_MAX_TRADE_PERCENT as u64, "min_liquidity": veylon_types::dex::DEX_MIN_LIQUIDITY,
        "launch_enabled": veylon_types::dex::dex_launch_active(&s.chain_id, s.height + 1),
        "launch_from": veylon_types::dex::DEX_LAUNCH_CHAINS.iter().find(|(c, _)| *c == s.chain_id).map(|(_, h)| *h).filter(|h| *h != u64::MAX),
        "launch_fee": veylon_types::fee_schedule(&s.chain_id).token_launch_fee, "lock_max_ahead": veylon_types::dex::DEX_LOCK_MAX_AHEAD, "block_time_ms": s.params.block_time_ms,
        "curve_enabled": veylon_types::dex::curve_active(&s.chain_id, s.height),
        "curve_graduate_vey": veylon_types::dex::CURVE_GRADUATE_VEY,
        "curve_creator_bps": veylon_types::dex::CURVE_CREATOR_BPS,
        "curve_virtual_vey": veylon_types::dex::CURVE_VIRTUAL_VEY,
        "curve_seed_vey": veylon_types::dex::CURVE_SEED_VEY,
        "curve_sniper_blocks": veylon_types::dex::CURVE_SNIPER_BLOCKS,
        "curve_sniper_bps": veylon_types::dex::CURVE_SNIPER_BPS,
        "vey_in_pools": s.dex_locked, "listed_tokens": rows.len(), "pools": rows.iter().filter(|r| !r["pool"].is_null()).count(),
        "tokens": rows,
    })
}

#[cfg(test)]
mod queue_tests {
    use super::*;
    use veylon_chain::{pow_genesis, solve};
    use veylon_crypto::keys::WalletKeys;
    use veylon_pow::PowParams;

    const CHAIN: &str = "veylon-devnet-flex"; // public payouts are valid from the first block

    fn node(dir: &Path) -> PowNode {
        let pp = PowParams {
            target_block_ms: 1_000,
            lwma_window: 10,
            initial_difficulty: [2, 2],
            cpu_mem_kib: 8,
            cpu_passes: 1,
            gpu_mem_kib: 8,
            gpu_passes: 1,
            emission_divisor: 1_000_000,
            slow_start_blocks: 0,
            signal_window: 4,
            signal_threshold_pct: 75,
            max_reorg_depth: 100,
            max_future_ms: 3_600_000,
            ..PowParams::mainnet_default()
        };
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let genesis = dir.join("genesis.json");
        std::fs::write(&genesis, serde_json::to_string(&pow_genesis(CHAIN, now_ms() - 3_000_000, pp)).unwrap()).unwrap();
        let cfg: PowConfig = serde_json::from_value(json!({"name": "queue", "data_dir": dir.join("data"), "genesis": genesis,
            "no_default_bootnodes": true, "remote_seed_list": false, "update_check": false}))
        .unwrap();
        PowNode::new(cfg, None).unwrap()
    }

    fn mine(n: &mut PowNode, to: &Address) {
        let parent_time = n.chain.block_at(n.chain.height()).map(|b| b.header.timestamp_ms).unwrap_or(now_ms() - 3_000_000);
        let algo = if n.chain.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let t = n.chain.template(&[(to.clone(), 1)], algo, &n.mempool, parent_time + 1_000, 0).unwrap();
        let b = solve(&n.chain.pp, t, 0, 10_000_000).unwrap();
        n.add_block(b, true).unwrap();
    }

    fn transfer(from: &WalletKeys, nonce: u64, fee: u64) -> Tx {
        let pk = from.account.public_key().to_vec();
        let sig = from.account.sign(&transfer_msg(CHAIN, &pk, &[7; 32], 1, fee, nonce));
        Tx::Transfer { from_pk: pk, to: [7; 32], amount: 1, fee, nonce, sig }
    }

    fn hashes(txs: &[Tx]) -> Vec<H256> {
        txs.iter().map(|t| t.hash()).collect()
    }

    /// Order, repeats, forgeries, early arrivals, a full queue and a new block.
    #[test]
    fn a_long_queue_stays_fast_and_a_refused_transaction_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("qv-queue-{}", std::process::id()));
        let mut n = node(&dir);
        let (a, b) = (WalletKeys::from_seed([1; 32]), WalletKeys::from_seed([2; 32]));
        n.chain.public_payout = true;
        for i in 0..8 {
            mine(&mut n, &if i % 2 == 0 { &a } else { &b }.address());
        }
        let min = n.chain.genesis.params.min_fee;
        assert!(n.chain.state.accounts[&a.account_id()].available > 200_000 * min);

        // in order, a repeat, a forgery, one that came before its turn
        let first = transfer(&a, 0, 10 * min);
        n.submit_tx(first.clone()).unwrap();
        n.submit_tx(first.clone()).unwrap();
        assert_eq!(n.mempool.len(), 1);
        let mut forged = transfer(&a, 1, 10 * min);
        if let Tx::Transfer { sig, .. } = &mut forged {
            sig[100] ^= 1;
        }
        assert!(n.submit_tx(forged).is_err());
        assert_eq!(n.mempool.len(), 1);
        n.submit_tx(transfer(&a, 2, 10 * min)).unwrap();
        assert_eq!((n.mempool.len(), n.future.len()), (1, 1));
        n.submit_tx(transfer(&a, 1, 10 * min)).unwrap();
        assert_eq!((n.mempool.len(), n.future.len()), (3, 0));

        // fill the queue to the top
        let rest: Vec<Tx> = (3..MEMPOOL_MAX as u64).map(|i| transfer(&a, i, 10 * min)).collect();
        let t = Instant::now();
        for tx in rest {
            n.submit_tx(tx).unwrap();
        }
        let fill = t.elapsed();
        assert_eq!(n.mempool.len(), MEMPOOL_MAX);

        // full: no better fee, then a better fee with a forged signature - nothing moves
        let before = hashes(&n.mempool);
        assert!(n.submit_tx(transfer(&b, 0, 10 * min)).unwrap_err().starts_with("mempool full"));
        let mut forged = transfer(&b, 0, 20 * min);
        if let Tx::Transfer { sig, .. } = &mut forged {
            sig[100] ^= 1;
        }
        let t = Instant::now();
        assert!(n.submit_tx(forged).is_err());
        let refused = t.elapsed();
        assert_eq!((hashes(&n.mempool), n.evicted), (before.clone(), 0));

        // a valid better-paying one takes the place of the newest of the cheapest
        let better = transfer(&b, 0, 20 * min);
        n.submit_tx(better.clone()).unwrap();
        let after = hashes(&n.mempool);
        assert_eq!((after.len(), n.evicted), (MEMPOOL_MAX, 1));
        assert_eq!(after[..MEMPOOL_MAX - 1], before[..MEMPOOL_MAX - 1]);
        assert_eq!(after[MEMPOOL_MAX - 1], better.hash());

        // a new block takes some; all that stays still applies, in the same order
        let t = Instant::now();
        mine(&mut n, &b.address());
        let block = t.elapsed();
        assert!(n.mempool.len() < MEMPOOL_MAX);
        let q = n.queue.as_ref().unwrap();
        assert_eq!((q.order.len(), q.ids.len()), (n.mempool.len(), n.mempool.len()));
        assert_eq!(q.order, hashes(&n.mempool));
        let last = n.mempool.last().unwrap().hash();
        assert_eq!(n.waiting(&last).map(|t| t.hash()), Some(last));
        assert!(n.waiting(&[0; 32]).is_none());
        assert!(Queue::collect(&n.chain, &n.mempool, None, None).1.iter().all(|k| *k));
        println!("queue: filled {MEMPOOL_MAX} in {fill:?}, refusal when full {refused:?}, block with prune {block:?}, left {}", n.mempool.len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod state_reply_tests {
    use super::*;

    fn body(r: Response) -> Value {
        serde_json::from_slice(&r.body).unwrap()
    }

    #[test]
    fn old_miners_get_the_whole_list_and_new_ones_only_what_they_lack() {
        let state: Vec<[u8; 32]> = (0..10u8).map(|i| [i; 32]).collect();
        let id = to_hex(&state_id(&state));
        // a miner that does not ask for parts: the same answer as before
        let v = body(state_reply(&state, None, None, false));
        assert_eq!((v["state_id"].as_str(), v["state"].as_array().unwrap().len()), (Some(id.as_str()), 10));
        assert!(v.get("after").is_none());
        let v = body(state_reply(&state, Some("7"), None, false));
        assert_eq!((v["len"].as_u64(), v["after"].as_u64(), v["state"].as_array().unwrap().len()), (Some(10), Some(7), 3));
        let r = state_reply(&state, Some("2"), Some("3"), true);
        assert_eq!((r.content_type.as_str(), r.body.len()), ("application/octet-stream", 44 + 3 * 32));
        let p = veylon_pow::view::decode(&r.body).unwrap();
        assert_eq!((p.total, p.after, p.entries.as_slice()), (10, 2, &state[2..5]));
        // past the end (a miner ahead of this node), and nonsense
        let v = body(state_reply(&state, Some("999"), Some("0"), false));
        assert_eq!((v["after"].as_u64(), v["state"].as_array().unwrap().len()), (Some(10), 0));
        assert_eq!(state_reply(&state, Some("-1"), None, false).status, 400);
    }
}
