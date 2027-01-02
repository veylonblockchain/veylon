//! Optional built-in pool server ("worker-server mode").
//!
//! Disabled by default. When the node operator turns it on (`--pool-enable` or `[pool_server]` in
//! node.toml) the node serves lightweight mining jobs to external workers (`veylon-miner --pool`,
//! weak PCs, Raspberry Pi, Android/Termux) on its EXISTING RPC port:
//!
//! * `GET  /pool/work?address=vey1..&worker=<name>[&hashrate=<H/s>]` -> a job (header pre-hash + QV-RAM inputs)
//! * `POST /pool/submit {job_id, address, worker, nonce}` -> the node verifies the real PoW hash
//! * `GET  /api/pool` -> live status
//!
//! Payouts are never custodial: every job's coinbase already pays the PPLNS split of the current
//! share window (weighted by share difficulty) directly to the workers' addresses using the chain's
//! normal multi-output coinbase (`PowChain::template`, max 16 outputs). A share that also meets the
//! network difficulty IS the block: the node commits it and the coinbase pays everyone at once.
//!
//! Share difficulty is per worker (vardiff): it targets one share every `target_share_secs` from the
//! worker's measured accepted work (or its hashrate hint before it has shares), clamped to
//! [min_share_diff, network difficulty], so a phone and a rig both submit shares smoothly. Shares
//! are weighted by their difficulty, so vardiff never changes anybody's expected payout.
//!
//! The public pool (share bank without a key or member list) is one pool for the whole network: every
//! pool node takes every node's shares and works out the same balances (see `sharebank`).
//!
//! The older window mode and worker stats are kept in memory. The decentralized share-chain mode (`qvpool:` invites, veylon_chain::pool) is independent and
//! can run on the same node.
use crate::sharebank::{self, Bank, Receipt};
use veylon_chain::poolledger::{Ledger, LedgerParams};
use veylon_chain::PowChain;
use veylon_crypto::hash::{hash, random32, to_hex, H256};
use veylon_crypto::keys::Address;
use veylon_pow::Algo;
use veylon_types::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolServerConfig {
    /// human readable pool name shown to workers
    #[serde(default = "default_name")]
    pub name: String,
    /// fixed share difficulty; 0 = automatic per-worker vardiff
    #[serde(default)]
    pub share_diff: u64,
    /// PPLNS window (number of shares)
    #[serde(default = "default_window")]
    pub window: usize,
    /// operator fee in basis points (0..=500); 0 by default
    #[serde(default)]
    pub fee_bps: u64,
    /// address that receives the fee (required when fee_bps > 0)
    #[serde(default)]
    pub fee_address: String,
    /// vardiff target: seconds between shares per worker
    #[serde(default = "default_target")]
    pub target_share_secs: u64,
    /// lowest share difficulty handed out (protects the node's verification CPU)
    #[serde(default = "default_min_diff")]
    pub min_share_diff: u64,
    /// Optional hand limit for the old window mode: highest hashrate (H/s) credited to one connection.
    /// The public share bank ignores this. 0 = no limit.
    #[serde(default)]
    pub max_client_hps: u64,
    /// Most of the payout weights one connection may hold, in basis points (2500 = 25%). The excess
    /// is shared among the others. Needs at least 10000/this many connections to apply. 0 = no limit.
    #[serde(default)]
    pub max_client_bps: u64,
    /// The pool stops handing out jobs while it has found more than this share (basis points) of the
    /// last 100 chain blocks, so one pool never takes the network over. 0 = no limit.
    #[serde(default)]
    pub max_network_bps: u64,
    /// Most of the payout weights ONE ADDRESS may hold, in basis points (2500 = 25%), whatever the
    /// connections it comes from. The excess is shared among the others. 0 = no limit.
    #[serde(default)]
    pub max_addr_bps: u64,
    /// Private pool: workers must send this key with every job request and share. Empty = anyone.
    #[serde(default)]
    pub access_key: String,
    /// Pay the block reward as public account credits (the coinbase `payouts`), so every miner can
    /// check in the job that the block pays his own address. Needs a chain that allows public payouts.
    #[serde(default)]
    pub public_payout: bool,
    /// Pool v1 "share bank" mode: payouts come from a deterministic ledger (no share expires unpaid, strictly
    /// proportional, small balances wait in a payout queue). No hashrate caps. Implies public payouts.
    #[serde(default)]
    pub ledger: bool,
    /// Private pool with an approved member list: a miner with the key asks to join, the owner approves or
    /// removes addresses. A removed member's balance is still paid (the owner cannot keep it).
    #[serde(default)]
    pub members_only: bool,
}

fn default_name() -> String {
    "veylon-pool".into()
}
fn default_window() -> usize {
    200
}
fn default_target() -> u64 {
    10
}
fn default_min_diff() -> u64 {
    16
}

impl Default for PoolServerConfig {
    fn default() -> Self {
        PoolServerConfig { name: default_name(), share_diff: 0, window: default_window(), fee_bps: 0, fee_address: String::new(), target_share_secs: default_target(), min_share_diff: default_min_diff(), max_client_hps: 0, max_client_bps: 0, max_network_bps: 0, max_addr_bps: 0, access_key: String::new(), public_payout: false, ledger: false, members_only: false }
    }
}

impl PoolServerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() || self.name.len() > 40 || !self.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("--pool-name: 1-40 chars, letters, digits, - or _".into());
        }
        if self.fee_bps > 500 {
            return Err("--pool-fee-bps must be 0..=500 (max 5%)".into());
        }
        if self.fee_bps > 0 {
            Address::decode(&self.fee_address).map_err(|e| format!("--pool-fee-address (required when --pool-fee-bps > 0): {e}"))?;
        }
        if !(1..=100_000).contains(&self.window) {
            return Err("--pool-window must be 1..=100000".into());
        }
        if self.max_client_bps > 10_000 || self.max_network_bps > 10_000 || self.max_addr_bps > 10_000 {
            return Err("--pool-max-client-bps / --pool-max-addr-bps / --pool-max-network-bps must be 0..=10000".into());
        }
        if !self.access_key.is_empty() && !(16..=128).contains(&self.access_key.len()) || !self.access_key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("--pool-key: 16-128 characters, letters, digits, - or _".into());
        }
        Ok(())
    }

    /// Public pool: the share bank. Payouts follow proven work. No hashrate cap and no payout cap.
    /// A share is never dropped unpaid. Big and small machines use the same rule.
    pub fn open_preset(&mut self) {
        self.bank_preset();
    }

    /// Pool v1 "share bank" mode: no caps, public payouts, ledger accounting. Old hand limits are cleared.
    pub fn bank_preset(&mut self) {
        self.max_client_hps = 0;
        self.max_client_bps = 0;
        self.max_network_bps = 0;
        self.max_addr_bps = 0;
        self.ledger = true;
        self.public_payout = true;
    }

    pub fn ledger_params(&self) -> LedgerParams {
        let mut p = LedgerParams::default();
        p.fee_bps = if self.fee_address.is_empty() { 0 } else { self.fee_bps };
        p.fee_addr = self.fee_address.clone();
        p
    }

    /// Is `k` the access key of this pool? (no key set = anyone). Constant time.
    pub fn key_ok(&self, k: Option<&str>) -> bool {
        if self.access_key.is_empty() {
            return true;
        }
        let a = self.access_key.as_bytes();
        let b = k.unwrap_or("").as_bytes();
        let mut d = (a.len() ^ b.len()) as u32;
        for i in 0..a.len() {
            d |= (a[i] ^ *b.get(i).unwrap_or(&0)) as u32;
        }
        d == 0
    }

    fn limited(&self) -> bool {
        self.max_client_hps > 0 || self.max_client_bps > 0 || self.max_network_bps > 0 || self.max_addr_bps > 0
    }
}

/// Per-connection windows for an optional hand-set limit. The public pool does not turn these on.
const CLIENT_WINDOW_MS: u64 = 60_000;
const MAX_CLIENTS: usize = 20_000;
const JOBS_PER_CLIENT_MIN: usize = 30;
/// Chain blocks looked at for the network-share cap.
const NET_CAP_BLOCKS: u64 = 100;
/// the share cap starts to count after this many blocks (a smaller sample says nothing)
const NET_CAP_MIN_SAMPLE: u64 = 20;
/// no block for this long: the chain is stalled and the pool may mine (nobody else does)
const STALL_MS: u64 = 120_000;

/// Is the pool above its allowed share of the network? `mine` blocks of the last `window`.
pub fn over_network_share(mine: u64, window: u64, max_bps: u64, height: u64, stalled: bool) -> bool {
    max_bps > 0 && !stalled && height >= NET_CAP_MIN_SAMPLE && mine * 10_000 > max_bps * window.max(1)
}

/// The level c at which the biggest holders are cut so that nobody holds more than `bps`/10000 of
/// what is left (water filling). `sums` are the weights per connection. None = no one is above the
/// cap, or there are too few connections for the cap to be possible.
pub fn cap_level(sums: &[u128], bps: u64) -> Option<u128> {
    if bps == 0 || bps >= 10_000 || sums.is_empty() {
        return None;
    }
    let mut v: Vec<u128> = sums.iter().copied().filter(|x| *x > 0).collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    let n = v.len();
    let b = bps as u128;
    let mut rest: u128 = v.iter().sum();
    for k in 0..n {
        let den = 10_000u128.saturating_sub(k as u128 * b);
        if den == 0 {
            return None;
        }
        let c = b * rest / den;
        if v[k] <= c {
            return if k == 0 { None } else { Some(c) };
        }
        rest -= v[k];
    }
    None
}

/// Max jobs kept per worker and in total (memory bound against job spam).
const JOBS_PER_WORKER: usize = 8;
const MAX_JOBS: usize = 20_000;
const JOB_TTL_MS: u64 = 180_000;
/// hashrate estimate looks at this much recent history
const RATE_SPAN_MS: u64 = 600_000;

pub fn clean_worker(w: Option<&str>) -> Result<String, String> {
    let w = w.unwrap_or("default").trim();
    let w = if w.is_empty() { "default" } else { w };
    if w.len() > 32 || !w.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) {
        return Err("worker name: 1-32 bytes, letters, digits, space, '-', '_' or '.'".into());
    }
    Ok(w.to_string())
}

#[derive(Clone, Debug)]
pub struct Job {
    pub block: PowBlock,
    pub share_diff: u64,
    pub address: String,
    pub worker: String,
    pub created_ms: u64,
    pub payouts: Vec<(String, u64)>,
    pub client: String,
    nonces: HashSet<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct WorkerStat {
    pub shares: u64,
    pub rejected: u64,
    pub blocks: u64,
    pub first_ms: u64,
    pub last_ms: u64,
    pub hint: f64,
    /// (ts_ms, difficulty) of recent accepted shares
    recent: VecDeque<(u64, u64)>,
}

impl WorkerStat {
    pub fn hashrate(&self, now: u64) -> Option<f64> {
        let rec: Vec<&(u64, u64)> = self.recent.iter().filter(|(t, _)| *t + RATE_SPAN_MS >= now).collect();
        if rec.len() < 3 {
            return None;
        }
        let work: u128 = rec.iter().map(|x| x.1 as u128).sum();
        let span = now.saturating_sub(rec[0].0).max(30_000);
        Some(work as f64 * 1000.0 / span as f64)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct FoundBlock {
    pub height: u64,
    pub hash: String,
    pub address: String,
    pub worker: String,
    pub ts_ms: u64,
    pub payouts: Vec<(String, u64)>,
}

#[derive(Clone, Debug)]
struct ShareRec {
    address: String,
    difficulty: u64,
    client: String,
}

/// Recent request times of one connection (open pool limits).
#[derive(Default, Debug)]
struct ClientRate {
    submits: VecDeque<u64>,
    jobs: VecDeque<u64>,
}

pub struct PoolServer {
    pub cfg: PoolServerConfig,
    pub pool_id: String,
    jobs: HashMap<String, Job>,
    window: VecDeque<ShareRec>,
    pub workers: BTreeMap<(String, String), WorkerStat>,
    pub found: Vec<FoundBlock>,
    pub total_shares: u64,
    pub rejected_shares: u64,
    pub started_ms: u64,
    clients: HashMap<String, ClientRate>,
    pub rate_limited: u64,
    pub jobs_refused: u64,
    /// share bank accounting (pool v1); None = the older window mode
    pub ledger: Option<Ledger>,
    ledger_file: Option<std::path::PathBuf>,
    /// when the ledger was last written (ms): shares are saved at most every few seconds, blocks at once
    ledger_saved_ms: u64,
    /// shares added since the last write
    ledger_dirty: std::cell::Cell<bool>,
    /// approved addresses of a members-only pool, and addresses waiting for approval (address -> first seen ms)
    pub members: std::collections::BTreeSet<String>,
    pub pending: BTreeMap<String, u64>,
    members_file: Option<std::path::PathBuf>,
    /// the public pool of the whole network; None for private pools and the old window mode
    pub bank: Option<Bank>,
    pub net: [u8; 6],
    /// a private invite pool (QIP-0044): its signed record; only members get work
    pub roster: Option<veylon_types::miningpool::MiningPool>,
    bank_file: Option<std::path::PathBuf>,
    bank_saved: std::cell::Cell<(u64, u64)>,
    /// (tip, bank version) the current `ledger` view was made for
    view_key: Option<(H256, u64)>,
}

/// A share that passed the cheap checks; its PoW hash still has to be computed (outside the node lock).
#[derive(Debug)]
pub struct Pending {
    pub job_id: String,
    pub header: PowHeader,
    pub nonce: u64,
}

#[derive(Debug)]
pub struct Accepted {
    pub share_diff: u64,
    pub network_diff: u64,
    /// Some(block) when the share also meets the network difficulty: commit it to the chain
    pub block: Option<PowBlock>,
    pub payouts: Vec<(String, u64)>,
    /// public pool: the share to pass on to the other nodes
    pub receipt: Option<Receipt>,
}

#[derive(Deserialize)]
pub struct Submit {
    pub job_id: String,
    pub address: String,
    #[serde(default)]
    pub worker: Option<String>,
    pub nonce: u64,
    /// access key of a private pool
    #[serde(default)]
    pub key: Option<String>,
}

impl PoolServer {
    pub fn new(mut cfg: PoolServerConfig, chain_id: &str, node_id: &str) -> PoolServer {
        // one pool for the whole network needs payouts everybody can read in the block
        let public = cfg.ledger && cfg.access_key.is_empty() && !cfg.members_only && veylon_types::fastpay::public_payout_active(chain_id, u64::MAX - 1);
        if public {
            // all nodes keep the same books, so one node cannot have its own fee
            cfg.fee_bps = 0;
            cfg.fee_address.clear();
        }
        let tag = to_hex(&hash("veylon.poolserver.id.v1", &[cfg.name.as_bytes(), chain_id.as_bytes(), node_id.as_bytes()])[..4]);
        let pool_id = format!("{}-{}", cfg.name, tag);
        let ledger = if cfg.ledger { Ledger::new(cfg.ledger_params()).ok() } else { None };
        let bank = if public { Bank::new(cfg.ledger_params()).ok() } else { None };
        PoolServer { bank, net: sharebank::net_id(chain_id), bank_file: None, bank_saved: Default::default(), view_key: None, cfg, pool_id, jobs: HashMap::new(), window: VecDeque::new(), workers: BTreeMap::new(), found: vec![], total_shares: 0, rejected_shares: 0, started_ms: veylon_now(), clients: HashMap::new(), rate_limited: 0, jobs_refused: 0, ledger, ledger_file: None, ledger_saved_ms: 0, ledger_dirty: Default::default(), members: Default::default(), pending: Default::default(), members_file: None, roster: None }
    }

    /// The server of one private invite pool. Its books live in `dir` and survive new versions of the
    /// record, so a changed fee or member list never loses anybody's balance.
    pub fn private(object: &veylon_types::miningpool::MiningPool, chain_id: &str, node_id: &str, dir: Option<&std::path::Path>) -> Result<PoolServer, String> {
        let mut c = PoolServerConfig { name: object.name.clone(), ..Default::default() };
        c.bank_preset();
        c.fee_bps = u64::from(object.fee_bps);
        c.fee_address = object.fee_address.clone();
        let mut bank = Bank::new(c.ledger_params())?;
        // 3.0.50 could copy the public pool's books into a private pool (older nodes answered with them),
        // so its file is not read again
        if let Some(d) = dir {
            let _ = std::fs::remove_file(d.join("pool-bank.json"));
        }
        let file = dir.map(|d| d.join("pool-books.json"));
        if let Some(mut old) = file.as_ref().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice::<Bank>(&b).ok()) {
            old.base.params = bank.base.params.clone();
            old.reindex();
            bank = old;
        }
        let mut s = PoolServer::new(c, chain_id, node_id);
        let id = object.id(chain_id);
        s.pool_id = to_hex(&id);
        s.net.copy_from_slice(&id[..6]);
        s.bank = Some(bank);
        s.bank_file = file;
        s.set_object(object);
        Ok(s)
    }

    /// A newer version of the pool's record.
    pub fn set_object(&mut self, object: &veylon_types::miningpool::MiningPool) {
        self.cfg.name = object.name.clone();
        self.cfg.fee_bps = u64::from(object.fee_bps);
        self.cfg.fee_address = object.fee_address.clone();
        let params = self.cfg.ledger_params();
        if let Some(b) = self.bank.as_mut() {
            b.base.params = params;
            b.roster = Some(object.clone());
            b.version += 1;
        }
        self.roster = Some(object.clone());
        self.view_key = None;
        // open jobs were made for the old member list
        self.jobs.clear();
    }

    /// May `address` mine here on top of block `height`?
    fn is_member(&self, address: &str, height: u64) -> bool {
        self.roster.as_ref().map_or(true, |p| Address::decode(address).is_ok_and(|a| p.counts(&a.account_id, height)))
    }

    pub fn has_job(&self, job_id: &str) -> bool {
        self.jobs.contains_key(job_id)
    }

    /// The block and share difficulty of an open job (for the built-in miner).
    pub fn job_block(&self, job_id: &str) -> Option<(PowBlock, u64)> {
        self.jobs.get(job_id).map(|j| (j.block.clone(), j.share_diff))
    }


    /// Keep the ledger in `dir/pool-ledger.json`: load it when it exists and has the same rules, save it
    /// after every block and every 25 shares, so a restart does not lose anybody's balance.
    pub fn attach_store(&mut self, dir: &std::path::Path) {
        let f = dir.join("pool-ledger.json");
        if let (Some(l), Ok(bytes)) = (self.ledger.as_mut(), std::fs::read(&f)) {
            if let Ok(old) = serde_json::from_slice::<Ledger>(&bytes) {
                if old.params == l.params {
                    *l = old;
                }
            }
        }
        self.ledger_file = Some(f);
        // a node that ran the pool before: what it already owes stays owed
        let before = self.ledger.clone();
        self.attach_bank(dir, before);
        let mf = dir.join("pool-members.json");
        if let Ok(bytes) = std::fs::read(&mf) {
            if let Ok((m, p)) = serde_json::from_slice::<(std::collections::BTreeSet<String>, BTreeMap<String, u64>)>(&bytes) {
                self.members = m;
                self.pending = p;
            }
        }
        self.members_file = Some(mf);
    }

    fn save_members(&self) {
        if let Some(f) = &self.members_file {
            if let Ok(b) = serde_json::to_vec(&(&self.members, &self.pending)) {
                let tmp = f.with_extension("tmp");
                if std::fs::write(&tmp, b).is_ok() {
                    let _ = std::fs::rename(&tmp, f);
                }
            }
        }
    }

    /// Keep the public pool's books in `dir/pool-bank.json`.
    pub fn attach_bank(&mut self, dir: &std::path::Path, before: Option<Ledger>) {
        let Some(bank) = self.bank.as_mut() else { return };
        let file = dir.join("pool-bank.json");
        match std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Bank>(&b).ok()).filter(|b| b.base.params == bank.base.params) {
            Some(old) => *bank = old,
            None => {
                if let Some(l) = before {
                    bank.base = l;
                }
            }
        }
        bank.reindex();
        self.bank_file = Some(file);
    }

    /// The books a node keeps without serving a pool.
    pub fn book(chain_id: &str, node: &str) -> PoolServer {
        let mut c = PoolServerConfig::default();
        c.bank_preset();
        PoolServer::new(c, chain_id, node)
    }

    /// Public pool: bring the books up to the chain and the shares of all nodes.
    pub fn refresh(&mut self, chain: &PowChain) {
        let Some(bank) = self.bank.as_mut() else { return };
        bank.touch(chain.height(), veylon_now(), chain.pp.target_block_ms);
        bank.advance(chain, &self.net);
        let key = (chain.tip(), bank.version);
        if self.view_key != Some(key) {
            self.ledger = Some(bank.view(chain, &self.net));
            self.view_key = Some(key);
        }
    }

    /// A checked share from another node (or our own). False = already known or too old.
    pub fn take_receipt(&mut self, r: Receipt) -> bool {
        let new = self.bank.as_mut().is_some_and(|b| b.insert(r));
        if new {
            self.save_bank(false);
        }
        new
    }

    fn save_bank(&self, now_too: bool) {
        let (Some(bank), Some(f)) = (&self.bank, &self.bank_file) else { return };
        let (saved_version, saved_ms) = self.bank_saved.get();
        let now = veylon_now();
        // changed books are written at most every 3 s; unchanged ones once a minute, for `seen_ms`
        let wait = if bank.version == saved_version { 60_000 } else { 3_000 };
        if !now_too && now.saturating_sub(saved_ms) < wait {
            return;
        }
        if let Ok(b) = serde_json::to_vec(bank) {
            let tmp = f.with_extension("tmp");
            if std::fs::write(&tmp, b).is_ok() && std::fs::rename(&tmp, f).is_ok() {
                self.bank_saved.set((bank.version, now));
            }
        }
    }

    /// Members-only pool: is this address approved? An unknown address with the right key is put on the
    /// waiting list (at most 500) for the owner to approve.
    fn admit(&mut self, address: &str, now: u64) -> Result<(), String> {
        if !self.cfg.members_only || self.members.contains(address) {
            return Ok(());
        }
        if !self.pending.contains_key(address) && self.pending.len() < 500 {
            self.pending.insert(address.to_string(), now);
            self.save_members();
        }
        Err("this private pool has your request: the pool owner must approve your address first".into())
    }

    /// Owner action: approve addresses (they leave the waiting list).
    pub fn approve(&mut self, addrs: &[String]) -> Result<usize, String> {
        let mut n = 0;
        for a in addrs {
            Address::decode(a).map_err(|e| format!("invalid address {a}: {e}"))?;
            self.pending.remove(a);
            if self.members.insert(a.clone()) {
                n += 1;
            }
        }
        self.save_members();
        Ok(n)
    }

    /// Owner action: remove addresses. They get no new jobs. Their balance stays and is still paid.
    pub fn remove_members(&mut self, addrs: &[String]) -> usize {
        let mut n = 0;
        for a in addrs {
            self.pending.remove(a);
            if self.members.remove(a) {
                n += 1;
            }
        }
        self.jobs.retain(|_, j| !addrs.contains(&j.address));
        self.save_members();
        n
    }

    pub fn members_view(&self) -> Value {
        let balance = |a: &String| self.ledger.as_ref().map(|l| l.balance(a).max(0).to_string()).unwrap_or_else(|| "0".into());
        json!({"members_only": self.cfg.members_only, "members": self.members.iter().map(|a| json!({"address": a, "owed": balance(a)})).collect::<Vec<_>>(),
            "pending": self.pending.iter().map(|(a, t)| json!({"address": a, "asked_ms": t})).collect::<Vec<_>>()})
    }

    /// Write the ledger if shares arrived since the last write (called when the pool is looked at, so an idle pool is exact on disk too).
    pub fn flush(&self) {
        self.save_bank(true);
        if self.ledger_dirty.get() {
            self.save_ledger();
        }
    }

    fn save_ledger(&self) {
        self.ledger_dirty.set(false);
        if self.bank.is_some() {
            return; // the public pool keeps pool-bank.json
        }
        if let (Some(l), Some(f)) = (&self.ledger, &self.ledger_file) {
            if let Ok(b) = serde_json::to_vec(l) {
                let tmp = f.with_extension("tmp");
                if std::fs::write(&tmp, b).is_ok() {
                    let _ = std::fs::rename(&tmp, f);
                }
            }
        }
    }

    /// Open pool: may this connection do one more request in the last minute? Counts attempts, so a
    /// flood is refused before any hashing happens.
    fn client_ok(&mut self, client: &str, now: u64, job: bool) -> bool {
        if self.cfg.max_client_hps == 0 {
            return true;
        }
        let limit = if job { JOBS_PER_CLIENT_MIN } else { (2 * 60 / self.cfg.target_share_secs.max(1) + 2) as usize };
        if !self.clients.contains_key(client) && self.clients.len() >= MAX_CLIENTS {
            let cut = now.saturating_sub(CLIENT_WINDOW_MS);
            self.clients.retain(|_, r| r.submits.back().map(|t| *t > cut).unwrap_or(false) || r.jobs.back().map(|t| *t > cut).unwrap_or(false));
            if self.clients.len() >= MAX_CLIENTS {
                return false;
            }
        }
        let r = self.clients.entry(client.to_string()).or_default();
        let q = if job { &mut r.jobs } else { &mut r.submits };
        while q.front().map(|t| *t + CLIENT_WINDOW_MS <= now).unwrap_or(false) {
            q.pop_front();
        }
        if q.len() >= limit {
            return false;
        }
        q.push_back(now);
        true
    }

    /// PPLNS weights for a job requested by `miner` (own pending share counted with `own_diff`):
    /// (address, weight) sorted by weight desc then address; at most 16 entries (the remainder is
    /// folded into the requesting miner so the coinbase stays consensus-valid).
    pub fn payout_weights(&self, miner: &str, own_diff: u64) -> Vec<(String, u128)> {
        self.payout_weights_from(miner, own_diff, "local")
    }

    pub fn payout_weights_from(&self, miner: &str, own_diff: u64, client: &str) -> Vec<(String, u128)> {
        let mut w: BTreeMap<String, u128> = BTreeMap::new();
        let mut by_client: BTreeMap<&str, BTreeMap<&str, u128>> = BTreeMap::new();
        let own = own_diff.max(1) as u128;
        *w.entry(miner.to_string()).or_default() += own;
        *by_client.entry(client).or_default().entry(miner).or_default() += own;
        for s in &self.window {
            *w.entry(s.address.clone()).or_default() += s.difficulty as u128;
            *by_client.entry(s.client.as_str()).or_default().entry(s.address.as_str()).or_default() += s.difficulty as u128;
        }
        // The share bank ignores payout caps: a cap is bypassed by extra names and cuts honest work.
        if !self.cfg.ledger && self.cfg.max_client_bps > 0 {
            // nobody holds more than max_client_bps of the weights: the excess is shared by the others
            let sums: Vec<u128> = by_client.values().map(|m| m.values().sum()).collect();
            if let Some(c) = cap_level(&sums, self.cfg.max_client_bps) {
                for m in by_client.values() {
                    let sum: u128 = m.values().sum();
                    if sum > c && sum > 0 {
                        for (a, x) in m {
                            let keep = *x * c / sum;
                            if let Some(t) = w.get_mut(*a) {
                                *t -= *x - keep;
                            }
                        }
                    }
                }
                w.retain(|_, x| *x > 0);
            }
        }
        if !self.cfg.ledger && self.cfg.max_addr_bps > 0 {
            // the same cap per ADDRESS: one address never holds more than max_addr_bps of the weights
            let sums: Vec<u128> = w.values().copied().collect();
            if let Some(c) = cap_level(&sums, self.cfg.max_addr_bps) {
                for x in w.values_mut() {
                    if *x > c {
                        *x = c;
                    }
                }
            }
        }
        if self.cfg.fee_bps > 0 && !self.cfg.fee_address.is_empty() {
            // exact: workers keep (10000 - fee_bps)/10000, the fee address gets fee_bps/10000
            let sum: u128 = w.values().sum();
            for x in w.values_mut() {
                *x *= 10_000 - self.cfg.fee_bps as u128;
            }
            *w.entry(self.cfg.fee_address.clone()).or_default() += sum * self.cfg.fee_bps as u128;
        }
        let mut v: Vec<(String, u128)> = w.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if v.len() > MAX_COINBASE_OUTPUTS {
            let rest: u128 = v[MAX_COINBASE_OUTPUTS - 1..].iter().map(|x| x.1).sum();
            v.truncate(MAX_COINBASE_OUTPUTS - 1);
            match v.iter_mut().find(|x| x.0 == miner) {
                Some(x) => x.1 += rest,
                None => v.push((miner.to_string(), rest)),
            }
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        }
        v
    }

    /// Exact split of `total` for these weights — the same arithmetic as `PowChain::template`.
    pub fn split(weights: &[(String, u64)], total: u64) -> Vec<(String, u64)> {
        let wsum: u128 = weights.iter().map(|p| p.1.max(1) as u128).sum();
        let mut paid = 0u64;
        let mut out = vec![];
        for (i, (a, w)) in weights.iter().enumerate() {
            let amt = if i + 1 == weights.len() { total - paid } else { (total as u128 * (*w).max(1) as u128 / wsum.max(1)) as u64 };
            paid += amt;
            if amt > 0 {
                out.push((a.clone(), amt));
            }
        }
        out
    }

    /// Scale u128 weights into u64 (the chain's template takes u64 weights) keeping proportions.
    fn to_u64_weights(v: &[(String, u128)]) -> Vec<(String, u64)> {
        let max = v.iter().map(|x| x.1).max().unwrap_or(1).max(1);
        let lim = (u64::MAX / 32) as u128;
        let div = if max > lim { max / lim + 1 } else { 1 };
        v.iter().map(|(a, w)| (a.clone(), ((*w / div) as u64).max(1))).collect()
    }

    /// Share difficulty for a worker on a network difficulty.
    pub fn share_difficulty(&self, key: &(String, String), network_diff: u64, now: u64) -> u64 {
        let net = network_diff.max(1);
        let hashrate_cap = if self.cfg.ledger || self.cfg.max_client_hps == 0 { u64::MAX } else { self.cfg.max_client_hps.saturating_mul(self.cfg.target_share_secs.max(1)).max(1) };
        if self.cfg.share_diff > 0 {
            let cap = if self.cfg.ledger { hashrate_cap.min((net / 16).max(1)) } else { hashrate_cap };
            let low = if self.bank.is_some() { sharebank::floor(net) } else { 1 };
            return self.cfg.share_diff.min(cap).clamp(low, net);
        }
        let mut min = self.cfg.min_share_diff.max(1).min(net);
        if self.bank.is_some() {
            min = min.max(sharebank::floor(net));
        }
        let cap = if self.cfg.ledger { hashrate_cap.min((net / 16).max(1)) } else { hashrate_cap };
        let target = self.cfg.target_share_secs.max(1) as f64;
        let rate = self.workers.get(key).and_then(|w| w.hashrate(now).or(if w.hint > 0.0 { Some(w.hint) } else { None }));
        let d = match rate {
            Some(r) => (r * target) as u64,
            None => net / 64,
        };
        d.min(cap).clamp(min, net)
    }

    fn purge(&mut self, tip: &H256, now: u64) {
        self.jobs.retain(|_, j| j.block.header.parent == *tip && j.created_ms + JOB_TTL_MS > now);
    }

    /// New job for (address, worker) on the current tip.
    pub fn new_job(&mut self, chain: &PowChain, mempool: &[Tx], address: &str, worker: Option<&str>, hashrate_hint: Option<f64>, now: u64) -> Result<(String, Value), String> {
        self.new_job_from(chain, mempool, "local", address, worker, hashrate_hint, now)
    }

    /// Same, for the connection `client` (its IP): the open pool limits apply per connection.
    pub fn new_job_from(&mut self, chain: &PowChain, mempool: &[Tx], client: &str, address: &str, worker: Option<&str>, hashrate_hint: Option<f64>, now: u64) -> Result<(String, Value), String> {
        // A share-bank pool does not pause itself for being large. Optional caps apply only to the old window mode.
        if !self.cfg.ledger && self.cfg.limited() {
            // the share cap needs a full window to mean anything, and it must never stall the chain:
            // if no block came for STALL_MS the pool is allowed to mine (nobody else is)
            let tip_time = chain.block_at(chain.height()).map(|b| b.header.timestamp_ms).unwrap_or(0);
            let stalled = now.saturating_sub(tip_time) > STALL_MS;
            {
                let tip_h = chain.height();
                let from = tip_h.saturating_sub(NET_CAP_BLOCKS);
                let window = tip_h.min(NET_CAP_BLOCKS).max(1);
                let mine = self.found.iter().filter(|f| f.height > from && chain.hash_at(f.height).map(|h| to_hex(&h) == f.hash).unwrap_or(false)).count() as u64;
                if over_network_share(mine, window, self.cfg.max_network_bps, tip_h, stalled) {
                    self.jobs_refused += 1;
                    return Err("this pool is at its share of the network for now: mine alone or try again in a few minutes".into());
                }
            }
            if !self.client_ok(client, now, true) {
                self.rate_limited += 1;
                return Err("too many job requests from this connection: wait a minute".into());
            }
        }
        Address::decode(address).map_err(|e| format!("invalid payout address: {e}"))?;
        if !self.is_member(address, chain.height()) {
            return Err("this address is not a member of the pool".into());
        }
        self.admit(address, now)?;
        let worker = clean_worker(worker)?;
        chain.pp.launch_gate(now)?;
        let tip = chain.tip();
        self.purge(&tip, now);
        let key = (address.to_string(), worker.clone());
        if let Some(h) = hashrate_hint.filter(|h| h.is_finite() && *h > 0.0) {
            let w = self.workers.entry(key.clone()).or_default();
            w.hint = h.min(1e15);
        }
        let network_diff = chain.next_difficulty(&tip, Algo::Cpu);
        let sd = self.share_difficulty(&key, network_diff, now);
        self.refresh(chain);
        let weights = if let Some(l) = &self.ledger {
            // pool v1: a first template tells the reward (with fees), the ledger quotes who is paid in it
            let one = [(Address::decode(address).map_err(|e| format!("invalid payout address: {e}"))?, 1u64)];
            let tmp = chain.template_as(&one, Algo::Cpu, mempool, now, 0, self.cfg.public_payout || chain.public_payout)?;
            let reward: u64 = match tmp.txs.last() {
                Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(),
                _ => return Err("template without coinbase".into()),
            };
            let q = l.quote(reward, network_diff as u128, address, Some((address, sd as u128)))?;
            Self::to_u64_weights(&q.into_iter().map(|(a, x)| (a, x as u128)).collect::<Vec<_>>())
        } else {
            Self::to_u64_weights(&self.payout_weights_from(address, sd, client))
        };
        let addrs: Vec<(Address, u64)> = weights.iter().map(|(a, w)| Address::decode(a).map(|ad| (ad, *w))).collect::<Result<_, _>>()?;
        // the worker name is the finder's name for that machine: it goes into his own reward, readable only by him
        let finder = Address::decode(address).map_err(|e| format!("invalid payout address: {e}"))?;
        let name = if worker == "default" { "" } else { worker.as_str() };
        let mut block = chain.template_named(&addrs, Algo::Cpu, mempool, now, 0, self.cfg.public_payout || chain.public_payout, Some((&finder, name)))?;
        if self.bank.is_some() {
            sharebank::tag_block(&mut block, &self.net, sd, &finder.account_id, chain.max_coinbase_extra());
        }
        let total: u64 = match block.txs.last() {
            Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(),
            _ => return Err("template without coinbase".into()),
        };
        let payouts = Self::split(&weights, total);
        let pre = block.header.pre_hash();
        let job_id = to_hex(&random32()[..12]);
        let mine: Vec<String> = self.jobs.iter().filter(|(_, j)| j.address == key.0 && j.worker == key.1).map(|(k, _)| k.clone()).collect();
        if mine.len() >= JOBS_PER_WORKER {
            if let Some(old) = mine.iter().min_by_key(|k| self.jobs[*k].created_ms).cloned() {
                self.jobs.remove(&old);
            }
        }
        if self.jobs.len() >= MAX_JOBS {
            return Err("pool busy: too many open jobs, retry shortly".into());
        }
        let ph = hash("veylon.pool.payouts.v1", &[serde_json::to_string(&payouts).unwrap_or_default().as_bytes()]);
        let cb_tx = block.txs.last().and_then(|t| serde_json::to_value(t).ok()).unwrap_or(Value::Null);
        let mut v = json!({
            "header": serde_json::to_value(&block.header).unwrap_or(Value::Null),
            "tx_hashes": block.txs.iter().map(|t| to_hex(&t.hash())).collect::<Vec<_>>(), "coinbase": cb_tx,
            "job_id": job_id, "pool_id": self.pool_id, "header_pre_hex": to_hex(&pre), "algo": if chain.pp.ram.is_some() { "qv-ram-v1" } else { "argon2" },
            "height": block.header.height, "parent": to_hex(&tip), "network_difficulty": network_diff, "share_difficulty": sd,
            "target_payouts_hash": to_hex(&ph), "payouts": payouts.iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>(),
            "coinbase_total": total, "address": address, "worker": worker, "expires_in_s": JOB_TTL_MS / 1000,
        });
        if let Ok(Some(j)) = chain.ram_job(&tip, block.header.height) {
            v["ram_seed"] = json!(to_hex(&j.seed));
            v["light_cache_seed"] = json!(to_hex(&j.seed));
            v["state_id"] = json!(to_hex(&crate::pownode::state_id(&j.state)));
            v["state_len"] = json!(j.state.len());
            v["ram"] = serde_json::to_value(&chain.pp.ram).unwrap_or(Value::Null);
        }
        self.jobs.insert(job_id.clone(), Job { block, share_diff: sd, address: address.into(), worker, created_ms: now, payouts, client: client.into(), nonces: HashSet::new() });
        Ok((job_id, v))
    }

    fn reject(&mut self, address: &str, worker: &str, e: &str) -> String {
        self.rejected_shares += 1;
        if let Some(w) = self.workers.get_mut(&(address.to_string(), worker.to_string())) {
            w.rejected += 1;
        }
        e.to_string()
    }

    /// Cheap checks (job exists, same address/worker, not stale, nonce not seen before).
    pub fn prepare(&mut self, chain: &PowChain, s: &Submit) -> Result<Pending, String> {
        self.prepare_from(chain, "local", s, veylon_now())
    }

    pub fn prepare_from(&mut self, chain: &PowChain, client: &str, s: &Submit, now: u64) -> Result<Pending, String> {
        let worker = clean_worker(s.worker.as_deref())?;
        Address::decode(&s.address).map_err(|e| format!("invalid payout address: {e}"))?;
        if self.cfg.max_client_hps > 0 && !self.client_ok(client, now, false) {
            self.rate_limited += 1;
            return Err(self.reject(&s.address, &worker, &format!("rate limit: this open pool credits at most about {} H/s per connection", self.cfg.max_client_hps)));
        }
        if !self.is_member(&s.address, chain.height()) {
            return Err(self.reject(&s.address, &worker, "this address is not a member of the pool"));
        }
        if self.cfg.members_only && !self.members.contains(&s.address) {
            return Err(self.reject(&s.address, &worker, "this address is not a member of the private pool"));
        }
        let Some(j) = self.jobs.get(&s.job_id) else { return Err(self.reject(&s.address, &worker, "unknown or expired job (fetch new work)")) };
        if j.address != s.address || j.worker != worker {
            return Err(self.reject(&s.address, &worker, "job belongs to another address/worker"));
        }
        if j.block.header.parent != chain.tip() {
            return Err(self.reject(&s.address, &worker, "stale job: the chain tip moved (fetch new work)"));
        }
        if j.nonces.contains(&s.nonce) {
            return Err(self.reject(&s.address, &worker, "duplicate share (nonce already submitted)"));
        }
        let mut header = j.block.header.clone();
        header.nonce = s.nonce;
        Ok(Pending { job_id: s.job_id.clone(), header, nonce: s.nonce })
    }

    /// Finish a share whose PoW hash `pow` was computed for `p.header`.
    pub fn finish(&mut self, p: Pending, pow: &H256, now: u64) -> Result<Accepted, String> {
        let Some(j) = self.jobs.get_mut(&p.job_id) else { return Err("job expired while verifying".into()) };
        let (address, worker, client) = (j.address.clone(), j.worker.clone(), j.client.clone());
        if !j.nonces.insert(p.nonce) {
            return Err(self.reject(&address, &worker, "duplicate share (nonce already submitted)"));
        }
        let sd = j.share_diff;
        let net = j.block.header.difficulty;
        if !veylon_pow::meets(pow, sd) {
            return Err(self.reject(&address, &worker, "share does not meet the share difficulty (invalid nonce)"));
        }
        let is_block = veylon_pow::meets(pow, net);
        let mut block = None;
        let payouts = j.payouts.clone();
        if is_block {
            let mut b = j.block.clone();
            b.header.nonce = p.nonce;
            block = Some(b);
        }
        let mut receipt = None;
        if self.bank.is_some() {
            let mut b = j.block.clone();
            b.header.nonce = p.nonce;
            receipt = Receipt::from_block(&b, &address);
        }
        if self.bank.is_some() {
            if let Some(r) = receipt.clone() {
                self.take_receipt(r);
            }
        } else if let Some(l) = self.ledger.as_mut() {
            let _ = l.add_share(&address, sd as u128);
            self.ledger_dirty.set(true);
        } else {
            self.window.push_back(ShareRec { address: address.clone(), difficulty: sd, client });
        }
        if self.ledger.is_some() && now.saturating_sub(self.ledger_saved_ms) >= 3_000 {
            self.ledger_saved_ms = now;
            self.save_ledger();
        }
        while self.window.len() > self.cfg.window.max(1) {
            self.window.pop_front();
        }
        self.total_shares += 1;
        let w = self.workers.entry((address, worker)).or_default();
        if w.first_ms == 0 {
            w.first_ms = now;
        }
        w.shares += 1;
        w.last_ms = now;
        w.recent.push_back((now, sd));
        while w.recent.front().map(|x| x.0 + RATE_SPAN_MS < now).unwrap_or(false) || w.recent.len() > 512 {
            w.recent.pop_front();
        }
        Ok(Accepted { share_diff: sd, network_diff: net, block, payouts, receipt })
    }

    pub fn record_block(&mut self, b: &PowBlock, address: &str, worker: &str, payouts: Vec<(String, u64)>, now: u64) {
        if let Some(w) = self.workers.get_mut(&(address.to_string(), worker.to_string())) {
            w.blocks += 1;
        }
        // the public pool books its blocks from the chain (`refresh`), the same way on every node
        if let Some(l) = self.ledger.as_mut().filter(|_| self.bank.is_none()) {
            let total: u64 = payouts.iter().map(|x| x.1).sum();
            if let Err(e) = l.settle_block(total, b.header.difficulty as u128, address, &payouts) {
                eprintln!("pool ledger: cannot settle block {}: {e}", b.header.height);
            }
        }
        self.save_ledger();
        self.found.push(FoundBlock { height: b.header.height, hash: to_hex(&b.hash()), address: address.into(), worker: worker.into(), ts_ms: now, payouts });
        if self.found.len() > 1000 {
            self.found.remove(0);
        }
        // the job set is for the old tip now
        self.jobs.clear();
    }

    /// Live status for GET /api/pool.
    pub fn status(&self, chain: &PowChain, invite: Option<String>, now: u64) -> Value {
        let net = chain.next_difficulty(&chain.tip(), Algo::Cpu);
        let mut wsum: BTreeMap<&str, u128> = BTreeMap::new();
        for s in &self.window {
            *wsum.entry(s.address.as_str()).or_default() += s.difficulty as u128;
        }
        let total_w: u128 = wsum.values().sum();
        let on_chain = |f: &FoundBlock| chain.hash_at(f.height).map(|h| to_hex(&h) == f.hash).unwrap_or(false);
        let mut paid: BTreeMap<String, u64> = BTreeMap::new();
        for f in self.found.iter().filter(|f| on_chain(f)) {
            for (a, x) in &f.payouts {
                *paid.entry(a.clone()).or_default() += x;
            }
        }
        // the public pool: this node's workers are shown with their part of the whole network's shares
        let live = self.bank.as_ref().map(|b| b.live(chain, &self.net, now));
        let network_pct = |a: &str| live.as_ref().and_then(|l| l["list"].as_array()?.iter().find(|r| r["address"] == a)?["share_pct"].as_f64());
        let workers: Vec<Value> = self
            .workers
            .iter()
            .filter(|(_, w)| w.shares > 0 || w.rejected > 0)
            .map(|((a, n), w)| {
                let pct = if live.is_some() { network_pct(a).unwrap_or(0.0) } else if total_w > 0 { *wsum.get(a.as_str()).unwrap_or(&0) as f64 * 100.0 / total_w as f64 } else { 0.0 };
                // in the public pool a machine's name is the miner's private label: it is not listed
                let shown = if live.is_some() { "" } else { n.as_str() };
                json!({"address": a, "worker_name": shown, "shares": w.shares, "rejected": w.rejected, "blocks": w.blocks, "share_pct": (pct * 100.0).round() / 100.0,
                    "estimated_hashrate": w.hashrate(now).map(|h| (h * 10.0).round() / 10.0).unwrap_or(0.0), "share_difficulty": self.share_difficulty(&(a.clone(), n.clone()), net, now),
                    "last_seen_ms": w.last_ms, "last_seen_s_ago": if w.last_ms > 0 { now.saturating_sub(w.last_ms) / 1000 } else { 0 }, "active": w.last_ms + RATE_SPAN_MS >= now})
            })
            .collect();
        let active = workers.iter().filter(|w| w["active"].as_bool() == Some(true)).count();
        let blocks: Vec<Value> = self.found.iter().rev().take(50).map(|f| json!({"height": f.height, "hash": f.hash, "address": f.address, "worker": if live.is_some() { "" } else { f.worker.as_str() }, "ts_ms": f.ts_ms, "on_chain": on_chain(f),
            "payouts": f.payouts.iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>()})).collect();
        json!({
            "enabled": true, "mode": "worker-server", "pool_id": self.pool_id, "name": self.cfg.name, "invite": invite,
            "share_difficulty": if self.cfg.share_diff > 0 { self.cfg.share_diff.clamp(1, net) } else { (net / 64).max(self.cfg.min_share_diff.min(net)).max(1) },
            "share_difficulty_mode": if self.cfg.share_diff > 0 { "fixed" } else { "vardiff" }, "target_share_secs": self.cfg.target_share_secs, "min_share_diff": self.cfg.min_share_diff,
            "network_difficulty": net, "height": chain.height(), "window": self.cfg.window, "window_shares": self.window.len(), "fee_bps": self.cfg.fee_bps,
            "fee_address": if self.cfg.fee_bps > 0 { Value::from(self.cfg.fee_address.clone()) } else { Value::Null },
            "active_workers": active, "blocks_found": self.found.len(), "blocks_on_chain": self.found.iter().filter(|f| on_chain(f)).count(), "total_shares": self.total_shares, "rejected_shares": self.rejected_shares,
            "open_jobs": self.jobs.len(), "workers": workers, "blocks": blocks, "paid": paid.into_iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>(),
            "open_pool": self.cfg.limited(), "private": !self.cfg.access_key.is_empty(), "public_payout": self.cfg.public_payout,
            "limits": {"max_client_hashrate": self.cfg.max_client_hps, "max_client_payout_bps": self.cfg.max_client_bps, "max_address_payout_bps": self.cfg.max_addr_bps, "max_network_share_bps": self.cfg.max_network_bps},
            "rate_limited": self.rate_limited, "jobs_refused": self.jobs_refused, "connections_seen": self.clients.len(),
            "started_ms": self.started_ms, "payout_scheme": if self.ledger.is_some() { "share bank: strictly proportional to work, no share expires unpaid, small balances wait in a payout queue, paid directly in the block coinbase (non-custodial)" } else { "PPLNS over the last window shares weighted by share difficulty, paid directly in the block coinbase (non-custodial)" },
            "network_pool": self.bank.is_some(), "ledger": self.ledger_view(None), "members_only": self.cfg.members_only, "members": self.members.len(),
            "network": live, "payout_queue": self.payout_queue(),
        })
    }

    /// Nobody has mined in this pool.
    pub fn idle(&self) -> bool {
        self.bank.as_ref().map_or(true, |b| b.idle())
    }

    /// What the share bank owes each address right now.
    pub fn owed_all(&self) -> Vec<(String, u64)> {
        self.ledger.iter().flat_map(|l| l.balances.iter()).filter(|(_, b)| b.owed > 0).map(|(a, b)| (a.clone(), b.owed as u64)).collect()
    }

    /// Who is waiting to be paid, the biggest balances first.
    fn payout_queue(&self) -> Vec<Value> {
        let Some(l) = &self.ledger else { return vec![] };
        let mut q: Vec<(&String, i64)> = l.balances.iter().filter(|(_, b)| b.owed > 0).map(|(a, b)| (a, b.owed)).collect();
        q.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        q.into_iter().take(50).map(|(a, x)| json!({"address": a, "owed": x.to_string()})).collect()
    }

    /// Public view of the share bank (everything in it is derived from shares and blocks anyone can replay).
    /// With `address`: that miner's own numbers.
    pub fn ledger_view(&self, address: Option<&str>) -> Value {
        let Some(l) = &self.ledger else { return Value::Null };
        let mut v = json!({
            "mode": "share-bank", "rules_version": 1, "blocks_settled": l.seq, "digest": to_hex(&l.digest()), "members_with_balance": l.balances.len(),
            "owed_total": l.owed_total().to_string(), "paid_total": l.paid_total.to_string(), "accrued_total": l.accrued_total.to_string(), "shares_held": l.shares.len(),
            "rules": {"window_rounds": l.params.window_rounds, "payee_slots": l.params.payee_slots, "min_payout_bps": l.params.min_payout_bps, "finder_bonus_bps": l.params.finder_bonus_bps,
                "owner_fee_bps": l.params.fee_bps, "owner_fee_address": if l.params.fee_bps > 0 { Value::from(l.params.fee_addr.clone()) } else { Value::Null }, "shares_expire": false},
            "text": "A pool does not create more coins. It only makes payouts more frequent and smaller: your expected income is the same as mining alone.",
        });
        if let Some(b) = &self.bank {
            v["network_pool"] = json!(true);
            v["recent_shares"] = json!(b.recent_count());
        }
        if let Some(a) = address {
            let owed = l.balance(a);
            let (mut ahead, mut tot) = (0usize, 0usize);
            for (k, b) in &l.balances {
                if b.owed > 0 {
                    tot += 1;
                    if owed > 0 && (b.owed > owed || (b.owed == owed && k.as_str() < a)) {
                        ahead += 1;
                    }
                }
            }
            v["you"] = json!({"address": a, "owed": owed.max(0).to_string(), "advance_taken": (-owed).max(0).to_string(), "work_held": l.work_of(a).to_string(), "queue_position": if owed > 0 { Value::from(ahead + 1) } else { Value::Null }, "queue_length": tot});
        }
        v
    }
}

fn veylon_now() -> u64 {
    crate::genesis_builder::now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_chain::{pow_genesis, Added};
    use veylon_pow::PowParams;
    use veylon_wallet_core::Wallet;

    fn pp() -> PowParams {
        PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [64, 64], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_future_ms: 3_600_000, ..PowParams::mainnet_default() }
    }

    fn setup() -> (PowChain, PoolServer, Vec<String>) {
        // genesis 10 s before the tests' clock (2_000_000): a longer gap would trigger the QIP-0038 stall decay,
        // the job difficulty would fall to 1 and `solve(.., below = difficulty)` could never find a nonce
        let g = pow_genesis("veylon-devnet-poolsrv", 1_990_000, pp());
        let chain = PowChain::new(g).unwrap();
        let srv = PoolServer::new(PoolServerConfig { share_diff: 4, window: 50, ..Default::default() }, &chain.genesis.chain_id, "test");
        let addrs = (0..3).map(|_| Wallet::generate().address().unwrap()).collect();
        (chain, srv, addrs)
    }

    /// find a nonce whose PoW meets `d` (and optionally NOT `not`)
    fn solve(chain: &PowChain, hd: &PowHeader, d: u64, below: Option<u64>, start: u64) -> u64 {
        let mut h = hd.clone();
        h.nonce = start;
        loop {
            let p = chain.pow_of(&h).unwrap();
            if veylon_pow::meets(&p, d) && below.map(|b| !veylon_pow::meets(&p, b)).unwrap_or(true) {
                return h.nonce;
            }
            h.nonce += 1;
        }
    }

    fn sub(job: &str, a: &str, w: &str, n: u64) -> Submit {
        Submit { job_id: job.into(), address: a.into(), worker: Some(w.into()), nonce: n, key: None }
    }

    #[test]
    fn share_verification_and_duplicate_rejection() {
        let (chain, mut srv, a) = setup();
        let now = 2_000_000;
        let (jid, v) = srv.new_job(&chain, &[], &a[0], Some("rig1"), None, now).unwrap();
        assert_eq!(v["share_difficulty"], 4);
        let hd = srv.jobs[&jid].block.header.clone();
        // a nonce that meets the share difficulty but not the network difficulty
        let n = solve(&chain, &hd, 4, Some(hd.difficulty), 0);
        let p = srv.prepare(&chain, &sub(&jid, &a[0], "rig1", n)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        let acc = srv.finish(p, &pow, now).unwrap();
        assert!(acc.block.is_none());
        assert_eq!(srv.total_shares, 1);
        // the same nonce again is rejected (before and after hashing)
        assert!(srv.prepare(&chain, &sub(&jid, &a[0], "rig1", n)).unwrap_err().contains("duplicate"));
        // an invalid nonce (hash above share difficulty) is rejected
        let mut bad = hd.clone();
        bad.nonce = 0;
        loop {
            if !veylon_pow::meets(&chain.pow_of(&bad).unwrap(), 4) {
                break;
            }
            bad.nonce += 1;
        }
        let p = srv.prepare(&chain, &sub(&jid, &a[0], "rig1", bad.nonce)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        assert!(srv.finish(p, &pow, now).unwrap_err().contains("share difficulty"));
        // another worker cannot submit on this job, unknown jobs are rejected
        assert!(srv.prepare(&chain, &sub(&jid, &a[1], "rig1", n + 1)).is_err());
        assert!(srv.prepare(&chain, &sub("nope", &a[0], "rig1", n + 1)).is_err());
        assert_eq!(srv.rejected_shares, 4);
    }

    #[test]
    fn invalid_address_and_worker_rejected() {
        let (chain, mut srv, a) = setup();
        assert!(srv.new_job(&chain, &[], "vey1notanaddress", None, None, 2_000_000).is_err());
        assert!(srv.new_job(&chain, &[], "", None, None, 2_000_000).is_err());
        assert!(srv.new_job(&chain, &[], &a[0], Some("bad worker name!"), None, 2_000_000).is_err());
        assert!(PoolServerConfig { fee_bps: 100, ..Default::default() }.validate().is_err());
        assert!(PoolServerConfig { fee_bps: 600, fee_address: a[0].clone(), ..Default::default() }.validate().is_err());
        assert!(PoolServerConfig { fee_bps: 100, fee_address: a[0].clone(), ..Default::default() }.validate().is_ok());
    }

    #[test]
    fn proportional_payout_weights_and_split() {
        let (_chain, mut srv, a) = setup();
        for (addr, d, n) in [(&a[0], 30u64, 2), (&a[1], 10, 4)] {
            for _ in 0..n {
                srv.window.push_back(ShareRec { address: addr.clone(), difficulty: d, client: addr.clone() });
            }
        }
        // a0 = 60, a1 = 40, requester a2 own pending share = 0 weight-ish (1)
        let w = PoolServer::to_u64_weights(&srv.payout_weights(&a[0], 0));
        let s = PoolServer::split(&w, 1_000_001);
        let get = |x: &str| s.iter().find(|p| p.0 == x).map(|p| p.1).unwrap_or(0);
        assert_eq!(s.iter().map(|p| p.1).sum::<u64>(), 1_000_001, "no rounding loss");
        assert!((get(&a[0]) as i64 - 603_961).abs() < 20, "a0 61/101: {}", get(&a[0]));
        assert!((get(&a[1]) as i64 - 396_040).abs() < 20, "a1 40/101: {}", get(&a[1]));
        // fee: 2% of the gross goes to the fee address
        srv.cfg.fee_bps = 200;
        srv.cfg.fee_address = a[2].clone();
        let w = PoolServer::to_u64_weights(&srv.payout_weights(&a[0], 0));
        let s = PoolServer::split(&w, 1_000_000);
        let fee = s.iter().find(|p| p.0 == a[2]).unwrap().1;
        assert!((fee as i64 - 20_000).abs() < 5, "fee {fee}");
        // never more than 16 coinbase outputs
        srv.cfg.fee_bps = 0;
        for _ in 0..40 {
            srv.window.push_back(ShareRec { address: Wallet::generate().address().unwrap(), difficulty: 1, client: "x".into() });
        }
        assert!(srv.payout_weights(&a[0], 1).len() <= MAX_COINBASE_OUTPUTS);
    }

    /// Two workers share; the block found by one pays both, proportionally, in the real coinbase,
    /// and the chain accepts it with full PoW verification.
    #[test]
    fn block_found_pays_window_proportionally_on_chain() {
        let (mut chain, mut srv, a) = setup();
        let mut now = 2_000_000;
        // worker A: 3 shares, worker B: 1 share (all share diff 4)
        for (addr, w, k) in [(&a[0], "pc", 3), (&a[1], "phone", 1)] {
            for i in 0..k {
                let (jid, _) = srv.new_job(&chain, &[], addr, Some(w), None, now).unwrap();
                let hd = srv.jobs[&jid].block.header.clone();
                let n = solve(&chain, &hd, 4, Some(hd.difficulty), (i as u64) << 32);
                let p = srv.prepare(&chain, &sub(&jid, addr, w, n)).unwrap();
                let pow = chain.pow_of(&p.header).unwrap();
                srv.finish(p, &pow, now).unwrap();
                now += 1000;
            }
        }
        let st = srv.status(&chain, None, now);
        assert_eq!(st["workers"].as_array().unwrap().len(), 2);
        assert_eq!(st["total_shares"], 4);
        // B finds a block
        let (jid, _) = srv.new_job(&chain, &[], &a[1], Some("phone"), None, now).unwrap();
        let hd = srv.jobs[&jid].block.header.clone();
        let n = solve(&chain, &hd, hd.difficulty, None, 7 << 40);
        let p = srv.prepare(&chain, &sub(&jid, &a[1], "phone", n)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        let acc = srv.finish(p, &pow, now).unwrap();
        let b = acc.block.clone().expect("block");
        assert!(matches!(chain.add_block(b.clone(), now + 10, true).unwrap(), Added::Tip));
        srv.record_block(&b, &a[1], "phone", acc.payouts.clone(), now);
        let Some(Tx::Coinbase { outputs, payouts, .. }) = b.txs.last() else { panic!() };
        let amounts: Vec<u64> = if outputs.is_empty() { payouts.iter().map(|p| p.amount).collect() } else { outputs.iter().map(|o| o.amount).collect() };
        assert_eq!(amounts.len(), 2, "both workers paid in one coinbase");
        // A: 12 weight, B: 4 + 4 (own) = 8 -> 60% / 40%
        let pa = acc.payouts.iter().find(|p| p.0 == a[0]).unwrap().1 as f64;
        let pb = acc.payouts.iter().find(|p| p.0 == a[1]).unwrap().1 as f64;
        assert!((pa / (pa + pb) - 0.6).abs() < 0.001, "{pa} {pb}");
        let st = srv.status(&chain, None, now);
        assert_eq!(st["blocks_on_chain"], 1);
        // jobs of the old tip are gone -> stale
        assert!(srv.prepare(&chain, &sub(&jid, &a[1], "phone", n + 1)).is_err());
    }

    /// Pool v1 share bank: the job's coinbase comes from the ledger quote, the block is accepted by the chain,
    /// the ledger settles exactly what the chain paid, and a restart keeps every balance.
    #[test]
    fn share_bank_job_block_and_restart() {
        let (mut chain, _, a) = setup();
        let mut srv = PoolServer::new(PoolServerConfig { share_diff: 4, window: 50, ledger: true, public_payout: true, ..Default::default() }, &chain.genesis.chain_id, "test");
        chain.public_payout = true;
        let dir = std::env::temp_dir().join(format!("veylon-bank-{}", to_hex(&random32()[..6])));
        std::fs::create_dir_all(&dir).unwrap();
        srv.attach_store(&dir);
        let mut now = 2_000_000;
        for (addr, w, k) in [(&a[0], "pc", 3), (&a[1], "phone", 1)] {
            for i in 0..k {
                let (jid, _) = srv.new_job(&chain, &[], addr, Some(w), None, now).unwrap();
                let hd = srv.jobs[&jid].block.header.clone();
                let n = solve(&chain, &hd, 4, Some(hd.difficulty), (i as u64) << 32);
                let p = srv.prepare(&chain, &sub(&jid, addr, w, n)).unwrap();
                let pow = chain.pow_of(&p.header).unwrap();
                srv.finish(p, &pow, now).unwrap();
                now += 1000;
            }
        }
        assert_eq!(srv.ledger.as_ref().unwrap().work_of(&a[0]), 12);
        let before = srv.ledger.as_ref().unwrap().digest();
        let (jid, v) = srv.new_job(&chain, &[], &a[1], Some("phone"), None, now).unwrap();
        assert_eq!(srv.ledger.as_ref().unwrap().digest(), before, "asking for a job does not change the ledger");
        let total = v["coinbase_total"].as_u64().unwrap();
        let hd = srv.jobs[&jid].block.header.clone();
        let n = solve(&chain, &hd, hd.difficulty, None, 7 << 40);
        let p = srv.prepare(&chain, &sub(&jid, &a[1], "phone", n)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        let acc = srv.finish(p, &pow, now).unwrap();
        let b = acc.block.clone().expect("block");
        assert!(matches!(chain.add_block(b.clone(), now + 10, true).unwrap(), Added::Tip));
        assert_eq!(acc.payouts.iter().map(|x| x.1).sum::<u64>(), total, "the coinbase pays the whole reward");
        srv.record_block(&b, &a[1], "phone", acc.payouts.clone(), now);
        let l = srv.ledger.as_ref().unwrap();
        assert_eq!(l.seq, 1);
        assert_eq!(l.paid_total, total as u128);
        assert_eq!(l.balances.values().map(|x| x.owed as i128).sum::<i128>(), 0, "accrued minus paid is zero");
        let view = srv.ledger_view(Some(&a[0]));
        assert_eq!(view["mode"], "share-bank");
        assert!(view["you"]["address"] == a[0].as_str());
        // restart: same rules, balances come back
        let digest = l.digest();
        let mut again = PoolServer::new(PoolServerConfig { share_diff: 4, window: 50, ledger: true, public_payout: true, ..Default::default() }, &chain.genesis.chain_id, "test");
        again.attach_store(&dir);
        assert_eq!(again.ledger.as_ref().unwrap().digest(), digest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mine one share (or a block) on `srv` and return what it passes to the other nodes.
    fn mine(chain: &PowChain, srv: &mut PoolServer, addr: &str, block: bool, start: u64, now: u64) -> Accepted {
        let (jid, _) = srv.new_job(chain, &[], addr, Some("w"), None, now).unwrap();
        let hd = srv.jobs[&jid].block.header.clone();
        let n = if block { solve(chain, &hd, hd.difficulty, None, start) } else { solve(chain, &hd, srv.jobs[&jid].share_diff, Some(hd.difficulty), start) };
        let p = srv.prepare(chain, &sub(&jid, addr, "w", n)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        srv.finish(p, &pow, now).unwrap()
    }

    #[test]
    fn every_node_keeps_the_same_public_pool_books() {
        let (_, _, a) = setup();
        let mut chain = PowChain::new(pow_genesis("veylon-devnet-sm", 1_990_000, pp())).unwrap();
        chain.public_payout = true;
        let id = chain.genesis.chain_id.clone();
        let cfg = || {
            let mut c = PoolServerConfig { share_diff: 4, ..Default::default() };
            c.bank_preset();
            c
        };
        let (mut one, mut two, mut quiet) = (PoolServer::new(cfg(), &id, "one"), PoolServer::new(cfg(), &id, "two"), PoolServer::book(&id, "quiet"));
        let net = sharebank::net_id(&id);
        let digest = |p: &mut PoolServer, chain: &PowChain| {
            p.refresh(chain);
            p.ledger.as_ref().unwrap().digest()
        };
        // a share found on one node, one on the other; every node checks and keeps both
        let x = mine(&chain, &mut one, &a[0], false, 0, 2_000_000).receipt.unwrap();
        let y = mine(&chain, &mut two, &a[1], false, 1 << 40, 2_000_001).receipt.unwrap();
        assert!(x.check(&chain, &net).is_ok() && y.check(&chain, &net).is_ok());
        assert!(two.take_receipt(x.clone()) && quiet.take_receipt(x.clone()));
        assert!(one.take_receipt(y.clone()) && quiet.take_receipt(y.clone()));
        assert!(!quiet.take_receipt(x.clone()), "the same share counts once");
        assert_eq!(digest(&mut one, &chain), digest(&mut two, &chain));
        assert_eq!(digest(&mut one, &chain), digest(&mut quiet, &chain));
        // nobody can move the work to another address or change what the share says
        let mut stolen = x.clone();
        stolen.miner = a[2].clone();
        assert!(stolen.check(&chain, &net).is_err());
        let mut bigger = x.clone();
        if let Tx::Coinbase { extra, .. } = &mut bigger.coinbase {
            let n = extra.len();
            extra[n - 24] ^= 0xff;
        }
        assert!(bigger.check(&chain, &net).is_err());
        assert!(x.check(&chain, &sharebank::net_id("veylon-other")).is_err());
        // a block found through node two is booked the same way everywhere
        let acc = mine(&chain, &mut two, &a[1], true, 7 << 40, 2_000_002);
        let (b, r) = (acc.block.unwrap(), acc.receipt.unwrap());
        assert!(matches!(chain.add_block(b, 2_000_012, true).unwrap(), Added::Tip));
        assert!(one.take_receipt(r.clone()));
        assert!(quiet.take_receipt(r));
        assert_eq!(digest(&mut one, &chain), digest(&mut two, &chain));
        assert_eq!(digest(&mut one, &chain), digest(&mut quiet, &chain));
        assert_eq!(one.ledger.as_ref().unwrap().seq, 1);
        // a new node copies the books of a node that kept them longer, then the recent shares
        let mut late = PoolServer::book(&id, "late");
        let q = quiet.bank.as_ref().unwrap();
        assert!(late.bank.as_mut().unwrap().adopt(q.base.clone(), q.base_height, q.since.unwrap()));
        let ids = q.ids(&chain.best, q.base_height);
        let missing = late.bank.as_ref().unwrap().lacks(&ids);
        assert_eq!(missing.len(), ids.len());
        for r in q.get(&missing) {
            late.take_receipt(r);
        }
        assert!(late.bank.as_ref().unwrap().lacks(&ids).is_empty());
        assert_eq!(digest(&mut late, &chain), digest(&mut one, &chain));
        // a node that was away no longer claims complete books, so it takes them from one that stayed
        let b = late.bank.as_mut().unwrap();
        let (since, seen, at) = (b.since.unwrap(), b.seen, b.seen_ms);
        b.touch(seen + 1, at + 1_000, 2_000);
        assert_eq!(b.since, Some(since), "a short pause changes nothing");
        b.touch(seen + 1 + sharebank::KEEP + 1, at + 2_000, 2_000);
        assert!(b.since.unwrap() > since);
        let q = quiet.bank.as_ref().unwrap();
        assert!(b.adopt(q.base.clone(), q.base_height, q.since.unwrap()), "the books of the node that stayed win");
    }

    #[test]
    fn members_only_pool_needs_approval_and_keeps_balances_after_removal() {
        let (chain, _, a) = setup();
        let mut srv = PoolServer::new(PoolServerConfig { share_diff: 4, window: 50, ledger: true, public_payout: true, members_only: true, ..Default::default() }, &chain.genesis.chain_id, "test");
        let now = 2_000_000;
        let e = srv.new_job(&chain, &[], &a[0], Some("pc"), None, now).unwrap_err();
        assert!(e.contains("approve"), "{e}");
        assert!(srv.pending.contains_key(&a[0]));
        assert_eq!(srv.approve(&[a[0].clone()]).unwrap(), 1);
        let (jid, _) = srv.new_job(&chain, &[], &a[0], Some("pc"), None, now).unwrap();
        let hd = srv.jobs[&jid].block.header.clone();
        let n = solve(&chain, &hd, 4, Some(hd.difficulty), 0);
        let p = srv.prepare(&chain, &sub(&jid, &a[0], "pc", n)).unwrap();
        let pow = chain.pow_of(&p.header).unwrap();
        srv.finish(p, &pow, now).unwrap();
        // removed: no new jobs, the share stays in the bank
        assert_eq!(srv.remove_members(&[a[0].clone()]), 1);
        assert!(srv.new_job(&chain, &[], &a[0], Some("pc"), None, now).is_err());
        assert_eq!(srv.ledger.as_ref().unwrap().work_of(&a[0]), 4, "his work is still counted and paid");
        assert!(srv.approve(&["not-an-address".into()]).is_err());
    }

    #[test]
    fn vardiff_follows_measured_hashrate() {
        let (chain, mut srv, a) = setup();
        srv.cfg.share_diff = 0;
        srv.cfg.min_share_diff = 1;
        let key = (a[0].clone(), "w".to_string());
        let net = 1_000_000;
        assert_eq!(srv.share_difficulty(&key, net, 0), net / 64);
        // hint of 5 H/s (a phone) -> 50 difficulty for a 10 s target
        let _ = srv.new_job(&chain, &[], &a[0], Some("w"), Some(5.0), 2_000_000).unwrap();
        assert_eq!(srv.share_difficulty(&key, net, 2_000_000), 50);
        // measured: 6 shares of 1000 over 60 s = 100 H/s -> 1000
        let w = srv.workers.get_mut(&key).unwrap();
        for i in 0..6 {
            w.recent.push_back((2_000_000 + i * 12_000, 1000));
        }
        let d = srv.share_difficulty(&key, net, 2_072_000);
        assert!((800..=1200).contains(&d), "{d}");
        // never above the network difficulty
        assert_eq!(srv.share_difficulty(&key, 500, 2_072_000), 500);
    }
    #[test]
    fn network_share_cap_rules() {
        // 3000 bps = 30%: 31 of 100 is over, 30 of 100 is fine
        assert!(over_network_share(31, 100, 3000, 500, false));
        assert!(!over_network_share(30, 100, 3000, 500, false));
        // young chain: too few blocks to judge (also the only-miner case at height 1)
        assert!(!over_network_share(1, 1, 3000, 1, false));
        assert!(!over_network_share(10, 10, 3000, 19, false));
        // short but sufficient history counts against the window length
        assert!(over_network_share(9, 20, 3000, 20, false));
        // a stalled chain never blocks the pool: nobody else is mining
        assert!(!over_network_share(100, 100, 3000, 500, true));
        // 0 = no cap
        assert!(!over_network_share(100, 100, 0, 500, false));
    }
    #[test]
    fn cap_level_water_filling() {
        // one big, one small: the big one is cut to what the small one holds (50/50)
        assert_eq!(cap_level(&[90, 10], 5000), Some(10));
        // nobody is above the cap
        assert_eq!(cap_level(&[50, 50, 50, 50], 2500), None);
        // too few connections for a 25% cap to be possible
        assert_eq!(cap_level(&[100], 2500), None);
        assert_eq!(cap_level(&[100, 100, 100], 2500), None);
        // one whale and five small: the whale ends at 25% of what is paid
        let c = cap_level(&[1000, 10, 10, 10, 10, 10], 2500).unwrap();
        assert_eq!(c, 16);
        assert_eq!(cap_level(&[1000, 10], 0), None);
    }

    /// Split-address attack on the payout cap: one connection with 50 addresses gets no more than the
    /// cap; the same work spread over 10 separate connections is limited only by the hashrate cap.
    #[test]
    fn split_addresses_on_one_connection_do_not_beat_the_cap() {
        let (_chain, mut srv, a) = setup();
        srv.cfg.max_client_bps = 2_500;
        let honest: Vec<String> = (0..5).map(|_| Wallet::generate().address().unwrap()).collect();
        for h in &honest {
            srv.window.push_back(ShareRec { address: h.clone(), difficulty: 200, client: h.clone() });
        }
        let sybil: Vec<String> = (0..10).map(|_| Wallet::generate().address().unwrap()).collect();
        for s in &sybil {
            srv.window.push_back(ShareRec { address: s.clone(), difficulty: 100, client: "whale".into() });
        }
        let frac = |srv: &PoolServer| {
            let w = srv.payout_weights_from(&a[0], 1, "other");
            let tot: u128 = w.iter().map(|x| x.1).sum();
            let mine: u128 = w.iter().filter(|x| sybil.contains(&x.0)).map(|x| x.1).sum();
            mine as f64 / tot as f64
        };
        let capped = frac(&srv);
        srv.cfg.max_client_bps = 0;
        let uncapped = frac(&srv);
        println!("SYBIL one connection, 10 addresses (a coinbase holds at most 16 payees): uncapped {:.1}% -> capped {:.1}%", uncapped * 100.0, capped * 100.0);
        assert!(uncapped > 0.45, "{uncapped}");
        assert!(capped < 0.26, "{capped}");
        // the same work on 50 different connections (50 IPs) is NOT stopped by the payout cap
        srv.cfg.max_client_bps = 2_500;
        srv.window.retain(|s| s.client != "whale");
        for s in &sybil {
            srv.window.push_back(ShareRec { address: s.clone(), difficulty: 100, client: s.clone() });
        }
        let many = frac(&srv);
        println!("SYBIL 10 connections: {:.1}% (limited only by the per-connection hashrate cap)", many * 100.0);
        assert!(many > 0.45);
    }

    #[test]
    fn open_pool_rate_limits_per_connection() {
        let (chain, mut srv, a) = setup();
        srv.cfg.share_diff = 0;
        srv.cfg.max_client_hps = 100;
        srv.cfg.target_share_secs = 10;
        let now = 2_000_000;
        // submit flood from one connection: 2*60/10+2 = 14 per minute are looked at, the rest refused unhashed
        let mut limited = 0;
        for i in 0..30 {
            match srv.prepare_from(&chain, "1.1.1.1", &sub("nope", &a[0], "w", i), now + i) {
                Err(e) if e.contains("rate limit") => limited += 1,
                _ => {}
            }
        }
        assert_eq!(limited, 16, "30 attempts, 14 looked at");
        // another connection is not affected
        assert!(!srv.prepare_from(&chain, "2.2.2.2", &sub("nope", &a[0], "w", 1), now).unwrap_err().contains("rate limit"));
        // a minute later the first one may try again
        assert!(!srv.prepare_from(&chain, "1.1.1.1", &sub("nope", &a[0], "w", 1), now + 61_000).unwrap_err().contains("rate limit"));
        // job request flood
        let mut refused = 0;
        for i in 0..40 {
            if srv.new_job_from(&chain, &[], "3.3.3.3", &a[1], Some("w"), None, now + i).is_err() {
                refused += 1;
            }
        }
        assert_eq!(refused, 10);
        // share difficulty is capped at hashrate x target, so a strong rig cannot raise its credit
        let key = (a[2].clone(), "rig".to_string());
        srv.workers.entry(key.clone()).or_default().hint = 1e9;
        assert_eq!(srv.share_difficulty(&key, 1_000_000_000, now), 1_000);
        assert_eq!(srv.rate_limited, 16 + 10);
    }

    #[test]
    fn private_pool_key_is_checked() {
        let mut c = PoolServerConfig::default();
        assert!(c.key_ok(None) && c.key_ok(Some("anything")), "no key set: anyone");
        c.access_key = "friends-only-key-0123456789".into();
        c.validate().unwrap();
        assert!(c.key_ok(Some("friends-only-key-0123456789")));
        assert!(!c.key_ok(None));
        assert!(!c.key_ok(Some("")));
        assert!(!c.key_ok(Some("friends-only-key-012345678")));
        assert!(!c.key_ok(Some("friends-only-key-0123456789x")));
        assert!(!c.key_ok(Some("Friends-only-key-0123456789")));
        for bad in ["short", "has space in it 0123456789", "weird/char/0123456789012"] {
            assert!(PoolServerConfig { access_key: bad.into(), ..Default::default() }.validate().is_err(), "{bad}");
        }
    }

    /// One address behind 12 different connections: the per-connection cap does not see it, the
    /// per-address cap does.
    #[test]
    fn one_address_over_many_connections_is_capped() {
        let (_chain, mut srv, a) = setup();
        srv.cfg.max_client_bps = 2_500;
        let honest: Vec<String> = (0..6).map(|_| Wallet::generate().address().unwrap()).collect();
        for h in &honest {
            srv.window.push_back(ShareRec { address: h.clone(), difficulty: 100, client: h.clone() });
        }
        for i in 0..12 {
            srv.window.push_back(ShareRec { address: a[1].clone(), difficulty: 100, client: format!("ip{i}") });
        }
        let frac = |srv: &PoolServer| {
            let w = srv.payout_weights_from(&a[0], 1, "other");
            let tot: u128 = w.iter().map(|x| x.1).sum();
            let mine: u128 = w.iter().filter(|x| x.0 == a[1]).map(|x| x.1).sum();
            mine as f64 / tot as f64
        };
        let before = frac(&srv);
        srv.cfg.max_addr_bps = 2_500;
        let after = frac(&srv);
        println!("ONE ADDRESS over 12 connections: connection cap only {:.1}% -> with address cap {:.1}%", before * 100.0, after * 100.0);
        assert!(before > 0.5, "{before}");
        assert!(after < 0.26, "{after}");
    }

    /// The public preset clears the old 25% and 100 H/s cuts. One address that did 1 200 of 1 801
    /// work keeps that weight. A home share is still owed after 30 blocks found by a rig.
    #[test]
    fn public_pool_pays_proven_work_without_a_cap() {
        let (chain, _, a) = setup();
        let mut cfg = PoolServerConfig { max_client_hps: 100, max_client_bps: 2_500, max_addr_bps: 2_500, max_network_bps: 3_000, ..Default::default() };
        cfg.open_preset();
        assert!(cfg.ledger && cfg.public_payout);
        assert_eq!((cfg.max_client_hps, cfg.max_client_bps, cfg.max_addr_bps, cfg.max_network_bps), (0, 0, 0, 0));
        let mut bank = PoolServerConfig { max_client_hps: 100, max_network_bps: 3_000, ..Default::default() };
        bank.bank_preset();
        assert_eq!((bank.max_client_hps, bank.max_network_bps), (0, 0), "--pool-bank has no caps either");
        let mut srv = PoolServer::new(cfg, &chain.genesis.chain_id, "test");
        assert!(srv.ledger.is_some());
        srv.cfg.max_client_bps = 2_500;
        srv.cfg.max_addr_bps = 2_500;
        srv.cfg.max_client_hps = 100;
        let honest: Vec<String> = (0..6).map(|_| Wallet::generate().address().unwrap()).collect();
        for h in &honest {
            srv.window.push_back(ShareRec { address: h.clone(), difficulty: 100, client: h.clone() });
        }
        for i in 0..12 {
            srv.window.push_back(ShareRec { address: a[1].clone(), difficulty: 100, client: format!("ip{i}") });
        }
        let w = srv.payout_weights_from(&a[0], 1, "other");
        let tot: u128 = w.iter().map(|x| x.1).sum();
        let mine: u128 = w.iter().filter(|x| x.0 == a[1]).map(|x| x.1).sum();
        let bps = mine * 10_000 / tot.max(1);
        println!("PUBLIC whale_weight={mine} total={tot} whale_bps={bps} work=1200/1801 old_cap_bps=2500");
        assert_eq!(mine, 1200, "proven work must not be cut");
        assert!(bps > 6_000, "{bps}");
        let key = (a[1].clone(), "rig".to_string());
        srv.workers.entry(key.clone()).or_default().hint = 1e9;
        let d = srv.share_difficulty(&key, 1_000_000_000, 2_000_000);
        println!("PUBLIC share_diff_for_1e9_Hs={d} network=1000000000 old_credit_cap=1000");
        assert!(d > 1_000, "{d}");
        let mut led = srv.ledger.take().unwrap();
        led.add_share("home", 100).unwrap();
        let mut home_paid = 0u64;
        for _ in 0..30 {
            led.add_share("rig", 100_000).unwrap();
            let paid = led.on_block(1_000_000_000, 100_000, "rig").unwrap();
            home_paid += paid.iter().filter(|p| p.0 == "home").map(|p| p.1).sum::<u64>();
        }
        let left = led.balance("home");
        println!("HOME balance={left} paid_out={home_paid} work_left={}", led.work_of("home"));
        assert!(left > 0 || home_paid > 0, "the home share was dropped unpaid");
    }

    /// The job carries what a miner needs to check the block: header, transaction hashes, coinbase.
    #[test]
    fn job_lets_the_miner_check_the_coinbase() {
        let (chain, mut srv, a) = setup();
        srv.cfg.public_payout = true;
        let (_jid, v) = srv.new_job(&chain, &[], &a[0], Some("rig"), None, 2_000_000).unwrap();
        let hd: PowHeader = serde_json::from_value(v["header"].clone()).unwrap();
        assert_eq!(to_hex(&hd.pre_hash()), v["header_pre_hex"].as_str().unwrap());
        let hashes: Vec<H256> = v["tx_hashes"].as_array().unwrap().iter().map(|x| veylon_crypto::hash::from_hex32(x.as_str().unwrap()).unwrap()).collect();
        let cb: Tx = serde_json::from_value(v["coinbase"].clone()).unwrap();
        assert!(verify_tx_inclusion(&hd.tx_root, &hashes, hashes.len() - 1, &cb.hash()));
        assert!(matches!(cb, Tx::Coinbase { .. }));
    }
}
