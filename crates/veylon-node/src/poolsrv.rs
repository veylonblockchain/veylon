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
//! The pool server state (share window, worker stats) is kept in memory: a restart starts a new
//! window. The decentralized share-chain mode (`qvpool:` invites, veylon_chain::pool) is independent and
//! can run on the same node.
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
        PoolServerConfig { name: default_name(), share_diff: 0, window: default_window(), fee_bps: 0, fee_address: String::new(), target_share_secs: default_target(), min_share_diff: default_min_diff() }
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
        Ok(())
    }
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
    if w.len() > 32 || !w.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
        return Err("worker name: 1-32 chars, letters, digits, '-', '_' or '.'".into());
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
}

#[derive(Deserialize)]
pub struct Submit {
    pub job_id: String,
    pub address: String,
    #[serde(default)]
    pub worker: Option<String>,
    pub nonce: u64,
}

impl PoolServer {
    pub fn new(cfg: PoolServerConfig, chain_id: &str, node_id: &str) -> PoolServer {
        let tag = to_hex(&hash("veylon.poolserver.id.v1", &[cfg.name.as_bytes(), chain_id.as_bytes(), node_id.as_bytes()])[..4]);
        let pool_id = format!("{}-{}", cfg.name, tag);
        PoolServer { cfg, pool_id, jobs: HashMap::new(), window: VecDeque::new(), workers: BTreeMap::new(), found: vec![], total_shares: 0, rejected_shares: 0, started_ms: veylon_now() }
    }

    /// PPLNS weights for a job requested by `miner` (own pending share counted with `own_diff`):
    /// (address, weight) sorted by weight desc then address; at most 16 entries (the remainder is
    /// folded into the requesting miner so the coinbase stays consensus-valid).
    pub fn payout_weights(&self, miner: &str, own_diff: u64) -> Vec<(String, u128)> {
        let mut w: BTreeMap<String, u128> = BTreeMap::new();
        *w.entry(miner.to_string()).or_default() += own_diff.max(1) as u128;
        for s in &self.window {
            *w.entry(s.address.clone()).or_default() += s.difficulty as u128;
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
        if self.cfg.share_diff > 0 {
            return self.cfg.share_diff.clamp(1, net);
        }
        let min = self.cfg.min_share_diff.max(1).min(net);
        let target = self.cfg.target_share_secs.max(1) as f64;
        let rate = self.workers.get(key).and_then(|w| w.hashrate(now).or(if w.hint > 0.0 { Some(w.hint) } else { None }));
        let d = match rate {
            Some(r) => (r * target) as u64,
            None => net / 64,
        };
        d.clamp(min, net)
    }

    fn purge(&mut self, tip: &H256, now: u64) {
        self.jobs.retain(|_, j| j.block.header.parent == *tip && j.created_ms + JOB_TTL_MS > now);
    }

    /// New job for (address, worker) on the current tip.
    pub fn new_job(&mut self, chain: &PowChain, mempool: &[Tx], address: &str, worker: Option<&str>, hashrate_hint: Option<f64>, now: u64) -> Result<(String, Value), String> {
        Address::decode(address).map_err(|e| format!("invalid payout address: {e}"))?;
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
        let weights = Self::to_u64_weights(&self.payout_weights(address, sd));
        let addrs: Vec<(Address, u64)> = weights.iter().map(|(a, w)| Address::decode(a).map(|ad| (ad, *w))).collect::<Result<_, _>>()?;
        let block = chain.template(&addrs, Algo::Cpu, mempool, now, 0)?;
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
        let mut v = json!({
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
        self.jobs.insert(job_id.clone(), Job { block, share_diff: sd, address: address.into(), worker, created_ms: now, payouts, nonces: HashSet::new() });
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
        let worker = clean_worker(s.worker.as_deref())?;
        Address::decode(&s.address).map_err(|e| format!("invalid payout address: {e}"))?;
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
        let (address, worker) = (j.address.clone(), j.worker.clone());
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
        self.window.push_back(ShareRec { address: address.clone(), difficulty: sd });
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
        Ok(Accepted { share_diff: sd, network_diff: net, block, payouts })
    }

    pub fn record_block(&mut self, b: &PowBlock, address: &str, worker: &str, payouts: Vec<(String, u64)>, now: u64) {
        if let Some(w) = self.workers.get_mut(&(address.to_string(), worker.to_string())) {
            w.blocks += 1;
        }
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
        let on_chain = |f: &FoundBlock| chain.block_at(f.height).map(|b| to_hex(&b.hash()) == f.hash).unwrap_or(false);
        let mut paid: BTreeMap<String, u64> = BTreeMap::new();
        for f in self.found.iter().filter(|f| on_chain(f)) {
            for (a, x) in &f.payouts {
                *paid.entry(a.clone()).or_default() += x;
            }
        }
        let workers: Vec<Value> = self
            .workers
            .iter()
            .filter(|(_, w)| w.shares > 0 || w.rejected > 0)
            .map(|((a, n), w)| {
                let pct = if total_w > 0 { *wsum.get(a.as_str()).unwrap_or(&0) as f64 * 100.0 / total_w as f64 } else { 0.0 };
                json!({"address": a, "worker_name": n, "shares": w.shares, "rejected": w.rejected, "blocks": w.blocks, "share_pct": (pct * 100.0).round() / 100.0,
                    "estimated_hashrate": w.hashrate(now).map(|h| (h * 10.0).round() / 10.0).unwrap_or(0.0), "share_difficulty": self.share_difficulty(&(a.clone(), n.clone()), net, now),
                    "last_seen_ms": w.last_ms, "last_seen_s_ago": if w.last_ms > 0 { now.saturating_sub(w.last_ms) / 1000 } else { 0 }, "active": w.last_ms + RATE_SPAN_MS >= now})
            })
            .collect();
        let active = workers.iter().filter(|w| w["active"].as_bool() == Some(true)).count();
        let blocks: Vec<Value> = self.found.iter().rev().take(50).map(|f| json!({"height": f.height, "hash": f.hash, "address": f.address, "worker": f.worker, "ts_ms": f.ts_ms, "on_chain": on_chain(f),
            "payouts": f.payouts.iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>()})).collect();
        json!({
            "enabled": true, "mode": "worker-server", "pool_id": self.pool_id, "name": self.cfg.name, "invite": invite,
            "share_difficulty": if self.cfg.share_diff > 0 { self.cfg.share_diff.clamp(1, net) } else { (net / 64).max(self.cfg.min_share_diff.min(net)).max(1) },
            "share_difficulty_mode": if self.cfg.share_diff > 0 { "fixed" } else { "vardiff" }, "target_share_secs": self.cfg.target_share_secs, "min_share_diff": self.cfg.min_share_diff,
            "network_difficulty": net, "height": chain.height(), "window": self.cfg.window, "window_shares": self.window.len(), "fee_bps": self.cfg.fee_bps,
            "fee_address": if self.cfg.fee_bps > 0 { Value::from(self.cfg.fee_address.clone()) } else { Value::Null },
            "active_workers": active, "blocks_found": self.found.len(), "blocks_on_chain": self.found.iter().filter(|f| on_chain(f)).count(), "total_shares": self.total_shares, "rejected_shares": self.rejected_shares,
            "open_jobs": self.jobs.len(), "workers": workers, "blocks": blocks, "paid": paid.into_iter().map(|(a, x)| json!({"address": a, "amount": x})).collect::<Vec<_>>(),
            "started_ms": self.started_ms, "payout_scheme": "PPLNS over the last window shares weighted by share difficulty, paid directly in the block coinbase (non-custodial)",
        })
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
        Submit { job_id: job.into(), address: a.into(), worker: Some(w.into()), nonce: n }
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
                srv.window.push_back(ShareRec { address: addr.clone(), difficulty: d });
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
            srv.window.push_back(ShareRec { address: Wallet::generate().address().unwrap(), difficulty: 1 });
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
}
