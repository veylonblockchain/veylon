//! testnet-v2 proof-of-work chain: block tree, heaviest-chain fork choice, reorgs, per-algorithm
//! difficulty validation, timestamp rules, early-phase signed checkpoints, block templates.
//! Original Veylon code; cryptography comes from veylon-crypto (NIST ML-DSA-65 / ML-KEM-768,
//! BLAKE3) and Argon2 (RFC 9106) via audited/reference crates.
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_pow::{Algo, PowParams, Sample};
use veylon_state::State;
use veylon_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use veylon_pow::ram::{Cache, Dataset, RamInput, Source};

mod cold;
pub use cold::{BlockRef, BodyReader, HOT_BLOCKS};

/// A computer with less than 3 GB of memory. Unknown (no `/proc/meminfo`) counts as not small.
pub fn small_host() -> bool {
    static SMALL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SMALL.get_or_init(|| std::fs::read_to_string("/proc/meminfo").ok().and_then(|t| mem_total_kb(&t)).is_some_and(|kb| kb < 3 * 1024 * 1024))
}

fn mem_total_kb(meminfo: &str) -> Option<u64> {
    meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.split_whitespace().next()?.parse().ok()
}

/// Light caches (per epoch seed) and state views (per state-epoch block) for QV-RAM.
#[derive(Default)]
struct RamCaches {
    caches: VecDeque<Arc<Cache>>,
    views: VecDeque<(H256, Arc<Vec<H256>>)>,
}

/// A per-thread hasher for the chain's PoW (Argon2 legacy or QV-RAM fast/light).
pub enum MinerHasher {
    Argon(veylon_pow::Hasher),
    Ram(veylon_pow::ram::RamParams, RamInput),
}

impl MinerHasher {
    pub fn hash(&mut self, pre: &H256, nonce: u64) -> H256 {
        match self {
            MinerHasher::Argon(h) => h.hash(pre, nonce),
            MinerHasher::Ram(p, i) => veylon_pow::ram::hash(p, i, pre, nonce),
        }
    }
}

/// Most transaction bytes a block template may carry. The peer message limit is 4 MiB and the block is
/// sent inside a small envelope with the coinbase; 3.75 MiB keeps a safe margin.
pub const MAX_TEMPLATE_TX_BYTES: usize = 3 * 1024 * 1024 + 768 * 1024;

/// Does a transaction of `size` bytes still fit after `used` bytes?
pub fn fits_peer_message(used: usize, size: usize) -> bool {
    used.checked_add(size).is_some_and(|t| t <= MAX_TEMPLATE_TX_BYTES)
}

/// QV-RAM work inputs for a block: epoch seed + state view (note commitments).
pub struct RamJob {
    pub seed: H256,
    pub state: Arc<Vec<H256>>,
}

/// QIP-0036 activation height on mainnet: owner's order 2026-12-23 (release 3.0.19), height 58 000.
pub const GUARD_MAINNET_HEIGHT: u64 = 58_000;

/// QIP-0038 (hashrate-shock protection): from this height a block stamped `ts` must carry the
/// LWMA difficulty halved for every `STALL_HALF_LIFE_MS` of gap (since its parent) beyond
/// `STALL_GRACE_MS`, and the per-block downward step is at least `STALL_MIN_DOWN_PCT` %.
/// Mainnet: owner approved 62,000 on 2026-12-22 (card), then moved it to 55,300 on 2026-12-23 (written
/// order, because the chain stalled at 55,298 and could not reach 62,000 at the remaining hashrate).
/// Every node must run 3.0.21 or newer before this height, or it forks off there.
pub const STALL_DECAY_MAINNET_HEIGHT: u64 = 55_300;
/// Public testnet keeps the earlier height (its tip may already be past 55,300).
pub const STALL_DECAY_TESTNET_HEIGHT: u64 = 62_000;
pub const STALL_GRACE_MS: u64 = 30_000;
pub const STALL_HALF_LIFE_MS: u64 = 20_000;
pub const STALL_MIN_DOWN_PCT: u64 = 50;

#[derive(Clone, Debug)]
pub struct Entry {
    /// Empty `txs` when the body is on disk only: read blocks with `block_at` / `block_by_hash`.
    pub(crate) block: PowBlock,
    pub hash: H256,
    pub height: u64,
    /// cumulative chain work up to and including this block
    pub work: u128,
    /// latest difficulty per algorithm along this branch (for multi-algo work)
    pub last_diff: [u64; 2],
}

/// Early-phase checkpoint, signed with the genesis checkpoint key (ML-DSA-65). Ignored at and
/// after `PowParams::checkpoint_sunset_height` (see docs/CONSENSUS_V2.md).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    pub height: u64,
    #[serde(with = "veylon_crypto::serde_hex::h256")]
    pub hash: H256,
    #[serde(with = "veylon_crypto::serde_hex::bytes")]
    pub sig: Vec<u8>,
}

pub fn checkpoint_msg(chain_id: &str, height: u64, h: &H256) -> H256 {
    hash("veylon.checkpoint.v1", &[chain_id.as_bytes(), &height.to_le_bytes(), h])
}

#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    Tip,
    Reorg { depth: u64 },
    Side,
    Duplicate,
    Orphan,
}

/// Work of one block: geometric mean of the latest per-algo difficulties on its branch
/// (DigiByte-style multi-algo work), so a majority in ONE algorithm alone is not enough to
/// out-work the honest chain cheaply.
fn block_work(last: [u64; 2], single_algo: bool) -> u128 {
    if single_algo {
        return (last[0] as u128).max(1);
    }
    ((last[0] as u128) * (last[1] as u128)).isqrt().max(1)
}

/// Limits of the store for blocks that wait for their parent.
pub const ORPHAN_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const ORPHAN_MAX_BLOCKS: usize = 256;
pub const ORPHAN_MAX_PER_PARENT: usize = 16;
pub const ORPHAN_TTL_MS: u64 = 10 * 60 * 1000;

struct Orphan {
    hash: H256,
    block: PowBlock,
    bytes: usize,
    at_ms: u64,
}

/// The tip state with the waiting transactions already applied, in order. It lets the queue judge
/// a new transaction by applying only that one, instead of replaying everything that waits.
pub struct PendingView {
    tip: H256,
    state: State,
}

impl PendingView {
    /// The tip this view was built on.
    pub fn tip(&self) -> H256 {
        self.tip
    }

    /// Applies `tx` after everything applied so far. A refused transaction leaves the view as it was.
    pub fn push(&mut self, tx: &Tx) -> Result<(), String> {
        // a transfer changes nothing until all of its checks have passed
        if matches!(tx, Tx::Transfer { .. }) {
            return self.state.apply_tx(tx, u32::MAX);
        }
        let mut next = self.state.clone();
        next.apply_tx(tx, u32::MAX)?;
        self.state = next;
        Ok(())
    }
}

pub struct PowChain {
    pub genesis: Genesis,
    pub genesis_hash: H256,
    pub pp: PowParams,
    entries: HashMap<H256, Entry>,
    /// best[h] = block hash at height h (best[0] = genesis hash)
    pub best: Vec<H256>,
    pub state: State,
    genesis_state: State,
    /// state AFTER each of the last `max_reorg_depth` best-chain blocks
    snaps: VecDeque<(H256, State)>,
    orphans: VecDeque<Orphan>,
    /// Blocks the last `add_block` connected out of the orphan buffer, parents before children.
    /// Whoever stores blocks has to store these too (`take_adopted`).
    adopted: Vec<PowBlock>,
    invalid: HashSet<H256>,
    pub checkpoints: Vec<Checkpoint>,
    pub reorgs: u64,
    pub max_reorg_seen: u64,
    /// QIP-0036 reorg guard: heavier branches that were kept as side branches because they did not
    /// carry enough extra work for their depth, and the deepest/latest of them.
    pub guard_held: u64,
    pub guard_held_deepest: u64,
    pub guard_held_at_height: u64,
    /// Tests and labs only: activation height of the guard instead of the chain table.
    pub guard_override: Option<u64>,
    /// Test/devnet override of the QIP-0038 activation height.
    pub stall_override: Option<u64>,
    /// Operator opt-out: do not add the software's own module signals to mined blocks.
    pub no_auto_signal: bool,
    /// The operator's own vote bits (`--signal`): on every block this node builds, its pool's blocks too.
    pub signal_bits: u32,
    /// Fast payments: this miner takes its reward as public account credits (one transparent
    /// balance, sendable in one transaction). Only effective once the chain rule is active.
    pub public_payout: bool,
    /// QIP-0029: treasury proposals this miner approves. Empty unless the node's owner says so.
    pub treasury_yes: Vec<u32>,
    ram: Mutex<RamCaches>,
    /// T6: cumulative note-commitment counts of header-only / pruned best-chain blocks
    pub(crate) cum_notes: HashMap<H256, u64>,
    /// T6: blocks whose body is not held (pruned or light)
    pub(crate) bodyless: HashSet<H256>,
    /// T6b light node: note commitments of the verified header chain (None = full node)
    pub(crate) light_notes: Option<Vec<H256>>,
    pub(crate) prune_cursor: u64,
    /// archive nodes: old bodies left in the block log (see `cold`)
    body_log: Option<cold::BodyLog>,
}

impl PowChain {
    pub fn new(genesis: Genesis) -> Result<PowChain, String> {
        // address format follows the chain: veyt1 on testnets/devnets, qv1 (mainnet checksum) on mainnet
        veylon_crypto::keys::set_addr_net(veylon_crypto::keys::addr_net_for_chain(&genesis.chain_id, true));
        let pp = genesis.pow.clone().ok_or("genesis has no [pow] section (this is the PoS testnet genesis)")?;
        if let Some(r) = &pp.ram {
            r.validate()?;
        }
        let mut state = State::from_genesis(&genesis)?;
        // T9: the EVM engine is installed on every PoW chain, but the state only runs it when
        // the genesis enables EVM (evm_enabled = false on mainnet).
        state.evm_exec = Some(evm::execute);
        let gh = genesis.hash();
        Ok(PowChain {
            pp,
            genesis_hash: gh,
            entries: HashMap::new(),
            best: vec![gh],
            genesis_state: state.clone(),
            state,
            snaps: VecDeque::new(),
            orphans: VecDeque::new(),
            adopted: vec![],
            invalid: HashSet::new(),
            checkpoints: vec![],
            reorgs: 0,
            max_reorg_seen: 0,
            guard_held: 0,
            guard_held_deepest: 0,
            guard_held_at_height: 0,
            guard_override: None,
            stall_override: None,
            no_auto_signal: false,
            signal_bits: 0,
            public_payout: false,
            treasury_yes: vec![],
            ram: Mutex::new(RamCaches::default()),
            cum_notes: HashMap::new(),
            bodyless: HashSet::new(),
            light_notes: None,
            prune_cursor: 1,
            body_log: None,
            genesis,
        })
    }

    pub fn height(&self) -> u64 {
        (self.best.len() - 1) as u64
    }
    pub fn tip(&self) -> H256 {
        *self.best.last().unwrap()
    }
    pub fn tip_work(&self) -> u128 {
        self.entries.get(&self.tip()).map(|e| e.work).unwrap_or(0)
    }
    pub fn get(&self, h: &H256) -> Option<&Entry> {
        self.entries.get(h)
    }
    /// Up to `limit` best-chain heights known by header only (no body held), lowest first. On a
    /// pruned node that is by design; on an archive node it is a hole in its block log.
    pub fn missing_bodies(&self, limit: usize) -> Vec<u64> {
        if self.bodyless.is_empty() {
            return vec![];
        }
        (1..=self.height()).filter(|&h| self.bodyless.contains(&self.best[h as usize])).take(limit).collect()
    }
    /// Stored blocks that are not on the best chain (a heavier chain replaced them): the total
    /// count and the newest `limit` of them. Their rewards do not exist on the best chain.
    pub fn side_blocks(&self, limit: usize) -> (usize, Vec<&Entry>) {
        let mut v: Vec<&Entry> = self.entries.values().filter(|e| self.best.get(e.height as usize) != Some(&e.hash)).collect();
        v.sort_by_key(|e| (std::cmp::Reverse(e.height), e.hash));
        let n = v.len();
        v.truncate(limit);
        (n, v)
    }
    pub fn known(&self, h: &H256) -> bool {
        *h == self.genesis_hash || self.entries.contains_key(h)
    }
    /// This node checked the block (or an ancestor) and refused it under the consensus rules.
    pub fn is_invalid(&self, h: &H256) -> bool {
        self.invalid.contains(h)
    }

    /// Add a verified checkpoint (signature must match the genesis checkpoint key).
    pub fn add_checkpoint(&mut self, c: Checkpoint) -> Result<(), String> {
        let pk = hex::decode(&self.pp.checkpoint_pk_hex).map_err(|_| "no checkpoint key in genesis")?;
        if pk.is_empty() || !veylon_crypto::mldsa::verify(&pk, &checkpoint_msg(&self.genesis.chain_id, c.height, &c.hash), &c.sig) {
            return Err("bad checkpoint signature".into());
        }
        if c.height >= self.pp.checkpoint_sunset_height {
            return Err("checkpoint after sunset height is ignored".into());
        }
        if let Some(h) = self.best.get(c.height as usize) {
            if *h != c.hash {
                return Err(format!("our best chain conflicts with checkpoint at {} — refusing (operator must resync)", c.height));
            }
        }
        self.checkpoints.retain(|x| x.height != c.height);
        self.checkpoints.push(c);
        self.checkpoints.sort_by_key(|c| c.height);
        Ok(())
    }

    fn parent_info(&self, parent: &H256) -> Option<(u64, u128, [u64; 2], u64)> {
        if *parent == self.genesis_hash {
            return Some((0, 0, self.pp.initial_difficulty, self.genesis.genesis_time_ms));
        }
        self.entries.get(parent).map(|e| (e.height, e.work, e.last_diff, e.block.header.timestamp_ms))
    }

    /// Walk ancestors from `from` (inclusive), newest first.
    fn ancestors(&self, from: &H256, max: usize) -> Vec<&PowHeader> {
        let mut out = vec![];
        let mut cur = *from;
        while out.len() < max {
            match self.entries.get(&cur) {
                Some(e) => {
                    out.push(&e.block.header);
                    cur = e.block.header.parent;
                }
                None => break,
            }
        }
        out
    }

    /// Hash of the block at height `target` on the branch ending in `parent` (at `parent_h`).
    fn ancestor_at(&self, parent: &H256, parent_h: u64, target: u64) -> Option<H256> {
        if target == 0 {
            return Some(self.genesis_hash);
        }
        if target > parent_h {
            return None;
        }
        if self.best.get(parent_h as usize) == Some(parent) {
            return self.best.get(target as usize).copied();
        }
        let mut cur = *parent;
        loop {
            let e = self.entries.get(&cur)?;
            if e.height == target {
                return Some(cur);
            }
            // once the walk reaches the best chain, jump
            if self.best.get(e.height as usize) == Some(&cur) {
                return self.best.get(target as usize).copied();
            }
            cur = e.block.header.parent;
        }
    }

    /// Note commitments of all blocks up to and including `at` (a state-epoch block), cached.
    fn state_view(&self, at: H256) -> Arc<Vec<H256>> {
        if at == self.genesis_hash {
            return Arc::new(vec![]);
        }
        {
            let rc = self.ram.lock().unwrap();
            if let Some((_, v)) = rc.views.iter().find(|(h, _)| *h == at) {
                return v.clone();
            }
        }
        // walk back to the newest cached view (or genesis), then extend forwards
        let mut path = vec![];
        let mut cur = at;
        let base: Arc<Vec<H256>> = loop {
            if cur == self.genesis_hash {
                break Arc::new(vec![]);
            }
            if let Some((_, v)) = self.ram.lock().unwrap().views.iter().find(|(h, _)| *h == cur) {
                break v.clone();
            }
            if self.bodyless.contains(&cur) || self.is_cold(&cur) {
                if let Some(&c) = self.cum_notes.get(&cur) {
                    break Arc::new(self.notes_prefix(c));
                }
            }
            match self.entries.get(&cur) {
                Some(e) => {
                    path.push(cur);
                    cur = e.block.header.parent;
                }
                None => break Arc::new(vec![]),
            }
        };
        let mut v: Vec<H256> = (*base).clone();
        for h in path.iter().rev() {
            for tx in &self.entries[h].block.txs {
                v.extend(tx.output_notes().iter().map(|o| o.cm));
            }
        }
        let v = Arc::new(v);
        let mut rc = self.ram.lock().unwrap();
        rc.views.push_back((at, v.clone()));
        while rc.views.len() > 6 {
            rc.views.pop_front();
        }
        v
    }

    /// QV-RAM inputs (epoch seed + state view) for a block at `height` on top of `parent`.
    pub fn ram_job(&self, parent: &H256, height: u64) -> Result<Option<RamJob>, String> {
        let Some(r) = &self.pp.ram else { return Ok(None) };
        let ph = height.checked_sub(1).ok_or("height 0")?;
        let seed = self.ancestor_at(parent, ph, r.seed_height(height)).ok_or("seed block not found")?;
        let sb = self.ancestor_at(parent, ph, r.state_height(height)).ok_or("state block not found")?;
        Ok(Some(RamJob { seed, state: self.state_view(sb) }))
    }

    /// Light-mode cache for an epoch seed (2 kept: current + previous epoch).
    pub fn light_cache(&self, seed: &H256) -> Arc<Cache> {
        let r = self.pp.ram.as_ref().expect("ram chain");
        if let Some(c) = self.ram.lock().unwrap().caches.iter().find(|c| c.seed == *seed) {
            return c.clone();
        }
        let c = Arc::new(Cache::new(seed, r));
        let mut rc = self.ram.lock().unwrap();
        rc.caches.push_back(c.clone());
        // one cache on low-memory hosts: an epoch-boundary reorg then rebuilds it (~seconds)
        let keep = std::env::var("QV_RAM_CACHES").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| if small_host() { 1 } else { 2usize }).max(1);
        while rc.caches.len() > keep {
            rc.caches.pop_front();
        }
        c
    }

    /// The PoW hash of a header (light mode for QV-RAM; parent must be known).
    pub fn pow_of(&self, hd: &PowHeader) -> Result<H256, String> {
        let algo = Algo::from_u8(hd.algo).ok_or("unknown PoW algorithm")?;
        match self.ram_job(&hd.parent, hd.height)? {
            None => Ok(veylon_pow::pow_hash(&self.pp, algo, &hd.pre_hash(), hd.nonce)),
            Some(j) => {
                let inp = RamInput { src: Arc::new(Source::Light(self.light_cache(&j.seed))), state: j.state };
                Ok(veylon_pow::ram::hash(self.pp.ram.as_ref().unwrap(), &inp, &hd.pre_hash(), hd.nonce))
            }
        }
    }

    /// A hasher for mining blocks with this header's parent/height. For QV-RAM pass a full
    /// dataset for the job's seed (fast mode); without one it hashes in light mode (slow).
    pub fn miner_hasher(&self, hd: &PowHeader, dataset: Option<Arc<Dataset>>) -> Result<MinerHasher, String> {
        let algo = Algo::from_u8(hd.algo).ok_or("unknown PoW algorithm")?;
        match self.ram_job(&hd.parent, hd.height)? {
            None => Ok(MinerHasher::Argon(veylon_pow::Hasher::new(&self.pp, algo))),
            Some(j) => {
                let src = match dataset.filter(|d| d.seed == j.seed) {
                    Some(d) => Source::Full(d),
                    None => Source::Light(self.light_cache(&j.seed)),
                };
                Ok(MinerHasher::Ram(self.pp.ram.clone().unwrap(), RamInput { src: Arc::new(src), state: j.state }))
            }
        }
    }

    /// Required difficulty for a block of `algo` on top of `parent`.
    pub fn next_difficulty(&self, parent: &H256, algo: Algo) -> u64 {
        let w = self.pp.lwma_window as usize + 1;
        let anc = self.ancestors(parent, w * 8);
        let mut samples: Vec<Sample> = anc.iter().filter(|h| h.algo == algo as u8).take(w).map(|h| Sample { ts_ms: h.timestamp_ms, difficulty: h.difficulty }).collect();
        if samples.len() < w && anc.len() < w * 8 {
            // reached genesis: the genesis time is the reference for the first solve time
            samples.push(Sample { ts_ms: self.genesis.genesis_time_ms, difficulty: self.pp.initial_difficulty[algo as usize] });
        }
        samples.reverse();
        veylon_pow::next_difficulty(&self.pp, algo, &samples)
    }

    /// Height from which the QIP-0038 stall decay applies on this chain.
    pub fn stall_from(&self) -> u64 {
        if let Some(h) = self.stall_override {
            return h;
        }
        match self.genesis.chain_id.as_str() {
            "veylon-mainnet" => STALL_DECAY_MAINNET_HEIGHT,
            "veylon-testnet-v3" => STALL_DECAY_TESTNET_HEIGHT,
            _ => 0,
        }
    }

    /// Difficulty required of a block stamped `ts_new_ms` on top of `parent` (QIP-0038 aware).
    pub fn required_difficulty(&self, parent: &H256, algo: Algo, ts_new_ms: u64) -> u64 {
        let h_new = self.parent_info(parent).map(|p| p.0 + 1).unwrap_or(0);
        if h_new < self.stall_from() {
            return self.next_difficulty(parent, algo);
        }
        let w = self.pp.lwma_window as usize + 1;
        let anc = self.ancestors(parent, w * 8);
        let mut samples: Vec<Sample> = anc.iter().filter(|h| h.algo == algo as u8).take(w).map(|h| Sample { ts_ms: h.timestamp_ms, difficulty: h.difficulty }).collect();
        if samples.len() < w && anc.len() < w * 8 {
            samples.push(Sample { ts_ms: self.genesis.genesis_time_ms, difficulty: self.pp.initial_difficulty[algo as usize] });
        }
        samples.reverse();
        let mut p = self.pp.clone();
        p.max_down_pct = p.max_down_pct.max(STALL_MIN_DOWN_PCT);
        let d = veylon_pow::StallDecay { grace_ms: STALL_GRACE_MS, half_life_ms: STALL_HALF_LIFE_MS };
        // the stall is measured from the PARENT block (any algorithm): nobody found a block at all
        let parent_ts = anc.first().map(|h| h.timestamp_ms).unwrap_or(self.genesis.genesis_time_ms);
        let base = veylon_pow::next_difficulty(&p, algo, &samples);
        veylon_pow::apply_stall_decay(base, ts_new_ms as i64 - parent_ts as i64, d)
    }

    pub fn median_time_past(&self, parent: &H256) -> u64 {
        let mut ts: Vec<u64> = self.ancestors(parent, 11).iter().map(|h| h.timestamp_ms).collect();
        if ts.len() < 11 {
            ts.push(self.genesis.genesis_time_ms);
        }
        ts.reverse();
        veylon_pow::median_time_past(&ts)
    }

    fn check_header(&self, b: &PowBlock, now_ms: u64, verify_pow: bool) -> Result<(u64, u128, [u64; 2]), String> {
        let hd = &b.header;
        let (ph, pwork, plast, _) = self.parent_info(&hd.parent).ok_or("unknown parent")?;
        if hd.chain_id != self.genesis.chain_id {
            return Err("wrong chain id".into());
        }
        if hd.height != ph + 1 {
            return Err("bad height".into());
        }
        if hd.protocol_version() > SUPPORTED_PROTOCOL_VERSION {
            return Err(format!("UPGRADE REQUIRED: block uses protocol v{} (this binary supports up to v{})", hd.protocol_version(), SUPPORTED_PROTOCOL_VERSION));
        }
        let algo = Algo::from_u8(hd.algo).filter(|a| self.pp.algos().contains(a)).ok_or("unknown PoW algorithm")?;
        if hd.timestamp_ms <= self.median_time_past(&hd.parent) {
            return Err("timestamp not after median time past".into());
        }
        if hd.timestamp_ms > now_ms + self.pp.max_future_ms {
            return Err("timestamp too far in the future".into());
        }
        // fair launch: nothing before the public start time (and nothing at all while TBA)
        self.pp.launch_gate(hd.timestamp_ms)?;
        let need = self.required_difficulty(&hd.parent, algo, hd.timestamp_ms);
        if hd.difficulty != need {
            return Err(format!("wrong difficulty {} (expected {need})", hd.difficulty));
        }
        if hd.height < self.pp.checkpoint_sunset_height {
            if let Some(c) = self.checkpoints.iter().find(|c| c.height == hd.height) {
                if c.hash != hd.hash() {
                    return Err(format!("block conflicts with checkpoint at height {}", c.height));
                }
            }
        }
        if verify_pow && !veylon_pow::meets(&self.pow_of(hd)?, hd.difficulty) {
            return Err("insufficient proof of work".into());
        }
        let mut last = plast;
        last[algo as usize] = hd.difficulty;
        Ok((hd.height, pwork + block_work(last, self.pp.ram.is_some()), last))
    }

    /// Add a block (from a peer, the miner, or local storage with `verify_pow = false`).
    /// Adding it can also connect blocks that were waiting for it: see `take_adopted`.
    pub fn add_block(&mut self, b: PowBlock, now_ms: u64, verify_pow: bool) -> Result<Added, String> {
        self.adopted.clear();
        self.connect(b, now_ms, verify_pow)
    }

    /// The blocks the last `add_block` took out of the orphan buffer and connected, parents before
    /// children, on the best chain or beside it. A side block can join the best chain later, so a
    /// caller that keeps a block log must store every one of them, not only the best-chain ones.
    pub fn take_adopted(&mut self) -> Vec<PowBlock> {
        std::mem::take(&mut self.adopted)
    }

    fn connect(&mut self, b: PowBlock, now_ms: u64, verify_pow: bool) -> Result<Added, String> {
        let h = b.hash();
        if self.known(&h) {
            return Ok(Added::Duplicate);
        }
        if self.invalid.contains(&h) || self.invalid.contains(&b.header.parent) {
            self.invalid.insert(h);
            return Err("block (or its parent) is invalid".into());
        }
        // The hash covers only the header. A body that does not belong to it is refused here, so
        // it can never get the header (and with it the real block) marked invalid.
        if veylon_types::tx_root(&b.txs) != b.header.tx_root {
            return Err("tx_root mismatch".into());
        }
        if !self.known(&b.header.parent) {
            self.keep_orphan(h, b, now_ms);
            return Ok(Added::Orphan);
        }
        let (height, work, last_diff) = self.check_header(&b, now_ms, verify_pow)?;
        let parent = b.header.parent;
        self.entries.insert(h, Entry { block: b, hash: h, height, work, last_diff });
        let res = if work > self.tip_work() {
            if parent == self.tip() {
                let mut s = self.state.clone();
                match s.apply_pow_block(&self.entries[&h].block) {
                    Ok(()) => {
                        self.state = s;
                        self.best.push(h);
                        self.push_snap(h);
                        Ok(Added::Tip)
                    }
                    Err(e) => {
                        self.mark_invalid(h);
                        Err(e)
                    }
                }
            } else if self.guard_holds(h) {
                Ok(Added::Side)
            } else {
                self.reorg_to(h)
            }
        } else {
            Ok(Added::Side)
        };
        // connect orphans waiting for this block
        if res.is_ok() {
            for c in self.take_orphans(&h) {
                let at = self.adopted.len();
                self.adopted.push(c.clone());
                if !matches!(self.connect(c, now_ms, verify_pow), Ok(Added::Tip | Added::Side | Added::Reorg { .. })) {
                    // refused (or already known): it connected nothing, so nothing came after it
                    self.adopted.truncate(at);
                }
            }
        }
        res
    }

    /// Keep a block whose parent has not arrived yet. Anyone can send such a block and its proof
    /// of work cannot be checked without the parent, so the store is only a small, short-lived
    /// cache: bounded in bytes and blocks, oldest dropped first. A dropped block that is really
    /// wanted comes again through catch-up. Local memory only, not a consensus rule.
    fn keep_orphan(&mut self, hash: H256, block: PowBlock, now_ms: u64) {
        self.orphans.retain(|o| now_ms.saturating_sub(o.at_ms) < ORPHAN_TTL_MS);
        let parent = block.header.parent;
        if self.orphans.iter().any(|o| o.hash == hash && o.block == block) || self.orphans.iter().filter(|o| o.block.header.parent == parent).count() >= ORPHAN_MAX_PER_PARENT {
            return;
        }
        let bytes = serde_json::to_vec(&block).map_or(usize::MAX, |v| v.len());
        if bytes > ORPHAN_MAX_BYTES {
            return;
        }
        self.orphans.push_back(Orphan { hash, block, bytes, at_ms: now_ms });
        while self.orphans.len() > ORPHAN_MAX_BLOCKS || self.orphan_stats().1 > ORPHAN_MAX_BYTES {
            self.orphans.pop_front();
        }
    }

    /// Remove and return the waiting children of `parent`, in arrival order.
    fn take_orphans(&mut self, parent: &H256) -> Vec<PowBlock> {
        let (ready, rest): (VecDeque<Orphan>, VecDeque<Orphan>) = std::mem::take(&mut self.orphans).into_iter().partition(|o| o.block.header.parent == *parent);
        self.orphans = rest;
        ready.into_iter().map(|o| o.block).collect()
    }

    /// (blocks waiting for a parent, their size in bytes)
    pub fn orphan_stats(&self) -> (usize, usize) {
        (self.orphans.len(), self.orphans.iter().map(|o| o.bytes).sum())
    }

    fn mark_invalid(&mut self, h: H256) {
        self.entries.remove(&h);
        self.invalid.insert(h);
    }

    fn push_snap(&mut self, h: H256) {
        self.snaps.push_back((h, self.state.clone()));
        while self.snaps.len() as u64 > self.pp.max_reorg_depth.max(1) {
            self.snaps.pop_front();
        }
    }

    /// Height from which the reorg guard of QIP-0036 applies on this chain. Mainnet stays off
    /// (`u64::MAX`) until the owner approves an activation height; every test network has it on.
    pub fn guard_from(&self) -> u64 {
        if let Some(h) = self.guard_override {
            return h;
        }
        let id = self.genesis.chain_id.as_str();
        if id == "veylon-mainnet" {
            GUARD_MAINNET_HEIGHT
        } else {
            0
        }
    }

    pub fn guard_active(&self) -> bool {
        self.height() + 1 >= self.guard_from()
    }

    /// QIP-0036: a branch that would replace the last `d` blocks (d > 2) must carry more work than
    /// the blocks it replaces by `10 % x (d - 2)`: depth 6 needs 40 % more, depth 12 needs 100 %
    /// more, depth 30 needs 280 % more. Blocks stay valid and are kept; the node only does not
    /// switch yet. The test uses only the two branches since their fork point, so every node that
    /// holds the same blocks and the same tip decides the same way. Natural one- and two-block
    /// races are never held.
    fn guard_holds(&mut self, new_tip: H256) -> bool {
        if !self.guard_active() {
            return false;
        }
        let mut cur = new_tip;
        loop {
            let Some(e) = self.entries.get(&cur) else { return false };
            if self.best.get(e.height as usize) == Some(&cur) {
                break;
            }
            cur = e.block.header.parent;
            if cur == self.genesis_hash {
                break;
            }
        }
        let (fork_h, fork_work) = if cur == self.genesis_hash { (0, 0) } else { self.entries.get(&cur).map(|e| (e.height, e.work)).unwrap_or((0, 0)) };
        let depth = self.height().saturating_sub(fork_h);
        if depth <= 2 {
            return false;
        }
        let new_seg = self.entries[&new_tip].work.saturating_sub(fork_work);
        let old_seg = self.tip_work().saturating_sub(fork_work);
        let need_pct = 100u128 + 10 * (depth as u128 - 2);
        if new_seg.saturating_mul(100) > old_seg.saturating_mul(need_pct) {
            return false;
        }
        self.guard_held += 1;
        self.guard_held_deepest = self.guard_held_deepest.max(depth);
        self.guard_held_at_height = self.height();
        true
    }

    fn reorg_to(&mut self, new_tip: H256) -> Result<Added, String> {
        // new branch back to the fork point (a block on the best chain)
        let mut branch = vec![];
        let mut cur = new_tip;
        loop {
            let e = &self.entries[&cur];
            if self.best.get(e.height as usize) == Some(&cur) {
                break;
            }
            branch.push(cur);
            cur = e.block.header.parent;
            if cur == self.genesis_hash {
                break;
            }
        }
        let fork_h = if cur == self.genesis_hash { 0 } else { self.entries[&cur].height };
        let depth = self.height() - fork_h;
        if depth > self.pp.max_reorg_depth {
            return Err(format!("refusing reorg of depth {depth} (> max_reorg_depth {}); operator action needed", self.pp.max_reorg_depth));
        }
        if let Some(c) = self.checkpoints.iter().rev().find(|c| c.height <= self.height()) {
            if fork_h < c.height {
                return Err(format!("refusing reorg below checkpoint {}", c.height));
            }
        }
        let base = if fork_h == 0 {
            self.genesis_state.clone()
        } else {
            match self.snaps.iter().find(|(h, _)| *h == cur) {
                Some((_, s)) => s.clone(),
                None => return Err("fork point state no longer available".into()),
            }
        };
        let mut s = base;
        let mut applied = vec![];
        for bh in branch.iter().rev() {
            let blk = self.entries[bh].block.clone();
            if let Err(e) = s.apply_pow_block(&blk) {
                self.mark_invalid(*bh);
                return Err(format!("reorg aborted: block {} invalid: {e}", to_hex(bh)));
            }
            applied.push((*bh, s.clone()));
        }
        self.best.truncate(fork_h as usize + 1);
        while self.snaps.back().map(|(h, _)| !self.best.contains(h)).unwrap_or(false) {
            self.snaps.pop_back();
        }
        for (bh, st) in applied {
            self.best.push(bh);
            self.snaps.push_back((bh, st));
        }
        while self.snaps.len() as u64 > self.pp.max_reorg_depth.max(1) {
            self.snaps.pop_front();
        }
        self.state = s;
        self.reorgs += 1;
        self.max_reorg_seen = self.max_reorg_seen.max(depth);
        Ok(Added::Reorg { depth })
    }

    /// QIP-0029 part of the coinbase: the snapshot commitment when due, and this miner's approvals.
    fn treasury_extra(&self, height: u64) -> Vec<u8> {
        let open = self.state.open_proposals(height);
        let yes: Vec<u32> = self.treasury_yes.iter().copied().filter(|id| open.contains(id)).collect();
        veylon_types::hrt_extra(self.state.snapshot_due(height).map(|x| x.1), &yes)
    }

    /// Build a block template on the current tip. `payouts` = (address, weight) list for the
    /// coinbase (one entry = solo mining; several = pool/share-chain payout split).
    pub fn template(&self, payouts: &[(veylon_crypto::keys::Address, u64)], algo: Algo, mempool: &[Tx], now_ms: u64, signal_bits: u32) -> Result<PowBlock, String> {
        self.template_as(payouts, algo, mempool, now_ms, signal_bits, self.public_payout)
    }

    /// `template` with the kind of payout chosen by the caller: a pool job pays public accounts so
    /// every miner can check his part, while the node's own solo blocks keep the node's setting.
    pub fn template_as(&self, payouts: &[(veylon_crypto::keys::Address, u64)], algo: Algo, mempool: &[Tx], now_ms: u64, signal_bits: u32, public_payout: bool) -> Result<PowBlock, String> {
        self.template_named(payouts, algo, mempool, now_ms, signal_bits, public_payout, None)
    }

    /// `template_as`, with the name the finder gave this machine. Only the finder's wallet can read it.
    #[allow(clippy::too_many_arguments)]
    pub fn template_named(&self, payouts: &[(veylon_crypto::keys::Address, u64)], algo: Algo, mempool: &[Tx], now_ms: u64, signal_bits: u32, public_payout: bool, machine: Option<(&veylon_crypto::keys::Address, &str)>) -> Result<PowBlock, String> {
        if payouts.is_empty() || payouts.len() > MAX_COINBASE_OUTPUTS {
            return Err("1..=16 payout addresses".into());
        }
        let parent = self.tip();
        let height = self.height() + 1;
        let mut s = self.state.clone();
        s.height = height;
        if let Some((snap, root)) = self.state.snapshot_due(height) {
            s.treasury.snapshot = Some(snap);
            s.treasury.snapshot_root = veylon_crypto::hash::to_hex(&root);
        }
        let mut txs = vec![];
        let mut fees = 0u64;
        let mut bytes = 0usize;
        for tx in mempool {
            if txs.len() >= self.genesis.params.max_block_txs as usize {
                break;
            }
            // A block travels as ONE peer message (4 MiB at most). A shielded transaction is about
            // 165 KB, so a block of 26+ of them would be refused by every peer and the miner would
            // sit alone on its own fork. Miner policy only: the block rules do not change.
            let size = serde_json::to_vec(tx).map(|v| v.len()).unwrap_or(usize::MAX);
            if !fits_peer_message(bytes, size) {
                break;
            }
            if s.apply_tx(tx, u32::MAX).is_ok() {
                fees += tx.miner_fee(&s.chain_id, height);
                bytes += size;
                txs.push(tx.clone());
            }
        }
        let total = veylon_pow::subsidy(&self.pp, height, self.state.reward_reserve) + fees;
        let wsum: u128 = payouts.iter().map(|p| p.1.max(1) as u128).sum();
        let mut outputs = vec![];
        let mut paid = 0u64;
        for (i, (addr, w)) in payouts.iter().enumerate() {
            let amt = if i + 1 == payouts.len() { total - paid } else { (total as u128 * (*w).max(1) as u128 / wsum) as u64 };
            paid += amt;
            if amt > 0 {
                let name = machine.filter(|(finder, _)| finder.owner_tag == addr.owner_tag).map_or("", |m| m.1);
                outputs.push(qv_wallet_core_shim::coinbase_output_named(addr, amt, &self.genesis.chain_id, height, i as u64, &veylon_types::cbtag::mined_memo(height, name))?);
            }
        }
        if outputs.is_empty() {
            return Err("nothing to mint".into());
        }
        if !self.pp.shielded_enabled || (public_payout && veylon_types::fastpay::public_payout_active(&self.genesis.chain_id, height)) {
            // transparent network (or opt-in public payout): pay accounts instead of shielded notes
            let mut pays: Vec<Payout> = vec![];
            let mut paid = 0u64;
            for (i, (addr, w)) in payouts.iter().enumerate() {
                let amt = if i + 1 == payouts.len() { total - paid } else { (total as u128 * (*w).max(1) as u128 / wsum) as u64 };
                paid += amt;
                if amt > 0 {
                    pays.push(Payout { account: addr.account_id, amount: amt });
                }
            }
            let mut extra = self.treasury_extra(height);
            // the name never displaces treasury votes: it goes in only beside nothing or the commitment
            if let Some((finder, name)) = machine.filter(|_| extra.is_empty() || extra.len() == 32) {
                let seg = veylon_types::cbtag::name_segment(&finder.owner_tag, height, name);
                if extra.len() + seg.len() <= self.max_coinbase_extra() {
                    extra.extend(seg);
                }
            }
            txs.push(Tx::Coinbase { height, outputs: vec![], extra, payouts: pays });
        } else {
            txs.push(Tx::Coinbase { height, outputs, extra: self.treasury_extra(height), payouts: vec![] });
        }
        let ts = now_ms.max(self.median_time_past(&parent) + 1);
        let signal_bits = signal_bits | self.signal_bits | if self.no_auto_signal { 0 } else { self.state.auto_signal_bits() };
        let version = self.state.protocol_version | (signal_bits & 0x3fff) << 16;
        let header = PowHeader {
            chain_id: self.genesis.chain_id.clone(),
            version,
            height,
            parent,
            tx_root: tx_root(&txs),
            timestamp_ms: ts,
            algo: algo as u8,
            difficulty: self.required_difficulty(&parent, algo, ts),
            nonce: 0,
        };
        Ok(PowBlock { header, txs })
    }

    /// Most bytes the coinbase extra may hold under the rules now in force.
    pub fn max_coinbase_extra(&self) -> usize {
        if self.state.deployments.values().any(|d| d.name == "qip-9001-rehearsal-dummy" && d.status == "active") { 32 } else { 64 }
    }

    /// Validate a mempool tx against the tip state.
    pub fn check_tx(&self, tx: &Tx, pending: &[Tx]) -> Result<(), String> {
        let mut view = self.pending_view();
        for t in pending {
            let _ = view.push(t);
        }
        view.push(tx)
    }

    /// The state the next block starts from, to collect waiting transactions on.
    pub fn pending_view(&self) -> PendingView {
        let mut state = self.state.clone();
        state.height += 1;
        PendingView { tip: self.tip(), state }
    }

    /// Estimated network hashrate per algorithm (hashes/s) from the last `n` blocks.
    pub fn hashrate(&self, algo: Algo, n: usize) -> f64 {
        let hs: Vec<&PowHeader> = self.ancestors(&self.tip(), n * 4).into_iter().filter(|h| h.algo == algo as u8).take(n).collect();
        if hs.len() < 2 {
            return 0.0;
        }
        let span = hs[0].timestamp_ms.saturating_sub(hs[hs.len() - 1].timestamp_ms).max(1) as f64 / 1000.0;
        let work: f64 = hs[..hs.len() - 1].iter().map(|h| h.difficulty as f64).sum();
        work / span
    }
}

/// Coinbase note construction (kept here so veylon-chain does not depend on the whole wallet).
mod qv_wallet_core_shim {
    use veylon_crypto::hash::random32;
    use veylon_crypto::keys::Address;
    use veylon_crypto::note::{encrypt_note, Note};
    use veylon_types::{CoinbaseOutput, OutputNote};
    #[cfg(test)]
    pub fn coinbase_output(addr: &Address, amount: u64, chain_id: &str, height: u64, index: u64) -> Result<CoinbaseOutput, String> {
        coinbase_output_named(addr, amount, chain_id, height, index, &format!("mined block {height}"))
    }
    pub fn coinbase_output_named(addr: &Address, amount: u64, chain_id: &str, height: u64, index: u64, memo: &str) -> Result<CoinbaseOutput, String> {
        let rho = veylon_crypto::hash::hash("veylon.coinbase.rho.v0", &[chain_id.as_bytes(), &height.to_le_bytes(), &index.to_le_bytes(), &random32()]);
        let note = Note { value: amount, owner_tag: addr.owner_tag, rho, r: random32() };
        let enc = encrypt_note(&addr.ek, &note, memo).ok_or("encryption failed")?;
        Ok(CoinbaseOutput { amount, inner: note.inner(), output: OutputNote { cm: note.commitment(), enc } })
    }
}

/// Mine (CPU reference loop, light mode for QV-RAM) until a nonce meets the difficulty.
pub fn solve_on(chain: &PowChain, mut b: PowBlock, start_nonce: u64, max_tries: u64) -> Option<PowBlock> {
    let mut hasher = chain.miner_hasher(&b.header, None).ok()?;
    let pre = b.header.pre_hash();
    for n in start_nonce..start_nonce + max_tries {
        if veylon_pow::meets(&hasher.hash(&pre, n), b.header.difficulty) {
            b.header.nonce = n;
            return Some(b);
        }
    }
    None
}

/// Mine (CPU reference loop) until a nonce satisfies the difficulty. Test/devnet helper
/// (legacy Argon2 chains only; use `solve_on` for QV-RAM).
pub fn solve(pp: &PowParams, mut b: PowBlock, start_nonce: u64, max_tries: u64) -> Option<PowBlock> {
    let algo = Algo::from_u8(b.header.algo)?;
    let mut hasher = veylon_pow::Hasher::new(pp, algo);
    let pre = b.header.pre_hash();
    for n in start_nonce..start_nonce + max_tries {
        if veylon_pow::meets(&hasher.hash(&pre, n), b.header.difficulty) {
            b.header.nonce = n;
            return Some(b);
        }
    }
    None
}

/// testnet-v2 genesis: fair launch — no validators, no notes, no accounts; the whole supply is the
/// unmined reserve released only by mining.
pub fn pow_genesis(chain_id: &str, genesis_time_ms: u64, pp: PowParams) -> Genesis {
    Genesis {
        chain_id: chain_id.into(),
        initial_protocol_version: 1,
        genesis_time_ms,
        params: Params { block_time_ms: pp.target_block_ms, epoch_length: 1_000_000_000, max_validators: 0, ..Params::default() },
        reward_reserve: TOTAL_SUPPLY,
        validators: vec![],
        notes: vec![],
        accounts: vec![],
        allocation_summary: vec![("Unmined reserve (released only by PoW mining; no premine)".into(), TOTAL_SUPPLY)],
        pow: Some(pp),
    }
}

pub mod engine;
pub mod fast_sync;
pub mod prune;
pub mod evm;
pub mod pool;
pub mod poolledger;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod prune_tests;
#[cfg(test)]
mod cold_tests;
#[cfg(test)]
mod xchain_tests;
#[cfg(test)]
mod zk_tests;
#[cfg(test)]
mod handle_tests;
#[cfg(test)]
mod purse_tests;
#[cfg(test)]
mod treasury_tests;
#[cfg(test)]
mod dex_tests;
#[cfg(test)]
mod vault_tests;
#[cfg(test)]
mod l2_tests;
