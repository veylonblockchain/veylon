//! Veylon proof-of-work ("testnet-v2"): dual memory-hard algorithms, per-algorithm LWMA
//! difficulty with emergency escalation, time-based emission with a geometric slow start.
//!
//! Algorithms (see docs/CONSENSUS_V2.md for the reasoning and the honest limits):
//!  * `Algo::Cpu` = Argon2id, large memory (default 16 MiB/hash, 1 pass): latency/cache bound,
//!    favours CPUs with big caches; GPUs can run it but with far fewer parallel lanes per GB.
//!  * `Algo::Gpu` = Argon2d, small memory (default 256 KiB/hash, 2 passes): bandwidth bound and
//!    massively parallel, so GPUs are efficient; still memory-hard (raises ASIC cost).
//!
//! Each algorithm has its OWN difficulty and targets `algos * target_block_ms`, so on average
//! half the blocks are CPU blocks and half GPU blocks whatever the hashrate mix: GPUs cannot
//! crowd CPUs out (same idea as DigiByte/Myriad multi-algo).
pub mod ram;
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

pub type H256 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Algo {
    Cpu = 0,
    Gpu = 1,
}

impl Algo {
    pub const ALL: [Algo; 2] = [Algo::Cpu, Algo::Gpu];
    pub fn from_u8(v: u8) -> Option<Algo> {
        match v {
            0 => Some(Algo::Cpu),
            1 => Some(Algo::Gpu),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Algo::Cpu => "qv-argon2id-cpu",
            Algo::Gpu => "qv-argon2d-gpu",
        }
    }
    pub fn parse(s: &str) -> Option<Algo> {
        match s.to_ascii_lowercase().as_str() {
            "cpu" | "0" | "qv-argon2id-cpu" => Some(Algo::Cpu),
            "gpu" | "1" | "qv-argon2d-gpu" => Some(Algo::Gpu),
            _ => None,
        }
    }
}

/// Consensus PoW parameters (stored in the testnet-v2 genesis).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowParams {
    /// Target average block interval across all algorithms.
    pub target_block_ms: u64,
    /// LWMA window (blocks of the same algorithm).
    pub lwma_window: u64,
    /// Starting difficulty (expected hashes per block) per algorithm [cpu, gpu].
    pub initial_difficulty: [u64; 2],
    pub cpu_mem_kib: u32,
    pub cpu_passes: u32,
    pub gpu_mem_kib: u32,
    pub gpu_passes: u32,
    /// Smooth emission: subsidy = unmined_reserve / emission_divisor (before slow start).
    pub emission_divisor: u64,
    /// Linear slow start: the subsidy ramps from ~0 to full over this many blocks.
    pub slow_start_blocks: u64,
    /// Emergency escalation when the last 6 same-algo blocks average < target/`emergency_factor`.
    pub emergency_factor: u64,
    /// Max downward difficulty step per block, in percent of the previous same-algo difficulty.
    pub max_down_pct: u64,
    /// Max allowed timestamp drift into the future (node-local rule).
    pub max_future_ms: u64,
    /// Miner-signalling (BIP9-style) window and threshold (percent of blocks).
    pub signal_window: u64,
    pub signal_threshold_pct: u64,
    /// BIP9 timeout: a deployment still "started" this many windows after it began -> "failed".
    #[serde(default = "default_timeout_windows")]
    pub signal_timeout_windows: u64,
    /// Crypto-agility: blocks between a sunset activation and retirement of the algorithm
    /// (during the window the old algorithm still works and wallets warn; afterwards coins locked
    /// by it are only movable via a hash-based proof of ownership, QIP-0013).
    #[serde(default = "default_migration_blocks")]
    pub sunset_migration_blocks: u64,
    /// Early-phase checkpoint key (ML-DSA-65 pk, hex) and the height after which checkpoints are ignored.
    #[serde(default)]
    pub checkpoint_pk_hex: String,
    #[serde(default)]
    pub checkpoint_sunset_height: u64,
    /// Node-local reorg limit (deeper reorgs need operator action). Documented, not consensus.
    pub max_reorg_depth: u64,
    /// OPEN OWNER DECISION: optional dev fee in bps of the subsidy. Default 0 (none).
    #[serde(default)]
    pub dev_fee_bps: u64,
    /// QV-RAM v1 ("Proof of RAM" + state-bound mining). When set, the chain has ONE PoW
    /// algorithm (header algo byte 0 = qv-ram-v1, mined by CPUs and GPUs alike) and the Argon2
    /// fields above are unused. None = legacy dual-Argon2 testnet-v2 prototype.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram: Option<ram::RamParams>,
    /// FAIR-LAUNCH GATE (mainnet): no block is valid while `launch_tba` is true, and no block may
    /// carry a timestamp before `launch_time_ms` (public start time, unix ms; 0 = no gate).
    /// scripts/launch-mainnet.sh sets the date, clears TBA and re-issues the genesis.
    #[serde(default, skip_serializing_if = "is_false")]
    pub launch_tba: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub launch_time_ms: u64,
    /// SAFETY GATE: shielded (private) transactions are valid only when true. Mainnet launched with
    /// false (transparent coinbase + transfers only) and was switched on by QIP once the real STARK
    /// proofs shipped (veylon-stark-v2-rp128: sound proofs, not zero-knowledge, so amounts are hidden
    /// by the commitment scheme but the proof itself is not a ZK proof). Testnets: true.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub shielded_enabled: bool,
    /// T9 SAFETY GATE: on-chain EVM transactions (EvmDeploy / EvmCall) are valid only when true.
    /// Default false; MAINNET STAYS false until external audit + BIP9 deployment + 90-day soak +
    /// a written owner decision (QIP-001). Not serialized when false (genesis hashes unchanged).
    #[serde(default, skip_serializing_if = "is_false")]
    pub evm_enabled: bool,
    /// B1-B3 SAFETY GATE: bridge deposits / withdrawals and HTLCs are valid only when true.
    /// Default false; MAINNET STAYS false (TESTNET ONLY: federated relayer set until light-client
    /// verification and external audit).
    #[serde(default, skip_serializing_if = "is_false")]
    pub bridges_enabled: bool,
    /// Bridge relayer / guardian committees (testnet only; ignored while bridges_enabled = false).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridge_committees: Vec<BridgeCommitteeParams>,
}

/// One federated bridge committee: M-of-N ML-DSA-65 relayer keys for one source chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeCommitteeParams {
    /// "ethereum" | "solana"
    pub chain: String,
    /// e.g. "sepolia" | "solana-devnet"
    pub source_network: String,
    pub threshold: u32,
    /// ML-DSA-65 public keys (hex)
    pub members_pk_hex: Vec<String>,
    /// Blocks after a withdrawal request after which the owner may force-exit (re-mint) if the
    /// committee has not attested the release on the source chain.
    pub forced_exit_blocks: u64,
}

fn yes() -> bool {
    true
}
fn is_true(b: &bool) -> bool {
    *b
}

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// 26 windows (mainnet: 26 x 2016 blocks x 15 s ~= 9.1 days of signalling before FAILED).
fn default_timeout_windows() -> u64 {
    26
}
/// ~3 years at 15 s blocks (2,103,840 blocks/year).
fn default_migration_blocks() -> u64 {
    3 * 2_103_840
}

/// Veylon MAINNET public start = genesis time: 2026-12-12T10:12:00Z (12:12 EET), unix ms.
pub const MAINNET_LAUNCH_MS: u64 = 1_797_070_320_000;

impl PowParams {
    /// Mainnet-style defaults: 15 s blocks, ~4-year half-life of the unmined reserve, 90-day slow start.
    pub fn mainnet_default() -> PowParams {
        PowParams {
            target_block_ms: 15_000,
            lwma_window: 45,
            initial_difficulty: [2_000, 2_000],
            cpu_mem_kib: 16 * 1024,
            cpu_passes: 1,
            gpu_mem_kib: 256,
            gpu_passes: 2,
            emission_divisor: 12_140_764, // 4 years * 2,103,840 blocks/yr / ln 2
            slow_start_blocks: 1_051_920, // 6 months at 15 s (linear ramp)
            emergency_factor: 5,
            max_down_pct: 10,
            max_future_ms: 120_000,
            signal_window: 2_016,
            signal_threshold_pct: 90,
            signal_timeout_windows: default_timeout_windows(),
            sunset_migration_blocks: default_migration_blocks(),
            checkpoint_pk_hex: String::new(),
            checkpoint_sunset_height: 2_103_840, // ~1 year
            max_reorg_depth: 100,
            dev_fee_bps: 0,
            ram: None,
            launch_tba: false,
            launch_time_ms: 0,
            shielded_enabled: true,
            evm_enabled: false,
            bridges_enabled: false,
            bridge_committees: vec![],
        }
    }
    /// The intended testnet-v2 / mainnet configuration: mainnet defaults + QV-RAM v1
    /// (256 MiB light cache, 2 GiB dataset, state-bound).
    pub fn qvram_default() -> PowParams {
        PowParams { ram: Some(ram::RamParams::mainnet()), initial_difficulty: [20_000, 1], ..PowParams::mainnet_default() }
    }
    /// Fair-launch gate: Err(reason) while blocks / mining are not allowed at `now_ms`.
    pub fn launch_gate(&self, now_ms: u64) -> Result<(), String> {
        if self.launch_tba {
            return Err("MAINNET NOT LAUNCHED: launch date TBA (no blocks are mined or accepted until the public start time is set)".into());
        }
        if now_ms < self.launch_time_ms {
            return Err(format!("MAINNET NOT STARTED: public start time is {} (unix ms); {} s to go", self.launch_time_ms, (self.launch_time_ms - now_ms) / 1000));
        }
        Ok(())
    }
    /// FINAL MAINNET v2.0.0 parameters (owner decision 2026-12-12): QV-RAM v1, 10 s blocks, 6-month
    /// linear slow start, 4-year half-life of the unmined reserve (1B cap, no premine), dev fee 0, BIP9
    /// 2016 / 90 % / 26-window timeout. Public start (genesis time) 2026-12-12T10:12:00Z.
    /// Owner decision: shielded (ZK-STARK), EVM and bridges/HTLCs are ENABLED at genesis WITHOUT an
    /// external third-party audit (high risk, disclosed publicly). No bridge committee is configured at
    /// genesis, so federated bridge deposits/withdrawals are rejected until one exists; HTLCs work.
    pub fn mainnet_final() -> PowParams {
        const YEAR: u64 = 3_155_760; // blocks per year at 10 s
        PowParams {
            target_block_ms: 10_000,
            initial_difficulty: [10_000, 1],
            emission_divisor: 18_211_197, // 4 years * YEAR / ln 2
            slow_start_blocks: YEAR / 2,  // 6 months, linear
            checkpoint_sunset_height: YEAR,
            sunset_migration_blocks: 3 * YEAR,
            dev_fee_bps: 0,
            shielded_enabled: true,
            evm_enabled: true,
            bridges_enabled: true,
            launch_tba: false,
            launch_time_ms: MAINNET_LAUNCH_MS,
            ram: Some(ram::RamParams::mainnet()),
            ..PowParams::mainnet_default()
        }
    }
    pub fn algo_target_ms(&self) -> u64 {
        self.target_block_ms * self.algos().len() as u64
    }
    /// Algorithms valid on this chain.
    pub fn algos(&self) -> &'static [Algo] {
        if self.ram.is_some() {
            &[Algo::Cpu]
        } else {
            &Algo::ALL
        }
    }
    pub fn algo_name(&self, a: Algo) -> &'static str {
        if self.ram.is_some() {
            "qv-ram-v1"
        } else {
            a.name()
        }
    }
}

/// Canonical PoW input: everything in the header except the nonce, hashed (32 bytes).
pub fn pow_hash(p: &PowParams, algo: Algo, pre: &H256, nonce: u64) -> H256 {
    let (alg, m, t) = match algo {
        Algo::Cpu => (Algorithm::Argon2id, p.cpu_mem_kib, p.cpu_passes),
        Algo::Gpu => (Algorithm::Argon2d, p.gpu_mem_kib, p.gpu_passes),
    };
    let params = Params::new(m.max(8), t.max(1), 1, Some(32)).expect("argon2 params");
    let a = Argon2::new(alg, Version::V0x13, params);
    let mut pw = [0u8; 40];
    pw[..32].copy_from_slice(pre);
    pw[32..].copy_from_slice(&nonce.to_le_bytes());
    let mut out = [0u8; 32];
    a.hash_password_into(&pw, &pre[..16], &mut out).expect("argon2");
    out
}

/// A reusable hasher (keeps the Argon2 memory block allocated; ~2x faster for mining loops).
pub struct Hasher {
    a: Argon2<'static>,
    mem: Vec<argon2::Block>,
}

impl Hasher {
    pub fn new(p: &PowParams, algo: Algo) -> Hasher {
        let (alg, m, t) = match algo {
            Algo::Cpu => (Algorithm::Argon2id, p.cpu_mem_kib, p.cpu_passes),
            Algo::Gpu => (Algorithm::Argon2d, p.gpu_mem_kib, p.gpu_passes),
        };
        let params = Params::new(m.max(8), t.max(1), 1, Some(32)).expect("argon2 params");
        let blocks = params.block_count();
        Hasher { a: Argon2::new(alg, Version::V0x13, params), mem: vec![argon2::Block::default(); blocks] }
    }
    pub fn hash(&mut self, pre: &H256, nonce: u64) -> H256 {
        let mut pw = [0u8; 40];
        pw[..32].copy_from_slice(pre);
        pw[32..].copy_from_slice(&nonce.to_le_bytes());
        let mut out = [0u8; 32];
        self.a.hash_password_into_with_memory(&pw, &pre[..16], &mut out, &mut self.mem).expect("argon2");
        out
    }
}

/// `hash` meets `difficulty` iff its first 16 bytes (big endian) <= u128::MAX / difficulty.
pub fn meets(hash: &H256, difficulty: u64) -> bool {
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    u128::from_be_bytes(b) <= u128::MAX / difficulty.max(1) as u128
}

/// One prior block of the same algorithm: (timestamp_ms, difficulty).
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub ts_ms: u64,
    pub difficulty: u64,
}

/// LWMA-1 (zawy12) per algorithm + emergency escalation + slow downward cap.
/// `hist` = same-algo blocks, oldest first, INCLUDING one extra older block for the first
/// solve time (so `hist.len() - 1` solve times). Returns the required difficulty for the next
/// block of this algorithm.
/// Largest normal per-block difficulty rise (x2).
pub const MAX_UP_PER_BLOCK: u128 = 2;
/// Largest per-block rise in emergency escalation (x8).
pub const MAX_EMERGENCY_MULT: u128 = 8;

pub fn next_difficulty(p: &PowParams, algo: Algo, hist: &[Sample]) -> u64 {
    let init = p.initial_difficulty[algo as usize].max(1);
    if hist.len() < 3 {
        return hist.last().map(|s| s.difficulty).unwrap_or(init).max(1);
    }
    let t = p.algo_target_ms() as u128;
    let n = (hist.len() - 1).min(p.lwma_window as usize);
    let w = &hist[hist.len() - n - 1..];
    let mut sum_wst: u128 = 0;
    let mut sum_d: u128 = 0;
    let mut sts = Vec::with_capacity(n);
    for i in 1..=n {
        let st = (w[i].ts_ms as i128 - w[i - 1].ts_ms as i128).clamp(1, 6 * t as i128) as u128;
        sts.push(st);
        sum_wst += i as u128 * st;
        sum_d += w[i].difficulty as u128;
    }
    // next = avg_d * T * (n(n+1)/2) / sum_wst
    let mut next = sum_d * t * (n as u128 + 1) / (2 * sum_wst.max(1));
    let prev = w[n].difficulty as u128;
    // emergency: the last 6 blocks came > emergency_factor x too fast (p < 0.1 % by chance at a
    // stable hashrate) -> escalate geometrically (x2 for each further halving of the solve time)
    let last3: u128 = if sts.len() >= 6 { sts.iter().rev().take(6).sum::<u128>() / 6 } else { u128::MAX };
    if p.emergency_factor > 0 && last3.saturating_mul(p.emergency_factor as u128) <= t {
        let mut mult = 2u128;
        let mut st = last3 * p.emergency_factor as u128 * 2;
        while st <= t && mult < MAX_EMERGENCY_MULT {
            mult *= 2;
            st *= 2;
        }
        next = next.max(prev * mult);
        next = next.min(prev * MAX_EMERGENCY_MULT);
    } else {
        // normal rise is capped (x2 per block): LWMA alone overshoots by orders of magnitude when
        // a few blocks land milliseconds apart (launch, hashrate spikes, low-difficulty devnets)
        next = next.min(prev * MAX_UP_PER_BLOCK);
    }
    // slow downward adjustment (hit-and-run protection is LWMA's job; this stops sudden collapses)
    let floor = prev * (100 - p.max_down_pct.min(99)) as u128 / 100;
    next = next.max(floor).max(1);
    next.min(u64::MAX as u128) as u64
}

/// CANDIDATE (testnet/devnet only, NOT consensus on mainnet): stall decay. The difficulty a block
/// must meet falls with the gap between the block's own timestamp and its parent's: nothing
/// changes while the gap is <= `grace_ms`, afterwards the difficulty halves every `half_life_ms`
/// (linear interpolation inside a half-life, integer arithmetic only). It lets the chain recover
/// from a sudden hashrate exit in minutes instead of hours (difficulty otherwise changes only
/// when a block is found). Timestamps are bounded by `max_future_ms` and the median-time-past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallDecay {
    pub grace_ms: u64,
    pub half_life_ms: u64,
}

/// Largest halving count applied (2^-30): the floor stays above 1 for sane difficulties.
pub const MAX_DECAY_SHIFT: u128 = 30;

pub fn apply_stall_decay(base: u64, gap_ms: i64, d: StallDecay) -> u64 {
    if d.half_life_ms == 0 || gap_ms <= d.grace_ms as i64 {
        return base.max(1);
    }
    let x = (gap_ms as u128 - d.grace_ms as u128) * 256 / d.half_life_ms as u128;
    let shift = x >> 8;
    if shift >= MAX_DECAY_SHIFT {
        return (base >> MAX_DECAY_SHIFT as u32).max(1);
    }
    let frac = (x & 255) as u64; // 2^-f ~ 1 - f/2 on [0,1)
    let v = (base >> shift as u32) as u128 * (512 - frac as u128) / 512;
    (v as u64).max(1)
}

/// Difficulty required of a block stamped `ts_new_ms` (candidate rule: LWMA base + stall decay).
pub fn required_difficulty_at(p: &PowParams, algo: Algo, hist: &[Sample], ts_new_ms: u64, decay: Option<StallDecay>) -> u64 {
    let base = next_difficulty(p, algo, hist);
    match (decay, hist.last()) {
        (Some(d), Some(par)) => apply_stall_decay(base, ts_new_ms as i64 - par.ts_ms as i64, d),
        _ => base,
    }
}

/// Block subsidy at `height` given the unmined reserve before the block.
/// Smooth exponential decay: subsidy = reserve / emission_divisor (half-life = divisor * ln 2
/// blocks; mainnet 4 years), multiplied by a LINEAR slow start (h+1)/slow_start_blocks during the
/// first `slow_start_blocks` (mainnet 6 months). The reserve depends only on previous subsidies,
/// so emission is a fixed function of height, independent of hashrate; fees go to miners on top.
pub fn subsidy(p: &PowParams, height: u64, reserve: u64) -> u64 {
    let base = reserve / p.emission_divisor.max(1);
    if p.slow_start_blocks == 0 || height >= p.slow_start_blocks {
        return base;
    }
    (base as u128 * (height as u128 + 1) / p.slow_start_blocks as u128) as u64
}

/// Median of the last 11 timestamps (block timestamps must exceed it).
pub fn median_time_past(ts: &[u64]) -> u64 {
    let mut v: Vec<u64> = ts.iter().rev().take(11).copied().collect();
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[v.len() / 2]
}

pub fn blake3_32(domain: &str, parts: &[&[u8]]) -> H256 {
    let mut h = blake3::Hasher::new_derive_key(domain);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> PowParams {
        PowParams { cpu_mem_kib: 64, gpu_mem_kib: 16, target_block_ms: 1000, lwma_window: 30, ..PowParams::mainnet_default() }
    }

    #[test]
    fn pow_verify_and_reusable_hasher_agree() {
        let p = fast();
        for algo in Algo::ALL {
            let pre = [7u8; 32];
            let a = pow_hash(&p, algo, &pre, 42);
            let mut h = Hasher::new(&p, algo);
            assert_eq!(h.hash(&pre, 42), a);
            assert_ne!(pow_hash(&p, algo, &pre, 43), a);
        }
        assert_ne!(pow_hash(&p, Algo::Cpu, &[7; 32], 1), pow_hash(&p, Algo::Gpu, &[7; 32], 1));
        // find a nonce for difficulty 16 and check `meets`
        let mut n = 0;
        while !meets(&pow_hash(&p, Algo::Gpu, &[1; 32], n), 16) {
            n += 1;
        }
        assert!(meets(&pow_hash(&p, Algo::Gpu, &[1; 32], n), 16));
        assert!(meets(&[0u8; 32], u64::MAX) && !meets(&[0xff; 32], 2));
    }

    fn simulate(p: &PowParams, hashrate: impl Fn(usize) -> f64, blocks: usize, seed: u64) -> Vec<Sample> {
        // deterministic exponential solve times: st = -ln(U) * difficulty / hashrate
        let mut x = seed;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % 1_000_000 + 1) as f64 / 1_000_001.0
        };
        let mut hist = vec![Sample { ts_ms: 0, difficulty: p.initial_difficulty[0] }];
        for i in 0..blocks {
            let d = next_difficulty(p, Algo::Cpu, &hist[hist.len().saturating_sub(p.lwma_window as usize + 1)..]);
            let st_ms = (-rnd().ln() * d as f64 / hashrate(i) * 1000.0).max(1.0) as u64;
            let ts = hist.last().unwrap().ts_ms + st_ms;
            hist.push(Sample { ts_ms: ts, difficulty: d });
        }
        hist
    }

    #[test]
    fn lwma_converges_to_target_block_time() {
        let p = fast(); // per-algo target = 2000 ms
        let h = simulate(&p, |_| 500.0, 600, 9); // 500 H/s -> steady difficulty ~1000
        let tail = &h[300..];
        let avg = (tail.last().unwrap().ts_ms - tail[0].ts_ms) as f64 / (tail.len() - 1) as f64;
        assert!((avg - 2000.0).abs() < 300.0, "avg solve time {avg} ms");
        let d = tail.last().unwrap().difficulty as f64;
        assert!(d > 600.0 && d < 1500.0, "difficulty {d}");
    }

    #[test]
    fn hashrate_jump_does_not_mint_faster_for_long() {
        let p = fast();
        // 10x hashrate jump at block 300 (a datacenter arrives)
        let h = simulate(&p, |i| if i < 300 { 500.0 } else { 5000.0 }, 500, 3);
        let after = &h[300..];
        // blocks needed until difficulty reached >= 5x the old level
        let old = h[299].difficulty;
        let k = after.iter().position(|s| s.difficulty >= old * 5).expect("difficulty responds");
        assert!(k <= 25, "took {k} blocks");
        let tail = &h[400..];
        let avg = (tail.last().unwrap().ts_ms - tail[0].ts_ms) as f64 / (tail.len() - 1) as f64;
        assert!((avg - 2000.0).abs() < 400.0, "block time restored: {avg}");
        // the number of blocks minted in the first 10 target-intervals after the jump stays small
        let t0 = h[300].ts_ms;
        let minted = after.iter().filter(|s| s.ts_ms < t0 + 20 * 2000).count();
        assert!(minted < 60, "minted {minted} blocks in 20 target intervals (10x would be 200)");
    }

    #[test]
    fn emergency_escalation_and_slow_downward_cap() {
        let p = fast();
        let mut hist: Vec<Sample> = (0..20).map(|i| Sample { ts_ms: i * 2000, difficulty: 1000 }).collect();
        let base = next_difficulty(&p, Algo::Cpu, &hist);
        assert!((900..=1100).contains(&base));
        // 6 blocks at 1/20 of the target time -> geometric escalation (>= 4x)
        let t = hist.last().unwrap().ts_ms;
        for k in 1..=6 {
            hist.push(Sample { ts_ms: t + k * 100, difficulty: 1000 });
        }
        assert!(next_difficulty(&p, Algo::Cpu, &hist) >= 4000);
        // a huge gap only lowers difficulty by max_down_pct per block
        let mut hist: Vec<Sample> = (0..20).map(|i| Sample { ts_ms: i * 2000, difficulty: 1000 }).collect();
        hist.push(Sample { ts_ms: 10_000_000, difficulty: 1000 });
        assert_eq!(next_difficulty(&p, Algo::Cpu, &hist), 900);
    }

    #[test]
    fn emission_slow_start_and_cap() {
        let p = PowParams::mainnet_default();
        let total: u64 = 1_000_000_000 * 1_000_000_000;
        let full = subsidy(&p, p.slow_start_blocks, total);
        assert_eq!(full, total / p.emission_divisor);
        assert!(subsidy(&p, 0, total) < full / 1_000_000 + 1);
        assert!(subsidy(&p, p.slow_start_blocks / 2 - 1, total).abs_diff(full / 2) <= 1);
        assert!(subsidy(&p, p.slow_start_blocks - 1, total) == full);
        // simulate 1 year of emission in coarse steps: never exceeds the cap, ~16% mined after year 1
        let mut reserve = total;
        let mut h = 0u64;
        while h < 2_103_840 {
            let step = 1_000;
            let sub = subsidy(&p, h, reserve);
            reserve -= sub * step;
            h += step;
        }
        let mined_pct = (total - reserve) as f64 / total as f64 * 100.0;
        assert!(mined_pct > 8.0 && mined_pct < 16.0, "year-1 mined {mined_pct:.2}%");
        assert_eq!(subsidy(&p, 10_000_000, 0), 0);
    }

    #[test]
    fn mtp() {
        assert_eq!(median_time_past(&[1, 2, 3, 100, 5]), 3);
        assert_eq!(median_time_past(&[]), 0);
    }

    #[test]
    fn stall_decay_is_monotonic_and_bounded() {
        let d = StallDecay { grace_ms: 60_000, half_life_ms: 30_000 };
        assert_eq!(apply_stall_decay(1_000_000, 0, d), 1_000_000);
        assert_eq!(apply_stall_decay(1_000_000, 60_000, d), 1_000_000);
        assert_eq!(apply_stall_decay(1_000_000, -5_000, d), 1_000_000);
        let h = apply_stall_decay(1_000_000, 90_000, d); // one half-life
        assert!((498_000..=502_000).contains(&h), "{h}");
        let mut prev = u64::MAX;
        for g in (0..2_000_000).step_by(997) {
            let v = apply_stall_decay(1_000_000, g, d);
            assert!(v <= prev && v >= 1);
            prev = v;
        }
        assert_eq!(apply_stall_decay(5, 10_000_000_000, d), 1);
    }
}
