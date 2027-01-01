//! State transition function.
use veylon_crypto::tree::CommitmentTree;
use veylon_crypto::hash::{to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::verify;
use veylon_crypto::note::commitment_from_inner;
use veylon_proof::{ShieldedProofSystem, Stark16ProofSystem, StarkProofSystem, StarkZk16ProofSystem, StarkZkProofSystem, Statement, STARK16_ID, STARK_ID, STARK_ZK16_ID, STARK_ZK_ID};
use veylon_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Proofs that already verified once. Verification is a pure function of the statement and the proof bytes, so
/// remembering a success never changes a result; it only avoids doing the same work again. Without it a node
/// re-verified every waiting proof on each new submission, again for the block template and again on block import.
const PROOF_CACHE_MAX: usize = 20_000;
static PROOF_CACHE: std::sync::OnceLock<std::sync::Mutex<(HashSet<H256>, VecDeque<H256>)>> = std::sync::OnceLock::new();

/// The same for signatures: the key covers public key, message and signature, only successes are kept, and
/// about 5 MB holds more than a full queue of waiting transactions.
const SIG_CACHE_MAX: usize = 50_000;
type SigCache = std::sync::Mutex<(HashMap<H256, veylon_crypto::agility::AlgId>, VecDeque<H256>)>;
static SIG_CACHE: std::sync::OnceLock<SigCache> = std::sync::OnceLock::new();

/// The four accepted proof systems. Which of them are valid right now is decided in `check_bundle`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProofKind {
    Narrow = 0,
    Wide = 1,
    ZkNarrow = 2,
    ZkWide = 3,
}

impl ProofKind {
    fn of(system: &str) -> Option<ProofKind> {
        match system {
            STARK_ID => Some(ProofKind::Narrow),
            STARK16_ID => Some(ProofKind::Wide),
            STARK_ZK_ID => Some(ProofKind::ZkNarrow),
            STARK_ZK16_ID => Some(ProofKind::ZkWide),
            _ => None,
        }
    }
    fn wide(self) -> bool {
        matches!(self, ProofKind::Wide | ProofKind::ZkWide)
    }
    fn zk(self) -> bool {
        matches!(self, ProofKind::ZkNarrow | ProofKind::ZkWide)
    }
}

fn stark_verified(kind: ProofKind, b: &ShieldedBundle) -> bool {
    let st = Statement::from_bundle(b);
    // The kind is part of the key: the same bytes must never pass as another proof system.
    let key = veylon_crypto::hash::hash("veylon.proofcache.v2", &[&st.digest(), &b.proof.bytes, &[kind as u8]]);
    let cache = PROOF_CACHE.get_or_init(|| std::sync::Mutex::new((HashSet::new(), VecDeque::new())));
    if let Ok(g) = cache.lock() {
        if g.0.contains(&key) {
            return true;
        }
    }
    let ok = match kind {
        ProofKind::Narrow => StarkProofSystem.verify(&st, &b.proof.bytes),
        ProofKind::Wide => Stark16ProofSystem.verify(&st, &b.proof.bytes),
        ProofKind::ZkNarrow => StarkZkProofSystem.verify(&st, &b.proof.bytes),
        ProofKind::ZkWide => StarkZk16ProofSystem.verify(&st, &b.proof.bytes),
    };
    if !ok {
        return false;
    }
    if let Ok(mut g) = cache.lock() {
        if g.0.insert(key) {
            g.1.push_back(key);
            if g.1.len() > PROOF_CACHE_MAX {
                if let Some(old) = g.1.pop_front() {
                    g.0.remove(&old);
                }
            }
        }
    }
    true
}

const ANCHOR_WINDOW: usize = 512;
/// Upper bound on a serialized shielded-transfer STARK proof (typical: ~33 KB).
const MAX_PROOF_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub label: String,
    pub available: u64,
    pub vesting: Option<Vesting>,
    pub vesting_claimed: u64,
    pub nonce: u64,
}

impl Account {
    pub fn withdrawable(&self, h: u64) -> u64 {
        self.available + self.vesting.as_ref().map(|v| v.unlocked(h)).unwrap_or(0) - self.vesting_claimed
    }
    pub fn vesting_locked(&self) -> u64 {
        self.vesting.as_ref().map(|v| v.total).unwrap_or(0) - self.vesting_claimed
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorState {
    pub index: u32,
    pub name: String,
    #[serde(skip)]
    pub pk: Vec<u8>,
    pub account_id: String,
    pub commission_bps: u64,
    pub total_stake: u64,
    pub jailed: bool,
    /// "" | "double-sign" | "downtime"
    pub jail_reason: String,
    /// Height from which a downtime-jailed validator may submit `Unjail` (v3+).
    pub jailed_until: u64,
    /// Last committed height at which this validator proposed a block or signed a QC (v3+ tracking).
    pub last_active: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpgradeProposal {
    pub id: u64,
    pub proposer: u32,
    pub target_version: u32,
    pub activation_height: u64,
    pub approvals: Vec<u32>,
    pub status: String,
    pub submitted_height: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Unbonding {
    pub account_id: String,
    pub validator: u32,
    pub amount: u64,
    pub release_height: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountView {
    pub account_id: String,
    pub exists: bool,
    pub available: u64,
    pub withdrawable: u64,
    pub vesting_total: u64,
    pub vesting_unlocked: u64,
    pub vesting_claimed: u64,
    pub nonce: u64,
    pub delegations: Vec<(u32, u64)>,
    pub unbonding: Vec<(u32, u64, u64)>,
    pub height: u64,
}

/// Serializable for T6 pruned-node snapshots (maps as key/value lists, sets sorted -> deterministic).
#[derive(Clone, Serialize, Deserialize)]
pub struct State {
    pub chain_id: String,
    pub params: Params,
    pub height: u64,
    pub tree: CommitmentTree,
    #[serde(with = "snapser::sorted")]
    pub nullifiers: HashSet<H256>,
    pub anchors: VecDeque<H256>,
    #[serde(with = "snapser::kv")]
    pub accounts: BTreeMap<H256, Account>,
    #[serde(with = "snapser::vals")]
    pub validators: Vec<ValidatorState>,
    #[serde(with = "snapser::kv")]
    pub delegations: BTreeMap<(H256, u32), u64>,
    pub unbonding: Vec<(H256, u32, u64, u64)>,
    pub reward_reserve: u64,
    pub shielded_pool: u64,
    #[serde(with = "snapser::sorted")]
    pub slashed: HashSet<(u32, u64)>,
    pub total_rewards_paid: u64,
    pub total_fees: u64,
    /// VEY burned by token creation (testnet-v2); never minted.
    pub total_burned: u64,
    pub protocol_version: u32,
    pub proposals: Vec<UpgradeProposal>,
    pub scheduled_upgrade: Option<(u32, u64)>,
    /// epoch -> active validator set as (validator index, voting power)
    #[serde(with = "snapser::kv")]
    pub active_sets: BTreeMap<u64, Vec<(u32, u64)>>,
    /// v3+: liveness is only measured from this height (the v3 activation height, or 0).
    pub liveness_since: u64,
    /// testnet-v2: PoW chain parameters (None on the PoS chain).
    pub pow: Option<veylon_pow::PowParams>,
    #[serde(with = "snapser::kv")]
    pub tokens: BTreeMap<H256, TokenInfo>,
    /// (token id, account id) -> balance
    #[serde(with = "snapser::kv")]
    pub token_balances: BTreeMap<(H256, H256), u64>,
    #[serde(with = "snapser::kv")]
    pub rollups: BTreeMap<u32, RollupInfo>,
    /// BIP9-style signalling: bit -> blocks signalling in the current window
    #[serde(with = "snapser::kv")]
    pub signal_counts: BTreeMap<u32, u64>,
    #[serde(with = "snapser::kv")]
    pub deployments: BTreeMap<u32, DeploymentState>,
    pub total_mined: u64,
    /// crypto-agility: migrated account id -> new account id (QIP-0012)
    #[serde(with = "snapser::kv")]
    pub migrations: BTreeMap<H256, H256>,
    /// T7: ".vey" registry, keyed by canonical label (expired records stay until re-registered).
    pub domains: BTreeMap<String, DomainRecord>,
    /// T9 (testnet): EVM executor installed by veylon-chain (None => EVM txs rejected).
    /// Not serialized: re-installed by veylon-chain after a snapshot load.
    #[serde(skip)]
    pub evm_exec: Option<crate::xchain::EvmExecutor>,
    /// T9: EVM accounts (contract code, storage, nonces), receipts and logs.
    pub evm: crate::xchain::EvmWorld,
    #[serde(with = "snapser::kv")]
    pub evm_receipts: BTreeMap<H256, crate::xchain::EvmReceipt>,
    pub evm_receipt_order: Vec<H256>,
    /// (height, EVM gas limit used in that block)
    pub evm_block_gas: (u64, u64),
    /// timestamp (ms) of the block being applied (EVM TIMESTAMP)
    pub block_ts_ms: u64,
    /// B1/B2: bridge committees, processed source-chain messages (replay set), withdrawal tickets.
    #[serde(with = "snapser::kv")]
    pub committees: BTreeMap<BridgeChain, crate::xchain::Committee>,
    #[serde(with = "snapser::sorted")]
    pub bridge_seen: HashSet<H256>,
    #[serde(with = "snapser::kv")]
    pub bridge_tickets: BTreeMap<H256, crate::xchain::BridgeTicket>,
    /// B3: HTLCs and the VEY they lock (part of the supply invariant).
    #[serde(with = "snapser::kv")]
    pub htlcs: BTreeMap<H256, crate::xchain::Htlc>,
    pub htlc_locked: u64,
    /// Module HANDLE v1 (test chains): vey1@ name -> record. Left out of snapshots while empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handles: BTreeMap<String, crate::handle::HandleRecord>,
    /// owner account id (hex) -> its handle
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handle_owners: BTreeMap<String, String>,
    /// (height, handle transactions applied in that block)
    #[serde(default, skip_serializing_if = "no_handle_tx")]
    pub handle_block: (u64, u32),
    /// name requests for flood protection: (epoch, count in it, count in the epoch before)
    #[serde(default, skip_serializing_if = "no_handle_load")]
    pub handle_load: (u64, u32, u32),
    /// QIP-0044: pool id (hex) -> its signed record. Left out of snapshots while empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mining_pools: BTreeMap<String, crate::miningpool::MiningPoolRecord>,
    /// owner account id (hex) -> their pool
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mining_pool_owners: BTreeMap<String, String>,
    /// (height, pool records applied in that block)
    #[serde(default, skip_serializing_if = "no_handle_tx")]
    pub mining_pool_block: (u64, u32),
    /// Module PURSE v1 (test chains): purse id (hex) -> record. Left out of snapshots while empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub purses: BTreeMap<String, veylon_types::purse::Purse>,
    /// account id (hex) -> purses it was caught overspending
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub purse_faults: BTreeMap<String, u32>,
    /// VEY locked in open purses (part of the supply invariant)
    #[serde(default, skip_serializing_if = "no_purse_lock")]
    pub purse_locked: u64,
    /// QIP-0028: what went in and out of the Genesis Treasury. Left out of snapshots while unused.
    #[serde(default, skip_serializing_if = "crate::treasury::Treasury::is_unused")]
    pub treasury: crate::treasury::Treasury,
    /// Module DEX v1: token id (hex) -> pool. Left out of snapshots while empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dex_pools: BTreeMap<String, veylon_types::dex::Pool>,
    /// Module DEX v1: (token id, account id) -> pool shares
    #[serde(default, with = "snapser::kv", skip_serializing_if = "BTreeMap::is_empty")]
    pub dex_shares: BTreeMap<(H256, H256), u64>,
    /// VEY held in pools (part of the supply invariant)
    #[serde(default, skip_serializing_if = "no_purse_lock")]
    pub dex_locked: u64,
    /// Module DEX v1, liquidity lock (D5): (token id, account id) -> (locked shares, locked until block)
    #[serde(default, with = "snapser::kv", skip_serializing_if = "BTreeMap::is_empty")]
    pub dex_lp_locks: BTreeMap<(H256, H256), (u64, u64)>,
    /// Launchpad curves. Test chains only. Left out of snapshots while empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dex_curves: BTreeMap<String, veylon_types::dex::Curve>,
    /// Anonymous public trades, per token, oldest first. No account is stored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dex_ticks: BTreeMap<String, Vec<veylon_types::dex::DexTick>>,
    /// Test chain only. Public VEY locked for L2, keyed by the deposit transaction hash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub l2_locks: BTreeMap<String, L2Lock>,
    /// Sum of open L2 locks. Part of the supply invariant. Nothing here is burned.
    #[serde(default, skip_serializing_if = "no_purse_lock")]
    pub l2_locked: u64,
    /// Data-blob hashes of L2 commits, so a later exit can name a batch that is really on this chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2_da: Vec<(u32, String)>,
    /// How many times a withdrawal blob already paid one account a given amount.
    /// Key is `da_hash || account || amount`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub l2_exit_used: BTreeMap<String, u32>,
    /// Accounts that already moved VEY on a rollup inside an anchored batch.
    /// Key is `rollup:account`. A silence exit must not pay them the original lock.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub l2_moved: BTreeSet<String>,
    /// Staking ("Resonance Vault"). Test chains only. Left out of snapshots while unused.
    #[serde(default, skip_serializing_if = "veylon_types::vault::Vault::is_unused")]
    pub vault: veylon_types::vault::Vault,
}

/// One public-VEY lock that can be credited on L2 and later paid back to the same account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct L2Lock {
    pub rollup: u32,
    pub account: H256,
    pub amount: u64,
    /// An anchored L2 batch contained a deposit of this lock.
    pub credited: bool,
    /// Refunded or paid back. The coins are no longer in the escrow.
    pub closed: bool,
    /// Closed by a silence-exit refund to the locker (not by an L2 exit claim). The L2 sequencer
    /// reverses the matching deposit credit when it sees this flag.
    #[serde(default)]
    pub refunded: bool,
}

fn no_purse_lock(v: &u64) -> bool {
    *v == 0
}

fn no_handle_load(v: &(u64, u32, u32)) -> bool {
    v.1 == 0 && v.2 == 0
}

fn no_handle_tx(v: &(u64, u32)) -> bool {
    v.1 == 0
}

/// T7: one ".vey" name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRecord {
    pub name: String,
    /// owner account id (hex)
    pub owner: String,
    pub registered_height: u64,
    pub expires_at_height: u64,
    pub renewals: u32,
    pub total_paid: u64,
    pub total_burned: u64,
}

/// Resolution result (record + whether it is active at the current height).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DomainView {
    #[serde(flatten)]
    pub record: DomainRecord,
    pub active: bool,
    pub height: u64,
    /// QIP-0027: the name expired and only its previous owner can renew it before this block
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_until_height: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenInfo {
    pub id: String,
    pub symbol: String,
    pub name: String,
    pub decimals: u8,
    pub supply: u64,
    pub creator: String,
    pub created_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollupInfo {
    pub rollup: u32,
    pub sequencer: String,
    pub l2_height: u64,
    pub state_root: String,
    pub da_hash: String,
    pub data_bytes_total: u64,
    pub commits: u64,
    pub last_l1_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeploymentState {
    pub bit: u32,
    pub name: String,
    pub target_version: u32,
    /// "started" | "locked_in" | "active" | "failed" (timeout)
    pub status: String,
    pub since_height: u64,
}

/// Versioned rule deployments activated by miner signalling (BIP9-like): (bit, name, version).
/// Version 0 = feature flag only (does not bump protocol_version). Crypto-agility deployments
/// enable new signature algorithms (docs/CRYPTO_AGILITY.md); module deployments add VRC modules.
pub const POW_DEPLOYMENTS: &[(u32, &str, u32)] = &[
    (1, "v2-example-rules", 2),
    (2, "alg-slh-dsa-shake-128s", 0),
    (3, "alg-hybrid-mldsa65-slhdsa128s", 0),
    // Sunset of the genesis signature algorithm. Defined so the whole retirement path is
    // exercised and auditable; it only happens if >= 90 % of miners signal bit 4 (they should not
    // until a QIP shows ML-DSA-65 is weakened).
    (4, "sunset-mldsa65", 0),
    // Rehearsal-only "new version" feature (QIP-9001, dummy soft fork): once active, coinbase
    // `extra` may be at most 32 bytes (old nodes allow 64, so they keep following the chain).
    #[cfg(feature = "rehearsal-qip")]
    (5, "qip-9001-rehearsal-dummy", 0),
];

pub const MAINNET_CHAIN_ID: &str = "veylon-mainnet";

/// A module added to mainnet after launch: it starts counting miner signals at block
/// `start_window * signal_window` and fails if it is not locked in `timeout_windows` later.
pub struct LaterDeployment {
    pub bit: u32,
    pub name: &'static str,
    pub target_version: u32,
    pub start_window: u64,
    /// 0 = never expires
    pub timeout_windows: u64,
    /// true: blocks mined by this software signal for it by themselves (upgrading is how a miner
    /// agrees). false: only a miner who sets the bit by hand does (off switches).
    pub auto_signal: bool,
}

/// Short names (QIP-0021, owner decision 2026-12-14 02:21 EET: release now): counting starts at
/// block 6,048, the first window boundary that had not passed when the decision was taken.
/// Zero-knowledge payments (QIP-0043, owner order 2027-01-01): counting starts at block 129,024.
pub const MAINNET_LATER_DEPLOYMENTS: &[LaterDeployment] = &[
    LaterDeployment {
        bit: veylon_types::handle::HANDLE_DEPLOYMENT_BIT,
        name: veylon_types::handle::HANDLE_DEPLOYMENT,
        target_version: 0,
        start_window: 3,
        timeout_windows: 260,
        auto_signal: true,
    },
    LaterDeployment {
        bit: veylon_types::zk::ZK_DEPLOYMENT_BIT,
        name: veylon_types::zk::ZK_DEPLOYMENT,
        target_version: 0,
        start_window: 64,
        timeout_windows: 260,
        auto_signal: true,
    },
    LaterDeployment {
        bit: veylon_types::zk::ZK_OFF_DEPLOYMENT_BIT,
        name: veylon_types::zk::ZK_OFF_DEPLOYMENT,
        target_version: 0,
        start_window: 64,
        timeout_windows: 0,
        auto_signal: false,
    },
    // Private pools as chain objects (QIP-0044, owner order 2027-01-01): counting starts at block 133,056.
    LaterDeployment {
        bit: veylon_types::miningpool::MINING_POOL_DEPLOYMENT_BIT,
        name: veylon_types::miningpool::MINING_POOL_DEPLOYMENT,
        target_version: 0,
        start_window: 66,
        timeout_windows: 260,
        auto_signal: true,
    },
];

/// Deployments that exist on test chains from genesis.
pub const TEST_CHAIN_DEPLOYMENTS: &[(u32, &str, u32)] = &[
    (veylon_types::handle::HANDLE_DEPLOYMENT_BIT, veylon_types::handle::HANDLE_DEPLOYMENT, 0),
    (veylon_types::purse::PURSE_DEPLOYMENT_BIT, veylon_types::purse::PURSE_DEPLOYMENT, 0),
    (veylon_types::zk::ZK_DEPLOYMENT_BIT, veylon_types::zk::ZK_DEPLOYMENT, 0),
    (veylon_types::zk::ZK_OFF_DEPLOYMENT_BIT, veylon_types::zk::ZK_OFF_DEPLOYMENT, 0),
    (veylon_types::miningpool::MINING_POOL_DEPLOYMENT_BIT, veylon_types::miningpool::MINING_POOL_DEPLOYMENT, 0),
];

/// Lifecycle of a signature algorithm on this chain (docs/CRYPTO_AGILITY.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgStatus {
    /// not implemented / not activated
    Disabled,
    Active,
    /// sunset activated: still valid until `until`; wallets must warn and offer migration
    Migrating { until: u64 },
    /// after the migration window: direct signatures refused; only a hash-based proof of
    /// ownership (QIP-0013, STARK — not implemented yet) can move what it still controls
    Retired,
}

impl LaterDeployment {
    fn started(&self, signal_window: u64) -> DeploymentState {
        DeploymentState { bit: self.bit, name: self.name.to_string(), target_version: self.target_version, status: "started".into(), since_height: self.start_window * signal_window }
    }
}

fn later_deployments(chain_id: &str) -> impl Iterator<Item = &'static LaterDeployment> {
    let mainnet = chain_id == MAINNET_CHAIN_ID;
    MAINNET_LATER_DEPLOYMENTS.iter().filter(move |_| mainnet)
}

fn later_timeout(chain_id: &str, bit: u32) -> Option<u64> {
    later_deployments(chain_id).find(|l| l.bit == bit).map(|l| l.timeout_windows)
}

/// One step of the signalling state machine at a window boundary. True = the module just activated.
fn step_deployment(d: &mut DeploymentState, count: u64, height: u64, pp: &veylon_pow::PowParams, timeout_windows: u64) -> bool {
    let w = pp.signal_window.max(1);
    match d.status.as_str() {
        "locked_in" => {
            d.status = "active".into();
            d.since_height = height;
            return true;
        }
        "started" => {
            if count * 100 >= pp.signal_threshold_pct * w {
                d.status = "locked_in".into();
                d.since_height = height;
            } else if timeout_windows > 0 && height >= d.since_height + timeout_windows * w {
                // BIP9 timeout: never activates; a new QIP needs a new deployment
                d.status = "failed".into();
                d.since_height = height;
            }
        }
        _ => {}
    }
    false
}

pub fn sunset_deployment(a: veylon_crypto::agility::AlgId) -> Option<&'static str> {
    match a {
        veylon_crypto::agility::AlgId::MlDsa65 => Some("sunset-mldsa65"),
        _ => None,
    }
}

/// Deployment that must be active before a signature algorithm is accepted (None = from genesis).
pub fn alg_deployment(a: veylon_crypto::agility::AlgId) -> Option<&'static str> {
    use veylon_crypto::agility::AlgId::*;
    match a {
        SlhDsaShake128s => Some("alg-slh-dsa-shake-128s"),
        HybridMlDsa65SlhDsa128s => Some("alg-hybrid-mldsa65-slhdsa128s"),
        _ => None,
    }
}

impl State {
    pub fn from_genesis(g: &Genesis) -> Result<State, String> {
        g.verify_supply()?;
        let mut s = State {
            chain_id: g.chain_id.clone(),
            params: g.params.clone(),
            height: 0,
            tree: CommitmentTree::new(),
            nullifiers: HashSet::new(),
            anchors: VecDeque::new(),
            accounts: BTreeMap::new(),
            validators: vec![],
            delegations: BTreeMap::new(),
            unbonding: vec![],
            reward_reserve: g.reward_reserve,
            shielded_pool: 0,
            slashed: HashSet::new(),
            total_rewards_paid: 0,
            total_fees: 0,
            total_burned: 0,
            protocol_version: g.initial_protocol_version,
            proposals: vec![],
            scheduled_upgrade: None,
            active_sets: BTreeMap::new(),
            liveness_since: 0,
            pow: g.pow.clone(),
            tokens: BTreeMap::new(),
            token_balances: BTreeMap::new(),
            rollups: BTreeMap::new(),
            signal_counts: BTreeMap::new(),
            deployments: BTreeMap::new(),
            total_mined: 0,
            migrations: BTreeMap::new(),
            domains: BTreeMap::new(),
            evm_exec: None,
            evm: Default::default(),
            evm_receipts: BTreeMap::new(),
            evm_receipt_order: vec![],
            evm_block_gas: (0, 0),
            block_ts_ms: g.genesis_time_ms,
            committees: BTreeMap::new(),
            bridge_seen: HashSet::new(),
            bridge_tickets: BTreeMap::new(),
            htlcs: BTreeMap::new(),
            htlc_locked: 0,
            handles: BTreeMap::new(),
            handle_owners: BTreeMap::new(),
            handle_block: (0, 0),
            handle_load: (0, 0, 0),
            mining_pools: BTreeMap::new(),
            mining_pool_owners: BTreeMap::new(),
            mining_pool_block: (0, 0),
            purses: BTreeMap::new(),
            purse_faults: BTreeMap::new(),
            purse_locked: 0,
            treasury: Default::default(),
            dex_pools: BTreeMap::new(),
            dex_shares: BTreeMap::new(),
            dex_locked: 0,
            dex_lp_locks: BTreeMap::new(),
            dex_curves: BTreeMap::new(),
            dex_ticks: BTreeMap::new(),
            l2_locks: BTreeMap::new(),
            l2_locked: 0,
            l2_da: Vec::new(),
            l2_exit_used: BTreeMap::new(),
            l2_moved: BTreeSet::new(),
            vault: Default::default(),
        };
        s.init_bridges()?;
        if g.pow.is_some() {
            if !g.validators.is_empty() || !g.notes.is_empty() || !g.accounts.is_empty() || g.reward_reserve != TOTAL_SUPPLY {
                return Err("PoW genesis must be a fair launch: no validators, no notes, no accounts, whole supply unmined".into());
            }
            let test_only = TEST_CHAIN_DEPLOYMENTS.iter().filter(|_| is_test_chain(&g.chain_id));
            for (bit, name, v) in POW_DEPLOYMENTS.iter().chain(test_only) {
                s.deployments.insert(*bit, DeploymentState { bit: *bit, name: name.to_string(), target_version: *v, status: "started".into(), since_height: 0 });
            }
        }
        if g.params.epoch_length == 0 {
            return Err("epoch_length must be > 0".into());
        }
        for n in &g.notes {
            s.tree.append(n.output.cm);
            s.shielded_pool += n.value;
        }
        for a in &g.accounts {
            let acc = s.accounts.entry(a.account_id).or_default();
            acc.label = a.label.clone();
            acc.available += a.available;
            if a.vesting.is_some() {
                if acc.vesting.is_some() {
                    return Err("one vesting schedule per account".into());
                }
                acc.vesting = a.vesting.clone();
            }
        }
        for (i, v) in g.validators.iter().enumerate() {
            s.validators.push(ValidatorState {
                index: i as u32,
                name: v.name.clone(),
                pk: v.pk.clone(),
                account_id: to_hex(&v.account_id),
                commission_bps: v.commission_bps,
                total_stake: v.self_stake,
                jailed: false,
                jail_reason: String::new(),
                jailed_until: 0,
                last_active: 0,
            });
            s.accounts.entry(v.account_id).or_default().label = format!("validator {}", v.name);
            *s.delegations.entry((v.account_id, i as u32)).or_default() += v.self_stake;
        }
        let set0: Vec<(u32, u64)> = g.validators.iter().enumerate().map(|(i, v)| (i as u32, v.self_stake.max(1))).collect();
        s.active_sets.insert(0, set0.clone());
        s.active_sets.insert(1, set0);
        s.anchors.push_back(s.tree.root());
        s.check_supply()?;
        Ok(s)
    }

    pub fn supply_breakdown(&self) -> Vec<(&'static str, u64)> {
        let avail: u64 = self.accounts.values().map(|a| a.available).sum();
        let vest: u64 = self.accounts.values().map(|a| a.vesting_locked()).sum();
        let bonded: u64 = self.delegations.values().sum();
        let unb: u64 = self.unbonding.iter().map(|u| u.2).sum();
        vec![
            ("shielded_pool", self.shielded_pool),
            ("account_available", avail),
            ("vesting_unclaimed", vest),
            ("bonded_stake", bonded),
            ("unbonding", unb),
            ("reward_reserve", self.reward_reserve),
            ("burned", self.total_burned),
            ("htlc_locked", self.htlc_locked),
            ("l2_locked", self.l2_locked),
        ]
        .into_iter()
        .chain((self.purse_locked > 0).then_some(("purse_locked", self.purse_locked)))
        .chain((self.dex_locked > 0).then_some(("dex_locked", self.dex_locked)))
        .chain((self.vault.locked > 0).then_some(("vault_locked", self.vault.locked)))
        .chain((self.vault.pot > 0).then_some(("vault_rewards", self.vault.pot)))
        .collect()
    }

    /// Invariant: everything sums to exactly 1,000,000,000 VEY.
    pub fn check_supply(&self) -> Result<(), String> {
        let t: u128 = self.supply_breakdown().iter().map(|x| x.1 as u128).sum();
        if t != TOTAL_SUPPLY as u128 {
            return Err(format!("SUPPLY INVARIANT BROKEN: {t}"));
        }
        Ok(())
    }

    pub fn epoch_of(&self, height: u64) -> u64 {
        height / self.params.epoch_length
    }

    /// Active validator set (index, power) for blocks at `height`.
    pub fn active_set_for_height(&self, height: u64) -> Vec<(u32, u64)> {
        let e = self.epoch_of(height);
        self.active_sets.range(..=e).next_back().map(|x| x.1.clone()).unwrap_or_default()
    }

    pub fn rules(&self) -> Rules {
        rules(self.protocol_version, &self.params, &self.chain_id)
    }

    /// Next active set: eligible (not jailed, stake >= min) validators ranked by stake, capped at
    /// `max_validators`; from v3 each validator's voting power is capped (`Rules::max_power_bps`).
    pub fn compute_next_set(&self) -> Vec<(u32, u64)> {
        let r = self.rules();
        let mut c: Vec<(u32, u64)> = self
            .validators
            .iter()
            .filter(|v| !v.jailed && v.total_stake >= r.min_validator_stake)
            .map(|v| (v.index, v.total_stake))
            .collect();
        c.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        c.truncate(self.params.max_validators as usize);
        c.sort_by_key(|x| x.0);
        if c.is_empty() {
            // never allow an empty set; keep the current one
            return self.active_set_for_height(self.height);
        }
        if r.max_power_bps > 0 {
            let capped = cap_powers(&c.iter().map(|x| x.1).collect::<Vec<_>>(), r.max_power_bps);
            for (x, p) in c.iter_mut().zip(capped) {
                x.1 = p;
            }
        }
        c
    }

    /// Downtime window (blocks) for the current active set.
    pub fn downtime_window(&self) -> u64 {
        let n = self.active_set_for_height(self.height).len() as u64;
        self.rules().downtime_window_min.max(3 * n + 20)
    }

    /// v3 liveness: record who proposed / signed the parent's QC; jail active validators that did
    /// neither for a full downtime window. Jailed validators leave the active set at the next set
    /// computation (epoch boundary), so a crowd of unreliable home validators cannot stall the chain
    /// for long — as long as less than 1/3 of the voting power is offline at once (BFT limit).
    fn track_liveness(&mut self, block: &Block) {
        let h = self.height;
        let mut seen: Vec<u32> = block.header.justify.votes.iter().map(|v| v.voter).collect();
        seen.push(block.header.proposer);
        for i in seen {
            if let Some(v) = self.validators.get_mut(i as usize) {
                v.last_active = h;
            }
        }
        let window = self.downtime_window();
        let r = self.rules();
        let since = self.liveness_since;
        let set = self.active_set_for_height(h);
        for (i, _) in set {
            let v = &self.validators[i as usize];
            if v.jailed {
                continue;
            }
            let base = v.last_active.max(since);
            if h.saturating_sub(base) > window {
                self.jail_for_downtime(i, r.downtime_slash_bps, r.downtime_jail_blocks);
            }
        }
    }

    fn jail_for_downtime(&mut self, val: u32, bps: u64, jail_blocks: u64) {
        let cut = self.cut_stake(val, bps);
        let h = self.height;
        let v = &mut self.validators[val as usize];
        v.jailed = true;
        v.jail_reason = "downtime".into();
        v.jailed_until = h + jail_blocks;
        self.reward_reserve += cut;
    }

    fn tally(&mut self, id: usize) {
        let set = self.active_set_for_height(self.height);
        let total: u128 = set.iter().map(|x| x.1 as u128).sum();
        let p = &self.proposals[id];
        let yes: u128 = set.iter().filter(|x| p.approvals.contains(&x.0)).map(|x| x.1 as u128).sum();
        if yes * 3 > total * 2 && p.status == "voting" {
            let (v, h) = (p.target_version, p.activation_height);
            self.proposals[id].status = "approved".into();
            self.scheduled_upgrade = Some((v, h));
        }
    }

    fn validator_in_active_set(&self, v: u32) -> bool {
        self.active_set_for_height(self.height).iter().any(|x| x.0 == v)
    }

    pub fn is_anchor(&self, a: &H256) -> bool {
        self.anchors.iter().any(|x| x == a)
    }

    pub fn total_bonded(&self) -> u64 {
        self.validators.iter().filter(|v| !v.jailed).map(|v| v.total_stake).sum()
    }

    pub fn account_view(&self, id: &H256) -> AccountView {
        let a = self.accounts.get(id).cloned().unwrap_or_default();
        AccountView {
            account_id: to_hex(id),
            exists: self.accounts.contains_key(id),
            available: a.available,
            withdrawable: a.withdrawable(self.height),
            vesting_total: a.vesting.as_ref().map(|v| v.total).unwrap_or(0),
            vesting_unlocked: a.vesting.as_ref().map(|v| v.unlocked(self.height)).unwrap_or(0),
            vesting_claimed: a.vesting_claimed,
            nonce: a.nonce,
            delegations: self.delegations.iter().filter(|((acc, _), _)| acc == id).map(|((_, v), amt)| (*v, *amt)).collect(),
            unbonding: self.unbonding.iter().filter(|u| &u.0 == id).map(|u| (u.1, u.2, u.3)).collect(),
            height: self.height,
        }
    }

    fn check_bundle(&self, b: &ShieldedBundle, kind: &str, extra: &[u8]) -> Result<(), String> {
        // Wide bundles (QIP-0039): up to 16 inputs, only with a wide proof system and only from the activation height.
        // Zero-knowledge bundles (QIP-0043): only while the miners' vote has them on.
        let proof_kind = ProofKind::of(&b.proof.system);
        let wide = proof_kind.is_some_and(ProofKind::wide);
        if wide && !veylon_types::wide::wide_active(&self.chain_id, self.height) {
            return Err("wide (16-input) transactions are not active on this network yet".into());
        }
        if proof_kind.is_some_and(ProofKind::zk) && !self.zk_active() {
            return Err("zero-knowledge transactions are not active on this network".into());
        }
        let max_in = if wide { veylon_types::wide::WIDE_MAX_INPUTS } else { self.params.max_inputs as usize };
        if b.nullifiers.is_empty() || b.nullifiers.len() > max_in {
            return Err("bad number of inputs".into());
        }
        if b.outputs.len() > self.rules().max_outputs as usize {
            return Err("too many outputs".into());
        }
        let mut seen = HashSet::new();
        for nf in &b.nullifiers {
            if !seen.insert(*nf) {
                return Err("duplicate nullifier in tx".into());
            }
            if self.nullifiers.contains(nf) {
                return Err(format!("double spend: nullifier {} already spent", to_hex(nf)));
            }
        }
        if !self.is_anchor(&b.anchor) {
            return Err("unknown or expired anchor".into());
        }
        if b.fee < self.params.min_fee {
            return Err(format!("fee below minimum {}", self.params.min_fee));
        }
        let sh = b.sighash(&self.chain_id, kind, extra);
        if !self.sig_ok(&b.binding_pk, &sh, &b.binding_sig) {
            return Err("bad binding signature".into());
        }
        let Some(proof_kind) = proof_kind else {
            return Err(format!("unsupported proof system {}", b.proof.system));
        };
        if b.proof.bytes.len() > MAX_PROOF_BYTES {
            return Err("proof too large".into());
        }
        // real Winterfell STARK verification (range + balance + output-commitment opening,
        // bound to the full statement incl. the binding key that signs the tx sighash)
        if !stark_verified(proof_kind, b) {
            return Err("STARK proof verification failed".into());
        }
        if (self.shielded_pool as u128) < b.fee as u128 + b.public_out as u128 {
            return Err("shielded pool underflow (would indicate counterfeiting)".into());
        }
        Ok(())
    }

    fn apply_bundle(&mut self, b: &ShieldedBundle, proposer: u32) {
        for nf in &b.nullifiers {
            self.nullifiers.insert(*nf);
        }
        for o in &b.outputs {
            self.tree.append(o.cm);
        }
        self.shielded_pool -= b.fee + b.public_out;
        self.credit_fee(proposer, b.fee);
    }

    pub(crate) fn credit_fee(&mut self, proposer: u32, fee: u64) {
        if let Some(v) = self.validators.get(proposer as usize) {
            let id = veylon_crypto::hash::from_hex32(&v.account_id).expect("hex");
            self.accounts.entry(id).or_default().available += fee;
        } else {
            self.reward_reserve += fee;
        }
        self.total_fees += fee;
    }

    /// Test-chain gate for locking public VEY and paying it back. Mainnet never enters.
    fn l2_exit_open(&self) -> Result<(), String> {
        if self.pow.is_none() {
            return Err("L2 lock and exit exist only on the PoW chains".into());
        }
        if !is_test_chain(&self.chain_id) || self.chain_id.contains("mainnet") {
            return Err("L2 lock and exit run only on a test chain".into());
        }
        Ok(())
    }

    /// Take `debit + fee` from a public account and give the fee to the block. Checks happen first.
    fn charge_public(&mut self, id: H256, debit: u64, fee: u64, nonce: u64) -> Result<(), String> {
        if fee < self.params.min_fee {
            return Err(format!("fee must be >= {}", self.params.min_fee));
        }
        let acc = self.accounts.get(&id).cloned().unwrap_or_default();
        if nonce != acc.nonce {
            return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
        }
        let need = debit.checked_add(fee).ok_or("overflow")?;
        if acc.available < need {
            return Err(format!("insufficient balance {need}"));
        }
        let a = self.accounts.entry(id).or_default();
        a.available -= need;
        a.nonce += 1;
        self.credit_fee(u32::MAX, fee);
        Ok(())
    }

    /// Remember an L2 commit's data hash. A deposit inside a real batch marks that lock credited.
    fn note_l2_data(&mut self, rollup: u32, data: &[u8]) {
        let da = to_hex(&veylon_crypto::hash::hash("veylon.l2.data.v0", &[data]));
        if !self.l2_da.iter().any(|(r, h)| *r == rollup && h == &da) {
            self.l2_da.push((rollup, da));
        }
        let Ok(batch) = veylon_l2rollup::Batch::decode(data) else { return };
        if batch.rollup != rollup {
            return;
        }
        for tx in &batch.txs {
            if tx.kind == veylon_l2rollup::TX_TRANSFER || tx.kind == veylon_l2rollup::TX_WITHDRAW {
                self.l2_moved.insert(format!("{rollup}:{}", to_hex(&tx.from_account())));
            }
            if tx.kind != veylon_l2rollup::TX_DEPOSIT {
                continue;
            }
            let Some(lock) = self.l2_locks.get_mut(&to_hex(&tx.to)) else { continue };
            if lock.closed || lock.rollup != rollup || lock.amount != tx.amount || lock.account != tx.from_account() {
                continue;
            }
            lock.credited = true;
        }
    }

    fn da_known(&self, rollup: u32, blob: &[u8]) -> Result<String, String> {
        if blob.len() > L2_MAX_DATA {
            return Err(format!("L2 data blob is {} bytes; L1 allows at most {L2_MAX_DATA}", blob.len()));
        }
        let da = to_hex(&veylon_crypto::hash::hash("veylon.l2.data.v0", &[blob]));
        if self.l2_da.iter().any(|(r, h)| *r == rollup && h == &da) {
            Ok(da)
        } else {
            Err("that L2 batch is not anchored on this chain".into())
        }
    }

    /// Validate then apply a tx. On error the state is unchanged.
    pub fn apply_tx(&mut self, tx: &Tx, proposer: u32) -> Result<(), String> {
        let pow = self.pow.is_some();
        match tx {
            Tx::Stake { .. } | Tx::Unstake { .. } | Tx::RegisterValidator { .. } | Tx::GovPropose { .. } | Tx::GovVote { .. } | Tx::Unjail { .. } | Tx::Evidence { .. } if pow => {
                return Err("no staking/validators on the PoW chain".into());
            }
            Tx::TokenCreate { .. } | Tx::TokenTransfer { .. } | Tx::L2Commit { .. } | Tx::KeyMigrate { .. } if !pow => {
                return Err("tokens / L2 commits exist only on testnet-v2 (PoW)".into());
            }
            _ => {}
        }
        let shielded_ok = self.pow.as_ref().map(|p| p.shielded_enabled).unwrap_or(true);
        if !shielded_ok && tx.bundle().is_some() {
            return Err(format!("{} transactions are DISABLED on this network: shielded proofs are not final yet (re-enabled by a QIP once real STARK proofs ship); use a transparent transfer", tx.kind()));
        }
        match tx {
            Tx::Coinbase { .. } => return Err("coinbase is only valid as the last tx of a PoW block".into()),
            Tx::EvmDeploy { .. } | Tx::EvmCall { .. } | Tx::BridgeDeposit { .. } | Tx::BridgeWithdraw { .. } | Tx::BridgeRelease { .. } | Tx::BridgeForcedExit { .. } | Tx::HtlcCreate { .. } | Tx::HtlcClaim { .. } | Tx::HtlcRefund { .. } => {
                if !pow {
                    return Err("EVM / bridge / HTLC transactions exist only on the PoW chains".into());
                }
                self.apply_xchain(tx)?;
            }
            Tx::PoolCreate { .. } | Tx::PoolAdd { .. } | Tx::PoolRemove { .. } | Tx::PoolSwap { .. } | Tx::PoolLock { .. } | Tx::TokenLaunch { .. } | Tx::CurveCreate { .. } | Tx::CurveBuy { .. } | Tx::CurveSell { .. } => {
                if !pow {
                    return Err("the DEX exists only on the PoW chains".into());
                }
                self.apply_dex(tx)?;
            }
            Tx::VaultLock { .. } | Tx::VaultClaim { .. } | Tx::VaultExit { .. } => {
                if !pow {
                    return Err("staking exists only on the PoW chains".into());
                }
                self.apply_vault(tx)?;
            }
            Tx::HandleClaim { .. } | Tx::HandleUpdate { .. } => self.apply_handle(tx)?,
            Tx::MiningPool { .. } => self.apply_mining_pool(tx)?,
            Tx::PurseOpen { .. } | Tx::PurseRedeem { .. } | Tx::PurseClose { .. } => self.apply_purse(tx)?,
            Tx::TreasuryRelease { .. } | Tx::TreasuryFreeze { .. } | Tx::TreasuryPropose { .. } | Tx::TreasuryVote { .. } | Tx::TreasuryNode { .. } => {
                if !pow {
                    return Err("the treasury exists only on the PoW chains".into());
                }
                self.apply_treasury(tx)?;
                if !shielded_ok {
                    self.tree.append(veylon_crypto::hash::hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
                }
            }
            Tx::Transfer { from_pk, to, amount, fee, nonce, sig } => {
                if !pow {
                    return Err("transparent transfers exist only on the PoW chains".into());
                }
                let from = account_id(from_pk);
                if self.migrations.contains_key(&from) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                if *amount == 0 || *fee < self.params.min_fee {
                    return Err(format!("amount must be > 0 and fee >= {}", fmt_qvl(self.params.min_fee)));
                }
                let acc = self.accounts.get(&from).cloned().unwrap_or_default();
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
                }
                let need = amount.checked_add(*fee).ok_or("overflow")?;
                if acc.available < need {
                    return Err(format!("insufficient balance {} (need {})", fmt_qvl(acc.available), fmt_qvl(need)));
                }
                if !self.sig_ok(from_pk, &transfer_msg(&self.chain_id, from_pk, to, *amount, *fee, *nonce), sig) {
                    return Err("bad transfer signature".into());
                }
                let a = self.accounts.entry(from).or_default();
                a.available -= need;
                a.nonce += 1;
                let dest = self.resolve_account(to);
                self.accounts.entry(dest).or_default().available += amount;
                if treasury_active(&self.chain_id, self.height) && dest == treasury_id(&self.chain_id) {
                    self.treasury.donated += amount;
                }
                self.credit_fee(u32::MAX, *fee); // -> reserve, claimed by this block's coinbase
                // keep state-bound mining meaningful without shielded notes: commit every
                // transparent state change into the commitment tree
                if !shielded_ok {
                    self.tree.append(veylon_crypto::hash::hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
                }
            }
            Tx::DomainRegister { owner_pk, name, terms, price, fee, nonce, sig } => {
                if !pow {
                    return Err(".vey domains exist only on the PoW chains".into());
                }
                let label = normalize_domain(name)?;
                if &label != name {
                    return Err(format!("domain must be sent in canonical form '{label}'"));
                }
                domain_label_check(&self.chain_id, self.height, &label)?;
                let flex = domain_flex_active(&self.chain_id, self.height);
                let Some(expected) = domain_price_at(&self.chain_id, self.height, &label, *terms) else {
                    return Err(domain_terms_hint(&self.chain_id, self.height));
                };
                if *price != expected {
                    let what = match (flex, *terms) {
                        (true, DOMAIN_FOREVER) => "forever".to_string(),
                        (true, d) => format!("{d} day(s)"),
                        (false, t) => format!("{t} term(s)"),
                    };
                    return Err(format!("price must be exactly {} for {what} of '{label}.vey'", fmt_qvl(expected)));
                }
                if *fee < self.params.min_fee {
                    return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
                }
                let owner = account_id(owner_pk);
                if self.migrations.contains_key(&owner) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let acc = self.accounts.get(&owner).cloned().unwrap_or_default();
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
                }
                let need = price.checked_add(*fee).ok_or("overflow")?;
                if acc.available < need {
                    return Err(format!("insufficient balance {} (need {})", fmt_qvl(acc.available), fmt_qvl(need)));
                }
                // flex: `terms` counts days (blocks per day from the chain's target block time)
                let day_blocks = 86_400_000 / self.params.block_time_ms.max(1);
                let forever = flex && *terms == DOMAIN_FOREVER;
                let (add, max_life) = if flex {
                    (day_blocks.max(1) * *terms as u64, day_blocks.max(1) * DOMAIN_FLEX_MAX_DAYS as u64)
                } else {
                    (DOMAIN_TERM_BLOCKS * *terms as u64, DOMAIN_TERM_BLOCKS * DOMAIN_MAX_TERMS as u64)
                };
                let owner_hex = to_hex(&owner);
                let (burn, to_vault, to_reserve) = domain_split(&self.chain_id, self.height, *price);
                let v2 = domain_v2_active(&self.chain_id, self.height);
                let existing = self.domains.get(&label).filter(|r| {
                    r.expires_at_height > self.height || domain_held_until(&self.chain_id, self.height, self.params.block_time_ms, r.expires_at_height) > self.height
                });
                let fresh = existing.is_none();
                let rec = match existing {
                    Some(r) => {
                        let held = r.expires_at_height <= self.height;
                        let ours = r.owner == owner_hex || (v2 && self.domain_owner_now(r) == Some(owner));
                        if !ours {
                            return Err(if held {
                                format!("'{label}.vey' expired and is held for its previous owner until block {}", domain_held_until(&self.chain_id, self.height, self.params.block_time_ms, r.expires_at_height))
                            } else {
                                format!("'{label}.vey' is already registered until block {}", r.expires_at_height)
                            });
                        }
                        if r.expires_at_height == DOMAIN_NEVER_EXPIRES {
                            return Err(format!("'{label}.vey' is already registered forever"));
                        }
                        // a late renewal (grace period) is paid from now, not from the old expiry
                        let new_exp = if forever { DOMAIN_NEVER_EXPIRES } else { r.expires_at_height.max(self.height) + add };
                        if !forever && new_exp - self.height > max_life {
                            return Err(if flex {
                                format!("renewal would exceed the max lifetime of {DOMAIN_FLEX_MAX_DAYS} days (choose forever instead)")
                            } else {
                                format!("renewal would exceed the max lifetime of {DOMAIN_MAX_TERMS} terms")
                            });
                        }
                        DomainRecord { owner: owner_hex, expires_at_height: new_exp, renewals: r.renewals + 1, total_paid: r.total_paid + price, total_burned: r.total_burned + burn, ..r.clone() }
                    }
                    _ => DomainRecord {
                        name: format!("{label}{DOMAIN_SUFFIX}"),
                        owner: owner_hex,
                        registered_height: self.height,
                        expires_at_height: if forever { DOMAIN_NEVER_EXPIRES } else { self.height + add },
                        renewals: 0,
                        total_paid: *price,
                        total_burned: burn,
                    },
                };
                if !self.sig_ok(owner_pk, &domain_msg(&self.chain_id, owner_pk, name, *terms, *price, *fee, *nonce), sig) {
                    return Err("bad domain signature".into());
                }
                let a = self.accounts.entry(owner).or_default();
                a.available -= need;
                a.nonce += 1;
                self.total_burned += burn;
                self.reward_reserve += to_reserve;
                if to_vault > 0 || treasury_active(&self.chain_id, self.height) {
                    self.accounts.entry(treasury_id(&self.chain_id)).or_default().available += to_vault;
                    self.treasury.domain_in += to_vault;
                    self.treasury.domain_payments += 1;
                }
                self.credit_fee(u32::MAX, *fee); // -> reserve, claimed by this block's coinbase
                if v2 && fresh {
                    // a new owner does not inherit what the previous one opened under the name
                    let under = format!(".{label}");
                    self.domains.retain(|k, _| !k.ends_with(&under));
                }
                self.domains.insert(label, rec);
                if !shielded_ok {
                    self.tree.append(veylon_crypto::hash::hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
                }
            }
            Tx::DomainSubdomain { owner_pk, parent, label, target, fee, nonce, sig } => {
                if !pow || !domain_v2_active(&self.chain_id, self.height) {
                    return Err("names under a name are not active on this network".into());
                }
                let parent_path = normalize_domain_path(parent)?;
                let child = normalize_domain(label)?;
                if &parent_path != parent || &child != label {
                    return Err("subdomain must be sent in canonical form".into());
                }
                let full = format!("{child}.{parent_path}");
                if full.split('.').count() > DOMAIN_MAX_DEPTH {
                    return Err(format!("a name may have at most {DOMAIN_MAX_DEPTH} parts before .vey"));
                }
                if *fee < self.params.min_fee {
                    return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
                }
                let signer = account_id(owner_pk);
                if self.migrations.contains_key(&signer) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let acc = self.accounts.get(&signer).cloned().unwrap_or_default();
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
                }
                if acc.available < *fee {
                    return Err(format!("insufficient balance {} (need {})", fmt_qvl(acc.available), fmt_qvl(*fee)));
                }
                let parent_view = self.domain_view(&parent_path);
                let owns_parent = parent_view.as_ref().and_then(|v| self.domain_owner_now(&v.record)) == Some(signer);
                let clear = *target == [0u8; 32];
                if clear {
                    let rec = self.domains.get(&full).ok_or_else(|| format!("'{full}.vey' is not open"))?;
                    if !owns_parent && self.domain_owner_now(rec) != Some(signer) {
                        return Err(format!("only the owner can remove '{full}.vey'"));
                    }
                } else {
                    if !parent_view.is_some_and(|v| v.active) {
                        return Err(format!("'{parent_path}.vey' is not active"));
                    }
                    if !owns_parent {
                        return Err(format!("only the owner of '{parent_path}.vey' can open a name under it"));
                    }
                    if !self.domains.contains_key(&full) {
                        let root = format!(".{}", parent_path.rsplit('.').next().unwrap_or(&parent_path));
                        if self.domains.keys().filter(|k| k.ends_with(&root)).count() >= DOMAIN_MAX_SUBDOMAINS {
                            return Err(format!("this name already has {DOMAIN_MAX_SUBDOMAINS} names under it"));
                        }
                    }
                }
                if !self.sig_ok(owner_pk, &domain_sub_msg(&self.chain_id, owner_pk, parent, label, target, *fee, *nonce), sig) {
                    return Err("bad subdomain signature".into());
                }
                let a = self.accounts.entry(signer).or_default();
                a.available -= fee;
                a.nonce += 1;
                self.credit_fee(u32::MAX, *fee);
                if clear {
                    // whatever hangs under a removed name goes with it
                    let under = format!(".{full}");
                    self.domains.retain(|k, _| *k != full && !k.ends_with(&under));
                } else {
                    self.domains.insert(
                        full.clone(),
                        DomainRecord {
                            name: format!("{full}{DOMAIN_SUFFIX}"),
                            owner: to_hex(target),
                            registered_height: self.height,
                            // no clock of its own: it lives while every name above it lives
                            expires_at_height: DOMAIN_NEVER_EXPIRES,
                            renewals: 0,
                            total_paid: 0,
                            total_burned: 0,
                        },
                    );
                }
                if !shielded_ok {
                    self.tree.append(veylon_crypto::hash::hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
                }
            }
            Tx::TokenCreate { bundle, creator_pk, symbol, name, decimals, supply, sig } => {
                if bundle.public_out != 0 {
                    return Err("token tx bundle must have public_out = 0".into());
                }
                let fees = fee_schedule(&self.chain_id);
                if bundle.fee < fees.token_create_fee {
                    return Err(format!("token creation fee must be >= {}", fmt_qvl(fees.token_create_fee)));
                }
                if symbol.is_empty() || symbol.len() > 12 || !symbol.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                    return Err("symbol: 1-12 chars A-Z 0-9".into());
                }
                if name.is_empty() || name.len() > 64 || *decimals > 18 || *supply == 0 {
                    return Err("bad name, decimals (<= 18) or supply (> 0)".into());
                }
                if self.migrations.contains_key(&account_id(creator_pk)) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let extra = token_create_extra(creator_pk, symbol, name, *decimals, *supply);
                self.check_bundle(bundle, "token_create", &extra)?;
                if !self.sig_ok(creator_pk, &bundle.sighash(&self.chain_id, "token_create", &extra), sig) {
                    return Err("bad creator signature".into());
                }
                let id = token_id(creator_pk, symbol, &bundle.nullifiers[0]);
                let acc = account_id(creator_pk);
                self.apply_bundle(bundle, proposer);
                // Half of the creation fee leaves the reserve for good: before the treasury it is burned,
                // from the treasury's activation on `burn_or_keep` sends it to the Genesis Treasury.
                // The other half stays for the miner of the block (unchanged consensus rule).
                let burn = fees.token_create_burn.min(self.reward_reserve);
                self.reward_reserve -= burn;
                self.burn_or_keep(burn);
                self.tokens.insert(id, TokenInfo { id: to_hex(&id), symbol: symbol.clone(), name: name.clone(), decimals: *decimals, supply: *supply, creator: to_hex(&acc), created_height: self.height });
                self.token_balances.insert((id, acc), *supply);
            }
            Tx::TokenTransfer { bundle, from_pk, token, to, amount, sig } => {
                if bundle.public_out != 0 {
                    return Err("token tx bundle must have public_out = 0".into());
                }
                if !self.tokens.contains_key(token) {
                    return Err("unknown token".into());
                }
                let from = account_id(from_pk);
                if self.migrations.contains_key(&from) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let to_resolved = self.resolve_account(to);
                let bal = self.token_balances.get(&(*token, from)).copied().unwrap_or(0);
                if *amount == 0 || *amount > bal {
                    return Err(format!("insufficient token balance {bal}"));
                }
                let extra = token_transfer_extra(from_pk, token, to, *amount);
                self.check_bundle(bundle, "token_transfer", &extra)?;
                if !self.sig_ok(from_pk, &bundle.sighash(&self.chain_id, "token_transfer", &extra), sig) {
                    return Err("bad sender signature".into());
                }
                self.apply_bundle(bundle, proposer);
                if bal == *amount {
                    self.token_balances.remove(&(*token, from));
                } else {
                    self.token_balances.insert((*token, from), bal - amount);
                }
                // tokens sent to a migrated account land on its new key
                *self.token_balances.entry((*token, to_resolved)).or_default() += amount;
            }
            Tx::KeyMigrate { bundle, old_pk, new_pk, sig_old, sig_new } => {
                use veylon_crypto::agility::key_alg;
                if bundle.public_out != 0 {
                    return Err("key-migrate bundle must have public_out = 0".into());
                }
                let (Some(old_alg), Some(new_alg)) = (key_alg(old_pk), key_alg(new_pk)) else {
                    return Err("malformed or unknown key encoding".into());
                };
                let (old, new) = (account_id(old_pk), account_id(new_pk));
                if old == new || old_alg == new_alg {
                    return Err("migration must move to a key of a different algorithm".into());
                }
                if self.migrations.contains_key(&old) {
                    return Err("account already migrated".into());
                }
                if self.migrations.contains_key(&new) || self.migrations.values().any(|v| *v == new) {
                    return Err("target key is already used by a migration".into());
                }
                if self.alg_status(new_alg) != AlgStatus::Active {
                    return Err(format!("{} is not active (needs miner activation, or is being sunset)", new_alg.info().name));
                }
                match self.alg_status(old_alg) {
                    AlgStatus::Active | AlgStatus::Migrating { .. } => {}
                    AlgStatus::Retired => {
                        return Err(format!("{} is retired: moving these funds needs a hash-based proof of ownership (QIP-0013, not implemented yet)", old_alg.info().name))
                    }
                    AlgStatus::Disabled => return Err("old key algorithm not enabled".into()),
                }
                let extra = key_migrate_extra(old_pk, new_pk);
                self.check_bundle(bundle, "key_migrate", &extra)?;
                let sh = bundle.sighash(&self.chain_id, "key_migrate", &extra);
                if !self.sig_ok(old_pk, &sh, sig_old) {
                    return Err("bad signature by the old key".into());
                }
                if !self.sig_ok(new_pk, &sh, sig_new) {
                    return Err("bad signature by the new key (proves the new key is controlled)".into());
                }
                self.apply_bundle(bundle, proposer);
                let moved: Vec<(H256, u64)> = self.token_balances.iter().filter(|((_, a), _)| *a == old).map(|((t, _), b)| (*t, *b)).collect();
                for (t, b) in moved {
                    self.token_balances.remove(&(t, old));
                    *self.token_balances.entry((t, new)).or_default() += b;
                }
                let moved_sh: Vec<(H256, u64)> = self.dex_shares.iter().filter(|((_, a), _)| *a == old).map(|((t, _), b)| (*t, *b)).collect();
                for (t, b) in moved_sh {
                    self.dex_shares.remove(&(t, old));
                    *self.dex_shares.entry((t, new)).or_default() += b;
                }
                let moved_lk: Vec<(H256, (u64, u64))> = self.dex_lp_locks.iter().filter(|((_, a), _)| *a == old).map(|((t, _), v)| (*t, *v)).collect();
                for (t, (n, until)) in moved_lk {
                    self.dex_lp_locks.remove(&(t, old));
                    let e = self.dex_lp_locks.entry((t, new)).or_insert((0, 0));
                    e.0 += n;
                    e.1 = e.1.max(until);
                }
                for p in self.vault.positions.values_mut().filter(|p| p.owner == old) {
                    p.owner = new;
                }
                let (oh, nh) = (to_hex(&old), to_hex(&new));
                for t in self.tokens.values_mut() {
                    if t.creator == oh {
                        t.creator = nh.clone();
                    }
                }
                for r in self.rollups.values_mut() {
                    if r.sequencer == oh {
                        r.sequencer = nh.clone();
                    }
                }
                self.migrations.insert(old, new);
            }
            Tx::L2Commit { bundle, rollup, l2_height, state_root, data, sequencer_pk, sig } => {
                if bundle.public_out != 0 {
                    return Err("L2 commit bundle must have public_out = 0".into());
                }
                if data.len() > L2_MAX_DATA {
                    return Err(format!("DA blob > {L2_MAX_DATA} bytes"));
                }
                let need = self.params.min_fee + data.len() as u64 * L2_FEE_PER_BYTE;
                if bundle.fee < need {
                    return Err(format!("L2 commit fee must be >= {need} base units"));
                }
                if self.migrations.contains_key(&account_id(sequencer_pk)) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let seq = to_hex(&account_id(sequencer_pk));
                if let Some(r) = self.rollups.get(rollup) {
                    if r.sequencer != seq {
                        return Err("wrong sequencer for this rollup".into());
                    }
                    if *l2_height <= r.l2_height {
                        return Err("l2_height must increase".into());
                    }
                }
                let extra = l2_extra(sequencer_pk, *rollup, *l2_height, state_root, data);
                self.check_bundle(bundle, "l2_commit", &extra)?;
                if !self.sig_ok(sequencer_pk, &bundle.sighash(&self.chain_id, "l2_commit", &extra), sig) {
                    return Err("bad sequencer signature".into());
                }
                self.apply_bundle(bundle, proposer);
                let h = self.height;
                let r = self.rollups.entry(*rollup).or_insert_with(|| RollupInfo {
                    rollup: *rollup, sequencer: seq.clone(), l2_height: 0, state_root: String::new(), da_hash: String::new(), data_bytes_total: 0, commits: 0, last_l1_height: 0,
                });
                r.l2_height = *l2_height;
                r.state_root = to_hex(state_root);
                r.da_hash = to_hex(&veylon_crypto::hash::hash("veylon.l2.data.v0", &[data]));
                r.data_bytes_total += data.len() as u64;
                r.commits += 1;
                r.last_l1_height = h;
                self.note_l2_data(*rollup, data);
            }
            Tx::Shielded { bundle } => {
                if bundle.public_out != 0 {
                    return Err("shielded tx must have public_out = 0".into());
                }
                self.check_bundle(bundle, "shielded", &[])?;
                self.apply_bundle(bundle, proposer);
            }
            Tx::Unshield { bundle, to } => {
                if !pow {
                    return Err("unshield exists only on the PoW chains (use Withdraw/Stake on the PoS chain)".into());
                }
                if bundle.public_out == 0 {
                    return Err("unshield amount must be > 0".into());
                }
                self.check_bundle(bundle, "unshield", &unshield_extra(to))?;
                let dest = self.resolve_account(to);
                let amt = bundle.public_out;
                self.apply_bundle(bundle, proposer);
                self.accounts.entry(dest).or_default().available += amt;
            }
            Tx::Stake { bundle, account_pk, validator, account_sig } => {
                let extra = stake_extra(account_pk, *validator);
                if bundle.public_out == 0 {
                    return Err("stake amount must be > 0".into());
                }
                let v = self.validators.get(*validator as usize).ok_or("unknown validator")?;
                if v.jailed {
                    return Err("validator is jailed".into());
                }
                self.check_bundle(bundle, "stake", &extra)?;
                if !verify(account_pk, &bundle.sighash(&self.chain_id, "stake", &extra), account_sig) {
                    return Err("bad account signature".into());
                }
                let id = account_id(account_pk);
                let amt = bundle.public_out;
                self.apply_bundle(bundle, proposer);
                self.accounts.entry(id).or_default();
                *self.delegations.entry((id, *validator)).or_default() += amt;
                self.validators[*validator as usize].total_stake += amt;
            }
            Tx::Unstake { account_pk, validator, amount, nonce, sig } => {
                let id = account_id(account_pk);
                let acc = self.accounts.get(&id).ok_or("unknown account")?;
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce (expected {})", acc.nonce));
                }
                if !verify(account_pk, &unstake_msg(&self.chain_id, account_pk, *validator, *amount, *nonce), sig) {
                    return Err("bad signature".into());
                }
                let d = self.delegations.get(&(id, *validator)).copied().unwrap_or(0);
                if *amount == 0 || *amount > d {
                    return Err(format!("cannot unstake {amount}, delegated {d}"));
                }
                if d == *amount {
                    self.delegations.remove(&(id, *validator));
                } else {
                    self.delegations.insert((id, *validator), d - amount);
                }
                self.validators[*validator as usize].total_stake -= amount;
                self.accounts.get_mut(&id).unwrap().nonce += 1;
                let rel = self.height + self.params.unbonding_blocks;
                self.unbonding.push((id, *validator, *amount, rel));
            }
            Tx::Withdraw { account_pk, amount, output, inner, nonce, sig } => {
                let id = account_id(account_pk);
                let acc = self.accounts.get(&id).ok_or("unknown account")?;
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce (expected {})", acc.nonce));
                }
                if *amount == 0 {
                    return Err("amount must be > 0".into());
                }
                if commitment_from_inner(*amount, inner) != output.cm {
                    return Err("output commitment does not open to amount".into());
                }
                if !verify(account_pk, &withdraw_msg(&self.chain_id, account_pk, *amount, output, inner, *nonce), sig) {
                    return Err("bad signature".into());
                }
                let w = acc.withdrawable(self.height);
                if *amount > w {
                    return Err(format!("insufficient withdrawable balance {w}"));
                }
                let acc = self.accounts.get_mut(&id).unwrap();
                let from_avail = (*amount).min(acc.available);
                acc.available -= from_avail;
                acc.vesting_claimed += amount - from_avail;
                acc.nonce += 1;
                self.shielded_pool += amount;
                self.tree.append(output.cm);
            }
            Tx::Evidence { a, b } => {
                if a.voter != b.voter || a.view != b.view || a.block_hash == b.block_hash {
                    return Err("not an equivocation".into());
                }
                let v = self.validators.get(a.voter as usize).ok_or("unknown validator")?;
                if self.slashed.contains(&(a.voter, a.view)) {
                    return Err("already slashed for this view".into());
                }
                for x in [a, b] {
                    if !verify(&v.pk, &vote_msg(&self.chain_id, x.view, &x.block_hash), &x.sig) {
                        return Err("bad vote signature in evidence".into());
                    }
                }
                self.slash(a.voter, a.view);
            }
            Tx::RegisterValidator { pk, name, commission_bps, sig } => {
                if self.validators.iter().any(|v| &v.pk == pk) {
                    return Err("validator key already registered".into());
                }
                if *commission_bps > 10_000 || name.is_empty() || name.len() > 64 {
                    return Err("bad commission or name".into());
                }
                if !verify(pk, &register_msg(&self.chain_id, pk, name, *commission_bps), sig) {
                    return Err("bad signature".into());
                }
                let id = account_id(pk);
                let index = self.validators.len() as u32;
                self.validators.push(ValidatorState {
                    index,
                    name: name.clone(),
                    pk: pk.clone(),
                    account_id: to_hex(&id),
                    commission_bps: *commission_bps,
                    total_stake: 0,
                    jailed: false,
                    jail_reason: String::new(),
                    jailed_until: 0,
                    last_active: 0,
                });
                self.accounts.entry(id).or_default().label = format!("validator {name}");
            }
            Tx::GovPropose { validator, target_version, activation_height, sig } => {
                if !self.validator_in_active_set(*validator) {
                    return Err("proposer is not an active validator".into());
                }
                if *target_version <= self.protocol_version {
                    return Err("target version must be higher than current".into());
                }
                if *activation_height < self.height + self.params.gov_min_delay {
                    return Err(format!("activation height must be >= {}", self.height + self.params.gov_min_delay));
                }
                if self.scheduled_upgrade.is_some() || self.proposals.iter().any(|p| p.status == "voting") {
                    return Err("another upgrade is pending".into());
                }
                let pk = &self.validators[*validator as usize].pk;
                if !verify(pk, &gov_propose_msg(&self.chain_id, *validator, *target_version, *activation_height), sig) {
                    return Err("bad signature".into());
                }
                let id = self.proposals.len();
                self.proposals.push(UpgradeProposal {
                    id: id as u64,
                    proposer: *validator,
                    target_version: *target_version,
                    activation_height: *activation_height,
                    approvals: vec![*validator],
                    status: "voting".into(),
                    submitted_height: self.height,
                });
                self.tally(id);
            }
            Tx::Unjail { validator, sig } => {
                if self.protocol_version < 3 {
                    return Err("unjail requires protocol v3".into());
                }
                let v = self.validators.get(*validator as usize).ok_or("unknown validator")?;
                if !v.jailed {
                    return Err("validator is not jailed".into());
                }
                if v.jail_reason != "downtime" {
                    return Err("only downtime jailing can be undone (double-signing is permanent)".into());
                }
                if self.height < v.jailed_until {
                    return Err(format!("still jailed until height {}", v.jailed_until));
                }
                if !verify(&v.pk, &unjail_msg(&self.chain_id, *validator), sig) {
                    return Err("bad signature".into());
                }
                let h = self.height;
                let v = &mut self.validators[*validator as usize];
                v.jailed = false;
                v.jail_reason.clear();
                v.last_active = h;
            }
            Tx::L2Deposit { from_pk, rollup, amount, fee, nonce, sig } => {
                self.l2_exit_open()?;
                if *amount == 0 {
                    return Err("amount must be above 0".into());
                }
                let id = account_id(from_pk);
                if self.migrations.contains_key(&id) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                let _ = self.l2_locked.checked_add(*amount).ok_or("L2 escrow overflow")?;
                let sighash = tx.account_sighash(&self.chain_id).ok_or("not an account-signed tx")?;
                if !self.sig_ok(from_pk, &sighash, sig) {
                    return Err("bad signature".into());
                }
                self.charge_public(id, *amount, *fee, *nonce)?;
                self.l2_locked += amount;
                self.l2_locks.insert(to_hex(&tx.hash()), L2Lock { rollup: *rollup, account: id, amount: *amount, credited: false, closed: false, refunded: false });
            }
            Tx::L2DepositRefund { from_pk, lock, fee, nonce, sig } => {
                self.l2_exit_open()?;
                let id = account_id(from_pk);
                let key = to_hex(lock);
                let rec = self.l2_locks.get(&key).ok_or("unknown lock")?;
                if rec.account != id {
                    return Err("only the account that locked can take it back".into());
                }
                if rec.closed {
                    return Err("lock is already closed".into());
                }
                if rec.credited {
                    let moved_key = format!("{}:{}", rec.rollup, to_hex(&id));
                    if self.l2_moved.contains(&moved_key) {
                        return Err("this lock was moved on the fast lane, so a silence exit cannot pay it back. It comes back only with a withdrawal batch".into());
                    }
                    let last = self.rollups.get(&rec.rollup).map(|r| r.last_l1_height).unwrap_or(0);
                    if self.height < last.saturating_add(veylon_types::L2_HALT_BLOCKS) {
                        return Err("the lock is already in an anchored L2 batch; withdraw it there and claim it".into());
                    }
                }
                let amount = rec.amount;
                let sighash = tx.account_sighash(&self.chain_id).ok_or("not an account-signed tx")?;
                if !self.sig_ok(from_pk, &sighash, sig) {
                    return Err("bad signature".into());
                }
                self.charge_public(id, 0, *fee, *nonce)?;
                self.l2_locked -= amount;
                self.accounts.get_mut(&id).unwrap().available += amount;
                let rec = self.l2_locks.get_mut(&key).unwrap();
                rec.closed = true;
                rec.refunded = true;
            }
            Tx::L2ExitClaim { from_pk, lock, withdraw_blob, fee, nonce, sig } => {
                self.l2_exit_open()?;
                let id = account_id(from_pk);
                let key = to_hex(lock);
                let rec = self.l2_locks.get(&key).cloned().ok_or("unknown lock")?;
                if rec.account != id {
                    return Err("only the account that locked can take it back".into());
                }
                if rec.closed {
                    return Err("lock is already closed".into());
                }
                if !rec.credited {
                    return Err("the lock is not in an anchored L2 batch yet".into());
                }
                let da = self.da_known(rec.rollup, withdraw_blob)?;
                let batch = veylon_l2rollup::Batch::decode(withdraw_blob).map_err(|_| "the anchored data is not an L2 batch".to_string())?;
                if batch.rollup != rec.rollup {
                    return Err("the batch is for another rollup".into());
                }
                let pays = batch.txs.iter().filter(|t| t.kind == veylon_l2rollup::TX_WITHDRAW && t.amount == rec.amount && t.from_account() == id).count();
                if pays == 0 {
                    return Err("the anchored batch has no matching withdrawal".into());
                }
                let use_key = format!("{da}:{}:{}", to_hex(&id), rec.amount);
                let used = self.l2_exit_used.get(&use_key).copied().unwrap_or(0);
                if used as usize >= pays {
                    return Err("this withdrawal was already paid".into());
                }
                let sighash = tx.account_sighash(&self.chain_id).ok_or("not an account-signed tx")?;
                if !self.sig_ok(from_pk, &sighash, sig) {
                    return Err("bad signature".into());
                }
                self.charge_public(id, 0, *fee, *nonce)?;
                self.l2_locked -= rec.amount;
                self.accounts.get_mut(&id).unwrap().available += rec.amount;
                self.l2_locks.get_mut(&key).unwrap().closed = true;
                *self.l2_exit_used.entry(use_key).or_default() += 1;
            }
            Tx::GovVote { validator, proposal_id, sig } => {
                let p = self.proposals.get(*proposal_id as usize).ok_or("unknown proposal")?;
                if p.status != "voting" {
                    return Err(format!("proposal is {}", p.status));
                }
                if p.activation_height <= self.height {
                    return Err("proposal expired".into());
                }
                if p.approvals.contains(validator) {
                    return Err("already voted".into());
                }
                if !self.validator_in_active_set(*validator) {
                    return Err("voter is not an active validator".into());
                }
                let pk = &self.validators[*validator as usize].pk;
                if !verify(pk, &gov_vote_msg(&self.chain_id, *validator, *proposal_id), sig) {
                    return Err("bad signature".into());
                }
                self.proposals[*proposal_id as usize].approvals.push(*validator);
                self.tally(*proposal_id as usize);
            }
        }
        Ok(())
    }

    /// Slash `slash_bps` of all stake (bonded + unbonding) delegated to `val`; jail it.
    /// Slashed funds return to the reward reserve (supply stays fixed).
    pub fn slash(&mut self, val: u32, view: u64) {
        let total_cut = self.cut_stake(val, self.params.slash_bps);
        let vs = &mut self.validators[val as usize];
        vs.jailed = true;
        vs.jail_reason = "double-sign".into();
        self.reward_reserve += total_cut;
        self.slashed.insert((val, view));
    }

    /// Remove `bps` of all stake (bonded + unbonding) delegated to `val`; returns the amount cut
    /// (the caller moves it to the reward reserve, so supply stays fixed).
    fn cut_stake(&mut self, val: u32, bps: u64) -> u64 {
        let bps = bps as u128;
        let mut total_cut = 0u64;
        for ((_, v), amt) in self.delegations.iter_mut() {
            if *v == val {
                let cut = (*amt as u128 * bps / 10_000) as u64;
                *amt -= cut;
                total_cut += cut;
            }
        }
        let bonded_cut = total_cut;
        for u in self.unbonding.iter_mut() {
            if u.1 == val {
                let cut = (u.2 as u128 * bps / 10_000) as u64;
                u.2 -= cut;
                total_cut += cut;
            }
        }
        self.validators[val as usize].total_stake -= bonded_cut;
        total_cut
    }

    /// End-of-block: release matured unbondings, pay staking rewards, record anchor.
    pub fn end_block(&mut self) {
        let h = self.height;
        let mut keep = vec![];
        for u in std::mem::take(&mut self.unbonding) {
            if u.3 <= h {
                self.accounts.entry(u.0).or_default().available += u.2;
            } else {
                keep.push(u);
            }
        }
        self.unbonding = keep;

        let reward = self.reward_reserve / self.params.reward_divisor.max(1);
        let active_ids: HashSet<u32> = self.active_set_for_height(h).iter().map(|x| x.0).collect();
        let total: u128 = self
            .validators
            .iter()
            .filter(|v| !v.jailed && active_ids.contains(&v.index))
            .map(|v| v.total_stake as u128)
            .sum();
        if reward > 0 && total > 0 {
            let mut paid = 0u64;
            let mut credits: Vec<(H256, u64)> = vec![];
            let active: HashSet<u32> = self.active_set_for_height(h).iter().map(|x| x.0).collect();
            for v in self.validators.iter().filter(|v| !v.jailed && v.total_stake > 0 && active.contains(&v.index)) {
                let vr = (reward as u128 * v.total_stake as u128 / total) as u64;
                let commission = (vr as u128 * v.commission_bps as u128 / 10_000) as u64;
                let rest = vr - commission;
                let vacc = veylon_crypto::hash::from_hex32(&v.account_id).expect("hex");
                credits.push((vacc, commission));
                paid += commission;
                for ((acc, vi), amt) in self.delegations.iter() {
                    if *vi == v.index {
                        let d = (rest as u128 * *amt as u128 / v.total_stake as u128) as u64;
                        credits.push((*acc, d));
                        paid += d;
                    }
                }
            }
            for (acc, amt) in credits {
                self.accounts.entry(acc).or_default().available += amt;
            }
            self.reward_reserve -= paid;
            self.total_rewards_paid += paid;
        }
        // epoch boundary: fix the validator set for epoch e+2
        let l = self.params.epoch_length;
        if (h + 1).is_multiple_of(l) {
            let e = h / l;
            let next = self.compute_next_set();
            if self.rules().liveness_jailing {
                let start = (e + 2) * l;
                let cur: HashSet<u32> = self.active_set_for_height(h).iter().map(|x| x.0).collect();
                for (i, _) in &next {
                    if !cur.contains(i) {
                        let v = &mut self.validators[*i as usize];
                        v.last_active = v.last_active.max(start);
                    }
                }
            }
            self.active_sets.insert(e + 2, next);
            while self.active_sets.len() > 4 {
                let first = *self.active_sets.keys().next().unwrap();
                self.active_sets.remove(&first);
            }
        }
        // governance: activate scheduled upgrade for the next block
        if let Some((v, at)) = self.scheduled_upgrade {
            if h + 1 >= at {
                if v >= 3 && self.protocol_version < 3 {
                    self.liveness_since = h + 1;
                }
                self.protocol_version = v;
                self.scheduled_upgrade = None;
                for p in self.proposals.iter_mut().filter(|p| p.status == "approved") {
                    p.status = "activated".into();
                }
            }
        }
        for p in self.proposals.iter_mut().filter(|p| p.status == "voting" && p.activation_height <= h + 1) {
            p.status = "expired".into();
        }
        let root = self.tree.root();
        if self.anchors.back() != Some(&root) {
            self.anchors.push_back(root);
            while self.anchors.len() > ANCHOR_WINDOW {
                self.anchors.pop_front();
            }
        }
    }

    /// Apply a PoW block's transactions (header/PoW/difficulty are checked by the chain layer).
    /// Fees of the block's txs flow into the reserve and back out through the coinbase, which may
    /// mint at most `subsidy(height, reserve_before) + fees`.
    pub fn apply_pow_block(&mut self, block: &PowBlock) -> Result<(), String> {
        let pp = self.pow.clone().ok_or("not a PoW chain")?;
        let hd = &block.header;
        if hd.height != self.height + 1 {
            return Err(format!("expected height {}, got {}", self.height + 1, hd.height));
        }
        if hd.protocol_version() != self.protocol_version {
            return Err(format!("block protocol v{} but chain expects v{}", hd.protocol_version(), self.protocol_version));
        }
        if block.txs.is_empty() || block.txs.len() > self.params.max_block_txs as usize + 1 {
            return Err("bad tx count".into());
        }
        if hd.tx_root != tx_root(&block.txs) {
            return Err("tx_root mismatch".into());
        }
        // QIP-0029: an epoch block commits to the treasury figures as of the block before it
        let due = self.snapshot_due(hd.height);
        if let Some((snap, root)) = &due {
            let carries = matches!(block.txs.last(), Some(Tx::Coinbase { extra, .. }) if extra.starts_with(root));
            if !carries {
                return Err("the coinbase does not commit to this epoch's treasury snapshot".into());
            }
            self.treasury.snapshot = Some(snap.clone());
            self.treasury.snapshot_root = veylon_crypto::hash::to_hex(root);
        }
        let reserve_before = self.reward_reserve;
        self.height = hd.height;
        self.block_ts_ms = hd.timestamp_ms;
        let n = block.txs.len();
        let mut fees = 0u64;
        for (i, tx) in block.txs[..n - 1].iter().enumerate() {
            self.apply_tx(tx, u32::MAX).map_err(|e| format!("tx {i}: {e}"))?;
            fees += tx.miner_fee(&self.chain_id, self.height);
        }
        let Tx::Coinbase { height, outputs, extra, payouts } = &block.txs[n - 1] else { return Err("last tx must be the coinbase".into()) };
        let shielded_ok = pp.shielded_enabled;
        // fast payments: once the rule is active a shielded chain also accepts public payouts
        let public_ok = shielded_ok && veylon_types::fastpay::public_payout_active(&self.chain_id, hd.height);
        let count = if public_ok { outputs.len() + payouts.len() } else if shielded_ok { outputs.len() } else { payouts.len() };
        if *height != hd.height || count == 0 || count > MAX_COINBASE_OUTPUTS || extra.len() > 64 || (shielded_ok && !public_ok && !payouts.is_empty()) || (!shielded_ok && !outputs.is_empty()) {
            return Err("bad coinbase height or output count (or wrong output kind for this network)".into());
        }
        if extra.len() > 32 && self.deployment_active("qip-9001-rehearsal-dummy").is_some() {
            return Err("QIP-9001 (active): coinbase extra must be <= 32 bytes".into());
        }
        let max = veylon_pow::subsidy(&pp, hd.height, reserve_before) + fees;
        let mut sum = 0u64;
        for o in outputs {
            if o.amount == 0 || commitment_from_inner(o.amount, &o.inner) != o.output.cm {
                return Err("coinbase output does not open to its amount".into());
            }
            sum = sum.checked_add(o.amount).ok_or("overflow")?;
        }
        for p in payouts {
            if p.amount == 0 {
                return Err("zero payout".into());
            }
            sum = sum.checked_add(p.amount).ok_or("overflow")?;
        }
        if sum > max || sum > self.reward_reserve {
            return Err(format!("coinbase mints {sum} > allowed {max}"));
        }
        self.reward_reserve -= sum;
        self.total_mined += sum - fees.min(sum);
        for o in outputs {
            self.shielded_pool += o.amount;
            self.tree.append(o.output.cm);
        }
        for p in payouts {
            self.accounts.entry(p.account).or_default().available += p.amount;
            // on a shielded chain the tree holds note commitments only (wallets count them)
            if !shielded_ok {
                self.tree.append(veylon_crypto::hash::hash("veylon.transparent.coinbase.v1", &[&p.account, &p.amount.to_le_bytes(), &hd.height.to_le_bytes()]));
            }
        }
        self.step_vault();
        self.drain_treasury();
        self.step_treasury(&hrt_extra_yes(extra, due.is_some()));
        self.track_signals(hd, &pp);
        self.end_block();
        Ok(())
    }

    fn track_signals(&mut self, hd: &PowHeader, pp: &veylon_pow::PowParams) {
        for (bit, d) in self.deployments.iter() {
            if d.status == "started" && hd.signals(*bit) {
                *self.signal_counts.entry(*bit).or_default() += 1;
            }
        }
        let w = pp.signal_window.max(1);
        if hd.height.is_multiple_of(w) {
            for (bit, d) in self.deployments.iter_mut() {
                let count = self.signal_counts.get(bit).copied().unwrap_or(0);
                if step_deployment(d, count, hd.height, pp, later_timeout(&self.chain_id, *bit).unwrap_or(pp.signal_timeout_windows)) {
                    self.protocol_version = self.protocol_version.max(d.target_version);
                }
            }
            self.signal_counts.clear();
        }
        // modules added after launch appear exactly at their start block
        for l in later_deployments(&self.chain_id) {
            if hd.height == l.start_window * w {
                self.deployments.entry(l.bit).or_insert_with(|| l.started(w));
            }
        }
    }

    /// A snapshot written by an older release has no entry for a module added later. Its status
    /// depends only on block headers, so rebuild it from them (`headers` = blocks 1..=height).
    pub fn restore_later_deployments(&mut self, headers: &[PowHeader]) {
        let Some(pp) = self.pow.clone() else { return };
        let w = pp.signal_window.max(1);
        for l in later_deployments(&self.chain_id) {
            let start = l.start_window * w;
            if self.height < start || self.deployments.contains_key(&l.bit) {
                continue;
            }
            let (mut d, mut count) = (l.started(w), 0u64);
            for hd in headers.iter().filter(|hd| hd.height > start && hd.height <= self.height) {
                if d.status == "started" && hd.signals(l.bit) {
                    count += 1;
                }
                if hd.height.is_multiple_of(w) {
                    if step_deployment(&mut d, count, hd.height, &pp, l.timeout_windows) {
                        self.protocol_version = self.protocol_version.max(d.target_version);
                    }
                    count = 0;
                }
            }
            if count > 0 {
                self.signal_counts.insert(l.bit, count);
            }
            self.deployments.insert(l.bit, d);
        }
    }

    /// Bits a block mined by this software sets on its own: upgrading is how a miner agrees.
    pub fn auto_signal_bits(&self) -> u32 {
        later_deployments(&self.chain_id)
            .filter(|l| l.auto_signal && self.deployments.get(&l.bit).is_some_and(|d| d.status == "started"))
            .fold(0, |bits, l| bits | (1 << l.bit))
    }

    /// Zero-knowledge private payments (QIP-0043): valid once the miners' vote `shielded-zk` is
    /// active, and until the vote `shielded-zk-off` switches them off again.
    pub fn zk_active(&self) -> bool {
        self.pow.is_some() && self.deployment_active(veylon_types::zk::ZK_DEPLOYMENT).is_some() && self.deployment_active(veylon_types::zk::ZK_OFF_DEPLOYMENT).is_none()
    }

    pub(crate) fn deployment_active(&self, name: &str) -> Option<u64> {
        self.deployments.values().find(|d| d.name == name && d.status == "active").map(|d| d.since_height)
    }

    /// Consensus crypto policy: lifecycle of a signature algorithm at the current height.
    pub fn alg_status(&self, a: veylon_crypto::agility::AlgId) -> AlgStatus {
        let info = a.info();
        if !info.implemented {
            return AlgStatus::Disabled;
        }
        let on = info.genesis || alg_deployment(a).and_then(|n| self.deployment_active(n)).is_some();
        if !on {
            return AlgStatus::Disabled;
        }
        // a hybrid is retired as soon as either half is (conservative default)
        let sunset_of = |x| sunset_deployment(x).and_then(|n| self.deployment_active(n));
        let since = match a {
            veylon_crypto::agility::AlgId::HybridMlDsa65SlhDsa128s => {
                [veylon_crypto::agility::AlgId::MlDsa65, veylon_crypto::agility::AlgId::SlhDsaShake128s].into_iter().filter_map(sunset_of).min()
            }
            x => sunset_of(x),
        };
        match since {
            None => AlgStatus::Active,
            Some(h) => {
                let until = h + self.pow.as_ref().map(|p| p.sunset_migration_blocks).unwrap_or(u64::MAX / 4);
                if self.height < until { AlgStatus::Migrating { until } } else { AlgStatus::Retired }
            }
        }
    }

    /// Is this algorithm accepted for ordinary signatures right now? (Active or Migrating)
    pub fn alg_allowed(&self, a: veylon_crypto::agility::AlgId) -> bool {
        matches!(self.alg_status(a), AlgStatus::Active | AlgStatus::Migrating { .. })
    }

    /// Verify a tagged or legacy-untagged signature under the current algorithm policy.
    pub fn sig_ok(&self, pk: &[u8], msg: &H256, sig: &[u8]) -> bool {
        let key = veylon_crypto::hash::hash("veylon.sigcache.v1", &[pk, msg, sig]);
        let cache = SIG_CACHE.get_or_init(Default::default);
        // whether an algorithm is still allowed depends on the state, so that is asked every time
        if let Some(alg) = cache.lock().ok().and_then(|g| g.0.get(&key).copied()) {
            return self.alg_allowed(alg);
        }
        let Some(alg) = veylon_crypto::agility::verify_any(pk, msg, sig, |a| self.alg_allowed(a)) else { return false };
        if let Ok(mut g) = cache.lock() {
            if g.0.insert(key, alg).is_none() {
                g.1.push_back(key);
                if g.1.len() > SIG_CACHE_MAX {
                    if let Some(old) = g.1.pop_front() {
                        g.0.remove(&old);
                    }
                }
            }
        }
        true
    }

    /// Current account of a name's owner, after key migration.
    fn domain_owner_now(&self, rec: &DomainRecord) -> Option<H256> {
        veylon_crypto::hash::from_hex32(&rec.owner).ok().map(|id| self.resolve_account(&id))
    }

    /// A canonical path with every name above it. A name under a name is active only while all of
    /// them are, and only if it was opened after each of them was registered.
    fn domain_view(&self, path: &str) -> Option<DomainView> {
        let mut record = self.domains.get(path)?.clone();
        let (mut active, mut expires, mut held) = (true, u64::MAX, None);
        let mut born = 0u64;
        let mut cur = Some(path);
        while let Some(p) = cur {
            let Some(r) = self.domains.get(p) else {
                active = false;
                break;
            };
            if born != 0 && born < r.registered_height {
                active = false;
            }
            born = r.registered_height;
            if r.expires_at_height <= self.height {
                active = false;
                let until = domain_held_until(&self.chain_id, self.height, self.params.block_time_ms, r.expires_at_height);
                if until > self.height {
                    held = Some(until);
                }
            }
            expires = expires.min(r.expires_at_height);
            cur = p.split_once('.').map(|(_, rest)| rest);
        }
        record.expires_at_height = expires;
        Some(DomainView { record, active, height: self.height, held_until_height: held })
    }

    /// T7: resolve a ".vey" name (any accepted spelling, e.g. "Alice.VEY" or "pay.alice.vey").
    pub fn resolve_domain(&self, name: &str) -> Option<DomainView> {
        self.domain_view(&normalize_domain_path(name).ok()?)
    }
    /// Follow migrations to the current account id of `acc`.
    pub fn resolve_account(&self, acc: &H256) -> H256 {
        let mut a = *acc;
        for _ in 0..16 {
            match self.migrations.get(&a) {
                Some(n) => a = *n,
                None => break,
            }
        }
        a
    }

    pub fn token_balances_of(&self, acc: &H256) -> Vec<(String, String, u64)> {
        self.token_balances
            .iter()
            .filter(|((_, a), _)| a == acc)
            .map(|((t, _), b)| (to_hex(t), self.tokens.get(t).map(|x| x.symbol.clone()).unwrap_or_default(), *b))
            .collect()
    }

    pub fn apply_block(&mut self, block: &Block) -> Result<(), String> {
        if block.header.height != self.height + 1 {
            return Err(format!("expected height {}, got {}", self.height + 1, block.header.height));
        }
        if block.header.protocol_version != self.protocol_version {
            return Err(format!(
                "block protocol_version {} but chain expects {}",
                block.header.protocol_version, self.protocol_version
            ));
        }
        if block.txs.len() > self.params.max_block_txs as usize {
            return Err("too many txs".into());
        }
        self.height = block.header.height;
        for (i, tx) in block.txs.iter().enumerate() {
            self.apply_tx(tx, block.header.proposer).map_err(|e| format!("tx {i}: {e}"))?;
        }
        if self.rules().liveness_jailing {
            self.track_liveness(block);
        }
        self.end_block();
        Ok(())
    }
}

/// serde helpers for State snapshots
mod snapser {
    pub mod kv {
        use serde::{Deserialize, Deserializer, Serialize, Serializer};
        use std::collections::BTreeMap;
        pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(m: &BTreeMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(m.iter())
        }
        pub fn deserialize<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<K, V>, D::Error> {
            Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
        }
    }
    pub mod sorted {
        use serde::{Deserialize, Deserializer, Serialize, Serializer};
        use std::collections::HashSet;
        use std::hash::Hash;
        pub fn serialize<T: Serialize + Ord, S: Serializer>(m: &HashSet<T>, s: S) -> Result<S::Ok, S::Error> {
            let mut v: Vec<&T> = m.iter().collect();
            v.sort();
            s.collect_seq(v)
        }
        pub fn deserialize<'de, T: Deserialize<'de> + Eq + Hash, D: Deserializer<'de>>(d: D) -> Result<HashSet<T>, D::Error> {
            Ok(Vec::<T>::deserialize(d)?.into_iter().collect())
        }
    }
    pub mod vals {
        use super::super::ValidatorState;
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(v: &[ValidatorState], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(v.iter().map(|x| (x, hex::encode(&x.pk))))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ValidatorState>, D::Error> {
            let v = Vec::<(ValidatorState, String)>::deserialize(d)?;
            v.into_iter().map(|(mut x, pk)| { x.pk = hex::decode(pk).map_err(serde::de::Error::custom)?; Ok(x) }).collect()
        }
    }
}
