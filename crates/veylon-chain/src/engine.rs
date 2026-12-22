//! Consensus engine abstraction (Veylon T2, 2026-12-11).
//!
//! ONE interface (ConsensusEngine) that every consensus variant implements. The status of
//! each engine is explicit and machine-readable, so a scaffold can never be mistaken for a
//! live engine:
//!  * PoW (QV-RAM, multi-algo LWMA)  -> EngineStatus::Live (what testnet-v2 runs)
//!  * PoS                            -> EngineStatus::ScaffoldNotActivated (types, wallet form,
//!    validation exist; every block / tx submission is refused; no QIP, no deployment bit)
//!  * Hybrid PoW production + PoS finality -> EngineStatus::SpecOnly (no code path)
//!  * New variant                    -> research note only (docs/veylon/CONSENSUS-ENGINES.md)
//!
//! Activating any non-live engine requires a QIP plus a miner-signalling deployment
//! (2016-block windows, 90% threshold, 26-window timeout). There is no admin switch.
use crate::{Added, PowChain};
use veylon_crypto::keys::Address;
use veylon_types::{PowBlock, Tx};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    Pow,
    Pos,
    Hybrid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineStatus {
    /// Running on a network today.
    Live,
    /// Code exists (types, validation) but the engine refuses to produce or accept blocks.
    ScaffoldNotActivated,
    /// Only a written specification exists.
    SpecOnly,
}

/// Static description of an engine, for status pages, RPC and docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub name: &'static str,
    pub status: EngineStatus,
    /// Deployment that would activate it (None = already live, or no deployment defined yet).
    pub deployment: Option<&'static str>,
    pub qip: Option<&'static str>,
}

/// The single consensus interface. Block is engine-specific.
pub trait ConsensusEngine {
    type Block;
    fn info(&self) -> EngineInfo;
    fn height(&self) -> u64;
    /// Validate and apply a block received from the network or produced locally.
    fn submit_block(&mut self, block: Self::Block, now_ms: u64) -> Result<Added, String>;
    /// Admission check of a tx against the current tip (mempool policy).
    fn check_tx(&self, tx: &Tx, pending: &[Tx]) -> Result<(), String>;
}

pub const POW_INFO: EngineInfo = EngineInfo {
    kind: EngineKind::Pow,
    name: "PoW QV-RAM (multi-algo LWMA, RAM/latency-bound)",
    status: EngineStatus::Live,
    deployment: None,
    qip: None,
};

impl ConsensusEngine for PowChain {
    type Block = PowBlock;
    fn info(&self) -> EngineInfo {
        POW_INFO
    }
    fn height(&self) -> u64 {
        PowChain::height(self)
    }
    fn submit_block(&mut self, block: PowBlock, now_ms: u64) -> Result<Added, String> {
        self.add_block(block, now_ms, true)
    }
    fn check_tx(&self, tx: &Tx, pending: &[Tx]) -> Result<(), String> {
        PowChain::check_tx(self, tx, pending)
    }
}

// ------------------------------------------------------------------ PoS scaffold

/// Proposed minimum validator self-stake (base units, 8 decimals). Proposal only.
pub const POS_MIN_STAKE: u64 = 100_000 * 100_000_000;
/// Proposed unbonding delay (blocks). Proposal only.
pub const POS_UNBONDING_BLOCKS: u64 = 302_400;

/// Stake operations a PoS engine would accept. NOT part of the on-chain Tx enum: adding them
/// to Tx is a consensus change that needs its own QIP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakeOp {
    Bond { validator: Address, amount: u64, pq_pubkey: Vec<u8> },
    Unbond { validator: Address, amount: u64 },
    Withdraw { validator: Address },
}

/// Wallet-side form for a stake operation (what a wallet "Stake" screen collects).
#[derive(Clone, Debug, Default)]
pub struct StakeForm {
    pub validator: String,
    pub amount: u64,
    pub pq_pubkey_hex: String,
}

impl StakeForm {
    /// Validate wallet input and build a StakeOp::Bond. Pure validation, no network access.
    pub fn to_bond(&self) -> Result<StakeOp, String> {
        let validator = Address::decode(&self.validator).map_err(|e| format!("bad validator address: {e}"))?;
        if self.amount < POS_MIN_STAKE {
            return Err(format!("amount {} below minimum stake {}", self.amount, POS_MIN_STAKE));
        }
        let pq_pubkey = hex::decode(&self.pq_pubkey_hex).map_err(|_| "pq_pubkey_hex is not hex".to_string())?;
        if pq_pubkey.len() != veylon_crypto::mldsa::PK_LEN {
            return Err(format!("pq_pubkey must be an ML-DSA-65 key ({} bytes), got {}", veylon_crypto::mldsa::PK_LEN, pq_pubkey.len()));
        }
        Ok(StakeOp::Bond { validator, amount: self.amount, pq_pubkey })
    }
}

/// Placeholder block type for the PoS scaffold.
#[derive(Clone, Debug)]
pub struct PosBlockStub {
    pub height: u64,
    pub ops: Vec<StakeOp>,
}

pub const POS_INFO: EngineInfo = EngineInfo {
    kind: EngineKind::Pos,
    name: "PoS (ML-DSA-65 validators) - scaffold",
    status: EngineStatus::ScaffoldNotActivated,
    deployment: None,
    qip: None,
};

pub const HYBRID_INFO: EngineInfo = EngineInfo {
    kind: EngineKind::Hybrid,
    name: "Hybrid PoW production + PoS finality - spec only",
    status: EngineStatus::SpecOnly,
    deployment: None,
    qip: None,
};

pub const NOT_ACTIVATED: &str = "PoS engine is a scaffold and is NOT activated (no QIP, no deployment); refused";

/// PoS scaffold: accepts nothing. Exists so the interface, types and wallet form can be built
/// and tested without touching the live PoW chain.
#[derive(Default)]
pub struct PosScaffold {
    height: u64,
}

impl ConsensusEngine for PosScaffold {
    type Block = PosBlockStub;
    fn info(&self) -> EngineInfo {
        POS_INFO
    }
    fn height(&self) -> u64 {
        self.height
    }
    fn submit_block(&mut self, _block: PosBlockStub, _now_ms: u64) -> Result<Added, String> {
        Err(NOT_ACTIVATED.into())
    }
    fn check_tx(&self, _tx: &Tx, _pending: &[Tx]) -> Result<(), String> {
        Err(NOT_ACTIVATED.into())
    }
}

/// Every engine the code base knows about, with its honest status.
pub fn engine_registry() -> Vec<EngineInfo> {
    vec![POW_INFO, POS_INFO, HYBRID_INFO]
}
