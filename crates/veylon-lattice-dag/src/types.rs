//! Core BlockDAG header, GHOSTDAG metadata, and conflict-resolution types.

use serde::{Deserialize, Serialize};

/// 32-byte block, state, or transaction hash.
pub type Hash = [u8; 32];

/// Default GHOSTDAG k-cluster parameter (Kaspa-standard k = 18).
pub const DEFAULT_K: usize = 18;

/// Hard DoS limit on the number of parent hashes per DAG block header.
pub const MAX_PARENTS: usize = 16;

/// Maximum backward clock skew allowed relative to the highest parent timestamp (30 seconds).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// Maximum forward timestamp jump allowed relative to the highest parent timestamp (10 minutes).
pub const MAX_FUTURE_DRIFT_MS: u64 = 600_000;

/// A Veylon LatticeDAG block header supporting multi-parent DAG references and BLAKE3 state roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBlockHeader {
    /// Deterministic block identifier hash.
    pub id: Hash,
    /// Parent block hashes (empty only for genesis; 1..=MAX_PARENTS otherwise).
    pub parents: Vec<Hash>,
    /// Block timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Compact QV-RAM PoW target bits.
    pub bits: u32,
    /// Proof-of-Work weight derived from `bits` (must be > 0 for non-genesis blocks).
    pub work: u128,
    /// BLAKE3 state root after executing this block's state transition.
    pub state_root: Hash,
    /// BLAKE3 Merkle root of transactions included in this block.
    pub tx_root: Hash,
}

impl DagBlockHeader {
    /// Computes a deterministic domain-separated BLAKE3 header hash from all header fields
    /// (sorting parents canonically so parent ordering does not alter identity if desired).
    pub fn compute_id(
        parents: &[Hash],
        timestamp_ms: u64,
        bits: u32,
        work: u128,
        state_root: &Hash,
        tx_root: &Hash,
        nonce: u64,
    ) -> Hash {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.latticedag.header.v1");
        h.update(&(parents.len() as u32).to_le_bytes());
        for p in parents {
            h.update(p);
        }
        h.update(&timestamp_ms.to_le_bytes());
        h.update(&bits.to_le_bytes());
        h.update(&work.to_le_bytes());
        h.update(state_root);
        h.update(tx_root);
        h.update(&nonce.to_le_bytes());
        *h.finalize().as_bytes()
    }
}

/// Converts compact PoW difficulty `bits` (Bitcoin-style exponent/mantissa) into approximate
/// `u128` work weight. Returns at least 1 for any valid non-zero target.
pub fn work_from_compact_bits(bits: u32) -> u128 {
    let exponent = bits >> 24;
    let mantissa = (bits & 0x00ff_ffff) as u128;
    if mantissa == 0 {
        return 1;
    }
    // Scale relative to 128-bit headroom so lower target => strictly higher work.
    let shift = exponent.saturating_mul(8).min(120);
    let target = mantissa
        .checked_shl(shift.saturating_sub(24).min(100))
        .unwrap_or(u128::MAX);
    let denom = target.max(1);
    (u128::MAX / denom).max(1)
}

/// GHOSTDAG consensus metadata computed deterministically for each accepted block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostdagData {
    pub block_id: Hash,
    /// Parent with highest cumulative `blue_work` (tie-broken by lowest hash).
    pub selected_parent: Option<Hash>,
    /// Blue blocks in `mergeset(B)` (starts with `selected_parent` for non-genesis blocks).
    pub mergeset_blues: Vec<Hash>,
    /// Red blocks in `mergeset(B)` that violated the k-cluster bound.
    pub mergeset_reds: Vec<Hash>,
    /// Cumulative number of blue blocks in `past(B)`.
    pub blue_score: u64,
    /// Cumulative PoW work of blue blocks in `past(B)` plus this block's own work.
    pub blue_work: u128,
    /// Maximum hop distance from genesis (used for sound ancestor-search pruning).
    pub topo_height: u64,
}

/// Lightweight transaction record for deterministic DAG double-spend resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagTransaction {
    pub tx_id: Hash,
    /// Input UTXO outpoints or shielded nullifiers consumed by this transaction.
    pub spent_inputs: Vec<Hash>,
}

/// Deterministic outcome of resolving transaction conflicts across canonical DAG order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictResolution {
    /// Accepted transactions as `(block_id, tx_id)` in canonical execution order.
    pub accepted: Vec<(Hash, Hash)>,
    /// Rejected double-spend transactions as `(block_id, tx_id, conflicting_input)`.
    pub rejected_double_spends: Vec<(Hash, Hash, Hash)>,
}

/// Anti-reorg finality metrics for a block relative to the current selected tip.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmationMetrics {
    pub block_id: Hash,
    pub selected_tip: Hash,
    pub is_in_selected_chain: bool,
    pub is_blue_from_tip: bool,
    pub confirming_blue_score: u64,
    pub confirming_blue_work: u128,
    pub confirmation_blue_work_ratio: f64,
    pub estimated_finalized: bool,
}
