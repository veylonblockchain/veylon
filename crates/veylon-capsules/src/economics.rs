//! Core Veylon Economic & Protocol Treasury Engine (60% Swarm / 40% Treasury / 0% Burn).
//!
//! Shared across Veylon SuperApp, Website, CLI, and VeilOS so every surface enforces the exact
//! same integer-only fee schedule, 60/40 split policy, and proportional `SamplingPoR` reward
//! distribution with zero floating-point rounding drift and zero lost atomic units.

use serde::{Deserialize, Serialize};

use crate::error::CapsuleError;
use crate::manifest::Hash;

/// Number of atomic units in `1.0 VEY` (`10^9`).
pub const VEY_ATOMIC_UNITS: u64 = 1_000_000_000;

/// Basis-point denominator (`100.00%`).
pub const BPS_DENOMINATOR: u16 = 10_000;

const BYTES_PER_MIB: u128 = 1_048_576;

/// Configurable protocol fee schedule denominated in atomic `VEY` units (`1 VEY = 10^9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSchedule {
    /// L2 holographic storage fee per MiB per epoch.
    pub storage_per_mb_epoch: u64,
    /// L3 `.vey` site / WASM app hosting fee per epoch.
    pub l3_hosting_per_epoch: u64,
    /// One-time registration fee for a `vey1@name` anti-squatting handle.
    pub handle_registration_fee: u64,
    /// Creator pay-per-view micro-fee per access unlock.
    pub creator_ppv_micro_fee: u64,
}

impl Default for FeeSchedule {
    fn default() -> Self {
        Self {
            storage_per_mb_epoch: 1_000_000,      // 0.001 VEY / MiB-epoch
            l3_hosting_per_epoch: 5_000_000,      // 0.005 VEY / epoch
            handle_registration_fee: 100_000_000, // 0.100 VEY
            creator_ppv_micro_fee: 500_000,       // 0.0005 VEY
        }
    }
}

impl FeeSchedule {
    /// Compute the exact integer storage fee for `size_bytes` over `epochs` (rounded up per MiB).
    pub fn storage_fee(&self, size_bytes: u64, epochs: u64) -> Result<u64, CapsuleError> {
        if epochs == 0 {
            return Ok(0);
        }
        let mib_units = u128::from(size_bytes).div_ceil(BYTES_PER_MIB).max(1);
        let total = mib_units
            .checked_mul(u128::from(epochs))
            .and_then(|v| v.checked_mul(u128::from(self.storage_per_mb_epoch)))
            .ok_or_else(|| CapsuleError::InvalidParams("storage fee overflow".to_string()))?;
        u64::try_from(total)
            .map_err(|_| CapsuleError::InvalidParams("storage fee exceeds u64::MAX".to_string()))
    }
}

/// Basis-point fee split policy. Strictly validated so `swarm_bps + treasury_bps + burn_bps == 10_000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSplitPolicy {
    /// Share allocated to verified `SamplingPoR` Swarm/Node operators (default: `6000` = 60%).
    pub swarm_bps: u16,
    /// Share allocated to the Public Protocol Treasury (default: `4000` = 40%).
    pub treasury_bps: u16,
    /// Share burned permanently (default: `0` = 0%).
    pub burn_bps: u16,
}

impl Default for FeeSplitPolicy {
    fn default() -> Self {
        Self::default_60_40()
    }
}

impl FeeSplitPolicy {
    /// Official Veylon Phase 3 policy: 60% Swarm/Node PoR rewards, 40% Protocol Treasury, 0% Burn.
    pub const fn default_60_40() -> Self {
        Self {
            swarm_bps: 6_000,
            treasury_bps: 4_000,
            burn_bps: 0,
        }
    }

    /// Construct and validate a custom `FeeSplitPolicy` summing to exactly `10_000` bps.
    pub fn new(swarm_bps: u16, treasury_bps: u16, burn_bps: u16) -> Result<Self, CapsuleError> {
        let sum = u32::from(swarm_bps) + u32::from(treasury_bps) + u32::from(burn_bps);
        if sum != u32::from(BPS_DENOMINATOR) {
            return Err(CapsuleError::InvalidParams(format!(
                "FeeSplitPolicy bps sum must equal {BPS_DENOMINATOR}, got {sum}"
            )));
        }
        Ok(Self {
            swarm_bps,
            treasury_bps,
            burn_bps,
        })
    }

    /// Split `fee_atomic` using pure integer math with exact conservation:
    /// `swarm_share + treasury_share + burn_share == fee_atomic`.
    pub fn split_amount(&self, fee_atomic: u64) -> FeeAllocation {
        let denom = u128::from(BPS_DENOMINATOR);
        let fee = u128::from(fee_atomic);
        let swarm_share = ((fee * u128::from(self.swarm_bps)) / denom) as u64;
        let burn_share = ((fee * u128::from(self.burn_bps)) / denom) as u64;
        let treasury_share = fee_atomic - swarm_share - burn_share;
        FeeAllocation {
            swarm_share,
            treasury_share,
            burn_share,
        }
    }
}

/// Exact integer breakdown of a single collected protocol fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeAllocation {
    pub swarm_share: u64,
    pub treasury_share: u64,
    pub burn_share: u64,
}

/// Deterministic, integer-only accounting ledger for protocol fees, Swarm PoR rewards,
/// and the Public Protocol Treasury.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolTreasuryLedger {
    /// Active fee-split policy.
    pub policy: FeeSplitPolicy,
    /// Cumulative gross fees collected (atomic VEY units).
    pub total_fees_collected: u128,
    /// Undistributed balance currently available in the Swarm/Node PoR reward pool.
    pub swarm_reward_pool: u128,
    /// Accumulated Public Protocol Treasury balance.
    pub treasury_balance: u128,
    /// Cumulative permanently burned atomic VEY units (`0` under 60/40/0 policy).
    pub total_burned: u128,
    /// Cumulative rewards distributed to verified `SamplingPoR` peers.
    pub total_swarm_distributed: u128,
}

impl Default for ProtocolTreasuryLedger {
    fn default() -> Self {
        Self::default_60_40()
    }
}

impl ProtocolTreasuryLedger {
    /// Create a new ledger with the official 60/40/0% burn policy.
    pub fn default_60_40() -> Self {
        Self {
            policy: FeeSplitPolicy::default_60_40(),
            total_fees_collected: 0,
            swarm_reward_pool: 0,
            treasury_balance: 0,
            total_burned: 0,
            total_swarm_distributed: 0,
        }
    }

    /// Create a new ledger with an explicit validated `FeeSplitPolicy`.
    pub fn new(policy: FeeSplitPolicy) -> Result<Self, CapsuleError> {
        let _ = FeeSplitPolicy::new(policy.swarm_bps, policy.treasury_bps, policy.burn_bps)?;
        Ok(Self {
            policy,
            total_fees_collected: 0,
            swarm_reward_pool: 0,
            treasury_balance: 0,
            total_burned: 0,
            total_swarm_distributed: 0,
        })
    }

    /// Collect `fee_atomic` and split it deterministically into Swarm Pool, Treasury, and Burn.
    pub fn collect_fee(&mut self, fee_atomic: u64) -> FeeAllocation {
        let alloc = self.policy.split_amount(fee_atomic);
        self.total_fees_collected += u128::from(fee_atomic);
        self.swarm_reward_pool += u128::from(alloc.swarm_share);
        self.treasury_balance += u128::from(alloc.treasury_share);
        self.total_burned += u128::from(alloc.burn_share);
        alloc
    }

    /// Distribute `swarm_reward_pool` proportionally across verified `SamplingPoR` peers.
    ///
    /// Uses pure integer arithmetic; any division remainder stays cleanly in `swarm_reward_pool`
    /// so zero atomic units are ever lost.
    pub fn distribute_por_rewards(
        &mut self,
        peer_weights: &[(Hash, u64)],
    ) -> Result<Vec<(Hash, u128)>, CapsuleError> {
        if self.swarm_reward_pool == 0 || peer_weights.is_empty() {
            return Ok(Vec::new());
        }
        let total_weight: u128 = peer_weights
            .iter()
            .try_fold(0u128, |acc, (_, w)| acc.checked_add(u128::from(*w)))
            .ok_or_else(|| CapsuleError::InvalidParams("PoR weight sum overflow".to_string()))?;
        if total_weight == 0 {
            return Ok(Vec::new());
        }

        let pool = self.swarm_reward_pool;
        let mut payouts = Vec::with_capacity(peer_weights.len());
        let mut distributed: u128 = 0;

        for (peer_id, weight) in peer_weights {
            if *weight == 0 {
                continue;
            }
            let share = (pool * u128::from(*weight)) / total_weight;
            distributed += share;
            payouts.push((*peer_id, share));
        }

        self.swarm_reward_pool -= distributed;
        self.total_swarm_distributed += distributed;
        Ok(payouts)
    }

    /// Verify exact conservation of every atomic unit across all buckets.
    pub fn check_conservation(&self) -> bool {
        self.total_fees_collected
            == self.swarm_reward_pool
                + self.total_swarm_distributed
                + self.treasury_balance
                + self.total_burned
    }
}

/// Target node descriptor for dynamic zero-inflation fee-pool reward distribution.
///
/// If `reward_address` is `None` (e.g., an unattended server or VPS with no configured payout
/// address), that node's share is routed cleanly to the Public Protocol Treasury so zero atomic
/// units are lost and no private keys ever need to sit on remote servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRewardTarget {
    pub node_id: Hash,
    pub reward_address: Option<String>,
}

/// Exact integer breakdown of a single dynamic node reward epoch distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRewardDistribution {
    /// Total fees collected in this epoch (atomic VEY).
    pub collected_fees: u128,
    /// Number of active nodes participating in this epoch.
    pub active_node_count: usize,
    /// Dynamic per-node payout: `min(max_reward_per_node, fee_pool_60 / active_nodes)`.
    pub per_node_reward: u128,
    /// Payouts to nodes with a configured public `reward_address`.
    pub node_payouts: Vec<(Hash, String, u128)>,
    /// Total atomic VEY distributed to configured nodes.
    pub total_paid_to_nodes: u128,
    /// Total atomic VEY routed to the Public Protocol Treasury (40% base + above-cap excess
    /// + unconfigured-node shares + integer remainder).
    pub routed_to_treasury: u128,
    /// Permanently burned atomic VEY (`0` under 60/40/0 policy).
    pub burned: u128,
}

/// Dynamic, zero-inflation, small-cap node reward schedule.
///
/// Node rewards come strictly from the 60% protocol fee pool (never minted/inflated), remain
/// deliberately modest compared to PoW mining via `max_reward_per_node`, and scale dynamically
/// downward as more active nodes join (`per_node = min(max_cap, fee_pool_60 / active_nodes)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicNodeRewardSchedule {
    /// Modest per-node ceiling per epoch (atomic VEY; default: 0.05 VEY = 50_000_000 atomic).
    pub max_reward_per_node: u64,
    /// Underlying fee-split policy (default: 60% Swarm / 40% Treasury / 0% Burn).
    pub policy: FeeSplitPolicy,
}

impl Default for DynamicNodeRewardSchedule {
    fn default() -> Self {
        Self {
            max_reward_per_node: 50_000_000, // 0.05 VEY cap per node per epoch
            policy: FeeSplitPolicy::default_60_40(),
        }
    }
}

impl DynamicNodeRewardSchedule {
    /// Construct a custom dynamic node reward schedule.
    pub fn new(max_reward_per_node: u64, policy: FeeSplitPolicy) -> Self {
        Self {
            max_reward_per_node,
            policy,
        }
    }

    /// Calculate a pure-integer, zero-inflation distribution without mutating a ledger.
    pub fn calculate(
        &self,
        collected_fees: u128,
        nodes: &[NodeRewardTarget],
    ) -> DynamicRewardDistribution {
        let denom = u128::from(BPS_DENOMINATOR);
        let swarm_pool_60 = (collected_fees * u128::from(self.policy.swarm_bps)) / denom;
        let burned = (collected_fees * u128::from(self.policy.burn_bps)) / denom;
        let base_treasury = collected_fees - swarm_pool_60 - burned;

        if nodes.is_empty() || swarm_pool_60 == 0 {
            return DynamicRewardDistribution {
                collected_fees,
                active_node_count: nodes.len(),
                per_node_reward: 0,
                node_payouts: Vec::new(),
                total_paid_to_nodes: 0,
                routed_to_treasury: base_treasury + swarm_pool_60,
                burned,
            };
        }

        let raw_per_node = swarm_pool_60 / (nodes.len() as u128);
        let per_node_reward = raw_per_node.min(u128::from(self.max_reward_per_node));

        let mut node_payouts = Vec::with_capacity(nodes.len());
        let mut total_paid_to_nodes: u128 = 0;

        for node in nodes {
            if let Some(addr) = node
                .reward_address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if per_node_reward > 0 {
                    node_payouts.push((node.node_id, addr.to_string(), per_node_reward));
                    total_paid_to_nodes += per_node_reward;
                }
            }
        }

        // Excess above cap + unconfigured-node shares + integer remainder all route to Treasury.
        let unallocated_swarm = swarm_pool_60 - total_paid_to_nodes;
        let routed_to_treasury = base_treasury + unallocated_swarm;

        DynamicRewardDistribution {
            collected_fees,
            active_node_count: nodes.len(),
            per_node_reward,
            node_payouts,
            total_paid_to_nodes,
            routed_to_treasury,
            burned,
        }
    }

    /// Execute the dynamic reward distribution and commit it atomically to `ledger`.
    ///
    /// Guarantees exact zero-inflation conservation:
    /// `total_paid_to_nodes + routed_to_treasury + burned == collected_fees`.
    pub fn distribute(
        &self,
        collected_fees: u128,
        nodes: &[NodeRewardTarget],
        ledger: &mut ProtocolTreasuryLedger,
    ) -> Result<DynamicRewardDistribution, CapsuleError> {
        let dist = self.calculate(collected_fees, nodes);
        ledger.total_fees_collected = ledger
            .total_fees_collected
            .checked_add(dist.collected_fees)
            .ok_or_else(|| CapsuleError::InvalidParams("total_fees_collected overflow".to_string()))?;
        ledger.total_swarm_distributed = ledger
            .total_swarm_distributed
            .checked_add(dist.total_paid_to_nodes)
            .ok_or_else(|| {
                CapsuleError::InvalidParams("total_swarm_distributed overflow".to_string())
            })?;
        ledger.treasury_balance = ledger
            .treasury_balance
            .checked_add(dist.routed_to_treasury)
            .ok_or_else(|| CapsuleError::InvalidParams("treasury_balance overflow".to_string()))?;
        ledger.total_burned = ledger
            .total_burned
            .checked_add(dist.burned)
            .ok_or_else(|| CapsuleError::InvalidParams("total_burned overflow".to_string()))?;
        Ok(dist)
    }
}
