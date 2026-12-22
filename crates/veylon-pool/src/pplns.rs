//! Exact integer PPLNS (Pay-Per-Last-N-Shares) accounting engine with 0% pool fee.
//!
//! Guarantees:
//! - Zero pool fee (`POOL_FEE_BPS == 0`).
//! - Exact `u128` proportional distribution with deterministic largest-remainder allocation:
//!   `sum(payouts) == block_reward_atoms` with zero lost atoms and zero floating-point rounding.

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::protocol::POOL_FEE_BPS;

/// A single validated share stored inside the PPLNS sliding window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PplnsShare {
    pub worker_id: String,
    pub payout_address: String,
    pub weight: u128,
    pub timestamp_ms: u64,
}

/// An individual payout instruction emitted when an address crosses the payout threshold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutBatchItem {
    pub payout_address: String,
    pub amount_atoms: u128,
}

/// Full deterministic record of a block reward distribution across the active PPLNS window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRewardDistribution {
    pub height: u64,
    pub block_reward_atoms: u128,
    pub fee_atoms: u128,
    pub total_window_weight: u128,
    pub payouts: BTreeMap<String, u128>,
}

/// Errors returned by the PPLNS accounting engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PplnsError {
    EmptyWindow,
    ZeroWeight,
    ZeroWindowSize,
}

/// Exact integer `(a * b) / d` and `(a * b) % d` using 256-bit intermediate arithmetic
/// so arbitrary `u128` rewards and share weights never overflow.
fn mul_div_rem_u128(a: u128, b: u128, d: u128) -> (u128, u128) {
    debug_assert!(d > 0);
    // Split 128-bit operands into 64-bit limbs: a = a1*2^64 + a0, b = b1*2^64 + b0.
    let a0 = a & 0xffff_ffff_ffff_ffff;
    let a1 = a >> 64;
    let b0 = b & 0xffff_ffff_ffff_ffff;
    let b1 = b >> 64;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 64) + (p01 & 0xffff_ffff_ffff_ffff) + (p10 & 0xffff_ffff_ffff_ffff);
    let low = (p00 & 0xffff_ffff_ffff_ffff) | (mid << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);

    // Binary long division of 256-bit (high, low) by 128-bit d.
    // Because in our caller b <= d, quotient always fits in u128.
    let mut quotient: u128 = 0;
    let mut rem: u128 = 0;

    for bit in (0..256).rev() {
        let next_bit = if bit >= 128 {
            (high >> (bit - 128)) & 1
        } else {
            (low >> bit) & 1
        };
        let carry = rem >> 127;
        rem = (rem << 1) | next_bit;
        if carry != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            if bit < 128 {
                quotient |= 1u128 << bit;
            }
        }
    }

    (quotient, rem)
}

/// Configurable `N`-share sliding-window PPLNS accounting engine.
#[derive(Clone, Debug)]
pub struct PplnsEngine {
    window_n: usize,
    payout_threshold_atoms: u128,
    window: VecDeque<PplnsShare>,
    pending_balances: BTreeMap<String, u128>,
    total_paid: BTreeMap<String, u128>,
}

impl PplnsEngine {
    /// Create a new PPLNS engine with window size `window_n` (must be >= 1) and payout threshold.
    pub fn new(window_n: usize, payout_threshold_atoms: u128) -> Result<Self, PplnsError> {
        if window_n == 0 {
            return Err(PplnsError::ZeroWindowSize);
        }
        Ok(Self {
            window_n,
            payout_threshold_atoms,
            window: VecDeque::with_capacity(window_n),
            pending_balances: BTreeMap::new(),
            total_paid: BTreeMap::new(),
        })
    }

    /// Configured maximum number of shares in the PPLNS window.
    pub fn window_n(&self) -> usize {
        self.window_n
    }

    /// Current number of shares in the PPLNS window.
    pub fn shares_in_window(&self) -> usize {
        self.window.len()
    }

    /// Record a validated share into the sliding window, evicting the oldest share if full.
    pub fn record_share(&mut self, share: PplnsShare) {
        if share.weight == 0 {
            return;
        }
        if self.window.len() == self.window_n {
            self.window.pop_front();
        }
        self.window.push_back(share);
    }

    /// Distribute a discovered block reward across all addresses represented in the current
    /// `N`-share window with 0% fee and zero rounding loss.
    pub fn distribute_block_reward(
        &mut self,
        height: u64,
        block_reward_atoms: u128,
    ) -> Result<BlockRewardDistribution, PplnsError> {
        if self.window.is_empty() {
            return Err(PplnsError::EmptyWindow);
        }

        let mut weights_by_address: BTreeMap<String, u128> = BTreeMap::new();
        let mut total_weight: u128 = 0;

        for share in &self.window {
            total_weight = total_weight.saturating_add(share.weight);
            *weights_by_address
                .entry(share.payout_address.clone())
                .or_insert(0) += share.weight;
        }

        if total_weight == 0 {
            return Err(PplnsError::ZeroWeight);
        }

        // Enforce 0% pool fee.
        let fee_atoms: u128 = (block_reward_atoms * u128::from(POOL_FEE_BPS)) / 10_000;
        let distributable = block_reward_atoms - fee_atoms;

        let mut payouts: BTreeMap<String, u128> = BTreeMap::new();
        let mut remainders: Vec<(String, u128)> = Vec::with_capacity(weights_by_address.len());
        let mut allocated: u128 = 0;

        for (address, weight) in &weights_by_address {
            let (floor_amount, rem) = mul_div_rem_u128(distributable, *weight, total_weight);
            allocated += floor_amount;
            payouts.insert(address.clone(), floor_amount);
            remainders.push((address.clone(), rem));
        }

        let mut leftover = distributable - allocated;
        // Deterministic largest-remainder tie-break: higher remainder first, then address ascending.
        remainders.sort_by(|(addr_a, rem_a), (addr_b, rem_b)| match rem_b.cmp(rem_a) {
            Ordering::Equal => addr_a.cmp(addr_b),
            other => other,
        });

        for (address, _) in &remainders {
            if leftover == 0 {
                break;
            }
            if let Some(entry) = payouts.get_mut(address) {
                *entry += 1;
                leftover -= 1;
            }
        }

        debug_assert_eq!(leftover, 0);
        debug_assert_eq!(payouts.values().copied().sum::<u128>(), block_reward_atoms);

        for (address, amount) in &payouts {
            *self.pending_balances.entry(address.clone()).or_insert(0) += *amount;
        }

        Ok(BlockRewardDistribution {
            height,
            block_reward_atoms,
            fee_atoms,
            total_window_weight: total_weight,
            payouts,
        })
    }

    /// Pending unpaid balance in atoms for a given payout address.
    pub fn pending_balance(&self, payout_address: &str) -> u128 {
        self.pending_balances
            .get(payout_address)
            .copied()
            .unwrap_or(0)
    }

    /// Total paid balance in atoms for a given payout address.
    pub fn total_paid(&self, payout_address: &str) -> u128 {
        self.total_paid.get(payout_address).copied().unwrap_or(0)
    }

    /// Drain all pending balances that meet or exceed `payout_threshold_atoms` into a payout batch.
    pub fn drain_ready_payouts(&mut self) -> Vec<PayoutBatchItem> {
        let ready_addresses: Vec<String> = self
            .pending_balances
            .iter()
            .filter_map(|(addr, &bal)| {
                if bal > 0 && bal >= self.payout_threshold_atoms {
                    Some(addr.clone())
                } else {
                    None
                }
            })
            .collect();

        let mut batch = Vec::with_capacity(ready_addresses.len());
        for addr in ready_addresses {
            if let Some(amount) = self.pending_balances.remove(&addr) {
                *self.total_paid.entry(addr.clone()).or_insert(0) += amount;
                batch.push(PayoutBatchItem {
                    payout_address: addr,
                    amount_atoms: amount,
                });
            }
        }
        batch
    }
}
