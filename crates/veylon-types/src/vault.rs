//! Staking ("Resonance Vault"): lock VEY and receive a share of REAL trading fees.
//!
//! What it is:
//!  * flexible, or locked for 30, 90 or 180 days; a longer lock has a larger weight, capped at 2.5x;
//!  * the reward is 0.05 % of the VEY side of every pool swap. It comes out of the protocol share
//!    that would otherwise become pool shares of the Genesis Treasury, so a trader pays the same and
//!    a liquidity provider earns the same as without the vault;
//!  * nothing is printed and no rate is promised: no trading means no reward;
//!  * leaving takes 7 days; leaving a fixed lock early costs 2, 4 or 6 %, paid to the Genesis
//!    Treasury. Nothing is burned.
//!
//! What it is NOT (designed, not built): a node bond, slashing, delegation.
//!
//! Status: TEST CHAINS ONLY. Mainnet is refused in `vault_active`. Every number below is a lab
//! parameter, not a mainnet rule; a mainnet start needs the owner's written decision.
use crate::H256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use veylon_crypto::serde_hex::h256;

pub const VAULT_CHAINS: &[(&str, u64)] = &[("veylon-devnet-flex", 0)];
/// Part of the VEY side of a swap that goes to stakers, in parts per 10,000 (0.05 %).
pub const VAULT_CUT_BPS: u128 = 5;
/// Smallest lock (1 VEY).
pub const VAULT_MIN_LOCK: u64 = crate::UNIT;
/// (days, weight in parts per 10,000, early-exit fee in parts per 10,000)
pub const VAULT_TIERS: &[(u16, u64, u64)] = &[(0, 10_000, 0), (30, 12_500, 200), (90, 17_500, 400), (180, 25_000, 600)];
/// Days between asking to leave and being paid.
pub const VAULT_EXIT_DAYS: u64 = 7;
/// Days before a new lock starts to earn, so coins cannot jump in just before a large trade.
pub const VAULT_WARMUP_DAYS: u64 = 1;
/// Open locks one account may hold.
pub const VAULT_MAX_POSITIONS: usize = 32;
/// Fixed point of the reward-per-weight counter.
pub const VAULT_SCALE: u128 = 1_000_000_000_000_000_000;

pub fn vault_active(chain_id: &str, height: u64) -> bool {
    if chain_id.contains("mainnet") {
        return false;
    }
    VAULT_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| height >= *h)
}

/// The local lab chain counts a "day" as 10 blocks so that a whole lock can be tried in minutes.
/// Any other chain counts 10-second blocks.
pub fn vault_blocks_per_day(chain_id: &str) -> u64 {
    if chain_id == "veylon-devnet-flex" { 10 } else { 8_640 }
}

/// (weight bps, early-exit fee bps) of a lock length.
pub fn vault_tier(days: u16) -> Option<(u64, u64)> {
    VAULT_TIERS.iter().find(|(d, _, _)| *d == days).map(|(_, w, f)| (*w, *f))
}

/// One lock of one account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPosition {
    #[serde(with = "h256")]
    pub owner: H256,
    pub amount: u64,
    pub days: u16,
    /// amount times the tier weight; what the reward is split by
    pub weight: u64,
    pub opened: u64,
    /// block from which it earns
    pub active_from: u64,
    /// block from which leaving costs nothing
    pub unlock_height: u64,
    pub earning: bool,
    /// reward-per-weight counter at the last start or claim
    pub start_acc: u128,
    /// reward already earned and not yet paid
    pub accrued: u64,
    /// 0 while staked; after `VaultExit` the block at which it is paid back
    pub release_height: u64,
}

/// The whole vault as kept on L1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// position id (hex of the lock transaction) -> position
    pub positions: BTreeMap<String, VaultPosition>,
    /// (block, position id): when a position starts to earn, or is paid back
    pub queue: BTreeSet<(u64, String)>,
    /// VEY of the stakers (part of the supply invariant)
    pub locked: u64,
    /// rewards collected and not yet paid (part of the supply invariant)
    pub pot: u64,
    /// sum of the weights of earning positions
    pub weight: u64,
    /// reward per unit of weight since the start, times `VAULT_SCALE`
    pub acc: u128,
    /// totals for the public page
    pub earned: u64,
    pub paid: u64,
    pub exit_fees: u64,
}

impl Vault {
    pub fn is_unused(&self) -> bool {
        *self == Vault::default()
    }

    /// Reward a position has earned and not been paid.
    pub fn reward_of(&self, p: &VaultPosition) -> u64 {
        if !p.earning {
            return p.accrued;
        }
        let gained = self.acc.saturating_sub(p.start_acc).saturating_mul(p.weight as u128) / VAULT_SCALE;
        p.accrued.saturating_add(u64::try_from(gained).unwrap_or(u64::MAX)).min(self.pot)
    }
}
