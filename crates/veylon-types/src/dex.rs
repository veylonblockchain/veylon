//! Module DEX v1 ("Veylon Pools"): constant-product pools of one VRC-1 token against VEY, on L1.
//!
//! Every pool is `token / VEY`. A token-to-token trade is two swaps through VEY. Anyone can open
//! the pool of any token that exists on the chain (nothing to apply for, nothing to approve), and
//! every token on the chain is shown on the DEX whether or not it has a pool yet.
//!
//! What is different from Uniswap v2, which it follows for the maths:
//!  * every transaction is signed with the account's post-quantum key (ML-DSA-65);
//!  * a swap with `min_out = 0` is invalid, and so is one without a `deadline`: protection against
//!    a bad price is not optional;
//!  * one swap can move at most 30 % of the input side of a pool: a single trade cannot empty it;
//!  * the protocol share of the swap fee (one sixth of it, 0.05 % of volume) is never paid out and
//!    never burned: it is minted as pool shares owned by the Genesis Treasury, so the treasury
//!    slowly owns deeper and deeper pools of every token (protocol-owned liquidity);
//!  * the first 1000 shares of a pool are locked for ever, so a pool can never be emptied.
//!
//! Status: TESTNET first. A chain runs it only from the height in `DEX_CHAINS`.
use crate::H256;
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::hash;
use veylon_crypto::serde_hex::h256;

/// Whole swap fee in parts per 10,000 (0.30 %).
pub const DEX_FEE_BPS: u128 = 30;
/// Shares locked for ever in every pool (as in Uniswap v2).
pub const DEX_MIN_LIQUIDITY: u64 = 1000;
/// Smallest VEY side a pool may be opened with (1 VEY).
pub const DEX_MIN_POOL_VEY: u64 = crate::UNIT;
/// One swap may put in at most this share (percent) of the input reserve.
pub const DEX_MAX_TRADE_PERCENT: u128 = 30;
/// A deadline may be at most this many blocks ahead.
pub const DEX_MAX_DEADLINE_AHEAD: u64 = 100_000;

/// Chains with the DEX and the height it starts at. The mainnet height is set at release time
/// by the owner's decision; until then it is `u64::MAX` (never).
pub const DEX_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", DEX_MAINNET_HEIGHT), ("veylon-testnet-v3", DEX_TESTNET_HEIGHT), ("veylon-devnet-flex", 0)];
pub const DEX_TESTNET_HEIGHT: u64 = 1000;
pub const DEX_MAINNET_HEIGHT: u64 = u64::MAX;

/// Launch and liquidity lock (QIP-0031 D4 and D5): `TokenLaunch` and `PoolLock`. Separate start
/// heights, so that every testnet node can be upgraded before the first such transaction is
/// valid. Mainnet: never, until the owner decides (needs the DEX on first).
pub const DEX_LAUNCH_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", u64::MAX), ("veylon-testnet-v3", DEX_LAUNCH_TESTNET_HEIGHT), ("veylon-devnet-flex", 0)];
pub const DEX_LAUNCH_TESTNET_HEIGHT: u64 = 1200;
/// A lock may end at most this many blocks ahead (about 16 years at 10 s blocks).
pub const DEX_LOCK_MAX_AHEAD: u64 = 50_000_000;

pub fn dex_launch_active(chain_id: &str, height: u64) -> bool {
    dex_active(chain_id, height) && DEX_LAUNCH_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| *h != u64::MAX && height >= *h)
}

pub fn dex_from(chain_id: &str) -> Option<u64> {
    DEX_CHAINS.iter().find(|(c, _)| *c == chain_id).map(|(_, h)| *h)
}

pub fn dex_active(chain_id: &str, height: u64) -> bool {
    dex_from(chain_id).is_some_and(|h| h != u64::MAX && height >= h)
}

/// Account that holds a pool's tokens. No key maps here.
pub fn dex_pool_account(token: &H256) -> H256 {
    hash("veylon.dex.pool.v1", &[token])
}

/// Holder of the shares locked for ever. No key maps here.
pub fn dex_locked_account() -> H256 {
    hash("veylon.dex.locked.v1", &[])
}

/// Integer square root (floor) of a u128.
pub fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Tokens/VEY a swap pays out: `amount_in` goes into the pool, the fee stays in the pool.
pub fn swap_out(amount_in: u64, reserve_in: u64, reserve_out: u64) -> u64 {
    if amount_in == 0 || reserve_in == 0 || reserve_out == 0 {
        return 0;
    }
    let in_fee = amount_in as u128 * (10_000 - DEX_FEE_BPS);
    let num = in_fee * reserve_out as u128;
    let den = reserve_in as u128 * 10_000 + in_fee;
    (num / den) as u64
}

/// What a swap would cost in `amount_in` to get exactly `amount_out` (rounded up).
pub fn swap_in_for(amount_out: u64, reserve_in: u64, reserve_out: u64) -> Option<u64> {
    if amount_out == 0 || amount_out >= reserve_out || reserve_in == 0 {
        return None;
    }
    let num = reserve_in as u128 * amount_out as u128 * 10_000;
    let den = (reserve_out - amount_out) as u128 * (10_000 - DEX_FEE_BPS);
    u64::try_from(num / den + 1).ok()
}

/// One pool, as kept on L1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    #[serde(with = "h256")]
    pub token: H256,
    pub reserve_vey: u64,
    pub reserve_tok: u64,
    /// all shares, locked ones and the treasury's included
    pub shares: u64,
    /// floor(sqrt(k)) after the last liquidity change: the protocol share is taken on growth since
    pub root_k_last: u64,
    pub created_height: u64,
    /// swaps so far and VEY volume (both directions, measured on the VEY side)
    pub swaps: u64,
    pub volume_vey: u128,
}

/// Wire form of one swap's result, for quotes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Quote {
    pub amount_in: u64,
    pub amount_out: u64,
    pub fee_paid: u64,
    /// price impact in parts per 10,000 against the spot price before the trade
    pub impact_bps: u64,
}

pub fn quote(pool: &Pool, vey_in: bool, amount_in: u64) -> Quote {
    let (rin, rout) = if vey_in { (pool.reserve_vey, pool.reserve_tok) } else { (pool.reserve_tok, pool.reserve_vey) };
    let out = swap_out(amount_in, rin, rout);
    // spot price out per in = rout/rin; execution price = out/amount_in
    let ideal = if rin == 0 { 0 } else { (amount_in as u128 * rout as u128 / rin as u128) as u64 };
    let impact = if ideal == 0 || out >= ideal { 0 } else { ((ideal - out) as u128 * 10_000 / ideal as u128) as u64 };
    Quote { amount_in, amount_out: out, fee_paid: (amount_in as u128 * DEX_FEE_BPS / 10_000) as u64, impact_bps: impact }
}
