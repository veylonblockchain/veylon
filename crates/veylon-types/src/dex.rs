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

/// Chains with the DEX and the height it starts at. Mainnet: height 58,000 (the owner's decision of
/// 2026-12-22); it takes effect only for nodes running this version, so nodes must be updated before.
pub const DEX_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", DEX_MAINNET_HEIGHT), ("veylon-testnet-v3", DEX_TESTNET_HEIGHT), ("veylon-devnet-flex", 0)];
pub const DEX_TESTNET_HEIGHT: u64 = 1000;
pub const DEX_MAINNET_HEIGHT: u64 = 58_000;

/// Launch and liquidity lock (QIP-0031 D4 and D5): `TokenLaunch` and `PoolLock`. Separate start
/// heights, so that every testnet node can be upgraded before the first such transaction is
/// valid. Mainnet: 58,000, the same block as the DEX (the owner's decision of 2026-12-22).
pub const DEX_LAUNCH_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", DEX_MAINNET_HEIGHT), ("veylon-testnet-v3", DEX_LAUNCH_TESTNET_HEIGHT), ("veylon-devnet-flex", 0)];
pub const DEX_LAUNCH_TESTNET_HEIGHT: u64 = 1200;
/// A lock may end at most this many blocks ahead (about 16 years at 10 s blocks).
pub const DEX_LOCK_MAX_AHEAD: u64 = 50_000_000;

/// Launchpad curve. Test chains only. Mainnet is refused in `curve_active`.
/// These numbers are the lab parameters, not a mainnet rule.
pub const CURVE_CHAINS: &[(&str, u64)] = &[("veylon-devnet-flex", 0)];
/// Same 0.30 % as a pool. It stays inside the price. It is not a second charge and it is not burned.
pub const CURVE_FEE_BPS: u128 = DEX_FEE_BPS;
/// Virtual VEY the price formula starts with, so the first price is not zero.
/// Not coins anyone deposited, and not liquidity a sale can withdraw.
pub const CURVE_VIRTUAL_VEY: u64 = 5 * crate::UNIT;
/// VEY the creator pays at creation. It is the first real reserve, not a fee that is burned.
/// Lab parameter, not a dollar price and not a mainnet rule.
pub const CURVE_SEED_VEY: u64 = crate::UNIT;
/// Share of the supply the creator keeps, in parts per 10_000. The rest sits on the curve.
pub const CURVE_CREATOR_BPS: u64 = 2_000;
/// Real VEY paid into the curve that opens the locked pool. Lab parameter, not the mainnet figure.
pub const CURVE_GRADUATE_VEY: u64 = 10 * crate::UNIT;
/// First blocks after creation: one buyer cannot hold more than `CURVE_SNIPER_BPS` of the supply.
pub const CURVE_SNIPER_BLOCKS: u64 = 6;
pub const CURVE_SNIPER_BPS: u64 = 200;
/// Public trades kept per token for the chart. Older ones drop. The page says so.
pub const DEX_TICK_KEEP: usize = 4_096;

pub fn curve_active(chain_id: &str, height: u64) -> bool {
    if chain_id.contains("mainnet") {
        return false;
    }
    CURVE_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| height >= *h)
}

/// Account that holds a curve's unsold tokens. No key maps here.
pub fn dex_curve_account(token: &H256) -> H256 {
    hash("veylon.dex.curve.v1", &[token])
}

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
    quote_reserves(if vey_in { pool.reserve_vey } else { pool.reserve_tok }, if vey_in { pool.reserve_tok } else { pool.reserve_vey }, amount_in, DEX_FEE_BPS)
}

/// Same shape as a pool quote, for the launchpad curve (virtual reserves).
pub fn curve_quote(reserve_in: u64, reserve_out: u64, amount_in: u64) -> Quote {
    quote_reserves(reserve_in, reserve_out, amount_in, CURVE_FEE_BPS)
}

fn quote_reserves(rin: u64, rout: u64, amount_in: u64, fee_bps: u128) -> Quote {
    let out = swap_out(amount_in, rin, rout);
    let ideal = if rin == 0 { 0 } else { (amount_in as u128 * rout as u128 / rin as u128) as u64 };
    let impact = if ideal == 0 || out >= ideal { 0 } else { ((ideal - out) as u128 * 10_000 / ideal as u128) as u64 };
    Quote { amount_in, amount_out: out, fee_paid: (amount_in as u128 * fee_bps / 10_000) as u64, impact_bps: impact }
}

/// One public trade. No account, no name. Used for candles and the trade list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DexTick {
    pub height: u64,
    pub time_ms: u64,
    pub vey: u64,
    pub tok: u64,
    pub buy: bool,
    pub reserve_vey: u64,
    pub reserve_tok: u64,
    /// A trade on the launch curve, where `reserve_vey` is the real reserve and not the priced one.
    /// Left out when false, so pool trades keep their old bytes in snapshots.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub curve: bool,
}

/// Tokens that go into the pool at graduation: as many as keep the price the curve had reached.
/// The rest stays in the keyless curve account, where nobody can take it.
pub fn curve_pool_tokens(real_vey: u64, virtual_vey: u64, tokens_left: u64) -> u64 {
    if virtual_vey == 0 || real_vey > virtual_vey {
        return tokens_left;
    }
    (tokens_left as u128 * real_vey as u128 / virtual_vey as u128) as u64
}

/// A launchpad curve of one token against VEY. External coins are not a reserve here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Curve {
    #[serde(with = "h256")]
    pub token: H256,
    pub virtual_vey: u64,
    pub virtual_tok: u64,
    pub real_vey: u64,
    pub tokens_left: u64,
    pub created_height: u64,
    #[serde(with = "h256")]
    pub creator: H256,
    pub supply: u64,
    pub graduated: bool,
    #[serde(with = "h256")]
    pub logo_hash: H256,
    /// Share the creator chose at launch, in parts per 10_000. Stays at that number after they trade.
    #[serde(default)]
    pub creator_bps: u64,
    /// When true, the first blocks cap one wallet. Chosen at creation. Off means no such cap.
    #[serde(default)]
    pub sniper: bool,
    /// One trade may move at most this many parts per 10_000. 0 means no extra limit.
    #[serde(default)]
    pub max_trade_bps: u64,
}

/// Holder facts the page may show. Percentages of supply, or of pool shares for the lock.
/// No account id is in here.
#[derive(Clone, Debug)]
pub struct PublicShares {
    pub largest_bps: Option<u64>,
    pub top5_bps: Option<u64>,
    pub top10_bps: Option<u64>,
    pub creator_bps: Option<u64>,
    pub locked_lp_bps: Option<u64>,
    pub pool_bps: u64,
    pub curve_bps: u64,
    pub burned_bps: Option<u64>,
    pub ledger_matches_supply: bool,
}
