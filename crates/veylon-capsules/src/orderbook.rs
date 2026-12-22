//! Core Veylon P2P Orderbook & Atomic HTLC Escrow (`$0`-Capital Price Discovery).
//!
//! Shared across Veylon SuperApp, Website, CLI, and VeilOS.
//! - Orders are signed with real FIPS 204 `ML-DSA-65` keys (`fips204`).
//! - Crossing `BuyVey` and `SellVey` orders match deterministically by price-time priority into
//!   `EscrowTrade` records settled atomically via `BLAKE3` hashlock preimage reveal or refunded
//!   cleanly on timeout.
//! - `PriceTicker` computes real market prices strictly from live orders and matched/settled
//!   trades — zero synthetic prices, zero upfront liquidity required.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::economics::VEY_ATOMIC_UNITS;
use crate::error::CapsuleError;
use crate::keyring::{verify_ml_dsa_65_with_context, MlDsaKeypair};
use crate::manifest::Hash;

const CTX_ORDER_ID: &str = "Veylon/Orderbook/OrderId/v1";
const CTX_ORDER_SIGN: &str = "Veylon/Orderbook/OrderSign/v1";
const CTX_TRADE_ID: &str = "Veylon/Orderbook/TradeId/v1";
const CTX_HTLC_LOCK: &str = "Veylon/Orderbook/Htlc/v1";
const DSA_CTX_ORDERBOOK: &[u8] = b"Veylon/Orderbook/v1";

const SECONDS_PER_DAY: u64 = 86_400;

/// Side of a P2P `VEY` limit order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OrderSide {
    BuyVey,
    SellVey,
}

impl OrderSide {
    fn tag(self) -> u8 {
        match self {
            OrderSide::BuyVey => 0,
            OrderSide::SellVey => 1,
        }
    }
}

/// Supported stablecoin quote assets for `$0`-capital P2P price discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum QuoteAsset {
    Usdc,
    Usdt,
}

impl QuoteAsset {
    fn tag(self) -> u8 {
        match self {
            QuoteAsset::Usdc => 0,
            QuoteAsset::Usdt => 1,
        }
    }
}

/// Compute the canonical `BLAKE3` HTLC hashlock for a secret `preimage`.
pub fn compute_htlc_hashlock(preimage: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_HTLC_LOCK);
    h.update(preimage);
    *h.finalize().as_bytes()
}

/// A limit order authenticated by the maker's real FIPS 204 `ML-DSA-65` signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOrder {
    /// Deterministic BLAKE3 identifier committing to the order parameters.
    pub order_id: Hash,
    /// Maker's 1,952-byte `ML-DSA-65` public key.
    pub maker_pubkey: Vec<u8>,
    /// `BuyVey` or `SellVey`.
    pub side: OrderSide,
    /// `Usdc` or `Usdt`.
    pub quote_asset: QuoteAsset,
    /// Order size in atomic `VEY` units (`1 VEY = 10^9`).
    pub vey_amount: u64,
    /// Limit price per `1.0 VEY` in micro-USD (`1_000_000` = `$1.00`).
    pub price_micro_usd: u64,
    /// Unix timestamp (seconds) after which this order expires.
    pub expiry_unix: u64,
    /// Maker-chosen anti-replay nonce.
    pub nonce: u64,
    /// Maker's 3,309-byte `ML-DSA-65` signature over canonical order bytes.
    pub signature: Vec<u8>,
}

fn compute_order_id(
    maker_pubkey: &[u8],
    side: OrderSide,
    quote_asset: QuoteAsset,
    vey_amount: u64,
    price_micro_usd: u64,
    expiry_unix: u64,
    nonce: u64,
) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_ORDER_ID);
    h.update(&(maker_pubkey.len() as u32).to_le_bytes());
    h.update(maker_pubkey);
    h.update(&[side.tag(), quote_asset.tag()]);
    h.update(&vey_amount.to_le_bytes());
    h.update(&price_micro_usd.to_le_bytes());
    h.update(&expiry_unix.to_le_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

fn order_signing_digest(order: &SignedOrder) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_ORDER_SIGN);
    h.update(&order.order_id);
    h.update(&(order.maker_pubkey.len() as u32).to_le_bytes());
    h.update(&order.maker_pubkey);
    h.update(&[order.side.tag(), order.quote_asset.tag()]);
    h.update(&order.vey_amount.to_le_bytes());
    h.update(&order.price_micro_usd.to_le_bytes());
    h.update(&order.expiry_unix.to_le_bytes());
    h.update(&order.nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

impl SignedOrder {
    /// Construct and sign a new `SignedOrder` with the maker's real `ML-DSA-65` keypair.
    pub fn create_signed(
        maker: &MlDsaKeypair,
        side: OrderSide,
        quote_asset: QuoteAsset,
        vey_amount: u64,
        price_micro_usd: u64,
        expiry_unix: u64,
        nonce: u64,
    ) -> Result<Self, CapsuleError> {
        if vey_amount == 0 || price_micro_usd == 0 {
            return Err(CapsuleError::InvalidParams(
                "order vey_amount and price_micro_usd must be > 0".to_string(),
            ));
        }
        let maker_pubkey = maker.public_key().to_vec();
        let order_id = compute_order_id(
            &maker_pubkey,
            side,
            quote_asset,
            vey_amount,
            price_micro_usd,
            expiry_unix,
            nonce,
        );
        let mut order = Self {
            order_id,
            maker_pubkey,
            side,
            quote_asset,
            vey_amount,
            price_micro_usd,
            expiry_unix,
            nonce,
            signature: Vec::new(),
        };
        let digest = order_signing_digest(&order);
        order.signature = maker.sign_with_context(&digest, DSA_CTX_ORDERBOOK)?;
        Ok(order)
    }

    /// Verify structural fields, canonical `order_id`, and real `ML-DSA-65` signature.
    pub fn verify(&self) -> Result<(), CapsuleError> {
        if self.vey_amount == 0 || self.price_micro_usd == 0 {
            return Err(CapsuleError::InvalidParams(
                "order vey_amount and price_micro_usd must be > 0".to_string(),
            ));
        }
        let expected_id = compute_order_id(
            &self.maker_pubkey,
            self.side,
            self.quote_asset,
            self.vey_amount,
            self.price_micro_usd,
            self.expiry_unix,
            self.nonce,
        );
        if self.order_id != expected_id {
            return Err(CapsuleError::InvalidManifest(
                "SignedOrder order_id does not match canonical parameters".to_string(),
            ));
        }
        let digest = order_signing_digest(self);
        if !verify_ml_dsa_65_with_context(
            &self.maker_pubkey,
            &digest,
            &self.signature,
            DSA_CTX_ORDERBOOK,
        ) {
            return Err(CapsuleError::Crypto(
                "SignedOrder ML-DSA-65 signature verification failed".to_string(),
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of an atomic HTLC escrow trade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscrowState {
    Locked,
    Settled,
    Refunded,
}

/// Matched P2P trade locked under a `BLAKE3` HTLC hashlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowTrade {
    pub trade_id: Hash,
    pub buy_order_id: Hash,
    pub sell_order_id: Hash,
    pub quote_asset: QuoteAsset,
    pub vey_amount: u64,
    pub quote_amount_micro_usd: u128,
    pub execution_price_micro_usd: u64,
    pub hashlock: Hash,
    pub timeout_unix: u64,
    pub matched_at_unix: u64,
    pub state: EscrowState,
}

/// Real market ticker derived strictly from active book depth and real matched/settled trades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTicker {
    pub quote_asset: QuoteAsset,
    pub last_trade_price_micro_usd: Option<u64>,
    pub best_bid_micro_usd: Option<u64>,
    pub best_ask_micro_usd: Option<u64>,
    pub volume_24h_vey: u128,
    pub trade_count: u64,
}

#[derive(Debug, Clone)]
struct RestingOrder {
    order: SignedOrder,
    remaining_vey: u64,
    seq: u64,
}

/// Deterministic price-time priority P2P orderbook and HTLC escrow state machine.
#[derive(Debug, Clone, Default)]
pub struct P2pOrderbook {
    next_seq: u64,
    resting: BTreeMap<Hash, RestingOrder>,
    seen_orders: BTreeMap<Hash, ()>,
    trades: BTreeMap<Hash, EscrowTrade>,
    trade_history: Vec<Hash>,
}

impl P2pOrderbook {
    /// Create a new empty `P2pOrderbook`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Submit a `SignedOrder`, verifying its `ML-DSA-65` signature and expiry, matching crossing
    /// resting orders in deterministic price-time priority, and locking matched fills in escrow.
    pub fn submit_order<F>(
        &mut self,
        order: SignedOrder,
        now_unix: u64,
        mut hashlock_provider: F,
        escrow_timeout_secs: u64,
    ) -> Result<Vec<EscrowTrade>, CapsuleError>
    where
        F: FnMut(&Hash, &Hash) -> Hash,
    {
        order.verify()?;
        if order.expiry_unix <= now_unix {
            return Err(CapsuleError::InvalidParams(format!(
                "order expired at {} (now={now_unix})",
                order.expiry_unix
            )));
        }
        if escrow_timeout_secs == 0 {
            return Err(CapsuleError::InvalidParams(
                "escrow_timeout_secs must be > 0".to_string(),
            ));
        }
        if self.seen_orders.contains_key(&order.order_id) {
            return Err(CapsuleError::InvalidParams(
                "duplicate order_id rejected".to_string(),
            ));
        }
        self.seen_orders.insert(order.order_id, ());

        // Prune expired resting orders before matching
        self.resting.retain(|_, r| r.order.expiry_unix > now_unix);

        let mut remaining = order.vey_amount;
        let mut matched_trades = Vec::new();

        while remaining > 0 {
            let best_counterparty_id = self.find_best_match(&order);
            let Some(cp_id) = best_counterparty_id else {
                break;
            };

            let (fill_vey, exec_price, buy_id, sell_id) = {
                let cp = self
                    .resting
                    .get_mut(&cp_id)
                    .expect("counterparty exists");
                let fill = remaining.min(cp.remaining_vey);
                cp.remaining_vey -= fill;
                let exec_price = cp.order.price_micro_usd;
                let (b, s) = match order.side {
                    OrderSide::BuyVey => (order.order_id, cp.order.order_id),
                    OrderSide::SellVey => (cp.order.order_id, order.order_id),
                };
                (fill, exec_price, b, s)
            };

            if self.resting.get(&cp_id).is_some_and(|r| r.remaining_vey == 0) {
                self.resting.remove(&cp_id);
            }

            remaining -= fill_vey;
            let quote_amount_micro_usd =
                (u128::from(fill_vey) * u128::from(exec_price)) / u128::from(VEY_ATOMIC_UNITS);
            let hashlock = hashlock_provider(&buy_id, &sell_id);

            let trade_seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let trade_id = compute_trade_id(&buy_id, &sell_id, trade_seq, fill_vey, exec_price);

            let trade = EscrowTrade {
                trade_id,
                buy_order_id: buy_id,
                sell_order_id: sell_id,
                quote_asset: order.quote_asset,
                vey_amount: fill_vey,
                quote_amount_micro_usd,
                execution_price_micro_usd: exec_price,
                hashlock,
                timeout_unix: now_unix.saturating_add(escrow_timeout_secs),
                matched_at_unix: now_unix,
                state: EscrowState::Locked,
            };
            self.trades.insert(trade_id, trade.clone());
            self.trade_history.push(trade_id);
            matched_trades.push(trade);
        }

        if remaining > 0 {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.resting.insert(
                order.order_id,
                RestingOrder {
                    order,
                    remaining_vey: remaining,
                    seq,
                },
            );
        }

        Ok(matched_trades)
    }

    /// Atomically settle a `Locked` escrow trade by revealing the valid `BLAKE3` preimage
    /// before `timeout_unix`.
    pub fn settle_trade(
        &mut self,
        trade_id: &Hash,
        preimage: &[u8],
        now_unix: u64,
    ) -> Result<(), CapsuleError> {
        let trade = self
            .trades
            .get_mut(trade_id)
            .ok_or_else(|| CapsuleError::NotFound("escrow trade not found".to_string()))?;
        if trade.state != EscrowState::Locked {
            return Err(CapsuleError::InvalidParams(format!(
                "cannot settle trade in state {:?}",
                trade.state
            )));
        }
        if now_unix > trade.timeout_unix {
            return Err(CapsuleError::InvalidParams(
                "escrow trade timed out; only refund is allowed".to_string(),
            ));
        }
        if compute_htlc_hashlock(preimage) != trade.hashlock {
            return Err(CapsuleError::InvalidProof(
                "HTLC preimage does not match trade hashlock".to_string(),
            ));
        }
        trade.state = EscrowState::Settled;
        Ok(())
    }

    /// Refund a `Locked` escrow trade strictly after `timeout_unix`.
    pub fn refund_trade(&mut self, trade_id: &Hash, now_unix: u64) -> Result<(), CapsuleError> {
        let trade = self
            .trades
            .get_mut(trade_id)
            .ok_or_else(|| CapsuleError::NotFound("escrow trade not found".to_string()))?;
        if trade.state != EscrowState::Locked {
            return Err(CapsuleError::InvalidParams(format!(
                "cannot refund trade in state {:?}",
                trade.state
            )));
        }
        if now_unix <= trade.timeout_unix {
            return Err(CapsuleError::InvalidParams(
                "cannot refund escrow trade before timeout_unix".to_string(),
            ));
        }
        trade.state = EscrowState::Refunded;
        Ok(())
    }

    /// Inspect an `EscrowTrade` by its `trade_id`.
    pub fn get_trade(&self, trade_id: &Hash) -> Option<&EscrowTrade> {
        self.trades.get(trade_id)
    }

    /// Number of currently open resting orders.
    pub fn open_order_count(&self) -> usize {
        self.resting.len()
    }

    /// Compute the real `PriceTicker` for `quote_asset` at `now_unix`.
    pub fn ticker(&self, quote_asset: QuoteAsset, now_unix: u64) -> PriceTicker {
        let best_bid_micro_usd = self
            .resting
            .values()
            .filter(|r| {
                r.order.quote_asset == quote_asset
                    && r.order.side == OrderSide::BuyVey
                    && r.order.expiry_unix > now_unix
            })
            .map(|r| r.order.price_micro_usd)
            .max();

        let best_ask_micro_usd = self
            .resting
            .values()
            .filter(|r| {
                r.order.quote_asset == quote_asset
                    && r.order.side == OrderSide::SellVey
                    && r.order.expiry_unix > now_unix
            })
            .map(|r| r.order.price_micro_usd)
            .min();

        let window_start = now_unix.saturating_sub(SECONDS_PER_DAY);
        let mut last_trade_price_micro_usd = None;
        let mut volume_24h_vey: u128 = 0;
        let mut trade_count: u64 = 0;

        for tid in &self.trade_history {
            if let Some(t) = self.trades.get(tid) {
                if t.quote_asset != quote_asset || t.state == EscrowState::Refunded {
                    continue;
                }
                last_trade_price_micro_usd = Some(t.execution_price_micro_usd);
                trade_count += 1;
                if t.matched_at_unix >= window_start && t.matched_at_unix <= now_unix {
                    volume_24h_vey += u128::from(t.vey_amount);
                }
            }
        }

        PriceTicker {
            quote_asset,
            last_trade_price_micro_usd,
            best_bid_micro_usd,
            best_ask_micro_usd,
            volume_24h_vey,
            trade_count,
        }
    }

    fn find_best_match(&self, incoming: &SignedOrder) -> Option<Hash> {
        match incoming.side {
            OrderSide::BuyVey => self
                .resting
                .values()
                .filter(|r| {
                    r.order.quote_asset == incoming.quote_asset
                        && r.order.side == OrderSide::SellVey
                        && r.order.price_micro_usd <= incoming.price_micro_usd
                })
                .min_by_key(|r| (r.order.price_micro_usd, r.seq))
                .map(|r| r.order.order_id),
            OrderSide::SellVey => self
                .resting
                .values()
                .filter(|r| {
                    r.order.quote_asset == incoming.quote_asset
                        && r.order.side == OrderSide::BuyVey
                        && r.order.price_micro_usd >= incoming.price_micro_usd
                })
                .max_by_key(|r| (r.order.price_micro_usd, std::cmp::Reverse(r.seq)))
                .map(|r| r.order.order_id),
        }
    }
}

fn compute_trade_id(
    buy_id: &Hash,
    sell_id: &Hash,
    seq: u64,
    vey_amount: u64,
    exec_price: u64,
) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_TRADE_ID);
    h.update(buy_id);
    h.update(sell_id);
    h.update(&seq.to_le_bytes());
    h.update(&vey_amount.to_le_bytes());
    h.update(&exec_price.to_le_bytes());
    *h.finalize().as_bytes()
}
