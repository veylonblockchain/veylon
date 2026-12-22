//! Developer testnet only: a built-in faucet and on-demand mining.
//!
//! Both switches are environment variables and both are ignored unless the genesis chain id is a
//! test chain, so a mainnet node can never serve a faucet:
//!
//! * `QV_FAUCET=1`         - `GET/POST /api/faucet`, paid from the node's own mining wallet
//! * `QV_MINE_ON_DEMAND=1` - mine only while there is something to confirm, plus a rare heartbeat
//!
//! Test coins have no value.

use crate::pownode::Shared;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;
use veylon_types::{is_test_chain, Tx, UNIT};
use veylon_wallet_core::{Recipient, Wallet};

/// Seconds between two payouts to the same address.
const COOLDOWN_S: u64 = 600;
/// Seconds between two payouts from the same network address (one home has a phone and a computer).
const NET_COOLDOWN_S: u64 = 60;
/// Coins per request.
const AMOUNT: u64 = 20 * UNIT;
/// A payout that has not been mined after this long releases its reserved coins.
const PENDING_S: u64 = 120;

/// Blocks mined right after a new chain starts, so the faucet has coins.
const BOOTSTRAP_BLOCKS: u64 = 40;
/// Empty blocks mined on top of the last block that carried a transaction.
const CONFIRM_BLOCKS: u64 = 3;
/// Never faster than this, even when difficulty is low.
const MIN_SPACING_MS: u64 = 2_000;
/// An idle chain still produces one block this often, so "last block" stays meaningful.
const HEARTBEAT_MS: u64 = 600_000;

/// How long one refused request for lack of coins keeps the miner working.
const HUNGRY_S: u64 = 180;
/// The faucet had nothing to pay with: a node that joined a running chain has no coins yet.
static HUNGRY: Mutex<Option<Instant>> = Mutex::new(None);

fn hungry() -> bool {
    HUNGRY.lock().unwrap().is_some_and(|t| t.elapsed().as_secs() < HUNGRY_S)
}

/// Why the faucet could not pay, after asking the miner for coins.
fn empty(e: impl std::fmt::Display) -> String {
    *HUNGRY.lock().unwrap() = Some(Instant::now());
    format!("faucet is waiting for its last payout or is empty; retry in a minute ({e})")
}

fn flag(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1" || v == "true").unwrap_or(false)
}

pub fn faucet_enabled(chain_id: &str) -> bool {
    flag("QV_FAUCET") && is_test_chain(chain_id)
}

pub fn on_demand(chain_id: &str) -> bool {
    flag("QV_MINE_ON_DEMAND") && is_test_chain(chain_id)
}

/// The decision itself, separate from the node so it can be tested.
fn needs_block(height: u64, tip_age_ms: u64, mempool_len: usize, recent_tx: bool) -> bool {
    if tip_age_ms < MIN_SPACING_MS {
        return false;
    }
    height < BOOTSTRAP_BLOCKS || mempool_len > 0 || recent_tx || tip_age_ms >= HEARTBEAT_MS
}

/// Should an on-demand miner work right now?
pub fn wants_block(node: &Shared) -> bool {
    let n = node.lock().unwrap();
    let height = n.chain.height();
    let tip_ts = n.chain.block_at(height).map(|b| b.header.timestamp_ms).unwrap_or(0);
    let age = crate::genesis_builder::now_ms().saturating_sub(tip_ts);
    let recent_tx = (height.saturating_sub(CONFIRM_BLOCKS - 1)..=height)
        .any(|h| n.chain.block_at(h).map(|b| b.txs.iter().any(|t| !matches!(t, Tx::Coinbase { .. }))).unwrap_or(false));
    needs_block(height, age, n.mempool.len(), recent_tx || hungry())
}

struct Faucet {
    seed: String,
    wallet: Wallet,
    synced_hash: Option<[u8; 32]>,
    by_addr: HashMap<String, Instant>,
    by_ip: HashMap<String, Instant>,
    pending_since: Option<Instant>,
}

static FAUCET: Mutex<Option<Faucet>> = Mutex::new(None);
static KEY_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Remember where the node's mining key lives. The key never leaves this process.
pub fn set_key_file(path: PathBuf) {
    *KEY_FILE.lock().unwrap() = Some(path);
}

impl Faucet {
    fn open(node: &Shared) -> Result<Faucet, String> {
        let path = KEY_FILE.lock().unwrap().clone().ok_or("faucet has no key file")?;
        let seed = std::fs::read_to_string(&path).map_err(|_| "faucet wallet is missing".to_string())?.trim().to_string();
        let wallet = Self::fresh(&seed, node)?;
        Ok(Faucet { seed, wallet, synced_hash: None, by_addr: HashMap::new(), by_ip: HashMap::new(), pending_since: None })
    }

    fn fresh(seed: &str, node: &Shared) -> Result<Wallet, String> {
        let genesis = node.lock().unwrap().chain.genesis.clone();
        let mut w = Wallet::from_seed_hex(seed)?;
        w.ingest_genesis(&genesis)?;
        Ok(w)
    }

    /// Catch up with the confirmed chain; start over if the block we stopped at was replaced.
    fn sync(&mut self, node: &Shared) -> Result<(), String> {
        loop {
            let done = self.wallet.balance().synced_height;
            let (blocks, to, to_hash, tip, replaced) = {
                let n = node.lock().unwrap();
                let tip = n.chain.height().saturating_sub(n.cfg.scan_confirmations);
                let replaced = done > 0 && (done > tip || n.chain.block_at(done).map(|b| b.hash()) != self.synced_hash);
                let mut blocks = vec![];
                let mut to = tip;
                for h in done + 1..=tip {
                    if let Some(c) = n.chain.block_at(h).and_then(|b| b.compact()) {
                        blocks.push(c);
                        if blocks.len() >= 500 {
                            to = h;
                            break;
                        }
                    }
                }
                (blocks, to, n.chain.block_at(to).map(|b| b.hash()), tip, replaced)
            };
            if replaced {
                self.wallet = Self::fresh(&self.seed, node)?;
                self.synced_hash = None;
                continue;
            }
            if to > done {
                self.wallet.ingest_compact(to, &blocks)?;
                self.synced_hash = to_hash;
            }
            if to >= tip {
                return Ok(());
            }
        }
    }

    fn release_stale(&mut self) {
        if self.pending_since.map(|t| t.elapsed().as_secs() > PENDING_S).unwrap_or(false) {
            self.wallet.clear_pending();
            self.pending_since = None;
        }
    }
}

fn with_faucet<T>(node: &Shared, f: impl FnOnce(&mut Faucet) -> Result<T, String>) -> Result<T, String> {
    let mut slot = FAUCET.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(Faucet::open(node)?);
    }
    let faucet = slot.as_mut().expect("faucet");
    faucet.sync(node)?;
    faucet.release_stale();
    f(faucet)
}

pub struct Info {
    pub address: String,
    pub spendable: u64,
    /// what one transaction can pay (largest notes only)
    pub payable: u64,
    pub pending: u64,
}

pub fn info(node: &Shared) -> Result<Info, String> {
    with_faucet(node, |f| {
        let b = f.wallet.balance();
        Ok(Info { address: f.wallet.address().unwrap_or_default(), spendable: b.spendable, pending: b.pending, payable: f.wallet.payable() })
    })
}

pub const fn amount() -> u64 {
    AMOUNT
}

pub const fn cooldown_s() -> u64 {
    COOLDOWN_S
}

/// Most a single request may ask for, in whole test coins, however full the faucet is.
const MAX_ASK: u64 = 1_000_000;

/// The largest amount (whole test coins) one request can get right now: a quarter of what the faucet
/// can pay, so a few people can ask in a row, never more than `MAX_ASK`, never less than the default.
pub fn max_ask(spendable: u64) -> u64 {
    (spendable / UNIT / 4).clamp(AMOUNT / UNIT, MAX_ASK)
}

/// Send test coins to a testnet address. Returns the transaction hash.
pub fn request(node: &Shared, address: &str, ip: &str, ask: Option<u64>) -> Result<([u8; 32], u64), String> {
    if !address.starts_with("veyt1") {
        return Err("testnet addresses only (they start with veyt1); never paste a mainnet address here".into());
    }
    veylon_crypto::keys::Address::decode(address)?;
    let min_fee = node.lock().unwrap().chain.genesis.params.min_fee;
    with_faucet(node, |f| {
        let amount = match ask {
            None => AMOUNT,
            Some(whole) => {
                let max = max_ask(f.wallet.payable());
                if whole == 0 || whole > max {
                    return Err(format!("ask for 1 to {max} test coins (the faucet gives at most a quarter of what it holds)"));
                }
                whole * UNIT
            }
        };
        let local = ip == "127.0.0.1" || ip == "::1";
        for (map, key, wait) in [(&f.by_addr, address, COOLDOWN_S), (&f.by_ip, ip, NET_COOLDOWN_S)] {
            if let Some(t) = map.get(key).filter(|_| !(local && key == ip)) {
                if t.elapsed().as_secs() < wait {
                    return Err(format!("already sent; try again in {} s", wait - t.elapsed().as_secs()));
                }
            }
        }
        let tx = f
            .wallet
            .build_send(&[Recipient { address: address.to_string(), amount, memo: "Veylon testnet faucet (no value)".into() }], min_fee)
            .map_err(empty)?;
        let hash = node.lock().unwrap().submit_tx(tx.clone())?;
        f.wallet.mark_pending(&tx);
        f.pending_since = Some(Instant::now());
        f.by_addr.insert(address.to_string(), Instant::now());
        f.by_ip.insert(ip.to_string(), Instant::now());
        Ok((hash, amount))
    })
}

/// Test coins to an account's transparent balance, which is what a name registration spends.
pub fn pay_account(node: &Shared, account: veylon_crypto::hash::H256, ip: &str) -> Result<[u8; 32], String> {
    let min_fee = node.lock().unwrap().chain.genesis.params.min_fee;
    let key = veylon_crypto::hash::to_hex(&account);
    with_faucet(node, |f| {
        let local = ip == "127.0.0.1" || ip == "::1";
        for (map, k, wait) in [(&f.by_addr, key.as_str(), COOLDOWN_S), (&f.by_ip, ip, NET_COOLDOWN_S)] {
            if let Some(t) = map.get(k).filter(|_| !(local && k == ip)) {
                if t.elapsed().as_secs() < wait {
                    return Err(format!("already sent; try again in {} s", wait - t.elapsed().as_secs()));
                }
            }
        }
        let tx = f
            .wallet
            .build_unshield(Some(account), AMOUNT, min_fee)
            .map_err(empty)?;
        let hash = node.lock().unwrap().submit_tx(tx.clone())?;
        f.wallet.mark_pending(&tx);
        f.pending_since = Some(Instant::now());
        f.by_addr.insert(key.clone(), Instant::now());
        f.by_ip.insert(ip.to_string(), Instant::now());
        Ok(hash)
    })
}

static ADDRESS: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The faucet wallet's address once it has been opened (for "pay to" hints); empty before.
pub fn address_hint() -> String {
    ADDRESS.get().cloned().unwrap_or_default()
}

/// Coins the faucet wallet received whose private memo starts with `prefix`: (memo, value, height).
/// Used by Capsule v2 to see test payments sent with the memo `capsule:<id>`.
pub fn received(node: &Shared, prefix: &str) -> Result<Vec<(String, u64, u64)>, String> {
    with_faucet(node, |f| {
        if let Some(a) = f.wallet.address() {
            let _ = ADDRESS.set(a);
        }
        Ok(f.wallet.data.notes.iter().filter(|n| n.memo.starts_with(prefix)).map(|n| (n.memo.clone(), n.note.value, n.height)).collect())
    })
}

/// Write a capsule's content root to L1 (an L2 data commit signed by the faucet's account).
/// Returns the transaction, for its hash and its size.
pub fn anchor(node: &Shared, rollup: u32, seq: u64, root: veylon_crypto::hash::H256, data: Vec<u8>) -> Result<Tx, String> {
    let min_fee = node.lock().unwrap().chain.genesis.params.min_fee;
    with_faucet(node, |f| {
        let fee = min_fee + data.len() as u64 * veylon_types::L2_FEE_PER_BYTE;
        let tx = f.wallet.build_l2_commit(rollup, seq, root, data, fee)?;
        node.lock().unwrap().submit_tx(tx.clone())?;
        f.wallet.mark_pending(&tx);
        f.pending_since = Some(Instant::now());
        Ok(tx)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_never_apply_to_mainnet() {
        std::env::set_var("QV_FAUCET", "1");
        std::env::set_var("QV_MINE_ON_DEMAND", "1");
        assert!(!faucet_enabled("veylon-mainnet"));
        assert!(!on_demand("veylon-mainnet"));
        assert!(faucet_enabled("veylon-testnet-v3"));
        assert!(on_demand("veylon-testnet-v3"));
        std::env::remove_var("QV_FAUCET");
        std::env::remove_var("QV_MINE_ON_DEMAND");
        assert!(!faucet_enabled("veylon-testnet-v3"));
    }

    #[test]
    fn on_demand_mining_rule() {
        assert!(needs_block(0, 10_000, 0, false), "a new chain mines its first blocks");
        assert!(!needs_block(100, 10_000, 0, false), "idle chain rests");
        assert!(needs_block(100, 10_000, 1, false), "a waiting transaction is mined");
        assert!(needs_block(100, 10_000, 0, true), "a fresh transaction gets confirmations");
        assert!(!needs_block(100, 500, 1, true), "never faster than the minimum spacing");
        assert!(needs_block(100, HEARTBEAT_MS, 0, false), "heartbeat");
    }
}
