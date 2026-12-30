//! Check a pool job before hashing it (pool v1). A miner-side check only: it changes no
//! network rule. The desktop miner and the browser miner use the same code.

use crate::{verify_tx_inclusion, PowHeader, Tx};
use serde_json::Value;
use veylon_crypto::hash::H256;
use veylon_crypto::keys::{AddrNet, Address};

fn hex32(s: &str) -> Result<H256, String> {
    let v = hex::decode(s).map_err(|_| "bad hex in the job".to_string())?;
    v.try_into().map_err(|_| "bad hash length in the job".to_string())
}

fn account(address: &str) -> Option<Address> {
    [AddrNet::Mainnet, AddrNet::Testnet].iter().find_map(|n| Address::decode_for(address, *n).ok())
}

/// Check that the job the pool handed out is the block it says: the header matches `header_pre_hex`,
/// the coinbase is the last transaction of the header's `tx_root`, it pays exactly the list the pool
/// shows, and it pays OUR address. Returns our share of the reward in percent. A pool that pays
/// shielded notes cannot be checked (the recipient is encrypted), so such a job is refused.
pub fn verify_pool_job(t: &Value, my_address: &str) -> Result<f64, String> {
    let header: PowHeader = serde_json::from_value(t["header"].clone()).map_err(|_| "the pool did not send the block header: it cannot be checked (older pool node)".to_string())?;
    if veylon_crypto::hash::to_hex(&header.pre_hash()) != t["header_pre_hex"].as_str().unwrap_or("") {
        return Err("the header does not match the job the pool wants you to mine".into());
    }
    if header.height != t["height"].as_u64().unwrap_or(u64::MAX) {
        return Err("the header height does not match the job".into());
    }
    let hashes: Vec<H256> = t["tx_hashes"].as_array().ok_or("no transaction list")?.iter().map(|x| hex32(x.as_str().unwrap_or(""))).collect::<Result<_, _>>()?;
    if hashes.is_empty() || hashes.len() > 5000 {
        return Err("bad transaction list".into());
    }
    let cb: Tx = serde_json::from_value(t["coinbase"].clone()).map_err(|_| "no coinbase in the job".to_string())?;
    if !verify_tx_inclusion(&header.tx_root, &hashes, hashes.len() - 1, &cb.hash()) {
        return Err("the coinbase shown is not the one inside the block the pool wants you to mine".into());
    }
    let Tx::Coinbase { payouts, outputs, .. } = &cb else { return Err("last transaction is not a coinbase".into()) };
    if payouts.is_empty() || !outputs.is_empty() {
        return Err("this pool pays hidden (shielded) notes, so the miner cannot check that it pays you".into());
    }
    let mine = account(my_address).ok_or("your payout address is not valid")?;
    let total: u128 = payouts.iter().map(|p| p.amount as u128).sum();
    let my: u128 = payouts.iter().filter(|p| p.account == mine.account_id).map(|p| p.amount as u128).sum();
    if my == 0 || total == 0 {
        return Err("the block pays nothing to your address".into());
    }
    // what the pool shows must be what the block pays
    let shown = t["payouts"].as_array().ok_or("no payout list")?;
    let mut a: Vec<(String, u64)> = vec![];
    for p in shown {
        let ad = account(p["address"].as_str().unwrap_or("")).ok_or("the pool shows a payout address that is not valid")?;
        a.push((veylon_crypto::hash::to_hex(&ad.account_id), p["amount"].as_u64().unwrap_or(0)));
    }
    let mut b: Vec<(String, u64)> = payouts.iter().map(|p| (veylon_crypto::hash::to_hex(&p.account), p.amount)).collect();
    a.sort();
    b.sort();
    if a != b {
        return Err("the payouts the pool shows are not what the block pays".into());
    }
    Ok(my as f64 * 100.0 / total as f64)
}
