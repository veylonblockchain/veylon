//! BTC <-> VEY swaps in the browser wallet. Keys, the secret, message signatures, the Bitcoin payment
//! proof and the next step are all worked out here; the page only fetches data and sends what it gets back.
//! Amounts that do not fit in a JavaScript number travel as text.

use std::str::FromStr;

use veylon_btcswap::bitcoin::address::NetworkUnchecked;
use veylon_btcswap::bitcoin::consensus::encode::{deserialize, serialize_hex};
use veylon_btcswap::bitcoin::{Address, OutPoint, ScriptBuf, Transaction, TxMerkleNode, Txid};
use veylon_btcswap::engine::{self, BtcSeen, HtlcView, Mine, Role, Seen};
use veylon_btcswap::msg::{self, Body, Signed, Terms};
use veylon_btcswap::spv::{Checkpoint, Headers};
use veylon_btcswap::timing::{rules, TakerPays};
use veylon_btcswap::{keys, BtcLock, Funding, MIN_LOCK_SATS};
use wasm_bindgen::prelude::*;

use crate::{e, WebWallet};

fn whole(x: f64) -> Result<u64, JsValue> {
    if x >= 0.0 && x < 9_007_199_254_740_992.0 && x.fract() == 0.0 {
        Ok(x as u64)
    } else {
        Err(e("not a whole number"))
    }
}

fn signed(json: &str) -> Result<Signed, JsValue> {
    serde_json::from_str(json).map_err(|_| e("the message cannot be read"))
}

fn transaction(hex_text: &str) -> Result<Transaction, JsValue> {
    let bytes = hex::decode(hex_text.trim()).map_err(|_| e("the Bitcoin transaction cannot be read"))?;
    deserialize(&bytes).map_err(|_| e("the Bitcoin transaction cannot be read"))
}

fn txid(text: &str) -> Result<Txid, JsValue> {
    Txid::from_str(text.trim()).map_err(|_| e("the transaction id is wrong"))
}

fn branch(json: &str) -> Result<Vec<TxMerkleNode>, JsValue> {
    let list: Vec<String> = serde_json::from_str(json).map_err(|_| e("the payment proof cannot be read"))?;
    list.iter().map(|h| TxMerkleNode::from_str(h).map_err(|_| e("the payment proof cannot be read"))).collect()
}

fn role(name: &str) -> Result<Role, JsValue> {
    match name {
        "maker" => Ok(Role::Maker),
        "taker" => Ok(Role::Taker),
        _ => Err(e("the role is maker or taker")),
    }
}

fn pays(name: &str) -> Result<TakerPays, JsValue> {
    match name {
        "btc" => Ok(TakerPays::Btc),
        "vey" => Ok(TakerPays::Vey),
        _ => Err(e("the taker pays btc or vey")),
    }
}

/// A fresh number for a new offer or take.
#[wasm_bindgen]
pub fn swap_new_nonce() -> f64 {
    keys::new_nonce() as f64
}

/// Is this an address of that Bitcoin network ("bitcoin", "signet" or "regtest")?
#[wasm_bindgen]
pub fn swap_address_ok(network: &str, address: &str) -> bool {
    let Ok(network) = msg::network(network) else { return false };
    address.trim().parse::<Address<NetworkUnchecked>>().is_ok_and(|a| a.is_valid_for_network(network))
}

/// The waiting times of one direction, in blocks. `pays` is what the taker pays with: "btc" or "vey".
#[wasm_bindgen]
pub fn swap_rules(taker_pays: &str) -> Result<String, JsValue> {
    let r = rules(pays(taker_pays)?);
    Ok(serde_json::json!({
        "first_lock": r.first_lock, "second_lock": r.second_lock,
        "first_confirmations": r.first_confirmations, "second_confirmations": r.second_confirmations,
        "min_sats": MIN_LOCK_SATS,
    })
    .to_string())
}

/// Check a received message: signature and contents. Returns `{id, from, body}`.
#[wasm_bindgen]
pub fn swap_open(chain: &str, message_json: &str) -> Result<String, JsValue> {
    let m = signed(message_json)?.open(chain).map_err(e)?;
    Ok(serde_json::json!({"id": m.id, "from": hex::encode(m.from), "body": m.body}).to_string())
}

/// One swap, proven by its three signed messages.
#[wasm_bindgen]
pub struct Swap {
    terms: Terms,
}

impl Swap {
    fn lock(&self, timeout: u32) -> Result<BtcLock, JsValue> {
        self.terms.btc_lock(timeout).map_err(e)
    }
}

#[wasm_bindgen]
impl Swap {
    #[wasm_bindgen(constructor)]
    pub fn new(chain: &str, offer_json: &str, take_json: &str, accept_json: &str) -> Result<Swap, JsValue> {
        Ok(Swap { terms: Terms::new(chain, &signed(offer_json)?, &signed(take_json)?, &signed(accept_json)?).map_err(e)? })
    }

    pub fn terms(&self) -> String {
        let t = &self.terms;
        serde_json::json!({
            "offer": t.offer_id, "take": t.take_id, "pays": t.pays, "vey": t.vey.to_string(), "sats": t.sats,
            "hash": hex::encode(t.hash), "maker": hex::encode(t.maker), "taker": hex::encode(t.taker),
            "network": t.network.to_string(), "offer_nonce": t.offer_nonce, "take_nonce": t.take_nonce,
            "accept_expires": t.accept_expires,
        })
        .to_string()
    }

    /// The next step for `role`. `btc_json` and `htlc_json` are "" when there is nothing yet;
    /// `htlc_json` is the node's answer exactly as received.
    #[allow(clippy::too_many_arguments)]
    pub fn next(&self, side: &str, mine_json: &str, now: f64, btc_tip: u32, btc_json: &str, vey_height: f64, htlc_json: &str) -> Result<String, JsValue> {
        let mine: Mine = serde_json::from_str(mine_json).map_err(e)?;
        let btc: Option<BtcSeen> = if btc_json.is_empty() { None } else { Some(serde_json::from_str(btc_json).map_err(e)?) };
        let htlc: Option<HtlcView> = if htlc_json.is_empty() { None } else { Some(serde_json::from_str(htlc_json).map_err(e)?) };
        let seen = Seen { now: whole(now)?, btc_tip, btc, vey_height: whole(vey_height)?, htlc };
        serde_json::to_string(&engine::next(&self.terms, role(side)?, &mine, &seen)).map_err(e)
    }

    /// The Bitcoin address of the lock with this timeout.
    pub fn lock_address(&self, timeout: u32) -> Result<String, JsValue> {
        Ok(self.lock(timeout)?.address(self.terms.network).to_string())
    }

    /// What a Bitcoin transaction says about the lock: `{exact, vout, sats}`. The transaction is not
    /// proven to be in a block by this; use `BtcChain::payment` for that.
    pub fn funding(&self, timeout: u32, tx_hex: &str) -> Result<String, JsValue> {
        let tx = transaction(tx_hex)?;
        let want = self.lock(timeout)?.script().to_p2wsh();
        let mut outputs = tx.output.iter().enumerate().filter(|(_, o)| o.script_pubkey == want).peekable();
        let first = *outputs.peek().ok_or_else(|| e("no output pays this swap"))?;
        // an output with the agreed amount counts even when the same transaction also pays another
        let (vout, out) = outputs.find(|(_, o)| o.value.to_sat() == self.terms.sats).unwrap_or(first);
        Ok(serde_json::json!({
            "txid": tx.compute_txid().to_string(), "vout": vout, "sats": out.value.to_sat(),
            "exact": out.value.to_sat() == self.terms.sats,
        })
        .to_string())
    }

    /// The id of a transaction that spends this payment of the lock, or "" when it spends something else.
    /// Nothing more is proven: the transaction is real only once it is shown to be in a block.
    pub fn spends(&self, funding_txid: &str, vout: u32, spend_hex: &str) -> Result<String, JsValue> {
        let spend = transaction(spend_hex)?;
        let from = OutPoint { txid: txid(funding_txid)?, vout };
        let found = spend.input.iter().any(|i| i.previous_output == from);
        Ok(if found { spend.compute_txid().to_string() } else { String::new() })
    }

    /// The secret, read from a Bitcoin transaction that took the lock. "" for a refund or another spend.
    pub fn secret_from_btc(&self, timeout: u32, funding_txid: &str, vout: u32, spend_hex: &str) -> Result<String, JsValue> {
        let spend = transaction(spend_hex)?;
        let from = OutPoint { txid: txid(funding_txid)?, vout };
        Ok(self.lock(timeout)?.secret_from(&spend, from).map(hex::encode).unwrap_or_default())
    }
}

/// Where a claim or a refund sends the coins.
fn destination(swap: &Swap, address: &str) -> Result<ScriptBuf, JsValue> {
    let a: Address<NetworkUnchecked> = address.trim().parse().map_err(|_| e("this is not a Bitcoin address"))?;
    Ok(a.require_network(swap.terms.network).map_err(|_| e("this address belongs to another Bitcoin network"))?.script_pubkey())
}

#[wasm_bindgen]
impl WebWallet {
    fn swap_seed(&self) -> Result<[u8; 32], JsValue> {
        let hex_text = self.w.seed_hex().ok_or_else(|| e("this wallet cannot sign"))?;
        veylon_crypto::hash::from_hex32(&hex_text).map_err(e)
    }

    fn swap_nonce(swap: &Swap, side: &str) -> Result<u64, JsValue> {
        Ok(match role(side)? {
            Role::Maker => swap.terms.offer_nonce,
            Role::Taker => swap.terms.take_nonce,
        })
    }

    /// My Bitcoin public key for the offer or take with this number.
    pub fn swap_btc_key(&self, nonce: f64) -> Result<String, JsValue> {
        Ok(keys::btc_key(&self.swap_seed()?, whole(nonce)?).1.to_string())
    }

    /// The fingerprint of the secret of my take.
    pub fn swap_hash(&self, take_nonce: f64) -> Result<String, JsValue> {
        Ok(hex::encode(keys::swap_secret(&self.swap_seed()?, whole(take_nonce)?).1))
    }

    /// My secret for this swap, as the taker. Showing it on either chain is what releases the coins.
    pub fn swap_secret(&self, swap: &Swap) -> Result<String, JsValue> {
        let (secret, hash) = keys::swap_secret(&self.swap_seed()?, swap.terms.take_nonce);
        if hash != swap.terms.hash {
            return Err(e("this wallet did not make the secret of this swap"));
        }
        Ok(hex::encode(secret))
    }

    /// Sign a swap message for the network of this wallet. Returns the message as it travels.
    pub fn swap_sign(&self, body_json: &str) -> Result<String, JsValue> {
        let body: Body = serde_json::from_str(body_json).map_err(e)?;
        let chain = self.w.data.chain_id.clone();
        if chain.is_empty() {
            return Err(e("the wallet has not seen the network yet"));
        }
        let pk = self.w.account_pk().map_err(e)?;
        if pk.len() != veylon_crypto::mldsa::PK_LEN {
            return Err(e("swaps need an ML-DSA-65 account key"));
        }
        let signer = self.w.account_signer().map_err(e)?;
        let message = Signed::new(&chain, &body, &pk, |digest| Ok::<_, JsValue>(signer.sign(digest)))?;
        // a message the network would refuse is not handed to the page
        message.open(&chain).map_err(e)?;
        serde_json::to_string(&message).map_err(e)
    }

    /// The signed Bitcoin transaction that takes the lock with the secret. `secret_hex` is "" for
    /// the side that made the secret.
    #[allow(clippy::too_many_arguments)]
    pub fn swap_btc_claim(&self, swap: &Swap, side: &str, timeout: u32, funding_txid: &str, vout: u32, sats: f64, to_address: &str, fee_sats: f64, secret_hex: &str) -> Result<String, JsValue> {
        let secret = if secret_hex.is_empty() { self.swap_secret(swap)? } else { secret_hex.to_string() };
        let secret = veylon_crypto::hash::from_hex32(&secret).map_err(e)?;
        let key = keys::btc_key(&self.swap_seed()?, Self::swap_nonce(swap, side)?).0;
        let funding = Funding { outpoint: OutPoint { txid: txid(funding_txid)?, vout }, sats: whole(sats)? };
        let tx = swap.lock(timeout)?.claim(funding, &secret, &key, &destination(swap, to_address)?, whole(fee_sats)?).map_err(e)?;
        Ok(serialize_hex(&tx))
    }

    /// The signed Bitcoin transaction that takes my own coins back after the timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn swap_btc_refund(&self, swap: &Swap, side: &str, timeout: u32, funding_txid: &str, vout: u32, sats: f64, to_address: &str, fee_sats: f64) -> Result<String, JsValue> {
        let key = keys::btc_key(&self.swap_seed()?, Self::swap_nonce(swap, side)?).0;
        let funding = Funding { outpoint: OutPoint { txid: txid(funding_txid)?, vout }, sats: whole(sats)? };
        let tx = swap.lock(timeout)?.refund(funding, &key, &destination(swap, to_address)?, whole(fee_sats)?).map_err(e)?;
        Ok(serialize_hex(&tx))
    }
}

/// Bitcoin block headers from a built-in starting block, checked one by one.
#[wasm_bindgen]
pub struct BtcChain {
    headers: Headers,
}

#[wasm_bindgen]
impl BtcChain {
    #[wasm_bindgen(constructor)]
    pub fn new(network: &str, checkpoint_json: &str) -> Result<BtcChain, JsValue> {
        let checkpoint: Checkpoint = serde_json::from_str(checkpoint_json).map_err(e)?;
        Ok(BtcChain { headers: Headers::new(msg::network(network).map_err(e)?, &checkpoint).map_err(e)? })
    }

    /// Add consecutive headers (a JSON list of 80-byte hex) starting at `from_height`.
    pub fn connect(&mut self, from_height: u32, headers_json: &str) -> Result<u32, JsValue> {
        let list: Vec<String> = serde_json::from_str(headers_json).map_err(e)?;
        self.headers.connect(from_height, &list).map_err(e)
    }

    pub fn tip(&self) -> u32 {
        self.headers.tip_height()
    }

    pub fn base(&self) -> u32 {
        self.headers.base_height()
    }

    /// The header at a height, for saving. "" when not known.
    pub fn header_hex(&self, height: u32) -> String {
        self.headers.header(height).map(serialize_hex).unwrap_or_default()
    }

    /// The block id at a height, to see where another server's chain leaves this one. "" when not known.
    pub fn block_hash(&self, height: u32) -> String {
        self.headers.header(height).map(|h| h.block_hash().to_string()).unwrap_or_default()
    }

    /// Confirmations of a transaction, proven by its Merkle path.
    pub fn confirmations(&self, tx: &str, height: u32, branch_json: &str, pos: u32) -> Result<u32, JsValue> {
        self.headers.confirmations(txid(tx)?, height, &branch(branch_json)?, pos).map_err(e)
    }

    /// The payment of a swap lock, proven to be in a block: `{txid, vout, sats, exact, confirmations}`.
    pub fn payment(&self, swap: &Swap, timeout: u32, tx_hex: &str, height: u32, branch_json: &str, pos: u32) -> Result<String, JsValue> {
        let tx = transaction(tx_hex)?;
        // a 64-byte transaction could be confused with an inner node of the Merkle tree
        if tx.base_size() == 64 {
            return Err(e("the payment is not proven to be in that block"));
        }
        let mut found: serde_json::Value = serde_json::from_str(&swap.funding(timeout, tx_hex)?).map_err(e)?;
        let conf = self.headers.confirmations(tx.compute_txid(), height, &branch(branch_json)?, pos).map_err(e)?;
        found["confirmations"] = conf.into();
        Ok(found.to_string())
    }
}
