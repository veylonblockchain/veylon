//! WebAssembly bindings: the browser wallet runs key generation (ML-DSA-65, ML-KEM-768),
//! note scanning and transaction building entirely client-side. Seeds never leave the browser.
use veylon_types::purse::{check_cheque, pack_cheque, redeem_tx, unpack_cheque, Purse};
use veylon_types::{handle, parse_qvl, fmt_qvl, Genesis, PowBlock, Tx};
use veylon_wallet_core::{Recipient, Wallet, WalletData};
use wasm_bindgen::prelude::*;

mod minepool;
mod swap;

/// Select the address network before creating/using a wallet: "testnet-v2" (veyt1...), "mainnet" (vey1...), "testnet-1" (legacy).
#[wasm_bindgen]
pub fn set_network(name: &str) -> Result<(), JsValue> {
    use veylon_crypto::keys::{set_addr_net, AddrNet};
    set_addr_net(match name {
        "testnet-v2" | "testnet" | "devnet" => AddrNet::Testnet,
        "mainnet" => AddrNet::Mainnet,
        "testnet-1" | "v1" => AddrNet::Legacy,
        _ => return Err(JsValue::from_str("unknown network (testnet-v2 | mainnet | testnet-1)")),
    });
    Ok(())
}

/// Argon2id (64 MiB, 3 passes, 1 lane): 32-byte AES-256-GCM key that encrypts the wallet at rest.
#[wasm_bindgen]
pub fn argon2id_key(password: &str, salt: &[u8]) -> Result<Vec<u8>, JsValue> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(65536, 3, 1, Some(32)).map_err(e)?;
    let mut out = vec![0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, &mut out).map_err(e)?;
    Ok(out)
}

/// True if `sig_hex` is a release-key (ML-DSA-65) signature of `data` (format of `veylon-node release sign`).
#[wasm_bindgen]
pub fn release_verify(data: &[u8], sig_hex: &str, pk_hex: &str) -> bool {
    let msg = veylon_crypto::hash::hash("veylon.release.file.v1", &[data]);
    match (hex::decode(pk_hex), hex::decode(sig_hex.trim())) {
        (Ok(pk), Ok(sig)) => veylon_crypto::mldsa::verify(&pk, &msg, &sig),
        _ => false,
    }
}

/// Hash pairs of 32-byte children into parents (the note tree's own function); for helper threads.
#[wasm_bindgen]
pub fn hash_pairs(flat: &[u8]) -> Vec<u8> {
    veylon_crypto::tree::hash_pairs(flat)
}

#[wasm_bindgen]
pub struct WebWallet {
    w: Wallet,
    unknown_txs: u64,
}

#[wasm_bindgen]
extern "C" {
    /// Gigabytes of memory the browser reports (Chromium: 0.25 to 8 or more); other browsers have no such value.
    #[wasm_bindgen(thread_local_v2, js_namespace = ["globalThis", "navigator"], js_name = deviceMemory)]
    static DEVICE_MEMORY: JsValue;
}

/// The 16-coin zero-knowledge proof needs about 460 MiB, so only a device that reports 8 GB or more builds it.
/// Anywhere else a payment spends up to 4 coins (77 MiB) and small coins are merged first.
fn with_device_limit(mut w: Wallet) -> Wallet {
    #[cfg(target_arch = "wasm32")]
    {
        w.small_device = DEVICE_MEMORY.with(|v| v.as_f64()).unwrap_or(0.0) < 8.0;
    }
    w
}

fn e<E: ToString>(x: E) -> JsValue {
    JsValue::from_str(&x.to_string())
}

#[wasm_bindgen]
impl WebWallet {
    /// Create a brand-new wallet with a random seed (OS/browser CSPRNG).
    #[wasm_bindgen(constructor)]
    pub fn new() -> WebWallet {
        WebWallet { w: with_device_limit(Wallet::generate()), unknown_txs: 0 }
    }
    pub fn from_seed(seed_hex: &str) -> Result<WebWallet, JsValue> {
        Ok(WebWallet { w: with_device_limit(Wallet::from_seed_hex(seed_hex).map_err(e)?), unknown_txs: 0 })
    }
    /// Number of transactions of kinds unknown to this wallet build that were skipped while syncing
    /// (non-zero => the page should be reloaded to get an updated wallet).
    pub fn unknown_tx_count(&self) -> u64 {
        self.unknown_txs
    }
    pub fn seed(&self) -> String {
        self.w.seed_hex().unwrap_or_default()
    }
    pub fn address(&self) -> String {
        self.w.address().unwrap_or_default()
    }
    pub fn account_id(&self) -> String {
        self.w.account_id_hex()
    }
    pub fn viewing_key(&self) -> String {
        serde_json::to_string(&self.w.viewing_key()).unwrap_or_default()
    }
    pub fn synced_height(&self) -> u64 {
        self.w.data.synced_height
    }
    pub fn export_state(&self) -> String {
        serde_json::to_string(&self.w.data).unwrap_or_default()
    }
    pub fn import_state(&mut self, json: &str) -> Result<(), JsValue> {
        let d: WalletData = serde_json::from_str(json).map_err(e)?;
        self.w.data = d;
        Ok(())
    }
    pub fn reset_state(&mut self) {
        self.w.data = WalletData::default();
    }
    /// The node says whether zero-knowledge payments are switched on (`zk` in `/api/scan`).
    pub fn set_zk(&mut self, on: bool) {
        self.w.set_zk(on);
    }
    pub fn ingest_genesis(&mut self, json: &str) -> Result<(), JsValue> {
        let g: Genesis = serde_json::from_str(json).map_err(e)?;
        use veylon_crypto::keys::{addr_net, AddrNet};
        let want = if g.chain_id.contains("mainnet") { AddrNet::Mainnet } else if g.chain_id.contains("testnet-1") { AddrNet::Legacy } else { AddrNet::Testnet };
        if addr_net() != want {
            return Err(e(format!("this wallet is set to a different network than the node ({})", g.chain_id)));
        }
        self.w.ingest_genesis(&g).map_err(e)
    }
    /// `json` is an array of committed blocks (from /api/blocks).
    pub fn ingest_blocks(&mut self, json: &str) -> Result<u64, JsValue> {
        let (bs, unknown) = veylon_wallet_core::parse_blocks_lenient(json).map_err(e)?;
        if !unknown.is_empty() {
            self.unknown_txs += unknown.len() as u64;
        }
        for b in &bs {
            self.w.ingest_block(b).map_err(e)?;
        }
        Ok(self.w.data.synced_height)
    }
    /// `json` is the `/api/scan` response `{from, to, tip, blocks:[CompactBlock]}`.
    pub fn ingest_scan(&mut self, json: &str) -> Result<u64, JsValue> {
        #[derive(serde::Deserialize)]
        struct Scan {
            to: u64,
            blocks: Vec<veylon_types::CompactBlock>,
            zk: Option<bool>,
        }
        let s: Scan = serde_json::from_str(json).map_err(|x| e(x.to_string()))?;
        if let Some(on) = s.zk {
            self.w.set_zk(on);
        }
        self.w.ingest_compact(s.to, &s.blocks).map_err(e)?;
        Ok(self.w.data.synced_height)
    }
    /// For a helper thread: which outputs of a `/api/scan` page are addressed to this wallet (positions over all outputs of the page).
    pub fn scan_hits(&self, json: &str) -> Result<Vec<u32>, JsValue> {
        #[derive(serde::Deserialize)]
        struct Scan {
            blocks: Vec<veylon_types::CompactBlock>,
        }
        let s: Scan = serde_json::from_str(json).map_err(|x| e(x.to_string()))?;
        Ok(self.w.scan_hits(&s.blocks))
    }
    /// Same as `ingest_scan`, but only the outputs listed in `hits` (from `scan_hits` on the same page) are decrypted here.
    pub fn ingest_scan_hinted(&mut self, json: &str, hits: Vec<u32>) -> Result<u64, JsValue> {
        #[derive(serde::Deserialize)]
        struct Scan {
            to: u64,
            blocks: Vec<veylon_types::CompactBlock>,
            zk: Option<bool>,
        }
        let s: Scan = serde_json::from_str(json).map_err(|x| e(x.to_string()))?;
        if let Some(on) = s.zk {
            self.w.set_zk(on);
        }
        let set: std::collections::HashSet<u32> = hits.into_iter().collect();
        self.w.ingest_compact_hinted(s.to, &s.blocks, Some(&set)).map_err(e)?;
        Ok(self.w.data.synced_height)
    }
    pub fn balance(&self) -> String {
        let b = self.w.balance();
        serde_json::json!({
            "spendable": fmt_qvl(b.spendable), "pending": fmt_qvl(b.pending),
            "spendable_base": b.spendable, "unspent_notes": b.unspent_notes,
            "synced_height": b.synced_height
        })
        .to_string()
    }
    /// Root of this wallet's note tree: it is the anchor of the next payment. A node accepts a payment only
    /// if it knows this root, so the wallet can compare it with the node's (self-check after a chain reorganisation).
    pub fn tree_root(&self) -> String {
        veylon_crypto::hash::to_hex(&self.w.data.tree.root())
    }
    /// How many notes one payment may spend now: 16 from the wide-scheme height (QIP-0039, mainnet block 58 000), else 4.
    pub fn input_cap(&self) -> u32 {
        self.w.input_cap() as u32
    }
    pub fn notes(&self) -> String {
        let v: Vec<_> = self.w.data.notes.iter().map(|n| serde_json::json!({
            "value": fmt_qvl(n.note.value), "height": n.height, "spent": n.spent, "pending": n.pending, "memo": n.memo
        })).collect();
        serde_json::to_string(&v).unwrap()
    }
    /// Build the fast-path cache of the note tree, at most `budget` hashes per call; true when it is complete.
    /// The page calls it in small steps after a sync and shows `paths_progress`, so a payment never waits for it.
    /// While on, new coins are not hashed into the tree as they arrive (a long first read hashes afterwards in several threads).
    pub fn tree_lazy(&mut self, v: bool) {
        self.w.tree_lazy(v);
    }
    /// The next hashes the tree cache needs, or empty when none: 16 header bytes (level u32, first node u64, count u32, little-endian)
    /// then `count` 64-byte pairs. Hash them with `hash_pairs` (in any thread) and give the answer to `tree_put`.
    pub fn tree_work(&self, max: u32) -> Vec<u8> {
        match self.w.tree_work(max as usize) {
            None => Vec::new(),
            Some((d, start, pairs)) => {
                let mut v = Vec::with_capacity(16 + pairs.len());
                v.extend_from_slice(&(d as u32).to_le_bytes());
                v.extend_from_slice(&(start as u64).to_le_bytes());
                v.extend_from_slice(&((pairs.len() / 64) as u32).to_le_bytes());
                v.extend_from_slice(&pairs);
                v
            }
        }
    }
    pub fn tree_put(&mut self, level: u32, start: u32, nodes: &[u8]) -> Result<(), JsValue> {
        self.w.tree_put(level as usize, start as usize, nodes).map_err(e)
    }
    pub fn prepare_paths(&mut self, budget: u32) -> bool {
        self.w.prepare_paths(budget as usize)
    }
    /// "done/needed" hashes of the cache.
    pub fn paths_progress(&self) -> String {
        let (d, n) = self.w.paths_progress();
        format!("{d}/{n}")
    }
    pub fn build_send(&mut self, to: &str, amount: &str, fee: &str, memo: &str) -> Result<String, JsValue> {
        self.w.prepare_paths(usize::MAX); // no-op when the page already did it
        let r = Recipient { address: to.trim().to_string(), amount: parse_qvl(amount).map_err(e)?, memo: memo.to_string() };
        let tx = self.w.build_send(&[r], parse_qvl(fee).map_err(e)?).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    pub fn build_stake(&mut self, validator: u32, amount: &str, fee: &str) -> Result<String, JsValue> {
        self.w.prepare_paths(usize::MAX);
        let tx = self.w.build_stake(validator, parse_qvl(amount).map_err(e)?, parse_qvl(fee).map_err(e)?).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Move private (shielded) VEY to this wallet's public account, e.g. to pay a ".vey" name.
    pub fn build_unshield(&mut self, amount_base: u64, fee_base: u64) -> Result<String, JsValue> {
        self.w.prepare_paths(usize::MAX);
        let tx = self.w.build_unshield(None, amount_base, fee_base).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Move private VEY straight to another public account (64 hex), e.g. the Genesis Treasury. The amount becomes public.
    pub fn build_unshield_to(&mut self, to_account_hex: &str, amount_base: u64, fee_base: u64) -> Result<String, JsValue> {
        let to = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
        self.w.prepare_paths(usize::MAX);
        let tx = self.w.build_unshield(Some(to), amount_base, fee_base).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    pub fn build_unstake(&self, validator: u32, amount: &str, nonce: u64) -> Result<String, JsValue> {
        let tx = self.w.build_unstake(validator, parse_qvl(amount).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    pub fn build_withdraw(&self, amount_base: u64, nonce: u64) -> Result<String, JsValue> {
        let tx = self.w.build_withdraw(amount_base, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Forge: create a native VRC-1 token (fee >= 1 VEY, paid from shielded balance). `supply` is in base units.
    pub fn build_token_create(&mut self, symbol: &str, name: &str, decimals: u8, supply: &str, fee: &str) -> Result<String, JsValue> {
        let sup: u64 = supply.trim().parse().map_err(|_| e("supply must be a whole number of base units"))?;
        let tx = self.w.build_token_create(symbol, name, decimals, sup, parse_qvl(fee).map_err(e)?).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Forge: send `amount` base units of token `token_hex` to account id `to_account_hex`.
    pub fn build_token_transfer(&mut self, token_hex: &str, to_account_hex: &str, amount: &str, fee: &str) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let to = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
        let amt: u64 = amount.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let tx = self.w.build_token_transfer(token, to, amt, parse_qvl(fee).map_err(e)?).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// L2 (testnet): sign a transfer (`kind` "transfer") or a withdrawal request ("withdraw") for the L2 sequencer; returns JSON.
    pub fn sign_l2_tx(&mut self, rollup: u32, kind: &str, to_account_hex: &str, amount: &str, nonce: u64) -> Result<String, JsValue> {
        let amt: u64 = amount.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let tx = match kind {
            "withdraw" => self.w.sign_l2_tx(rollup, true, [0u8; 32], amt, nonce).map_err(e)?,
            "transfer" => {
                let to = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
                self.w.sign_l2_tx(rollup, false, to, amt, nonce).map_err(e)?
            }
            "deposit" => {
                let lock = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
                self.w.sign_l2_deposit(rollup, lock, amt, nonce).map_err(e)?
            }
            _ => return Err(e("kind must be transfer, withdraw or deposit")),
        };
        Ok(tx.to_json().to_string())
    }
    /// Test chain only. Return a lock that no batch has credited, or an unspent credited lock
    /// after the fast lane has posted nothing for the halt window. Returns the signed transaction.
    pub fn build_l2_deposit_refund(&mut self, lock_hex: &str, fee_base: &str, nonce: u64) -> Result<String, JsValue> {
        let lock = veylon_crypto::hash::from_hex32(lock_hex.trim()).map_err(e)?;
        let fee: u64 = fee_base.trim().parse().map_err(|_| e("fee must be a whole number of base units"))?;
        let tx = self.w.build_l2_deposit_refund(lock, fee, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Test chain only. Lock public VEY. Returns the signed transaction and the lock id.
    pub fn build_l2_deposit(&mut self, rollup: u32, amount_base: &str, fee_base: &str, nonce: u64) -> Result<String, JsValue> {
        let amount: u64 = amount_base.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let fee: u64 = fee_base.trim().parse().map_err(|_| e("fee must be a whole number of base units"))?;
        let tx = self.w.build_l2_deposit(rollup, amount, fee, nonce).map_err(e)?;
        let lock = veylon_crypto::hash::to_hex(&tx.hash());
        Ok(serde_json::json!({ "tx": tx, "lock": lock }).to_string())
    }
    /// Test chain only. Pay a credited lock back. `blob_hex` is the anchored withdrawal batch.
    pub fn build_l2_exit_claim(&mut self, lock_hex: &str, blob_hex: &str, fee_base: &str, nonce: u64) -> Result<String, JsValue> {
        let lock = veylon_crypto::hash::from_hex32(lock_hex.trim()).map_err(e)?;
        let blob = hex::decode(blob_hex.trim()).map_err(|_| e("the batch is not hex"))?;
        let fee: u64 = fee_base.trim().parse().map_err(|_| e("fee must be a whole number of base units"))?;
        let tx = self.w.build_l2_exit_claim(lock, blob, fee, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Test chain only. List a token on the VEY curve. `supply_base` is base units. `logo_hex` is 64 hex or empty.
    pub fn build_curve_create(&mut self, symbol: &str, name: &str, decimals: u8, supply_base: &str, logo_hex: &str, creator_bps: u32, sniper: bool, max_trade_bps: u32, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let supply: u64 = supply_base.trim().parse().map_err(|_| e("supply must be a whole number of base units"))?;
        let logo = if logo_hex.trim().is_empty() {
            [0u8; 32]
        } else {
            veylon_crypto::hash::from_hex32(logo_hex.trim()).map_err(e)?
        };
        let pk = self.w.account_pk().map_err(e)?;
        let tx = self.w.build_curve_create(symbol.trim(), name.trim(), decimals, supply, logo, creator_bps as u64, sniper, max_trade_bps as u64, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        let id = veylon_crypto::hash::to_hex(&veylon_types::launch_token_id(&pk, symbol.trim(), nonce));
        Ok(serde_json::json!({ "tx": tx, "token": id }).to_string())
    }
    /// Test chain only. Buy the curve. Amounts are base units. Returns the signed transaction.
    pub fn build_curve_buy(&mut self, token_hex: &str, vey_in_base: &str, min_out_base: &str, deadline: u64, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let vey_in: u64 = vey_in_base.trim().parse().map_err(|_| e("VEY amount must be a whole number of base units"))?;
        let min_out: u64 = min_out_base.trim().parse().map_err(|_| e("minimum out must be a whole number of base units"))?;
        let tx = self.w.build_curve_buy(token, vey_in, min_out, deadline, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Test chain only. Sell back to the curve, up to the VEY it holds. Amounts are base units.
    pub fn build_curve_sell(&mut self, token_hex: &str, token_in_base: &str, min_out_base: &str, deadline: u64, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let token_in: u64 = token_in_base.trim().parse().map_err(|_| e("token amount must be a whole number of base units"))?;
        let min_out: u64 = min_out_base.trim().parse().map_err(|_| e("minimum out must be a whole number of base units"))?;
        let tx = self.w.build_curve_sell(token, token_in, min_out, deadline, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1 (Veylon Pools, testnet): open the VEY pool of `token_hex` with a first deposit of both sides (base units).
    pub fn build_pool_create(&mut self, token_hex: &str, vey_amount: &str, token_amount: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let vey: u64 = vey_amount.trim().parse().map_err(|_| e("VEY amount must be a whole number of base units"))?;
        let tok: u64 = token_amount.trim().parse().map_err(|_| e("token amount must be a whole number of base units"))?;
        let tx = self.w.build_pool_create(token, vey, tok, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1: add liquidity at the pool's current ratio; `token_max` caps the tokens taken.
    pub fn build_pool_add(&mut self, token_hex: &str, vey_amount: &str, token_max: &str, min_shares: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let vey: u64 = vey_amount.trim().parse().map_err(|_| e("VEY amount must be a whole number of base units"))?;
        let tok: u64 = token_max.trim().parse().map_err(|_| e("token limit must be a whole number of base units"))?;
        let shares: u64 = min_shares.trim().parse().map_err(|_| e("minimum shares must be a whole number"))?;
        let tx = self.w.build_pool_add(token, vey, tok, shares, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1: give back pool shares for VEY and the token, with minimums.
    pub fn build_pool_remove(&mut self, token_hex: &str, shares: &str, min_vey: &str, min_token: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let sh: u64 = shares.trim().parse().map_err(|_| e("shares must be a whole number"))?;
        let mv: u64 = min_vey.trim().parse().map_err(|_| e("minimum VEY must be a whole number of base units"))?;
        let mt: u64 = min_token.trim().parse().map_err(|_| e("minimum token must be a whole number of base units"))?;
        let tx = self.w.build_pool_remove(token, sh, mv, mt, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1.1: lock pool shares until block `until` (testnet).
    pub fn build_pool_lock(&mut self, token_hex: &str, shares: &str, until: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let sh: u64 = shares.trim().parse().map_err(|_| e("shares must be a whole number"))?;
        let un: u64 = until.trim().parse().map_err(|_| e("lock end must be a block height"))?;
        let tx = self.w.build_pool_lock(token, sh, un, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Staking (test chain): lock `amount` VEY base units; `days` is 0 (flexible), 30, 90 or 180.
    pub fn build_vault_lock(&mut self, amount: &str, days: u16, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let amt: u64 = amount.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let tx = self.w.build_vault_lock(amt, days, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Staking (test chain): take the reward of one lock.
    pub fn build_vault_claim(&mut self, position_hex: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let position = veylon_crypto::hash::from_hex32(position_hex.trim()).map_err(e)?;
        let tx = self.w.build_vault_claim(position, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Staking (test chain): stop one lock.
    pub fn build_vault_exit(&mut self, position_hex: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let position = veylon_crypto::hash::from_hex32(position_hex.trim()).map_err(e)?;
        let tx = self.w.build_vault_exit(position, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1.1: token + pool in one transaction (testnet). `lock_until` "0" = no lock. Amounts in base units.
    #[allow(clippy::too_many_arguments)]
    pub fn build_token_launch(&mut self, symbol: &str, name: &str, decimals: u8, supply: &str, vey_amount: &str, token_amount: &str, lock_until: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let sp: u64 = supply.trim().parse().map_err(|_| e("supply must be a whole number of base units"))?;
        let vey: u64 = vey_amount.trim().parse().map_err(|_| e("VEY amount must be a whole number of base units"))?;
        let tok: u64 = token_amount.trim().parse().map_err(|_| e("token amount must be a whole number of base units"))?;
        let lu: u64 = lock_until.trim().parse().map_err(|_| e("lock end must be a block height (0 = none)"))?;
        let tx = self.w.build_token_launch(symbol.trim(), name.trim(), decimals, sp, vey, tok, lu, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// DEX v1: swap in one pool. `vey_in` true = VEY for the token; false = token for VEY.
    /// `min_out` (base units) must be > 0; `deadline` is the last L1 block height that accepts it.
    #[allow(clippy::too_many_arguments)]
    pub fn build_pool_swap(&mut self, token_hex: &str, vey_in: bool, amount_in: &str, min_out: &str, deadline: u64, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let token = veylon_crypto::hash::from_hex32(token_hex.trim()).map_err(e)?;
        let amt: u64 = amount_in.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let min: u64 = min_out.trim().parse().map_err(|_| e("minimum output must be a whole number of base units"))?;
        let tx = self.w.build_pool_swap(token, vey_in, amt, min, deadline, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Lock VEY for another account until a block. `hash_alg` is sha256, hash160 or blake3.
    /// `hashlock_hex` is the hash of a 32-byte secret the recipient keeps. The fee comes out of the lock.
    #[allow(clippy::too_many_arguments)]
    pub fn build_htlc_create(&mut self, to_account_hex: &str, amount: &str, hash_alg: &str, hashlock_hex: &str, refund_height: u64, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let to = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
        let alg = veylon_types::HashLock::parse(hash_alg).ok_or_else(|| e("lock kind must be sha256, hash160 or blake3"))?;
        let lock = hex::decode(hashlock_hex.trim()).map_err(e)?;
        let amt: u64 = amount.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let tx = self.w.build_htlc_create(to, amt, alg, lock, refund_height, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Take a locked payment by showing the 32-byte secret (hex).
    pub fn build_htlc_claim(&mut self, htlc_hex: &str, preimage_hex: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let id = veylon_crypto::hash::from_hex32(htlc_hex.trim()).map_err(e)?;
        let pre = hex::decode(preimage_hex.trim()).map_err(e)?;
        let tx = self.w.build_htlc_claim(id, pre, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Take a locked payment back after the refund block.
    pub fn build_htlc_refund(&mut self, htlc_hex: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let id = veylon_crypto::hash::from_hex32(htlc_hex.trim()).map_err(e)?;
        let tx = self.w.build_htlc_refund(id, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Lock id for a lock this wallet creates with `nonce`. Known before the transaction is in a block.
    pub fn htlc_id(&self, nonce: u64) -> String {
        let id = veylon_types::htlc_id(&self.w.data.chain_id, &self.w.account_id(), nonce);
        veylon_crypto::hash::to_hex(&id)
    }
    /// Plain account transfer (base units) to an account id (64 hex). Used to pay the Genesis Treasury for storage.
    pub fn build_transfer(&mut self, to_account_hex: &str, amount: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let to = veylon_crypto::hash::from_hex32(to_account_hex.trim()).map_err(e)?;
        let amt: u64 = amount.trim().parse().map_err(|_| e("amount must be a whole number of base units"))?;
        let tx = self.w.build_transfer(to, amt, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Forge L2: anchor a rollup state root (+ optional data blob, hex) on Veylon; this wallet is the sequencer.
    pub fn build_l2_commit(&mut self, rollup: u32, l2_height: u64, state_root_hex: &str, data_hex: &str, fee: &str) -> Result<String, JsValue> {
        let root = veylon_crypto::hash::from_hex32(state_root_hex.trim()).map_err(e)?;
        let data = if data_hex.trim().is_empty() { vec![] } else { hex::decode(data_hex.trim()).map_err(e)? };
        let tx = self.w.build_l2_commit(rollup, l2_height, root, data, parse_qvl(fee).map_err(e)?).map_err(e)?;
        self.w.mark_pending(&tx);
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Developer testnet (Veylon Capsule): pack the files, split them into 8 fragments and sign the
    /// site record with this wallet's account key. `files_json` = [{"path":..,"data":hex}].
    /// Returns {record, bundle, root, fragment_bytes}.
    pub fn capsule_record(&self, chain_id: &str, name: &str, files_json: &str, issued_ms: f64) -> Result<String, JsValue> {
        if !veylon_types::is_test_chain(chain_id) {
            return Err(e("the capsule test signs for test networks only"));
        }
        let seed = veylon_crypto::hash::from_hex32(&self.w.seed_hex().ok_or_else(|| e("this wallet cannot sign"))?).map_err(e)?;
        let list: Vec<serde_json::Value> = serde_json::from_str(files_json).map_err(e)?;
        let mut files = vec![];
        for f in &list {
            let path = f["path"].as_str().ok_or_else(|| e("file without a path"))?.to_string();
            let data = hex::decode(f["data"].as_str().unwrap_or("")).map_err(e)?;
            files.push(veylon_vey::File { path, data });
        }
        let name = veylon_vey::full_name(name).map_err(e)?;
        let bundle = veylon_vey::pack(files).map_err(e)?;
        let (manifest, _) = veylon_vey::split(&name, &bundle).map_err(e)?;
        let issued = issued_ms as u64;
        let record = veylon_vey::SiteRecord::sign(&veylon_crypto::keys::account_signing_key(&seed), chain_id, &name, &manifest, issued, issued);
        Ok(serde_json::json!({"record": record, "bundle": hex::encode(&bundle), "root": manifest.id_hex(), "fragment_bytes": manifest.shard_size}).to_string())
    }
    /// T7: register or renew a ".vey" name. Signed by the transparent account key; the price
    /// (tiered by label length) is computed here and must match the chain's schedule.
    /// nonce = the account's next transparent nonce (from /api/account).
    pub fn build_domain_register(&self, name: &str, terms: u32, fee: &str, nonce: u64, height: u32) -> Result<String, JsValue> {
        let tx = self.w.build_domain_register(name, terms, parse_qvl(fee).map_err(e)?, nonce, height as u64).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// `label.parent.vey`. `target_hex` is the account that will control it; empty removes it.
    pub fn build_domain_sub(&self, parent: &str, label: &str, target_hex: &str, fee: &str, nonce: u64) -> Result<String, JsValue> {
        let target = match target_hex.trim() {
            "" => [0u8; 32],
            h => veylon_crypto::hash::from_hex32(h).map_err(e)?,
        };
        let tx = self.w.build_domain_sub(parent, label, target, parse_qvl(fee).map_err(e)?, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Short name `vey1@...`: claim suggestion `counter` of length tier `tier`. No balance is needed;
    /// the proof of work takes a few seconds.
    pub fn build_handle_claim(&self, tier: u8, counter: u32, anchor_hex: &str, pow_bits: u32) -> Result<String, JsValue> {
        let anchor = veylon_crypto::hash::from_hex32(anchor_hex.trim()).map_err(e)?;
        let tx = self.w.build_handle_claim(tier, counter, anchor, pow_bits).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Point the name at `to` (a full address; empty = this wallet) or switch it off / on.
    pub fn build_handle_update(&self, name: &str, to: &str, active: bool, seq: u32, anchor_hex: &str, pow_bits: u32) -> Result<String, JsValue> {
        let anchor = veylon_crypto::hash::from_hex32(anchor_hex.trim()).map_err(e)?;
        let address = if to.trim().is_empty() {
            self.w.handle_address().map_err(e)?
        } else {
            handle::pack_address(&veylon_crypto::keys::Address::decode(to.trim()).map_err(e)?)
        };
        let tx = self.w.build_handle_update(name, address, active, seq, anchor, pow_bits).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// Signed offline contact card (JSON) for a name generated from this wallet's key.
    pub fn contact_card(&self, name: &str) -> Result<String, JsValue> {
        Ok(serde_json::to_string(&self.w.build_contact_card(name).map_err(e)?).unwrap())
    }
    pub fn clear_pending(&mut self) {
        self.w.clear_pending();
    }
    /// Free notes locked by a payment that never reached a block (older than `max_age_blocks`). Returns how many.
    pub fn release_stale_pending(&mut self, max_age_blocks: u64) -> u64 {
        self.w.release_stale_pending(max_age_blocks) as u64
    }
    // ---------- offline payment purses (module PURSE v1, test chains only) ----------
    /// Lock `value` + `bond` for the accounts in `members_json` (array of account ids).
    #[allow(clippy::too_many_arguments)]
    pub fn build_purse_open(&self, value: &str, bond: &str, members_json: &str, expiry: u64, redeem_until: u64, fee_base: u64, nonce: u64) -> Result<String, JsValue> {
        let ids: Vec<String> = serde_json::from_str(members_json).map_err(e)?;
        let members = ids.iter().map(|m| veylon_crypto::hash::from_hex32(m.trim())).collect::<Result<Vec<_>, _>>().map_err(e)?;
        let tx = self.w.build_purse_open(parse_qvl(value).map_err(e)?, parse_qvl(bond).map_err(e)?, members, expiry, redeem_until, fee_base, nonce).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// One offline payment: `total` (base units) given to `payee` from `purse` so far. Returns the
    /// packed cheque as hex, ready for QR or copy and paste.
    pub fn sign_cheque(&self, purse: &str, payee: &str, total_base: u64) -> Result<String, JsValue> {
        let p = veylon_crypto::hash::from_hex32(purse.trim()).map_err(e)?;
        let to = veylon_crypto::hash::from_hex32(payee.trim()).map_err(e)?;
        let c = self.w.sign_cheque(p, to, total_base).map_err(e)?;
        Ok(hex::encode(pack_cheque(&c)))
    }
    /// The recipient's offline check against the purse record synced while online.
    pub fn check_cheque(&self, purse_json: &str, cheque_hex: &str, height: u64, previous_total: u64) -> Result<String, JsValue> {
        let p: Purse = serde_json::from_str(purse_json).map_err(e)?;
        let c = unpack_cheque(&hex::decode(cheque_hex.trim()).map_err(e)?).map_err(e)?;
        let me = self.w.current_account_id();
        let r = check_cheque(&self.w.data.chain_id, &p, &c, &me, height, previous_total).map_err(e)?;
        Ok(serde_json::json!({"amount": r.amount, "total": c.total, "guaranteed": r.guaranteed, "redeem_until": p.redeem_until}).to_string())
    }
    /// The signed redemption of a cheque made out to this wallet. Any node or relay may carry it.
    pub fn build_purse_redeem(&self, cheque_hex: &str, fee_base: u64) -> Result<String, JsValue> {
        let c = unpack_cheque(&hex::decode(cheque_hex.trim()).map_err(e)?).map_err(e)?;
        let tx = self.w.build_purse_redeem(&c, fee_base).map_err(e)?;
        Ok(serde_json::to_string(&tx).unwrap())
    }
    /// The same signed redemption in a compact form for a relay device:
    /// "VR1" | fee | key length | payee key | signature length | signature | packed cheque.
    pub fn purse_redeem_envelope(&self, cheque_hex: &str, fee_base: u64) -> Result<String, JsValue> {
        let c = unpack_cheque(&hex::decode(cheque_hex.trim()).map_err(e)?).map_err(e)?;
        let Tx::PurseRedeem { payee_pk, sig, .. } = self.w.build_purse_redeem(&c, fee_base).map_err(e)? else {
            return Err(e("not a redemption"));
        };
        let mut v = b"VR1".to_vec();
        v.extend_from_slice(&fee_base.to_le_bytes());
        for part in [&payee_pk, &sig] {
            v.extend_from_slice(&(part.len() as u16).to_le_bytes());
            v.extend_from_slice(part);
        }
        v.extend_from_slice(&pack_cheque(&c));
        Ok(hex::encode(v))
    }
}

/// Rebuild the redemption transaction from a relay envelope. A relay cannot change anything in it:
/// the payee's signature covers the whole transaction.
#[wasm_bindgen]
pub fn envelope_tx(envelope_hex: &str) -> Result<String, JsValue> {
    let v = hex::decode(envelope_hex.trim()).map_err(e)?;
    let bad = || e("not a Veylon redemption envelope");
    if v.len() < 11 || &v[..3] != b"VR1" {
        return Err(bad());
    }
    let fee = u64::from_le_bytes(v[3..11].try_into().map_err(|_| bad())?);
    let mut at = 11;
    let mut take = || -> Result<Vec<u8>, JsValue> {
        let n = v.get(at..at + 2).ok_or_else(bad)?;
        let n = u16::from_le_bytes([n[0], n[1]]) as usize;
        let part = v.get(at + 2..at + 2 + n).ok_or_else(bad)?.to_vec();
        at += 2 + n;
        Ok(part)
    };
    let payee_pk = take()?;
    let payee_sig = take()?;
    let c = unpack_cheque(v.get(at..).ok_or_else(bad)?).map_err(e)?;
    let mut tx = redeem_tx(&c, payee_pk, fee);
    if let Tx::PurseRedeem { sig, .. } = &mut tx {
        *sig = payee_sig;
    }
    Ok(serde_json::to_string(&tx).unwrap())
}

impl Default for WebWallet {
    fn default() -> Self {
        Self::new()
    }
}

/// Which purse a packed cheque belongs to, whom it pays and the running total.
#[wasm_bindgen]
pub fn cheque_info(cheque_hex: &str) -> Result<String, JsValue> {
    let c = unpack_cheque(&hex::decode(cheque_hex.trim()).map_err(e)?).map_err(e)?;
    Ok(serde_json::json!({"purse": hex::encode(c.purse), "payee": hex::encode(c.payee), "total": c.total, "bytes": 75 + c.sig.len()}).to_string())
}

/// A QR code of `text` as an SVG image (error correction L, quiet zone included).
#[wasm_bindgen]
pub fn qr_svg(text: &str) -> Result<String, JsValue> {
    use qrcodegen::{QrCode, QrCodeEcc};
    let q = QrCode::encode_text(text, QrCodeEcc::Low).map_err(|_| e("too long for one QR code"))?;
    let n = q.size();
    let mut path = String::new();
    for y in 0..n {
        for x in 0..n {
            if q.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + 4, y + 4));
            }
        }
    }
    let s = n + 8;
    Ok(format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {s} {s}\" shape-rendering=\"crispEdges\"><rect width=\"{s}\" height=\"{s}\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>"))
}

/// T7: quote the price of a ".vey" name for 'terms' terms. Returns JSON
/// {"label","terms","price_base","price"} or an error for an invalid name / term count.
/// Token creation fee (base units) on the given chain.
#[wasm_bindgen]
pub fn token_create_fee(chain_id: &str) -> u64 {
    veylon_types::fee_schedule(chain_id).token_create_fee
}

#[wasm_bindgen]
pub fn domain_quote(name: &str, terms: u32) -> Result<String, JsValue> {
    domain_quote_for("veylon-mainnet", 0, name, terms)
}

/// Same as domain_quote, with the fee schedule of the given chain (testnet-v2 keeps its original schedule).
#[wasm_bindgen]
pub fn domain_quote_for(chain_id: &str, height: u32, name: &str, terms: u32) -> Result<String, JsValue> {
    use veylon_types as vt;
    let height = height as u64;
    let label = vt::normalize_domain(name).map_err(e)?;
    vt::domain_label_check(chain_id, height, &label).map_err(e)?;
    let flex = vt::domain_flex_active(chain_id, height);
    let price = vt::domain_price_at(chain_id, height, &label, terms).ok_or_else(|| e(vt::domain_terms_hint(chain_id, height)))?;
    let entry = if flex { vt::domain_flex_entry(&label) } else { 0 };
    let (burned, to_treasury, _) = vt::domain_split(chain_id, height, price);
    Ok(serde_json::json!({
        "label": label, "terms": terms, "price_base": price, "price": fmt_qvl(price),
        "flex": flex, "forever": flex && terms == vt::DOMAIN_FOREVER,
        "entry_base": entry, "entry": fmt_qvl(entry), "rent_base": price - entry, "rent": fmt_qvl(price - entry),
        "burned_base": burned, "burned": fmt_qvl(burned),
        "to_treasury_base": to_treasury, "to_treasury": fmt_qvl(to_treasury),
        "premium": flex && label.len() <= 2,
    })
    .to_string())
}

/// Domain rules of a chain for the wallet UI (flex = days 1..max_days or forever, 1-100 chars).
#[wasm_bindgen]
pub fn domain_rules(chain_id: &str, height: u32) -> String {
    use veylon_types as vt;
    let flex = vt::domain_flex_active(chain_id, height as u64);
    serde_json::json!({
        "flex": flex, "forever": vt::DOMAIN_FOREVER, "max_days": vt::DOMAIN_FLEX_MAX_DAYS,
        "min_len": if flex { vt::DOMAIN_FLEX_MIN_LEN } else { vt::DOMAIN_MIN_LEN },
        "max_len": if flex { vt::DOMAIN_FLEX_MAX_LEN } else { vt::DOMAIN_MAX_LEN },
        "max_terms": vt::DOMAIN_MAX_TERMS, "term_blocks": vt::DOMAIN_TERM_BLOCKS,
        "subdomains": vt::domain_v2_active(chain_id, height as u64), "max_depth": vt::DOMAIN_MAX_DEPTH,
        "max_subdomains": vt::DOMAIN_MAX_SUBDOMAINS, "grace_days": vt::DOMAIN_GRACE_DAYS,
        "entry_days": vt::DOMAIN_FLEX_ENTRY_DAYS, "forever_rent_days": vt::DOMAIN_FLEX_FOREVER_DAYS,
    })
    .to_string()
}

// ---------- short names vey1@... (module HANDLE v1) ----------

/// Canonical form of a typed name, or why it is not a Veylon handle.
#[wasm_bindgen]
pub fn handle_parse(input: &str) -> Result<String, JsValue> {
    Ok(handle::parse_handle(input).map_err(e)?.name)
}

/// One character away from each other (for the look-alike warning).
#[wasm_bindgen]
pub fn handle_looks_alike(a: &str, b: &str) -> bool {
    handle::looks_alike(a, b)
}

fn handle_view(name: &str, address: &[u8]) -> Result<String, JsValue> {
    let a = handle::unpack_address(address).map_err(e)?;
    Ok(serde_json::json!({"name": name, "address": a.encode(), "fingerprint": handle::handle_fingerprint(address)}).to_string())
}

/// The payer's own check of what a node answered: the record and the two raw blocks, each passed as
/// the text the node sent. Returns JSON {name, address, fingerprint}.
#[wasm_bindgen]
pub fn handle_verify(chain_id: &str, name: &str, record: &str, claim_block: &str, last_block: &str) -> Result<String, JsValue> {
    let rec: handle::HandleProof = serde_json::from_str(record).map_err(e)?;
    let claim: PowBlock = serde_json::from_str(claim_block).map_err(e)?;
    let last: PowBlock = serde_json::from_str(last_block).map_err(e)?;
    let address = handle::verify_proof(chain_id, name, &rec, &claim, &last).map_err(e)?;
    handle_view(&rec.name, &address)
}

/// Check an offline contact card. Returns JSON {name, address, fingerprint}.
#[wasm_bindgen]
pub fn contact_card_check(chain_id: &str, card: &str) -> Result<String, JsValue> {
    let c: handle::ContactCard = serde_json::from_str(card).map_err(e)?;
    if c.chain_id != chain_id {
        return Err(e(format!("this card belongs to another network ({})", c.chain_id)));
    }
    c.verify().map_err(e)?;
    handle_view(&c.handle, &c.address)
}
