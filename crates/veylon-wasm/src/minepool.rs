//! Private mining pools (QIP-0044): what a wallet signs, and the request to join with an invite.
//!
//! Nothing here moves coins. A pool record only says who mines together and what the owner's fee is, and
//! a fee can only go to the signing wallet's own address. Whatever a node hands over is checked here
//! before it is signed: the record must carry this wallet's own signature, a join request the signature
//! of an invite that is still open.

use crate::{e, WebWallet};
use serde_json::{json, Value};
use veylon_crypto::agility::verify_any;
use veylon_crypto::hash::{from_hex32, random32, to_hex};
use veylon_crypto::keys::{account_id, Address};
use veylon_types::miningpool::*;
use wasm_bindgen::prelude::*;

/// An invite code is 16 random bytes.
const CODE_LEN: usize = 16;

fn code_bytes(code: &str) -> Result<Vec<u8>, JsValue> {
    hex::decode(code.trim()).ok().filter(|c| c.len() == CODE_LEN).ok_or_else(|| e("this invite code is not complete"))
}

fn text<'a>(v: &'a Value, what: &str) -> Result<&'a str, JsValue> {
    v[what].as_str().ok_or_else(|| e(format!("missing {what}")))
}

/// A record as it came from a node, accepted only with a valid signature of its owner.
fn open(chain_id: &str, record: &str) -> Result<SignedPool, JsValue> {
    let o: SignedPool = serde_json::from_str(record).map_err(e)?;
    o.pool.check_shape().map_err(e)?;
    if verify_any(&o.pool.owner_pk, &o.pool.message(chain_id), &o.sig, |_| true).is_none() {
        return Err(e("this pool record is not signed by its owner"));
    }
    Ok(o)
}

/// Sign a version of a pool and find its proof of work (a few seconds).
fn signed(w: &WebWallet, chain_id: &str, pool: MiningPool) -> Result<String, JsValue> {
    pool.check_shape().map_err(e)?;
    let msg = pool.message(chain_id);
    let sig = w.w.account_signer().map_err(e)?.sign(&msg);
    serde_json::to_string(&SignedPool { sig, pow_nonce: pool_pow_solve(&msg), pool }).map_err(e)
}

/// `{"id","name","fee_bps","members","seq"}` of a record whose signature holds.
#[wasm_bindgen]
pub fn mining_pool_check(chain_id: &str, record: &str) -> Result<String, JsValue> {
    let p = open(chain_id, record)?.pool;
    Ok(json!({"id": to_hex(&p.id(chain_id)), "name": p.name, "fee_bps": p.fee_bps, "members": p.members.len(), "seq": p.seq}).to_string())
}

/// The request to join a pool with `address`, signed by the key the invite code stands for. The code
/// itself is not part of it. Needs no wallet.
#[wasm_bindgen]
pub fn mining_pool_join(pool_id: &str, address: &str, code: &str) -> Result<String, JsValue> {
    let id = from_hex32(pool_id).map_err(e)?;
    let account = Address::decode(address.trim()).map_err(e)?.account_id;
    let key = invite_key(&code_bytes(code)?);
    Ok(json!({"pool": to_hex(&id), "address": address.trim(), "invite_pk": to_hex(key.public_key()), "sig": to_hex(&key.sign(&join_message(&id, &account))), "ts_ms": 0}).to_string())
}

#[wasm_bindgen]
impl WebWallet {
    /// The first version of a pool of this wallet: only a name and a fee.
    pub fn mining_pool_create(&self, chain_id: &str, name: &str, fee_bps: u32) -> Result<String, JsValue> {
        let owner_pk = self.w.account_pk().map_err(e)?;
        let owner = account_id(&owner_pk);
        // the account the owner mines to is the one inside their address
        let mut members = vec![owner];
        if self.w.account_id() != owner {
            members.push(self.w.account_id());
        }
        let fee_bps = u16::try_from(fee_bps).map_err(e)?;
        let fee_address = if fee_bps == 0 { String::new() } else { self.w.address().ok_or_else(|| e("view-only wallet"))? };
        let salt = u64::from_le_bytes(random32()[..8].try_into().expect("8 bytes")) & POOL_NUMBER_MAX;
        signed(self, chain_id, MiningPool { owner_pk, salt, name: name.trim().to_string(), fee_bps, fee_address, members, removed: vec![], invites: vec![], seq: 0 })
    }

    /// Is this record a pool of this wallet?
    pub fn mining_pool_owns(&self, record: &str) -> bool {
        let Ok(o) = serde_json::from_str::<SignedPool>(record) else { return false };
        self.w.account_pk().is_ok_and(|pk| pk == o.pool.owner_pk)
    }

    /// The next version of this wallet's pool, built on the record `record` at chain height `height`.
    /// `change` is one of `{"invite":{"code","blocks"}}`, `{"approve":{"address","invite_pk","sig"}}`,
    /// `{"remove":"<account>"}`, `{"refuse":"<invite_pk>"}`, `{"revoke":"<code hash>"}`,
    /// `{"settings":{"name","fee_bps"}}`.
    pub fn mining_pool_change(&self, chain_id: &str, record: &str, height: u32, change: &str) -> Result<String, JsValue> {
        let mut p = open(chain_id, record)?.pool;
        if p.owner_pk != self.w.account_pk().map_err(e)? {
            return Err(e("only the wallet that made this pool can change it"));
        }
        let id = p.id(chain_id);
        let height = u64::from(height);
        let c: Value = serde_json::from_str(change).map_err(e)?;
        p.invites.retain(|i| height < i.until);
        if let Some(v) = c.get("invite") {
            let key = invite_key(&code_bytes(text(v, "code")?)?);
            if p.invites.len() >= POOL_INVITES_MAX {
                p.invites.remove(0);
            }
            p.invites.push(Invite { code_hash: invite_hash(&id, key.public_key()), until: height + v["blocks"].as_u64().unwrap_or(8_640).clamp(1, 1_000_000) });
        } else if let Some(v) = c.get("approve") {
            let account = Address::decode(text(v, "address")?).map_err(e)?.account_id;
            let invite_pk = hex::decode(text(v, "invite_pk")?).map_err(e)?;
            let sig = hex::decode(text(v, "sig")?).map_err(e)?;
            if !veylon_crypto::mldsa::verify(&invite_pk, &join_message(&id, &account), &sig) {
                return Err(e("this request is not signed with an invite of yours"));
            }
            // one code lets one person in
            let h = invite_hash(&id, &invite_pk);
            let open_invites = p.invites.len();
            p.invites.retain(|i| i.code_hash != h);
            if p.invites.len() == open_invites {
                return Err(e("this invite was used, has expired or was revoked"));
            }
            p.removed.retain(|r| r.account != account);
            if !p.members.contains(&account) {
                p.members.push(account);
            }
        } else if let Some(v) = c.get("remove") {
            let account = from_hex32(v.as_str().unwrap_or("")).map_err(e)?;
            if account == p.owner() || account == self.w.account_id() {
                return Err(e("the owner stays in their own pool"));
            }
            if !p.members.contains(&account) {
                return Err(e("this member is not in the pool"));
            }
            p.members.retain(|m| *m != account);
            p.removed.retain(|r| r.account != account);
            if p.removed.len() >= POOL_MEMBERS_MAX {
                p.removed.remove(0);
            }
            p.removed.push(Removed { account, at: height });
        } else if let Some(v) = c.get("refuse") {
            // the request was signed with one code: closing that code turns the request down
            let h = invite_hash(&id, &hex::decode(v.as_str().unwrap_or("")).map_err(e)?);
            p.invites.retain(|i| i.code_hash != h);
        } else if let Some(v) = c.get("revoke") {
            let h = from_hex32(v.as_str().unwrap_or("")).map_err(e)?;
            p.invites.retain(|i| i.code_hash != h);
        } else if let Some(v) = c.get("settings") {
            p.name = text(v, "name")?.trim().to_string();
            p.fee_bps = u16::try_from(v["fee_bps"].as_u64().unwrap_or(0)).map_err(e)?;
            p.fee_address = if p.fee_bps == 0 { String::new() } else { self.w.address().ok_or_else(|| e("view-only wallet"))? };
        } else {
            return Err(e("unknown change"));
        }
        p.seq = p.seq.checked_add(1).ok_or_else(|| e("too many versions"))?;
        signed(self, chain_id, p)
    }
}
