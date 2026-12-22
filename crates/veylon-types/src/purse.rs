//! Module PURSE v1: offline payment purses ("Resonance Cells"), test chains only.
//!
//! An account locks a value V and a bond B on L1 and names the group of accounts that may draw
//! from it. It then pays members while both phones are offline by signing a cheque: "member m has
//! received `total` from purse p so far". A member redeems the latest cheque when back online.
//!
//! Offline double spending cannot be prevented, so it is paid for. Each member can draw at most V,
//! the group has M members, so all claims together are at most M*V. With B >= (M-1)*V every honest
//! member is paid in full and the payer cannot gain by overspending. Rules and proof:
//! docs/QIP-0026-OFFLINE-PURSE.md.

use crate::{is_test_chain, Tx};
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::{hash, H256};
use veylon_crypto::serde_hex::{bytes, h256, h256_vec};

pub const PURSE_DEPLOYMENT: &str = "vey-purse-v1";
pub const PURSE_DEPLOYMENT_BIT: u32 = 7;
pub const PURSE_MAX_MEMBERS: usize = 64;
/// Smallest value a purse can hold (0.01 VEY).
pub const PURSE_MIN_VALUE: u64 = crate::UNIT / 100;
/// Shortest time, in blocks, a member has to redeem after offline spending ends.
pub const PURSE_MIN_GRACE: u64 = 30;
/// Longest time, in blocks, from opening to expiry and from expiry to the redeem deadline.
pub const PURSE_MAX_LIFE: u64 = 1_000_000;

/// The public record of one purse, as kept on L1 and cached by members for offline checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purse {
    #[serde(with = "h256")]
    pub id: H256,
    #[serde(with = "bytes")]
    pub owner_pk: Vec<u8>,
    pub value: u64,
    pub bond: u64,
    #[serde(with = "h256_vec")]
    pub members: Vec<H256>,
    /// what each member has drawn so far, in the order of `members` (fees included)
    pub paid: Vec<u64>,
    /// cheques may be handed over until this block height
    pub expiry: u64,
    /// cheques can be redeemed until this block height; after it the purse can be closed
    pub redeem_until: u64,
    pub opened_height: u64,
    /// the cheques redeemed add up to more than the value: the payer overspent
    pub conflict: bool,
}

impl Purse {
    pub fn paid_total(&self) -> u64 {
        self.paid.iter().sum()
    }
    /// VEY still locked in this purse (value plus bond, minus everything drawn).
    pub fn locked(&self) -> u64 {
        (self.value + self.bond).saturating_sub(self.paid_total())
    }
    /// Bond that repays every member in full whatever the payer does: (M-1) * V.
    pub fn full_cover_bond(value: u64, members: usize) -> u128 {
        value as u128 * members.saturating_sub(1) as u128
    }
    pub fn fully_covered(&self) -> bool {
        self.bond as u128 >= Purse::full_cover_bond(self.value, self.members.len())
    }
    pub fn member_index(&self, acc: &H256) -> Option<usize> {
        self.members.iter().position(|m| m == acc)
    }
}

/// The message a payer signs for one offline payment.
pub fn cheque_msg(chain_id: &str, purse: &H256, payee: &H256, total: u64) -> H256 {
    hash("veylon.purse.cheque.v1", &[chain_id.as_bytes(), purse, payee, &total.to_le_bytes()])
}

/// One offline payment: everything the payee needs besides the cached purse record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cheque {
    #[serde(with = "h256")]
    pub purse: H256,
    #[serde(with = "h256")]
    pub payee: H256,
    /// cumulative: all this payer has given this payee from this purse, this payment included
    pub total: u64,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

/// Compact binary form of a cheque for QR, NFC or Bluetooth: "VC1" | purse | payee | total | sig.
pub fn pack_cheque(c: &Cheque) -> Vec<u8> {
    let mut v = Vec::with_capacity(75 + c.sig.len());
    v.extend_from_slice(b"VC1");
    v.extend_from_slice(&c.purse);
    v.extend_from_slice(&c.payee);
    v.extend_from_slice(&c.total.to_le_bytes());
    v.extend_from_slice(&c.sig);
    v
}

pub fn unpack_cheque(b: &[u8]) -> Result<Cheque, String> {
    if b.len() <= 75 || &b[..3] != b"VC1" || b.len() > 75 + 16_384 {
        return Err("not a Veylon offline payment".into());
    }
    let mut purse = [0u8; 32];
    let mut payee = [0u8; 32];
    let mut total = [0u8; 8];
    purse.copy_from_slice(&b[3..35]);
    payee.copy_from_slice(&b[35..67]);
    total.copy_from_slice(&b[67..75]);
    Ok(Cheque { purse, payee, total: u64::from_le_bytes(total), sig: b[75..].to_vec() })
}

/// What an offline check of a cheque found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChequeCheck {
    /// the amount this payment adds to what the payee had before
    pub amount: u64,
    /// true: the payee is repaid in full even if the payer spends the same money elsewhere
    pub guaranteed: bool,
}

/// The payee's offline check. `purse` is the record the payee synced while online, `height` the
/// payee's estimate of the current block height, `previous_total` the highest total this payee has
/// accepted from this purse before (0 at first).
pub fn check_cheque(chain_id: &str, purse: &Purse, c: &Cheque, me: &H256, height: u64, previous_total: u64) -> Result<ChequeCheck, String> {
    if !is_test_chain(chain_id) {
        return Err("offline purses exist on test networks only".into());
    }
    if c.purse != purse.id {
        return Err("this payment is from another purse".into());
    }
    if c.payee != *me {
        return Err("this payment is made out to somebody else".into());
    }
    let Some(i) = purse.member_index(me) else { return Err("this purse does not name your wallet".into()) };
    if height >= purse.expiry {
        return Err("this purse has expired: do not accept".into());
    }
    if c.total > purse.value {
        return Err("the payment is larger than the purse".into());
    }
    let had = previous_total.max(purse.paid[i]);
    if c.total <= had {
        return Err("you already have this payment (or a later one)".into());
    }
    if veylon_crypto::agility::verify_any(&purse.owner_pk, &cheque_msg(chain_id, &c.purse, &c.payee, c.total), &c.sig, |_| true).is_none() {
        return Err("bad signature: this payment was not signed by the purse owner".into());
    }
    Ok(ChequeCheck { amount: c.total - had, guaranteed: !purse.conflict && purse.fully_covered() })
}

/// The redemption transaction of a cheque, still to be signed by the payee (`Tx::sign_account`).
pub fn redeem_tx(c: &Cheque, payee_pk: Vec<u8>, fee: u64) -> Tx {
    Tx::PurseRedeem { purse: c.purse, payee: c.payee, total: c.total, fee, cheque: c.sig.clone(), payee_pk, sig: vec![] }
}
