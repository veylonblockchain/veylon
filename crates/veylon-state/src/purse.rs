//! Module PURSE v1: offline payment purses (rules in docs/QIP-0026-OFFLINE-PURSE.md).
//! Test chains only; there is no path that switches it on for mainnet.

use crate::State;
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_types::purse::*;
use veylon_types::{fmt_qvl, is_test_chain, Tx};

impl State {
    pub fn purses_enabled(&self) -> bool {
        self.pow.is_some() && is_test_chain(&self.chain_id) && self.deployment_active(PURSE_DEPLOYMENT).is_some()
    }

    pub fn purse(&self, id: &H256) -> Option<&Purse> {
        self.purses.get(&to_hex(id))
    }

    /// Purses an account opened or is named in: what its wallet caches for offline use.
    pub fn purses_of(&self, acc: &H256) -> Vec<&Purse> {
        self.purses.values().filter(|p| account_id(&p.owner_pk) == *acc || p.members.contains(acc)).collect()
    }

    pub(crate) fn apply_purse(&mut self, tx: &Tx) -> Result<(), String> {
        if !self.purses_enabled() {
            return Err("offline purses are not switched on on this network".into());
        }
        match tx {
            Tx::PurseOpen { owner_pk, value, bond, members, expiry, redeem_until, fee, nonce, sig } => {
                let owner = account_id(owner_pk);
                if self.migrations.contains_key(&owner) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                if *value < PURSE_MIN_VALUE {
                    return Err(format!("a purse holds at least {}", fmt_qvl(PURSE_MIN_VALUE)));
                }
                if members.is_empty() || members.len() > PURSE_MAX_MEMBERS {
                    return Err(format!("a purse names 1-{PURSE_MAX_MEMBERS} members"));
                }
                if members.windows(2).any(|w| w[0] >= w[1]) {
                    return Err("members must be sorted and listed once".into());
                }
                if *expiry <= self.height || *expiry - self.height > PURSE_MAX_LIFE {
                    return Err("expiry must be a later block, at most 1,000,000 blocks ahead".into());
                }
                if redeem_until.checked_sub(*expiry).is_none_or(|g| !(PURSE_MIN_GRACE..=PURSE_MAX_LIFE).contains(&g)) {
                    return Err(format!("members need at least {PURSE_MIN_GRACE} blocks after expiry to redeem"));
                }
                if *fee < self.params.min_fee {
                    return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
                }
                let acc = self.accounts.get(&owner).cloned().unwrap_or_default();
                if *nonce != acc.nonce {
                    return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
                }
                let lock = value.checked_add(*bond).ok_or("overflow")?;
                let need = lock.checked_add(*fee).ok_or("overflow")?;
                if acc.available < need {
                    return Err(format!("insufficient balance {} (need {})", fmt_qvl(acc.available), fmt_qvl(need)));
                }
                let m = tx.account_sighash(&self.chain_id).ok_or("not signable")?;
                if !self.sig_ok(owner_pk, &m, sig) {
                    return Err("bad purse signature".into());
                }
                let a = self.accounts.entry(owner).or_default();
                a.available -= need;
                a.nonce += 1;
                self.purse_locked += lock;
                self.credit_fee(u32::MAX, *fee);
                let id = tx.hash();
                let purse = Purse {
                    id,
                    owner_pk: owner_pk.clone(),
                    value: *value,
                    bond: *bond,
                    paid: vec![0; members.len()],
                    members: members.clone(),
                    expiry: *expiry,
                    redeem_until: *redeem_until,
                    opened_height: self.height,
                    conflict: false,
                };
                self.purses.insert(to_hex(&id), purse);
            }
            Tx::PurseRedeem { purse, payee, total, fee, cheque, payee_pk, sig } => {
                let key = to_hex(purse);
                let Some(mut p) = self.purses.get(&key).cloned() else { return Err("no such purse (or it is closed)".into()) };
                let Some(i) = p.member_index(payee) else { return Err("the purse does not name this payee".into()) };
                if self.height > p.redeem_until {
                    return Err("the time to redeem this purse has passed".into());
                }
                if *fee != self.params.min_fee {
                    return Err(format!("the redemption fee is exactly {}", fmt_qvl(self.params.min_fee)));
                }
                if *total > p.value {
                    return Err("a cheque cannot be larger than the purse".into());
                }
                let Some(want) = total.checked_sub(p.paid[i]).filter(|w| *w > 0) else { return Err("already redeemed".into()) };
                let pay = want.min(p.locked());
                if pay <= *fee {
                    return Err(if pay < want { "the purse is empty".into() } else { "not worth redeeming: the fee takes all of it".to_string() });
                }
                if !self.sig_ok(&p.owner_pk, &cheque_msg(&self.chain_id, purse, payee, *total), cheque) {
                    return Err("bad cheque signature".into());
                }
                // only the payee may redeem (a migrated payee signs with the new key)
                let dest = self.resolve_account(payee);
                if account_id(payee_pk) != dest {
                    return Err("only the payee can redeem this cheque".into());
                }
                let m = tx.account_sighash(&self.chain_id).ok_or("not signable")?;
                if !self.sig_ok(payee_pk, &m, sig) {
                    return Err("bad payee signature".into());
                }
                p.paid[i] += pay;
                if p.paid_total() > p.value && !p.conflict {
                    p.conflict = true;
                    *self.purse_faults.entry(to_hex(&account_id(&p.owner_pk))).or_default() += 1;
                }
                self.purses.insert(key, p);
                self.purse_locked -= pay;
                self.accounts.entry(dest).or_default().available += pay - fee;
                self.credit_fee(u32::MAX, *fee);
            }
            Tx::PurseClose { purse } => {
                let key = to_hex(purse);
                let Some(p) = self.purses.get(&key).cloned() else { return Err("no such purse (or it is closed)".into()) };
                if self.height <= p.redeem_until {
                    return Err(format!("members can redeem until block {}", p.redeem_until));
                }
                let rest = p.locked();
                self.purse_locked -= rest;
                if p.conflict {
                    // the payer overspent: what is left of the bond is not returned
                    self.burn_or_keep(rest);
                } else {
                    let owner = self.resolve_account(&account_id(&p.owner_pk));
                    self.accounts.entry(owner).or_default().available += rest;
                }
                self.purses.remove(&key);
            }
            _ => return Err("not a purse transaction".into()),
        }
        let shielded = self.pow.as_ref().map(|p| p.shielded_enabled).unwrap_or(true);
        if !shielded {
            // same as other transparent state changes: bind it into the commitment tree
            self.tree.append(hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
        }
        Ok(())
    }
}
