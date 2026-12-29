//! Staking ("Resonance Vault"): the state rules. Types and numbers: `veylon_types::vault`.
//!
//! Money is conserved on every path: locked VEY (`vault.locked`) and unpaid rewards (`vault.pot`)
//! are part of the 1,000,000,000 VEY supply invariant.
use crate::State;
use veylon_crypto::hash::{to_hex, H256};
use veylon_types::treasury::{treasury_active, treasury_id};
use veylon_types::vault::*;
use veylon_types::{fmt_qvl, Tx};

impl State {
    pub fn vault_enabled(&self) -> bool {
        self.pow.is_some() && vault_active(&self.chain_id, self.height)
    }

    /// Open locks of one account: (position id, position).
    pub fn vault_positions_of(&self, acc: &H256) -> Vec<(&String, &VaultPosition)> {
        self.vault.positions.iter().filter(|(_, p)| p.owner == *acc).collect()
    }

    /// What to take from the VEY side of a swap for the stakers. 0 while nobody is earning, and
    /// then the swap behaves exactly as without the vault.
    pub(crate) fn vault_cut(&self, vey_side: u64) -> u64 {
        if self.vault.weight == 0 || !self.vault_enabled() {
            return 0;
        }
        (vey_side as u128 * VAULT_CUT_BPS / 10_000) as u64
    }

    /// Book a cut that already left the pool.
    pub(crate) fn vault_earn(&mut self, amount: u64) {
        if amount == 0 || self.vault.weight == 0 {
            return;
        }
        self.vault.pot += amount;
        self.vault.earned += amount;
        self.vault.acc += amount as u128 * VAULT_SCALE / self.vault.weight as u128;
    }

    /// The caller's own position, or why not.
    fn vault_own(&self, position: &H256, id: &H256) -> Result<VaultPosition, String> {
        match self.vault.positions.get(&to_hex(position)) {
            Some(p) if p.owner == *id => Ok(p.clone()),
            _ => Err("you have no such lock".into()),
        }
    }

    pub(crate) fn apply_vault(&mut self, tx: &Tx) -> Result<(), String> {
        if !self.vault_enabled() {
            return Err("staking is not switched on on this network".into());
        }
        let fee = tx.account_fee().unwrap_or(0);
        match tx {
            Tx::VaultLock { from_pk, amount, days, nonce, sig, .. } => {
                let (weight_bps, _) = vault_tier(*days).ok_or("choose flexible, 30, 90 or 180 days")?;
                if *amount < VAULT_MIN_LOCK {
                    return Err(format!("the smallest lock is {}", fmt_qvl(VAULT_MIN_LOCK)));
                }
                let need = amount.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                if self.vault_positions_of(&id).len() >= VAULT_MAX_POSITIONS {
                    return Err(format!("one account can hold at most {VAULT_MAX_POSITIONS} open locks"));
                }
                self.acct_charge(tx, &id, need, fee);
                let day = vault_blocks_per_day(&self.chain_id);
                let active_from = self.height + VAULT_WARMUP_DAYS * day;
                let position = to_hex(&tx.hash());
                self.vault.locked += amount;
                self.vault.queue.insert((active_from, position.clone()));
                self.vault.positions.insert(position, VaultPosition {
                    owner: id,
                    amount: *amount,
                    days: *days,
                    weight: (*amount as u128 * weight_bps as u128 / 10_000) as u64,
                    opened: self.height,
                    active_from,
                    unlock_height: self.height + *days as u64 * day,
                    earning: false,
                    start_acc: 0,
                    accrued: 0,
                    release_height: 0,
                });
            }
            Tx::VaultClaim { from_pk, position, nonce, sig, .. } => {
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let p = self.vault_own(position, &id)?;
                if p.release_height != 0 {
                    return Err("this lock is leaving: its reward is paid together with it".into());
                }
                let reward = self.vault.reward_of(&p);
                if reward == 0 {
                    return Err("no reward to take yet".into());
                }
                self.acct_charge(tx, &id, fee, fee);
                self.accounts.entry(id).or_default().available += reward;
                self.vault.pot -= reward;
                self.vault.paid += reward;
                let acc = self.vault.acc;
                if let Some(p) = self.vault.positions.get_mut(&to_hex(position)) {
                    p.accrued = 0;
                    p.start_acc = acc;
                }
            }
            Tx::VaultExit { from_pk, position, nonce, sig, .. } => {
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let mut p = self.vault_own(position, &id)?;
                if p.release_height != 0 {
                    return Err("this lock is already leaving".into());
                }
                self.acct_charge(tx, &id, fee, fee);
                let key = to_hex(position);
                p.accrued = self.vault.reward_of(&p);
                if p.earning {
                    self.vault.weight -= p.weight;
                    p.earning = false;
                } else {
                    self.vault.queue.remove(&(p.active_from, key.clone()));
                }
                if self.height < p.unlock_height {
                    let (_, exit_bps) = vault_tier(p.days).ok_or("unknown lock length")?;
                    let cost = (p.amount as u128 * exit_bps as u128 / 10_000) as u64;
                    p.amount -= cost;
                    self.vault.locked -= cost;
                    self.vault.exit_fees += cost;
                    let treasury = treasury_id(&self.chain_id);
                    self.accounts.entry(treasury).or_default().available += cost;
                    if treasury_active(&self.chain_id, self.height) {
                        self.treasury.donated += cost;
                    }
                }
                p.release_height = self.height + VAULT_EXIT_DAYS * vault_blocks_per_day(&self.chain_id);
                self.vault.queue.insert((p.release_height, key.clone()));
                self.vault.positions.insert(key, p);
            }
            _ => return Err("not a staking transaction".into()),
        }
        Ok(())
    }

    /// Once per block, after its transactions: start the locks whose warm-up ended and pay back
    /// the ones whose exit delay ended.
    pub(crate) fn step_vault(&mut self) {
        while let Some((at, key)) = self.vault.queue.first().cloned() {
            if at > self.height {
                break;
            }
            self.vault.queue.remove(&(at, key.clone()));
            let Some(p) = self.vault.positions.get_mut(&key) else { continue };
            if p.release_height == 0 {
                p.earning = true;
                p.start_acc = self.vault.acc;
                self.vault.weight += p.weight;
                continue;
            }
            let (owner, amount, reward) = (p.owner, p.amount, p.accrued.min(self.vault.pot));
            self.vault.positions.remove(&key);
            self.accounts.entry(owner).or_default().available += amount + reward;
            self.vault.locked -= amount;
            self.vault.pot -= reward;
            self.vault.paid += reward;
        }
    }
}
