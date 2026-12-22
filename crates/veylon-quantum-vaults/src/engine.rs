//! Deterministic L1 Vault & Automated Intent Execution Engine.

use crate::crypto::{
    derive_vault_id, htlc_hashlock, slh_pubkey_commitment, verify_mldsa65, verify_slh_dsa, Hash32,
};
use crate::intents::{
    digest_create_htlc, digest_create_vault, digest_emergency_migration, digest_heartbeat,
    digest_register_dead_mans_switch, digest_register_scheduled_transfer, AccountId,
    AtomicHtlcIntent, DeadMansSwitch, EmergencySlhDsaMigration, HtlcState, ScheduledTransfer,
    VaultAccount, VaultId, VaultStatus,
};
use std::collections::BTreeMap;
use std::fmt;

/// Strict error enumeration for vault and intent state transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    VaultAlreadyExists,
    VaultNotFound,
    IntentNotFound,
    InvalidSignature,
    MlDsaFrozen,
    SlhCommitmentMismatch,
    NonceMismatch {
        expected: u64,
        got: u64,
    },
    InsufficientBalance {
        available: u64,
        needed: u64,
    },
    TipExceedsCap {
        tip: u64,
        cap: u64,
    },
    NotYetExecutable {
        current_height: u64,
        required_height: u64,
    },
    AlreadyExecuted,
    InvalidPreimage,
    HtlcExpired,
    HtlcNotExpired,
    InvalidParameters(&'static str),
    Overflow,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for VaultError {}

/// Deterministic state machine executing native L1 quantum-agile vaults & intents.
#[derive(Clone, Debug)]
pub struct VaultEngine {
    max_executor_tip: u64,
    vaults: BTreeMap<VaultId, VaultAccount>,
    balances: BTreeMap<AccountId, u64>,
    scheduled_transfers: BTreeMap<Hash32, ScheduledTransfer>,
    dead_mans_switches: BTreeMap<Hash32, DeadMansSwitch>,
    htlcs: BTreeMap<Hash32, AtomicHtlcIntent>,
}

impl VaultEngine {
    /// Create a new vault state machine with a protocol-enforced tip cap for permissionless executors.
    pub fn new(max_executor_tip: u64) -> Self {
        Self {
            max_executor_tip,
            vaults: BTreeMap::new(),
            balances: BTreeMap::new(),
            scheduled_transfers: BTreeMap::new(),
            dead_mans_switches: BTreeMap::new(),
            htlcs: BTreeMap::new(),
        }
    }

    /// Credit an external account balance (e.g. genesis / funding).
    pub fn credit_account(&mut self, account: AccountId, amount: u64) -> Result<(), VaultError> {
        let bal = self.balances.entry(account).or_insert(0);
        *bal = bal.checked_add(amount).ok_or(VaultError::Overflow)?;
        Ok(())
    }

    /// Query external account balance.
    pub fn account_balance(&self, account: &AccountId) -> u64 {
        self.balances.get(account).copied().unwrap_or(0)
    }

    /// Query vault account state.
    pub fn vault(&self, vault_id: &VaultId) -> Option<&VaultAccount> {
        self.vaults.get(vault_id)
    }

    /// Create a new crypto-agile vault signed by its primary ML-DSA-65 key and pre-committed
    /// to an offline SLH-DSA recovery key hash.
    pub fn create_vault(
        &mut self,
        primary_mldsa_pk: Vec<u8>,
        slh_recovery_commitment: Hash32,
        initial_deposit: u64,
        salt: u64,
        current_height: u64,
        mldsa_sig: &[u8],
    ) -> Result<VaultId, VaultError> {
        let vault_id = derive_vault_id(&primary_mldsa_pk, &slh_recovery_commitment, salt);
        if self.vaults.contains_key(&vault_id) {
            return Err(VaultError::VaultAlreadyExists);
        }

        let digest =
            digest_create_vault(&vault_id, &slh_recovery_commitment, initial_deposit, salt);
        if !verify_mldsa65(&primary_mldsa_pk, &digest, mldsa_sig) {
            return Err(VaultError::InvalidSignature);
        }

        let account = VaultAccount {
            id: vault_id,
            primary_mldsa_pk,
            slh_recovery_commitment,
            active_slh_pk: None,
            balance: initial_deposit,
            nonce: 0,
            status: VaultStatus::Active,
            mldsa_frozen: false,
            last_heartbeat_height: current_height,
        };
        self.vaults.insert(vault_id, account);
        Ok(vault_id)
    }

    /// Register a height-locked one-shot or recurring `ScheduledTransfer` (signed by ML-DSA-65).
    #[allow(clippy::too_many_arguments)]
    pub fn register_scheduled_transfer(
        &mut self,
        vault_id: VaultId,
        nonce: u64,
        recipient: AccountId,
        amount: u64,
        executor_tip: u64,
        execute_at_height: u64,
        interval_blocks: Option<u64>,
        executions: u32,
        mldsa_sig: &[u8],
    ) -> Result<Hash32, VaultError> {
        self.check_tip_cap(executor_tip)?;
        if executions == 0 || amount == 0 {
            return Err(VaultError::InvalidParameters(
                "executions and amount must be non-zero",
            ));
        }
        if executions > 1 && interval_blocks.unwrap_or(0) == 0 {
            return Err(VaultError::InvalidParameters(
                "recurring schedule requires non-zero interval_blocks",
            ));
        }

        let digest = digest_register_scheduled_transfer(
            &vault_id,
            nonce,
            &recipient,
            amount,
            executor_tip,
            execute_at_height,
            interval_blocks,
            executions,
        );
        self.authorize_mldsa_and_bump_nonce(&vault_id, nonce, &digest, mldsa_sig)?;

        let intent_id = *blake3::hash(&digest).as_bytes();
        let transfer = ScheduledTransfer {
            id: intent_id,
            vault_id,
            recipient,
            amount,
            executor_tip,
            next_execute_height: execute_at_height,
            interval_blocks,
            remaining_executions: executions,
        };
        self.scheduled_transfers.insert(intent_id, transfer);
        Ok(intent_id)
    }

    /// Permissionlessly execute a due `ScheduledTransfer` at `current_height`.
    /// Any miner/relayer can call this and earn the capped `executor_tip`.
    pub fn execute_scheduled_transfer(
        &mut self,
        intent_id: &Hash32,
        current_height: u64,
        executor: AccountId,
    ) -> Result<(), VaultError> {
        let intent = self
            .scheduled_transfers
            .get(intent_id)
            .ok_or(VaultError::IntentNotFound)?
            .clone();

        if intent.remaining_executions == 0 {
            return Err(VaultError::AlreadyExecuted);
        }
        if current_height < intent.next_execute_height {
            return Err(VaultError::NotYetExecutable {
                current_height,
                required_height: intent.next_execute_height,
            });
        }

        let needed = intent
            .amount
            .checked_add(intent.executor_tip)
            .ok_or(VaultError::Overflow)?;
        let vault = self
            .vaults
            .get_mut(&intent.vault_id)
            .ok_or(VaultError::VaultNotFound)?;
        if vault.mldsa_frozen {
            return Err(VaultError::MlDsaFrozen);
        }
        if vault.balance < needed {
            return Err(VaultError::InsufficientBalance {
                available: vault.balance,
                needed,
            });
        }

        vault.balance -= needed;
        self.credit_account(intent.recipient, intent.amount)?;
        self.credit_account(executor, intent.executor_tip)?;

        let slot = self
            .scheduled_transfers
            .get_mut(intent_id)
            .expect("intent exists");
        slot.remaining_executions -= 1;
        if slot.remaining_executions > 0 {
            if let Some(iv) = slot.interval_blocks {
                slot.next_execute_height = slot
                    .next_execute_height
                    .checked_add(iv)
                    .ok_or(VaultError::Overflow)?;
            }
        }
        Ok(())
    }

    /// Register a `DeadMansSwitch` inheritance intent on a vault.
    pub fn register_dead_mans_switch(
        &mut self,
        vault_id: VaultId,
        nonce: u64,
        beneficiary: AccountId,
        inactivity_blocks: u64,
        executor_tip: u64,
        mldsa_sig: &[u8],
    ) -> Result<Hash32, VaultError> {
        self.check_tip_cap(executor_tip)?;
        if inactivity_blocks == 0 {
            return Err(VaultError::InvalidParameters(
                "inactivity_blocks must be non-zero",
            ));
        }

        let digest = digest_register_dead_mans_switch(
            &vault_id,
            nonce,
            &beneficiary,
            inactivity_blocks,
            executor_tip,
        );
        self.authorize_mldsa_and_bump_nonce(&vault_id, nonce, &digest, mldsa_sig)?;

        let intent_id = *blake3::hash(&digest).as_bytes();
        self.dead_mans_switches.insert(
            intent_id,
            DeadMansSwitch {
                id: intent_id,
                vault_id,
                beneficiary,
                inactivity_blocks,
                executor_tip,
                triggered: false,
            },
        );
        Ok(intent_id)
    }

    /// Owner submits a signed heartbeat to reset the Dead-Man's Switch inactivity timer.
    pub fn submit_heartbeat(
        &mut self,
        vault_id: VaultId,
        nonce: u64,
        current_height: u64,
        mldsa_sig: &[u8],
    ) -> Result<(), VaultError> {
        let digest = digest_heartbeat(&vault_id, nonce, current_height);
        self.authorize_mldsa_and_bump_nonce(&vault_id, nonce, &digest, mldsa_sig)?;
        let vault = self.vaults.get_mut(&vault_id).expect("vault exists");
        if current_height > vault.last_heartbeat_height {
            vault.last_heartbeat_height = current_height;
        }
        Ok(())
    }

    /// Permissionlessly trigger a `DeadMansSwitch` once `inactivity_blocks` have elapsed
    /// without an owner heartbeat.
    pub fn execute_dead_mans_switch(
        &mut self,
        intent_id: &Hash32,
        current_height: u64,
        executor: AccountId,
    ) -> Result<u64, VaultError> {
        let dms = self
            .dead_mans_switches
            .get(intent_id)
            .ok_or(VaultError::IntentNotFound)?
            .clone();
        if dms.triggered {
            return Err(VaultError::AlreadyExecuted);
        }

        let vault = self
            .vaults
            .get_mut(&dms.vault_id)
            .ok_or(VaultError::VaultNotFound)?;
        let trigger_height = vault
            .last_heartbeat_height
            .checked_add(dms.inactivity_blocks)
            .ok_or(VaultError::Overflow)?;
        if current_height < trigger_height {
            return Err(VaultError::NotYetExecutable {
                current_height,
                required_height: trigger_height,
            });
        }

        let tip = dms.executor_tip.min(vault.balance);
        let payout = vault.balance - tip;
        vault.balance = 0;
        vault.status = VaultStatus::Swept;

        self.credit_account(dms.beneficiary, payout)?;
        self.credit_account(executor, tip)?;
        self.dead_mans_switches
            .get_mut(intent_id)
            .expect("dms exists")
            .triggered = true;
        Ok(payout)
    }

    /// Execute an `EmergencySlhDsaMigration`:
    /// 1. Verifies `BLAKE3(revealed_slh_pk) == vault.slh_recovery_commitment`.
    /// 2. Verifies the real FIPS 205 SLH-DSA-SHAKE-128s signature.
    /// 3. Permanently freezes the ML-DSA-65 key (`mldsa_frozen = true`).
    /// 4. Optionally sweeps the vault balance to `sweep_recipient` and/or rotates the recovery commitment.
    pub fn execute_emergency_slh_migration(
        &mut self,
        migration: &EmergencySlhDsaMigration,
        executor: AccountId,
    ) -> Result<u64, VaultError> {
        self.check_tip_cap(migration.executor_tip)?;

        let vault = self
            .vaults
            .get(&migration.vault_id)
            .ok_or(VaultError::VaultNotFound)?;
        if migration.nonce != vault.nonce {
            return Err(VaultError::NonceMismatch {
                expected: vault.nonce,
                got: migration.nonce,
            });
        }

        let computed_commit = slh_pubkey_commitment(&migration.revealed_slh_pk);
        if computed_commit != vault.slh_recovery_commitment {
            return Err(VaultError::SlhCommitmentMismatch);
        }

        let digest = digest_emergency_migration(
            &migration.vault_id,
            migration.nonce,
            migration.sweep_recipient.as_ref(),
            migration.new_slh_commitment.as_ref(),
            migration.executor_tip,
        );
        if !verify_slh_dsa(
            &migration.revealed_slh_pk,
            &digest,
            &migration.slh_signature,
        ) {
            return Err(VaultError::InvalidSignature);
        }

        let vault = self
            .vaults
            .get_mut(&migration.vault_id)
            .expect("vault exists");
        vault.nonce = vault.nonce.checked_add(1).ok_or(VaultError::Overflow)?;
        vault.mldsa_frozen = true;
        vault.active_slh_pk = Some(migration.revealed_slh_pk.clone());
        if let Some(new_commit) = migration.new_slh_commitment {
            vault.slh_recovery_commitment = new_commit;
        }

        let tip = migration.executor_tip.min(vault.balance);
        vault.balance -= tip;

        let swept = if let Some(recipient) = migration.sweep_recipient {
            let payout = vault.balance;
            vault.balance = 0;
            vault.status = VaultStatus::Swept;
            self.credit_account(recipient, payout)?;
            payout
        } else {
            vault.status = VaultStatus::MigratedToSlhDsa;
            0
        };

        self.credit_account(executor, tip)?;
        Ok(swept)
    }

    /// Lock funds from a vault into an `AtomicHtlcIntent` (BLAKE3 hashlock + height timelock).
    #[allow(clippy::too_many_arguments)]
    pub fn create_htlc(
        &mut self,
        vault_id: VaultId,
        nonce: u64,
        recipient: AccountId,
        amount: u64,
        hashlock: Hash32,
        timeout_height: u64,
        executor_tip: u64,
        mldsa_sig: &[u8],
    ) -> Result<Hash32, VaultError> {
        self.check_tip_cap(executor_tip)?;
        if amount == 0 {
            return Err(VaultError::InvalidParameters(
                "HTLC amount must be non-zero",
            ));
        }

        let digest = digest_create_htlc(
            &vault_id,
            nonce,
            &recipient,
            amount,
            &hashlock,
            timeout_height,
            executor_tip,
        );
        self.authorize_mldsa_and_bump_nonce(&vault_id, nonce, &digest, mldsa_sig)?;

        let needed = amount
            .checked_add(executor_tip)
            .ok_or(VaultError::Overflow)?;
        let vault = self.vaults.get_mut(&vault_id).expect("vault exists");
        if vault.balance < needed {
            return Err(VaultError::InsufficientBalance {
                available: vault.balance,
                needed,
            });
        }
        vault.balance -= needed;

        let intent_id = *blake3::hash(&digest).as_bytes();
        self.htlcs.insert(
            intent_id,
            AtomicHtlcIntent {
                id: intent_id,
                vault_id,
                recipient,
                amount,
                hashlock,
                timeout_height,
                executor_tip,
                state: HtlcState::Locked,
            },
        );
        Ok(intent_id)
    }

    /// Claim a locked `AtomicHtlcIntent` before `timeout_height` by revealing the BLAKE3 preimage.
    pub fn claim_htlc(
        &mut self,
        intent_id: &Hash32,
        preimage: &[u8],
        current_height: u64,
        executor: AccountId,
    ) -> Result<(), VaultError> {
        let htlc = self
            .htlcs
            .get(intent_id)
            .ok_or(VaultError::IntentNotFound)?
            .clone();
        if htlc.state != HtlcState::Locked {
            return Err(VaultError::AlreadyExecuted);
        }
        if current_height >= htlc.timeout_height {
            return Err(VaultError::HtlcExpired);
        }
        if htlc_hashlock(preimage) != htlc.hashlock {
            return Err(VaultError::InvalidPreimage);
        }

        self.credit_account(htlc.recipient, htlc.amount)?;
        self.credit_account(executor, htlc.executor_tip)?;
        self.htlcs.get_mut(intent_id).expect("htlc exists").state = HtlcState::Claimed;
        Ok(())
    }

    /// Refund an expired `AtomicHtlcIntent` back to its originating vault at or after `timeout_height`.
    pub fn refund_htlc(
        &mut self,
        intent_id: &Hash32,
        current_height: u64,
        executor: AccountId,
    ) -> Result<(), VaultError> {
        let htlc = self
            .htlcs
            .get(intent_id)
            .ok_or(VaultError::IntentNotFound)?
            .clone();
        if htlc.state != HtlcState::Locked {
            return Err(VaultError::AlreadyExecuted);
        }
        if current_height < htlc.timeout_height {
            return Err(VaultError::HtlcNotExpired);
        }

        let vault = self
            .vaults
            .get_mut(&htlc.vault_id)
            .ok_or(VaultError::VaultNotFound)?;
        vault.balance = vault
            .balance
            .checked_add(htlc.amount)
            .ok_or(VaultError::Overflow)?;
        self.credit_account(executor, htlc.executor_tip)?;
        self.htlcs.get_mut(intent_id).expect("htlc exists").state = HtlcState::Refunded;
        Ok(())
    }

    fn check_tip_cap(&self, tip: u64) -> Result<(), VaultError> {
        if tip > self.max_executor_tip {
            return Err(VaultError::TipExceedsCap {
                tip,
                cap: self.max_executor_tip,
            });
        }
        Ok(())
    }

    fn authorize_mldsa_and_bump_nonce(
        &mut self,
        vault_id: &VaultId,
        nonce: u64,
        digest: &Hash32,
        sig: &[u8],
    ) -> Result<(), VaultError> {
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or(VaultError::VaultNotFound)?;
        if vault.mldsa_frozen {
            return Err(VaultError::MlDsaFrozen);
        }
        if nonce != vault.nonce {
            return Err(VaultError::NonceMismatch {
                expected: vault.nonce,
                got: nonce,
            });
        }
        if !verify_mldsa65(&vault.primary_mldsa_pk, digest, sig) {
            return Err(VaultError::InvalidSignature);
        }
        vault.nonce = vault.nonce.checked_add(1).ok_or(VaultError::Overflow)?;
        Ok(())
    }
}
