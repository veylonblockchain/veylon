//! Vault account structures, deterministic L1 automated intents, and signing digests.

use crate::crypto::Hash32;
use serde::{Deserialize, Serialize};

/// Canonical 32-byte vault identifier.
pub type VaultId = Hash32;

/// Canonical 32-byte external account / miner identifier.
pub type AccountId = Hash32;

/// Lifecycle state of a crypto-agile vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    /// Routine operation under primary ML-DSA-65 key.
    Active,
    /// Emergency SLH-DSA migration triggered; ML-DSA-65 key is permanently revoked.
    MigratedToSlhDsa,
    /// Vault balance swept by DeadMan's Switch or emergency migration.
    Swept,
}

/// On-chain crypto-agile vault account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAccount {
    pub id: VaultId,
    /// Primary ML-DSA-65 public key (1952 bytes).
    pub primary_mldsa_pk: Vec<u8>,
    /// Pre-committed BLAKE3 hash of the offline SLH-DSA-SHAKE-128s recovery public key.
    pub slh_recovery_commitment: Hash32,
    /// Revealed SLH-DSA public key once emergency migration is invoked.
    pub active_slh_pk: Option<Vec<u8>>,
    /// Liquid balance held inside the vault (excluding funds locked in active HTLCs).
    pub balance: u64,
    /// Monotonically increasing owner authorization nonce (anti-replay).
    pub nonce: u64,
    /// Current lifecycle status.
    pub status: VaultStatus,
    /// Once `true`, all ML-DSA-65 authorizations are permanently rejected.
    pub mldsa_frozen: bool,
    /// Block height of the most recent owner heartbeat or vault creation.
    pub last_heartbeat_height: u64,
}

/// Intent 1: Time/height-locked one-shot or recurring scheduled payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTransfer {
    pub id: Hash32,
    pub vault_id: VaultId,
    pub recipient: AccountId,
    pub amount: u64,
    pub executor_tip: u64,
    pub next_execute_height: u64,
    /// If `Some(interval)`, re-arms automatically after each execution until `remaining_executions == 0`.
    pub interval_blocks: Option<u64>,
    pub remaining_executions: u32,
}

/// Intent 2: Heartbeat-resettable inheritance vault (Dead-Man's Switch).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadMansSwitch {
    pub id: Hash32,
    pub vault_id: VaultId,
    pub beneficiary: AccountId,
    pub inactivity_blocks: u64,
    pub executor_tip: u64,
    pub triggered: bool,
}

/// Intent 3: Emergency hash-based SLH-DSA key migration / sweep payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencySlhDsaMigration {
    pub vault_id: VaultId,
    /// Revealed offline SLH-DSA-SHAKE-128s public key (must match `slh_recovery_commitment`).
    pub revealed_slh_pk: Vec<u8>,
    /// Optional recipient to sweep the entire liquid balance to (minus `executor_tip`).
    pub sweep_recipient: Option<AccountId>,
    /// Optional replacement post-quantum recovery commitment for future rotations.
    pub new_slh_commitment: Option<Hash32>,
    pub nonce: u64,
    pub executor_tip: u64,
    /// SLH-DSA-SHAKE-128s signature over `digest_emergency_migration(...)`.
    pub slh_signature: Vec<u8>,
}

/// Lifecycle state of an Atomic HTLC intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtlcState {
    Locked,
    Claimed,
    Refunded,
}

/// Intent 4: BLAKE3 hashlock + height timelock for trustless atomic swaps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicHtlcIntent {
    pub id: Hash32,
    pub vault_id: VaultId,
    pub recipient: AccountId,
    pub amount: u64,
    pub hashlock: Hash32,
    pub timeout_height: u64,
    pub executor_tip: u64,
    pub state: HtlcState,
}

/// Canonical signing digest for vault creation.
pub fn digest_create_vault(
    vault_id: &VaultId,
    slh_recovery_commitment: &Hash32,
    initial_deposit: u64,
    salt: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.create.v1");
    h.update(vault_id);
    h.update(slh_recovery_commitment);
    h.update(&initial_deposit.to_le_bytes());
    h.update(&salt.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Canonical signing digest for registering a `ScheduledTransfer`.
#[allow(clippy::too_many_arguments)]
pub fn digest_register_scheduled_transfer(
    vault_id: &VaultId,
    nonce: u64,
    recipient: &AccountId,
    amount: u64,
    executor_tip: u64,
    execute_at_height: u64,
    interval_blocks: Option<u64>,
    executions: u32,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.schedule.v1");
    h.update(vault_id);
    h.update(&nonce.to_le_bytes());
    h.update(recipient);
    h.update(&amount.to_le_bytes());
    h.update(&executor_tip.to_le_bytes());
    h.update(&execute_at_height.to_le_bytes());
    match interval_blocks {
        Some(iv) => {
            h.update(&[1u8]);
            h.update(&iv.to_le_bytes());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&executions.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Canonical signing digest for registering a `DeadMansSwitch`.
pub fn digest_register_dead_mans_switch(
    vault_id: &VaultId,
    nonce: u64,
    beneficiary: &AccountId,
    inactivity_blocks: u64,
    executor_tip: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.dms.v1");
    h.update(vault_id);
    h.update(&nonce.to_le_bytes());
    h.update(beneficiary);
    h.update(&inactivity_blocks.to_le_bytes());
    h.update(&executor_tip.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Canonical signing digest for an owner heartbeat resetting `last_heartbeat_height`.
pub fn digest_heartbeat(vault_id: &VaultId, nonce: u64, current_height: u64) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.heartbeat.v1");
    h.update(vault_id);
    h.update(&nonce.to_le_bytes());
    h.update(&current_height.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Canonical signing digest for `EmergencySlhDsaMigration`.
pub fn digest_emergency_migration(
    vault_id: &VaultId,
    nonce: u64,
    sweep_recipient: Option<&AccountId>,
    new_slh_commitment: Option<&Hash32>,
    executor_tip: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.slh_migrate.v1");
    h.update(vault_id);
    h.update(&nonce.to_le_bytes());
    match sweep_recipient {
        Some(r) => {
            h.update(&[1u8]);
            h.update(r);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    match new_slh_commitment {
        Some(c) => {
            h.update(&[1u8]);
            h.update(c);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&executor_tip.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Canonical signing digest for creating an `AtomicHtlcIntent`.
#[allow(clippy::too_many_arguments)]
pub fn digest_create_htlc(
    vault_id: &VaultId,
    nonce: u64,
    recipient: &AccountId,
    amount: u64,
    hashlock: &Hash32,
    timeout_height: u64,
    executor_tip: u64,
) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.htlc.create.v1");
    h.update(vault_id);
    h.update(&nonce.to_le_bytes());
    h.update(recipient);
    h.update(&amount.to_le_bytes());
    h.update(hashlock);
    h.update(&timeout_height.to_le_bytes());
    h.update(&executor_tip.to_le_bytes());
    *h.finalize().as_bytes()
}
