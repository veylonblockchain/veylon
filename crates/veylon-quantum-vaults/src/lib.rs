#![forbid(unsafe_code)]
//! Native L1 Post-Quantum Crypto-Agile Automated Vaults & Intents for Veylon.
//!
//! Combines FIPS 204 ML-DSA-65 (primary lattice key) with a pre-committed offline
//! FIPS 205 SLH-DSA-SHAKE-128s (stateless hash-based) emergency recovery key, plus
//! 4 permissionlessly executable L1 automated intents:
//! 1. `ScheduledTransfer` (height-locked one-shot or recurring payments)
//! 2. `DeadMansSwitch` (heartbeat-resettable inheritance vault)
//! 3. `EmergencySlhDsaMigration` (unilateral lattice-to-hash-based key migration)
//! 4. `AtomicHtlcIntent` (BLAKE3 hashlock + height timelock atomic swaps)

pub mod crypto;
pub mod engine;
pub mod intents;

pub use crypto::{
    derive_vault_id, htlc_hashlock, slh_pubkey_commitment, verify_mldsa65, verify_slh_dsa, Hash32,
    MlDsaKeypair, SlhDsaKeypair,
};
pub use engine::{VaultEngine, VaultError};
pub use intents::{
    digest_create_htlc, digest_create_vault, digest_emergency_migration, digest_heartbeat,
    digest_register_dead_mans_switch, digest_register_scheduled_transfer, AccountId,
    AtomicHtlcIntent, DeadMansSwitch, EmergencySlhDsaMigration, HtlcState, ScheduledTransfer,
    VaultAccount, VaultId, VaultStatus,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(tag: u8) -> AccountId {
        [tag; 32]
    }

    fn setup_vault(
        engine: &mut VaultEngine,
        ml_seed: u8,
        slh_seed: u8,
        deposit: u64,
        height: u64,
    ) -> (VaultId, MlDsaKeypair, SlhDsaKeypair) {
        let ml = MlDsaKeypair::from_seed(&[ml_seed; 32]);
        let slh = SlhDsaKeypair::from_seed(&[slh_seed; 32]);
        let commit = slh_pubkey_commitment(slh.public_key());
        let vault_id = derive_vault_id(ml.public_key(), &commit, 42);
        let digest = digest_create_vault(&vault_id, &commit, deposit, 42);
        let sig = ml.sign(&digest);
        let created = engine
            .create_vault(ml.public_key().to_vec(), commit, deposit, 42, height, &sig)
            .expect("vault creation succeeds");
        assert_eq!(created, vault_id);
        (vault_id, ml, slh)
    }

    #[test]
    fn mldsa65_vault_creation_and_recurring_scheduled_transfer() {
        let mut engine = VaultEngine::new(50);
        let (vault_id, ml, _slh) = setup_vault(&mut engine, 1, 2, 1_000, 100);
        let recipient = acct(0xAA);
        let miner = acct(0xBB);

        let digest =
            digest_register_scheduled_transfer(&vault_id, 0, &recipient, 200, 10, 150, Some(50), 2);
        let sig = ml.sign(&digest);
        let intent_id = engine
            .register_scheduled_transfer(vault_id, 0, recipient, 200, 10, 150, Some(50), 2, &sig)
            .expect("register scheduled transfer");

        // Premature execution rejected
        assert_eq!(
            engine.execute_scheduled_transfer(&intent_id, 149, miner),
            Err(VaultError::NotYetExecutable {
                current_height: 149,
                required_height: 150
            })
        );

        // First execution at height 150
        engine
            .execute_scheduled_transfer(&intent_id, 150, miner)
            .expect("first scheduled execution");
        assert_eq!(engine.account_balance(&recipient), 200);
        assert_eq!(engine.account_balance(&miner), 10);

        // Second execution too early (next is 200)
        assert_eq!(
            engine.execute_scheduled_transfer(&intent_id, 199, miner),
            Err(VaultError::NotYetExecutable {
                current_height: 199,
                required_height: 200
            })
        );

        // Second execution at height 200
        engine
            .execute_scheduled_transfer(&intent_id, 200, miner)
            .expect("second scheduled execution");
        assert_eq!(engine.account_balance(&recipient), 400);
        assert_eq!(engine.account_balance(&miner), 20);
        assert_eq!(engine.vault(&vault_id).unwrap().balance, 580);

        // Replay after exhaustion rejected
        assert_eq!(
            engine.execute_scheduled_transfer(&intent_id, 300, miner),
            Err(VaultError::AlreadyExecuted)
        );
    }

    #[test]
    fn dead_mans_switch_heartbeat_resets_and_timeout_triggers() {
        let mut engine = VaultEngine::new(100);
        let (vault_id, ml, _slh) = setup_vault(&mut engine, 3, 4, 5_000, 1_000);
        let beneficiary = acct(0x11);
        let miner = acct(0x22);

        let reg_digest = digest_register_dead_mans_switch(&vault_id, 0, &beneficiary, 500, 25);
        let reg_sig = ml.sign(&reg_digest);
        let dms_id = engine
            .register_dead_mans_switch(vault_id, 0, beneficiary, 500, 25, &reg_sig)
            .expect("register dead mans switch");

        // Owner sends heartbeat at height 1_400, resetting deadline to 1_900
        let hb_digest = digest_heartbeat(&vault_id, 1, 1_400);
        let hb_sig = ml.sign(&hb_digest);
        engine
            .submit_heartbeat(vault_id, 1, 1_400, &hb_sig)
            .expect("heartbeat accepted");

        // At height 1_600 (past original 1_500, but before reset 1_900), trigger is rejected
        assert_eq!(
            engine.execute_dead_mans_switch(&dms_id, 1_600, miner),
            Err(VaultError::NotYetExecutable {
                current_height: 1_600,
                required_height: 1_900
            })
        );

        // At height 1_900, permissionless execution succeeds
        let payout = engine
            .execute_dead_mans_switch(&dms_id, 1_900, miner)
            .expect("dead mans switch triggers");
        assert_eq!(payout, 4_975);
        assert_eq!(engine.account_balance(&beneficiary), 4_975);
        assert_eq!(engine.account_balance(&miner), 25);
        assert_eq!(engine.vault(&vault_id).unwrap().status, VaultStatus::Swept);

        // Replay rejected
        assert_eq!(
            engine.execute_dead_mans_switch(&dms_id, 2_000, miner),
            Err(VaultError::AlreadyExecuted)
        );
    }

    #[test]
    fn real_slh_dsa_emergency_migration_freezes_mldsa65_and_rejects_forgeries() {
        let mut engine = VaultEngine::new(100);
        let (vault_id, ml, slh) = setup_vault(&mut engine, 5, 6, 10_000, 50);
        let safe_destination = acct(0x77);
        let miner = acct(0x88);

        // Wrong SLH-DSA key fails commitment check
        let wrong_slh = SlhDsaKeypair::from_seed(&[99u8; 32]);
        let mig_digest =
            digest_emergency_migration(&vault_id, 0, Some(&safe_destination), None, 40);
        let wrong_mig = EmergencySlhDsaMigration {
            vault_id,
            revealed_slh_pk: wrong_slh.public_key().to_vec(),
            sweep_recipient: Some(safe_destination),
            new_slh_commitment: None,
            nonce: 0,
            executor_tip: 40,
            slh_signature: wrong_slh.sign(&mig_digest),
        };
        assert_eq!(
            engine.execute_emergency_slh_migration(&wrong_mig, miner),
            Err(VaultError::SlhCommitmentMismatch)
        );

        // Forged SLH-DSA signature fails verification
        let mut forged_sig = slh.sign(&mig_digest);
        forged_sig[10] ^= 0xFF;
        let forged_mig = EmergencySlhDsaMigration {
            vault_id,
            revealed_slh_pk: slh.public_key().to_vec(),
            sweep_recipient: Some(safe_destination),
            new_slh_commitment: None,
            nonce: 0,
            executor_tip: 40,
            slh_signature: forged_sig,
        };
        assert_eq!(
            engine.execute_emergency_slh_migration(&forged_mig, miner),
            Err(VaultError::InvalidSignature)
        );

        // Valid real FIPS 205 SLH-DSA-SHAKE-128s emergency migration succeeds
        let valid_mig = EmergencySlhDsaMigration {
            vault_id,
            revealed_slh_pk: slh.public_key().to_vec(),
            sweep_recipient: Some(safe_destination),
            new_slh_commitment: None,
            nonce: 0,
            executor_tip: 40,
            slh_signature: slh.sign(&mig_digest),
        };
        let swept = engine
            .execute_emergency_slh_migration(&valid_mig, miner)
            .expect("SLH-DSA emergency migration succeeds");
        assert_eq!(swept, 9_960);
        assert_eq!(engine.account_balance(&safe_destination), 9_960);
        assert_eq!(engine.account_balance(&miner), 40);
        assert!(engine.vault(&vault_id).unwrap().mldsa_frozen);

        // Any subsequent ML-DSA-65 signed operation is permanently rejected
        let hb_digest = digest_heartbeat(&vault_id, 1, 100);
        let hb_sig = ml.sign(&hb_digest);
        assert_eq!(
            engine.submit_heartbeat(vault_id, 1, 100, &hb_sig),
            Err(VaultError::MlDsaFrozen)
        );
    }

    #[test]
    fn atomic_htlc_claim_and_timeout_refund() {
        let mut engine = VaultEngine::new(100);
        let (vault_id, ml, _slh) = setup_vault(&mut engine, 7, 8, 2_000, 10);
        let counterparty = acct(0x55);
        let miner = acct(0x66);

        // HTLC 1: claimed before timeout
        let secret = b"quantum-atomic-swap-preimage-v1";
        let hashlock = htlc_hashlock(secret);
        let d1 = digest_create_htlc(&vault_id, 0, &counterparty, 700, &hashlock, 100, 10);
        let htlc1 = engine
            .create_htlc(
                vault_id,
                0,
                counterparty,
                700,
                hashlock,
                100,
                10,
                &ml.sign(&d1),
            )
            .expect("create htlc 1");

        // Wrong preimage rejected
        assert_eq!(
            engine.claim_htlc(&htlc1, b"wrong-secret", 50, miner),
            Err(VaultError::InvalidPreimage)
        );
        // Premature refund rejected
        assert_eq!(
            engine.refund_htlc(&htlc1, 99, miner),
            Err(VaultError::HtlcNotExpired)
        );
        // Valid claim succeeds
        engine
            .claim_htlc(&htlc1, secret, 99, miner)
            .expect("claim htlc 1");
        assert_eq!(engine.account_balance(&counterparty), 700);
        assert_eq!(engine.account_balance(&miner), 10);
        // Double claim rejected
        assert_eq!(
            engine.claim_htlc(&htlc1, secret, 99, miner),
            Err(VaultError::AlreadyExecuted)
        );

        // HTLC 2: expires and refunds back to vault
        let hashlock2 = htlc_hashlock(b"never-revealed");
        let d2 = digest_create_htlc(&vault_id, 1, &counterparty, 500, &hashlock2, 200, 15);
        let htlc2 = engine
            .create_htlc(
                vault_id,
                1,
                counterparty,
                500,
                hashlock2,
                200,
                15,
                &ml.sign(&d2),
            )
            .expect("create htlc 2");

        // Claim at timeout height rejected
        assert_eq!(
            engine.claim_htlc(&htlc2, b"never-revealed", 200, miner),
            Err(VaultError::HtlcExpired)
        );
        // Refund at height 200 succeeds
        engine
            .refund_htlc(&htlc2, 200, miner)
            .expect("refund htlc 2");
        assert_eq!(engine.vault(&vault_id).unwrap().balance, 2_000 - 710 - 15);
        assert_eq!(engine.account_balance(&miner), 25);
    }

    #[test]
    fn unauthorized_signature_replay_and_tip_cap_rejected() {
        let mut engine = VaultEngine::new(20);
        let (vault_id, ml, _slh) = setup_vault(&mut engine, 9, 10, 1_000, 1);
        let attacker = MlDsaKeypair::from_seed(&[42u8; 32]);

        // Unauthorized signer rejected
        let hb_digest = digest_heartbeat(&vault_id, 0, 5);
        assert_eq!(
            engine.submit_heartbeat(vault_id, 0, 5, &attacker.sign(&hb_digest)),
            Err(VaultError::InvalidSignature)
        );

        // Valid heartbeat advances nonce to 1
        engine
            .submit_heartbeat(vault_id, 0, 5, &ml.sign(&hb_digest))
            .expect("valid heartbeat");

        // Replaying nonce 0 rejected
        assert_eq!(
            engine.submit_heartbeat(vault_id, 0, 5, &ml.sign(&hb_digest)),
            Err(VaultError::NonceMismatch {
                expected: 1,
                got: 0
            })
        );

        // Tip exceeding cap rejected
        let d = digest_register_dead_mans_switch(&vault_id, 1, &acct(1), 100, 21);
        assert_eq!(
            engine.register_dead_mans_switch(vault_id, 1, acct(1), 100, 21, &ml.sign(&d)),
            Err(VaultError::TipExceedsCap { tip: 21, cap: 20 })
        );
    }
}
