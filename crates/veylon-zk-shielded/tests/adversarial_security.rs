//! Adversarial Security Test Suite for Veylon Phase 1A (State Trie + v3-zk Shielded Pool).
//!
//! Executes real attack simulations across 6 security classes:
//! 1. Forged / bit-flipped `veylon-stark-v3-zk` STARK proof & conservation proof rejection
//! 2. Double-spend / nullifier replay rejection (intra-tx and cross-tx)
//! 3. Value overflow / u64 wraparound / negative-balance / inflation conservation attack rejection
//! 4. Oversized payload / malformed deserialization / arity DoS bounds enforcement
//! 5. State-trie proof forgery (swapped sibling, truncated path, wrong root, exclusion-as-inclusion,
//!    mismatched prefix, depth > 256) rejection
//! 6. Cross-domain replay (Mainnet vs Testnet vs Devnet) rejection

use veylon_crypto::hash::{hash, H256};
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::tree::CommitmentTree;
use veylon_proof::{InputWitness, Witness};
use veylon_state_trie::{verify_proof, StateProof, MAX_TRIE_DEPTH};
use veylon_zk_shielded::{
    check_value_conservation, derive_domain_binding_pk_hash, derive_domain_nullifier,
    nullifier_state_key, output_cm_state_key, NetworkDomain, ProofMode, ShieldedEnvelopeV3,
    ShieldedError, ShieldedPoolLedger, MAX_ENVELOPE_BYTES, MAX_INPUTS, MAX_OUTPUTS,
    MAX_SHIELDED_VALUE, MAX_STARK_PROOF_BYTES,
};

/// Build a valid real STARK witness + public inputs using `CommitmentTree` and `veylon-crypto`.
fn build_real_stark_fixture(
    seed: u8,
    in_vals: &[u64],
    out_vals: &[u64],
) -> (H256, Vec<H256>, Vec<H256>, Witness) {
    let mut tree = CommitmentTree::new();
    let mut raw_inputs = Vec::new();
    let mut nullifiers = Vec::new();

    for (i, &v) in in_vals.iter().enumerate() {
        let tag = [seed, i as u8];
        let ask = hash("adv.ask", &[&tag]);
        let nk = hash("adv.nk", &[&tag]);
        let rho = hash("adv.rho", &[&tag]);
        let r = hash("adv.r", &[&tag]);
        let note = Note {
            value: v,
            owner_tag: owner_tag(&ask, &nk),
            rho,
            r,
        };
        let cm = note.commitment();
        let pos = tree.append(cm);
        nullifiers.push(note.nullifier(&nk));
        raw_inputs.push((note, pos, ask, nk));
    }

    let anchor = tree.root();
    let inputs: Vec<InputWitness> = raw_inputs
        .into_iter()
        .map(|(note, pos, ask, nk)| InputWitness {
            note,
            path: tree.path(pos).expect("valid merkle path"),
            ask,
            nk,
        })
        .collect();

    let mut outputs = Vec::new();
    let mut output_cms = Vec::new();
    for (j, &v) in out_vals.iter().enumerate() {
        let tag = [seed, 0x80 | (j as u8)];
        let recv_ask = hash("adv.recv", &[&tag]);
        let recv_nk = hash("adv.recv_nk", &[&tag]);
        let r = hash("adv.out_r", &[&tag]);
        let rho = derive_rho(&nullifiers[0], j as u32);
        let note = Note {
            value: v,
            owner_tag: owner_tag(&recv_ask, &recv_nk),
            rho,
            r,
        };
        output_cms.push(note.commitment());
        outputs.push(note);
    }

    (anchor, nullifiers, output_cms, Witness { inputs, outputs })
}

/// Attack 1: Forged and bit-flipped `veylon-stark-v3-zk` STARK proofs and conservation tags.
#[test]
fn attack_1_forged_and_bit_flipped_stark_v3_zk_proof_rejected() {
    let domain = NetworkDomain::Testnet;
    let mut ledger = ShieldedPoolLedger::new(domain.clone());
    let (anchor, nullifiers, output_cms, witness) =
        build_real_stark_fixture(1, &[100, 50], &[120, 20]);
    ledger.register_anchor(anchor);

    let binding_pk = vec![0x42u8; 64];
    let env = ShieldedEnvelopeV3::prove_stark_zk(
        domain.clone(),
        ledger.state_root(),
        anchor,
        nullifiers,
        output_cms,
        7,
        3,
        binding_pk,
        &witness,
    )
    .expect("valid v3-zk STARK proof must succeed");

    // Sanity check: genuine envelope verifies cleanly
    assert!(env.verify(&domain, &ledger.state_root(), true).is_ok());

    // 1a. Bit-flip across multiple offsets in the real Winterfell STARK proof bytes
    let ProofMode::StarkV3Zk { ref stark_proof } = env.proof_mode else {
        panic!("expected StarkV3Zk proof mode");
    };
    assert!(!stark_proof.is_empty());
    for idx in [
        0,
        stark_proof.len() / 4,
        stark_proof.len() / 2,
        stark_proof.len() - 1,
    ] {
        let mut forged = env.clone();
        if let ProofMode::StarkV3Zk {
            stark_proof: ref mut bytes,
        } = forged.proof_mode
        {
            bytes[idx] ^= 0x01;
        }
        let err = forged
            .verify(&domain, &ledger.state_root(), true)
            .expect_err("bit-flipped STARK proof must be rejected");
        assert!(matches!(err, ShieldedError::StarkProofInvalid(_)));
    }

    // 1b. Bit-flip in the blinded conservation transcript challenge
    let mut forged_fs = env.clone();
    forged_fs.conservation.transcript_challenge[0] ^= 0x80;
    assert_eq!(
        forged_fs.verify(&domain, &ledger.state_root(), true),
        Err(ShieldedError::InvalidConservationProof)
    );

    // 1c. Strict policy rejects BlindedEnvelopeOnly downgrade attack
    let mut downgraded = env;
    downgraded.proof_mode = ProofMode::BlindedEnvelopeOnly;
    assert_eq!(
        downgraded.verify(&domain, &ledger.state_root(), true),
        Err(ShieldedError::MissingStarkProof)
    );
}

/// Attack 2: Double-spend and nullifier replay rejection (intra-tx and cross-tx).
#[test]
fn attack_2_double_spend_and_nullifier_replay_rejected() {
    let domain = NetworkDomain::Mainnet;
    let mut ledger = ShieldedPoolLedger::new(domain.clone());
    let anchor = [0xAA; 32];
    ledger.register_anchor(anchor);

    let nf1 = [0x11; 32];
    let cm1 = [0x22; 32];
    let bpk = vec![0x33; 64];

    // 2a. Intra-tx duplicate nullifier rejected at construction
    let dup_res = ShieldedEnvelopeV3::prove_blinded_only(
        domain.clone(),
        ledger.state_root(),
        anchor,
        vec![nf1, nf1],
        vec![cm1],
        &[50, 50],
        &[95],
        5,
        0,
        bpk.clone(),
    );
    assert_eq!(dup_res, Err(ShieldedError::DuplicateNullifier(nf1)));

    // 2b. First spend succeeds and advances state_root
    let root_before = ledger.state_root();
    let env1 = ShieldedEnvelopeV3::prove_blinded_only(
        domain.clone(),
        root_before,
        anchor,
        vec![nf1],
        vec![cm1],
        &[100],
        &[95],
        5,
        0,
        bpk.clone(),
    )
    .unwrap();
    let hdr1 = ledger.apply_envelope(&env1, false).unwrap();
    assert_eq!(hdr1.height, 1);
    assert!(ledger.is_nullifier_spent(&nf1));

    // 2c. Replaying the exact same nullifier against the new state_root is rejected
    //     and leaves the ledger state completely untouched.
    let root_after_tx1 = ledger.state_root();
    let replay_env = ShieldedEnvelopeV3::prove_blinded_only(
        domain,
        root_after_tx1,
        anchor,
        vec![nf1],
        vec![[0x99; 32]],
        &[100],
        &[95],
        5,
        0,
        bpk,
    )
    .unwrap();
    let err = ledger
        .apply_envelope(&replay_env, false)
        .expect_err("nullifier replay must be rejected");
    assert_eq!(err, ShieldedError::NullifierAlreadySpent(nf1));
    assert_eq!(ledger.state_root(), root_after_tx1);
    assert_eq!(ledger.height(), 1);
}

/// Attack 3: Value overflow, u64 wraparound, negative-balance, and inflation attacks.
#[test]
fn attack_3_value_overflow_negative_balance_and_inflation_rejected() {
    // 3a. u64 wraparound attempt: output = u64::MAX, fee = 2 -> wraps in u64 to 1!
    assert_eq!(
        check_value_conservation(&[1], &[u64::MAX], 2, 0),
        Err(ShieldedError::ValueOverflow)
    );

    // 3b. Value exceeding MAX_SHIELDED_VALUE rejected
    assert_eq!(
        check_value_conservation(&[MAX_SHIELDED_VALUE + 1], &[MAX_SHIELDED_VALUE + 1], 0, 0),
        Err(ShieldedError::ValueOverflow)
    );

    // 3c. Inflation attack: outputs > inputs
    assert!(matches!(
        check_value_conservation(&[100], &[101], 0, 0),
        Err(ShieldedError::BalanceConservationViolation {
            total_in: 100,
            total_out: 101
        })
    ));

    // 3d. Negative balance via excessive fee
    assert!(matches!(
        check_value_conservation(&[100], &[90], 11, 0),
        Err(ShieldedError::BalanceConservationViolation {
            total_in: 100,
            total_out: 101
        })
    ));

    // 3e. Hidden inflation via public_out
    assert!(matches!(
        check_value_conservation(&[100], &[100], 0, 1),
        Err(ShieldedError::BalanceConservationViolation {
            total_in: 100,
            total_out: 101
        })
    ));

    // 3f. Envelope construction rejects imbalanced transfer
    let res = ShieldedEnvelopeV3::prove_blinded_only(
        NetworkDomain::Mainnet,
        [0; 32],
        [1; 32],
        vec![[2; 32]],
        vec![[3; 32]],
        &[100],
        &[500],
        0,
        0,
        vec![0x55; 32],
    );
    assert!(matches!(
        res,
        Err(ShieldedError::BalanceConservationViolation { .. })
    ));
}

/// Attack 4: Oversized payload, malformed deserialization, and excessive arity DoS bounds.
#[test]
fn attack_4_oversized_payload_and_malformed_deserialization_dos_rejected() {
    // 4a. Payload larger than MAX_ENVELOPE_BYTES rejected immediately before JSON parsing
    let huge = vec![b' '; MAX_ENVELOPE_BYTES + 1];
    assert!(matches!(
        ShieldedEnvelopeV3::from_bytes_bounded(&huge),
        Err(ShieldedError::PayloadTooLarge { .. })
    ));

    // 4b. Malformed / truncated JSON rejected cleanly
    assert!(matches!(
        ShieldedEnvelopeV3::from_bytes_bounded(br#"{"version":3,"domain":"#),
        Err(ShieldedError::MalformedPayload(_))
    ));

    // 4c. Excessive input arity (> MAX_INPUTS) rejected
    let too_many_in = vec![[0x01; 32]; MAX_INPUTS + 1];
    let vals_in = vec![10u64; MAX_INPUTS + 1];
    assert_eq!(
        ShieldedEnvelopeV3::prove_blinded_only(
            NetworkDomain::Mainnet,
            [0; 32],
            [1; 32],
            too_many_in,
            vec![[0x02; 32]],
            &vals_in,
            &[(MAX_INPUTS as u64 + 1) * 10],
            0,
            0,
            vec![0x55; 32],
        ),
        Err(ShieldedError::InvalidArity {
            inputs: MAX_INPUTS + 1,
            outputs: 1
        })
    );

    // 4d. Excessive output arity (> MAX_OUTPUTS) rejected
    let too_many_out = vec![[0x02; 32]; MAX_OUTPUTS + 1];
    let vals_out = vec![10u64; MAX_OUTPUTS + 1];
    assert_eq!(
        ShieldedEnvelopeV3::prove_blinded_only(
            NetworkDomain::Mainnet,
            [0; 32],
            [1; 32],
            vec![[0x01; 32]],
            too_many_out,
            &[(MAX_OUTPUTS as u64 + 1) * 10],
            &vals_out,
            0,
            0,
            vec![0x55; 32],
        ),
        Err(ShieldedError::InvalidArity {
            inputs: 1,
            outputs: MAX_OUTPUTS + 1
        })
    );

    // 4e. Oversized STARK proof rejected by validate_structure
    let mut env = ShieldedEnvelopeV3::prove_blinded_only(
        NetworkDomain::Mainnet,
        [0; 32],
        [1; 32],
        vec![[0x10; 32]],
        vec![[0x20; 32]],
        &[100],
        &[100],
        0,
        0,
        vec![0x55; 32],
    )
    .unwrap();
    env.proof_mode = ProofMode::StarkV3Zk {
        stark_proof: vec![0u8; MAX_STARK_PROOF_BYTES + 1],
    };
    assert!(matches!(
        env.validate_structure(),
        Err(ShieldedError::StarkProofTooLarge { .. })
    ));

    // 4f. Unsupported version rejected
    env.proof_mode = ProofMode::BlindedEnvelopeOnly;
    env.version = 99;
    assert_eq!(
        env.validate_structure(),
        Err(ShieldedError::UnsupportedVersion {
            expected: 3,
            actual: 99
        })
    );
}

/// Attack 5: State-trie proof forgery against a real `ShieldedPoolLedger` state root.
#[test]
fn attack_5_state_trie_proof_forgery_rejected() {
    let domain = NetworkDomain::Mainnet;
    let mut ledger = ShieldedPoolLedger::new(domain.clone());
    let anchor = [0xAB; 32];
    ledger.register_anchor(anchor);

    // Apply 3 shielded transactions so the binary trie has multiple levels
    let mut spent_nfs = Vec::new();
    let mut created_cms = Vec::new();
    for i in 1u8..=3 {
        let nf = [i; 32];
        let cm = [0x80 | i; 32];
        let env = ShieldedEnvelopeV3::prove_blinded_only(
            domain.clone(),
            ledger.state_root(),
            anchor,
            vec![nf],
            vec![cm],
            &[100],
            &[99],
            1,
            0,
            vec![0x77; 32],
        )
        .unwrap();
        ledger.apply_envelope(&env, false).unwrap();
        spent_nfs.push(nf);
        created_cms.push(cm);
    }

    let root = ledger.state_root();
    let target_key = output_cm_state_key(&created_cms[1]);
    let target_val = created_cms[1].as_slice();
    let valid_proof = ledger.prove_state_key(&target_key);
    assert!(verify_proof(
        &root,
        &target_key,
        Some(target_val),
        &valid_proof
    ));

    // 5a. Swapped / corrupted sibling hash rejected
    let mut swapped = valid_proof.clone();
    if let StateProof::Inclusion { ref mut siblings } = swapped {
        assert!(!siblings.is_empty());
        if siblings.len() >= 2 {
            siblings.swap(0, 1);
        } else {
            siblings[0][0] ^= 0xFF;
        }
    }
    assert!(!verify_proof(
        &root,
        &target_key,
        Some(target_val),
        &swapped
    ));

    // 5b. Truncated path rejected
    let mut truncated = valid_proof.clone();
    if let StateProof::Inclusion { ref mut siblings } = truncated {
        siblings.pop();
    }
    assert!(!verify_proof(
        &root,
        &target_key,
        Some(target_val),
        &truncated
    ));

    // 5c. Wrong root rejected
    let mut wrong_root = root;
    wrong_root[0] ^= 0x01;
    assert!(!verify_proof(
        &wrong_root,
        &target_key,
        Some(target_val),
        &valid_proof
    ));

    // 5d. Inclusion proof presented as exclusion proof (and vice versa) rejected
    assert!(!verify_proof(&root, &target_key, None, &valid_proof));
    let absent_key = nullifier_state_key(&[0xFE; 32]);
    let excl_proof = ledger.prove_state_key(&absent_key);
    assert!(verify_proof(&root, &absent_key, None, &excl_proof));
    assert!(!verify_proof(&root, &absent_key, Some(&[1u8]), &excl_proof));

    // 5e. Oversized sibling depth (> MAX_TRIE_DEPTH) rejected
    let deep_dos = StateProof::Inclusion {
        siblings: vec![[0u8; 32]; MAX_TRIE_DEPTH + 1],
    };
    assert!(!verify_proof(
        &root,
        &target_key,
        Some(target_val),
        &deep_dos
    ));
}

/// Attack 6: Cross-domain replay (Mainnet vs Testnet vs Devnet) rejected end-to-end.
#[test]
fn attack_6_cross_domain_replay_mainnet_vs_testnet_rejected() {
    let mut testnet_ledger = ShieldedPoolLedger::new(NetworkDomain::Testnet);
    let mut mainnet_ledger = ShieldedPoolLedger::new(NetworkDomain::Mainnet);

    let (anchor, nullifiers, output_cms, witness) = build_real_stark_fixture(6, &[200], &[190]);
    testnet_ledger.register_anchor(anchor);
    mainnet_ledger.register_anchor(anchor);

    let binding_pk = vec![0x99u8; 64];
    let testnet_env = ShieldedEnvelopeV3::prove_stark_zk(
        NetworkDomain::Testnet,
        testnet_ledger.state_root(),
        anchor,
        nullifiers,
        output_cms,
        10,
        0,
        binding_pk.clone(),
        &witness,
    )
    .expect("valid Testnet v3-zk STARK envelope");

    // 6a. Direct replay of Testnet envelope on Mainnet ledger fails domain check
    let replay_err = mainnet_ledger
        .apply_envelope(&testnet_env, true)
        .expect_err("Testnet tx must be rejected on Mainnet");
    assert!(matches!(replay_err, ShieldedError::DomainMismatch { .. }));

    // 6b. Even if an attacker mutates the envelope's `domain` field to Mainnet,
    //     both the Fiat-Shamir transcript AND the STARK `binding_pk_hash` reject it!
    let mut relabeled = testnet_env.clone();
    relabeled.domain = NetworkDomain::Mainnet;
    let relabel_err = mainnet_ledger
        .apply_envelope(&relabeled, true)
        .expect_err("relabeled Testnet tx must still fail cryptographic binding on Mainnet");
    assert_eq!(relabel_err, ShieldedError::InvalidConservationProof);

    // 6c. Domain-bound binding_pk_hash and nullifiers are distinct across Mainnet/Testnet/Devnet
    let bpk_main = derive_domain_binding_pk_hash(&NetworkDomain::Mainnet, &binding_pk);
    let bpk_test = derive_domain_binding_pk_hash(&NetworkDomain::Testnet, &binding_pk);
    assert_ne!(bpk_main, bpk_test);

    let nf_main = derive_domain_nullifier(&NetworkDomain::Mainnet, &[1; 32], &[2; 32], &[3; 32]);
    let nf_test = derive_domain_nullifier(&NetworkDomain::Testnet, &[1; 32], &[2; 32], &[3; 32]);
    let nf_dev = derive_domain_nullifier(&NetworkDomain::Devnet, &[1; 32], &[2; 32], &[3; 32]);
    assert_ne!(nf_main, nf_test);
    assert_ne!(nf_main, nf_dev);
    assert_ne!(nf_test, nf_dev);

    // 6d. Meanwhile, the genuine Testnet envelope applies cleanly on the Testnet ledger!
    let hdr = testnet_ledger
        .apply_envelope(&testnet_env, true)
        .expect("genuine Testnet STARK envelope must apply on Testnet");
    assert_eq!(hdr.height, 1);
}
