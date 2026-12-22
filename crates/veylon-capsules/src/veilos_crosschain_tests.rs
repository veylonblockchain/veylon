//! Comprehensive unit tests for Dynamic Zero-Inflation Node Rewards and the Veylon
//! Cross-Chain Interoperability Suite (`OmniLens`, `OmniSwap`, `OmniNotary`, `HoloVault`,
//! `OmniPayPool`, `VeyOracle`).

use crate::crosschain::{
    inspect_address, sha256, DualHashHtlcSpec, ForeignChain, HoloVaultPolicy, HoloVaultStatus,
    OmniNotaryCert, OmniPayPool, OraclePriceMode, PaymentRail, QuantumExposureLevel,
    SignedTradeSample, VeyOracle,
};
use crate::economics::{
    DynamicNodeRewardSchedule, NodeRewardTarget, ProtocolTreasuryLedger, VEY_ATOMIC_UNITS,
};
use crate::holo_entangle::{PqEpochRatchet, HOLO_BOUNDARY_WIRE_LEN};
use crate::keyring::{MlDsaKeypair, PqKeyring};
use crate::chunker::MlKemKeypair;

fn make_node(id_byte: u8, addr: Option<&str>) -> NodeRewardTarget {
    NodeRewardTarget {
        node_id: [id_byte; 32],
        reward_address: addr.map(ToString::to_string),
    }
}

#[test]
fn test_dynamic_node_rewards_small_cap_and_zero_inflation() {
    let schedule = DynamicNodeRewardSchedule::default(); // cap = 0.05 VEY = 50_000_000 atomic
    let mut ledger = ProtocolTreasuryLedger::default_60_40();

    // High fee epoch (10 VEY) with only 2 nodes: 60% pool = 6 VEY -> raw 3 VEY/node,
    // strictly capped at 0.05 VEY/node; all excess routes cleanly to Public Treasury.
    let collected = 10 * u128::from(VEY_ATOMIC_UNITS);
    let nodes = vec![
        make_node(1, Some("vey1@node-alpha")),
        make_node(2, Some("vey1@node-beta")),
    ];

    let dist = schedule.distribute(collected, &nodes, &mut ledger).unwrap();
    assert_eq!(dist.per_node_reward, 50_000_000);
    assert_eq!(dist.total_paid_to_nodes, 100_000_000);
    assert_eq!(dist.burned, 0);
    assert_eq!(dist.total_paid_to_nodes + dist.routed_to_treasury + dist.burned, collected);
    assert!(ledger.check_conservation());
    assert_eq!(ledger.total_fees_collected, collected);
}

#[test]
fn test_dynamic_node_rewards_scale_down_with_more_nodes_and_route_unconfigured_to_treasury() {
    let schedule = DynamicNodeRewardSchedule::default();
    let mut ledger = ProtocolTreasuryLedger::default_60_40();

    // 1 VEY collected -> 0.60 VEY swarm pool.
    let collected = u128::from(VEY_ATOMIC_UNITS);

    // With 20 nodes: 0.60 / 20 = 0.03 VEY/node (below 0.05 VEY cap).
    // With 60 nodes: 0.60 / 60 = 0.01 VEY/node (dynamically smaller).
    let nodes_20: Vec<_> = (0..20u8)
        .map(|i| make_node(i, Some("vey1@operator")))
        .collect();
    let nodes_60: Vec<_> = (0..60u8)
        .map(|i| {
            if i < 40 {
                make_node(i, Some("vey1@operator"))
            } else {
                // 20 unattended servers with no reward_address -> shares route to Public Treasury!
                make_node(i, None)
            }
        })
        .collect();

    let d20 = schedule.calculate(collected, &nodes_20);
    let d60 = schedule.distribute(collected, &nodes_60, &mut ledger).unwrap();

    assert_eq!(d20.per_node_reward, 30_000_000);
    assert_eq!(d60.per_node_reward, 10_000_000);
    assert!(d60.per_node_reward < d20.per_node_reward);
    assert_eq!(d60.node_payouts.len(), 40);
    assert_eq!(d60.total_paid_to_nodes, 40 * 10_000_000);
    // 40% base (400M) + 20 unconfigured servers (200M) = 600M to Treasury!
    assert_eq!(d60.routed_to_treasury, 600_000_000);
    assert_eq!(d60.total_paid_to_nodes + d60.routed_to_treasury + d60.burned, collected);
    assert!(ledger.check_conservation());
}

#[test]
fn test_sha256_nist_vectors() {
    let empty = sha256(b"");
    assert_eq!(
        empty,
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55
        ]
    );
    let abc = sha256(b"abc");
    assert_eq!(
        abc,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
}

#[test]
fn test_foreign_chain_validators_and_omnilens_all_12_ecosystems() {
    assert_eq!(ForeignChain::all().len(), 12);

    let valid_samples = [
        (ForeignChain::Bitcoin, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Bitcoin, "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", false, QuantumExposureLevel::PubKeyExposedOnChain),
        (ForeignChain::Ethereum, "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Ethereum, "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", true, QuantumExposureLevel::PubKeyExposedOnChain),
        (ForeignChain::Solana, "9sL7mswz1kGVo7r5S6U4CubqhduBUWd5yZVCvq9v9nMZ", false, QuantumExposureLevel::PubKeyExposedOnChain),
        (ForeignChain::Polygon, "0x1111111111111111111111111111111111111111", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Avalanche, "0x2222222222222222222222222222222222222222", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::BnbChain, "0x3333333333333333333333333333333333333333", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Tron, "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::XrpLedger, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Stellar, "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H", false, QuantumExposureLevel::PubKeyExposedOnChain),
        (ForeignChain::Zcash, "t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::Near, "alice.near", false, QuantumExposureLevel::UnexposedHashOnly),
        (ForeignChain::ChainlinkFeed, "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419", false, QuantumExposureLevel::UnexposedHashOnly),
    ];

    for (chain, addr, spent, expected_level) in valid_samples {
        let rep = inspect_address(chain, addr, spent);
        assert!(rep.valid_format, "expected valid {chain:?}: {addr}");
        assert_eq!(rep.quantum_exposure, expected_level);
    }

    let bad = inspect_address(ForeignChain::Bitcoin, "not-a-btc-address", false);
    assert!(!bad.valid_format);
    assert_eq!(bad.quantum_exposure, QuantumExposureLevel::InvalidAddress);
}

#[test]
fn test_omniswap_dual_hash_htlc_and_timelock_asymmetry() {
    let order_id = [0x42u8; 32];
    let secret = b"veylon-quantum-atomic-preimage-32b";

    // Rejects violated timelock asymmetry (maker < 2 * taker).
    assert!(DualHashHtlcSpec::generate(order_id, ForeignChain::Bitcoin, secret, 7_199, 3_600).is_err());
    // Rejects ChainlinkFeed (oracle, not HTLC chain).
    assert!(DualHashHtlcSpec::generate(order_id, ForeignChain::ChainlinkFeed, secret, 7_200, 3_600).is_err());

    let spec = DualHashHtlcSpec::generate(order_id, ForeignChain::XrpLedger, secret, 14_400, 7_200)
        .unwrap();
    assert!(spec.verify_secret(secret));
    assert!(!spec.verify_secret(b"wrong-secret"));
}

#[test]
fn test_omninotary_ml_dsa_65_cert_and_80b_anchor() {
    let signer = MlDsaKeypair::from_seed(&[0x7Au8; 32]);
    let cert = OmniNotaryCert::create_signed(
        ForeignChain::Ethereum,
        "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
        "0xabcdef1234567890abcdef1234567890",
        1,
        1_766_200_000,
        &signer,
    )
    .unwrap();

    assert_eq!(cert.boundary_anchor.to_bytes().len(), HOLO_BOUNDARY_WIRE_LEN);
    cert.verify().unwrap();

    // Tampering fails verification.
    let mut tampered = cert.clone();
    tampered.issued_at_unix += 1;
    assert!(tampered.verify().is_err());
}

#[test]
fn test_holovault_dead_mans_switch_aont_ml_kem_ratchet() {
    let owner_dsa = MlDsaKeypair::from_seed(&[0x11u8; 32]);
    let heir_kem = MlKemKeypair::generate().unwrap();
    let vault_id = [0x99u8; 32];
    let keyring = PqKeyring::new(vault_id, &owner_dsa).unwrap();
    let (mut ratchet, _ct) = PqEpochRatchet::init_sender(&heir_kem.encaps_key).unwrap();

    let instructions = b"Multi-chain heir instructions: BTC/ETH/SOL hardware vault locations";
    let t0 = 1_766_200_000u64;
    let interval = 30 * 86_400; // 30 days
    let grace = 7 * 86_400;     // 7 days

    let mut vault = HoloVaultPolicy::create(
        vault_id,
        instructions,
        interval,
        grace,
        t0,
        keyring,
        &ratchet,
    )
    .unwrap();

    assert_eq!(vault.boundary_anchor.to_bytes().len(), 80);
    assert_eq!(vault.status_at(t0 + 10 * 86_400), HoloVaultStatus::Sealed);
    assert!(vault.recover_if_releasable(t0 + 10 * 86_400).is_err());

    // Enter grace period -> owner sends heartbeat -> Renewed + ratchet advances!
    assert_eq!(vault.status_at(t0 + interval + 100), HoloVaultStatus::GracePeriod);
    let prev_epoch = vault.ratchet_epoch;
    let renewed = vault.record_heartbeat(t0 + interval + 100, &mut ratchet).unwrap();
    assert_eq!(renewed, HoloVaultStatus::Renewed);
    assert_eq!(vault.ratchet_epoch, prev_epoch + 1);
    assert_eq!(vault.status_at(t0 + interval + 200), HoloVaultStatus::Sealed);

    // After full interval + grace elapse without heartbeat -> Releasable -> AONT disentangles!
    let t_release = vault.last_heartbeat_unix + interval + grace + 1;
    assert_eq!(vault.status_at(t_release), HoloVaultStatus::Releasable);
    let recovered = vault.recover_if_releasable(t_release).unwrap();
    assert_eq!(recovered, instructions);
}

#[test]
fn test_omnipay_pool_crypto_and_fiat_card_onramp_and_vey_oracle() {
    let mut pool = OmniPayPool::new();
    let mut oracle = VeyOracle::default();
    let now = 1_766_200_000u64;

    // Cold start with zero trades and zero pool -> honest None (never fake numbers!).
    assert_eq!(oracle.price_mode(now, Some(&pool)), OraclePriceMode::NoMarketData);
    assert_eq!(oracle.quote_vey_usd_micros(now, Some(&pool)), None);

    // 1. User pays $10.00 in SOL -> 60% Nodes ($6.00) / 40% Treasury ($4.00) / 0% Burn.
    let r1 = pool
        .record_payment(
            PaymentRail::ForeignAsset {
                chain: ForeignChain::Solana,
                asset_symbol: "SOL".to_string(),
            },
            10_000_000,
            100 * VEY_ATOMIC_UNITS,
        )
        .unwrap();
    assert_eq!(r1.swarm_share_usd_micros, 6_000_000);
    assert_eq!(r1.treasury_share_usd_micros, 4_000_000);
    assert_eq!(r1.burn_share_usd_micros, 0);

    // 2. User pays $25.00 via Card / Apple Pay / Google Pay licensed USDC on-ramp (zero card storage).
    let r2 = pool
        .record_payment(
            PaymentRail::FiatCardOnRamp {
                provider: "LicensedOnRamp".to_string(),
                settlement_asset: "USDC".to_string(),
            },
            25_000_000,
            250 * VEY_ATOMIC_UNITS,
        )
        .unwrap();
    assert_eq!(r2.swarm_share_usd_micros, 15_000_000);
    assert_eq!(r2.treasury_share_usd_micros, 10_000_000);
    assert_eq!(r2.burn_share_usd_micros, 0);
    assert!(pool.check_conservation());

    // PoolFloor cold-start price: $35.00 / 350 VEY = $0.100000 (100_000 micros).
    assert_eq!(oracle.quote_vey_usd_micros(now, Some(&pool)), Some(100_000));
    assert!(matches!(
        oracle.price_mode(now, Some(&pool)),
        OraclePriceMode::PoolFloor { vey_usd_micros: 100_000, .. }
    ));

    // Once real signed trades occur, VeyOracle switches automatically to LiveVwap!
    oracle
        .record_trade(SignedTradeSample {
            vey_amount_atomic: 100 * VEY_ATOMIC_UNITS,
            usd_value_micros: 12_000_000, // $0.12
            timestamp_unix: now - 60,
        })
        .unwrap();
    oracle
        .record_trade(SignedTradeSample {
            vey_amount_atomic: 300 * VEY_ATOMIC_UNITS,
            usd_value_micros: 48_000_000, // $0.16
            timestamp_unix: now - 30,
        })
        .unwrap();
    // VWAP = ($12 + $48) / 400 VEY = $60 / 400 = $0.150000 (150_000 micros).
    assert_eq!(oracle.quote_vey_usd_micros(now, Some(&pool)), Some(150_000));
    assert!(matches!(
        oracle.price_mode(now, Some(&pool)),
        OraclePriceMode::LiveVwap { vey_usd_micros: 150_000, sample_count: 2 }
    ));
}
