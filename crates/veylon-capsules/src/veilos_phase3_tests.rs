//! Real-crypto unit and integration tests for VeilOS Phase 3:
//! 1. Core Economic & Protocol Treasury Engine (60% Swarm / 40% Treasury / 0% Burn, integer conservation)
//! 2. Core P2P Orderbook & Atomic HTLC Escrow (real ML-DSA-65 signatures, price-time matching,
//!    BLAKE3 preimage settlement, timeout refund, and real PriceTicker calculation)

use crate::{
    compute_htlc_hashlock, CapsuleError, EscrowState, FeeSchedule, FeeSplitPolicy, MlDsaKeypair,
    OrderSide, P2pOrderbook, ProtocolTreasuryLedger, QuoteAsset, SignedOrder, VEY_ATOMIC_UNITS,
};

#[test]
fn test_economics_60_40_zero_burn_conservation_and_por_distribution() {
    // Policy validation: must sum to 10_000 bps
    assert!(FeeSplitPolicy::new(6000, 3000, 0).is_err());
    assert!(FeeSplitPolicy::new(6000, 4001, 0).is_err());

    let policy = FeeSplitPolicy::default_60_40();
    assert_eq!(policy.swarm_bps, 6000);
    assert_eq!(policy.treasury_bps, 4000);
    assert_eq!(policy.burn_bps, 0);

    let schedule = FeeSchedule::default();
    let storage_fee = schedule.storage_fee(2_500_000, 10).expect("storage fee");
    // ceil(2_500_000 / 1_048_576) = 3 MiB * 10 epochs * 1_000_000 = 30_000_000
    assert_eq!(storage_fee, 30_000_000);

    let mut ledger = ProtocolTreasuryLedger::default_60_40();
    // Collect multiple fees including odd/prime amounts to test exact integer conservation
    for &fee in &[
        storage_fee,
        schedule.handle_registration_fee,
        schedule.l3_hosting_per_epoch,
        schedule.creator_ppv_micro_fee,
        7u64,
        13_337u64,
    ] {
        let alloc = ledger.collect_fee(fee);
        assert_eq!(alloc.burn_share, 0);
        assert_eq!(alloc.swarm_share + alloc.treasury_share + alloc.burn_share, fee);
    }

    assert_eq!(ledger.total_burned, 0);
    assert!(ledger.check_conservation());

    // Distribute 60% Swarm Reward Pool proportionally across 3 verified SamplingPoR peers (weights 1, 2, 4 => sum 7)
    let peer_a = *blake3::hash(b"peer-alpha").as_bytes();
    let peer_b = *blake3::hash(b"peer-beta").as_bytes();
    let peer_c = *blake3::hash(b"peer-gamma").as_bytes();

    let pool_before = ledger.swarm_reward_pool;
    let payouts = ledger
        .distribute_por_rewards(&[(peer_a, 1), (peer_b, 2), (peer_c, 4)])
        .expect("distribute");
    assert_eq!(payouts.len(), 3);
    assert_eq!(payouts[0].1, pool_before / 7);
    assert_eq!(payouts[1].1, (pool_before * 2) / 7);
    assert_eq!(payouts[2].1, (pool_before * 4) / 7);

    // Remainder stays cleanly in swarm_reward_pool -> exact conservation!
    let paid_sum: u128 = payouts.iter().map(|(_, v)| *v).sum();
    assert_eq!(paid_sum + ledger.swarm_reward_pool, pool_before);
    assert_eq!(ledger.total_swarm_distributed, paid_sum);
    assert!(ledger.check_conservation());
}

#[test]
fn test_p2p_orderbook_mldsa65_matching_htlc_settlement_refund_and_ticker() {
    let alice = MlDsaKeypair::generate().expect("alice ML-DSA-65");
    let bob = MlDsaKeypair::generate().expect("bob ML-DSA-65");
    let carol = MlDsaKeypair::generate().expect("carol ML-DSA-65");

    let now = 1_766_100_000u64;
    let mut book = P2pOrderbook::new();

    // 1. Forged signature MUST be rejected!
    let mut forged = SignedOrder::create_signed(
        &alice,
        OrderSide::SellVey,
        QuoteAsset::Usdc,
        10 * VEY_ATOMIC_UNITS,
        250_000, // $0.25 / VEY
        now + 3600,
        1,
    )
    .expect("create order");
    forged.price_micro_usd = 100_000; // tamper after signing
    assert!(forged.verify().is_err());
    assert!(book
        .submit_order(forged, now, |_, _| [0u8; 32], 600)
        .is_err());

    // 2. Expired order MUST be rejected!
    let expired = SignedOrder::create_signed(
        &alice,
        OrderSide::SellVey,
        QuoteAsset::Usdc,
        5 * VEY_ATOMIC_UNITS,
        250_000,
        now - 1,
        2,
    )
    .expect("expired order");
    assert!(book
        .submit_order(expired, now, |_, _| [0u8; 32], 600)
        .is_err());

    // 3. Place two resting SellVey orders: Alice @ $0.26 (10 VEY) and Carol @ $0.25 (6 VEY)
    let sell_alice = SignedOrder::create_signed(
        &alice,
        OrderSide::SellVey,
        QuoteAsset::Usdc,
        10 * VEY_ATOMIC_UNITS,
        260_000,
        now + 3600,
        10,
    )
    .expect("sell alice");
    let sell_carol = SignedOrder::create_signed(
        &carol,
        OrderSide::SellVey,
        QuoteAsset::Usdc,
        6 * VEY_ATOMIC_UNITS,
        250_000,
        now + 3600,
        11,
    )
    .expect("sell carol");

    assert!(book
        .submit_order(sell_alice, now, |_, _| [0u8; 32], 600)
        .expect("rest alice")
        .is_empty());
    assert!(book
        .submit_order(sell_carol, now + 1, |_, _| [0u8; 32], 600)
        .expect("rest carol")
        .is_empty());

    // Ticker before trades: best_ask = $0.25, no trades yet
    let t0 = book.ticker(QuoteAsset::Usdc, now + 1);
    assert_eq!(t0.best_ask_micro_usd, Some(250_000));
    assert_eq!(t0.best_bid_micro_usd, None);
    assert_eq!(t0.last_trade_price_micro_usd, None);
    assert_eq!(t0.trade_count, 0);

    // 4. Bob submits BuyVey for 10 VEY @ $0.26 -> MUST match Carol's cheaper 6 VEY @ $0.25 FIRST,
    //    then 4 VEY of Alice's @ $0.26 (leaving 6 VEY resting from Alice)!
    let secret_1 = b"htlc-secret-preimage-trade-001";
    let secret_2 = b"htlc-secret-preimage-trade-002";
    let mut fill_idx = 0usize;

    let buy_bob = SignedOrder::create_signed(
        &bob,
        OrderSide::BuyVey,
        QuoteAsset::Usdc,
        10 * VEY_ATOMIC_UNITS,
        260_000,
        now + 3600,
        20,
    )
    .expect("buy bob");

    let trades = book
        .submit_order(
            buy_bob,
            now + 2,
            |_, _| {
                fill_idx += 1;
                if fill_idx == 1 {
                    compute_htlc_hashlock(secret_1)
                } else {
                    compute_htlc_hashlock(secret_2)
                }
            },
            600,
        )
        .expect("match bob");

    assert_eq!(trades.len(), 2);
    // First fill: Carol @ $0.25 for 6 VEY = $1.50 (1_500_000 micro-USD)
    assert_eq!(trades[0].vey_amount, 6 * VEY_ATOMIC_UNITS);
    assert_eq!(trades[0].execution_price_micro_usd, 250_000);
    assert_eq!(trades[0].quote_amount_micro_usd, 1_500_000);
    assert_eq!(trades[0].state, EscrowState::Locked);

    // Second fill: Alice @ $0.26 for 4 VEY = $1.04 (1_040_000 micro-USD)
    assert_eq!(trades[1].vey_amount, 4 * VEY_ATOMIC_UNITS);
    assert_eq!(trades[1].execution_price_micro_usd, 260_000);
    assert_eq!(trades[1].quote_amount_micro_usd, 1_040_000);
    assert_eq!(trades[1].state, EscrowState::Locked);

    // Wrong preimage MUST fail!
    assert!(matches!(
        book.settle_trade(&trades[0].trade_id, b"wrong-secret", now + 10),
        Err(CapsuleError::InvalidProof(_))
    ));
    // Early refund before timeout MUST fail!
    assert!(book.refund_trade(&trades[0].trade_id, now + 10).is_err());

    // Settle trade 0 with real BLAKE3 preimage!
    book.settle_trade(&trades[0].trade_id, secret_1, now + 10)
        .expect("settle trade 0");
    assert_eq!(
        book.get_trade(&trades[0].trade_id).unwrap().state,
        EscrowState::Settled
    );

    // Refund trade 1 strictly after timeout!
    book.refund_trade(&trades[1].trade_id, now + 700)
        .expect("refund trade 1 after timeout");
    assert_eq!(
        book.get_trade(&trades[1].trade_id).unwrap().state,
        EscrowState::Refunded
    );

    // Ticker excludes refunded trade 1 and reports settled trade 0 accurately + Alice's remaining $0.26 ask!
    let t1 = book.ticker(QuoteAsset::Usdc, now + 700);
    assert_eq!(t1.last_trade_price_micro_usd, Some(250_000));
    assert_eq!(t1.best_ask_micro_usd, Some(260_000));
    assert_eq!(t1.volume_24h_vey, u128::from(6 * VEY_ATOMIC_UNITS));
    assert_eq!(t1.trade_count, 1);
    assert_eq!(book.open_order_count(), 1);
}
