//! Real end-to-end tests for `veylon-pool`: share validation, DoS protection,
//! exact integer PPLNS payout math, and telemetry/protocol round-trips.

use veylon_pool::pplns::{PplnsEngine, PplnsShare};
use veylon_pool::protocol::{
    parse_bounded_request, PoolJob, PoolSnapshot, RejectReason, ShareSubmission, ShareVerdict,
    WorkerRpcRequest, WorkerRpcResponse, MAX_JSON_MESSAGE_BYTES, POOL_FEE_BPS,
};
use veylon_pool::validator::{
    mine_block_candidate, mine_valid_share, target_from_leading_zero_bits, RateLimitConfig,
};
use veylon_pool::{MiningPool, PoolConfig};

fn sample_job(
    job_id: &str,
    height: u64,
    share_zero_bits: u32,
    network_zero_bits: u32,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> PoolJob {
    PoolJob {
        job_id: job_id.to_string(),
        height,
        header_prefix_hex: hex::encode(format!("veylon-header-h{height}-{job_id}").as_bytes()),
        share_target: target_from_leading_zero_bits(share_zero_bits),
        network_target: target_from_leading_zero_bits(network_zero_bits),
        share_difficulty: 1u64 << share_zero_bits,
        issued_at_ms,
        expires_at_ms,
        clean_jobs: true,
    }
}

#[test]
fn test_valid_share_acceptance_and_block_candidate_trigger() {
    assert_eq!(POOL_FEE_BPS, 0);

    let mut pool = MiningPool::new(PoolConfig::default()).expect("pool init");
    let job = sample_job("job-100", 36_400, 4, 10, 1_000, 61_000);
    pool.publish_job(job.clone()).expect("publish job");

    // 1. Mine a normal share meeting share_target (4 leading zero bits).
    let (share_nonce, share_hash) =
        mine_valid_share(&job, "aa01", 0, 100_000).expect("must find share nonce");
    let sub = ShareSubmission {
        worker_id: "home-pc-1".to_string(),
        payout_address: "vey1qalice000000000000000000000000000001".to_string(),
        job_id: job.job_id.clone(),
        extranonce: "aa01".to_string(),
        nonce: share_nonce,
        submitted_at_ms: 2_000,
    };
    let verdict = pool.submit_share(&sub, 2_000);
    match verdict {
        ShareVerdict::Accepted {
            share_hash: h,
            share_difficulty,
            ..
        } => {
            assert_eq!(h, share_hash);
            assert_eq!(share_difficulty, 16);
        }
        other => panic!("expected accepted share, got {other:?}"),
    }

    // 2. Mine a harder share meeting network_target (10 leading zero bits) => block candidate!
    let (block_nonce, block_hash) =
        mine_block_candidate(&job, "bb02", 0, 500_000).expect("must find block candidate nonce");
    let block_sub = ShareSubmission {
        worker_id: "home-pc-2".to_string(),
        payout_address: "vey1qbob00000000000000000000000000000002".to_string(),
        job_id: job.job_id.clone(),
        extranonce: "bb02".to_string(),
        nonce: block_nonce,
        submitted_at_ms: 3_000,
    };
    let block_verdict = pool.submit_share(&block_sub, 3_000);
    assert_eq!(
        block_verdict,
        ShareVerdict::Accepted {
            share_hash: block_hash,
            share_difficulty: 16,
            is_block_candidate: true,
        }
    );

    let snap = pool.snapshot(3_500);
    assert_eq!(snap.fee_bps, 0);
    assert_eq!(snap.total_accepted_shares, 2);
    assert_eq!(snap.blocks_found, 1);
}

#[test]
fn test_rejections_replay_stale_low_diff_and_rate_limit_dos() {
    let config = PoolConfig {
        rate_limit: RateLimitConfig {
            window_ms: 5_000,
            max_submissions_per_window: 3,
        },
        ..PoolConfig::default()
    };
    let mut pool = MiningPool::new(config).expect("pool init");
    let job = sample_job("job-200", 36_401, 8, 16, 10_000, 20_000);
    pool.publish_job(job.clone()).expect("publish job");

    // Mine a valid share and submit it once => Accepted.
    let (valid_nonce, _) =
        mine_valid_share(&job, "01", 0, 100_000).expect("must find valid 8-bit share");
    let valid_sub = ShareSubmission {
        worker_id: "rig-alpha".to_string(),
        payout_address: "vey1qalpha000000000000000000000000000001".to_string(),
        job_id: "job-200".to_string(),
        extranonce: "01".to_string(),
        nonce: valid_nonce,
        submitted_at_ms: 11_000,
    };
    assert!(matches!(
        pool.submit_share(&valid_sub, 11_000),
        ShareVerdict::Accepted { .. }
    ));

    // 1. Duplicate share replay => Rejected(DuplicateShare).
    assert_eq!(
        pool.submit_share(&valid_sub, 11_100),
        ShareVerdict::Rejected(RejectReason::DuplicateShare)
    );

    // 2. Low difficulty share => Rejected(LowDifficulty).
    // Find a nonce whose hash does NOT meet the 8-bit target.
    let prefix = job.decode_header_prefix().expect("prefix");
    let bad_nonce = (0u64..1000)
        .find(|&n| {
            let h = veylon_pool::validator::compute_share_hash(&prefix, "02", n);
            !veylon_pool::validator::hash_meets_target(&h, &job.share_target)
        })
        .expect("must find non-matching nonce");
    let low_diff_sub = ShareSubmission {
        worker_id: "rig-alpha".to_string(),
        payout_address: "vey1qalpha000000000000000000000000000001".to_string(),
        job_id: "job-200".to_string(),
        extranonce: "02".to_string(),
        nonce: bad_nonce,
        submitted_at_ms: 11_200,
    };
    assert_eq!(
        pool.submit_share(&low_diff_sub, 11_200),
        ShareVerdict::Rejected(RejectReason::LowDifficulty)
    );

    // 3. 4th submission within 5_000 ms sliding window => Rejected(RateLimited).
    assert_eq!(
        pool.submit_share(&low_diff_sub, 11_300),
        ShareVerdict::Rejected(RejectReason::RateLimited)
    );

    // 4. Stale job (expired timestamp >= expires_at_ms) on a fresh worker => Rejected(StaleJob).
    let expired_sub = ShareSubmission {
        worker_id: "rig-beta".to_string(),
        payout_address: "vey1qbeta0000000000000000000000000000002".to_string(),
        job_id: "job-200".to_string(),
        extranonce: "01".to_string(),
        nonce: valid_nonce,
        submitted_at_ms: 20_000,
    };
    assert_eq!(
        pool.submit_share(&expired_sub, 20_000),
        ShareVerdict::Rejected(RejectReason::StaleJob)
    );

    // 5. Unknown job id => Rejected(StaleJob).
    let unknown_job_sub = ShareSubmission {
        worker_id: "rig-gamma".to_string(),
        payout_address: "vey1qgamma000000000000000000000000000003".to_string(),
        job_id: "job-999-missing".to_string(),
        extranonce: "01".to_string(),
        nonce: 42,
        submitted_at_ms: 12_000,
    };
    assert_eq!(
        pool.submit_share(&unknown_job_sub, 12_000),
        ShareVerdict::Rejected(RejectReason::StaleJob)
    );

    // 6. Oversized JSON-RPC frame => rejected cleanly.
    let huge = vec![b' '; MAX_JSON_MESSAGE_BYTES + 1];
    assert!(parse_bounded_request(&huge).is_err());
}

#[test]
fn test_pplns_exact_payout_math_eviction_and_zero_rounding_loss() {
    // Window of N = 6 shares, payout threshold = 400_000_000 atoms.
    let mut pplns = PplnsEngine::new(6, 400_000_000).expect("pplns init");

    // Push 2 early shares from worker-old that MUST be evicted once 6 newer shares arrive.
    for i in 0..2 {
        pplns.record_share(PplnsShare {
            worker_id: "old-rig".to_string(),
            payout_address: "vey1qold00000000000000000000000000000000".to_string(),
            weight: 100,
            timestamp_ms: 100 + i,
        });
    }

    // Push 6 shares across 3 active workers (weights: alice=300, bob=200, carol=100; total=600).
    let shares = [
        ("alice-1", "vey1qalice", 150u128, 200u64),
        ("alice-2", "vey1qalice", 150u128, 201u64),
        ("bob-1", "vey1qbob", 100u128, 202u64),
        ("bob-2", "vey1qbob", 100u128, 203u64),
        ("carol-1", "vey1qcarol", 50u128, 204u64),
        ("carol-2", "vey1qcarol", 50u128, 205u64),
    ];
    for (wid, addr, weight, ts) in shares {
        pplns.record_share(PplnsShare {
            worker_id: wid.to_string(),
            payout_address: addr.to_string(),
            weight,
            timestamp_ms: ts,
        });
    }
    assert_eq!(pplns.shares_in_window(), 6);

    // Prime block reward that is NOT evenly divisible by 600: 1_000_000_007 atoms.
    let reward: u128 = 1_000_000_007;
    let dist = pplns
        .distribute_block_reward(36_402, reward)
        .expect("distribute reward");

    assert_eq!(dist.fee_atoms, 0);
    assert_eq!(dist.total_window_weight, 600);
    // Evicted worker receives nothing.
    assert!(!dist
        .payouts
        .contains_key("vey1qold00000000000000000000000000000000"));
    // Exact sum invariant: ZERO lost atoms.
    let sum: u128 = dist.payouts.values().copied().sum();
    assert_eq!(sum, reward);

    // Check exact expected integer shares (50%, 33.333...%, 16.666...% with deterministic remainder):
    // alice: 1_000_000_007 * 300 / 600 = 500_000_003 rem 300
    // bob:   1_000_000_007 * 200 / 600 = 333_333_335 rem 400 (+1 => 333_333_336)
    // carol: 1_000_000_007 * 100 / 600 = 166_666_667 rem 500 (+1 => 166_666_668)
    assert_eq!(dist.payouts["vey1qalice"], 500_000_003);
    assert_eq!(dist.payouts["vey1qbob"], 333_333_336);
    assert_eq!(dist.payouts["vey1qcarol"], 166_666_668);

    // Only alice (>= 400_000_000 threshold) drains in this batch; bob & carol stay pending.
    let batch = pplns.drain_ready_payouts();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].payout_address, "vey1qalice");
    assert_eq!(batch[0].amount_atoms, 500_000_003);
    assert_eq!(pplns.pending_balance("vey1qalice"), 0);
    assert_eq!(pplns.total_paid("vey1qalice"), 500_000_003);
    assert_eq!(pplns.pending_balance("vey1qbob"), 333_333_336);
    assert_eq!(pplns.pending_balance("vey1qcarol"), 166_666_668);

    // Also verify large u128 reward does not overflow intermediate multiplication.
    let huge_reward: u128 = 100_000_000_000_000_000_000_000_003;
    let huge_dist = pplns
        .distribute_block_reward(36_403, huge_reward)
        .expect("huge reward");
    assert_eq!(
        huge_dist.payouts.values().copied().sum::<u128>(),
        huge_reward
    );
}

#[test]
fn test_worker_hashrate_telemetry_and_snapshot_serialization_roundtrip() {
    let config = PoolConfig {
        hashrate_window_ms: 10_000,
        ..PoolConfig::default()
    };
    let mut pool = MiningPool::new(config).expect("pool init");
    let job = sample_job("job-300", 36_405, 4, 14, 1_000, 50_000);
    pool.publish_job(job.clone()).expect("publish job");

    // Subscribe via JSON-RPC framing.
    let sub_req_json = serde_json::to_vec(&WorkerRpcRequest::Subscribe {
        worker_id: "laptop-1".to_string(),
        payout_address: "vey1qlaptop0000000000000000000000000001".to_string(),
    })
    .expect("serialize subscribe");
    let parsed_req = parse_bounded_request(&sub_req_json).expect("parse subscribe");
    let sub_resp = pool.handle_rpc(parsed_req, 1_500);
    assert!(matches!(
        sub_resp,
        WorkerRpcResponse::Subscribed { fee_bps: 0, .. }
    ));

    // Submit 5 distinct valid shares over 10 seconds (difficulty 16 each => 80 / 10s = 8.0 H/s).
    let mut next_nonce = 0u64;
    for i in 0..5u64 {
        let (nonce, _) = mine_valid_share(&job, "cafe", next_nonce, 100_000).expect("mine share");
        next_nonce = nonce + 1;
        let sub = ShareSubmission {
            worker_id: "laptop-1".to_string(),
            payout_address: "vey1qlaptop0000000000000000000000000001".to_string(),
            job_id: job.job_id.clone(),
            extranonce: "cafe".to_string(),
            nonce,
            submitted_at_ms: 2_000 + i * 1_000,
        };
        let verdict = pool.submit_share(&sub, 2_000 + i * 1_000);
        assert!(matches!(verdict, ShareVerdict::Accepted { .. }));
    }

    let snap = pool.snapshot(10_000);
    assert_eq!(snap.fee_bps, 0);
    assert_eq!(snap.active_job_id.as_deref(), Some("job-300"));
    assert_eq!(snap.height, 36_405);
    assert_eq!(snap.total_accepted_shares, 5);
    assert!((snap.estimated_pool_hashrate_hps - 8.0).abs() < 1e-9);
    assert_eq!(snap.workers.len(), 1);
    assert!((snap.workers[0].estimated_hashrate_hps - 8.0).abs() < 1e-9);

    // JSON round-trip check.
    let encoded = serde_json::to_string(&snap).expect("serialize snapshot");
    let decoded: PoolSnapshot = serde_json::from_str(&encoded).expect("deserialize snapshot");
    assert_eq!(decoded, snap);
}
