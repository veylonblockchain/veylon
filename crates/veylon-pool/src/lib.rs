#![forbid(unsafe_code)]
//! Official 0%-fee fair-launch PPLNS mining pool and lightweight worker protocol for Veylon.

pub mod pplns;
pub mod protocol;
pub mod validator;

use std::collections::{BTreeMap, VecDeque};

use pplns::{BlockRewardDistribution, PayoutBatchItem, PplnsEngine, PplnsError, PplnsShare};
use protocol::{
    PoolJob, PoolSnapshot, RejectReason, ShareSubmission, ShareVerdict, WorkerRpcRequest,
    WorkerRpcResponse, WorkerStats, POOL_FEE_BPS,
};
use validator::{RateLimitConfig, ShareValidator};

/// Configuration for a `MiningPool` instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolConfig {
    pub pool_name: String,
    pub pplns_window_n: usize,
    pub payout_threshold_atoms: u128,
    pub hashrate_window_ms: u64,
    pub max_active_jobs: usize,
    pub rate_limit: RateLimitConfig,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            pool_name: "Veylon Fair-Launch PPLNS Pool".to_string(),
            pplns_window_n: 1_000,
            payout_threshold_atoms: 100_000_000,
            hashrate_window_ms: 60_000,
            max_active_jobs: 4,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

#[derive(Clone, Debug)]
struct WorkerRecord {
    payout_address: String,
    accepted_shares: u64,
    rejected_shares: u64,
    stale_shares: u64,
    blocks_found: u64,
    last_share_ms: u64,
    /// Recent accepted `(timestamp_ms, share_difficulty)` samples for hashrate estimation.
    recent_work: VecDeque<(u64, u64)>,
}

/// Complete in-memory 0%-fee PPLNS mining pool coordinator.
#[derive(Clone, Debug)]
pub struct MiningPool {
    config: PoolConfig,
    validator: ShareValidator,
    pplns: PplnsEngine,
    workers: BTreeMap<String, WorkerRecord>,
    total_accepted_shares: u64,
    total_rejected_shares: u64,
    blocks_found: u64,
}

impl MiningPool {
    /// Create a new 0%-fee PPLNS mining pool.
    pub fn new(config: PoolConfig) -> Result<Self, PplnsError> {
        let pplns = PplnsEngine::new(config.pplns_window_n, config.payout_threshold_atoms)?;
        let validator = ShareValidator::new(config.rate_limit, config.max_active_jobs);
        Ok(Self {
            config,
            validator,
            pplns,
            workers: BTreeMap::new(),
            total_accepted_shares: 0,
            total_rejected_shares: 0,
            blocks_found: 0,
        })
    }

    /// Publish a new mining job to workers.
    pub fn publish_job(&mut self, job: PoolJob) -> Result<(), RejectReason> {
        self.validator.register_job(job)
    }

    /// Submit a share from a worker at `now_ms`.
    pub fn submit_share(&mut self, submission: &ShareSubmission, now_ms: u64) -> ShareVerdict {
        let verdict = self.validator.validate(submission, now_ms);

        let record = self
            .workers
            .entry(submission.worker_id.clone())
            .or_insert_with(|| WorkerRecord {
                payout_address: submission.payout_address.clone(),
                accepted_shares: 0,
                rejected_shares: 0,
                stale_shares: 0,
                blocks_found: 0,
                last_share_ms: 0,
                recent_work: VecDeque::new(),
            });
        record.payout_address = submission.payout_address.clone();

        match &verdict {
            ShareVerdict::Accepted {
                share_difficulty,
                is_block_candidate,
                ..
            } => {
                self.total_accepted_shares += 1;
                record.accepted_shares += 1;
                record.last_share_ms = now_ms;
                record.recent_work.push_back((now_ms, *share_difficulty));
                if *is_block_candidate {
                    self.blocks_found += 1;
                    record.blocks_found += 1;
                }
                self.pplns.record_share(PplnsShare {
                    worker_id: submission.worker_id.clone(),
                    payout_address: submission.payout_address.clone(),
                    weight: u128::from(*share_difficulty),
                    timestamp_ms: now_ms,
                });
            }
            ShareVerdict::Rejected(reason) => {
                self.total_rejected_shares += 1;
                record.rejected_shares += 1;
                if matches!(reason, RejectReason::StaleJob) {
                    record.stale_shares += 1;
                }
            }
        }

        verdict
    }

    /// Distribute a confirmed block reward across the active PPLNS window.
    pub fn distribute_block_reward(
        &mut self,
        height: u64,
        block_reward_atoms: u128,
    ) -> Result<BlockRewardDistribution, PplnsError> {
        self.pplns
            .distribute_block_reward(height, block_reward_atoms)
    }

    /// Drain addresses ready for batch payout.
    pub fn drain_ready_payouts(&mut self) -> Vec<PayoutBatchItem> {
        self.pplns.drain_ready_payouts()
    }

    /// Handle a single JSON-RPC / Stratum-lite request.
    pub fn handle_rpc(&mut self, req: WorkerRpcRequest, now_ms: u64) -> WorkerRpcResponse {
        match req {
            WorkerRpcRequest::Subscribe {
                worker_id,
                payout_address,
            } => {
                let probe = ShareSubmission {
                    worker_id: worker_id.clone(),
                    payout_address: payout_address.clone(),
                    job_id: "sub".to_string(),
                    extranonce: "00".to_string(),
                    nonce: 0,
                    submitted_at_ms: now_ms,
                };
                if let Err(reason) = probe.validate_bounds() {
                    return WorkerRpcResponse::Error {
                        code: -32602,
                        message: format!("invalid subscribe params: {reason:?}"),
                    };
                }
                self.workers
                    .entry(worker_id)
                    .or_insert_with(|| WorkerRecord {
                        payout_address,
                        accepted_shares: 0,
                        rejected_shares: 0,
                        stale_shares: 0,
                        blocks_found: 0,
                        last_share_ms: 0,
                        recent_work: VecDeque::new(),
                    });
                WorkerRpcResponse::Subscribed {
                    fee_bps: POOL_FEE_BPS,
                    active_job: self.validator.latest_job().cloned(),
                }
            }
            WorkerRpcRequest::Submit(submission) => {
                WorkerRpcResponse::ShareResult(self.submit_share(&submission, now_ms))
            }
            WorkerRpcRequest::GetSnapshot => WorkerRpcResponse::Snapshot(self.snapshot(now_ms)),
        }
    }

    /// Build a point-in-time telemetry snapshot at `now_ms`.
    pub fn snapshot(&mut self, now_ms: u64) -> PoolSnapshot {
        let cutoff = now_ms.saturating_sub(self.config.hashrate_window_ms);
        let window_secs = (self.config.hashrate_window_ms as f64 / 1000.0).max(1.0);

        let mut workers_out = Vec::with_capacity(self.workers.len());
        let mut pool_hashrate = 0.0_f64;

        for (worker_id, rec) in &mut self.workers {
            while let Some(&(ts, _)) = rec.recent_work.front() {
                if ts < cutoff {
                    rec.recent_work.pop_front();
                } else {
                    break;
                }
            }
            let recent_diff_sum: u128 = rec.recent_work.iter().map(|&(_, d)| u128::from(d)).sum();
            let est_hps = recent_diff_sum as f64 / window_secs;
            pool_hashrate += est_hps;

            workers_out.push(WorkerStats {
                worker_id: worker_id.clone(),
                payout_address: rec.payout_address.clone(),
                accepted_shares: rec.accepted_shares,
                rejected_shares: rec.rejected_shares,
                stale_shares: rec.stale_shares,
                blocks_found: rec.blocks_found,
                estimated_hashrate_hps: est_hps,
                pending_balance_atoms: self.pplns.pending_balance(&rec.payout_address),
                total_paid_atoms: self.pplns.total_paid(&rec.payout_address),
                last_share_ms: rec.last_share_ms,
            });
        }

        let latest = self.validator.latest_job();
        PoolSnapshot {
            pool_name: self.config.pool_name.clone(),
            fee_bps: POOL_FEE_BPS,
            active_job_id: latest.map(|j| j.job_id.clone()),
            height: latest.map(|j| j.height).unwrap_or(0),
            pplns_window_n: self.pplns.window_n(),
            pplns_shares_in_window: self.pplns.shares_in_window(),
            total_accepted_shares: self.total_accepted_shares,
            total_rejected_shares: self.total_rejected_shares,
            blocks_found: self.blocks_found,
            estimated_pool_hashrate_hps: pool_hashrate,
            workers: workers_out,
            snapshot_at_ms: now_ms,
        }
    }
}
