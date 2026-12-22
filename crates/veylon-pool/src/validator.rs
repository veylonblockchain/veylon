//! Share PoW validator, replay protection, and per-worker sliding-window DoS rate limiter.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::protocol::{PoolJob, RejectReason, ShareSubmission, ShareVerdict};

/// Domain separation tag for Veylon pool share hashes.
const SHARE_HASH_DOMAIN: &[u8] = b"veylon-pool-share-v1";

/// Sliding-window DoS rate-limiter configuration per worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Length of the sliding window in milliseconds.
    pub window_ms: u64,
    /// Maximum share submissions allowed per worker within `window_ms`.
    pub max_submissions_per_window: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            window_ms: 10_000,
            max_submissions_per_window: 60,
        }
    }
}

/// Compute the deterministic BLAKE3 share hash (QV-RAM-compatible 256-bit digest)
/// for a candidate `(header_prefix, extranonce, nonce)`.
pub fn compute_share_hash(header_prefix: &[u8], extranonce: &str, nonce: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARE_HASH_DOMAIN);
    hasher.update(&(header_prefix.len() as u32).to_le_bytes());
    hasher.update(header_prefix);
    hasher.update(&(extranonce.len() as u32).to_le_bytes());
    hasher.update(extranonce.as_bytes());
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Check whether a 256-bit big-endian hash satisfies `hash <= target`.
pub fn hash_meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    hash <= target
}

/// Construct a 256-bit big-endian target requiring at least `leading_zero_bits` leading zero bits.
/// For example, `leading_zero_bits = 8` yields `[0x00, 0xff, 0xff, ...]`.
pub fn target_from_leading_zero_bits(leading_zero_bits: u32) -> [u8; 32] {
    if leading_zero_bits >= 256 {
        return [0u8; 32];
    }
    let mut target = [0xffu8; 32];
    let full_zero_bytes = (leading_zero_bits / 8) as usize;
    let rem_bits = leading_zero_bits % 8;
    for byte in target.iter_mut().take(full_zero_bytes) {
        *byte = 0x00;
    }
    if full_zero_bytes < 32 && rem_bits > 0 {
        target[full_zero_bytes] = 0xffu8 >> rem_bits;
    }
    target
}

/// Search sequentially for a valid share nonce for a given job and extranonce.
/// Useful for lightweight home-PC workers and deterministic unit/integration tests.
pub fn mine_valid_share(
    job: &PoolJob,
    extranonce: &str,
    start_nonce: u64,
    max_attempts: u64,
) -> Option<(u64, [u8; 32])> {
    let prefix = job.decode_header_prefix().ok()?;
    for offset in 0..max_attempts {
        let nonce = start_nonce.wrapping_add(offset);
        let hash = compute_share_hash(&prefix, extranonce, nonce);
        if hash_meets_target(&hash, &job.share_target) {
            return Some((nonce, hash));
        }
    }
    None
}

/// Search sequentially for a nonce that meets the harder `network_target` (block candidate).
pub fn mine_block_candidate(
    job: &PoolJob,
    extranonce: &str,
    start_nonce: u64,
    max_attempts: u64,
) -> Option<(u64, [u8; 32])> {
    let prefix = job.decode_header_prefix().ok()?;
    for offset in 0..max_attempts {
        let nonce = start_nonce.wrapping_add(offset);
        let hash = compute_share_hash(&prefix, extranonce, nonce);
        if hash_meets_target(&hash, &job.network_target) {
            return Some((nonce, hash));
        }
    }
    None
}

#[derive(Clone, Debug)]
struct ActiveJobEntry {
    job: PoolJob,
    header_prefix: Vec<u8>,
}

/// Stateful share validator with job tracking, replay deduplication, and DoS rate limiting.
#[derive(Clone, Debug)]
pub struct ShareValidator {
    rate_limit: RateLimitConfig,
    max_active_jobs: usize,
    active_job_order: VecDeque<String>,
    jobs: HashMap<String, ActiveJobEntry>,
    seen_shares: HashSet<(String, String, u64)>,
    worker_windows: HashMap<String, VecDeque<u64>>,
}

impl ShareValidator {
    /// Create a new share validator with the given rate-limit config and maximum retained jobs.
    pub fn new(rate_limit: RateLimitConfig, max_active_jobs: usize) -> Self {
        Self {
            rate_limit,
            max_active_jobs: max_active_jobs.max(1),
            active_job_order: VecDeque::new(),
            jobs: HashMap::new(),
            seen_shares: HashSet::new(),
            worker_windows: HashMap::new(),
        }
    }

    /// Register a new pool job. If `job.clean_jobs` is true, all older jobs are invalidated.
    pub fn register_job(&mut self, job: PoolJob) -> Result<(), RejectReason> {
        let header_prefix = job.decode_header_prefix()?;
        if job.clean_jobs {
            self.active_job_order.clear();
            self.jobs.clear();
            self.seen_shares.clear();
        }

        let job_id = job.job_id.clone();
        if self.jobs.contains_key(&job_id) {
            self.active_job_order.retain(|id| id != &job_id);
        }
        self.active_job_order.push_back(job_id.clone());
        self.jobs
            .insert(job_id, ActiveJobEntry { job, header_prefix });

        while self.active_job_order.len() > self.max_active_jobs {
            if let Some(evicted_id) = self.active_job_order.pop_front() {
                self.jobs.remove(&evicted_id);
                self.seen_shares.retain(|(jid, _, _)| jid != &evicted_id);
            }
        }
        Ok(())
    }

    /// Return the most recently registered job, if any.
    pub fn latest_job(&self) -> Option<&PoolJob> {
        self.active_job_order
            .back()
            .and_then(|id| self.jobs.get(id))
            .map(|entry| &entry.job)
    }

    /// Validate a worker's share submission at `now_ms`.
    pub fn validate(&mut self, submission: &ShareSubmission, now_ms: u64) -> ShareVerdict {
        if let Err(reason) = submission.validate_bounds() {
            return ShareVerdict::Rejected(reason);
        }

        if !self.check_rate_limit(&submission.worker_id, now_ms) {
            return ShareVerdict::Rejected(RejectReason::RateLimited);
        }

        let Some(entry) = self.jobs.get(&submission.job_id) else {
            return ShareVerdict::Rejected(RejectReason::StaleJob);
        };

        if now_ms >= entry.job.expires_at_ms {
            return ShareVerdict::Rejected(RejectReason::StaleJob);
        }

        let dedup_key = (
            submission.job_id.clone(),
            submission.extranonce.clone(),
            submission.nonce,
        );
        if self.seen_shares.contains(&dedup_key) {
            return ShareVerdict::Rejected(RejectReason::DuplicateShare);
        }

        let share_hash = compute_share_hash(
            &entry.header_prefix,
            &submission.extranonce,
            submission.nonce,
        );

        if !hash_meets_target(&share_hash, &entry.job.share_target) {
            return ShareVerdict::Rejected(RejectReason::LowDifficulty);
        }

        let is_block_candidate = hash_meets_target(&share_hash, &entry.job.network_target);
        self.seen_shares.insert(dedup_key);

        ShareVerdict::Accepted {
            share_hash,
            share_difficulty: entry.job.share_difficulty,
            is_block_candidate,
        }
    }

    fn check_rate_limit(&mut self, worker_id: &str, now_ms: u64) -> bool {
        let window = self
            .worker_windows
            .entry(worker_id.to_string())
            .or_default();
        let cutoff = now_ms.saturating_sub(self.rate_limit.window_ms);
        while let Some(&ts) = window.front() {
            if ts <= cutoff {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= self.rate_limit.max_submissions_per_window {
            return false;
        }
        window.push_back(now_ms);
        true
    }
}
