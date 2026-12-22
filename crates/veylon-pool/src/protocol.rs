//! Lightweight JSON-RPC / Stratum-lite worker protocol for the Veylon 0%-fee PPLNS pool.

use serde::{Deserialize, Serialize};

/// Hard fair-launch invariant: the official Veylon pool charges 0% fee (0 basis points).
pub const POOL_FEE_BPS: u16 = 0;

const _: () = assert!(POOL_FEE_BPS == 0);

/// Maximum byte length for a worker identifier.
pub const MAX_WORKER_ID_LEN: usize = 64;
/// Maximum byte length for a Veylon payout address.
pub const MAX_ADDRESS_LEN: usize = 128;
/// Maximum byte length for a pool job identifier.
pub const MAX_JOB_ID_LEN: usize = 64;
/// Maximum byte length for a worker extranonce hex/ASCII string.
pub const MAX_EXTRANONCE_LEN: usize = 32;
/// Maximum decoded byte length of a block header prefix.
pub const MAX_HEADER_PREFIX_BYTES: usize = 256;
/// Maximum accepted JSON-RPC frame size in bytes to prevent memory-exhaustion DoS.
pub const MAX_JSON_MESSAGE_BYTES: usize = 4096;

/// A mining job broadcast from the pool to connected lightweight workers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolJob {
    pub job_id: String,
    pub height: u64,
    /// Hex-encoded block header prefix (<= 256 bytes decoded).
    pub header_prefix_hex: String,
    /// 256-bit big-endian share difficulty target (hash <= share_target).
    pub share_target: [u8; 32],
    /// 256-bit big-endian network difficulty target (hash <= network_target => block candidate).
    pub network_target: [u8; 32],
    /// Nominal share difficulty weight credited to PPLNS upon acceptance.
    pub share_difficulty: u64,
    /// Job issue timestamp in milliseconds since UNIX epoch.
    pub issued_at_ms: u64,
    /// Job expiry timestamp in milliseconds since UNIX epoch.
    pub expires_at_ms: u64,
    /// Whether workers should immediately abandon work on prior jobs.
    pub clean_jobs: bool,
}

impl PoolJob {
    /// Validate field bounds and decode the header prefix bytes.
    pub fn decode_header_prefix(&self) -> Result<Vec<u8>, RejectReason> {
        if self.job_id.is_empty() || self.job_id.len() > MAX_JOB_ID_LEN {
            return Err(RejectReason::MalformedJob);
        }
        if self.share_difficulty == 0 || self.expires_at_ms <= self.issued_at_ms {
            return Err(RejectReason::MalformedJob);
        }
        let decoded =
            hex::decode(&self.header_prefix_hex).map_err(|_| RejectReason::MalformedJob)?;
        if decoded.is_empty() || decoded.len() > MAX_HEADER_PREFIX_BYTES {
            return Err(RejectReason::MalformedJob);
        }
        Ok(decoded)
    }
}

/// A share submitted by a home-PC worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareSubmission {
    pub worker_id: String,
    pub payout_address: String,
    pub job_id: String,
    pub extranonce: String,
    pub nonce: u64,
    pub submitted_at_ms: u64,
}

impl ShareSubmission {
    /// Validate strict protocol field-size and character bounds.
    pub fn validate_bounds(&self) -> Result<(), RejectReason> {
        if self.worker_id.is_empty()
            || self.worker_id.len() > MAX_WORKER_ID_LEN
            || !self
                .worker_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(RejectReason::InvalidField("worker_id".to_string()));
        }
        if self.payout_address.is_empty()
            || self.payout_address.len() > MAX_ADDRESS_LEN
            || !self.payout_address.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(RejectReason::InvalidField("payout_address".to_string()));
        }
        if self.job_id.is_empty() || self.job_id.len() > MAX_JOB_ID_LEN {
            return Err(RejectReason::InvalidField("job_id".to_string()));
        }
        if self.extranonce.is_empty()
            || self.extranonce.len() > MAX_EXTRANONCE_LEN
            || !self.extranonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(RejectReason::InvalidField("extranonce".to_string()));
        }
        Ok(())
    }
}

/// Reason a submitted share was rejected by the pool validator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    InvalidField(String),
    StaleJob,
    DuplicateShare,
    LowDifficulty,
    RateLimited,
    MalformedJob,
}

/// Result of validating a worker's share submission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareVerdict {
    Accepted {
        share_hash: [u8; 32],
        share_difficulty: u64,
        is_block_candidate: bool,
    },
    Rejected(RejectReason),
}

/// Per-worker telemetry and accounting summary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerStats {
    pub worker_id: String,
    pub payout_address: String,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub stale_shares: u64,
    pub blocks_found: u64,
    pub estimated_hashrate_hps: f64,
    pub pending_balance_atoms: u128,
    pub total_paid_atoms: u128,
    pub last_share_ms: u64,
}

/// Read-only pool snapshot suitable for status APIs and dashboards.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolSnapshot {
    pub pool_name: String,
    pub fee_bps: u16,
    pub active_job_id: Option<String>,
    pub height: u64,
    pub pplns_window_n: usize,
    pub pplns_shares_in_window: usize,
    pub total_accepted_shares: u64,
    pub total_rejected_shares: u64,
    pub blocks_found: u64,
    pub estimated_pool_hashrate_hps: f64,
    pub workers: Vec<WorkerStats>,
    pub snapshot_at_ms: u64,
}

/// Lightweight JSON-RPC 2.0 / Stratum-lite request envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params")]
pub enum WorkerRpcRequest {
    #[serde(rename = "mining.subscribe")]
    Subscribe {
        worker_id: String,
        payout_address: String,
    },
    #[serde(rename = "mining.submit")]
    Submit(ShareSubmission),
    #[serde(rename = "pool.snapshot")]
    GetSnapshot,
}

/// Lightweight JSON-RPC 2.0 / Stratum-lite response envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result_type", content = "data")]
pub enum WorkerRpcResponse {
    Subscribed {
        fee_bps: u16,
        active_job: Option<PoolJob>,
    },
    ShareResult(ShareVerdict),
    Snapshot(PoolSnapshot),
    Error {
        code: i32,
        message: String,
    },
}

/// Parse a bounded JSON-RPC message, rejecting oversized frames before deserialization.
pub fn parse_bounded_request(raw: &[u8]) -> Result<WorkerRpcRequest, String> {
    if raw.len() > MAX_JSON_MESSAGE_BYTES {
        return Err(format!(
            "message size {} exceeds limit {}",
            raw.len(),
            MAX_JSON_MESSAGE_BYTES
        ));
    }
    serde_json::from_slice(raw).map_err(|e| format!("invalid json-rpc request: {e}"))
}
