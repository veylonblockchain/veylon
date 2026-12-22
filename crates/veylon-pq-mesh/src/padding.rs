//! Layer 3 (Traffic-Analysis Defense): Fixed-bucket frame padding and selective jitter.

use crate::{random_bytes, MeshError};
use serde::{Deserialize, Serialize};

/// Exact fixed-size padding buckets: 512 B, 2 KiB, 8 KiB, 32 KiB, 64 KiB.
pub const FRAME_BUCKETS: [usize; 5] = [512, 2_048, 8_192, 32_768, 65_536];

/// 4-byte big-endian payload length header inside every padded frame.
const LEN_HEADER: usize = 4;

/// Pad `payload` with OS-random bytes to the smallest bucket in `FRAME_BUCKETS`.
pub fn pad_frame(payload: &[u8]) -> Result<Vec<u8>, MeshError> {
    let needed = LEN_HEADER
        .checked_add(payload.len())
        .ok_or(MeshError::FrameTooLarge(payload.len()))?;

    let Some(&bucket) = FRAME_BUCKETS.iter().find(|&&b| b >= needed) else {
        return Err(MeshError::FrameTooLarge(payload.len()));
    };

    let mut out = vec![0u8; bucket];
    let len_u32 =
        u32::try_from(payload.len()).map_err(|_| MeshError::FrameTooLarge(payload.len()))?;
    out[..LEN_HEADER].copy_from_slice(&len_u32.to_be_bytes());
    out[LEN_HEADER..needed].copy_from_slice(payload);

    if needed < bucket {
        getrandom::getrandom(&mut out[needed..]).map_err(|e| MeshError::Rng(e.to_string()))?;
    }
    Ok(out)
}

/// Validate a fixed-bucket padded frame and recover the exact original payload.
pub fn unpad_frame(padded: &[u8]) -> Result<Vec<u8>, MeshError> {
    if !FRAME_BUCKETS.contains(&padded.len()) {
        return Err(MeshError::InvalidPadding(format!(
            "frame length {} is not a valid fixed bucket",
            padded.len()
        )));
    }
    let payload_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = LEN_HEADER
        .checked_add(payload_len)
        .ok_or_else(|| MeshError::InvalidPadding("length overflow".to_string()))?;
    if end > padded.len() {
        return Err(MeshError::InvalidPadding(format!(
            "declared payload length {payload_len} exceeds bucket size {}",
            padded.len()
        )));
    }
    Ok(padded[LEN_HEADER..end].to_vec())
}

/// Distinguishes latency-sensitive consensus blocks from transaction gossip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Transaction,
    Block,
}

/// Selective transaction jitter configuration (blocks always incur 0 ms).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct JitterConfig {
    pub tx_min_ms: u64,
    pub tx_max_ms: u64,
}

impl Default for JitterConfig {
    fn default() -> Self {
        Self {
            tx_min_ms: 50,
            tx_max_ms: 250,
        }
    }
}

/// Bounded random jitter scheduler protecting transactions without slowing 10s blocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct JitterScheduler {
    config: JitterConfig,
}

impl JitterScheduler {
    pub fn new(config: JitterConfig) -> Self {
        Self { config }
    }

    /// Return the forwarding delay in milliseconds.
    ///
    /// Always returns `0` for `MessageKind::Block`, and a uniform random delay in
    /// `[tx_min_ms, tx_max_ms]` for `MessageKind::Transaction`.
    pub fn delay_ms(&self, kind: MessageKind) -> Result<u64, MeshError> {
        match kind {
            MessageKind::Block => Ok(0),
            MessageKind::Transaction => {
                let min_ms = self.config.tx_min_ms;
                let max_ms = self.config.tx_max_ms.max(min_ms);
                let span = max_ms - min_ms + 1;
                let r = u64::from_be_bytes(random_bytes::<8>()?);
                Ok(min_ms + (r % span))
            }
        }
    }
}
