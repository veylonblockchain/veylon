//! Error types for `veylon-lattice-dag`.

use crate::types::Hash;
use core::fmt;

/// Errors returned by BlockDAG validation and GHOSTDAG consensus operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagError {
    /// Block ID already exists in the DAG.
    DuplicateBlock(Hash),
    /// Non-genesis block has zero parents.
    MissingParents(Hash),
    /// Block references more than `MAX_PARENTS` parents.
    TooManyParents {
        block_id: Hash,
        count: usize,
        max: usize,
    },
    /// Block references itself as a parent.
    SelfParent(Hash),
    /// Block lists the same parent hash more than once.
    DuplicateParent { block_id: Hash, parent_id: Hash },
    /// Block references a parent that is not present in the DAG.
    UnknownParent { block_id: Hash, parent_id: Hash },
    /// Non-genesis block has zero PoW work.
    ZeroWork(Hash),
    /// Block timestamp fails monotonicity or drift bounds relative to parents.
    InvalidTimestamp {
        block_id: Hash,
        timestamp_ms: u64,
        max_parent_ts_ms: u64,
    },
    /// Cumulative blue_work overflowed `u128`.
    WorkOverflow(Hash),
    /// Genesis block cannot have parents.
    GenesisHasParents(Hash),
}

impl fmt::Display for DagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateBlock(id) => write!(f, "duplicate block {}", hex_short(id)),
            Self::MissingParents(id) => {
                write!(f, "non-genesis block {} has no parents", hex_short(id))
            }
            Self::TooManyParents { block_id, count, max } => write!(
                f,
                "block {} has {count} parents (max {max})",
                hex_short(block_id)
            ),
            Self::SelfParent(id) => write!(f, "block {} references itself as parent", hex_short(id)),
            Self::DuplicateParent { block_id, parent_id } => write!(
                f,
                "block {} lists duplicate parent {}",
                hex_short(block_id),
                hex_short(parent_id)
            ),
            Self::UnknownParent { block_id, parent_id } => write!(
                f,
                "block {} references unknown parent {}",
                hex_short(block_id),
                hex_short(parent_id)
            ),
            Self::ZeroWork(id) => write!(f, "non-genesis block {} has zero work", hex_short(id)),
            Self::InvalidTimestamp {
                block_id,
                timestamp_ms,
                max_parent_ts_ms,
            } => write!(
                f,
                "block {} timestamp {timestamp_ms} out of bounds relative to max parent timestamp {max_parent_ts_ms}",
                hex_short(block_id)
            ),
            Self::WorkOverflow(id) => {
                write!(f, "cumulative blue_work overflow at block {}", hex_short(id))
            }
            Self::GenesisHasParents(id) => {
                write!(f, "genesis block {} must have zero parents", hex_short(id))
            }
        }
    }
}

impl std::error::Error for DagError {}

fn hex_short(h: &Hash) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3])
}
