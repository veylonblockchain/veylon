//! Trustless Light-Client Bridge Verifier (zero federated multisig committees).
//!
//! Verifies cross-chain lock/mint and burn/release messages purely via:
//! 1. Verified PoW header chain progression with configurable finality confirmations.
//! 2. Domain-separated BLAKE3 binary Merkle inclusion proofs against `header.messages_root`.
//! 3. Replay-protected nullifier registry (`BridgeMessageNullifier`).

use crate::block_stm::{Address, Hash32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Cross-chain bridge action type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeAction {
    LockAndMint,
    BurnAndRelease,
}

/// Canonical cross-chain bridge message committed into a source-chain block's `messages_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMessage {
    pub source_chain_id: u64,
    pub dest_chain_id: u64,
    pub nonce: u64,
    pub sender: [u8; 32],
    pub recipient: Address,
    pub amount: u128,
    pub action: BridgeAction,
}

impl BridgeMessage {
    /// Canonical leaf hash for Merkle tree commitment.
    pub fn leaf_hash(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.bridge.msg.leaf.v1");
        h.update(&self.source_chain_id.to_le_bytes());
        h.update(&self.dest_chain_id.to_le_bytes());
        h.update(&self.nonce.to_le_bytes());
        h.update(&self.sender);
        h.update(&self.recipient);
        h.update(&self.amount.to_le_bytes());
        h.update(&[self.action as u8]);
        *h.finalize().as_bytes()
    }

    /// Unique replay-protection nullifier for this bridge message.
    pub fn nullifier(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.bridge.msg.nullifier.v1");
        h.update(&self.leaf_hash());
        *h.finalize().as_bytes()
    }
}

/// Light-client header of a remote PoW chain (or Veylon peer chain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHeader {
    pub height: u64,
    pub parent_hash: Hash32,
    pub messages_root: Hash32,
    pub state_root: Hash32,
    pub timestamp: u64,
    pub pow_nonce: u64,
    pub difficulty_bits: u8,
}

impl BridgeHeader {
    /// Canonical BLAKE3 header hash.
    pub fn header_hash(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.bridge.header.v1");
        h.update(&self.height.to_le_bytes());
        h.update(&self.parent_hash);
        h.update(&self.messages_root);
        h.update(&self.state_root);
        h.update(&self.timestamp.to_le_bytes());
        h.update(&self.pow_nonce.to_le_bytes());
        h.update(&[self.difficulty_bits]);
        *h.finalize().as_bytes()
    }

    /// Verify that the header hash meets `difficulty_bits` leading zero bits.
    pub fn verify_pow(&self) -> bool {
        leading_zero_bits(&self.header_hash()) >= u32::from(self.difficulty_bits)
    }

    /// Deterministic PoW miner helper for tests and local devnets.
    pub fn mine(mut self) -> Self {
        while !self.verify_pow() {
            self.pow_nonce = self.pow_nonce.wrapping_add(1);
        }
        self
    }
}

/// Count leading zero bits in a 32-byte hash.
pub fn leading_zero_bits(hash: &Hash32) -> u32 {
    let mut count = 0u32;
    for &byte in hash {
        if byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

fn merkle_leaf(leaf: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(leaf);
    *h.finalize().as_bytes()
}

fn merkle_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Binary BLAKE3 Merkle inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub siblings: Vec<Hash32>,
}

/// Build a canonical binary BLAKE3 Merkle root from leaf hashes.
pub fn compute_merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return *blake3::hash(b"veylon.bridge.merkle.empty.v1").as_bytes();
    }
    let mut level: Vec<Hash32> = leaves.iter().map(merkle_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(merkle_node(&left, &right));
        }
        level = next;
    }
    level[0]
}

/// Generate a binary BLAKE3 Merkle inclusion proof for `leaf_index`.
pub fn generate_merkle_proof(leaves: &[Hash32], leaf_index: usize) -> Option<MerkleProof> {
    if leaf_index >= leaves.len() {
        return None;
    }
    let mut level: Vec<Hash32> = leaves.iter().map(merkle_leaf).collect();
    let mut idx = leaf_index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sibling_idx = if idx.is_multiple_of(2) {
            (idx + 1).min(level.len() - 1)
        } else {
            idx - 1
        };
        siblings.push(level[sibling_idx]);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(merkle_node(&left, &right));
        }
        level = next;
        idx /= 2;
    }
    Some(MerkleProof {
        leaf_index,
        siblings,
    })
}

/// Verify a binary BLAKE3 Merkle inclusion proof against `expected_root`.
pub fn verify_merkle_proof(leaf: &Hash32, proof: &MerkleProof, expected_root: &Hash32) -> bool {
    let mut current = merkle_leaf(leaf);
    let mut idx = proof.leaf_index;
    for sibling in &proof.siblings {
        current = if idx.is_multiple_of(2) {
            merkle_node(&current, sibling)
        } else {
            merkle_node(sibling, &current)
        };
        idx /= 2;
    }
    &current == expected_root
}

/// Errors returned by `BridgeLightClient`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeError {
    DuplicateHeader,
    UnknownParent,
    InvalidHeight { expected: u64, got: u64 },
    InvalidTimestamp,
    InsufficientPow,
    HeaderNotFound,
    HeaderNotCanonical,
    HeaderNotFinalized { confirmations: u64, required: u64 },
    WrongDestinationChain { expected: u64, got: u64 },
    InvalidMerkleProof,
    NullifierAlreadyClaimed,
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for BridgeError {}

/// Verified receipt emitted when a cross-chain bridge message is trustlessly claimed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeClaimReceipt {
    pub nullifier: Hash32,
    pub header_hash: Hash32,
    pub header_height: u64,
    pub recipient: Address,
    pub amount: u128,
    pub action: BridgeAction,
}

#[derive(Clone, Debug)]
struct StoredHeader {
    header: BridgeHeader,
    cumulative_work: u128,
}

/// Trustless light-client bridge verifier replacing federated multisig committees.
#[derive(Clone, Debug)]
pub struct BridgeLightClient {
    local_chain_id: u64,
    min_difficulty_bits: u8,
    finality_confirmations: u64,
    headers: BTreeMap<Hash32, StoredHeader>,
    canonical_by_height: BTreeMap<u64, Hash32>,
    best_tip: Hash32,
    best_work: u128,
    claimed_nullifiers: BTreeSet<Hash32>,
}

impl BridgeLightClient {
    /// Initialize the light client from a trusted genesis header.
    pub fn new(
        local_chain_id: u64,
        genesis: BridgeHeader,
        min_difficulty_bits: u8,
        finality_confirmations: u64,
    ) -> Self {
        let genesis_hash = genesis.header_hash();
        let genesis_height = genesis.height;
        let work = 1u128 << u32::from(genesis.difficulty_bits.min(60));
        let mut headers = BTreeMap::new();
        headers.insert(
            genesis_hash,
            StoredHeader {
                header: genesis,
                cumulative_work: work,
            },
        );
        let mut canonical_by_height = BTreeMap::new();
        canonical_by_height.insert(genesis_height, genesis_hash);

        Self {
            local_chain_id,
            min_difficulty_bits,
            finality_confirmations,
            headers,
            canonical_by_height,
            best_tip: genesis_hash,
            best_work: work,
            claimed_nullifiers: BTreeSet::new(),
        }
    }

    /// Submit and verify a new remote-chain header.
    pub fn submit_header(&mut self, header: BridgeHeader) -> Result<Hash32, BridgeError> {
        let hash = header.header_hash();
        if self.headers.contains_key(&hash) {
            return Err(BridgeError::DuplicateHeader);
        }
        if header.difficulty_bits < self.min_difficulty_bits || !header.verify_pow() {
            return Err(BridgeError::InsufficientPow);
        }

        let parent = self
            .headers
            .get(&header.parent_hash)
            .ok_or(BridgeError::UnknownParent)?;
        let expected_height = parent.header.height + 1;
        if header.height != expected_height {
            return Err(BridgeError::InvalidHeight {
                expected: expected_height,
                got: header.height,
            });
        }
        if header.timestamp < parent.header.timestamp {
            return Err(BridgeError::InvalidTimestamp);
        }

        let block_work = 1u128 << u32::from(header.difficulty_bits.min(60));
        let cumulative_work = parent.cumulative_work.saturating_add(block_work);
        self.headers.insert(
            hash,
            StoredHeader {
                header,
                cumulative_work,
            },
        );

        if cumulative_work > self.best_work {
            self.best_work = cumulative_work;
            self.best_tip = hash;
            self.rebuild_canonical_index();
        }

        Ok(hash)
    }

    /// Current best canonical tip height.
    pub fn best_height(&self) -> u64 {
        self.headers[&self.best_tip].header.height
    }

    /// Trustlessly verify a cross-chain `BridgeMessage` against a finalized canonical header
    /// and record its replay-protection nullifier.
    pub fn verify_and_claim_message(
        &mut self,
        header_hash: &Hash32,
        message: &BridgeMessage,
        proof: &MerkleProof,
    ) -> Result<BridgeClaimReceipt, BridgeError> {
        if message.dest_chain_id != self.local_chain_id {
            return Err(BridgeError::WrongDestinationChain {
                expected: self.local_chain_id,
                got: message.dest_chain_id,
            });
        }

        let stored = self
            .headers
            .get(header_hash)
            .ok_or(BridgeError::HeaderNotFound)?;
        let header_height = stored.header.height;
        if self.canonical_by_height.get(&header_height) != Some(header_hash) {
            return Err(BridgeError::HeaderNotCanonical);
        }

        let tip_height = self.best_height();
        let confirmations = tip_height.saturating_sub(header_height);
        if confirmations < self.finality_confirmations {
            return Err(BridgeError::HeaderNotFinalized {
                confirmations,
                required: self.finality_confirmations,
            });
        }

        let leaf = message.leaf_hash();
        if !verify_merkle_proof(&leaf, proof, &stored.header.messages_root) {
            return Err(BridgeError::InvalidMerkleProof);
        }

        let nullifier = message.nullifier();
        if !self.claimed_nullifiers.insert(nullifier) {
            return Err(BridgeError::NullifierAlreadyClaimed);
        }

        Ok(BridgeClaimReceipt {
            nullifier,
            header_hash: *header_hash,
            header_height,
            recipient: message.recipient,
            amount: message.amount,
            action: message.action,
        })
    }

    /// Check whether a message nullifier has already been claimed.
    pub fn is_nullifier_claimed(&self, nullifier: &Hash32) -> bool {
        self.claimed_nullifiers.contains(nullifier)
    }

    fn rebuild_canonical_index(&mut self) {
        self.canonical_by_height.clear();
        let mut cursor = self.best_tip;
        while let Some(stored) = self.headers.get(&cursor) {
            self.canonical_by_height
                .insert(stored.header.height, cursor);
            if stored.header.height == 0 {
                break;
            }
            cursor = stored.header.parent_hash;
        }
    }
}
