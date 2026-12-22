//! Stateful shielded pool ledger integrating `veylon-state-trie` and nullifier replay protection.

use crate::domain::NetworkDomain;
use crate::envelope::ShieldedEnvelopeV3;
use crate::error::ShieldedError;
use std::collections::HashSet;
use veylon_state_trie::{
    account_key, empty_hash, BinaryStateTrie, StateBatchOp, StateHeaderCommitment, StateProof,
};

/// Key prefix for spent nullifier entries inside the BLAKE3 binary state trie.
const NULLIFIER_KEY_PREFIX: &[u8] = b"nf:";
/// Key prefix for output note commitment entries inside the BLAKE3 binary state trie.
const OUTPUT_CM_KEY_PREFIX: &[u8] = b"cm:";

/// Derive the canonical 32-byte state-trie key for a spent nullifier.
pub fn nullifier_state_key(nf: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(NULLIFIER_KEY_PREFIX.len() + 32);
    buf.extend_from_slice(NULLIFIER_KEY_PREFIX);
    buf.extend_from_slice(nf);
    account_key(&buf)
}

/// Derive the canonical 32-byte state-trie key for a shielded output commitment.
pub fn output_cm_state_key(cm: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(OUTPUT_CM_KEY_PREFIX.len() + 32);
    buf.extend_from_slice(OUTPUT_CM_KEY_PREFIX);
    buf.extend_from_slice(cm);
    account_key(&buf)
}

/// Domain-scoped shielded pool ledger backed by a `BinaryStateTrie`.
///
/// Enforces:
/// - Network domain separation (rejects cross-domain replay)
/// - Anchor validity
/// - Spent nullifier uniqueness (rejects double-spend / replay)
/// - Blinded conservation + optional/mandatory `veylon-stark-v3-zk` proof verification
/// - Atomic state-trie updates producing verifiable `StateHeaderCommitment` records
pub struct ShieldedPoolLedger {
    domain: NetworkDomain,
    trie: BinaryStateTrie,
    spent_nullifiers: HashSet<[u8; 32]>,
    valid_anchors: HashSet<[u8; 32]>,
    height: u64,
    latest_header: StateHeaderCommitment,
}

impl ShieldedPoolLedger {
    /// Initialize a new empty shielded pool ledger for `domain`.
    pub fn new(domain: NetworkDomain) -> Self {
        let trie = BinaryStateTrie::new();
        let root = trie.state_root();
        let genesis = StateHeaderCommitment::new(0, empty_hash(), root, 0);
        Self {
            domain,
            trie,
            spent_nullifiers: HashSet::new(),
            valid_anchors: HashSet::new(),
            height: 0,
            latest_header: genesis,
        }
    }

    /// Network domain of this ledger.
    pub fn domain(&self) -> &NetworkDomain {
        &self.domain
    }

    /// Register a valid note-commitment tree anchor.
    pub fn register_anchor(&mut self, anchor: [u8; 32]) {
        self.valid_anchors.insert(anchor);
    }

    /// Current deterministic BLAKE3 `state_root`.
    pub fn state_root(&self) -> [u8; 32] {
        self.trie.state_root()
    }

    /// Current block/transition height.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Latest state header commitment.
    pub fn latest_header(&self) -> &StateHeaderCommitment {
        &self.latest_header
    }

    /// Check whether a nullifier has already been spent.
    pub fn is_nullifier_spent(&self, nf: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nf)
    }

    /// Generate a trustless light-client inclusion or exclusion proof for any state key.
    pub fn prove_state_key(&self, key: &[u8; 32]) -> StateProof {
        self.trie.prove(key)
    }

    /// Verify and atomically apply a `ShieldedEnvelopeV3` to the ledger.
    ///
    /// On any error, the ledger state (nullifiers, trie, height) remains completely unchanged.
    pub fn apply_envelope(
        &mut self,
        env: &ShieldedEnvelopeV3,
        require_stark: bool,
    ) -> Result<StateHeaderCommitment, ShieldedError> {
        let current_root = self.state_root();

        // 1. Verify envelope structure, domain, state_root, conservation, and STARK proof
        env.verify(&self.domain, &current_root, require_stark)?;

        // 2. Verify anchor is known
        if !self.valid_anchors.contains(&env.anchor) {
            return Err(ShieldedError::UnknownAnchor(env.anchor));
        }

        // 3. Reject any already-spent nullifier before mutating state
        for nf in &env.nullifiers {
            if self.spent_nullifiers.contains(nf) {
                return Err(ShieldedError::NullifierAlreadySpent(*nf));
            }
        }

        // 4. Atomically update spent nullifiers and state trie
        let mut ops = Vec::with_capacity(env.nullifiers.len() + env.output_cms.len());
        for nf in &env.nullifiers {
            self.spent_nullifiers.insert(*nf);
            ops.push(StateBatchOp::Put {
                key: nullifier_state_key(nf),
                value: vec![1u8],
            });
        }
        for cm in &env.output_cms {
            ops.push(StateBatchOp::Put {
                key: output_cm_state_key(cm),
                value: cm.to_vec(),
            });
        }

        let new_root = self.trie.apply_batch(&ops);
        self.height += 1;
        let next_header =
            StateHeaderCommitment::new(self.height, current_root, new_root, self.trie.len() as u64);
        self.latest_header = next_header.clone();
        Ok(next_header)
    }
}
