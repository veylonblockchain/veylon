//! Compact-chain & fast-sync primitives (zero post-quantum security compromise):
//!
//! 1. **Authenticated P2P Snapshot Sync** (`AuthenticatedSnapshot`): wraps a `ChainSnapshot` with a
//!    domain-separated BLAKE3 integrity digest and verifies it against verified PoW headers anchored
//!    to the locked genesis hash before acceptance. Full Sync from block 0 remains 100% intact.
//! 2. **Multi-Core Signature Batch Verification** (`verify_block_signatures_parallel`): verifies
//!    ML-DSA-65 / crypto-agile transaction signatures across CPU cores using `std::thread::scope`
//!    with exact equivalence to sequential verification.
//! 3. **Witness-Pruned Storage Mode** (`strip_block_witnesses`): strips heavy post-quantum
//!    signatures/proofs ONLY from finalized blocks deeper than `keep_depth` and ONLY after 100%
//!    verification, preserving full headers, `tx_hashes`, and note commitments.

use crate::prune::{notes_of, ChainSnapshot, HeaderRec};
use serde::{Deserialize, Serialize};
use veylon_crypto::agility::{verify_any, AlgId};
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_types::{transfer_msg, unstake_msg, withdraw_msg, PowBlock, PowHeader, Tx};

/// Domain separator for P2P snapshot integrity hashing.
pub const SNAPSHOT_DIGEST_DOMAIN: &str = "veylon.p2p.snapshot.v1";

/// Authenticated P2P snapshot envelope served at `/p2p/pow/snapshot`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthenticatedSnapshot {
    pub snapshot_blake3: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub genesis_hash: String,
    pub snapshot: ChainSnapshot,
}

impl AuthenticatedSnapshot {
    /// Compute the deterministic BLAKE3 digest of a `ChainSnapshot`.
    pub fn compute_digest(snapshot: &ChainSnapshot) -> Result<H256, String> {
        let bytes = serde_json::to_vec(snapshot).map_err(|e| format!("snapshot encode: {e}"))?;
        Ok(hash(SNAPSHOT_DIGEST_DOMAIN, &[&bytes]))
    }

    /// Wrap an existing `ChainSnapshot` with its BLAKE3 integrity metadata.
    pub fn from_snapshot(snapshot: ChainSnapshot) -> Result<Self, String> {
        let digest = Self::compute_digest(&snapshot)?;
        Ok(Self {
            snapshot_blake3: to_hex(&digest),
            tip_height: snapshot.height,
            tip_hash: to_hex(&snapshot.hash),
            genesis_hash: to_hex(&snapshot.genesis_hash),
            snapshot,
        })
    }

    /// Verify snapshot BLAKE3 integrity, genesis binding, and PoW header anchor before accepting.
    pub fn verify_against_headers(
        &self,
        expected_genesis: &H256,
        verified_headers: &[HeaderRec],
    ) -> Result<(), String> {
        let expected_gen_hex = to_hex(expected_genesis);
        if self.genesis_hash != expected_gen_hex || self.snapshot.genesis_hash != *expected_genesis {
            return Err("snapshot genesis_hash mismatch".into());
        }
        if self.tip_height != self.snapshot.height {
            return Err("snapshot tip_height mismatch".into());
        }
        let expected_tip_hex = to_hex(&self.snapshot.hash);
        if self.tip_hash != expected_tip_hex {
            return Err("snapshot tip_hash mismatch".into());
        }
        let computed = to_hex(&Self::compute_digest(&self.snapshot)?);
        if self.snapshot_blake3 != computed {
            return Err("snapshot BLAKE3 integrity digest mismatch (tampered payload)".into());
        }
        if self.tip_height > 0 {
            let anchored = verified_headers.iter().any(|rec| {
                rec.header.height == self.tip_height && rec.header.hash() == self.snapshot.hash
            });
            if !anchored {
                return Err(format!(
                    "snapshot at height {} is not anchored in verified PoW headers",
                    self.tip_height
                ));
            }
        }
        Ok(())
    }
}

struct SigTask<'a> {
    block_idx: usize,
    tx_idx: usize,
    pk: &'a [u8],
    msg: H256,
    sig: &'a [u8],
}

fn collect_sig_tasks<'a>(chain_id: &str, blocks: &'a [PowBlock]) -> Vec<SigTask<'a>> {
    let mut tasks = Vec::new();
    for (block_idx, block) in blocks.iter().enumerate() {
        for (tx_idx, tx) in block.txs.iter().enumerate() {
            match tx {
                Tx::Transfer { from_pk, to, amount, fee, nonce, sig } => {
                    tasks.push(SigTask {
                        block_idx,
                        tx_idx,
                        pk: from_pk,
                        msg: transfer_msg(chain_id, from_pk, to, *amount, *fee, *nonce),
                        sig,
                    });
                }
                Tx::Unstake { account_pk, validator, amount, nonce, sig } => {
                    tasks.push(SigTask {
                        block_idx,
                        tx_idx,
                        pk: account_pk,
                        msg: unstake_msg(chain_id, account_pk, *validator, *amount, *nonce),
                        sig,
                    });
                }
                Tx::Withdraw { account_pk, amount, output, inner, nonce, sig } => {
                    tasks.push(SigTask {
                        block_idx,
                        tx_idx,
                        pk: account_pk,
                        msg: withdraw_msg(chain_id, account_pk, *amount, output, inner, *nonce),
                        sig,
                    });
                }
                _ => {}
            }
        }
    }
    tasks
}

/// Sequential reference verifier for block batch signatures.
pub fn verify_block_signatures_sequential(
    chain_id: &str,
    blocks: &[PowBlock],
    alg_allowed: impl Fn(AlgId) -> bool,
) -> Result<usize, String> {
    let tasks = collect_sig_tasks(chain_id, blocks);
    for t in &tasks {
        if verify_any(t.pk, &t.msg, t.sig, &alg_allowed).is_none() {
            return Err(format!("bad signature at block {} tx {}", t.block_idx, t.tx_idx));
        }
    }
    Ok(tasks.len())
}

/// Multi-core ML-DSA-65 / crypto-agile batch signature verifier using `std::thread::scope`.
/// Produces identical acceptance/rejection results to `verify_block_signatures_sequential`.
pub fn verify_block_signatures_parallel(
    chain_id: &str,
    blocks: &[PowBlock],
    alg_allowed: impl Fn(AlgId) -> bool + Sync,
) -> Result<usize, String> {
    let tasks = collect_sig_tasks(chain_id, blocks);
    if tasks.len() <= 1 {
        return verify_block_signatures_sequential(chain_id, blocks, alg_allowed);
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(8)
        .min(tasks.len());
    let chunk_size = tasks.len().div_ceil(workers);
    let alg_ref = &alg_allowed;

    std::thread::scope(|scope| {
        let handles: Vec<_> = tasks
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || -> Result<usize, String> {
                    for t in chunk {
                        if verify_any(t.pk, &t.msg, t.sig, alg_ref).is_none() {
                            return Err(format!(
                                "bad signature at block {} tx {}",
                                t.block_idx, t.tx_idx
                            ));
                        }
                    }
                    Ok(chunk.len())
                })
            })
            .collect();

        let mut total = 0usize;
        for h in handles {
            let res = h.join().map_err(|_| "signature verifier worker panicked".to_string())?;
            total += res?;
        }
        Ok(total)
    })
}

/// Compact representation of a finalized block after stripping heavy post-quantum witnesses.
/// Preserves the full PoW header (including `tx_root` and `state_root`), `block_hash`,
/// ordered `tx_hashes`, and note commitments for QV-RAM state views.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessPrunedBlock {
    pub header: PowHeader,
    pub block_hash: String,
    pub tx_count: usize,
    pub tx_hashes: Vec<String>,
    pub note_commitments: Vec<String>,
    pub original_bytes: usize,
}

impl WitnessPrunedBlock {
    /// Verify that the preserved header hash matches `block_hash`.
    pub fn verify_header_commitment(&self) -> Result<(), String> {
        let computed = to_hex(&self.header.hash());
        if computed != self.block_hash {
            return Err("witness-pruned block header hash mismatch".into());
        }
        if self.tx_hashes.len() != self.tx_count {
            return Err("witness-pruned block tx_count mismatch".into());
        }
        Ok(())
    }
}

/// Strip heavy signatures/witnesses from a finalized block for pruned storage mode.
/// Refuses unless `verified == true` and the block is strictly deeper than `keep_depth` below `tip_height`.
pub fn strip_block_witnesses(
    block: &PowBlock,
    block_height: u64,
    tip_height: u64,
    keep_depth: u64,
    verified: bool,
) -> Result<WitnessPrunedBlock, String> {
    if !verified {
        return Err("cannot prune witnesses before 100% signature verification".into());
    }
    if tip_height.saturating_sub(block_height) < keep_depth {
        return Err(format!(
            "block at height {block_height} is inside reorg-safe keep_depth={keep_depth} (tip={tip_height})"
        ));
    }
    let original_bytes = serde_json::to_vec(block).map_err(|e| e.to_string())?.len();
    let tx_hashes = block.txs.iter().map(|t| to_hex(&t.hash())).collect();
    let note_commitments = notes_of(block).iter().map(|x| to_hex(x)).collect();
    Ok(WitnessPrunedBlock {
        header: block.header.clone(),
        block_hash: to_hex(&block.header.hash()),
        tx_count: block.txs.len(),
        tx_hashes,
        note_commitments,
        original_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prune::SNAPSHOT_VERSION;
    use veylon_crypto::agility::{AlgId, AnySigningKey};
    use veylon_pow::PowParams;
    use veylon_state::State;
    use veylon_types::{tx_root, PowHeader};

    fn dummy_header(height: u64, parent: H256, root: H256) -> PowHeader {
        PowHeader {
            chain_id: "veylon-mainnet".into(),
            version: 1,
            height,
            parent,
            tx_root: root,
            timestamp_ms: 1_700_000_000_000 + height * 10_000,
            algo: 0,
            difficulty: 1,
            nonce: height,
        }
    }

    fn signed_transfer_tx(chain_id: &str, key: &AnySigningKey, to: H256, amount: u64, nonce: u64) -> Tx {
        let from_pk = key.public_key();
        let fee = 1_000;
        let msg = transfer_msg(chain_id, &from_pk, &to, amount, fee, nonce);
        let sig = key.sign(&msg);
        Tx::Transfer { from_pk, to, amount, fee, nonce, sig }
    }

    #[test]
    fn authenticated_snapshot_verifies_and_rejects_tampering() {
        let genesis = crate::pow_genesis("veylon-devnet-fast-sync", 1_000_000, PowParams::mainnet_default());
        let genesis_hash = genesis.hash();
        let state = State::from_genesis(&genesis).unwrap();
        let h1 = dummy_header(1, genesis_hash, [1u8; 32]);
        let h2 = dummy_header(2, h1.hash(), [2u8; 32]);
        let headers = vec![
            HeaderRec { header: h1.clone(), cum_notes: 0, notes: vec![] },
            HeaderRec { header: h2.clone(), cum_notes: 0, notes: vec![] },
        ];

        let snap = ChainSnapshot {
            version: SNAPSHOT_VERSION,
            chain_id: genesis.chain_id.clone(),
            genesis_hash,
            height: 2,
            hash: h2.hash(),
            state,
        };
        let auth = AuthenticatedSnapshot::from_snapshot(snap).unwrap();
        auth.verify_against_headers(&genesis_hash, &headers).unwrap();

        // Tamper with snapshot height/state after hashing -> rejected
        let mut tampered = auth.clone();
        tampered.snapshot.state.height = 999;
        assert!(tampered.verify_against_headers(&genesis_hash, &headers).unwrap_err().contains("BLAKE3"));

        // Wrong genesis hash -> rejected
        let wrong_genesis = [0xFFu8; 32];
        assert!(auth.verify_against_headers(&wrong_genesis, &headers).unwrap_err().contains("genesis_hash"));

        // Missing header anchor -> rejected
        assert!(auth.verify_against_headers(&genesis_hash, &headers[..1]).unwrap_err().contains("not anchored"));
    }

    #[test]
    fn parallel_signature_verification_matches_sequential() {
        let chain_id = "veylon-mainnet";
        let keys: Vec<AnySigningKey> = (0..4).map(|_| AnySigningKey::generate(AlgId::MlDsa65).unwrap()).collect();
        let mut blocks = Vec::new();
        for b in 0..3u64 {
            let txs: Vec<Tx> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| signed_transfer_tx(chain_id, k, [i as u8 + 1; 32], 50_000 + b, b))
                .collect();
            let header = dummy_header(b + 1, [b as u8; 32], tx_root(&txs));
            blocks.push(PowBlock { header, txs });
        }

        let seq = verify_block_signatures_sequential(chain_id, &blocks, |a| a == AlgId::MlDsa65).unwrap();
        let par = verify_block_signatures_parallel(chain_id, &blocks, |a| a == AlgId::MlDsa65).unwrap();
        assert_eq!(seq, 12);
        assert_eq!(par, 12);

        // Corrupt one signature byte -> both sequential and parallel must reject
        let mut bad_blocks = blocks.clone();
        if let Tx::Transfer { ref mut sig, .. } = bad_blocks[2].txs[3] {
            sig[10] ^= 0x01;
        }
        assert!(verify_block_signatures_sequential(chain_id, &bad_blocks, |a| a == AlgId::MlDsa65).is_err());
        assert!(verify_block_signatures_parallel(chain_id, &bad_blocks, |a| a == AlgId::MlDsa65).is_err());
    }

    #[test]
    fn witness_pruning_preserves_commitments_and_cuts_size() {
        let chain_id = "veylon-mainnet";
        let key = AnySigningKey::generate(AlgId::MlDsa65).unwrap();
        let txs: Vec<Tx> = (0..6)
            .map(|i| signed_transfer_tx(chain_id, &key, [i as u8 + 1; 32], 10_000, i))
            .collect();
        let header = dummy_header(500, [0xAA; 32], tx_root(&txs));
        let block = PowBlock { header, txs };

        // Must refuse unverified block
        assert!(strip_block_witnesses(&block, 500, 3000, 2048, false).is_err());
        // Must refuse block inside keep_depth window
        assert!(strip_block_witnesses(&block, 500, 1000, 2048, true).is_err());

        // Finalized + verified -> succeeds and cuts serialized size dramatically
        let pruned = strip_block_witnesses(&block, 500, 3000, 2048, true).unwrap();
        pruned.verify_header_commitment().unwrap();
        assert_eq!(pruned.tx_count, 6);
        assert_eq!(pruned.tx_hashes.len(), 6);
        assert_eq!(pruned.header.parent, block.header.parent);
        assert_eq!(pruned.header.tx_root, block.header.tx_root);

        let pruned_bytes = serde_json::to_vec(&pruned).unwrap().len();
        let savings_pct = 100.0 * (1.0 - (pruned_bytes as f64 / pruned.original_bytes as f64));
        println!(
            "METRICS witness_pruning: original={}B pruned={}B savings={:.1}%",
            pruned.original_bytes, pruned_bytes, savings_pct
        );
        assert!(
            pruned_bytes * 10 < pruned.original_bytes,
            "expected >90% witness pruning reduction (orig={} pruned={})",
            pruned.original_bytes,
            pruned_bytes
        );
    }
}
