//! `veylon-lattice-dag`: Deterministic GHOSTDAG (`k`-cluster) PoW BlockDAG engine for Veylon.
//!
//! Combines PHANTOM GHOSTDAG parallel block ordering and anti-reorg finality with Veylon's
//! memory-hard `QV-RAM` Proof-of-Work and BLAKE3 `state_root` headers.
#![forbid(unsafe_code)]

pub mod error;
pub mod ghostdag;
pub mod types;

pub use error::DagError;
pub use ghostdag::LatticeDag;
pub use types::{
    work_from_compact_bits, ConfirmationMetrics, ConflictResolution, DagBlockHeader,
    DagTransaction, GhostdagData, Hash, DEFAULT_K, MAX_CLOCK_SKEW_MS, MAX_FUTURE_DRIFT_MS,
    MAX_PARENTS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_genesis() -> DagBlockHeader {
        let state_root = *blake3::hash(b"veylon-genesis-state").as_bytes();
        let tx_root = *blake3::hash(b"veylon-genesis-txs").as_bytes();
        let id = DagBlockHeader::compute_id(
            &[],
            1_700_000_000_000,
            0x1d00_ffff,
            100,
            &state_root,
            &tx_root,
            0,
        );
        DagBlockHeader {
            id,
            parents: Vec::new(),
            timestamp_ms: 1_700_000_000_000,
            bits: 0x1d00_ffff,
            work: 100,
            state_root,
            tx_root,
        }
    }

    fn make_block(parents: Vec<Hash>, timestamp_ms: u64, work: u128, nonce: u64) -> DagBlockHeader {
        let state_root = *blake3::hash(format!("state-{nonce}").as_bytes()).as_bytes();
        let tx_root = *blake3::hash(format!("txs-{nonce}").as_bytes()).as_bytes();
        let id = DagBlockHeader::compute_id(
            &parents,
            timestamp_ms,
            0x1d00_ffff,
            work,
            &state_root,
            &tx_root,
            nonce,
        );
        DagBlockHeader {
            id,
            parents,
            timestamp_ms,
            bits: 0x1d00_ffff,
            work,
            state_root,
            tx_root,
        }
    }

    #[test]
    fn linear_chain_compatibility_k18_50_blocks() {
        let genesis = make_genesis();
        let genesis_id = genesis.id;
        let mut dag = LatticeDag::with_default_k(genesis).unwrap();
        assert_eq!(dag.k(), 18);

        let mut prev = genesis_id;
        let mut ts = 1_700_000_000_000u64;
        for i in 1..=50u64 {
            ts += 10_000;
            let blk = make_block(vec![prev], ts, 100, i);
            let data = dag.insert_block(blk.clone()).unwrap();
            assert_eq!(data.selected_parent, Some(prev));
            assert_eq!(data.mergeset_blues, vec![prev]);
            assert!(data.mergeset_reds.is_empty());
            assert_eq!(data.blue_score, i);
            assert_eq!(data.blue_work, 100 * (i as u128 + 1));
            prev = blk.id;
        }

        assert_eq!(dag.len(), 51);
        assert_eq!(dag.selected_tip(), prev);
        assert_eq!(dag.ordered_blocks().len(), 51);
        assert_eq!(dag.reorg_depth(&prev, &prev), Some(0));

        // Genesis has 50 confirming blue blocks (>= 2 * 18 = 36) -> finalized
        let metrics = dag.confirmation_metrics(&genesis_id).unwrap();
        assert!(metrics.is_in_selected_chain);
        assert!(metrics.is_blue_from_tip);
        assert_eq!(metrics.confirming_blue_score, 50);
        assert!(metrics.estimated_finalized);
    }

    #[test]
    fn concurrent_multi_miner_burst_zero_wasted_blues_and_arrival_order_invariance() {
        let genesis = make_genesis();
        let genesis_id = genesis.id;
        let base_ts = genesis.timestamp_ms;

        // Wave 1: 12 simultaneous parallel blocks mined on genesis
        let wave1: Vec<DagBlockHeader> = (0..12u64)
            .map(|i| make_block(vec![genesis_id], base_ts + 5_000 + i, 100, 100 + i))
            .collect();
        let wave1_ids: Vec<Hash> = wave1.iter().map(|b| b.id).collect();

        // Merge block 1 merges all 12 wave-1 blocks
        let merge1 = make_block(wave1_ids.clone(), base_ts + 15_000, 100, 200);

        // Wave 2: 12 more simultaneous parallel blocks mined on merge1 (24 total parallel burst blocks)
        let wave2: Vec<DagBlockHeader> = (0..12u64)
            .map(|i| make_block(vec![merge1.id], base_ts + 25_000 + i, 100, 300 + i))
            .collect();
        let wave2_ids: Vec<Hash> = wave2.iter().map(|b| b.id).collect();

        // Final merge block references all 12 wave-2 blocks
        let merge2 = make_block(wave2_ids, base_ts + 35_000, 100, 400);

        // Node A receives blocks in forward order
        let mut dag_a = LatticeDag::with_default_k(genesis.clone()).unwrap();
        for b in &wave1 {
            dag_a.insert_block(b.clone()).unwrap();
        }
        let m1_data_a = dag_a.insert_block(merge1.clone()).unwrap();
        assert_eq!(
            m1_data_a.mergeset_blues.len(),
            12,
            "all 12 wave-1 blocks must be blue"
        );
        assert!(
            m1_data_a.mergeset_reds.is_empty(),
            "zero wasted wave-1 blocks"
        );

        for b in &wave2 {
            dag_a.insert_block(b.clone()).unwrap();
        }
        let m2_data_a = dag_a.insert_block(merge2.clone()).unwrap();
        assert_eq!(
            m2_data_a.mergeset_blues.len(),
            12,
            "all 12 wave-2 blocks must be blue"
        );
        assert!(
            m2_data_a.mergeset_reds.is_empty(),
            "zero wasted wave-2 blocks"
        );

        // Node B receives wave-1 and wave-2 blocks in reversed / interleaved order
        let mut dag_b = LatticeDag::with_default_k(genesis).unwrap();
        for b in wave1.iter().rev() {
            dag_b.insert_block(b.clone()).unwrap();
        }
        dag_b.insert_block(merge1).unwrap();
        // Even before merge2 arrives, canonical ordering over 12 concurrent tips must match!
        for b in wave2.iter().rev() {
            dag_b.insert_block(b.clone()).unwrap();
        }
        // Check order invariance with 12 unmerged tips on a clone of dag_a's pre-merge2 state
        let mut dag_a_pre = LatticeDag::with_default_k(make_genesis()).unwrap();
        for b in &wave1 {
            dag_a_pre.insert_block(b.clone()).unwrap();
        }
        dag_a_pre
            .insert_block(make_block(wave1_ids, base_ts + 15_000, 100, 200))
            .unwrap();
        for b in &wave2 {
            dag_a_pre.insert_block(b.clone()).unwrap();
        }
        assert_eq!(
            dag_a_pre.ordered_blocks(),
            dag_b.ordered_blocks(),
            "canonical ordering across 12 concurrent unmerged tips must be arrival-order invariant"
        );

        dag_b.insert_block(merge2).unwrap();
        assert_eq!(dag_a.selected_tip(), dag_b.selected_tip());
        assert_eq!(
            dag_a.ordered_blocks(),
            dag_b.ordered_blocks(),
            "final canonical ordering must be 100% identical across independent nodes"
        );
        assert_eq!(dag_a.ordered_blocks().len(), 1 + 12 + 1 + 12 + 1);
    }

    #[test]
    fn adversarial_withholding_sidechain_defeated_and_colored_red() {
        let genesis = make_genesis();
        let genesis_id = genesis.id;
        let base_ts = genesis.timestamp_ms;
        let mut dag = LatticeDag::with_default_k(genesis).unwrap();

        // Honest 60% miners extend a 25-block chain
        let mut honest_tip = genesis_id;
        for i in 1..=25u64 {
            let b = make_block(vec![honest_tip], base_ts + i * 10_000, 100, 1_000 + i);
            dag.insert_block(b.clone()).unwrap();
            honest_tip = b.id;
        }
        assert_eq!(dag.selected_tip(), honest_tip);

        // Adversarial 40% attacker secretly mines a 15-block withholding side-chain from genesis
        let mut attacker_tip = genesis_id;
        let mut attacker_ids = Vec::new();
        for i in 1..=15u64 {
            let b = make_block(vec![attacker_tip], base_ts + i * 10_000, 100, 2_000 + i);
            dag.insert_block(b.clone()).unwrap();
            attacker_tip = b.id;
            attacker_ids.push(b.id);
        }

        // Honest selected tip must still win (blue_work 2600 > 1600)
        assert_eq!(dag.selected_tip(), honest_tip);

        // Next honest block merges both tips
        let merge = make_block(
            vec![honest_tip, attacker_tip],
            base_ts + 260_000,
            100,
            3_000,
        );
        let merge_data = dag.insert_block(merge.clone()).unwrap();
        assert_eq!(merge_data.selected_parent, Some(honest_tip));
        assert_eq!(merge_data.mergeset_blues, vec![honest_tip]);
        assert_eq!(
            merge_data.mergeset_reds.len(),
            15,
            "all 15 withheld attacker blocks violate k=18 anticone (25 > 18) and must be colored red"
        );
        for aid in &attacker_ids {
            assert!(merge_data.mergeset_reds.contains(aid));
        }

        // Zero reorg occurred on the honest selected chain
        assert_eq!(dag.reorg_depth(&honest_tip, &merge.id), Some(0));
    }

    #[test]
    fn double_spend_conflict_across_concurrent_blocks_resolves_deterministically() {
        let genesis = make_genesis();
        let genesis_id = genesis.id;
        let base_ts = genesis.timestamp_ms;

        let block_a = make_block(vec![genesis_id], base_ts + 5_000, 100, 501);
        let block_b = make_block(vec![genesis_id], base_ts + 5_000, 100, 502);

        // Insert in opposite orders into two independent nodes
        let mut dag1 = LatticeDag::with_default_k(genesis.clone()).unwrap();
        dag1.insert_block(block_a.clone()).unwrap();
        dag1.insert_block(block_b.clone()).unwrap();

        let mut dag2 = LatticeDag::with_default_k(genesis).unwrap();
        dag2.insert_block(block_b.clone()).unwrap();
        dag2.insert_block(block_a.clone()).unwrap();

        let shared_utxo = *blake3::hash(b"utxo-double-spend-target").as_bytes();
        let tx_a = DagTransaction {
            tx_id: *blake3::hash(b"tx-in-block-a").as_bytes(),
            spent_inputs: vec![shared_utxo],
        };
        let tx_b = DagTransaction {
            tx_id: *blake3::hash(b"tx-in-block-b").as_bytes(),
            spent_inputs: vec![shared_utxo],
        };

        let mut block_txs = HashMap::new();
        block_txs.insert(block_a.id, vec![tx_a.clone()]);
        block_txs.insert(block_b.id, vec![tx_b.clone()]);

        let res1 = dag1.resolve_conflicts(&block_txs);
        let res2 = dag2.resolve_conflicts(&block_txs);

        assert_eq!(
            res1, res2,
            "both nodes must agree on exact double-spend winner"
        );
        assert_eq!(res1.accepted.len(), 1);
        assert_eq!(res1.rejected_double_spends.len(), 1);
        assert_eq!(res1.rejected_double_spends[0].2, shared_utxo);

        // Winner must be the block that appears first in canonical order (lowest hash on equal work)
        let expected_winner = if block_a.id < block_b.id {
            block_a.id
        } else {
            block_b.id
        };
        assert_eq!(res1.accepted[0].0, expected_winner);
    }

    #[test]
    fn malformed_dag_attacks_are_cleanly_rejected() {
        let genesis = make_genesis();
        let genesis_id = genesis.id;
        let base_ts = genesis.timestamp_ms;
        let mut dag = LatticeDag::with_default_k(genesis).unwrap();

        // 1. Missing parent (empty parents on non-genesis)
        let no_parents = make_block(vec![], base_ts + 1_000, 100, 1);
        assert_eq!(
            dag.insert_block(no_parents.clone()).unwrap_err(),
            DagError::MissingParents(no_parents.id)
        );

        // 2. Unknown parent
        let unknown = [0xaa; 32];
        let bad_parent = make_block(vec![unknown], base_ts + 1_000, 100, 2);
        assert_eq!(
            dag.insert_block(bad_parent.clone()).unwrap_err(),
            DagError::UnknownParent {
                block_id: bad_parent.id,
                parent_id: unknown
            }
        );

        // 3. Duplicate parent
        let dup_parent = make_block(vec![genesis_id, genesis_id], base_ts + 1_000, 100, 3);
        assert_eq!(
            dag.insert_block(dup_parent.clone()).unwrap_err(),
            DagError::DuplicateParent {
                block_id: dup_parent.id,
                parent_id: genesis_id
            }
        );

        // 4. Too many parents (> MAX_PARENTS)
        let mut parent_ids = Vec::new();
        for i in 0..=(MAX_PARENTS as u64) {
            let b = make_block(vec![genesis_id], base_ts + 2_000 + i, 100, 10 + i);
            dag.insert_block(b.clone()).unwrap();
            parent_ids.push(b.id);
        }
        let too_many = make_block(parent_ids, base_ts + 5_000, 100, 99);
        assert_eq!(
            dag.insert_block(too_many.clone()).unwrap_err(),
            DagError::TooManyParents {
                block_id: too_many.id,
                count: MAX_PARENTS + 1,
                max: MAX_PARENTS
            }
        );

        // 5. Self-parent cycle attempt
        let mut self_parent = make_block(vec![genesis_id], base_ts + 1_000, 100, 77);
        self_parent.parents = vec![self_parent.id];
        assert_eq!(
            dag.insert_block(self_parent.clone()).unwrap_err(),
            DagError::SelfParent(self_parent.id)
        );

        // 6. Zero work
        let zero_work = make_block(vec![genesis_id], base_ts + 1_000, 0, 78);
        assert_eq!(
            dag.insert_block(zero_work.clone()).unwrap_err(),
            DagError::ZeroWork(zero_work.id)
        );

        // 7. Excessive future timestamp drift
        let far_future = make_block(vec![genesis_id], base_ts + MAX_FUTURE_DRIFT_MS + 1, 100, 79);
        assert!(matches!(
            dag.insert_block(far_future).unwrap_err(),
            DagError::InvalidTimestamp { .. }
        ));
    }
}
