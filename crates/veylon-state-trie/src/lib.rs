//! Quantum-safe BLAKE3 binary Merkle state trie and light-client proofs for Veylon.
//!
//! Inspired by EIP-7864 binary state tries and built purely on domain-separated BLAKE3
//! hashing (post-quantum collision and second-preimage resistant). Produces canonical,
//! order-independent 32-byte `state_root` commitments and compact `O(log N)` inclusion
//! and exclusion proofs verifiable by trustless mobile, browser, and WASM light clients.
#![forbid(unsafe_code)]

pub mod error;
pub mod hash;
pub mod header;
pub mod proof;
pub mod trie;

pub use error::StateTrieError;
pub use hash::{account_key, empty_hash, internal_hash, leaf_hash, value_hash, MAX_TRIE_DEPTH};
pub use header::StateHeaderCommitment;
pub use proof::{verify_proof, StateProof};
pub use trie::{BinaryStateTrie, StateBatchOp};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Deterministic PRNG (xorshift64*) for reproducible property tests without extra crates.
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn next_key(&mut self) -> [u8; 32] {
            let mut out = [0u8; 32];
            for chunk in out.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            out
        }
        fn next_bytes(&mut self, max_len: usize) -> Vec<u8> {
            let len = (self.next_u64() as usize) % (max_len + 1);
            let mut out = vec![0u8; len];
            for b in &mut out {
                *b = (self.next_u64() & 0xff) as u8;
            }
            out
        }
    }

    #[test]
    fn empty_trie_root_and_exclusion_proof() {
        let trie = BinaryStateTrie::new();
        assert!(trie.is_empty());
        assert_eq!(trie.len(), 0);
        assert_eq!(trie.state_root(), empty_hash());

        let k = account_key(b"alice");
        assert_eq!(trie.get(&k), None);
        let proof = trie.prove(&k);
        assert!(
            matches!(proof, StateProof::ExclusionEmpty { ref siblings } if siblings.is_empty())
        );
        assert!(verify_proof(&trie.state_root(), &k, None, &proof));
        assert!(!verify_proof(&trie.state_root(), &k, Some(b"100"), &proof));
    }

    #[test]
    fn single_insert_update_delete_collapses_back_to_empty() {
        let mut trie = BinaryStateTrie::new();
        let k = account_key(b"bob");
        assert_eq!(trie.insert(&k, b"balance:100".to_vec()), None);
        assert_eq!(trie.len(), 1);
        assert_eq!(trie.get(&k), Some(b"balance:100".as_slice()));

        let root1 = trie.state_root();
        let p1 = trie.prove(&k);
        assert!(verify_proof(&root1, &k, Some(b"balance:100"), &p1));
        assert!(!verify_proof(&root1, &k, Some(b"balance:101"), &p1));
        assert!(!verify_proof(&root1, &k, None, &p1));

        // Exclusion proof for a missing key hits ExclusionLeaf
        let missing = account_key(b"carol");
        let p_miss = trie.prove(&missing);
        assert!(matches!(p_miss, StateProof::ExclusionLeaf { .. }));
        assert!(verify_proof(&root1, &missing, None, &p_miss));
        assert!(!verify_proof(
            &root1,
            &missing,
            Some(b"balance:100"),
            &p_miss
        ));

        // Update
        assert_eq!(
            trie.insert(&k, b"balance:250".to_vec()),
            Some(b"balance:100".to_vec())
        );
        assert_eq!(trie.len(), 1);
        let root2 = trie.state_root();
        assert_ne!(root1, root2);
        let p2 = trie.prove(&k);
        assert!(verify_proof(&root2, &k, Some(b"balance:250"), &p2));
        assert!(!verify_proof(&root1, &k, Some(b"balance:250"), &p2));

        // Delete collapses cleanly back to empty_hash
        assert_eq!(trie.delete(&k), Some(b"balance:250".to_vec()));
        assert!(trie.is_empty());
        assert_eq!(trie.state_root(), empty_hash());
    }

    #[test]
    fn order_independence_across_permutations_and_deletions() {
        let pairs: Vec<([u8; 32], Vec<u8>)> = (0u32..40)
            .map(|i| {
                (
                    account_key(&format!("account-{i}").into_bytes()),
                    format!("bal:{i}").into_bytes(),
                )
            })
            .collect();

        // Forward order
        let mut t1 = BinaryStateTrie::new();
        for (k, v) in &pairs {
            t1.insert(k, v.clone());
        }

        // Reverse order
        let mut t2 = BinaryStateTrie::new();
        for (k, v) in pairs.iter().rev() {
            t2.insert(k, v.clone());
        }

        // Interleaved with extra keys that get deleted
        let mut t3 = BinaryStateTrie::new();
        let extras: Vec<[u8; 32]> = (100u32..125)
            .map(|i| account_key(&format!("temp-{i}").into_bytes()))
            .collect();
        for k in &extras {
            t3.insert(k, b"temporary".to_vec());
        }
        for (k, v) in pairs.iter().step_by(2) {
            t3.insert(k, v.clone());
        }
        for (k, v) in pairs.iter().skip(1).step_by(2) {
            t3.insert(k, v.clone());
        }
        for k in &extras {
            assert!(t3.delete(k).is_some());
        }

        assert_eq!(t1.state_root(), t2.state_root());
        assert_eq!(t1.state_root(), t3.state_root());
        assert_eq!(t1.entries(), t3.entries());
    }

    #[test]
    fn keys_with_long_shared_prefix_work_correctly() {
        let mut k1 = [0xAAu8; 32];
        let mut k2 = [0xAAu8; 32];
        // Differ only in the very last bit (bit 255)
        k1[31] = 0xFE;
        k2[31] = 0xFF;

        let mut trie = BinaryStateTrie::new();
        trie.insert(&k1, b"left-leaf".to_vec());
        trie.insert(&k2, b"right-leaf".to_vec());

        let root = trie.state_root();
        let p1 = trie.prove(&k1);
        let p2 = trie.prove(&k2);
        assert_eq!(p1.depth(), 256);
        assert_eq!(p2.depth(), 256);
        assert!(verify_proof(&root, &k1, Some(b"left-leaf"), &p1));
        assert!(verify_proof(&root, &k2, Some(b"right-leaf"), &p2));

        // Missing key sharing 254 bits hits ExclusionEmpty
        let mut k3 = [0xAAu8; 32];
        k3[31] = 0xFC;
        let p3 = trie.prove(&k3);
        assert!(matches!(p3, StateProof::ExclusionEmpty { .. }));
        assert!(verify_proof(&root, &k3, None, &p3));

        // Deleting k2 collapses the 256-deep spine back to a single Leaf
        trie.delete(&k2);
        let p1_after = trie.prove(&k1);
        assert_eq!(p1_after.depth(), 0);
        assert!(verify_proof(
            &trie.state_root(),
            &k1,
            Some(b"left-leaf"),
            &p1_after
        ));
    }

    #[test]
    fn tampered_proofs_are_rejected() {
        let mut trie = BinaryStateTrie::new();
        let keys: Vec<[u8; 32]> = (0u8..16).map(|i| account_key(&[i])).collect();
        for (i, k) in keys.iter().enumerate() {
            trie.insert(k, format!("val-{i}").into_bytes());
        }
        let root = trie.state_root();

        let target = &keys[5];
        let mut proof = trie.prove(target);
        assert!(verify_proof(&root, target, Some(b"val-5"), &proof));

        // 1. Flip a bit in a sibling
        if let StateProof::Inclusion { ref mut siblings } = proof {
            siblings[0][0] ^= 0x01;
        }
        assert!(!verify_proof(&root, target, Some(b"val-5"), &proof));

        // 2. Truncated path
        let mut trunc = trie.prove(target);
        if let StateProof::Inclusion { ref mut siblings } = trunc {
            siblings.pop();
        }
        assert!(!verify_proof(&root, target, Some(b"val-5"), &trunc));

        // 3. Wrong root
        let mut bad_root = root;
        bad_root[31] ^= 0x80;
        let good = trie.prove(target);
        assert!(!verify_proof(&bad_root, target, Some(b"val-5"), &good));

        // 4. Exclusion proof claiming other_key == key must fail
        let fake_excl = StateProof::ExclusionLeaf {
            other_key: *target,
            other_value_hash: value_hash(b"val-5"),
            siblings: good.siblings().to_vec(),
        };
        assert!(!verify_proof(&root, target, None, &fake_excl));

        // 5. Proof exceeding MAX_TRIE_DEPTH fails bounds check
        let oversized = StateProof::Inclusion {
            siblings: vec![[0u8; 32]; MAX_TRIE_DEPTH + 1],
        };
        assert!(oversized.validate_bounds().is_err());
        assert!(!verify_proof(&root, target, Some(b"val-5"), &oversized));
    }

    #[test]
    fn batch_update_and_header_commitment_transitions() {
        let mut trie = BinaryStateTrie::new();
        let genesis = StateHeaderCommitment::new(0, empty_hash(), trie.state_root(), 0);

        let k1 = account_key(b"validator-1");
        let k2 = account_key(b"validator-2");
        let root1 = trie.apply_batch(&[
            StateBatchOp::Put {
                key: k1,
                value: b"stake:1000".to_vec(),
            },
            StateBatchOp::Put {
                key: k2,
                value: b"stake:2000".to_vec(),
            },
        ]);
        let h1 = StateHeaderCommitment::new(1, genesis.state_root, root1, trie.len() as u64);
        assert!(h1.verify_transition(&genesis).is_ok());
        assert_ne!(genesis.commitment_hash(), h1.commitment_hash());

        // Non-sequential height rejected
        let bad_height = StateHeaderCommitment::new(3, h1.state_root, root1, 2);
        assert!(matches!(
            bad_height.verify_transition(&h1),
            Err(StateTrieError::NonSequentialHeight {
                expected: 2,
                actual: 3
            })
        ));

        // Wrong prev_state_root rejected
        let bad_prev = StateHeaderCommitment::new(2, [0x11; 32], root1, 2);
        assert!(matches!(
            bad_prev.verify_transition(&h1),
            Err(StateTrieError::PrevRootMismatch { .. })
        ));
    }

    #[test]
    fn randomized_property_test_600_ops() {
        let mut rng = Rng(0x5EED_CAFE_BABE_1234);
        let mut trie = BinaryStateTrie::new();
        let mut model: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        let mut key_pool: Vec<[u8; 32]> = (0..120).map(|_| rng.next_key()).collect();

        for step in 0..600 {
            let op = rng.next_u64() % 10;
            if op < 5 {
                // Insert or overwrite
                let k = if op == 0 {
                    let nk = rng.next_key();
                    key_pool.push(nk);
                    nk
                } else {
                    key_pool[(rng.next_u64() as usize) % key_pool.len()]
                };
                let v = rng.next_bytes(64);
                let old_trie = trie.insert(&k, v.clone());
                let old_model = model.insert(k, v);
                assert_eq!(old_trie, old_model, "step {step} insert mismatch");
            } else if op < 8 {
                // Delete
                let k = key_pool[(rng.next_u64() as usize) % key_pool.len()];
                let rem_trie = trie.delete(&k);
                let rem_model = model.remove(&k);
                assert_eq!(rem_trie, rem_model, "step {step} delete mismatch");
            } else {
                // Prove & verify both an existing key and a missing key
                let root = trie.state_root();
                let k = key_pool[(rng.next_u64() as usize) % key_pool.len()];
                let proof = trie.prove(&k);
                let expected = model.get(&k).map(|v| v.as_slice());
                assert!(
                    verify_proof(&root, &k, expected, &proof),
                    "step {step} proof verification failed"
                );
                // JSON round-trip check
                let json = serde_json::to_string(&proof).unwrap();
                let decoded: StateProof = serde_json::from_str(&json).unwrap();
                assert_eq!(proof, decoded);
            }
            assert_eq!(trie.len(), model.len());
        }

        // Final check: rebuild trie from model in reverse order -> identical root!
        let mut rebuilt = BinaryStateTrie::new();
        for (k, v) in model.iter().rev() {
            rebuilt.insert(k, v.clone());
        }
        assert_eq!(trie.state_root(), rebuilt.state_root());

        // Verify every key in model + 20 fresh absent keys
        let root = trie.state_root();
        for (k, v) in &model {
            let p = trie.prove(k);
            assert!(verify_proof(&root, k, Some(v.as_slice()), &p));
        }
        for _ in 0..20 {
            let absent = rng.next_key();
            if !model.contains_key(&absent) {
                let p = trie.prove(&absent);
                assert!(verify_proof(&root, &absent, None, &p));
            }
        }
    }
}
