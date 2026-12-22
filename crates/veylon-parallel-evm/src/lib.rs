#![forbid(unsafe_code)]
//! Veylon Parallel EVM (Optimistic Block-STM) + Trustless Light-Client Bridge Verifier.
//!
//! - `block_stm`: Multi-version in-memory parallel speculative transaction scheduler with
//!   deterministic read-set validation, full-value transfers, and guaranteed byte-identical
//!   BLAKE3 state root parity with sequential execution.
//! - `bridge_light_client`: Committee-free PoW header chain + BLAKE3 Merkle inclusion proof
//!   verifier with replay-protected nullifier registry.

pub mod block_stm;
pub mod bridge_light_client;

pub use block_stm::{
    execute_parallel_block_stm, execute_sequential, AccountState, Address, BlockExecutionResult,
    EvmTx, ExecutionStatus, Hash32, StorageKey, TxOp, TxReceipt, WorldState, BASE_TX_GAS,
    STORAGE_OP_GAS,
};
pub use bridge_light_client::{
    compute_merkle_root, generate_merkle_proof, verify_merkle_proof, BridgeAction,
    BridgeClaimReceipt, BridgeError, BridgeHeader, BridgeLightClient, BridgeMessage, MerkleProof,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(id: u16) -> Address {
        let mut a = [0u8; 20];
        a[18..20].copy_from_slice(&id.to_be_bytes());
        a
    }

    fn slot(id: u8) -> StorageKey {
        let mut k = [0u8; 32];
        k[31] = id;
        k
    }

    #[test]
    fn block_stm_200_tx_mixed_workload_matches_sequential_byte_for_byte() {
        let mut initial = WorldState::new();
        let coinbase = addr(0xFFFF);
        let hot_contract = addr(0x9000);
        let hot_sender = addr(0x0001);

        // Fund hot sender + 120 disjoint senders.
        initial.set_balance(hot_sender, 1_000_000_000);
        for i in 2..=130u16 {
            initial.set_balance(addr(i), 500_000_000);
        }

        let mut txs = Vec::with_capacity(200);
        let mut hot_nonce = 0u64;

        // Build 200 mixed transactions:
        // - 80 conflicting transactions hitting hot_sender / hot_contract storage slots
        // - 120 disjoint full-value transfers & storage writes across independent accounts
        for i in 0..200usize {
            if i % 5 < 2 {
                // Conflicting hot-account & hot-storage-slot tx
                let op = if i % 2 == 0 {
                    TxOp::StorageAdd {
                        key: slot(1),
                        delta: 7,
                    }
                } else {
                    TxOp::Transfer
                };
                txs.push(EvmTx {
                    sender: hot_sender,
                    to: hot_contract,
                    nonce: hot_nonce,
                    value: 1_250,
                    gas_limit: 50_000,
                    gas_price: 2,
                    op,
                });
                hot_nonce += 1;
            } else {
                // Disjoint account tx
                let sender_id = 2 + (i as u16 % 120);
                let recipient_id = 500 + (i as u16);
                let nonce = txs
                    .iter()
                    .filter(|t: &&EvmTx| t.sender == addr(sender_id))
                    .count() as u64;
                let op = if i % 3 == 0 {
                    TxOp::StorageWrite {
                        key: slot((i % 16) as u8),
                        value: (i as u128) * 100 + 1,
                    }
                } else {
                    TxOp::Transfer
                };
                txs.push(EvmTx {
                    sender: addr(sender_id),
                    to: addr(recipient_id),
                    nonce,
                    value: 5_000 + i as u128,
                    gas_limit: 50_000,
                    gas_price: 3,
                    op,
                });
            }
        }
        assert_eq!(txs.len(), 200);

        let (seq_state, seq_res) = execute_sequential(&initial, &txs, coinbase);
        let (par_state, par_res) = execute_parallel_block_stm(&initial, &txs, coinbase, 4);

        assert_eq!(par_res.state_root, seq_res.state_root);
        assert_eq!(par_res.receipts, seq_res.receipts);
        assert_eq!(par_res.total_gas_used, seq_res.total_gas_used);
        assert_eq!(par_res.total_fees_collected, seq_res.total_fees_collected);
        assert_eq!(par_state, seq_state);
        assert!(
            par_res.reexecutions > 0,
            "hot-account contention must trigger real speculative re-execution"
        );
        // Verify full-value transfers actually moved value to hot_contract
        assert_eq!(par_state.balance_of(&hot_contract), 80 * 1_250);
    }

    #[test]
    fn block_stm_purely_disjoint_workload_has_zero_reexecutions() {
        let mut initial = WorldState::new();
        let coinbase = addr(0xFFFE);
        let mut txs = Vec::new();
        for i in 1..=64u16 {
            initial.set_balance(addr(i), 1_000_000);
            txs.push(EvmTx {
                sender: addr(i),
                to: addr(1000 + i),
                nonce: 0,
                value: 10_000,
                gas_limit: 30_000,
                gas_price: 1,
                op: TxOp::Transfer,
            });
        }

        let (seq_state, seq_res) = execute_sequential(&initial, &txs, coinbase);
        let (par_state, par_res) = execute_parallel_block_stm(&initial, &txs, coinbase, 4);

        assert_eq!(par_res.state_root, seq_res.state_root);
        assert_eq!(par_state, seq_state);
        assert_eq!(par_res.reexecutions, 0);
    }

    #[test]
    fn block_stm_rejects_insufficient_balance_bad_nonce_and_out_of_gas() {
        let mut initial = WorldState::new();
        let coinbase = addr(0xFFFD);
        let alice = addr(1);
        let bob = addr(2);
        let carol = addr(3);
        initial.set_balance(alice, 50_000);
        initial.set_balance(bob, 1_000_000);
        initial.set_balance(carol, 1_000_000);

        let txs = vec![
            // Insufficient balance (needs 40_000 + 21_000 = 61_000 > 50_000)
            EvmTx {
                sender: alice,
                to: bob,
                nonce: 0,
                value: 40_000,
                gas_limit: 21_000,
                gas_price: 1,
                op: TxOp::Transfer,
            },
            // Bad nonce (expected 0, got 5)
            EvmTx {
                sender: bob,
                to: alice,
                nonce: 5,
                value: 100,
                gas_limit: 21_000,
                gas_price: 1,
                op: TxOp::Transfer,
            },
            // Out of gas (StorageWrite needs 26_000, limit is 21_000)
            EvmTx {
                sender: carol,
                to: alice,
                nonce: 0,
                value: 0,
                gas_limit: 21_000,
                gas_price: 1,
                op: TxOp::StorageWrite {
                    key: slot(9),
                    value: 123,
                },
            },
        ];

        let (seq_state, seq_res) = execute_sequential(&initial, &txs, coinbase);
        let (par_state, par_res) = execute_parallel_block_stm(&initial, &txs, coinbase, 2);

        assert_eq!(par_res.state_root, seq_res.state_root);
        assert_eq!(par_state, seq_state);
        assert_eq!(
            par_res.receipts[0].status,
            ExecutionStatus::InsufficientBalance
        );
        assert_eq!(par_res.receipts[1].status, ExecutionStatus::InvalidNonce);
        assert_eq!(par_res.receipts[2].status, ExecutionStatus::OutOfGas);
    }

    #[test]
    fn bridge_light_client_verifies_finalized_merkle_mint_and_rejects_replay_and_forgeries() {
        let difficulty = 8; // fast deterministic PoW for test suite
        let genesis = BridgeHeader {
            height: 0,
            parent_hash: [0u8; 32],
            messages_root: [0u8; 32],
            state_root: [1u8; 32],
            timestamp: 1_700_000_000,
            pow_nonce: 0,
            difficulty_bits: difficulty,
        }
        .mine();
        let genesis_hash = genesis.header_hash();

        let mut client = BridgeLightClient::new(2026, genesis, difficulty, 3);

        // Build 4 bridge messages for block 1
        let messages: Vec<BridgeMessage> = (0..4u64)
            .map(|n| BridgeMessage {
                source_chain_id: 1,
                dest_chain_id: 2026,
                nonce: n,
                sender: [n as u8 + 1; 32],
                recipient: addr(10 + n as u16),
                amount: 100_000 * u128::from(n + 1),
                action: BridgeAction::LockAndMint,
            })
            .collect();
        let leaves: Vec<Hash32> = messages.iter().map(BridgeMessage::leaf_hash).collect();
        let messages_root = compute_merkle_root(&leaves);

        let block1 = BridgeHeader {
            height: 1,
            parent_hash: genesis_hash,
            messages_root,
            state_root: [2u8; 32],
            timestamp: 1_700_000_010,
            pow_nonce: 0,
            difficulty_bits: difficulty,
        }
        .mine();
        let block1_hash = client.submit_header(block1).expect("submit block 1");

        let proof_msg2 = generate_merkle_proof(&leaves, 2).expect("proof for msg 2");

        // Reject claim before 3 finality confirmations
        assert_eq!(
            client.verify_and_claim_message(&block1_hash, &messages[2], &proof_msg2),
            Err(BridgeError::HeaderNotFinalized {
                confirmations: 0,
                required: 3
            })
        );

        // Reject header with invalid PoW
        let bad_pow = BridgeHeader {
            height: 2,
            parent_hash: block1_hash,
            messages_root: [0u8; 32],
            state_root: [3u8; 32],
            timestamp: 1_700_000_020,
            pow_nonce: 0,
            difficulty_bits: 30, // unmined
        };
        assert_eq!(
            client.submit_header(bad_pow),
            Err(BridgeError::InsufficientPow)
        );

        // Mine 3 confirmation blocks (heights 2, 3, 4)
        let mut prev_hash = block1_hash;
        for h in 2..=4u64 {
            let hdr = BridgeHeader {
                height: h,
                parent_hash: prev_hash,
                messages_root: [0u8; 32],
                state_root: [h as u8; 32],
                timestamp: 1_700_000_000 + h * 10,
                pow_nonce: 0,
                difficulty_bits: difficulty,
            }
            .mine();
            prev_hash = client
                .submit_header(hdr)
                .expect("submit confirmation header");
        }
        assert_eq!(client.best_height(), 4);

        // Forged Merkle proof rejected
        let mut forged_proof = proof_msg2.clone();
        forged_proof.siblings[0][0] ^= 0xFF;
        assert_eq!(
            client.verify_and_claim_message(&block1_hash, &messages[2], &forged_proof),
            Err(BridgeError::InvalidMerkleProof)
        );

        // Tampered amount rejected
        let mut tampered_msg = messages[2].clone();
        tampered_msg.amount += 1;
        assert_eq!(
            client.verify_and_claim_message(&block1_hash, &tampered_msg, &proof_msg2),
            Err(BridgeError::InvalidMerkleProof)
        );

        // Valid finalized Merkle claim succeeds
        let receipt = client
            .verify_and_claim_message(&block1_hash, &messages[2], &proof_msg2)
            .expect("valid finalized bridge claim");
        assert_eq!(receipt.amount, 300_000);
        assert_eq!(receipt.recipient, addr(12));
        assert!(client.is_nullifier_claimed(&messages[2].nullifier()));

        // Double-claim replay strictly rejected
        assert_eq!(
            client.verify_and_claim_message(&block1_hash, &messages[2], &proof_msg2),
            Err(BridgeError::NullifierAlreadyClaimed)
        );
    }
}
