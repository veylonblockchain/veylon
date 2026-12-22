//! `veylon-pq-fold`: Post-Quantum ML-DSA-65 Batch Verification and STARK Batch Folding.
//!
//! # Architecture & Honest Cryptographic Scope
//! Veylon uses NIST FIPS 204 ML-DSA-65 signatures (1,952-byte public keys, 3,309-byte signatures).
//! This crate provides:
//! 1. **Native ML-DSA-65 Batch Verification (`verify_batch`)**: Enforces hard DoS limits
//!    (`MAX_BATCH_SIGS = 1024`, exact key/signature byte lengths, public-key hash binding) and
//!    verifies all signatures in parallel using `fips204`, producing a deterministic BLAKE3
//!    binary Merkle root over the verified batch leaves.
//! 2. **Winterfell STARK Batch Folding (`verify_and_fold`, `verify_fold_receipt`)**: Uses a real
//!    transparent Winterfell STARK (FRI over BLAKE3 Merkle commitments, no trusted setup) to
//!    prove the deterministic algebraic fold of the verified batch commitments and bind it to
//!    `(prev_state_root, next_state_root, batch_merkle_root, batch_len)`.
//!
//! **Cryptographic Boundary:** Individual ML-DSA-65 signatures are verified natively in Rust
//! by full nodes/provers prior to folding. Full in-circuit ML-DSA-65 lattice verification
//! (SHAKE256 + NTT + norm/hint checks inside a STARK AIR) is the Phase 3 zero-trust prover
//! milestone and is explicitly not claimed here.
#![forbid(unsafe_code)]

pub mod batch;
pub mod error;
pub mod stark_fold;

pub use batch::{
    compute_leaf_hash, compute_merkle_root, hash_public_key, verify_batch, Hash32, PqBatchItem,
    VerifiedBatch, MAX_BATCH_SIGS, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, VEYLON_MLDSA_CTX,
};
pub use error::PqFoldError;
pub use stark_fold::{
    fold_verified_batch, verify_and_fold, verify_fold_receipt, CompressionMetrics, PqFoldAir,
    PqFoldProof, PqFoldPublicInputs, PqFoldReceipt,
};

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer};

    fn make_signed_item(index: usize) -> PqBatchItem {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        seed[8..16].copy_from_slice(b"veylonPQ");
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes().to_vec();
        let signer_pk_hash = hash_public_key(&pk_bytes);

        let tx_hash = *blake3::hash(format!("tx-{index}").as_bytes()).as_bytes();
        let msg_hash = *blake3::hash(format!("msg-{index}").as_bytes()).as_bytes();
        let sig = sk
            .try_sign(&msg_hash, VEYLON_MLDSA_CTX)
            .expect("ML-DSA-65 signing failed")
            .to_vec();

        PqBatchItem {
            tx_hash,
            signer_pk_hash,
            msg_hash,
            public_key: pk_bytes,
            ml_dsa_65_sig: sig,
        }
    }

    #[test]
    fn fold_and_verify_16_real_mldsa65_signatures_with_real_byte_savings() {
        let items: Vec<PqBatchItem> = (0..16).map(make_signed_item).collect();
        let prev_root = *blake3::hash(b"prev-state-root-v1").as_bytes();
        let next_root = *blake3::hash(b"next-state-root-v1").as_bytes();

        let receipt = verify_and_fold(prev_root, next_root, &items).expect("fold should succeed");
        assert!(verify_fold_receipt(&receipt), "STARK receipt must verify");

        let metrics = receipt.compression_metrics();
        assert_eq!(metrics.batch_size, 16);
        assert_eq!(metrics.raw_signatures_bytes, 16 * ML_DSA_65_SIG_LEN);
        assert_eq!(metrics.raw_public_keys_bytes, 16 * ML_DSA_65_PK_LEN);
        assert!(
            metrics.stark_proof_bytes < metrics.raw_signatures_bytes,
            "STARK proof ({} B) must be smaller than 16 raw ML-DSA-65 signatures ({} B)",
            metrics.stark_proof_bytes,
            metrics.raw_signatures_bytes
        );
        assert!(metrics.sig_compression_ratio > 1.5);
        println!(
            "PQ-Fold N=16 metrics: raw_sigs={} B, raw_pks={} B, stark_proof={} B, sig_savings={} B, sig_ratio={:.2}x, total_auth_ratio={:.2}x",
            metrics.raw_signatures_bytes,
            metrics.raw_public_keys_bytes,
            metrics.stark_proof_bytes,
            metrics.sig_savings_bytes,
            metrics.sig_compression_ratio,
            metrics.total_auth_compression_ratio
        );
    }

    #[test]
    fn fold_and_verify_64_real_mldsa65_signatures_high_compression() {
        let items: Vec<PqBatchItem> = (0..64).map(make_signed_item).collect();
        let prev_root = *blake3::hash(b"prev-state-root-64").as_bytes();
        let next_root = *blake3::hash(b"next-state-root-64").as_bytes();

        let receipt =
            verify_and_fold(prev_root, next_root, &items).expect("fold 64 should succeed");
        assert!(verify_fold_receipt(&receipt));

        let metrics = receipt.compression_metrics();
        assert_eq!(metrics.raw_signatures_bytes, 64 * ML_DSA_65_SIG_LEN);
        assert!(
            metrics.sig_compression_ratio > 5.0,
            "expected >5x signature compression at N=64, got {:.2}x (proof={} B)",
            metrics.sig_compression_ratio,
            metrics.stark_proof_bytes
        );
        println!(
            "PQ-Fold N=64 metrics: raw_sigs={} B, raw_pks={} B, stark_proof={} B, sig_savings={} B, sig_ratio={:.2}x, total_auth_ratio={:.2}x",
            metrics.raw_signatures_bytes,
            metrics.raw_public_keys_bytes,
            metrics.stark_proof_bytes,
            metrics.sig_savings_bytes,
            metrics.sig_compression_ratio,
            metrics.total_auth_compression_ratio
        );
    }

    #[test]
    fn single_bit_flipped_signature_is_rejected() {
        let mut items: Vec<PqBatchItem> = (0..16).map(make_signed_item).collect();
        items[7].ml_dsa_65_sig[42] ^= 0x01;

        let prev_root = [1u8; 32];
        let next_root = [2u8; 32];
        let err = verify_and_fold(prev_root, next_root, &items).unwrap_err();
        assert_eq!(err, PqFoldError::InvalidSignature { index: 7 });
    }

    #[test]
    fn tampered_stark_proof_and_tampered_roots_are_rejected() {
        let items: Vec<PqBatchItem> = (0..16).map(make_signed_item).collect();
        let prev_root = [10u8; 32];
        let next_root = [20u8; 32];

        let receipt = verify_and_fold(prev_root, next_root, &items).expect("fold should succeed");
        assert!(verify_fold_receipt(&receipt));

        // 1. Flip a byte inside the STARK proof bytes
        let mut bad_proof = receipt.clone();
        let mid = bad_proof.proof.stark_bytes.len() / 2;
        bad_proof.proof.stark_bytes[mid] ^= 0x80;
        assert!(!verify_fold_receipt(&bad_proof));

        // 2. Tamper next_state_root
        let mut bad_next_root = receipt.clone();
        bad_next_root.next_state_root[0] ^= 0x01;
        assert!(!verify_fold_receipt(&bad_next_root));

        // 3. Tamper prev_state_root
        let mut bad_prev_root = receipt.clone();
        bad_prev_root.prev_state_root[31] ^= 0x01;
        assert!(!verify_fold_receipt(&bad_prev_root));

        // 4. Tamper batch_merkle_root
        let mut bad_merkle = receipt.clone();
        bad_merkle.batch_merkle_root[15] ^= 0x01;
        assert!(!verify_fold_receipt(&bad_merkle));

        // 5. Tamper batch_len
        let mut bad_len = receipt.clone();
        bad_len.batch_len += 1;
        assert!(!verify_fold_receipt(&bad_len));

        // 6. Tamper final_fold_lo
        let mut bad_fold = receipt.clone();
        bad_fold.final_fold_lo ^= 1;
        assert!(!verify_fold_receipt(&bad_fold));
    }

    #[test]
    fn dos_bounds_empty_oversized_and_bad_lengths_are_rejected() {
        // Empty batch
        assert_eq!(verify_batch(&[]).unwrap_err(), PqFoldError::EmptyBatch);

        // Oversized batch (> MAX_BATCH_SIGS)
        let sample = make_signed_item(0);
        let oversized: Vec<PqBatchItem> = vec![sample.clone(); MAX_BATCH_SIGS + 1];
        assert_eq!(
            verify_batch(&oversized).unwrap_err(),
            PqFoldError::BatchTooLarge {
                count: MAX_BATCH_SIGS + 1,
                max: MAX_BATCH_SIGS,
            }
        );

        // Bad public key length
        let mut bad_pk = sample.clone();
        bad_pk.public_key.pop();
        assert_eq!(
            verify_batch(&[bad_pk]).unwrap_err(),
            PqFoldError::InvalidPublicKeyLength {
                index: 0,
                got: ML_DSA_65_PK_LEN - 1,
                expected: ML_DSA_65_PK_LEN,
            }
        );

        // Bad signature length
        let mut bad_sig = sample.clone();
        bad_sig.ml_dsa_65_sig.push(0);
        assert_eq!(
            verify_batch(&[bad_sig]).unwrap_err(),
            PqFoldError::InvalidSignatureLength {
                index: 0,
                got: ML_DSA_65_SIG_LEN + 1,
                expected: ML_DSA_65_SIG_LEN,
            }
        );

        // Signer hash mismatch
        let mut bad_hash = sample;
        bad_hash.signer_pk_hash[0] ^= 0xff;
        assert_eq!(
            verify_batch(&[bad_hash]).unwrap_err(),
            PqFoldError::SignerHashMismatch { index: 0 }
        );
    }
}
