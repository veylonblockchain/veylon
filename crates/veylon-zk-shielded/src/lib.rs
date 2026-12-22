//! Veylon v3-zk shielded privacy envelope, domain separation, and state-trie ledger.
//!
//! # Honest Cryptographic Scope
//! - **Proven & Tested Locally:**
//!   - Domain-separated BLAKE3 note commitments, nullifiers, and binding-key hashes
//!     preventing cross-network replay (Mainnet vs Testnet vs Devnet).
//!   - OS-randomized witness blinding (`BlindedValueCommitment`, `BlindedConservationProof`)
//!     with strict `u128` checked value conservation and 62-bit range caps.
//!   - Full end-to-end integration with `veylon-proof::StarkZkProofSystem`
//!     (`"veylon-stark-v3-zk"`, Winterfell FRI + BLAKE3 STARK with AIR-level witness masking).
//!   - Strict DoS payload/arity bounds and atomic `BinaryStateTrie` nullifier/commitment tracking.
//! - **Requires External Human Audit Before Mainnet Consensus Activation:**
//!   - Formal peer-reviewed HVZK security proof of the Winterfell 0.13 AIR masking scheme
//!     in `veylon-proof::stark_zk`.
//!   - Constant-time / side-channel hardening review across proving paths.
//!   - Mainnet QIP governance activation (consensus currently uses `veylon-stark-v2-rp128`).
#![forbid(unsafe_code)]

pub mod commitment;
pub mod domain;
pub mod envelope;
pub mod error;
pub mod ledger;

pub use commitment::{
    check_value_conservation, sample_blinding, BlindedConservationProof, BlindedValueCommitment,
    TranscriptContext, ValueOpening, MAX_SHIELDED_VALUE,
};
pub use domain::{
    derive_domain_binding_pk_hash, derive_domain_note_commitment, derive_domain_nullifier,
    NetworkDomain,
};
pub use envelope::{
    ProofMode, ShieldedEnvelopeV3, ENVELOPE_VERSION_V3, MAX_BINDING_PK_BYTES, MAX_ENVELOPE_BYTES,
    MAX_INPUTS, MAX_OUTPUTS, MAX_STARK_PROOF_BYTES,
};
pub use error::ShieldedError;
pub use ledger::{nullifier_state_key, output_cm_state_key, ShieldedPoolLedger};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blinded_value_commitments_are_randomized_and_open_cleanly() {
        let (c1, o1) = BlindedValueCommitment::commit_random(&NetworkDomain::Mainnet, 500).unwrap();
        let (c2, o2) = BlindedValueCommitment::commit_random(&NetworkDomain::Mainnet, 500).unwrap();
        assert_ne!(
            c1, c2,
            "identical values must produce distinct blinded commitments"
        );
        assert!(c1.verify_opening(&NetworkDomain::Mainnet, &o1));
        assert!(c2.verify_opening(&NetworkDomain::Mainnet, &o2));
        // Wrong domain fails opening
        assert!(!c1.verify_opening(&NetworkDomain::Testnet, &o1));
    }

    #[test]
    fn domain_nullifiers_differ_across_networks() {
        let nk = [0x11u8; 32];
        let rho = [0x22u8; 32];
        let cm = [0x33u8; 32];
        let nf_main = derive_domain_nullifier(&NetworkDomain::Mainnet, &nk, &rho, &cm);
        let nf_test = derive_domain_nullifier(&NetworkDomain::Testnet, &nk, &rho, &cm);
        let nf_dev = derive_domain_nullifier(&NetworkDomain::Devnet, &nk, &rho, &cm);
        assert_ne!(nf_main, nf_test);
        assert_ne!(nf_main, nf_dev);
        assert_ne!(nf_test, nf_dev);
    }
}
