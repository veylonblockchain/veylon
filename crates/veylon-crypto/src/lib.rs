//! Veylon cryptographic primitives.
//!
//! * ML-DSA-65 (FIPS 204) signatures via the `fips204` crate.
//! * ML-KEM-768 (FIPS 203) key encapsulation via the `fips203` crate (note encryption).
//! * BLAKE3 (domain-separated) for nullifiers, Merkle nodes and key derivation.
//! * Rescue-Prime over the 128-bit STARK field for v1 note commitments (STARK-provable).
//! * ChaCha20-Poly1305 AEAD for note payloads.
//!
//! PROTOTYPE: not audited. Constant-time behaviour, zeroization of all secrets and
//! side-channel resistance have NOT been reviewed.

pub mod agility;
pub mod hash;
pub mod kem;
pub mod keys;
pub mod merkle;
pub mod mldsa;
pub mod note;
pub mod rescue;
pub mod serde_hex;
pub mod tree;

pub use hash::{hash, H256};
