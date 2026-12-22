//! ML-KEM-768 (FIPS 203) wrapper used for note encryption.
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};

pub const EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
pub const CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
pub const DK_LEN: usize = ml_kem_768::DK_LEN; // 2400

#[derive(Clone)]
pub struct KemKeypair {
    pub ek: Vec<u8>,
    dk: ml_kem_768::DecapsKey,
}

impl KemKeypair {
    pub fn from_seed(d: [u8; 32], z: [u8; 32]) -> Self {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        KemKeypair { ek: ek.into_bytes().to_vec(), dk }
    }
    pub fn dk_bytes(&self) -> Vec<u8> {
        self.dk.clone().into_bytes().to_vec()
    }
    pub fn from_bytes(ek: Vec<u8>, dk: &[u8]) -> Option<Self> {
        let a = <[u8; DK_LEN]>::try_from(dk).ok()?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(a).ok()?;
        Some(KemKeypair { ek, dk })
    }
    pub fn decaps(&self, ct: &[u8]) -> Option<[u8; 32]> {
        let a = <[u8; CT_LEN]>::try_from(ct).ok()?;
        let ct = ml_kem_768::CipherText::try_from_bytes(a).ok()?;
        self.dk.try_decaps(&ct).ok().map(|s| s.into_bytes())
    }
}

/// Encapsulate to a recipient's encapsulation key. Returns (shared secret, ciphertext).
pub fn encaps(ek: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let a = <[u8; EK_LEN]>::try_from(ek).ok()?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(a).ok()?;
    let (ss, ct) = ek.try_encaps().ok()?;
    Some((ss.into_bytes(), ct.into_bytes().to_vec()))
}

/// Deterministic encapsulation (FIPS 203 ML-KEM.Encaps with caller-provided randomness `m`).
/// Used ONLY for pool coinbase outputs, which every share-chain member must be able to recompute
/// bit-for-bit; ordinary payments use `encaps` (fresh OS randomness).
pub fn encaps_from_seed(ek: &[u8], seed: &[u8; 32]) -> Option<([u8; 32], Vec<u8>)> {
    let a = <[u8; EK_LEN]>::try_from(ek).ok()?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(a).ok()?;
    let (ss, ct) = ek.encaps_from_seed(seed);
    Some((ss.into_bytes(), ct.into_bytes().to_vec()))
}
