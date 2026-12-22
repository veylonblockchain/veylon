//! ML-DSA-65 (FIPS 204) wrapper.
use crate::hash::random32;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

pub const PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
pub const SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309
/// FIPS 204 context string (domain separation for the whole protocol).
const CTX: &[u8] = b"Veylon/v0";

pub struct SigningKey {
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
}

impl SigningKey {
    /// Deterministic key generation from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal(xi)).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        SigningKey { sk, pk: pk.into_bytes().to_vec() }
    }
    pub fn generate() -> Self {
        Self::from_seed(&random32())
    }
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }
    /// Hedged (randomised) signing using the OS RNG.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk.try_sign(msg, CTX).expect("ML-DSA-65 signing failed").to_vec()
    }
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pka) = <[u8; PK_LEN]>::try_from(pk) else { return false };
    let Ok(siga) = <[u8; SIG_LEN]>::try_from(sig) else { return false };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pka) else { return false };
    pk.verify(msg, &siga, CTX)
}
