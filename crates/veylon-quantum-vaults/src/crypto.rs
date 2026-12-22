//! Post-quantum cryptographic primitives for Veylon Quantum Vaults:
//! - Primary key: FIPS 204 ML-DSA-65 (lattice-based)
//! - Emergency recovery key: FIPS 205 SLH-DSA-SHAKE-128s (stateless hash-based)
//! - Commitments & hashlocks: domain-separated BLAKE3

use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as MlKeyGen, SerDes as MlSerDes, Signer as MlSigner, Verifier as MlVerifier,
};
use fips205::slh_dsa_shake_128s as slh;
use fips205::traits::{
    KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
use zeroize::Zeroize;

/// Canonical 32-byte BLAKE3 hash / identifier.
pub type Hash32 = [u8; 32];

/// ML-DSA-65 public key length in bytes (1952).
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
/// ML-DSA-65 signature length in bytes (3309).
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
/// SLH-DSA-SHAKE-128s public key length in bytes (32).
pub const SLHDSA_PK_LEN: usize = slh::PK_LEN;
/// SLH-DSA-SHAKE-128s signature length in bytes (7856).
pub const SLHDSA_SIG_LEN: usize = slh::SIG_LEN;

const VAULT_CTX: &[u8] = b"Veylon/Vault/v1";

/// ML-DSA-65 signing keypair for routine vault operations.
pub struct MlDsaKeypair {
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
}

impl MlDsaKeypair {
    /// Deterministically derive an ML-DSA-65 keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            sk,
            pk: pk.into_bytes().to_vec(),
        }
    }

    /// Raw ML-DSA-65 public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Sign a domain-separated message using ML-DSA-65.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk
            .try_sign(msg, VAULT_CTX)
            .expect("ML-DSA-65 signing failed")
            .to_vec()
    }
}

/// SLH-DSA-SHAKE-128s stateless hash-based keypair for offline emergency recovery.
pub struct SlhDsaKeypair {
    sk: Box<slh::PrivateKey>,
    pk: Vec<u8>,
}

impl SlhDsaKeypair {
    /// Deterministically derive an SLH-DSA-SHAKE-128s keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let derive_part = |domain: &str| -> [u8; slh::N] {
            let mut full = blake3::derive_key(domain, seed);
            let mut out = [0u8; slh::N];
            out.copy_from_slice(&full[..slh::N]);
            full.zeroize();
            out
        };
        let mut sk_seed = derive_part("veylon.vault.slh.sk_seed.v1");
        let mut sk_prf = derive_part("veylon.vault.slh.sk_prf.v1");
        let mut pk_seed = derive_part("veylon.vault.slh.pk_seed.v1");
        let (pk, sk) = slh::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        sk_seed.zeroize();
        sk_prf.zeroize();
        pk_seed.zeroize();
        Self {
            sk: Box::new(sk),
            pk: pk.into_bytes().to_vec(),
        }
    }

    /// Raw SLH-DSA-SHAKE-128s public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Sign a domain-separated message using SLH-DSA-SHAKE-128s.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk
            .try_sign(msg, VAULT_CTX, true)
            .expect("SLH-DSA signing failed")
            .to_vec()
    }
}

/// Verify an ML-DSA-65 signature. Never panics on malformed input.
pub fn verify_mldsa65(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pka) = <[u8; MLDSA65_PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(siga) = <[u8; MLDSA65_SIG_LEN]>::try_from(sig) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pka) else {
        return false;
    };
    pk.verify(msg, &siga, VAULT_CTX)
}

/// Verify an SLH-DSA-SHAKE-128s signature. Never panics on malformed input.
pub fn verify_slh_dsa(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pka) = <[u8; SLHDSA_PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(siga) = <[u8; SLHDSA_SIG_LEN]>::try_from(sig) else {
        return false;
    };
    let Ok(pk) = slh::PublicKey::try_from_bytes(pka) else {
        return false;
    };
    pk.verify(msg, &siga, VAULT_CTX)
}

/// Compute the pre-commitment hash of an offline SLH-DSA recovery public key.
pub fn slh_pubkey_commitment(slh_pk: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.slh_commit.v1");
    h.update(slh_pk);
    *h.finalize().as_bytes()
}

/// Derive a deterministic vault ID from primary public key, SLH-DSA recovery commitment, and salt.
pub fn derive_vault_id(primary_mldsa_pk: &[u8], slh_commitment: &Hash32, salt: u64) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.id.v1");
    h.update(primary_mldsa_pk);
    h.update(slh_commitment);
    h.update(&salt.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Compute a domain-separated BLAKE3 hashlock for an `AtomicHtlcIntent`.
pub fn htlc_hashlock(preimage: &[u8]) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"veylon.vault.htlc.preimage.v1");
    h.update(preimage);
    *h.finalize().as_bytes()
}
