//! Crypto-agility: every key / signature / hash / proof carries a 1-byte algorithm ID, so the
//! protocol can add new NIST algorithms (and retire old ones) by miner-signalled activation
//! without changing the meaning of anything already on chain. See docs/CRYPTO_AGILITY.md.
//!
//! Implemented here: the registry, the tagged-signature wire format, ML-DSA-65 (FIPS 204) and
//! SLH-DSA-SHAKE-128s (FIPS 205, hash-based backup) signing/verifying, and hybrid signatures
//! (both schemes must verify). Consensus decides *which* IDs are allowed at a given height
//! (`veylon_types::alg_policy`). FN-DSA (Falcon, FIPS 206 draft) is reserved, not implemented.
use crate::hash::random32;
use crate::mldsa;
use fips205::slh_dsa_shake_128s as slh;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};

/// Registered algorithm IDs. Numbers are permanent: an ID is never reused for another algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum AlgId {
    // --- signatures 0x01..0x3f
    MlDsa65 = 0x01,
    SlhDsaShake128s = 0x02,
    /// reserved for FN-DSA-512 (Falcon) once FIPS 206 is final and an audited crate exists
    FnDsa512 = 0x03,
    /// hybrid: ML-DSA-65 AND SLH-DSA-SHAKE-128s (lattice + hash-based: two math families)
    HybridMlDsa65SlhDsa128s = 0x20,
    // --- KEMs 0x40..0x5f
    MlKem768 = 0x40,
    MlKem1024 = 0x41,
    // --- hashes 0x60..0x7f
    Blake3 = 0x60,
    Sha3_256 = 0x61,
    // --- PoW 0x80..0x9f
    PowArgon2idCpu = 0x80,
    PowArgon2dGpu = 0x81,
    // --- proofs 0xa0..0xbf
    ProofPlaceholderV0 = 0xa0,
    /// Winterfell STARK (hash-based, PQ), crates/veylon-proof/src/stark.rs
    ProofStarkV1 = 0xa1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Signature,
    Kem,
    Hash,
    Pow,
    Proof,
}

pub struct AlgInfo {
    pub id: AlgId,
    pub name: &'static str,
    pub kind: Kind,
    /// standard it comes from
    pub standard: &'static str,
    /// implemented in this build
    pub implemented: bool,
    /// active from genesis (others need a signalled activation)
    pub genesis: bool,
    pub pk_len: usize,
    pub sig_len: usize,
}

pub const REGISTRY: &[AlgInfo] = &[
    AlgInfo { id: AlgId::MlDsa65, name: "ML-DSA-65", kind: Kind::Signature, standard: "NIST FIPS 204", implemented: true, genesis: true, pk_len: mldsa::PK_LEN, sig_len: mldsa::SIG_LEN },
    AlgInfo { id: AlgId::SlhDsaShake128s, name: "SLH-DSA-SHAKE-128s", kind: Kind::Signature, standard: "NIST FIPS 205", implemented: true, genesis: false, pk_len: slh::PK_LEN, sig_len: slh::SIG_LEN },
    AlgInfo { id: AlgId::FnDsa512, name: "FN-DSA-512 (Falcon)", kind: Kind::Signature, standard: "NIST FIPS 206 (draft)", implemented: false, genesis: false, pk_len: 897, sig_len: 666 },
    AlgInfo { id: AlgId::HybridMlDsa65SlhDsa128s, name: "Hybrid ML-DSA-65 + SLH-DSA-SHAKE-128s", kind: Kind::Signature, standard: "FIPS 204 + FIPS 205", implemented: true, genesis: false, pk_len: mldsa::PK_LEN + slh::PK_LEN, sig_len: mldsa::SIG_LEN + slh::SIG_LEN },
    AlgInfo { id: AlgId::MlKem768, name: "ML-KEM-768", kind: Kind::Kem, standard: "NIST FIPS 203", implemented: true, genesis: true, pk_len: 1184, sig_len: 0 },
    AlgInfo { id: AlgId::MlKem1024, name: "ML-KEM-1024", kind: Kind::Kem, standard: "NIST FIPS 203", implemented: false, genesis: false, pk_len: 1568, sig_len: 0 },
    AlgInfo { id: AlgId::Blake3, name: "BLAKE3", kind: Kind::Hash, standard: "BLAKE3 spec", implemented: true, genesis: true, pk_len: 0, sig_len: 0 },
    AlgInfo { id: AlgId::Sha3_256, name: "SHA3-256", kind: Kind::Hash, standard: "NIST FIPS 202", implemented: false, genesis: false, pk_len: 0, sig_len: 0 },
    AlgInfo { id: AlgId::PowArgon2idCpu, name: "qv-argon2id-cpu", kind: Kind::Pow, standard: "RFC 9106 (Argon2)", implemented: true, genesis: true, pk_len: 0, sig_len: 0 },
    AlgInfo { id: AlgId::PowArgon2dGpu, name: "qv-argon2d-gpu", kind: Kind::Pow, standard: "RFC 9106 (Argon2)", implemented: true, genesis: true, pk_len: 0, sig_len: 0 },
    AlgInfo { id: AlgId::ProofPlaceholderV0, name: "placeholder-unsound-v0 (removed in T5)", kind: Kind::Proof, standard: "none (prototype)", implemented: false, genesis: true, pk_len: 0, sig_len: 0 },
    AlgInfo { id: AlgId::ProofStarkV1, name: "veylon-stark-v1-rp128", kind: Kind::Proof, standard: "Winterfell STARK (FRI + BLAKE3, no trusted setup)", implemented: true, genesis: false, pk_len: 0, sig_len: 0 },
];

impl AlgId {
    pub fn from_u8(b: u8) -> Option<AlgId> {
        REGISTRY.iter().map(|a| a.id).find(|a| *a as u8 == b)
    }
    pub fn info(self) -> &'static AlgInfo {
        REGISTRY.iter().find(|a| a.id == self).expect("every AlgId is registered")
    }
}

/// A signature/public key on the wire: `[alg_id][bytes...]`.
pub fn tag(alg: AlgId, bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(alg as u8);
    v.extend_from_slice(bytes);
    v
}

/// Split a tagged blob; unknown IDs -> None (a node never guesses).
pub fn untag(b: &[u8]) -> Option<(AlgId, &[u8])> {
    let (&first, rest) = b.split_first()?;
    Some((AlgId::from_u8(first)?, rest))
}

/// A signing key for any implemented signature algorithm.
pub enum AnySigningKey {
    MlDsa65(mldsa::SigningKey),
    SlhDsa128s(Box<slh::PrivateKey>, Vec<u8>),
    Hybrid(mldsa::SigningKey, Box<slh::PrivateKey>, Vec<u8>),
}

fn slh_from_seed(seed: &[u8; 32]) -> (slh::PrivateKey, Vec<u8>) {
    let k = |d: &str| -> [u8; slh::N] {
        let h = blake3::derive_key(d, seed);
        h[..slh::N].try_into().unwrap()
    };
    let (pk, sk) = slh::KG::keygen_from_seed(&k("Veylon slh sk_seed"), &k("Veylon slh sk_prf"), &k("Veylon slh pk_seed"));
    (sk, pk.into_bytes().to_vec())
}

const CTX: &[u8] = b"Veylon/v0";

impl AnySigningKey {
    /// Deterministic from a 32-byte seed (each scheme gets a domain-separated sub-seed).
    pub fn from_seed(alg: AlgId, seed: &[u8; 32]) -> Result<Self, String> {
        let sub = |d: &str| blake3::derive_key(d, seed);
        match alg {
            AlgId::MlDsa65 => Ok(Self::MlDsa65(mldsa::SigningKey::from_seed(seed))),
            AlgId::SlhDsaShake128s => {
                let (sk, pk) = slh_from_seed(seed);
                Ok(Self::SlhDsa128s(Box::new(sk), pk))
            }
            AlgId::HybridMlDsa65SlhDsa128s => {
                let (sk, pk) = slh_from_seed(&sub("Veylon hybrid slh"));
                Ok(Self::Hybrid(mldsa::SigningKey::from_seed(&sub("Veylon hybrid mldsa")), Box::new(sk), pk))
            }
            other => Err(format!("{} is not an implemented signature algorithm", other.info().name)),
        }
    }
    pub fn generate(alg: AlgId) -> Result<Self, String> {
        Self::from_seed(alg, &random32())
    }
    pub fn alg(&self) -> AlgId {
        match self {
            Self::MlDsa65(_) => AlgId::MlDsa65,
            Self::SlhDsa128s(..) => AlgId::SlhDsaShake128s,
            Self::Hybrid(..) => AlgId::HybridMlDsa65SlhDsa128s,
        }
    }
    /// Tagged public key.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlDsa65(k) => tag(AlgId::MlDsa65, k.public_key()),
            Self::SlhDsa128s(_, pk) => tag(AlgId::SlhDsaShake128s, pk),
            Self::Hybrid(a, _, pk) => tag(AlgId::HybridMlDsa65SlhDsa128s, &[a.public_key(), pk.as_slice()].concat()),
        }
    }
    /// Tagged signature.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let slh_sign = |sk: &slh::PrivateKey| sk.try_sign(msg, CTX, true).expect("SLH-DSA signing failed").to_vec();
        match self {
            Self::MlDsa65(k) => tag(AlgId::MlDsa65, &k.sign(msg)),
            Self::SlhDsa128s(sk, _) => tag(AlgId::SlhDsaShake128s, &slh_sign(sk)),
            Self::Hybrid(a, sk, _) => tag(AlgId::HybridMlDsa65SlhDsa128s, &[a.sign(msg), slh_sign(sk)].concat()),
        }
    }
}

fn slh_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pka) = <[u8; slh::PK_LEN]>::try_from(pk) else { return false };
    let Ok(siga) = <[u8; slh::SIG_LEN]>::try_from(sig) else { return false };
    let Ok(pk) = slh::PublicKey::try_from_bytes(pka) else { return false };
    pk.verify(msg, &siga, CTX)
}

/// Verify a tagged signature against a tagged public key. The two tags must match, the ID must
/// be one this build implements, and `allowed` (the consensus policy at this height) must say yes.
/// Never panics on malformed input.
pub fn verify_tagged(pk: &[u8], msg: &[u8], sig: &[u8], allowed: impl Fn(AlgId) -> bool) -> bool {
    let (Some((pa, pk)), Some((sa, sig))) = (untag(pk), untag(sig)) else { return false };
    if pa != sa || !allowed(pa) {
        return false;
    }
    match pa {
        AlgId::MlDsa65 => mldsa::verify(pk, msg, sig),
        AlgId::SlhDsaShake128s => slh_verify(pk, msg, sig),
        AlgId::HybridMlDsa65SlhDsa128s => {
            if pk.len() != mldsa::PK_LEN + slh::PK_LEN || sig.len() != mldsa::SIG_LEN + slh::SIG_LEN {
                return false;
            }
            // BOTH must verify: forging needs breaking lattices AND hash functions
            mldsa::verify(&pk[..mldsa::PK_LEN], msg, &sig[..mldsa::SIG_LEN]) && slh_verify(&pk[mldsa::PK_LEN..], msg, &sig[mldsa::SIG_LEN..])
        }
        _ => false,
    }
}

/// Transaction-level verification: accepts a *tagged* key/signature (`[id][bytes]`) or the
/// *legacy untagged* ML-DSA-65 encoding (raw 1952-byte pk + 3309-byte sig, which implicitly means
/// ID 0x01; kept valid forever for backward compatibility). Returns the algorithm used.
pub fn verify_any(pk: &[u8], msg: &[u8], sig: &[u8], allowed: impl Fn(AlgId) -> bool) -> Option<AlgId> {
    if pk.len() == mldsa::PK_LEN && sig.len() == mldsa::SIG_LEN {
        return (allowed(AlgId::MlDsa65) && mldsa::verify(pk, msg, sig)).then_some(AlgId::MlDsa65);
    }
    let (alg, _) = untag(pk)?;
    verify_tagged(pk, msg, sig, allowed).then_some(alg)
}

/// Algorithm of a (tagged or legacy) public key, None if unknown/malformed.
pub fn key_alg(pk: &[u8]) -> Option<AlgId> {
    if pk.len() == mldsa::PK_LEN {
        return Some(AlgId::MlDsa65);
    }
    let (a, rest) = untag(pk)?;
    (a.info().kind == Kind::Signature && rest.len() == a.info().pk_len).then_some(a)
}

/// The account key for `alg` derived from a wallet seed. ML-DSA-65 keeps the original (v0)
/// derivation so existing accounts are unchanged; new algorithms get their own domain.
pub fn account_key_from_wallet_seed(alg: AlgId, wallet_seed: &[u8; 32]) -> Result<AnySigningKey, String> {
    let label = match alg {
        AlgId::MlDsa65 => "veylon.key.account.mldsa65.v0".to_string(),
        a => format!("veylon.key.account.alg{:02x}.v1", a as u8),
    };
    AnySigningKey::from_seed(alg, &blake3::derive_key(&label, wallet_seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_unique_and_roundtrip() {
        let mut seen = std::collections::HashSet::new();
        for a in REGISTRY {
            assert!(seen.insert(a.id as u8), "duplicate id {:?}", a.id);
            assert_eq!(AlgId::from_u8(a.id as u8), Some(a.id));
        }
        assert_eq!(AlgId::from_u8(0xff), None);
        assert_eq!(untag(&[0xff, 1, 2]), None);
        assert_eq!(untag(&[]), None);
    }

    #[test]
    fn every_signature_alg_signs_and_verifies() {
        let all = |_| true;
        for alg in [AlgId::MlDsa65, AlgId::SlhDsaShake128s, AlgId::HybridMlDsa65SlhDsa128s] {
            let k = AnySigningKey::from_seed(alg, &[7u8; 32]).unwrap();
            assert_eq!(k.alg(), alg);
            let pk = k.public_key();
            let sig = k.sign(b"move funds to new key");
            assert_eq!(pk.len(), 1 + alg.info().pk_len);
            assert_eq!(sig.len(), 1 + alg.info().sig_len);
            assert!(verify_tagged(&pk, b"move funds to new key", &sig, all));
            assert!(!verify_tagged(&pk, b"other", &sig, all));
            // policy can refuse a not-yet-activated / sunset algorithm
            assert!(!verify_tagged(&pk, b"move funds to new key", &sig, |a| a != alg));
            // deterministic key derivation
            assert_eq!(AnySigningKey::from_seed(alg, &[7u8; 32]).unwrap().public_key(), pk);
        }
        assert!(AnySigningKey::from_seed(AlgId::FnDsa512, &[0; 32]).is_err());
    }

    #[test]
    fn hybrid_needs_both_halves_and_tags_must_match() {
        let h = AnySigningKey::from_seed(AlgId::HybridMlDsa65SlhDsa128s, &[1; 32]).unwrap();
        let pk = h.public_key();
        let mut sig = h.sign(b"m");
        // corrupt only the SLH-DSA half -> rejected even though ML-DSA half is valid
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert!(!verify_tagged(&pk, b"m", &sig, |_| true));
        // corrupt only the ML-DSA half
        let mut sig2 = h.sign(b"m");
        sig2[5] ^= 1;
        assert!(!verify_tagged(&pk, b"m", &sig2, |_| true));
        // an ML-DSA sig cannot be passed off under a hybrid key (tag mismatch)
        let m = AnySigningKey::from_seed(AlgId::MlDsa65, &[1; 32]).unwrap();
        assert!(!verify_tagged(&pk, b"m", &m.sign(b"m"), |_| true));
        // truncated garbage never panics
        assert!(!verify_tagged(&pk, b"m", &sig[..10], |_| true));
        assert!(!verify_tagged(&[], b"m", &[], |_| true));
    }

    #[test]
    fn legacy_untagged_mldsa_still_verifies() {
        let k = mldsa::SigningKey::from_seed(&[4; 32]);
        let sig = k.sign(b"old tx");
        assert_eq!(verify_any(k.public_key(), b"old tx", &sig, |_| true), Some(AlgId::MlDsa65));
        assert_eq!(verify_any(k.public_key(), b"old tx", &sig, |a| a != AlgId::MlDsa65), None);
        assert_eq!(key_alg(k.public_key()), Some(AlgId::MlDsa65));
        let t = AnySigningKey::from_seed(AlgId::SlhDsaShake128s, &[4; 32]).unwrap();
        assert_eq!(key_alg(&t.public_key()), Some(AlgId::SlhDsaShake128s));
        assert_eq!(verify_any(&t.public_key(), b"x", &t.sign(b"x"), |_| true), Some(AlgId::SlhDsaShake128s));
        assert_eq!(key_alg(&[0x02, 1, 2]), None);
    }
}
