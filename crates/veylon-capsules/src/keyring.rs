//! Multi-Recipient `ML-KEM-768` Keyring Envelope with `ML-DSA-65` Owner Authentication.
//!
//! Enables instant sharing and revocation of private Veylon Capsules across multiple recipients
//! without re-uploading or re-encoding a single Reed-Solomon shard.
//!
//! - Recipient identities are blinded into 32-byte tags via
//!   `BLAKE3("Veylon/KeyringRecipient/v1" || recipient_identity)` so recipient handles or public
//!   keys are never exposed in plaintext.
//! - Each recipient entry wraps the 32-byte Capsule content key using real FIPS 203 `ML-KEM-768`
//!   encapsulation + domain-separated BLAKE3 KDF + ChaCha20-Poly1305 AEAD.
//! - The entire keyring metadata and sorted recipient table are signed by the Capsule owner's
//!   real FIPS 204 `ML-DSA-65` key to prevent tampering or recipient-list substitution.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CapsuleError;
use crate::manifest::{Hash, WRAPPED_CONTENT_KEY_LEN};

/// Current `PqKeyring` format version.
pub const PQ_KEYRING_VERSION: u32 = 1;

const CTX_RECIPIENT_TAG: &str = "Veylon/KeyringRecipient/v1";
const CTX_KEYRING_WRAP_KEY: &str = "Veylon/KeyringWrapKey/v1";
const CTX_KEYRING_AAD: &str = "Veylon/KeyringAad/v1";
const CTX_KEYRING_SIGN_DIGEST: &str = "Veylon/KeyringSignDigest/v1";
const CTX_KEYRING_HASH: &str = "Veylon/KeyringHash/v1";
const DSA_CTX_KEYRING: &[u8] = b"Veylon/Keyring/v1";

/// Compute the blinded 32-byte recipient tag from a recipient handle (e.g. `vey1@...`) or public key.
pub fn compute_recipient_tag(recipient_identity: &[u8]) -> Hash {
    blake3::derive_key(CTX_RECIPIENT_TAG, recipient_identity)
}

/// FIPS 204 `ML-DSA-65` signing keypair for authenticating `PqKeyring` envelopes and `VeyFS` authors.
pub struct MlDsaKeypair {
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
}

impl MlDsaKeypair {
    /// Generate a fresh `ML-DSA-65` keypair from OS cryptographic randomness.
    pub fn generate() -> Result<Self, CapsuleError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an `ML-DSA-65` keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            sk,
            pk: pk.into_bytes().to_vec(),
        }
    }

    /// Borrow the 1,952-byte `ML-DSA-65` public key.
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// Sign `msg` with the default keyring FIPS 204 context string.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CapsuleError> {
        self.sign_with_context(msg, DSA_CTX_KEYRING)
    }

    /// Sign `msg` with an explicit FIPS 204 context string.
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CapsuleError> {
        let sig = self
            .sk
            .try_sign(msg, ctx)
            .map_err(|e| CapsuleError::Crypto(format!("ML-DSA-65 sign failed: {e:?}")))?;
        Ok(sig.to_vec())
    }
}

/// Verify a FIPS 204 `ML-DSA-65` signature with the given context string.
pub fn verify_ml_dsa_65_with_context(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ml_dsa_65::PK_LEN]>::try_from(pk) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig) else {
        return false;
    };
    let Ok(pub_key) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pub_key.verify(msg, &sig_arr, ctx)
}

/// Verify a FIPS 204 `ML-DSA-65` signature with the default keyring context string.
pub fn verify_ml_dsa_65(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_ml_dsa_65_with_context(pk, msg, sig, DSA_CTX_KEYRING)
}

/// One recipient's wrapped content-key entry inside a `PqKeyring`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientKeyEntry {
    /// Blinded recipient identifier: `BLAKE3("Veylon/KeyringRecipient/v1" || identity)`.
    pub recipient_tag: Hash,
    /// FIPS 203 `ML-KEM-768` ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// Fresh 96-bit ChaCha20-Poly1305 nonce used to wrap the 32-byte content key.
    pub wrapped_key_nonce: [u8; 12],
    /// ChaCha20-Poly1305 ciphertext + Poly1305 tag (48 bytes).
    pub wrapped_key_ct: Vec<u8>,
}

/// Signed multi-recipient post-quantum keyring envelope for a Veylon Capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKeyring {
    /// Keyring format version (`PQ_KEYRING_VERSION`).
    pub version: u32,
    /// Target `CapsuleManifest::capsule_id` bound into every key wrap and signature.
    pub capsule_id: Hash,
    /// Monotonically increasing revision counter (incremented on every add/revoke).
    pub revision: u64,
    /// Owner's `ML-DSA-65` public key (1,952 bytes).
    pub owner_pk: Vec<u8>,
    /// Canonical recipient entries sorted strictly ascending by `recipient_tag`.
    pub entries: Vec<RecipientKeyEntry>,
    /// Owner's `ML-DSA-65` signature over `signing_digest()`.
    pub owner_signature: Vec<u8>,
}

fn derive_keyring_wrap_key(
    shared_secret: &[u8; 32],
    capsule_id: &Hash,
    recipient_tag: &Hash,
    kem_ct: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(CTX_KEYRING_WRAP_KEY);
    h.update(shared_secret);
    h.update(capsule_id);
    h.update(recipient_tag);
    h.update(kem_ct);
    Zeroizing::new(*h.finalize().as_bytes())
}

fn keyring_wrap_aad(capsule_id: &Hash, recipient_tag: &Hash) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_KEYRING_AAD);
    h.update(capsule_id);
    h.update(recipient_tag);
    *h.finalize().as_bytes()
}

impl PqKeyring {
    /// Create a new signed, initially empty `PqKeyring` bound to `capsule_id`.
    pub fn new(capsule_id: Hash, owner_signer: &MlDsaKeypair) -> Result<Self, CapsuleError> {
        let mut keyring = Self {
            version: PQ_KEYRING_VERSION,
            capsule_id,
            revision: 1,
            owner_pk: owner_signer.public_key().to_vec(),
            entries: Vec::new(),
            owner_signature: Vec::new(),
        };
        keyring.resign(owner_signer)?;
        Ok(keyring)
    }

    /// Wrap `content_key` for a recipient using real `ML-KEM-768` + `BLAKE3` KDF +
    /// `ChaCha20-Poly1305`, insert or replace their entry, bump `revision`, and re-sign
    /// with the owner's `ML-DSA-65` key.
    pub fn add_recipient(
        &mut self,
        content_key: &[u8; 32],
        recipient_tag: Hash,
        recipient_encaps_key: &[u8],
        owner_signer: &MlDsaKeypair,
    ) -> Result<(), CapsuleError> {
        self.check_owner_signer(owner_signer)?;

        let ek_arr = <[u8; ml_kem_768::EK_LEN]>::try_from(recipient_encaps_key).map_err(|_| {
            CapsuleError::Crypto(format!(
                "invalid ML-KEM-768 encaps key length {} (expected {})",
                recipient_encaps_key.len(),
                ml_kem_768::EK_LEN
            ))
        })?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 encaps key: {e:?}")))?;

        let (ss, ct) = ek
            .try_encaps()
            .map_err(|e| CapsuleError::Crypto(format!("ML-KEM-768 encaps failed: {e:?}")))?;
        let ss_bytes = Zeroizing::new(ss.into_bytes());
        let kem_ciphertext = ct.into_bytes().to_vec();

        let wrap_key =
            derive_keyring_wrap_key(&ss_bytes, &self.capsule_id, &recipient_tag, &kem_ciphertext);
        let mut wrapped_key_nonce = [0u8; 12];
        getrandom::getrandom(&mut wrapped_key_nonce)
            .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;
        let aad = keyring_wrap_aad(&self.capsule_id, &recipient_tag);

        let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
        let wrapped_key_ct = cipher
            .encrypt(
                Nonce::from_slice(&wrapped_key_nonce),
                Payload {
                    msg: content_key.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CapsuleError::Crypto("keyring content key wrap failed".to_string()))?;

        let entry = RecipientKeyEntry {
            recipient_tag,
            kem_ciphertext,
            wrapped_key_nonce,
            wrapped_key_ct,
        };

        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.recipient_tag == recipient_tag)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by(|a, b| a.recipient_tag.cmp(&b.recipient_tag));
        }

        self.revision = self.revision.saturating_add(1);
        self.resign(owner_signer)?;
        Ok(())
    }

    /// Revoke `recipient_tag` from this keyring, bump `revision`, and re-sign with the owner's
    /// `ML-DSA-65` key. Returns `Ok(true)` if an entry was removed, `Ok(false)` if not present.
    pub fn revoke_recipient(
        &mut self,
        recipient_tag: &Hash,
        owner_signer: &MlDsaKeypair,
    ) -> Result<bool, CapsuleError> {
        self.check_owner_signer(owner_signer)?;
        let before = self.entries.len();
        self.entries.retain(|e| &e.recipient_tag != recipient_tag);
        let removed = self.entries.len() != before;
        if removed {
            self.revision = self.revision.saturating_add(1);
            self.resign(owner_signer)?;
        }
        Ok(removed)
    }

    /// Number of active recipients in this keyring.
    pub fn recipient_count(&self) -> usize {
        self.entries.len()
    }

    /// Check whether `recipient_tag` currently has an entry in this keyring.
    pub fn has_recipient(&self, recipient_tag: &Hash) -> bool {
        self.entries
            .binary_search_by(|e| e.recipient_tag.cmp(recipient_tag))
            .is_ok()
    }

    /// Compute the canonical domain-separated BLAKE3 digest covered by `owner_signature`.
    pub fn signing_digest(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_KEYRING_SIGN_DIGEST);
        h.update(&self.version.to_le_bytes());
        h.update(&self.capsule_id);
        h.update(&self.revision.to_le_bytes());
        h.update(&(self.owner_pk.len() as u32).to_le_bytes());
        h.update(&self.owner_pk);
        h.update(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            h.update(&entry.recipient_tag);
            h.update(&(entry.kem_ciphertext.len() as u32).to_le_bytes());
            h.update(&entry.kem_ciphertext);
            h.update(&entry.wrapped_key_nonce);
            h.update(&(entry.wrapped_key_ct.len() as u32).to_le_bytes());
            h.update(&entry.wrapped_key_ct);
        }
        *h.finalize().as_bytes()
    }

    /// Compute the canonical BLAKE3 hash of this signed keyring (suitable for `VeyFS` metadata).
    pub fn keyring_hash(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_KEYRING_HASH);
        h.update(&self.signing_digest());
        h.update(&(self.owner_signature.len() as u32).to_le_bytes());
        h.update(&self.owner_signature);
        *h.finalize().as_bytes()
    }

    /// Verify structural invariants and the owner's `ML-DSA-65` signature over the keyring.
    pub fn verify_keyring(&self) -> Result<(), CapsuleError> {
        if self.version != PQ_KEYRING_VERSION {
            return Err(CapsuleError::InvalidManifest(format!(
                "unsupported keyring version {}",
                self.version
            )));
        }
        if self.owner_pk.len() != ml_dsa_65::PK_LEN {
            return Err(CapsuleError::Crypto(format!(
                "invalid ML-DSA-65 owner_pk length {} (expected {})",
                self.owner_pk.len(),
                ml_dsa_65::PK_LEN
            )));
        }
        if self.owner_signature.len() != ml_dsa_65::SIG_LEN {
            return Err(CapsuleError::Crypto(format!(
                "invalid ML-DSA-65 owner_signature length {} (expected {})",
                self.owner_signature.len(),
                ml_dsa_65::SIG_LEN
            )));
        }

        let mut prev_tag: Option<Hash> = None;
        for entry in &self.entries {
            if let Some(prev) = prev_tag {
                if entry.recipient_tag <= prev {
                    return Err(CapsuleError::InvalidManifest(
                        "keyring entries must be strictly sorted with unique recipient_tag"
                            .to_string(),
                    ));
                }
            }
            prev_tag = Some(entry.recipient_tag);
            if entry.kem_ciphertext.len() != ml_kem_768::CT_LEN {
                return Err(CapsuleError::Crypto(format!(
                    "invalid ML-KEM-768 ciphertext length {} in keyring",
                    entry.kem_ciphertext.len()
                )));
            }
            if entry.wrapped_key_ct.len() != WRAPPED_CONTENT_KEY_LEN {
                return Err(CapsuleError::Crypto(format!(
                    "invalid wrapped_key_ct length {} in keyring",
                    entry.wrapped_key_ct.len()
                )));
            }
        }

        let digest = self.signing_digest();
        if !verify_ml_dsa_65(&self.owner_pk, &digest, &self.owner_signature) {
            return Err(CapsuleError::Crypto(
                "keyring ML-DSA-65 owner signature verification failed".to_string(),
            ));
        }
        Ok(())
    }

    /// Verify the keyring's `ML-DSA-65` signature and unwrap the 32-byte Capsule content key
    /// for `recipient_tag` using `recipient_decaps_key`.
    pub fn unwrap_for_recipient(
        &self,
        recipient_decaps_key: &[u8],
        recipient_tag: &Hash,
    ) -> Result<Zeroizing<[u8; 32]>, CapsuleError> {
        self.verify_keyring()?;

        let idx = self
            .entries
            .binary_search_by(|e| e.recipient_tag.cmp(recipient_tag))
            .map_err(|_| {
                CapsuleError::NotFound("recipient tag not found in keyring".to_string())
            })?;
        let entry = &self.entries[idx];

        let dk_arr = <[u8; ml_kem_768::DK_LEN]>::try_from(recipient_decaps_key).map_err(|_| {
            CapsuleError::Crypto(format!(
                "invalid ML-KEM-768 decaps key length {} (expected {})",
                recipient_decaps_key.len(),
                ml_kem_768::DK_LEN
            ))
        })?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 decaps key: {e:?}")))?;
        let ct_arr = <[u8; ml_kem_768::CT_LEN]>::try_from(entry.kem_ciphertext.as_slice())
            .map_err(|_| {
                CapsuleError::Crypto("invalid ML-KEM-768 ciphertext length".to_string())
            })?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 ciphertext: {e:?}")))?;

        let ss = dk
            .try_decaps(&ct)
            .map_err(|e| CapsuleError::Crypto(format!("ML-KEM-768 decaps failed: {e:?}")))?;
        let ss_bytes = Zeroizing::new(ss.into_bytes());

        let wrap_key = derive_keyring_wrap_key(
            &ss_bytes,
            &self.capsule_id,
            &entry.recipient_tag,
            &entry.kem_ciphertext,
        );
        let aad = keyring_wrap_aad(&self.capsule_id, &entry.recipient_tag);
        let cipher = ChaCha20Poly1305::new((&*wrap_key).into());
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&entry.wrapped_key_nonce),
                Payload {
                    msg: entry.wrapped_key_ct.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CapsuleError::Crypto(
                    "keyring content key decryption failed (wrong key or tampered)".to_string(),
                )
            })?;

        let key_arr: [u8; 32] = plain.try_into().map_err(|_| {
            CapsuleError::Crypto("unwrapped content key has invalid length".to_string())
        })?;
        Ok(Zeroizing::new(key_arr))
    }

    fn check_owner_signer(&self, owner_signer: &MlDsaKeypair) -> Result<(), CapsuleError> {
        if owner_signer.public_key() != self.owner_pk.as_slice() {
            return Err(CapsuleError::Crypto(
                "signer public key does not match keyring owner_pk".to_string(),
            ));
        }
        Ok(())
    }

    fn resign(&mut self, owner_signer: &MlDsaKeypair) -> Result<(), CapsuleError> {
        let digest = self.signing_digest();
        self.owner_signature = owner_signer.sign(&digest)?;
        Ok(())
    }
}
