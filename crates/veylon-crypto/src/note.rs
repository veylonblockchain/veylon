//! Shielded notes: commitments, nullifiers and note encryption.
//!
//! All note hashes are Rescue-Prime (rescue.rs, distinct capacity domain per function), so the
//! Phase 2 Winterfell STARK (crates/veylon-proof/src/stark.rs) re-computes every one in-circuit:
//! cm    = RP_cm(value, inner)
//! inner = RP_inner(owner_tag, rho ; r)          (2-permutation sponge)
//! nf    = RP_nf(nk, rho)
//! owner = RP_own(ask, nk)
//! rho of output j = RP_rho(first_input_nullifier, j)   (faerie-gold protection, in-circuit)
use crate::hash::{derive_key, hash, H256};
use crate::kem::{encaps, KemKeypair};
use crate::serde_hex::{bytes, h256};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};

pub const MEMO_LEN: usize = 64;
const PT_LEN: usize = 8 + 32 + 32 + MEMO_LEN;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub value: u64,
    #[serde(with = "h256")]
    pub owner_tag: H256,
    #[serde(with = "h256")]
    pub rho: H256,
    #[serde(with = "h256")]
    pub r: H256,
}

impl Note {
    pub fn inner(&self) -> H256 {
        crate::rescue::inner(&self.owner_tag, &self.rho, &self.r)
    }
    pub fn commitment(&self) -> H256 {
        commitment_from_inner(self.value, &self.inner())
    }
    pub fn nullifier(&self, nk: &H256) -> H256 {
        nullifier(nk, &self.rho)
    }
}

/// v1 note commitment: Rescue-Prime over the STARK field, so the Winterfell shielded-transfer
/// proof can open it inside the circuit (crates/veylon-proof/src/stark.rs).
pub fn commitment_from_inner(value: u64, inner: &H256) -> H256 {
    crate::rescue::note_commitment(value, inner)
}
pub fn nullifier(nk: &H256, rho: &H256) -> H256 {
    crate::rescue::nullifier(nk, rho)
}
pub fn owner_tag(ask: &H256, nk: &H256) -> H256 {
    crate::rescue::owner_tag(ask, nk)
}
pub fn derive_rho(first_nf: &H256, idx: u32) -> H256 {
    crate::rescue::derive_rho(first_nf, idx)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedNote {
    #[serde(with = "bytes")]
    pub kem_ct: Vec<u8>,
    #[serde(with = "bytes")]
    pub ciphertext: Vec<u8>,
}

impl EncryptedNote {
    pub fn digest(&self) -> H256 {
        hash("veylon.note.enc.v0", &[&self.kem_ct, &self.ciphertext])
    }
}

fn aead(ss: &[u8; 32]) -> ChaCha20Poly1305 {
    let key = derive_key("veylon.note.aead.v0", ss);
    ChaCha20Poly1305::new(Key::from_slice(&key))
}

/// Encrypt a note to the recipient's ML-KEM-768 encapsulation key.
/// A fresh KEM shared secret per note means the all-zero nonce is never reused under one key.
pub fn encrypt_note(ek: &[u8], note: &Note, memo: &str) -> Option<EncryptedNote> {
    let (ss, kem_ct) = encaps(ek)?;
    seal(ss, kem_ct, note, memo)
}

/// Deterministic variant (see kem::encaps_from_seed) for verifiable pool coinbase outputs.
pub fn encrypt_note_from_seed(ek: &[u8], note: &Note, memo: &str, seed: &[u8; 32]) -> Option<EncryptedNote> {
    let (ss, kem_ct) = crate::kem::encaps_from_seed(ek, seed)?;
    seal(ss, kem_ct, note, memo)
}

fn seal(ss: [u8; 32], kem_ct: Vec<u8>, note: &Note, memo: &str) -> Option<EncryptedNote> {
    let mut pt = Vec::with_capacity(PT_LEN);
    pt.extend_from_slice(&note.value.to_le_bytes());
    pt.extend_from_slice(&note.rho);
    pt.extend_from_slice(&note.r);
    let mut m = [0u8; MEMO_LEN];
    let mb = memo.as_bytes();
    let n = mb.len().min(MEMO_LEN);
    m[..n].copy_from_slice(&mb[..n]);
    pt.extend_from_slice(&m);
    let ciphertext = aead(&ss).encrypt(Nonce::from_slice(&[0u8; 12]), pt.as_ref()).ok()?;
    Some(EncryptedNote { kem_ct, ciphertext })
}

/// Trial-decrypt; succeeds only if the note is addressed to `owner_tag` and matches `cm`.
pub fn try_decrypt_note(
    kem: &KemKeypair,
    owner_tag: &H256,
    enc: &EncryptedNote,
    cm: &H256,
) -> Option<(Note, String)> {
    let ss = kem.decaps(&enc.kem_ct)?;
    let pt = aead(&ss).decrypt(Nonce::from_slice(&[0u8; 12]), enc.ciphertext.as_ref()).ok()?;
    if pt.len() != PT_LEN {
        return None;
    }
    let value = u64::from_le_bytes(pt[0..8].try_into().ok()?);
    let rho: H256 = pt[8..40].try_into().ok()?;
    let r: H256 = pt[40..72].try_into().ok()?;
    let note = Note { value, owner_tag: *owner_tag, rho, r };
    if &note.commitment() != cm {
        return None;
    }
    let memo_raw = &pt[72..];
    let end = memo_raw.iter().position(|&b| b == 0).unwrap_or(MEMO_LEN);
    Some((note, String::from_utf8_lossy(&memo_raw[..end]).to_string()))
}
