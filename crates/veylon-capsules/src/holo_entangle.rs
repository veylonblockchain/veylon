//! Quantum-Information-Inspired All-or-Nothing Entanglement (`AONT`),
//! Bulk-to-Boundary L1 Projection (`HoloBoundaryAnchor`), Realm-Salted Deduplication,
//! and Post-Quantum Forward-Secrecy Epoch Ratchet (`PqEpochRatchet`).
//!
//! - **AONT (`aont_entangle` / `aont_disentangle`):** Inspired by Quantum Secret Sharing
//!   (Cleve-Gottesman-Lo) and Rivest's AONT. Encrypts the payload under a fresh ephemeral
//!   256-bit ChaCha20-Poly1305 key and XOR-blinds that key with `BLAKE3("Veylon/HoloAONT/v1" || ct)`.
//!   Missing or altering even 1 byte breaks disentanglement completely and leaks 0 bits of plaintext.
//! - **Bulk-to-Boundary Projection (`HoloBoundaryAnchor`):** Projects an arbitrary multi-GB bulk
//!   payload down to a fixed 80-byte L1 boundary anchor (`< 1 KB`).
//! - **Realm-Salted Deduplication (`compute_salted_dedup_tag`):** Deduplicates identical files
//!   within the same realm (e.g. a user's VeyFS or a public channel) while preventing cross-user
//!   confirmation attacks across distinct realms.
//! - **PQ Epoch Ratchet (`PqEpochRatchet`):** Combines FIPS 203 `ML-KEM-768` key exchange with
//!   an irreversible BLAKE3 forward-secrecy chain ratchet across epochs.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, SerDes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CapsuleError;
use crate::manifest::Hash;

/// Current `HoloBoundaryAnchor` format version.
pub const HOLO_BOUNDARY_VERSION: u32 = 1;

/// Exact canonical wire size of `HoloBoundaryAnchor` in bytes (80 bytes, strictly `<= 128 B`).
pub const HOLO_BOUNDARY_WIRE_LEN: usize = 80;

const CTX_HOLO_AONT: &str = "Veylon/HoloAONT/v1";
const AAD_HOLO_AONT: &[u8] = b"Veylon/HoloAONT/AEAD/v1";
const CTX_BOUNDARY_LEAF: &str = "Veylon/HoloBoundary/Leaf/v1";
const CTX_SALTED_DEDUP: &str = "Veylon/Dedup/v1";
const CTX_PQ_RATCHET_INIT: &str = "Veylon/PqRatchet/Init/v1";
const CTX_PQ_RATCHET_CHAIN: &str = "Veylon/PqRatchet/v1";
const CTX_PQ_RATCHET_EPOCH_KEY: &str = "Veylon/PqRatchet/EpochKey/v1";
const CTX_PQ_RATCHET_REKEY: &str = "Veylon/PqRatchet/Rekey/v1";
const CTX_PQ_RATCHET_COMMIT: &str = "Veylon/PqRatchet/Commit/v1";

/// Apply All-or-Nothing Entanglement (`AONT`) to `plaintext`.
///
/// Output format: `[ChaCha20-Poly1305 ciphertext + 16B tag || 32B blinded ephemeral key]`.
/// Removing or flipping even a single byte anywhere in the output destroys the ephemeral key
/// and causes `aont_disentangle` to fail with zero plaintext leakage.
pub fn aont_entangle(plaintext: &[u8]) -> Result<Vec<u8>, CapsuleError> {
    let mut eph_key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *eph_key)
        .map_err(|e| CapsuleError::Crypto(format!("rng failed: {e}")))?;

    // Fresh random 256-bit key is used once per entanglement -> zero nonce is unique per key.
    let nonce = [0u8; 12];
    let cipher = ChaCha20Poly1305::new((&*eph_key).into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: AAD_HOLO_AONT,
            },
        )
        .map_err(|_| CapsuleError::Crypto("AONT ChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut mask_h = blake3::Hasher::new_derive_key(CTX_HOLO_AONT);
    mask_h.update(&ct);
    let mask = *mask_h.finalize().as_bytes();

    let mut masked_key = [0u8; 32];
    for i in 0..32 {
        masked_key[i] = eph_key[i] ^ mask[i];
    }

    let mut out = Vec::with_capacity(ct.len() + 32);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&masked_key);
    Ok(out)
}

/// Reverse All-or-Nothing Entanglement (`AONT`). Requires every single byte of the entangled
/// payload to recover the ephemeral key and pass AEAD authentication.
pub fn aont_disentangle(entangled: &[u8]) -> Result<Vec<u8>, CapsuleError> {
    // Minimum length: 16-byte Poly1305 tag + 32-byte blinded key
    if entangled.len() < 48 {
        return Err(CapsuleError::InvalidProof(
            "AONT entangled payload too short".to_string(),
        ));
    }
    let (ct, masked_key) = entangled.split_at(entangled.len() - 32);

    let mut mask_h = blake3::Hasher::new_derive_key(CTX_HOLO_AONT);
    mask_h.update(ct);
    let mask = *mask_h.finalize().as_bytes();

    let mut eph_key = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        eph_key[i] = masked_key[i] ^ mask[i];
    }

    let nonce = [0u8; 12];
    let cipher = ChaCha20Poly1305::new((&*eph_key).into());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct,
                aad: AAD_HOLO_AONT,
            },
        )
        .map_err(|_| {
            CapsuleError::InvalidProof(
                "AONT disentanglement failed (missing or tampered shard/byte)".to_string(),
            )
        })
}

/// Compute a realm-salted deduplication tag:
/// `BLAKE3("Veylon/Dedup/v1" || len(realm_salt) || realm_salt || BLAKE3(plaintext))`.
///
/// Deduplicates identical objects within the same realm while remaining cryptographically
/// unlinkable across distinct realms.
pub fn compute_salted_dedup_tag(realm_salt: &[u8], plaintext: &[u8]) -> Hash {
    let plaintext_hash = *blake3::hash(plaintext).as_bytes();
    let mut h = blake3::Hasher::new_derive_key(CTX_SALTED_DEDUP);
    h.update(&(realm_salt.len() as u64).to_le_bytes());
    h.update(realm_salt);
    h.update(&plaintext_hash);
    *h.finalize().as_bytes()
}

/// Compact 80-byte L1 Bulk-to-Boundary holographic anchor (`<= 128 bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoloBoundaryAnchor {
    /// Anchor format version (`HOLO_BOUNDARY_VERSION`).
    pub version: u32,
    /// Total byte length of the bulk object.
    pub bulk_len: u64,
    /// Number of boundary leaf blocks projected into `boundary_root`.
    pub block_count: u32,
    /// BLAKE3 Merkle root over all bulk blocks.
    pub boundary_root: Hash,
    /// Realm-salted deduplication tag.
    pub dedup_tag: Hash,
}

impl HoloBoundaryAnchor {
    /// Project an arbitrary bulk payload into a fixed 80-byte L1 `HoloBoundaryAnchor`.
    pub fn project(
        bulk_payload: &[u8],
        block_count: u32,
        realm_salt: &[u8],
    ) -> Result<Self, CapsuleError> {
        if block_count == 0 {
            return Err(CapsuleError::InvalidParams(
                "block_count must be >= 1".to_string(),
            ));
        }
        let k = block_count as usize;
        let block_size = bulk_payload.len().div_ceil(k).max(1);
        let mut leaves = Vec::with_capacity(k);
        for i in 0..k {
            let start = i.saturating_mul(block_size);
            let slice = if start < bulk_payload.len() {
                let end = (start + block_size).min(bulk_payload.len());
                &bulk_payload[start..end]
            } else {
                &[]
            };
            let mut h = blake3::Hasher::new_derive_key(CTX_BOUNDARY_LEAF);
            h.update(&(i as u32).to_le_bytes());
            h.update(&(slice.len() as u64).to_le_bytes());
            h.update(slice);
            leaves.push(*h.finalize().as_bytes());
        }
        let boundary_root = veylon_storage::merkle_root(&leaves);
        let dedup_tag = compute_salted_dedup_tag(realm_salt, bulk_payload);

        Ok(Self {
            version: HOLO_BOUNDARY_VERSION,
            bulk_len: bulk_payload.len() as u64,
            block_count,
            boundary_root,
            dedup_tag,
        })
    }

    /// Canonical 80-byte little-endian wire serialization for L1 anchoring.
    pub fn to_bytes(&self) -> [u8; HOLO_BOUNDARY_WIRE_LEN] {
        let mut out = [0u8; HOLO_BOUNDARY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..12].copy_from_slice(&self.bulk_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.block_count.to_le_bytes());
        out[16..48].copy_from_slice(&self.boundary_root);
        out[48..80].copy_from_slice(&self.dedup_tag);
        out
    }

    /// Deserialize a canonical 80-byte `HoloBoundaryAnchor`.
    pub fn from_bytes(bytes: &[u8; HOLO_BOUNDARY_WIRE_LEN]) -> Result<Self, CapsuleError> {
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if version != HOLO_BOUNDARY_VERSION {
            return Err(CapsuleError::InvalidManifest(format!(
                "unsupported HoloBoundaryAnchor version {version}"
            )));
        }
        let bulk_len = u64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let block_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if block_count == 0 {
            return Err(CapsuleError::InvalidManifest(
                "HoloBoundaryAnchor block_count must be >= 1".to_string(),
            ));
        }
        let mut boundary_root = [0u8; 32];
        boundary_root.copy_from_slice(&bytes[16..48]);
        let mut dedup_tag = [0u8; 32];
        dedup_tag.copy_from_slice(&bytes[48..80]);

        Ok(Self {
            version,
            bulk_len,
            block_count,
            boundary_root,
            dedup_tag,
        })
    }

    /// Verify that `bulk_payload` and `realm_salt` match this boundary anchor.
    pub fn verify_bulk(&self, bulk_payload: &[u8], realm_salt: &[u8]) -> bool {
        match Self::project(bulk_payload, self.block_count, realm_salt) {
            Ok(recomputed) => recomputed == *self,
            Err(_) => false,
        }
    }
}

/// Post-Quantum Forward-Secrecy Epoch Ratchet backed by FIPS 203 `ML-KEM-768` and `BLAKE3`.
///
/// Each `ratchet_step()` derives an independent 256-bit epoch stream key and irreversibly
/// advances the internal chain key, preventing recovery of past epoch keys from future state.
/// Fresh `ML-KEM-768` encapsulations can be mixed in at any epoch for post-compromise security.
pub struct PqEpochRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    epoch: u64,
}

impl PqEpochRatchet {
    /// Sender-side initialization: encapsulates a fresh `ML-KEM-768` shared secret to
    /// `recipient_encaps_key` and returns `(ratchet, kem_ciphertext)`.
    pub fn init_sender(recipient_encaps_key: &[u8]) -> Result<(Self, Vec<u8>), CapsuleError> {
        let (ss, ct) = ml_kem_encaps(recipient_encaps_key)?;
        Ok((Self::from_shared_secret(&ss), ct))
    }

    /// Receiver-side initialization: decapsulates `kem_ciphertext` with `recipient_decaps_key`
    /// to obtain the exact matching initial ratchet state.
    pub fn init_receiver(
        recipient_decaps_key: &[u8],
        kem_ciphertext: &[u8],
    ) -> Result<Self, CapsuleError> {
        let ss = ml_kem_decaps(recipient_decaps_key, kem_ciphertext)?;
        Ok(Self::from_shared_secret(&ss))
    }

    fn from_shared_secret(ss: &[u8; 32]) -> Self {
        let mut h = blake3::Hasher::new_derive_key(CTX_PQ_RATCHET_INIT);
        h.update(ss);
        Self {
            chain_key: Zeroizing::new(*h.finalize().as_bytes()),
            epoch: 0,
        }
    }

    /// Current epoch counter (next epoch index to be derived by `ratchet_step`).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Non-secret BLAKE3 commitment to the current ratchet state (for sync checks).
    pub fn state_commitment(&self) -> Hash {
        let mut h = blake3::Hasher::new_derive_key(CTX_PQ_RATCHET_COMMIT);
        h.update(&*self.chain_key);
        h.update(&self.epoch.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Derive the 256-bit stream key for the current epoch and irreversibly ratchet the chain
    /// key forward to `epoch + 1`.
    pub fn ratchet_step(&mut self) -> Zeroizing<[u8; 32]> {
        let epoch_bytes = self.epoch.to_le_bytes();

        let mut kh = blake3::Hasher::new_derive_key(CTX_PQ_RATCHET_EPOCH_KEY);
        kh.update(&*self.chain_key);
        kh.update(&epoch_bytes);
        let epoch_key = Zeroizing::new(*kh.finalize().as_bytes());

        let mut ch = blake3::Hasher::new_derive_key(CTX_PQ_RATCHET_CHAIN);
        ch.update(&*self.chain_key);
        ch.update(&epoch_bytes);
        *self.chain_key = *ch.finalize().as_bytes();

        self.epoch = self.epoch.saturating_add(1);
        epoch_key
    }

    /// Sender-side post-compromise rekey: mixes a fresh `ML-KEM-768` encapsulation into the
    /// current chain key and returns the ciphertext for the receiver.
    pub fn rekey_with_ml_kem_sender(
        &mut self,
        recipient_encaps_key: &[u8],
    ) -> Result<Vec<u8>, CapsuleError> {
        let (ss, ct) = ml_kem_encaps(recipient_encaps_key)?;
        self.mix_shared_secret(&ss);
        Ok(ct)
    }

    /// Receiver-side post-compromise rekey: decapsulates `kem_ciphertext` and mixes the fresh
    /// shared secret into the current chain key.
    pub fn rekey_with_ml_kem_receiver(
        &mut self,
        recipient_decaps_key: &[u8],
        kem_ciphertext: &[u8],
    ) -> Result<(), CapsuleError> {
        let ss = ml_kem_decaps(recipient_decaps_key, kem_ciphertext)?;
        self.mix_shared_secret(&ss);
        Ok(())
    }

    fn mix_shared_secret(&mut self, ss: &[u8; 32]) {
        let mut h = blake3::Hasher::new_derive_key(CTX_PQ_RATCHET_REKEY);
        h.update(&*self.chain_key);
        h.update(ss);
        h.update(&self.epoch.to_le_bytes());
        *self.chain_key = *h.finalize().as_bytes();
    }
}

fn ml_kem_encaps(
    recipient_encaps_key: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CapsuleError> {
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
    Ok((Zeroizing::new(ss.into_bytes()), ct.into_bytes().to_vec()))
}

fn ml_kem_decaps(
    recipient_decaps_key: &[u8],
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CapsuleError> {
    let dk_arr = <[u8; ml_kem_768::DK_LEN]>::try_from(recipient_decaps_key).map_err(|_| {
        CapsuleError::Crypto(format!(
            "invalid ML-KEM-768 decaps key length {} (expected {})",
            recipient_decaps_key.len(),
            ml_kem_768::DK_LEN
        ))
    })?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 decaps key: {e:?}")))?;
    let ct_arr = <[u8; ml_kem_768::CT_LEN]>::try_from(kem_ciphertext).map_err(|_| {
        CapsuleError::Crypto(format!(
            "invalid ML-KEM-768 ciphertext length {} (expected {})",
            kem_ciphertext.len(),
            ml_kem_768::CT_LEN
        ))
    })?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CapsuleError::Crypto(format!("invalid ML-KEM-768 ciphertext: {e:?}")))?;
    let ss = dk
        .try_decaps(&ct)
        .map_err(|e| CapsuleError::Crypto(format!("ML-KEM-768 decaps failed: {e:?}")))?;
    Ok(Zeroizing::new(ss.into_bytes()))
}
