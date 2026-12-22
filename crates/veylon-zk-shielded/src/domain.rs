//! Network domain separation and post-quantum BLAKE3 commitment/nullifier derivation.

use serde::{Deserialize, Serialize};

/// Domain tag for network-bound nullifiers.
pub const NULLIFIER_DOMAIN_TAG: &[u8] = b"veylon.zk.nullifier.v3";
/// Domain tag for network-bound blinded note commitments.
pub const NOTE_CM_DOMAIN_TAG: &[u8] = b"veylon.zk.note_cm.v3";
/// Domain tag for binding STARK statement public keys to a specific network domain.
pub const BINDING_PK_DOMAIN_TAG: &[u8] = b"veylon.zk.binding_pk.v3";

/// Explicit network domain tag preventing cross-network replay attacks
/// (e.g., replaying a Testnet shielded transaction on Mainnet).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkDomain {
    Mainnet,
    Testnet,
    Devnet,
    Custom([u8; 16]),
}

impl NetworkDomain {
    /// Canonical byte representation used in all BLAKE3 transcripts.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            Self::Mainnet => b"veylon.net.mainnet.v3".to_vec(),
            Self::Testnet => b"veylon.net.testnet.v3".to_vec(),
            Self::Devnet => b"veylon.net.devnet.v3".to_vec(),
            Self::Custom(id) => {
                let mut out = b"veylon.net.custom.v3:".to_vec();
                out.extend_from_slice(id);
                out
            }
        }
    }

    /// Human-readable label for diagnostics and error messages.
    pub fn label(&self) -> String {
        match self {
            Self::Mainnet => "mainnet".to_string(),
            Self::Testnet => "testnet".to_string(),
            Self::Devnet => "devnet".to_string(),
            Self::Custom(id) => format!("custom:{id:02x?}"),
        }
    }
}

/// Derive a domain-separated nullifier so the same note cannot be replayed across networks.
pub fn derive_domain_nullifier(
    domain: &NetworkDomain,
    nk: &[u8; 32],
    rho: &[u8; 32],
    note_cm: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NULLIFIER_DOMAIN_TAG);
    hasher.update(&domain.canonical_bytes());
    hasher.update(nk);
    hasher.update(rho);
    hasher.update(note_cm);
    *hasher.finalize().as_bytes()
}

/// Derive a domain-separated blinded note commitment.
pub fn derive_domain_note_commitment(
    domain: &NetworkDomain,
    owner_tag: &[u8; 32],
    value: u64,
    rho: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NOTE_CM_DOMAIN_TAG);
    hasher.update(&domain.canonical_bytes());
    hasher.update(owner_tag);
    hasher.update(&value.to_le_bytes());
    hasher.update(rho);
    hasher.update(blinding);
    *hasher.finalize().as_bytes()
}

/// Derive a domain-bound `binding_pk_hash` for `veylon-proof::Statement` so that
/// even a valid Winterfell STARK proof from Testnet cannot verify under Mainnet.
pub fn derive_domain_binding_pk_hash(domain: &NetworkDomain, raw_binding_pk: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BINDING_PK_DOMAIN_TAG);
    hasher.update(&domain.canonical_bytes());
    hasher.update(&(raw_binding_pk.len() as u64).to_le_bytes());
    hasher.update(raw_binding_pk);
    *hasher.finalize().as_bytes()
}
