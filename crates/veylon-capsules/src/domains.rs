//! Post-Quantum Decentralized `.vey` Domain Registry & HoloGate Multi-Node Quorum Verifier.
//!
//! Maps human-readable `.vey` names (e.g. `welcome.vey`, `cinema.vey`) to compact 80-byte
//! `HoloBoundaryAnchor` L1 roots and typed experiences (`Website`, `VideoChannel`, `App`,
//! `FileGallery`, `Desktop`), authenticated by real FIPS 204 `ML-DSA-65` signatures.
//!
//! HoloGate's `verify_quorum_resolution` allows any browser or light client to query multiple
//! independent Veylon nodes (e.g. 2-of-3 quorum), verify every `ML-DSA-65` signature locally,
//! and reject rogue or compromised gateways even if one mirror is malicious.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CapsuleError;
use crate::holo_entangle::HoloBoundaryAnchor;
use crate::keyring::{verify_ml_dsa_65_with_context, MlDsaKeypair};
use crate::manifest::Hash;

/// Domain separation context for `ML-DSA-65` signing of `VeyDomainRecord` entries.
pub const DOMAIN_SIGN_CONTEXT: &[u8] = b"Veylon/VeyDomain/v1";
const CTX_DOMAIN_SIGN_DIGEST: &str = "Veylon/VeyDomain/v1";
const CTX_DOMAIN_TRANSFER_DIGEST: &str = "Veylon/VeyDomainTransfer/v1";
const DSA_CTX_DOMAIN_TRANSFER: &[u8] = b"Veylon/VeyDomainTransfer/v1";

/// Maximum label length before `.vey` (RFC 1035 label limit).
pub const MAX_VEY_LABEL_LEN: usize = 63;

/// Typed experience that a `.vey` domain resolves to inside VeilOS and HoloGate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContentKind {
    /// Static decentralized website rendered in full-view or iframe.
    Website,
    /// Streaming media / video channel backed by HSRS and RLNC swarm.
    VideoChannel,
    /// Interactive L3 web or VeilOS application.
    App,
    /// Read-only document or media gallery.
    FileGallery,
    /// Full virtual VeilOS desktop workspace.
    Desktop,
}

impl ContentKind {
    /// Canonical single-byte discriminant for signing digests.
    pub fn tag(self) -> u8 {
        match self {
            ContentKind::Website => 1,
            ContentKind::VideoChannel => 2,
            ContentKind::App => 3,
            ContentKind::FileGallery => 4,
            ContentKind::Desktop => 5,
        }
    }
}

/// Validated, normalized lowercase `.vey` domain name (`<label>.vey`).
///
/// Enforces ASCII `[a-z0-9-]` labels of 1..=63 characters, rejects leading/trailing hyphens,
/// rejects punycode/IDN confusable prefixes (`xn--`) and double hyphens in positions 2..4,
/// and enforces the `.vey` suffix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VeyDomainName(String);

impl VeyDomainName {
    /// Parse, normalize (lowercase, strip optional trailing dot), and validate a `.vey` name.
    pub fn parse(raw: &str) -> Result<Self, CapsuleError> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return Err(CapsuleError::InvalidDomain(
                "domain must be non-empty ASCII".to_string(),
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        let label = lower.strip_suffix(".vey").ok_or_else(|| {
            CapsuleError::InvalidDomain(format!("domain '{raw}' must end with '.vey'"))
        })?;

        if label.is_empty() || label.len() > MAX_VEY_LABEL_LEN {
            return Err(CapsuleError::InvalidDomain(format!(
                "domain label length must be 1..={MAX_VEY_LABEL_LEN}"
            )));
        }

        if label.contains('.') {
            return Err(CapsuleError::InvalidDomain(
                "only single-label '<name>.vey' domains are permitted".to_string(),
            ));
        }

        if label.starts_with('-') || label.ends_with('-') {
            return Err(CapsuleError::InvalidDomain(
                "domain label cannot start or end with '-'".to_string(),
            ));
        }

        // Reject Punycode / IDN confusable prefixes (RFC 5891 reserved R-LDH pattern "--" at 3rd/4th char).
        let bytes = label.as_bytes();
        if bytes.len() >= 4 && bytes[2] == b'-' && bytes[3] == b'-' {
            return Err(CapsuleError::InvalidDomain(
                "reserved/punycode label pattern ('--' at positions 3-4) is rejected".to_string(),
            ));
        }

        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(CapsuleError::InvalidDomain(
                "domain label may contain only [a-z0-9-]".to_string(),
            ));
        }

        Ok(Self(format!("{label}.vey")))
    }

    /// Borrow the full normalized `.vey` domain string (e.g. `"welcome.vey"`).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the label portion without the `.vey` suffix (e.g. `"welcome"`).
    pub fn label(&self) -> &str {
        self.0.strip_suffix(".vey").unwrap_or(&self.0)
    }
}

impl fmt::Display for VeyDomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Signed on-chain `.vey` domain record anchored to an 80-byte `HoloBoundaryAnchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeyDomainRecord {
    /// Normalized `.vey` domain name.
    pub name: VeyDomainName,
    /// Owner's 1,952-byte FIPS 204 `ML-DSA-65` public key.
    pub owner_pubkey: Vec<u8>,
    /// Target content experience type.
    pub content_kind: ContentKind,
    /// Fixed 80-byte L1 holographic boundary anchor pointing to the domain's content.
    pub anchor: HoloBoundaryAnchor,
    /// Strictly monotonic record version (`>= 1`).
    pub version: u64,
    /// Unix timestamp (seconds) when this version was signed.
    pub updated_unix: u64,
    /// Suggested cache TTL in seconds (`>= 1`).
    pub ttl_secs: u32,
    /// Owner's 3,309-byte `ML-DSA-65` signature over canonical `"Veylon/VeyDomain/v1"` bytes.
    pub signature: Vec<u8>,
}

fn record_signing_digest(record: &VeyDomainRecord) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_DOMAIN_SIGN_DIGEST);
    let name_bytes = record.name.as_str().as_bytes();
    h.update(&(name_bytes.len() as u32).to_le_bytes());
    h.update(name_bytes);
    h.update(&(record.owner_pubkey.len() as u32).to_le_bytes());
    h.update(&record.owner_pubkey);
    h.update(&[record.content_kind.tag()]);
    h.update(&record.anchor.to_bytes());
    h.update(&record.version.to_le_bytes());
    h.update(&record.updated_unix.to_le_bytes());
    h.update(&record.ttl_secs.to_le_bytes());
    *h.finalize().as_bytes()
}

fn transfer_signing_digest(
    name: &VeyDomainName,
    prev_owner_pubkey: &[u8],
    new_owner_pubkey: &[u8],
    new_version: u64,
    updated_unix: u64,
) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_DOMAIN_TRANSFER_DIGEST);
    let name_bytes = name.as_str().as_bytes();
    h.update(&(name_bytes.len() as u32).to_le_bytes());
    h.update(name_bytes);
    h.update(&(prev_owner_pubkey.len() as u32).to_le_bytes());
    h.update(prev_owner_pubkey);
    h.update(&(new_owner_pubkey.len() as u32).to_le_bytes());
    h.update(new_owner_pubkey);
    h.update(&new_version.to_le_bytes());
    h.update(&updated_unix.to_le_bytes());
    *h.finalize().as_bytes()
}

impl VeyDomainRecord {
    /// Construct and sign a `VeyDomainRecord` using the owner's real FIPS 204 `ML-DSA-65` keypair.
    pub fn create_signed(
        owner: &MlDsaKeypair,
        name: VeyDomainName,
        content_kind: ContentKind,
        anchor: HoloBoundaryAnchor,
        version: u64,
        updated_unix: u64,
        ttl_secs: u32,
    ) -> Result<Self, CapsuleError> {
        if version == 0 {
            return Err(CapsuleError::InvalidParams(
                "domain record version must be >= 1".to_string(),
            ));
        }
        if ttl_secs == 0 {
            return Err(CapsuleError::InvalidParams(
                "domain record ttl_secs must be >= 1".to_string(),
            ));
        }
        let mut record = Self {
            name,
            owner_pubkey: owner.public_key().to_vec(),
            content_kind,
            anchor,
            version,
            updated_unix,
            ttl_secs,
            signature: Vec::new(),
        };
        let digest = record_signing_digest(&record);
        record.signature = owner.sign_with_context(&digest, DOMAIN_SIGN_CONTEXT)?;
        Ok(record)
    }

    /// Sign an ownership transfer authorization as the current owner.
    pub fn sign_transfer(
        current_owner: &MlDsaKeypair,
        name: &VeyDomainName,
        new_owner_pubkey: &[u8],
        new_version: u64,
        updated_unix: u64,
    ) -> Result<Vec<u8>, CapsuleError> {
        if new_owner_pubkey.is_empty() {
            return Err(CapsuleError::InvalidParams(
                "new_owner_pubkey cannot be empty".to_string(),
            ));
        }
        let digest = transfer_signing_digest(
            name,
            current_owner.public_key(),
            new_owner_pubkey,
            new_version,
            updated_unix,
        );
        current_owner.sign_with_context(&digest, DSA_CTX_DOMAIN_TRANSFER)
    }

    /// Verify domain syntax, structural invariants, and the owner's `ML-DSA-65` signature.
    pub fn verify(&self) -> Result<(), CapsuleError> {
        // Re-validate domain name in case record was deserialized from untrusted bytes.
        let canonical = VeyDomainName::parse(self.name.as_str())?;
        if canonical != self.name {
            return Err(CapsuleError::InvalidDomain(
                "domain name is not in canonical normalized form".to_string(),
            ));
        }
        if self.version == 0 {
            return Err(CapsuleError::InvalidManifest(
                "domain record version must be >= 1".to_string(),
            ));
        }
        if self.ttl_secs == 0 {
            return Err(CapsuleError::InvalidManifest(
                "domain record ttl_secs must be >= 1".to_string(),
            ));
        }
        let digest = record_signing_digest(self);
        if !verify_ml_dsa_65_with_context(
            &self.owner_pubkey,
            &digest,
            &self.signature,
            DOMAIN_SIGN_CONTEXT,
        ) {
            return Err(CapsuleError::Crypto(
                "invalid ML-DSA-65 domain record signature".to_string(),
            ));
        }
        Ok(())
    }
}

/// Deterministic in-memory `.vey` Domain Registry enforcing `ML-DSA-65` ownership and
/// strictly monotonic version updates.
#[derive(Debug, Clone, Default)]
pub struct DomainRegistry {
    records: BTreeMap<VeyDomainName, VeyDomainRecord>,
}

impl DomainRegistry {
    /// Create a new empty `.vey` domain registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of registered `.vey` domains.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the registry has no registered domains.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Register a new `.vey` domain after verifying its `ML-DSA-65` signature.
    /// Rejects duplicate registrations.
    pub fn register(&mut self, record: VeyDomainRecord) -> Result<(), CapsuleError> {
        record.verify()?;
        if self.records.contains_key(&record.name) {
            return Err(CapsuleError::InvalidDomain(format!(
                "domain '{}' is already registered",
                record.name
            )));
        }
        self.records.insert(record.name.clone(), record);
        Ok(())
    }

    /// Update an existing `.vey` domain record.
    /// Requires matching current owner public key, valid `ML-DSA-65` signature, and
    /// strictly monotonic `record.version > prev.version`.
    pub fn update_record(&mut self, record: VeyDomainRecord) -> Result<(), CapsuleError> {
        record.verify()?;
        let existing = self
            .records
            .get(&record.name)
            .ok_or_else(|| CapsuleError::NotFound(format!("domain '{}' not found", record.name)))?;
        if existing.owner_pubkey != record.owner_pubkey {
            return Err(CapsuleError::Crypto(
                "unauthorized domain update: signer is not current owner".to_string(),
            ));
        }
        if record.version <= existing.version {
            return Err(CapsuleError::InvalidParams(format!(
                "domain update version {} must be strictly greater than current version {}",
                record.version, existing.version
            )));
        }
        self.records.insert(record.name.clone(), record);
        Ok(())
    }

    /// Transfer domain ownership to a new `ML-DSA-65` owner key.
    ///
    /// Requires:
    /// 1. `prev_owner_transfer_sig` validly signed by the current owner over canonical transfer bytes.
    /// 2. `new_record` validly signed by the new owner with `new_record.version > existing.version`.
    pub fn transfer_owner(
        &mut self,
        new_record: VeyDomainRecord,
        prev_owner_transfer_sig: &[u8],
    ) -> Result<(), CapsuleError> {
        new_record.verify()?;
        let existing = self.records.get(&new_record.name).ok_or_else(|| {
            CapsuleError::NotFound(format!("domain '{}' not found", new_record.name))
        })?;
        if new_record.version <= existing.version {
            return Err(CapsuleError::InvalidParams(format!(
                "transfer version {} must be strictly greater than current version {}",
                new_record.version, existing.version
            )));
        }
        if new_record.owner_pubkey == existing.owner_pubkey {
            return Err(CapsuleError::InvalidParams(
                "transfer target owner must differ from current owner".to_string(),
            ));
        }
        let transfer_digest = transfer_signing_digest(
            &new_record.name,
            &existing.owner_pubkey,
            &new_record.owner_pubkey,
            new_record.version,
            new_record.updated_unix,
        );
        if !verify_ml_dsa_65_with_context(
            &existing.owner_pubkey,
            &transfer_digest,
            prev_owner_transfer_sig,
            DSA_CTX_DOMAIN_TRANSFER,
        ) {
            return Err(CapsuleError::Crypto(
                "invalid ML-DSA-65 current-owner transfer signature".to_string(),
            ));
        }
        self.records.insert(new_record.name.clone(), new_record);
        Ok(())
    }

    /// Resolve a `.vey` domain by string (normalizing case/whitespace).
    pub fn resolve(&self, name: &str) -> Option<&VeyDomainRecord> {
        let parsed = VeyDomainName::parse(name).ok()?;
        self.records.get(&parsed)
    }

    /// Resolve a `.vey` domain by pre-validated `VeyDomainName`.
    pub fn resolve_name(&self, name: &VeyDomainName) -> Option<&VeyDomainRecord> {
        self.records.get(name)
    }
}

/// HoloGate multi-node quorum verifier (e.g. 2-of-3 independent Veylon nodes).
///
/// Validates every response's real `ML-DSA-65` signature, discards any forged or tampered
/// gateway responses, groups valid responses by exact `(name, version, anchor.boundary_root,
/// content_kind, owner_pubkey)`, requires at least `min_quorum` matching responses, and selects
/// the highest-version quorum record (returning `None` on equivocation ties).
pub fn verify_quorum_resolution(
    responses: &[VeyDomainRecord],
    min_quorum: usize,
) -> Option<&VeyDomainRecord> {
    if min_quorum == 0 || responses.len() < min_quorum {
        return None;
    }

    // Group verified responses by canonical agreement key.
    type QuorumKey<'a> = (&'a str, u64, Hash, ContentKind, &'a [u8]);
    let mut groups: BTreeMap<QuorumKey<'_>, (usize, &VeyDomainRecord)> = BTreeMap::new();

    for rec in responses {
        if rec.verify().is_err() {
            continue;
        }
        let key: QuorumKey<'_> = (
            rec.name.as_str(),
            rec.version,
            rec.anchor.boundary_root,
            rec.content_kind,
            rec.owner_pubkey.as_slice(),
        );
        groups
            .entry(key)
            .and_modify(|(count, _)| *count += 1)
            .or_insert((1, rec));
    }

    let mut best: Option<(u64, usize, &VeyDomainRecord)> = None;
    let mut ambiguous_tie = false;

    for ((_, version, _, _, _), (count, rec)) in groups {
        if count < min_quorum {
            continue;
        }
        match best {
            None => {
                best = Some((version, count, rec));
                ambiguous_tie = false;
            }
            Some((best_ver, best_cnt, _)) => {
                if version > best_ver || (version == best_ver && count > best_cnt) {
                    best = Some((version, count, rec));
                    ambiguous_tie = false;
                } else if version == best_ver && count == best_cnt {
                    ambiguous_tie = true;
                }
            }
        }
    }

    if ambiguous_tie {
        None
    } else {
        best.map(|(_, _, rec)| rec)
    }
}
