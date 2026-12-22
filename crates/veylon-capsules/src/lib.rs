#![forbid(unsafe_code)]
//! `veylon-capsules` — Holographic chunked streaming storage, ML-KEM-768 private access control,
//! Proof-of-Retrievability, `.vey` static site gateway resolution, VeilOS L2 data plane
//! (`HSRS v1`, `PqKeyring`, `VeyFS v1`, RLNC `Fountain`, `AONT` + `HoloBoundaryAnchor` +
//! `PqEpochRatchet`, `SwarmCarryCache` + 64-byte `SamplingPoR`), and core Veylon economics &
//! `$0`-capital P2P orderbook (`economics`, `orderbook`).
//!
//! Built directly on top of `veylon-storage`'s Reed-Solomon `GF(2^8)` N-of-K erasure coding
//! and `BLAKE3` Merkle commitment engine.

pub mod chunker;
pub mod crosschain;
pub mod domains;
pub mod economics;
pub mod error;
pub mod fountain;
pub mod gateway;
pub mod holo_entangle;
pub mod hsrs;
pub mod keyring;
pub mod launchpad;
pub mod manifest;
pub mod orderbook;
pub mod por;
pub mod swarm;
pub mod veyfs;

pub use chunker::{
    encode_private_capsule, encode_public_capsule, reconstruct_chunk, reconstruct_full_capsule,
    unwrap_content_key, CapsuleConfig, ChunkStreamProof, EncodedCapsule, EncodedChunk,
    MlKemKeypair,
};
pub use domains::{
    verify_quorum_resolution, ContentKind, DomainRegistry, VeyDomainName, VeyDomainRecord,
    DOMAIN_SIGN_CONTEXT, MAX_VEY_LABEL_LEN,
};
pub use crosschain::{
    inspect_address, sha256, AddressInspection, DualHashHtlcSpec, ForeignChain, HoloVaultPolicy,
    HoloVaultStatus, OmniNotaryCert, OmniPayPool, OmniPayReceipt, OraclePriceMode, PaymentRail,
    QuantumExposureLevel, SignedTradeSample, VeyOracle, HOLOVAULT_REALM_SALT,
    OMNINOTARY_REALM_SALT, OMNINOTARY_SIGN_CONTEXT, OMNISWAP_DOMAIN_SEP,
};
pub use economics::{
    DynamicNodeRewardSchedule, DynamicRewardDistribution, FeeAllocation, FeeSchedule,
    FeeSplitPolicy, NodeRewardTarget, ProtocolTreasuryLedger, BPS_DENOMINATOR, VEY_ATOMIC_UNITS,
};
pub use error::CapsuleError;
pub use fountain::{
    compute_fountain_commitment, gf256_inv, gf256_mul, recode_droplets, FountainDecoder,
    FountainDroplet, FountainEncoder, MAX_FOUNTAIN_BLOCKS,
};
pub use gateway::{
    infer_mime_type, normalize_vey_domain, parse_gateway_host, sanitize_http_path, ResolvedAsset,
    SiteBundle, SiteFile, VeyGateway, SITE_BUNDLE_MIME,
};
pub use holo_entangle::{
    aont_disentangle, aont_entangle, compute_salted_dedup_tag, HoloBoundaryAnchor, PqEpochRatchet,
    HOLO_BOUNDARY_VERSION, HOLO_BOUNDARY_WIRE_LEN,
};
pub use hsrs::{
    chunk_shard_merkle_proof, ByteRange, ChunkRangePlan, HsrsReadReport, HsrsStreamReader,
};
pub use keyring::{
    compute_recipient_tag, verify_ml_dsa_65, verify_ml_dsa_65_with_context, MlDsaKeypair,
    PqKeyring, RecipientKeyEntry, PQ_KEYRING_VERSION,
};
pub use manifest::{
    AccessMode, CapsuleManifest, ChunkCommitment, Hash, CAPSULE_MANIFEST_VERSION,
    DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MAX_CONTENT_TYPE_LEN, MIN_CHUNK_SIZE,
    WRAPPED_CONTENT_KEY_LEN,
};
pub use orderbook::{
    compute_htlc_hashlock, EscrowState, EscrowTrade, OrderSide, P2pOrderbook, PriceTicker,
    QuoteAsset, SignedOrder,
};
pub use por::{
    answer_por_challenge, compute_por_mac, verify_por_response, PorChallenge, PorResponse,
};
pub use swarm::{
    answer_sampling_por, sampling_por_shard_digest, verify_sampling_por,
    verify_sampling_por_with_slice, SamplingPorChallenge, SamplingPorProof, SwarmCarryCache,
    SwarmStats, SAMPLING_POR_CHALLENGE_LEN,
};
pub use veyfs::{
    derive_veyfs_root_key, veyfs_block_id, MemoryBlockStore, VeyFs, VeyFsBlockStore,
    VeyFsDirectory, VeyFsEntry, VeyFsFileMeta, VEYFS_VERSION,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod veilos_l2_tests;
#[cfg(test)]
mod veilos_l2_phase2_tests;
#[cfg(test)]
mod veilos_phase3_tests;
#[cfg(test)]
mod veilos_domains_tests;
#[cfg(test)]
mod veilos_crosschain_tests;
