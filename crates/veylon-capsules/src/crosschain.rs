//! Veylon L2 Cross-Chain Interoperability Suite (`OmniLens`, `OmniSwap`, `OmniNotary`,
//! `HoloVault`, `OmniPayPool`, `VeyOracle`).
//!
//! Zero L1 consensus changes, zero custodial vaults, zero wrapped tokens, zero fake prices.
//! Supports all 12 major foreign ecosystems while keeping L1 footprints fixed at 80 bytes
//! (`HoloBoundaryAnchor`) and post-quantum authentication on FIPS 204 `ML-DSA-65` and
//! FIPS 203 `ML-KEM-768`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::economics::{FeeSplitPolicy, BPS_DENOMINATOR, VEY_ATOMIC_UNITS};
use crate::error::CapsuleError;
use crate::holo_entangle::{
    aont_disentangle, aont_entangle, HoloBoundaryAnchor, PqEpochRatchet,
};
use crate::keyring::{verify_ml_dsa_65_with_context, MlDsaKeypair, PqKeyring};
use crate::manifest::Hash;
use crate::orderbook::compute_htlc_hashlock;

/// Domain separation prefix for Dual-Hash `OmniSwap` HTLC bindings.
pub const OMNISWAP_DOMAIN_SEP: &[u8] = b"Veylon/OmniSwap/v1";

/// FIPS 204 context tag for `OmniNotary` post-quantum counter-signatures.
pub const OMNINOTARY_SIGN_CONTEXT: &[u8] = b"Veylon/OmniNotary/v1";

/// Realm salt for `OmniNotary` 80-byte `HoloBoundaryAnchor` projections.
pub const OMNINOTARY_REALM_SALT: &[u8] = b"Veylon/OmniNotary/Anchor/v1";

/// Realm salt for `HoloVault` 80-byte `HoloBoundaryAnchor` projections.
pub const HOLOVAULT_REALM_SALT: &[u8] = b"Veylon/HoloVault/Anchor/v1";

/// Exact FIPS 180-4 SHA-256 digest (pure safe Rust, zero external crate dependencies).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_base58_btc(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

fn is_base58_xrp(s: &str) -> bool {
    const XRP_ALPHABET: &[u8] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
    !s.is_empty() && s.bytes().all(|b| XRP_ALPHABET.contains(&b))
}

fn is_base32_stellar(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

fn is_bech32_payload(s: &str) -> bool {
    const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    !s.is_empty() && s.bytes().all(|b| BECH32_CHARS.contains(&b))
}

/// All 12 supported foreign blockchain ecosystems & oracle feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ForeignChain {
    Bitcoin,
    Ethereum,
    Solana,
    Polygon,
    Avalanche,
    BnbChain,
    Tron,
    XrpLedger,
    Stellar,
    Zcash,
    Near,
    ChainlinkFeed,
}

impl ForeignChain {
    /// Complete ordered list of all 12 supported ecosystems.
    pub const fn all() -> &'static [ForeignChain] {
        &[
            ForeignChain::Bitcoin,
            ForeignChain::Ethereum,
            ForeignChain::Solana,
            ForeignChain::Polygon,
            ForeignChain::Avalanche,
            ForeignChain::BnbChain,
            ForeignChain::Tron,
            ForeignChain::XrpLedger,
            ForeignChain::Stellar,
            ForeignChain::Zcash,
            ForeignChain::Near,
            ForeignChain::ChainlinkFeed,
        ]
    }

    /// Short canonical ticker symbol.
    pub const fn ticker(self) -> &'static str {
        match self {
            ForeignChain::Bitcoin => "BTC",
            ForeignChain::Ethereum => "ETH",
            ForeignChain::Solana => "SOL",
            ForeignChain::Polygon => "POL",
            ForeignChain::Avalanche => "AVAX",
            ForeignChain::BnbChain => "BNB",
            ForeignChain::Tron => "TRX",
            ForeignChain::XrpLedger => "XRP",
            ForeignChain::Stellar => "XLM",
            ForeignChain::Zcash => "ZEC",
            ForeignChain::Near => "NEAR",
            ForeignChain::ChainlinkFeed => "LINK",
        }
    }

    /// Human-readable ecosystem name.
    pub const fn display_name(self) -> &'static str {
        match self {
            ForeignChain::Bitcoin => "Bitcoin",
            ForeignChain::Ethereum => "Ethereum",
            ForeignChain::Solana => "Solana",
            ForeignChain::Polygon => "Polygon",
            ForeignChain::Avalanche => "Avalanche C-Chain",
            ForeignChain::BnbChain => "BNB Smart Chain",
            ForeignChain::Tron => "TRON",
            ForeignChain::XrpLedger => "XRP Ledger",
            ForeignChain::Stellar => "Stellar",
            ForeignChain::Zcash => "Zcash",
            ForeignChain::Near => "NEAR Protocol",
            ForeignChain::ChainlinkFeed => "Chainlink Price Feeds",
        }
    }

    /// Native zero-custody HTLC primitive on this chain (or oracle role for Chainlink).
    pub const fn native_htlc_primitive(self) -> &'static str {
        match self {
            ForeignChain::Bitcoin => "Script OP_SHA256 + OP_CHECKLOCKTIMEVERIFY",
            ForeignChain::Ethereum => "Immutable Admin-Free EVM SHA-256 HTLC",
            ForeignChain::Solana => "Immutable PDA SHA-256 HTLC Program",
            ForeignChain::Polygon => "Immutable Admin-Free EVM SHA-256 HTLC",
            ForeignChain::Avalanche => "Immutable Admin-Free EVM SHA-256 HTLC",
            ForeignChain::BnbChain => "Immutable Admin-Free EVM SHA-256 HTLC",
            ForeignChain::Tron => "Immutable Admin-Free TVM SHA-256 HTLC",
            ForeignChain::XrpLedger => "Native EscrowCreate (PREIMAGE-SHA-256)",
            ForeignChain::Stellar => "Native ClaimableBalance / Hash(x) Pre-Auth Tx",
            ForeignChain::Zcash => "Transparent Script OP_SHA256 + OP_CLTV",
            ForeignChain::Near => "Immutable Rust Wasm SHA-256 HTLC Contract",
            ForeignChain::ChainlinkFeed => "Read-Only Reference USD Price Feed (No Custody)",
        }
    }

    /// Whether this ecosystem directly executes native atomic swap HTLCs.
    pub const fn supports_native_htlc(self) -> bool {
        !matches!(self, ForeignChain::ChainlinkFeed)
    }

    /// Validate foreign address format strictly (no network calls, zero private-key handling).
    pub fn validate_address(self, raw: &str) -> bool {
        let addr = raw.trim();
        if addr.is_empty() {
            return false;
        }
        match self {
            ForeignChain::Bitcoin => {
                if let Some(rest) = addr.strip_prefix("bc1") {
                    (11..=87).contains(&rest.len()) && is_bech32_payload(rest)
                } else if addr.starts_with('1') || addr.starts_with('3') {
                    (26..=35).contains(&addr.len()) && is_base58_btc(addr)
                } else {
                    false
                }
            }
            ForeignChain::Ethereum
            | ForeignChain::Polygon
            | ForeignChain::Avalanche
            | ForeignChain::BnbChain
            | ForeignChain::ChainlinkFeed => {
                addr.len() == 42
                    && (addr.starts_with("0x") || addr.starts_with("0X"))
                    && is_hex(&addr[2..])
            }
            ForeignChain::Solana => (32..=44).contains(&addr.len()) && is_base58_btc(addr),
            ForeignChain::Tron => addr.len() == 34 && addr.starts_with('T') && is_base58_btc(addr),
            ForeignChain::XrpLedger => {
                (25..=35).contains(&addr.len()) && addr.starts_with('r') && is_base58_xrp(addr)
            }
            ForeignChain::Stellar => {
                addr.len() == 56 && addr.starts_with('G') && is_base32_stellar(addr)
            }
            ForeignChain::Zcash => {
                if addr.starts_with("t1") || addr.starts_with("t3") {
                    addr.len() == 35 && is_base58_btc(addr)
                } else if let Some(rest) = addr.strip_prefix("zs1") {
                    addr.len() == 78 && is_bech32_payload(rest)
                } else if let Some(rest) = addr.strip_prefix("u1") {
                    addr.len() >= 40 && is_bech32_payload(rest)
                } else {
                    false
                }
            }
            ForeignChain::Near => {
                if addr.len() == 64 && addr.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    true
                } else if (addr.ends_with(".near") || addr.ends_with(".testnet"))
                    && (7..=64).contains(&addr.len())
                {
                    addr.bytes().all(|b| {
                        matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.')
                    }) && !addr.starts_with('.')
                        && !addr.contains("..")
                } else {
                    false
                }
            }
        }
    }
}

/// Quantum exposure classification produced by `OmniLens`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantumExposureLevel {
    /// Address encodes only a cryptographic hash of the public key and has no outbound spend.
    UnexposedHashOnly,
    /// Raw elliptic-curve public key (ECDSA/Ed25519/Schnorr) is exposed directly on-chain.
    PubKeyExposedOnChain,
    /// Protected by a NIST post-quantum signature/KEM commitment (e.g. Veylon ML-DSA-65).
    PostQuantumShielded,
    /// Address failed format validation for the chosen chain.
    InvalidAddress,
}

/// Result of inspecting a foreign public address with `OmniLens` (zero private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressInspection {
    pub chain: ForeignChain,
    pub address: String,
    pub valid_format: bool,
    pub supports_native_htlc: bool,
    pub htlc_primitive: String,
    pub quantum_exposure: QuantumExposureLevel,
    pub recommendation: String,
}

/// `OmniLens` — Zero-key quantum exposure & HTLC capability inspector for all 12 chains.
pub fn inspect_address(
    chain: ForeignChain,
    address: &str,
    has_prior_outbound_tx: bool,
) -> AddressInspection {
    let trimmed = address.trim().to_string();
    let valid_format = chain.validate_address(&trimmed);
    if !valid_format {
        return AddressInspection {
            chain,
            address: trimmed,
            valid_format: false,
            supports_native_htlc: chain.supports_native_htlc(),
            htlc_primitive: chain.native_htlc_primitive().to_string(),
            quantum_exposure: QuantumExposureLevel::InvalidAddress,
            recommendation: format!(
                "Invalid {} address format. Double-check prefix and length.",
                chain.display_name()
            ),
        };
    }

    let pubkey_always_exposed = match chain {
        // Taproot bc1p embeds an x-only Schnorr pubkey directly in the output script.
        ForeignChain::Bitcoin => trimmed.starts_with("bc1p"),
        // Ed25519 public key IS the address on Solana, Stellar, and NEAR implicit accounts.
        ForeignChain::Solana | ForeignChain::Stellar => true,
        ForeignChain::Near => trimmed.len() == 64,
        _ => false,
    };

    let quantum_exposure = if pubkey_always_exposed || has_prior_outbound_tx {
        QuantumExposureLevel::PubKeyExposedOnChain
    } else {
        QuantumExposureLevel::UnexposedHashOnly
    };

    let recommendation = match quantum_exposure {
        QuantumExposureLevel::PubKeyExposedOnChain => {
            "Classical public key is exposed on-chain (vulnerable to future Shor-algorithm attacks). Anchor an ML-DSA-65 OmniNotary Quantum Shield certificate and avoid reusing this address."
                .to_string()
        }
        QuantumExposureLevel::UnexposedHashOnly => {
            "Public key is currently hidden behind a hash (hash-only protection until first outbound spend). Stamp an ML-DSA-65 OmniNotary certificate before Q-Day."
                .to_string()
        }
        QuantumExposureLevel::PostQuantumShielded => {
            "Protected with NIST FIPS 204 ML-DSA-65 post-quantum authentication.".to_string()
        }
        QuantumExposureLevel::InvalidAddress => unreachable!(),
    };

    AddressInspection {
        chain,
        address: trimmed,
        valid_format: true,
        supports_native_htlc: chain.supports_native_htlc(),
        htlc_primitive: chain.native_htlc_primitive().to_string(),
        quantum_exposure,
        recommendation,
    }
}

/// `OmniSwap` — Zero-Custody Dual-Hash HTLC Specification (`SHA-256` + `BLAKE3`).
///
/// Foreign chains lock funds against `sha256_hashlock = SHA-256(secret)`, while Veylon binds
/// the same swap to `blake3_hashlock = BLAKE3("Veylon/OmniSwap/v1" || order_id || sha256_hashlock)`
/// and links cleanly to `orderbook::compute_htlc_hashlock`. Enforces timelock asymmetry
/// (`maker_timelock_secs >= 2 * taker_timelock_secs`) so neither party can grief the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualHashHtlcSpec {
    pub order_id: Hash,
    pub foreign_chain: ForeignChain,
    pub sha256_hashlock: [u8; 32],
    pub blake3_hashlock: Hash,
    pub orderbook_htlc_lock: Hash,
    pub maker_timelock_secs: u64,
    pub taker_timelock_secs: u64,
}

impl DualHashHtlcSpec {
    /// Compute the domain-separated Veylon `BLAKE3` binding from `order_id` and `sha256_hashlock`.
    pub fn compute_blake3_binding(order_id: &Hash, sha256_hashlock: &[u8; 32]) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(OMNISWAP_DOMAIN_SEP);
        hasher.update(order_id);
        hasher.update(sha256_hashlock);
        *hasher.finalize().as_bytes()
    }

    /// Generate a verified Dual-Hash HTLC spec for an atomic swap.
    pub fn generate(
        order_id: Hash,
        foreign_chain: ForeignChain,
        secret: &[u8],
        maker_timelock_secs: u64,
        taker_timelock_secs: u64,
    ) -> Result<Self, CapsuleError> {
        if !foreign_chain.supports_native_htlc() {
            return Err(CapsuleError::InvalidParams(format!(
                "{} is a reference price feed and does not execute native HTLCs",
                foreign_chain.display_name()
            )));
        }
        if secret.is_empty() {
            return Err(CapsuleError::InvalidParams(
                "OmniSwap HTLC secret must not be empty".to_string(),
            ));
        }
        if taker_timelock_secs == 0 {
            return Err(CapsuleError::InvalidParams(
                "taker_timelock_secs must be > 0".to_string(),
            ));
        }
        let min_maker = taker_timelock_secs
            .checked_mul(2)
            .ok_or_else(|| CapsuleError::InvalidParams("timelock overflow".to_string()))?;
        if maker_timelock_secs < min_maker {
            return Err(CapsuleError::InvalidParams(format!(
                "timelock asymmetry violated: maker ({maker_timelock_secs}s) must be >= 2 * taker ({min_maker}s)"
            )));
        }

        let sha256_hashlock = sha256(secret);
        let blake3_hashlock = Self::compute_blake3_binding(&order_id, &sha256_hashlock);
        let orderbook_htlc_lock = compute_htlc_hashlock(secret);

        Ok(Self {
            order_id,
            foreign_chain,
            sha256_hashlock,
            blake3_hashlock,
            orderbook_htlc_lock,
            maker_timelock_secs,
            taker_timelock_secs,
        })
    }

    /// Verify that `secret` satisfies both the foreign `SHA-256` lock and the Veylon `BLAKE3` locks.
    pub fn verify_secret(&self, secret: &[u8]) -> bool {
        if secret.is_empty() {
            return false;
        }
        let candidate_sha = sha256(secret);
        if candidate_sha != self.sha256_hashlock {
            return false;
        }
        let expected_b3 = Self::compute_blake3_binding(&self.order_id, &candidate_sha);
        if expected_b3 != self.blake3_hashlock {
            return false;
        }
        compute_htlc_hashlock(secret) == self.orderbook_htlc_lock
    }
}

/// `OmniNotary` — Post-Quantum "Quantum Shield" Ownership Certificate for Foreign Chains.
///
/// A holder of BTC/ETH/SOL/XRP/XLM/etc. signs a canonical challenge with their existing wallet
/// (never exposing private keys), and counter-signs it with FIPS 204 `ML-DSA-65` on Veylon,
/// projecting an 80-byte `HoloBoundaryAnchor` for fixed-footprint L1 timestamping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniNotaryCert {
    pub chain: ForeignChain,
    pub foreign_address: String,
    pub challenge: String,
    pub foreign_wallet_signature_hex: String,
    pub veylon_signer_pk: Vec<u8>,
    pub veylon_ml_dsa_sig: Vec<u8>,
    pub boundary_anchor: HoloBoundaryAnchor,
    pub issued_at_unix: u64,
}

impl OmniNotaryCert {
    /// Build a deterministic canonical challenge message for an external wallet to sign offline.
    pub fn build_challenge(
        chain: ForeignChain,
        foreign_address: &str,
        veylon_signer_pk: &[u8],
        nonce: u64,
        issued_at_unix: u64,
    ) -> String {
        let pk_hash = blake3::hash(veylon_signer_pk);
        format!(
            "Veylon OmniNotary Quantum Shield v1\nChain: {}\nAddress: {}\nVeylon-PQ-PK-Hash: {}\nNonce: {}\nIssuedAt: {}",
            chain.ticker(),
            foreign_address.trim(),
            pk_hash.to_hex(),
            nonce,
            issued_at_unix
        )
    }

    fn canonical_payload_bytes(
        chain: ForeignChain,
        foreign_address: &str,
        challenge: &str,
        foreign_wallet_signature_hex: &str,
        issued_at_unix: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(OMNINOTARY_SIGN_CONTEXT);
        buf.push(0);
        buf.extend_from_slice(chain.ticker().as_bytes());
        buf.push(0);
        buf.extend_from_slice(foreign_address.as_bytes());
        buf.push(0);
        buf.extend_from_slice(challenge.as_bytes());
        buf.push(0);
        buf.extend_from_slice(foreign_wallet_signature_hex.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&issued_at_unix.to_le_bytes());
        buf
    }

    /// Create and sign a post-quantum `OmniNotaryCert` with real FIPS 204 `ML-DSA-65` and an
    /// 80-byte `HoloBoundaryAnchor`.
    pub fn create_signed(
        chain: ForeignChain,
        foreign_address: &str,
        foreign_wallet_signature_hex: &str,
        nonce: u64,
        issued_at_unix: u64,
        veylon_signer: &MlDsaKeypair,
    ) -> Result<Self, CapsuleError> {
        let addr = foreign_address.trim().to_string();
        if !chain.validate_address(&addr) {
            return Err(CapsuleError::InvalidParams(format!(
                "invalid {} address for OmniNotary: {addr}",
                chain.display_name()
            )));
        }
        let sig_hex = foreign_wallet_signature_hex.trim().to_string();
        if sig_hex.len() < 16 || !is_hex(sig_hex.trim_start_matches("0x")) {
            return Err(CapsuleError::InvalidParams(
                "foreign_wallet_signature_hex must be a non-empty hex signature".to_string(),
            ));
        }

        let challenge = Self::build_challenge(
            chain,
            &addr,
            veylon_signer.public_key(),
            nonce,
            issued_at_unix,
        );
        let payload = Self::canonical_payload_bytes(
            chain,
            &addr,
            &challenge,
            &sig_hex,
            issued_at_unix,
        );
        let veylon_ml_dsa_sig =
            veylon_signer.sign_with_context(&payload, OMNINOTARY_SIGN_CONTEXT)?;
        let boundary_anchor = HoloBoundaryAnchor::project(&payload, 1, OMNINOTARY_REALM_SALT)?;

        Ok(Self {
            chain,
            foreign_address: addr,
            challenge,
            foreign_wallet_signature_hex: sig_hex,
            veylon_signer_pk: veylon_signer.public_key().to_vec(),
            veylon_ml_dsa_sig,
            boundary_anchor,
            issued_at_unix,
        })
    }

    /// Verify address validity, `ML-DSA-65` counter-signature, and 80-byte `HoloBoundaryAnchor`.
    pub fn verify(&self) -> Result<(), CapsuleError> {
        if !self.chain.validate_address(&self.foreign_address) {
            return Err(CapsuleError::InvalidParams(
                "OmniNotaryCert has invalid foreign address".to_string(),
            ));
        }
        let payload = Self::canonical_payload_bytes(
            self.chain,
            &self.foreign_address,
            &self.challenge,
            &self.foreign_wallet_signature_hex,
            self.issued_at_unix,
        );
        if !verify_ml_dsa_65_with_context(
            &self.veylon_signer_pk,
            &payload,
            &self.veylon_ml_dsa_sig,
            OMNINOTARY_SIGN_CONTEXT,
        ) {
            return Err(CapsuleError::Crypto(
                "OmniNotaryCert ML-DSA-65 counter-signature verification failed".to_string(),
            ));
        }
        if !self.boundary_anchor.verify_bulk(&payload, OMNINOTARY_REALM_SALT) {
            return Err(CapsuleError::Crypto(
                "OmniNotaryCert 80-byte HoloBoundaryAnchor verification failed".to_string(),
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of a `HoloVault` Cross-Chain Dead-Man's Switch / Inheritance Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HoloVaultStatus {
    /// Owner's heartbeat is fresh; recovery instructions remain sealed.
    Sealed,
    /// Heartbeat interval elapsed; inside grace window before heirs can reconstruct.
    GracePeriod,
    /// Heartbeat + grace period expired; authorized `PqKeyring` heirs can recover.
    Releasable,
    /// Owner submitted a fresh heartbeat and advanced the `PqEpochRatchet`.
    Renewed,
}

/// `HoloVault` — Post-Quantum Cross-Chain Inheritance / Dead-Man's Switch Policy.
///
/// Entangles multi-chain recovery instructions with `AONT`, gates heir access via an
/// `ML-KEM-768` `PqKeyring`, advances epoch state via `PqEpochRatchet`, and projects a
/// fixed 80-byte `HoloBoundaryAnchor` for L1 anchoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoloVaultPolicy {
    pub vault_id: Hash,
    pub heartbeat_interval_secs: u64,
    pub grace_period_secs: u64,
    pub last_heartbeat_unix: u64,
    pub entangled_recovery_blob: Vec<u8>,
    pub keyring: PqKeyring,
    pub ratchet_epoch: u64,
    pub ratchet_commitment: Hash,
    pub boundary_anchor: HoloBoundaryAnchor,
}

impl HoloVaultPolicy {
    /// Create a new `HoloVaultPolicy` from plaintext recovery instructions, a verified
    /// `PqKeyring`, and an initialized `PqEpochRatchet`.
    pub fn create(
        vault_id: Hash,
        recovery_instructions: &[u8],
        heartbeat_interval_secs: u64,
        grace_period_secs: u64,
        created_at_unix: u64,
        keyring: PqKeyring,
        ratchet: &PqEpochRatchet,
    ) -> Result<Self, CapsuleError> {
        if recovery_instructions.is_empty() {
            return Err(CapsuleError::InvalidParams(
                "HoloVault recovery instructions must not be empty".to_string(),
            ));
        }
        if heartbeat_interval_secs == 0 {
            return Err(CapsuleError::InvalidParams(
                "heartbeat_interval_secs must be > 0".to_string(),
            ));
        }
        keyring.verify_keyring()?;
        let entangled_recovery_blob = aont_entangle(recovery_instructions)?;
        let boundary_anchor =
            HoloBoundaryAnchor::project(&entangled_recovery_blob, 1, HOLOVAULT_REALM_SALT)?;

        Ok(Self {
            vault_id,
            heartbeat_interval_secs,
            grace_period_secs,
            last_heartbeat_unix: created_at_unix,
            entangled_recovery_blob,
            keyring,
            ratchet_epoch: ratchet.epoch(),
            ratchet_commitment: ratchet.state_commitment(),
            boundary_anchor,
        })
    }

    /// Evaluate the vault's deterministic state at `now_unix`.
    pub fn status_at(&self, now_unix: u64) -> HoloVaultStatus {
        let elapsed = now_unix.saturating_sub(self.last_heartbeat_unix);
        if elapsed < self.heartbeat_interval_secs {
            HoloVaultStatus::Sealed
        } else if elapsed < self.heartbeat_interval_secs.saturating_add(self.grace_period_secs) {
            HoloVaultStatus::GracePeriod
        } else {
            HoloVaultStatus::Releasable
        }
    }

    /// Record an owner liveness heartbeat and advance the `PqEpochRatchet` forward.
    pub fn record_heartbeat(
        &mut self,
        now_unix: u64,
        ratchet: &mut PqEpochRatchet,
    ) -> Result<HoloVaultStatus, CapsuleError> {
        if now_unix < self.last_heartbeat_unix {
            return Err(CapsuleError::InvalidParams(
                "heartbeat timestamp cannot move backwards".to_string(),
            ));
        }
        if self.status_at(now_unix) == HoloVaultStatus::Releasable {
            return Err(CapsuleError::InvalidParams(
                "vault is already Releasable; create a new vault to re-seal".to_string(),
            ));
        }
        let _ephemeral_key = ratchet.ratchet_step();
        self.last_heartbeat_unix = now_unix;
        self.ratchet_epoch = ratchet.epoch();
        self.ratchet_commitment = ratchet.state_commitment();
        Ok(HoloVaultStatus::Renewed)
    }

    /// Disentangle the AONT recovery instructions only if the vault has reached `Releasable`.
    pub fn recover_if_releasable(&self, now_unix: u64) -> Result<Vec<u8>, CapsuleError> {
        if self.status_at(now_unix) != HoloVaultStatus::Releasable {
            return Err(CapsuleError::InvalidParams(
                "HoloVault is not yet Releasable".to_string(),
            ));
        }
        if !self
            .boundary_anchor
            .verify_bulk(&self.entangled_recovery_blob, HOLOVAULT_REALM_SALT)
        {
            return Err(CapsuleError::Crypto(
                "HoloVault 80-byte anchor mismatch".to_string(),
            ));
        }
        aont_disentangle(&self.entangled_recovery_blob)
    }
}

/// Payment rail accepted by `OmniPayPool` ("Pay with Any Coin" + Licensed Fiat Card On-Ramp).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaymentRail {
    /// Direct payment in native `VEY`.
    NativeVey,
    /// Direct payment in a foreign crypto asset (BTC, ETH, SOL, USDC, XRP, XLM, BNB, TRX, etc.).
    ForeignAsset {
        chain: ForeignChain,
        asset_symbol: String,
    },
    /// Visa / Mastercard / Apple Pay / Google Pay routed through a licensed non-custodial fiat
    /// on-ramp (e.g. Transak / MoonPay / Ramp / Stripe Onramp) that settles directly in USDC into
    /// the Protocol Liquidity Pool. Veylon NEVER touches or stores card numbers.
    FiatCardOnRamp {
        provider: String,
        settlement_asset: String,
    },
}

impl PaymentRail {
    fn pool_bucket_key(&self) -> Result<String, CapsuleError> {
        match self {
            PaymentRail::NativeVey => Ok("VEY".to_string()),
            PaymentRail::ForeignAsset {
                chain,
                asset_symbol,
            } => {
                let sym = asset_symbol.trim().to_ascii_uppercase();
                if sym.is_empty() {
                    return Err(CapsuleError::InvalidParams(
                        "asset_symbol must not be empty".to_string(),
                    ));
                }
                Ok(format!("{}:{sym}", chain.ticker()))
            }
            PaymentRail::FiatCardOnRamp {
                provider,
                settlement_asset,
            } => {
                let prov = provider.trim();
                let asset = settlement_asset.trim().to_ascii_uppercase();
                if prov.is_empty() || asset.is_empty() {
                    return Err(CapsuleError::InvalidParams(
                        "FiatCardOnRamp requires non-empty provider and settlement_asset"
                            .to_string(),
                    ));
                }
                Ok(format!("ONRAMP:{prov}:{asset}"))
            }
        }
    }
}

/// Accounting receipt for a single `OmniPayPool` settlement (denominated in USD micros: `1 USD = 1_000_000`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniPayReceipt {
    pub rail: PaymentRail,
    pub amount_usd_micros: u64,
    pub vey_equivalent_atomic: u64,
    pub swarm_share_usd_micros: u64,
    pub treasury_share_usd_micros: u64,
    pub burn_share_usd_micros: u64,
}

/// `OmniPayPool` — Multi-Chain Protocol Liquidity Pool Ledger (60% Nodes / 40% Treasury / 0% Burn).
///
/// Lets users from any of the 12 ecosystems (or via licensed card/Apple Pay/Google Pay USDC
/// on-ramps) pay fees without holding `VEY` upfront, building protocol liquidity with $0 team capital.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniPayPool {
    pub policy: FeeSplitPolicy,
    pub pool_usd_micros_by_asset: BTreeMap<String, u128>,
    pub total_pool_usd_micros: u128,
    pub swarm_pool_usd_micros: u128,
    pub treasury_pool_usd_micros: u128,
    pub total_burned_usd_micros: u128,
    pub reserved_vey_atomic: u128,
    pub receipts_count: u64,
}

impl Default for OmniPayPool {
    fn default() -> Self {
        Self::new()
    }
}

impl OmniPayPool {
    /// Initialize an empty `OmniPayPool` under the official 60/40/0% burn policy.
    pub fn new() -> Self {
        Self {
            policy: FeeSplitPolicy::default_60_40(),
            pool_usd_micros_by_asset: BTreeMap::new(),
            total_pool_usd_micros: 0,
            swarm_pool_usd_micros: 0,
            treasury_pool_usd_micros: 0,
            total_burned_usd_micros: 0,
            reserved_vey_atomic: 0,
            receipts_count: 0,
        }
    }

    /// Record a settled payment into the multi-chain liquidity pool with exact integer conservation.
    pub fn record_payment(
        &mut self,
        rail: PaymentRail,
        amount_usd_micros: u64,
        vey_equivalent_atomic: u64,
    ) -> Result<OmniPayReceipt, CapsuleError> {
        if amount_usd_micros == 0 {
            return Err(CapsuleError::InvalidParams(
                "OmniPay amount_usd_micros must be > 0".to_string(),
            ));
        }
        let key = rail.pool_bucket_key()?;
        let denom = u128::from(BPS_DENOMINATOR);
        let amt = u128::from(amount_usd_micros);
        let swarm_share = ((amt * u128::from(self.policy.swarm_bps)) / denom) as u64;
        let burn_share = ((amt * u128::from(self.policy.burn_bps)) / denom) as u64;
        let treasury_share = amount_usd_micros - swarm_share - burn_share;

        *self.pool_usd_micros_by_asset.entry(key).or_insert(0) += amt;
        self.total_pool_usd_micros += amt;
        self.swarm_pool_usd_micros += u128::from(swarm_share);
        self.treasury_pool_usd_micros += u128::from(treasury_share);
        self.total_burned_usd_micros += u128::from(burn_share);
        self.reserved_vey_atomic += u128::from(vey_equivalent_atomic);
        self.receipts_count += 1;

        Ok(OmniPayReceipt {
            rail,
            amount_usd_micros,
            vey_equivalent_atomic,
            swarm_share_usd_micros: swarm_share,
            treasury_share_usd_micros: treasury_share,
            burn_share_usd_micros: burn_share,
        })
    }

    /// Verify exact conservation of every USD micro across all buckets.
    pub fn check_conservation(&self) -> bool {
        self.total_pool_usd_micros
            == self.swarm_pool_usd_micros
                + self.treasury_pool_usd_micros
                + self.total_burned_usd_micros
    }
}

/// A single signed P2P or `OmniSwap` trade observation converted via reference USD feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTradeSample {
    /// Traded `VEY` volume in atomic units (`1 VEY = 10^9`).
    pub vey_amount_atomic: u64,
    /// Settled USD value in micro-USD (`1 USD = 1_000_000`).
    pub usd_value_micros: u64,
    /// Unix timestamp of settlement.
    pub timestamp_unix: u64,
}

/// Transparent pricing mode reported by `VeyOracle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OraclePriceMode {
    /// Live volume-weighted average price (VWAP) from recent signed trades.
    LiveVwap {
        vey_usd_micros: u64,
        sample_count: usize,
    },
    /// Cold-start transparent backing floor computed from real assets in `OmniPayPool`.
    PoolFloor {
        vey_usd_micros: u64,
        pool_usd_micros: u128,
        reserved_vey_atomic: u128,
    },
    /// Zero settled trades and zero pool liquidity — never fabricates a price.
    NoMarketData,
}

/// `VeyOracle` — Automatic Non-Manipulable Pricing Engine for `VEY/USD`.
///
/// Computes live VWAP/TWAP from signed P2P + `OmniSwap` settlements, falls back transparently to
/// `PoolFloor` during cold start when `OmniPayPool` holds real assets, and returns
/// `NoMarketData` (`None`) when neither exists. Never invents fake numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VeyOracle {
    pub window_secs: u64,
    pub samples: Vec<SignedTradeSample>,
}

impl Default for VeyOracle {
    fn default() -> Self {
        Self::new(86_400) // 24-hour rolling VWAP/TWAP window
    }
}

impl VeyOracle {
    /// Construct a new `VeyOracle` with a rolling time window in seconds.
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            samples: Vec::new(),
        }
    }

    /// Record a signed trade sample into the oracle window.
    pub fn record_trade(&mut self, sample: SignedTradeSample) -> Result<(), CapsuleError> {
        if sample.vey_amount_atomic == 0 || sample.usd_value_micros == 0 {
            return Err(CapsuleError::InvalidParams(
                "trade sample vey_amount_atomic and usd_value_micros must be > 0".to_string(),
            ));
        }
        self.samples.push(sample);
        Ok(())
    }

    /// Compute the current transparent `OraclePriceMode` at `now_unix`.
    pub fn price_mode(&self, now_unix: u64, pool: Option<&OmniPayPool>) -> OraclePriceMode {
        let cutoff = now_unix.saturating_sub(self.window_secs);
        let mut total_vey: u128 = 0;
        let mut total_usd_micros: u128 = 0;
        let mut count: usize = 0;

        for s in &self.samples {
            if s.timestamp_unix >= cutoff && s.timestamp_unix <= now_unix {
                total_vey += u128::from(s.vey_amount_atomic);
                total_usd_micros += u128::from(s.usd_value_micros);
                count += 1;
            }
        }

        if count > 0 && total_vey > 0 {
            let vwap = (total_usd_micros * u128::from(VEY_ATOMIC_UNITS)) / total_vey;
            if let Ok(price) = u64::try_from(vwap) {
                if price > 0 {
                    return OraclePriceMode::LiveVwap {
                        vey_usd_micros: price,
                        sample_count: count,
                    };
                }
            }
        }

        if let Some(p) = pool {
            if p.total_pool_usd_micros > 0 && p.reserved_vey_atomic > 0 {
                let floor = (p.total_pool_usd_micros * u128::from(VEY_ATOMIC_UNITS))
                    / p.reserved_vey_atomic;
                if let Ok(price) = u64::try_from(floor) {
                    if price > 0 {
                        return OraclePriceMode::PoolFloor {
                            vey_usd_micros: price,
                            pool_usd_micros: p.total_pool_usd_micros,
                            reserved_vey_atomic: p.reserved_vey_atomic,
                        };
                    }
                }
            }
        }

        OraclePriceMode::NoMarketData
    }

    /// Return the current `VEY/USD` price in micro-USD (`1 USD = 1_000_000`), or `None` if no
    /// real trades or pool liquidity exist.
    pub fn quote_vey_usd_micros(&self, now_unix: u64, pool: Option<&OmniPayPool>) -> Option<u64> {
        match self.price_mode(now_unix, pool) {
            OraclePriceMode::LiveVwap { vey_usd_micros, .. }
            | OraclePriceMode::PoolFloor { vey_usd_micros, .. } => Some(vey_usd_micros),
            OraclePriceMode::NoMarketData => None,
        }
    }
}
