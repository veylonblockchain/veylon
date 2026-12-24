//! T9 testnet EVM transactions + B1-B3 testnet bridges / HTLC atomic swaps: wire types and
//! helpers. Every transaction here is authorised by a Veylon post-quantum account signature
//! (ML-DSA-65 by default, via crypto-agility); ECDSA / 20-byte-key transactions do not exist.
//!
//! SAFETY: all of these are rejected unless the chain's PowParams enable them
//! (evm_enabled / bridges_enabled). MAINNET v2.0.0: both true (owner decision 2026-12-12, no external audit).
//! TESTNET ONLY — federated/custodial relayer set until light-client verification and external audit.
use crate::H256;
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::hash;
use veylon_crypto::serde_hex::{bytes, h256};

/// Testnet EVM gas price paid in VEY base units ("veils") per unit of gas limit (flat, up front).
pub const EVM_GAS_PRICE_VEILS: u64 = 1;
/// Max total EVM gas limit per block.
pub const EVM_BLOCK_GAS_LIMIT: u64 = 30_000_000;
/// HTLC preimages are exactly 32 bytes (standard for cross-chain atomic swaps; avoids
/// length-mismatch attacks between chains).
pub const HTLC_PREIMAGE_LEN: usize = 32;
/// Max HTLC lifetime in blocks.
pub const HTLC_MAX_LOCK_BLOCKS: u64 = 1_000_000;

pub const BRIDGE_SECURITY_LABEL: &str = "TESTNET ONLY — federated/custodial relayer set until light-client verification and external audit";

/// 20-byte EVM address of a Veylon account (last 20 bytes of a domain-separated hash of the
/// 32-byte account id). Only used inside the EVM; there is no key behind it.
pub fn evm_address(account: &H256) -> [u8; 20] {
    let h = hash("veylon.evm.addr.v1", &[account]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

/// Numeric EIP-155-style chain id reported by CHAINID / eth_chainId.
pub fn evm_chain_id(chain_id: &str) -> u64 {
    match chain_id {
        c if c.contains("mainnet") => 0x5645_0001,
        c if c.contains("testnet-v2") => 0x5645_0002,
        c => {
            let h = hash("veylon.eth.chainid.v1", &[c.as_bytes()]);
            0x4000_0000 | (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as u64 & 0x3fff_ffff)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BridgeChain {
    Ethereum,
    Solana,
}

impl BridgeChain {
    pub fn name(&self) -> &'static str {
        match self {
            BridgeChain::Ethereum => "ethereum",
            BridgeChain::Solana => "solana",
        }
    }
    pub fn parse(s: &str) -> Option<BridgeChain> {
        match s.to_ascii_lowercase().as_str() {
            "ethereum" | "eth" | "sepolia" => Some(BridgeChain::Ethereum),
            "solana" | "sol" => Some(BridgeChain::Solana),
            _ => None,
        }
    }
    /// 1:1 wrapped token. Both have 9 decimals on Veylon: 1 wETH unit = 1 gwei, 1 wSOL unit = 1 lamport.
    pub fn wrapped_symbol(&self) -> &'static str {
        match self {
            BridgeChain::Ethereum => "wETH",
            BridgeChain::Solana => "wSOL",
        }
    }
    /// Wormhole chain id (Solana = 1, Ethereum = 2; testnets reuse them in Wormhole testnet).
    pub fn wormhole_chain_id(&self) -> u16 {
        match self {
            BridgeChain::Ethereum => 2,
            BridgeChain::Solana => 1,
        }
    }
    /// Expected destination address length on the source chain (ETH 20, Solana 32).
    pub fn dest_len(&self) -> usize {
        match self {
            BridgeChain::Ethereum => 20,
            BridgeChain::Solana => 32,
        }
    }
}

/// Deterministic token id of a wrapped asset (lives in the native token table).
pub fn wrapped_token_id(chain: BridgeChain) -> H256 {
    hash("veylon.bridge.wrapped.v1", &[chain.name().as_bytes()])
}

/// A lock event on the source chain, as observed by the relayer / guardian committee.
/// Ethereum: emitter = lock contract (20 bytes), source_tx = tx hash, sequence = deposit nonce.
/// Solana: Wormhole-style VAA (emitter_chain, emitter_address, sequence); source_tx optional.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMessage {
    pub chain: BridgeChain,
    pub emitter_chain: u16,
    #[serde(with = "bytes")]
    pub emitter: Vec<u8>,
    #[serde(with = "bytes")]
    pub source_tx: Vec<u8>,
    pub sequence: u64,
    pub timestamp: u32,
    pub consistency_level: u8,
    /// wrapped-token base units (9 decimals)
    pub amount: u64,
    #[serde(with = "h256")]
    pub recipient: H256,
    /// Automatic purchase ("buy VEY with the foreign coin"): when above 0, the minted wrapped coin
    /// is swapped for VEY in the wrapped coin's pool in the same transaction, and the buyer must
    /// get at least this much VEY (base units). 0 = plain deposit. Part of the signed body, so the
    /// guardians attest the buyer's intent. Only on networks listed in `BRIDGE_BUY_CHAINS`.
    #[serde(default)]
    pub buy_min_vey: u64,
}

/// Networks where a deposit may carry `buy_min_vey` (auto-buy). Mainnet is NOT listed: there it
/// stays off until a QIP and the owner's decision.
pub const BRIDGE_BUY_CHAINS: &[(&str, u64)] = &[("veylon-testnet-v3", 0), ("veylon-devnet-flex", 0)];

pub fn bridge_buy_active(chain_id: &str, height: u64) -> bool {
    BRIDGE_BUY_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| height >= *h)
}

fn left_pad32(b: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    let n = b.len().min(32);
    o[32 - n..].copy_from_slice(&b[b.len() - n..]);
    o
}

impl BridgeMessage {
    /// Wormhole v1 VAA body layout (big-endian): timestamp u32, nonce u32 (0), emitter_chain u16,
    /// emitter_address [32], sequence u64, consistency_level u8, payload = 0x01 || amount u256 ||
    /// recipient [32] || source_tx [32]. Signatures here are ML-DSA-65 from the Veylon testnet
    /// committee, NOT real Wormhole guardian secp256k1 signatures.
    pub fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(51 + 97);
        b.extend_from_slice(&self.timestamp.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&self.emitter_chain.to_be_bytes());
        b.extend_from_slice(&left_pad32(&self.emitter));
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.push(self.consistency_level);
        // payload 1 = plain deposit (unchanged); payload 2 = deposit + automatic purchase
        b.push(if self.buy_min_vey > 0 { 2 } else { 1 });
        b.extend_from_slice(&left_pad32(&self.amount.to_be_bytes()));
        b.extend_from_slice(&self.recipient);
        b.extend_from_slice(&left_pad32(&self.source_tx));
        if self.buy_min_vey > 0 {
            b.extend_from_slice(&self.buy_min_vey.to_be_bytes());
        }
        b
    }
    /// What each committee member signs (bound to the Veylon chain id: no cross-chain replay).
    pub fn digest(&self, chain_id: &str) -> H256 {
        hash("veylon.bridge.attest.v1", &[chain_id.as_bytes(), self.chain.name().as_bytes(), &self.body()])
    }
    /// Replay key: Ethereum (source_chain, source_tx_hash, nonce); Solana VAA (emitter_chain,
    /// emitter_address, sequence).
    pub fn replay_key(&self) -> H256 {
        match self.chain {
            BridgeChain::Ethereum => hash("veylon.bridge.replay.eth.v1", &[&self.emitter_chain.to_be_bytes(), &left_pad32(&self.source_tx), &self.sequence.to_be_bytes()]),
            BridgeChain::Solana => hash("veylon.bridge.replay.vaa.v1", &[&self.emitter_chain.to_be_bytes(), &left_pad32(&self.emitter), &self.sequence.to_be_bytes()]),
        }
    }
}

/// One committee member's signature (index into the committee's member list).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerSig {
    pub index: u16,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

/// Committee attestation that a withdrawal ticket was released on the source chain.
pub fn bridge_release_digest(chain_id: &str, ticket: &H256, release_tx: &[u8]) -> H256 {
    hash("veylon.bridge.release.v1", &[chain_id.as_bytes(), ticket, release_tx])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashLock {
    /// SHA-256(preimage): Bitcoin Script OP_SHA256 compatible.
    Sha256,
    /// RIPEMD-160(SHA-256(preimage)): Bitcoin Script OP_HASH160 compatible (20-byte lock).
    Hash160,
    /// BLAKE3(preimage) (Veylon-native).
    Blake3,
}

impl HashLock {
    pub fn parse(s: &str) -> Option<HashLock> {
        match s.to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Some(HashLock::Sha256),
            "hash160" => Some(HashLock::Hash160),
            "blake3" => Some(HashLock::Blake3),
            _ => None,
        }
    }
    pub fn lock_len(&self) -> usize {
        match self {
            HashLock::Hash160 => 20,
            _ => 32,
        }
    }
    pub fn digest(&self, preimage: &[u8]) -> Vec<u8> {
        match self {
            HashLock::Sha256 => <sha2::Sha256 as sha2::Digest>::digest(preimage).to_vec(),
            HashLock::Hash160 => {
                let s = <sha2::Sha256 as sha2::Digest>::digest(preimage);
                <ripemd::Ripemd160 as ripemd::Digest>::digest(s.as_slice()).to_vec()
            }
            HashLock::Blake3 => blake3::hash(preimage).as_bytes().to_vec(),
        }
    }
}

/// Id of the HTLC created by (sender account, sender nonce): known before the tx is mined.
pub fn htlc_id(chain_id: &str, sender: &H256, nonce: u64) -> H256 {
    hash("veylon.htlc.id.v1", &[chain_id.as_bytes(), sender, &nonce.to_le_bytes()])
}
/// Id of the bridge withdrawal ticket created by (owner account, owner nonce).
pub fn bridge_ticket_id(chain_id: &str, owner: &H256, nonce: u64) -> H256 {
    hash("veylon.bridge.ticket.v1", &[chain_id.as_bytes(), owner, &nonce.to_le_bytes()])
}
