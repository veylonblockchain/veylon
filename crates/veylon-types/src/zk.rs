//! Zero-knowledge private payments (QIP-0043).
//!
//! Before: a private payment carries `veylon-stark-v2-rp128` (or the wide `veylon-stark-v3-in16-rp128`).
//! Those proofs are sound but not zero-knowledge. With this rule a bundle may instead carry the
//! zero-knowledge form of the same statement: `veylon-stark-v3-zk` (1 to 4 inputs) or
//! `veylon-stark-v3-zk-in16` (1 to 16 inputs, only where wide transactions are already active).
//!
//! Switching on: miner vote `shielded-zk` (bit 8), the usual 90 % of one signal window. A node that
//! does not know the rule would refuse such a block, so the vote counts only upgraded miners.
//!
//! Off switch: miner vote `shielded-zk-off` (bit 11). It never expires and no software signals it by
//! itself. Once active, zero-knowledge bundles are refused again and the chain runs exactly as before.
//! The old proof systems stay valid in every state, so nothing an older wallet does stops working.

/// Vote that makes the zero-knowledge proof systems valid.
pub const ZK_DEPLOYMENT: &str = "shielded-zk";
pub const ZK_DEPLOYMENT_BIT: u32 = 8;
/// Vote that switches them off again.
pub const ZK_OFF_DEPLOYMENT: &str = "shielded-zk-off";
pub const ZK_OFF_DEPLOYMENT_BIT: u32 = 11;
