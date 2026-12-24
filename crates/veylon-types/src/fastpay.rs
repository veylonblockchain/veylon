//! Fast payments (proposal FAST-PAYMENTS-PROPOSAL, point 1): a miner may ask for the block reward
//! as a PUBLIC account balance instead of a new small private note.
//!
//! Why: a private payment can spend at most 4 notes, and mining gives one small note per block, so
//! a miner's balance turns into thousands of small notes that must be merged before they can be
//! sent. A public balance is one number: any amount moves in one transparent transfer, in the
//! next block, with no merging. It is opt-in (the default stays private notes) and it only
//! changes what a miner chooses to show about their OWN reward; nobody else loses privacy.
//!
//! Consensus rule (needs the owner's approval card before it can start on mainnet): from the
//! activation height a coinbase on a shielded chain may carry `payouts` (public credits) next to,
//! or instead of, `outputs` (private notes). The total is still capped by subsidy plus fees.
//! Before the activation height such a block is invalid, exactly as before.

/// Chains with the rule and the first block where it is valid. `u64::MAX` = not active.
/// Mainnet: from block 58 000, the same height as the DEX (owner order "качи всичко на майннет",
/// 2026-12-23). Nodes older than 3.0.18 refuse a public-payout block, so they must be updated first.
pub const FASTPAY_MAINNET_HEIGHT: u64 = 58_000;
pub const FASTPAY_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", FASTPAY_MAINNET_HEIGHT), ("veylon-testnet-v3", 0), ("veylon-devnet-flex", 0), ("veylon-devnet-sm", 0)];

/// Is a public-payout coinbase valid at `height` on `chain_id`?
pub fn public_payout_active(chain_id: &str, height: u64) -> bool {
    FASTPAY_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| *h != u64::MAX && height >= *h)
}

// ---------------------------------------------------------------------------------------------
// Fast receipts (point 3): no consensus change. A node that accepted a transaction into its pool
// (valid, no conflict with any other pending transaction it knows) signs "seen, no conflict" with
// its permanent ML-DSA-65 identity. The wallet shows "accepted by N nodes" within a second. This is
// NOT final settlement (a block still has to confirm it): it is signed evidence that a node which
// later accepts a conflicting spend contradicts itself in writing.
// ---------------------------------------------------------------------------------------------

/// What a node signs. `committed` = false: seen in the pool; true: already inside a block at `height`.
pub fn receipt_msg(chain_id: &str, tx_hash: &[u8; 32], height: u64, committed: bool) -> [u8; 32] {
    veylon_crypto::hash::hash("veylon.fastpay.receipt.v1", &[chain_id.as_bytes(), tx_hash, &height.to_le_bytes(), &[committed as u8]])
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Receipt {
    pub chain_id: String,
    pub tx_hash: String,
    /// chain height the node saw when it signed (committed: the block height)
    pub height: u64,
    pub committed: bool,
    pub node_pk: String,
    pub node_id: String,
    pub sig: String,
}

impl Receipt {
    /// Does this receipt carry a valid signature of the node key it names, for this transaction?
    pub fn verify(&self, chain_id: &str, tx_hash: &[u8; 32]) -> bool {
        if self.chain_id != chain_id || self.tx_hash != veylon_crypto::hash::to_hex(tx_hash) {
            return false;
        }
        let (Ok(pk), Ok(sig)) = (hex::decode(&self.node_pk), hex::decode(&self.sig)) else { return false };
        veylon_crypto::mldsa::verify(&pk, &receipt_msg(chain_id, tx_hash, self.height, self.committed), &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_verifies_only_for_its_own_transaction_and_chain() {
        let key = veylon_crypto::mldsa::SigningKey::from_seed(&[7u8; 32]);
        let h = [9u8; 32];
        let sig = key.sign(&receipt_msg("veylon-devnet-sm", &h, 5, false));
        let r = Receipt { chain_id: "veylon-devnet-sm".into(), tx_hash: veylon_crypto::hash::to_hex(&h), height: 5, committed: false, node_pk: hex::encode(key.public_key()), node_id: "x".into(), sig: hex::encode(sig) };
        assert!(r.verify("veylon-devnet-sm", &h));
        assert!(!r.verify("veylon-mainnet", &h));
        assert!(!r.verify("veylon-devnet-sm", &[8u8; 32]));
        let mut forged = r.clone();
        forged.height = 6;
        assert!(!forged.verify("veylon-devnet-sm", &h));
        let mut flipped = r.clone();
        flipped.committed = true;
        assert!(!flipped.verify("veylon-devnet-sm", &h));
    }

    #[test]
    fn mainnet_starts_at_block_58000() {
        assert!(!public_payout_active("veylon-mainnet", 0));
        assert!(!public_payout_active("veylon-mainnet", 57_999));
        assert!(public_payout_active("veylon-mainnet", 58_000));
        assert!(public_payout_active("veylon-mainnet", 10_000_000));
    }

    #[test]
    fn test_networks_have_it_from_the_start_and_unknown_chains_do_not() {
        assert!(public_payout_active("veylon-testnet-v3", 1));
        assert!(public_payout_active("veylon-devnet-sm", 1));
        assert!(!public_payout_active("some-other-chain", 1));
    }
}
