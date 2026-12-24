//! Wide transactions (QIP-0039): one shielded transaction may spend up to 16 notes instead of 4.
//!
//! Why: mining and receiving create many small notes, and a private payment can spend only as many
//! as one proof holds. With 4 inputs a wallet of 1 132 notes needs 7 merge rounds (278 transactions)
//! before a big payment fits in one transaction; with 16 inputs it needs 2 rounds (about 71).
//!
//! Consensus rule: from the activation height a shielded bundle may use proof system
//! `veylon-stark-v3-in16-rp128` with 1 to 16 nullifiers. Before it, such a bundle is invalid, exactly
//! as before. Bundles with the old proof system keep the old cap of 4. No other rule changes.
//! Nodes older than the release that carries this rule would refuse a wide bundle, so the
//! activation height on mainnet must come only after every door has been updated.

/// Chains with the rule and the first block where it is valid. `u64::MAX` = not active.
/// Mainnet: owner's card 2026-12-23 fixed the activation height at 58 000 (release 3.0.19, QIP-0039), same as DEX and QIP-0036.
pub const WIDE_MAINNET_HEIGHT: u64 = 58_000;
pub const WIDE_CHAINS: &[(&str, u64)] = &[("veylon-mainnet", WIDE_MAINNET_HEIGHT), ("veylon-testnet-v3", 0), ("veylon-devnet-flex", 0), ("veylon-devnet-sm", 0)];

/// Inputs allowed with the wide proof system.
pub const WIDE_MAX_INPUTS: usize = 16;

/// Is a wide (16-input) bundle valid at `height` on `chain_id`?
pub fn wide_active(chain_id: &str, height: u64) -> bool {
    WIDE_CHAINS.iter().find(|(c, _)| *c == chain_id).is_some_and(|(_, h)| *h != u64::MAX && height >= *h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_turns_on_exactly_at_58000() {
        assert_eq!(WIDE_MAINNET_HEIGHT, 58_000);
        assert!(!wide_active("veylon-mainnet", 0));
        assert!(!wide_active("veylon-mainnet", 57_999));
        assert!(wide_active("veylon-mainnet", 58_000));
        assert!(wide_active("veylon-mainnet", 65_001));
    }

    #[test]
    fn test_networks_have_it_and_unknown_chains_do_not() {
        assert!(wide_active("veylon-testnet-v3", 1));
        assert!(wide_active("veylon-devnet-sm", 1));
        assert!(!wide_active("some-other-chain", 1));
    }
}
