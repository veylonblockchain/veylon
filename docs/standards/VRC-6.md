# VRC-6 v1: Soulbound / attestation

- **Status:** Specification only
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-6`, version 1, QIP `QIP-0006`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

This standard is at **specification stage**: there is NO consensus code for it on any network. It activates only through its QIP, a reference implementation with tests, and a miner-signalled (BIP9-style) deployment. Until then the wallet, explorer and site must label it *Specification*.

## Draft
- A non-transferable record issued by an issuer key to an account: schema id, data hash, expiry, revocation flag.
- Only the issuer can revoke; the holder can delete it from their account; it can never be transferred.
- Open questions before code: privacy of attestation data (hash only on-chain), schema registry.
