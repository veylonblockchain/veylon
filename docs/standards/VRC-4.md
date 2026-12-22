# VRC-4 v1: RWA / compliance token

- **Status:** Specification only (the website RWA page is a form preview that builds a JSON descriptor; nothing is submitted on-chain)
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-4`, version 1, QIP `QIP-0004`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

This standard is at **specification stage**: there is NO consensus code for it on any network. It activates only through its QIP, a reference implementation with tests, and a miner-signalled (BIP9-style) deployment. Until then the wallet, explorer and site must label it *Specification*.

## Draft
- A VRC-1 token plus an issuer descriptor: legal name, jurisdiction, document hash, optional attestor key.
- Opt-in rules per token: allowlist-only transfers, issuer freeze authority, redemption by the issuer.
- Rules are visible on-chain so holders can see exactly what the issuer may do; authorities can be renounced to make the token immutable.
- Open questions before code: legal review, attestor key rotation, interaction with shielded transfers.
