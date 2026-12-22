# VRC-2 v1: Non-fungible token

- **Status:** Specification only
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-2`, version 1, QIP `QIP-0002`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

This standard is at **specification stage**: there is NO consensus code for it on any network. It activates only through its QIP, a reference implementation with tests, and a miner-signalled (BIP9-style) deployment. Until then the wallet, explorer and site must label it *Specification*.

## Draft
- A collection is created by its issuer key with a name, symbol and optional max supply.
- Each item has a 32-byte id, an owner account and a content hash (metadata stored off-chain, hash on-chain).
- Transfers are signed by the owner key and pay a VEY fee; the issuer cannot move items it does not own.
- Open questions before code: royalty model (none by default), burn rules, metadata size limit.
