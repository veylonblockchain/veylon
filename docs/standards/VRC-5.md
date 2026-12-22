# VRC-5 v1: Shielded (private) token

- **Status:** Specification only. Depends on zero-knowledge shielded proofs, which are not ready: STARK Phase 2 is sound, not yet zero-knowledge.
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-5`, version 1, QIP `QIP-0005`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

This standard is at **specification stage**: there is NO consensus code for it on any network. It activates only through its QIP, a reference implementation with tests, and a miner-signalled (BIP9-style) deployment. Until then the wallet, explorer and site must label it *Specification*.

## Draft
- Token notes in the shielded pool with an asset id inside the note commitment, so amounts, parties and the asset stay hidden.
- Requires: ZK trace masking for the STARK, a multi-asset balance check in the circuit, and an external audit.
- Until then tokens are transparent (VRC-1).
