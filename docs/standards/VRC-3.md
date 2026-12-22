# VRC-3 v1: Multi-token

- **Status:** Specification only
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-3`, version 1, QIP `QIP-0003`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

This standard is at **specification stage**: there is NO consensus code for it on any network. It activates only through its QIP, a reference implementation with tests, and a miner-signalled (BIP9-style) deployment. Until then the wallet, explorer and site must label it *Specification*.

## Draft
- One issuer-controlled collection holding several token classes (fungible or unique) under one id, to batch transfers of many classes in one transaction.
- Every class follows VRC-1 rules (fixed supply per class) or VRC-2 rules (unique items).
- Open questions before code: batch size limit, fee per class moved.
