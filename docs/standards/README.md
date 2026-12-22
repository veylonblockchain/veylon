# Veylon standards (VRC)

Every VRC number used anywhere in Veylon is defined here and registered in `crates/veylon-types/src/modules.rs`.
A unit test (`every_vrc_module_has_a_spec`) checks that each registered VRC id has a file in this folder.

| ID | Name | Stage | Code |
|---|---|---|---|
| [VRC-1](VRC-1.md) | Fungible token (native, fixed supply) | Genesis (testnet-v2) | `Tx::TokenCreate`, `Tx::TokenTransfer` |
| [VRC-2](VRC-2.md) | Non-fungible token | Specification | none |
| [VRC-3](VRC-3.md) | Multi-token | Specification | none |
| [VRC-4](VRC-4.md) | RWA / compliance token | Specification (site form = preview only) | none |
| [VRC-5](VRC-5.md) | Shielded (private) token | Specification | none |
| [VRC-6](VRC-6.md) | Soulbound / attestation | Specification | none |
| [VRC-7](VRC-7.md) | L2/L3 anchor and bridge | Genesis (testnet-v2) | `Tx::L2Commit` |

Mainnet starts with tokens and L2 commits OFF (see `website-v2/network.json`, `modules_off`).
