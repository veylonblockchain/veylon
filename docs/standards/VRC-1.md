# VRC-1 v1: Fungible token (native, fixed supply)

- **Status:** Genesis on testnet-v2 (live). OFF on mainnet at launch.
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-1`, version 1, QIP `QIP-0001`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

## Summary
A native fungible token created by a transaction, not a smart contract. Balances are transparent account balances.

## Transactions (consensus code: `crates/veylon-state/src/state.rs`)
- `Tx::TokenCreate { bundle, creator_pk, symbol, name, decimals, supply, sig }`: symbol 1-12 chars `A-Z0-9`, name 1-64 bytes, decimals <= 18, supply > 0, fixed forever. The VEY fee is paid by the shielded `bundle` and must be >= the chain's token-creation fee (`fee_schedule(chain_id).token_create_fee`: 0.1 VEY under FEES_V2, 1 VEY under FEES_LEGACY); half of that fee is burned.
- `Tx::TokenTransfer { bundle, from_pk, token, to, amount, sig }`: moves units between accounts; `bundle` pays the VEY fee.
- The token id is derived deterministically from creator and parameters; the creator receives the whole supply.

## Tests
`crates/veylon-chain/src/tests.rs` (`end_to_end_mine_send_token`) and `docs/v2/DEVNET_V2.md` (devnet run).
