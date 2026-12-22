# VRC-7 v1: L2/L3 anchor and bridge

- **Status:** Genesis on testnet-v2 (L2 commits live). OFF on mainnet at launch. Bridge deposits/withdrawals beyond commits are not live.
- **Registry entry:** `crates/veylon-types/src/modules.rs` (`MODULES`, id `VRC-7`, version 1, QIP `QIP-0007`)
- **Consistency test:** `modules::tests::every_vrc_module_has_a_spec` fails if this file is missing.

## Summary
A rollup sequencer anchors its L2 state root and posts a data blob for data availability.

## Transactions (consensus code: `crates/veylon-state/src/state.rs`)
- `Tx::L2Commit { bundle, rollup, l2_height, state_root, data, sequencer_pk, sig }`: the first commit for `rollup` registers its sequencer key; later commits must be signed by it and increase `l2_height`. `data` is at most `L2_MAX_DATA` = 32 KiB; fee = min fee + `L2_FEE_PER_BYTE` (1,000 base units) per byte, paid by `bundle`.

## Tests
Exercised by the devnet run `scripts/devnet-v2.sh` (`docs/v2/DEVNET_V2.md`); no dedicated unit test yet (follow-up). Roadmap: `docs/L2_L3_ROADMAP.md`.
