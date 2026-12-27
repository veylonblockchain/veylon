# Veylon fee schedule v2 (owner-approved 2026-12-11)

Base unit: `UNIT = 1_000_000_000` (1 VEY = 10^9 base units, 9 decimals).

| Fee | Mainnet and every new chain (`FEES_V2`) | Public testnet-v2 (`FEES_LEGACY`) |
|---|---|---|
| Minimum transaction fee (`Params.min_fee`, genesis) | 0.00001 VEY = 10,000 base units | 0.0001 VEY = 100,000 (fixed in its genesis) |
| Token creation (`TokenCreate`) | 0.1 VEY (`UNIT / 10`); 0.05 VEY to the Genesis Treasury (nothing is burned since the treasury is active; before that it was burned), the other 0.05 VEY to the block's miner | 1 VEY; 0.5 VEY burned |
| `.vey` name, 3 characters, per term | 20 VEY | 100 VEY |
| `.vey` name, 4 characters, per term | 5 VEY | 25 VEY |
| `.vey` name, 5+ characters, per term | 1 VEY | 5 VEY |
| L2/L3 `L2Commit` data | min fee + 1,000 base units per byte (0.000001 VEY/byte) | same |

Domain prices: before block 29,900 on mainnet (and on chains without a Genesis Treasury) 50% burned, 50% returned to the mining reward reserve; from block 29,900 on mainnet 100% goes to the Genesis Treasury and nothing is burned (QIP-0028, QIP-0034).

From block 29,500 on mainnet (testnet-v3: block 139), QIP-0023: flex names of 1 to 100
characters for 1 day to forever. Entry 500 / 100 / 20 / 5 / 1 VEY for 1 / 2 / 3 / 4 / 5+ characters, rent per
day = entry / 60, forever = entry + 20 years of rent (no period costs more), rounded up to the base unit.
The per-term rows above apply to mainnet only before block 29,500.

## Which schedule applies where (labels used in code)

- **`FEES_V2`** — **mainnet (`veylon-mainnet`) and every new chain**. Owner-approved 2026-12-11. Mainnet genesis template `min_fee` = 10,000 base units.
- **`FEES_LEGACY`** — **only `veylon-testnet-v2`** (listed in `LEGACY_FEE_CHAINS`), so the running public testnet keeps consensus with rc.1 nodes.

Code: `fee_schedule(chain_id)` in `crates/veylon-types/src/lib.rs`; test: `assert_eq!(fee_schedule("veylon-mainnet"), FEES_V2)` and `assert_eq!(fee_schedule("veylon-testnet-v2"), FEES_LEGACY)`.

## Paying `.vey` names on shielded-enabled chains (P1b)

`DomainRegister` is paid from the transparent account. On shielded-enabled chains (testnet-v2) mining rewards are shielded notes, so the wallet first sends an `Unshield` transaction (`veylon-wallet unshield --amount X`): a STARK-proven spend of notes whose `public_out` is credited to the transparent account bound in the binding signature. Fee = the chain's `min_fee` (to the miner). Supply stays exactly 1,000,000,000 VEY (pool - amount - fee, account + amount, fee via coinbase); `check_supply` passes after every block (test `unshield_then_domain_register_on_shielded_chain`). On mainnet shielded transactions are OFF, so mining pays transparent accounts directly and no unshield is needed.

## Why testnet-v2 keeps the legacy schedule

The public testnet-v2 chain is already running (Railway and Render seeds, community nodes on v2.0.0-rc.1).
Its `min_fee` is part of its genesis (changing it would change the genesis hash), and token/domain fees are
consensus rules. `fee_schedule(chain_id)` therefore returns `FEES_LEGACY` only for chain ids listed in
`LEGACY_FEE_CHAINS` (`veylon-testnet-v2`) and `FEES_V2` everywhere else, so rc.1 and rc.2 nodes stay in
consensus on testnet-v2 while mainnet starts with v2. The web wallet asks the WASM build for the schedule of
the connected chain (`domain_quote_for`, `token_create_fee`).

## Changing fees later

Token and domain fees are protocol rules, not genesis constants: a later protocol version (BIP9-style miner
signalling) can lower them if the VEY price rises. Only `min_fee` is in the mainnet genesis template
(`deploy/mainnet/genesis.json`); a lower effective minimum can also be introduced by a protocol upgrade.
