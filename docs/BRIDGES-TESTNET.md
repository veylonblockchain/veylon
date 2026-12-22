# B1–B3 — Testnet bridges and HTLC atomic swaps

> **TESTNET ONLY — federated/custodial relayer set until light-client verification and external audit.**
> These bridges are **not trustless**. A threshold (M-of-N) of known relayer keys attests source-chain events. If a
> threshold of relayers colludes, they can mint unbacked wrapped tokens. The rule `threshold >= 2` and threshold above
> N/2 (enforced at genesis) means no single relayer can mint or release.
>
> **MAINNET: BRIDGES OFF.** `PowParams::bridges_enabled` defaults to `false` and stays `false` in `mainnet_final()` and in
> `deploy/mainnet/genesis.json`. With bridges off, every bridge and HTLC tx is rejected. Mainnet remains STOPPED.

All transactions are signed by the Veylon PQ account key (ML-DSA-65). Relayer and guardian attestations are ML-DSA-65 signatures.

## Consensus types (`crates/veylon-types/src/xchain.rs`, `Tx` variants)
* `BridgeDeposit { submitter_pk, message: BridgeMessage, attestations: Vec<RelayerSig>, fee, nonce, sig }`: mints 1:1 `wETH` / `wSOL`.
* `BridgeWithdraw { from_pk, chain, amount, dest, fee, nonce, sig }`: burns 1:1 and opens a withdrawal ticket with a forced-exit height.
* `BridgeRelease { submitter_pk, ticket, release_tx, attestations, … }`: the committee (threshold) confirms the release on the source chain before the forced-exit height.
* `BridgeForcedExit { from_pk, ticket, … }`: if no release was attested by the forced-exit height, the owner re-mints the burned wrapped tokens on Veylon. Users are not trapped by a silent operator set. A late release after a forced exit is rejected.
  **Requirement for the external lock contract (not built here):** it must refuse releases after the ticket deadline, so a release cannot happen on the source chain *and* on Veylon.
* `HtlcCreate / HtlcClaim / HtlcRefund`: VEY HTLCs with `HashLock::{Sha256, Hash160, Blake3}`.
* Wrapped tokens use 9 decimals: 1 wETH unit = 1 gwei, 1 wSOL unit = 1 lamport. They live in the native token table, and their supply = minted − burned.
* Committees: `PowParams::bridge_committees` (chain, source network, threshold, ML-DSA-65 member keys, `forced_exit_blocks`), validated at genesis.

### B1 Ethereum (Sepolia) lock-and-mint
Replay key = `(source_chain, source_tx_hash, nonce)`. The attested digest is bound to the Veylon chain id, so it cannot be replayed across chains.

### B2 Solana (devnet), Wormhole-compatible message format
`BridgeMessage::body()` uses the Wormhole v1 VAA body layout: timestamp, nonce, emitter_chain, emitter_address[32], sequence, consistency_level, payload.
Replay key = `(emitter_chain, emitter_address, sequence)`. `emitter_chain` must match (Solana = 1, Ethereum = 2).
**Honest limit:** the signatures are ML-DSA-65 from the Veylon testnet guardian set. These are *not* real Wormhole guardian secp256k1
signatures, and no real Wormhole VAA is verified.

### B3 Bitcoin-compatible HTLC atomic swaps
* `Sha256` = Bitcoin Script `OP_SHA256`. `Hash160` = `OP_HASH160` (RIPEMD-160 of SHA-256, 20-byte lock). `Blake3` is native.
  Test vectors: `sha256("abc") = ba7816bf…15ad`, `hash160("abc") = bb1be98c142444d7a56aa3981c3942a978e4dc33`.
* Preimage = exactly 32 bytes. Claim (recipient only) is valid while `height < refund_height`. Refund (sender only) is valid from `refund_height`.
  Claim and refund fees come out of the HTLC amount.
* Locked VEY is counted in the supply invariant (`supply_breakdown` entry `htlc_locked`). `check_supply` passes after every block.

## Measured results (tests in `crates/veylon-chain/src/xchain_tests.rs`)
Measured on mined devnet chains with a release build on an 8 vCPU box, 2026-12-12. "ms" is the time to validate and execute one tx
against the tip state (ML-DSA-65 signature checks included). These are single measurements. Fee per tx: **10,000 veils = 0.00001 VEY** (min fee).

**B1 Ethereum** (`b1_ethereum_lock_mint_burn_release_replay_forgery_forced_exit`, 2-of-3 committee)
* Lock 10 test ETH → 2-of-3 attestation → **10 wETH minted**. Deposit: 0.65 ms validate+execute. The whole block containing it applied in 6.08 ms.
* Burn 10 wETH (0.23 ms), then a 2-of-3 release attestation (0.63 ms) marks the ticket `released`. wETH supply returns to 0.
* Valid flow: **3/3** succeeded (deposit, withdraw, release).
* Rejected, as required: replay of the same lock event; **1-of-3 single-relayer forgery**; an outsider key posing as relayer; the same relayer counted twice;
  an attestation made for another Veylon chain id; a 1-of-3 release; a forced exit before the timelock; a late release after a forced exit.
* Forced exit: after 2 blocks of waiting (`forced_exit_blocks = 3`), the owner re-minted 1 wETH.

**B2 Solana** (`b2_solana_vaa_mint_duplicate_burn_release`, 3-of-5 guardians)
* Lock 10 test SOL (devnet-style VAA) → **10 wSOL minted** (0.84 ms). Burn 10 wSOL (0.22 ms). Release (0.82 ms) → `released`.
* Valid flow **3/3**. Rejected: a duplicate VAA sequence (same emitter and sequence, different tx); 2-of-5 signatures (below the 3-of-5 quorum); a wrong emitter_chain; a 20-byte destination for Solana.

**B3 HTLC** (`b3_htlc_sha256_hash160_blake3_claim_and_timelocked_refund`)
| Hashlock | create (ms) | claim (ms) |
|---|---:|---:|
| SHA-256 | 0.25 | 0.23 |
| HASH160 | 0.26 | 0.23 |
| BLAKE3 | 0.23 | 0.24 |
* Wrong preimage rejected. The sender cannot claim the recipient's HTLC. Claims credit `amount − fee` exactly.
* Timeout test: refund was rejected at each of the 2 heights before `refund_height` ("HTLC timelock"). The refund at `refund_height` succeeded (0.27 ms) and returned `amount − fee`. A claim after expiry was rejected.
* `invariant_ok: true` after every block, including while VEY was locked.

## CLI (testnet)
```
veylon-wallet htlc-create --to <veyt1… | account id hex> --amount 5 --hash-alg sha256|hash160|blake3 --hashlock <hex> --refund-height <h>
veylon-wallet htlc-claim  --id <htlc id> --preimage <32-byte hex>
veylon-wallet htlc-refund --id <htlc id>
veylon-wallet bridge-deposit  --message deposit.json      # {"message": {...}, "attestations": [{"index":0,"sig":"<hex>"}]}
veylon-wallet bridge-withdraw --chain ethereum|solana --amount <base units> --dest <hex address>
```
`htlc-create` prints the HTLC id, and `bridge-withdraw` prints the ticket id. Both are deterministic from (account, nonce).
The CLI building and signing is unit-tested. It has **not yet been run against a live public testnet node**, and **no real Sepolia or
Solana-devnet transaction was made**. The source-chain lock events in the tests are simulated payloads. The Sepolia lock contract,
the Solana program and the relayer daemon are not built yet.

## Before any mainnet consideration
Light-client verification of source-chain consensus (replacing the federated set), the external lock contract with deadline enforcement,
an external audit, a BIP9 deployment, a 90-day soak and a written owner decision.
