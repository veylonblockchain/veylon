# T9 — Testnet EVM beyond the sandbox (QIP-001)

Status: **TESTNET ONLY**. Branch `feat/t9-evm-and-bridges`.

> **MAINNET: EVM OFF.** `PowParams::evm_enabled` defaults to `false`, `PowParams::mainnet_final()` keeps it `false`,
> and `deploy/mainnet/genesis.json` does not enable it (checked by the test
> `mainnet_genesis_keeps_evm_and_bridges_off_and_hash_unchanged`). EVM on mainnet needs an external audit, a BIP9
> deployment, a 90-day testnet soak and a written owner decision. The new flags are not serialized while `false`, so
> the genesis hashes of existing networks do not change. Mainnet remains STOPPED.

## What exists now

| Piece | Where |
|---|---|
| Sandbox kept intact (revm 43, Prague, gas-metered, deterministic, `#![forbid(unsafe_code)]`) | `crates/veylon-evm` (`execute_call` / `deploy` / `call_contract` unchanged) |
| On-chain execution API with a per-tx caller, nonce, block number, timestamp, chain id + full logs | `veylon_evm::execute_tx` |
| `Tx::EvmDeploy { from_pk, bytecode, gas_limit, value, fee, nonce, sig }`, `Tx::EvmCall { from_pk, to, calldata, gas_limit, value, fee, nonce, sig }` | `crates/veylon-types` |
| Contract code, storage slots, nonces, receipts and event logs in chain state; gas cap per block | `crates/veylon-state/src/xchain.rs` |
| Deterministic executor plugged into the state by the chain | `crates/veylon-chain/src/evm.rs` |
| Read-only RPC: `eth_call`, `eth_getLogs`, `eth_getTransactionReceipt`, `eth_getCode` | `crates/veylon-node/src/ethrpc.rs` |
| Wallet: `evm-deploy`, `evm-call` | `crates/veylon-wallet` |

### Post-quantum caveat (no ECDSA)
EVM transactions are signed by the Veylon account key (**ML-DSA-65**, or another PQ algorithm activated via crypto-agility).
The sighash is a domain-separated hash of the chain id, the tx kind and the canonical JSON with an empty signature (`Tx::account_sighash`).
20-byte ECDSA/secp256k1 transactions are **rejected by design**. `eth_sendRawTransaction`, `eth_sendTransaction`, `eth_sign` and `eth_signTransaction`
return `-32601` with that explanation. Inside the EVM, `msg.sender` is `evm_address(account_id)`: the last 20 bytes of
`BLAKE3-domain-hash("veylon.evm.addr.v1", account_id)`. No key sits behind that address.

### Rules
* Valid only when `evm_enabled = true`. Otherwise the tx fails with "EVM is DISABLED on this network …" (mainnet).
* `value` must be 0 in this phase, because there are no VEY balances inside the EVM yet.
* Fee is paid in VEY from the transparent account, up front: `fee >= max(min_fee, gas_limit × 1 veil)`.
* Per-tx gas limit is at most 30,000,000. The total EVM gas limit per block is at most 30,000,000.
* A reverting or halting call is **included**: the fee is charged, the nonce advances, the receipt has `status = 0`, and no state changes. Invalid txs (limits, signature, nonce, balance) are rejected.
* State is rebuilt by deterministic block replay, like every other Veylon state. The test replays the chain from genesis and checks that the EVM state and receipts are byte-identical.
* `TIMESTAMP` = block timestamp (s), `NUMBER` = block height, `CHAINID` = Veylon EIP-155-style id.

## Measured results (test `xchain_tests::t9_testnet_evm_three_contracts_end_to_end`)
Measured on a mined devnet chain with `evm_enabled = true`, using three real hand-assembled bytecode contracts.
Release build, 8 vCPU box, 2026-12-12. `exec ms` is the time to validate and execute one tx against the tip
state: ML-DSA-65 signature check plus EVM run. State growth counts contract code, plus 64 bytes per storage slot,
plus 8 bytes per EVM account nonce.

| Step | Gas used | Exec (ms) | State growth (bytes) | Logs |
|---|---:|---:|---:|---:|
| deploy counter (90-byte runtime) | 72,492 | 0.39 | 114 | 0 |
| deploy ERC-20-like token (147-byte runtime) | 84,832 | 0.28 | 155 | 0 |
| deploy event logger (100-byte runtime) | 74,682 | 0.28 | 108 | 0 |
| counter.increment() (0 → 1) | 43,229 | 0.31 | 64 | 0 |
| counter.increment() (1 → 2) | 26,129 | 0.30 | 0 | 0 |
| token.mint(1000) | 43,364 | 0.33 | 64 | 0 |
| token.transfer(bob, 250) | 50,573 | 0.36 | 64 | 1 (Transfer) |
| logger.log(42) | 44,758 | 0.31 | 64 | 1 (Logged) |
| token.transfer(bob, 1,000,000) (more than the balance, REVERT, included with status 0) | 23,790 | – | 0 | 0 |

* Total EVM contract state after the run: **633 bytes**. Receipts and logs (JSON): **4,668 bytes**.
* `eth_call` checks: `counter.get() = 2`, `counter.add(2,3) = 5`, `balanceOf(alice) = 750`, `balanceOf(bob) = 250`, `logger.count() = 1`.
  One `eth_call` (`balanceOf`) used 23,632 gas and took 0.009 ms.
* `eth_getLogs` returns 2 logs. Filtered by the token address, it returns 1 Transfer log with 3 topics, and the topic-2 recipient and data (250) are checked.
* Fees: each EVM tx with a 1,000,000 gas limit paid 1,000,000 veils (0.001 VEY).
* `invariant_ok: true` (`check_supply`) after every block.
* On the mainnet-style chain (`evm_enabled = false`), `EvmDeploy` is rejected with "EVM is DISABLED" and `eth_call` is refused.

Gas numbers are exact and deterministic. Times are single measurements on this box and will vary.

## CLI (testnet)
```
veylon-wallet --rpc <node> evm-deploy --bytecode 0x<initcode>|@file [--gas 1000000]
veylon-wallet --rpc <node> evm-call --to 0x<20-byte contract> --data 0x<calldata> [--gas 1000000]
```
The wallet fetches the account nonce, builds the tx, signs it with the PQ account key and submits it via `/api/submit`.
The CLI arg-parsing, tx-building and ML-DSA-65 signing is unit-tested (`xchain_commands_build_pq_signed_txs`).
It has **not yet been run against a live public testnet node**, because no public testnet has `evm_enabled = true` yet.
Enabling it on a public testnet needs a new testnet genesis or a deployment.

## Not done / open
* No value transfers between VEY and the EVM. No EVM precompile for ML-DSA verification yet.
* Contract state lives only in memory and is rebuilt by replay. It has no historical-state queries (`eth_call` and `eth_getCode` work only at the latest height).
* No public testnet has EVM enabled yet. Mainnet activation requires audit + BIP9 + 90-day soak + owner decision.
