# QIP-001: Bringing the veylon-evm sandbox into Veylon consensus

| Field | Value |
|---|---|
| Status | Draft (not activated) |
| Type | Consensus (BIP9-signalled deployment) |
| Created | 2026-12-11 |
| Component | `crates/veylon-evm` (revm 43, Prague rules) |
| Requires | Independent external security audit (T12) of veylon-evm and of the state-transition code in this QIP |

## 1. Summary
`crates/veylon-evm` is an isolated, deterministic, gas-metered EVM execution library. Today it is **not part of Veylon consensus**: no block, transaction or state root depends on it. Developers can use it locally with `veylon-wallet evm-sim`. This QIP defines the only path by which EVM execution may become consensus-relevant: first on an L2 rollup, then on testnet-v2, and only last (optionally) on mainnet.

## 2. Current guarantees (measured 2026-12-11)
- No `unsafe` code in veylon-evm; no filesystem, network or clock access; engine panics are caught and returned as `EvmError::Internal` (never a host crash).
- Hard limits: gas limit <= 30,000,000; code <= 24,576 bytes; calldata <= 128 KiB; EVM memory <= 16 MiB.
- Deterministic: fixed chain id `0x5645594c`, fixed block environment, fixed caller and contract addresses; identical inputs give identical gas, output and state diff.
- C crypto backends disabled (pure-Rust precompiles), so every platform computes identical results.
- Tests: 13 library tests (incl. a 3,000 random-program fuzz run with 0 host crashes) and 5 `evm-sim` CLI tests (exact gas 21,018 for a program returning 42; an infinite loop halts with `OutOfGas` and consumes exactly the gas limit; REVERT returns unused gas; malformed hex and out-of-range gas are rejected).

## 3. Activation path (every stage is mandatory, in order)
1. **Audit gate (T12).** An independent human auditor reviews veylon-evm, the revm version pin, the state-diff application code and the gas schedule. All critical/high findings are fixed and re-reviewed; the report is published. Automated checks (`scripts/t12-preaudit-checks.sh`) are a prerequisite, not a substitute.
2. **Exact version pin.** `revm` is pinned to an exact version (`=43.x.y`) with `Cargo.lock` committed. Any revm upgrade is a new revision of this QIP, because a changed gas schedule or opcode is a consensus change.
3. **Stage A: L2 rollup only.** EVM execution runs in a rollup sequencer that posts `Tx::L2Commit` (state root + data) to L1. L1 validates only the commitment and data availability; L1 nodes never execute EVM code in Stage A.
4. **Stage B: testnet-v2 deployment.** A BIP9 deployment `evm-sandbox-v1` (new bit) is added. Miners signal with `veylon-node mine --signal <bit>`; activation needs the standard threshold within the signalling window (visible in `/api/status` deployments). After activation a new transaction kind `Tx::EvmCall` (account-signed with ML-DSA-65) becomes valid: gas is paid in VEY from the transparent account at a protocol gas price, 50% of the gas fee is burned, and contract storage lives in a separate state tree whose root is committed in a block header extension.
5. **Soak period.** At least 90 days on testnet-v2 with public fuzzing, a bug bounty, and at least two independent builds/platforms producing identical state roots for every block.
6. **Stage C: mainnet.** Only through a separate mainnet deployment with its own signalling window, announced at least 30 days in advance, after a soak period with no consensus failure. Mainnet launches with EVM **off**.

## 4. Safety rules consensus code must enforce
- A per-block EVM gas cap (initially 15,000,000), independent of the per-transaction limit; a block above it is invalid.
- Only `Status::Success` applies a state diff; `Revert` and `Halt` charge gas and change nothing else.
- `EvmError::Invalid` makes the transaction invalid (not includable); `EvmError::Internal` makes the block invalid and halts the node for operator review (it signals an engine bug).
- No precompile with non-deterministic or platform-specific behaviour; block-hash, timestamp and randomness opcodes return fixed values until a dedicated QIP defines them.
- Quantum resistance: EVM ECDSA (`ecrecover`) never authorizes movement of VEY; authorization stays with ML-DSA-65 / SLH-DSA account keys.

## 5. Rollback
If a consensus failure is found after activation, a hotfix deployment can disable `Tx::EvmCall` (EVM state becomes read-only) without touching VEY balances, because EVM state is a separate tree.

## 6. Developer tooling available now
```
veylon-wallet evm-sim --code 602a60005260206000f3 --gas 100000
```
Prints JSON (status, gas_used, output, storage changes). Exit code 0 = success, 3 = revert or exceptional halt. Offline: nothing is sent to any network.
