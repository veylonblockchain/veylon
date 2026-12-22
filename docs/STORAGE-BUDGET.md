# STORAGE-BUDGET — T6 pruned / light / archive nodes (testnet-v2 PoW chain)

Status: implemented and tested on the `feat/t6-holographic-nodes` branch. **Mainnet stays STOPPED.**
Every number below was produced by the tests or the e2e script listed at the end, run on 2026-12-12
on the project build box. Nothing is extrapolated except the lines marked *projection*, and the
formula for each projection is shown.

## Node modes and CLI flags

| Mode | Flag (on `veylon-node start`) | Stores | Serves |
|---|---|---|---|
| Archive (default) | `--archive` | every block body (`pow-blocks.jsonl`) | all blocks, holographic epochs, tx proofs for every height |
| Pruned full node | `--pruned [--prune-keep-blocks N]` (default N = 2048, must be > `max_reorg_depth`) | all headers (`pow-headers.jsonl`) + one state snapshot (`pow-snapshot.json`) + the last N bodies | full validation, mining, tx proofs for the last N blocks, account proofs |
| Light node | `--light-node` | verified headers + note commitments only (`light-headers.jsonl`) | `/api/light/verify-tx/<hash>` (checks a full node's proof against its own headers) |

The flags are written to `node.toml` (`storage_mode`, `prune_keep_blocks`). A pruned data dir refuses to
start as `--archive` (an archive node needs a full resync into an empty dir). A light node refuses to mine.

How pruning works (`crates/veylon-chain/src/prune.rs`): every `max(N/8, 16)` blocks the node (1) appends
the headers up to the snapshot height and fsyncs, (2) writes the snapshot of the state after the oldest
block still inside the reorg window (tmp + fsync + rename), (3) drops older bodies from memory and
(4) rewrites the body log with only the last N bodies (tmp + fsync + rename), so disk space is
actually reclaimed. Each step is atomic. On restart the node loads the snapshot and headers, truncates
a torn final record, re-attaches the stored bodies (checked against each header `tx_root`) and
replays the blocks above the snapshot.

New endpoints: `GET /api/proof/tx/<txhash>`, `GET /api/proof/account/<account-id-hex>`,
`GET /api/storage/mode`, `GET /p2p/pow/headers?from=&limit=` (light sync), and on light nodes
`GET /api/light/verify-tx/<txhash>`.

## T6a — pruned vs archive (unit + in-process test `t6_pruned_archive_light_nodes`)

Chain: 600 real mined PoW blocks (test PoW params: Argon2 8 KiB, coinbase-only blocks), pruned with keep = 64.

| Metric | Value |
|---|---|
| Archive disk bytes | 1,817,185 |
| Pruned disk bytes | 489,758 (ratio 0.270) |
| Pruned files | headers 174,854 B, snapshot 99,845 B, bodies 215,059 B |
| Bodies held | archive 600 / pruned 71 |
| Compactions | 34 |
| Pruned node full-verification sync of 600 blocks | 31,795 ms |
| Power cut (no shutdown + torn half record) restart | 2,601 ms, height 600, same tip, same full-state BLAKE3 digest as the archive node: `invariant_ok = true` |
| After restart | pruned node validated 40 more blocks, tip and state digest still identical to archive |
| Fast bootstrap of a new node from snapshot (height 621) + headers (PoW re-verified) + 19 trailing blocks | 1,970 ms, state digest identical |

Measured per block: header record 304.6 B, body 3,029.0 B (coinbase-only block).

*Projection*, one year of 10 s blocks = 3,153,600 blocks, default keep 2048:
- pruned = 304.6 × 3,153,600 + 3,029.0 × 2048 + 99,845 = **966,964,516 B (about 0.97 GB/year)**, well under the 10 GB/year target;
- archive with coinbase-only blocks = 3,028.6 × 3,153,600 = 9,551,124,360 B (about 9.55 GB/year). Real blocks with transactions are bigger, which only widens the gap: the pruned node keeps 2048 bodies whatever their size.

Caveats (honest):
- The snapshot grows with the state (accounts, note commitments, nullifiers). The 99,845 B is the measured size for this small test state, not a mainnet forecast.
- Headers of all heights stay in RAM (header-only entries). That costs memory, not disk; a mainnet-scale memory budget has not been measured yet.
- A pruned node refuses reorgs below its snapshot height (the same idea as Bitcoin pruning). The snapshot is taken below the `max_reorg_depth` window, so this only matters at the very edge of that depth.

## T6a/T6b/T6d — multi-node e2e with real processes (`scripts/t6-nodes-e2e.sh`)

Local devnet with real **QV-RAM** PoW (`pow-genesis --fast`, 1 s blocks). The nodes: m1 = archive miner, p2 = pruned (`--pruned --prune-keep-blocks 64`), l3 = light (`--light-node`).
Run with TARGET_H=90 and KEEP=64 (keep must be > the devnet `max_reorg_depth` 50, so 32 is rejected by design).

| Metric | Value |
|---|---|
| Final height (all 3 nodes) | 91, same tip `c0434ab91f8c498e…` on archive, pruned and light |
| Disk bytes | archive 277,624 / pruned 244,247 / light 35,745 |
| Bodies held | archive 91 / pruned 74 (2 compactions, snapshot height 32) |
| Light node header sync (process start → height 91, PoW of every header verified in QV-RAM light mode) | 2,204 ms |
| Light node verified a coinbase tx proof from the archive node (block 89) | `verified: true` |
| Pruned node `kill -9` + torn record appended, then restart | 984 ms to serve again; before = after = `91 c0434ab91f8c498e…`, `identical=true` |

At 91 blocks the pruned node is only slightly smaller because 64 of 91 bodies are still inside the keep window. The 600-block test above shows the steady-state ratio.

## T6b — light node (test `t6_pruned_archive_light_nodes` + `t6b_account_proof_verifies_and_rejects_forgery`)

| Metric | Value |
|---|---|
| Headers synced and fully checked (chain id, height, parent, MTP, LWMA difficulty, checkpoints, PoW) | 640 in 16 ms |
| Light disk bytes | 237,224 (far below 1 GB) |
| Tx inclusion proof verify | 20 µs, proof 2,933 B |
| Forged tx proofs rejected | 3 of 3 (altered hash list, wrong index, wrong height) |
| Forged headers rejected | 2 of 2 (wrong difficulty, unknown parent) |
| Account proof | verifies; inflated balance, swapped account id and untrusted root all rejected |

Limits (honest):
- The testnet-v2 header has **no `state_root`**. Tx proofs are bound to consensus through the header `tx_root`, which is a flat BLAKE3 hash of the ordered tx hashes, so a proof is 32 bytes per tx in the block. Account proofs are Merkle proofs against an accounts root that full nodes compute. They are **not** committed in the header, so a light client must cross-check that root across independent full nodes (the test cross-checks archive and pruned). Committing a state root in the header is a consensus change (hard fork) and is left as a follow-up QIP before mainnet.
- On the 600-block test chain no transparent account existed (accounts = 0), so the account proof is tested with 37 synthetic accounts in `veylon-storage`.
- Light-node fork handling only follows the chain by extension. A header that does not extend the verified tip is rejected and logged.

## Test commands

```
cargo test --release -p veylon-storage -p veylon-node -p veylon-chain -- --nocapture   # prints T6-METRIC lines
bash scripts/t6-nodes-e2e.sh            # TARGET_H=90 KEEP=64 by default; prints T6E2E lines
```
Results of this run: veylon-chain 23 passed, veylon-node 13 passed, veylon-storage 12 passed, 0 failed.
