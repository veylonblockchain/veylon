# testnet-v2 (PoW) local devnet — measured end-to-end run

## In plain language
One command starts a tiny private Veylon network on one computer: two miners and one
ordinary full node that can only make outgoing connections (like a home PC behind a router).
The script mines coins, sends a **private** payment, creates a token and sends it, and checks
that all three computers agree on the same chain and that no coins were created out of thin air.

```
cargo build --release -p veylon-node -p veylon-wallet
scripts/devnet-v2.sh          # run;  scripts/devnet-v2.sh stop   to stop
```

## Technical section
Devnet parameters (`veylon-node pow-genesis --fast --block-ms 5000`): 5 s target (2 algorithms ×
10 s each), LWMA window 20, Argon2id 1 MiB (CPU algo) / Argon2d 64 KiB (GPU algo), no
slow start, no premine. Nodes: m1 mines both algorithms (2 threads), m2 mines CPU algo
(1 thread), f3 is a non-mining full node reachable only outbound (`nat://f3`).

Run on 2026-12-08 ~20:20 (UTC+2), shared 8-vCPU Xeon box:

```
PoW genesis veylon-devnet-v2 written to /workspace/veylon-wt-community/run-devnet-v2/genesis.json (hash d6c2dd4be6587bb217d5c2a6afa0532605e7ca55d8c6adbeffe467286a8fed6a): no premine, 1,000,000,000 VEY unmined
== 3 nodes started (m1, m2 mining; f3 full node, outbound-only)
== heights: m1=8 m2=8 f3=8
== miner m1 wallet (synced via the outbound-only full node f3):
synced to height 5
shielded spendable : 3,999.991000008 VEY
shielded pending   : 0 VEY
== private transfer 25 VEY alice -> bob (submitted to f3, mined by m1/m2):
committed in block 9
synced to height 8
shielded spendable : 0 VEY
== token: alice creates DEMO (VRC-1 fixed supply) and sends 1000 to bob
submitted tx b4bbbd0be9086e4bea227428eddaaa6d2a238ac70bb6e139a9f28febaa388942
committed in block 13
committed in block 20
== bob's tokens as seen by node m2:
DEMO                             1000  4b50f5f7a97eda1e98210abf05bfb4cf76f55ab059bc166402058239295a999a
== block-time and consensus check
blocks=20 mean interval=2.77s (target 5 s) min=0.00 max=14.63
tips: {9901: '92fe37d6e82b', 9902: '92fe37d6e82b', 9903: '92fe37d6e82b'} AGREE
supply invariant ok: True premine: 0 mined: 19999810001123
nodes left running; stop with: scripts/devnet-v2.sh stop

--- after ~10 minutes of mining:
height=132 blocks=132 mean all=4.59s  last 80=5.13s (target 5 s)
difficulty {'cpu': 47047, 'gpu': 296762} net hashrate {'cpu': 4978, 'gpu': 23668} reorgs 0 max_reorg 0
tips {9901: '3d67c55d418f', 9902: '3d67c55d418f', 9903: '3d67c55d418f'}
```

Resource use at steady state: full node f3 **13 MB RSS, 0.3 % CPU**; miners ~15 MB RSS at
100 % CPU per mining thread. Release binaries: veylon-node 11.2 MB, veylon-wallet 7.4 MB (unstripped).

Note: in the run above bob's balance printed 0 because the script slept a fixed 20 s before
the 3-confirmation scan; the script now polls. Re-run (38 s total): bob `spendable : 25 VEY`,
DEMO 1000 received, tips AGREE, supply invariant ok, premine 0.

Bugs found and fixed by this run (see git log):
* LWMA overshoot at launch (difficulty 20 → 10.7 M after 3 blocks mined milliseconds apart) →
  per-block rise capped at ×2 (normal) / ×8 (emergency escalation).
* Miner templates refreshed only every 10 s → stale timestamps made solve times look short and
  biased difficulty upwards (blocks ~7.3 s instead of 5 s) → refresh every 2 s; now 5.13 s.
* `veylon-node mine` looked for `wallet.addr` in the data dir instead of the node folder.
* `--algo both` with 1 thread mined only the CPU algorithm → always ≥ 1 thread per algorithm.

Honest limits: single machine (no real WAN latency), 3 nodes, short run, tiny memory sizes;
shielded proofs are still the UNSOUND placeholder; GPU algorithm is mined by CPU code.
