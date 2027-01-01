# QIP-0043: Zero-knowledge private payments, under 68 KiB

Status: **built and tested; ordered by the owner on 2027-01-01, with the vote left to the miners**. Nothing changes on mainnet until the miners' vote below is active.

## Problem

Private payments use `veylon-stark-v2-rp128` (and, for 5 to 16 notes, `veylon-stark-v3-in16-rp128`). Both are sound but **not zero-knowledge**: winterfell 0.13.1 has no masking, so a proof can leak information about the notes it spends.

## Rule

- Two new proof systems: `veylon-stark-v3-zk` (1 to 4 inputs) and `veylon-stark-v3-zk-in16` (1 to 16 inputs, also needs the QIP-0039 rule). Same statement and same relation as today; the witness is hidden by random padding rows, mask columns for the composition and DEEP/FRI polynomials, and salted Merkle leaves (`crates/veylon-proof/src/stark_zk_body.rs`).
- A transaction with one of these ids is valid only if the deployment `shielded-zk` is **active** and `shielded-zk-off` is **not active**. Otherwise consensus answers "zero-knowledge transactions are not active on this network".
- The old proof systems stay valid exactly as before, before and after. Refusing them would be a separate later vote.
- The two families are not interchangeable: relabelling a proof fails; the proof cache key includes the system.

## The vote (miner signalling, as for other deployments)

| Deployment | Bit | Mainnet: counting starts | Window / threshold | Expires | Who signals |
|---|---|---|---|---|---|
| `shielded-zk` | 8 | block 129,024 (64 windows) | 2,016 blocks / 90% | after 260 windows | blocks mined by this release signal on their own (`--no-auto-signal` turns it off) |
| `shielded-zk-off` | 11 | block 129,024 | 2,016 blocks / 90% | never | only a miner who sets the bit by hand |

A window that reaches 90% locks the deployment in; it is active one window later.

## Off switch

- Network: the `shielded-zk-off` vote. Once active, zero-knowledge transactions are refused again and the chain runs exactly as before this QIP. Blocks already mined stay valid. It is one-way: turning zero-knowledge back on needs a new deployment.
- One node: `QV_NO_ZK=1` makes that node refuse to relay zero-knowledge payments into its mempool. It still accepts valid blocks.

## Wallets

A wallet uses the zero-knowledge systems only when the node it syncs from reports `"zk": true` in `/api/scan`. Older nodes send no such field, and the wallet keeps building the old proofs.

The 16-input zero-knowledge proof needs about 460 MiB. In a browser or phone the wallet builds it only when the browser reports 8 GB of memory or more; anywhere else, while zero-knowledge is on, one payment spends at most 4 notes and small notes are merged first (more merge transactions, each with the normal fee). The desktop command-line wallet is not limited.

## Measured (release build, desktop computer)

Native program:

| Proof | Inputs | Prove | Verify | Proof size | Security bits (conjectured / proven LDR / proven UDR) |
|---|---|---|---|---|---|
| live v2 (not ZK) | up to 4 | 691 ms | 9.0 ms | 63,719 B | 127 / 71 / 41 |
| `veylon-stark-v3-zk` | up to 2 measured | about 800 ms | about 25 ms | 64,457 to 66,411 B | 128 / 75 / 45 |
| `veylon-stark-v3-zk-in16` | up to 16 | 4,588 ms median | 35.2 ms | 66,515 to 68,819 B (14 runs, average 67,662) | 128 / 74 / 41 |

68 KiB = 69,632 B. Every measured proof of both kinds is below it.

In a browser (WebAssembly, Chrome on a laptop with an i7-8850H, one core, median of 5 runs, 16 inputs 1 run):

| Proof | Inputs | Prove | Verify | Proof size | Memory |
|---|---|---|---|---|---|
| live v2 (not ZK) | 1 | 1.7 s | 22 ms | 63.5 KiB | 53 MiB |
| `veylon-stark-v3-zk` | 1 | 4.0 s | 32 ms | 64.4 KiB | 77 MiB |
| `veylon-stark-v3-zk` | 2 | 4.0 s | 33 ms | 64.9 KiB | 77 MiB |
| `veylon-stark-v3-zk-in16` | 16 | 29.5 s | 133 ms | 64.8 KiB | 461 MiB |

## Hostile tests

- `crates/veylon-proof/src/tests_zk.rs`: both new circuits refuse every attack the live circuit is tested against (note not in the tree, wrong path, direction or anchor, someone else's note, forged nullifier, free output rho, one unit imbalance, field wraparound, non-canonical inputs, random bit flips, truncation). Extra boundary tests: a changed cell in the first or last checked row is refused; a changed cell in a padding row changes nothing. Leak checks: witness bytes never appear in a proof, opened columns look uniform, two proofs of the same payment share only the public prefix.
- `crates/veylon-chain/src/zk_tests.rs`: a device marked small keeps to 4 inputs only while zero-knowledge is on; refused before the vote (mempool and block); accepted after it; relabelled or changed proofs refused; 16-input payment; the off switch restores the old rule; a new node replays the chain; half of the blocks is not enough; the mainnet table activates from upgraded miners alone and never signals the off switch.

## Honest limits

- The zero-knowledge argument is an honest-verifier statistical sketch in the random-oracle model. It is not machine-checked, peer-reviewed or externally audited. Tests can show leaks but cannot prove there are none.
- Public by design: number of inputs and outputs, fee, public output, nullifiers, anchor, output commitments.
- Payments already on the chain keep their old proofs.
- A 16-input zero-knowledge proof needs much more memory and time than the 2-input one; on small devices it is not used. Phone numbers are not measured yet; the public numbers page measures them on the device.
- Nodes older than this release refuse zero-knowledge transactions and would fall behind once one is mined. The 90% threshold means the miners have updated; other nodes must update too.
