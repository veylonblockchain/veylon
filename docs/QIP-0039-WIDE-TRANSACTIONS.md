# QIP-0039: Wide transactions (up to 16 inputs in one shielded transaction)

Status: **built and tested; approved by the owner on 2026-12-23; activates on mainnet at height 65 000 in release 3.0.19 (owner: everything on one height)** (`WIDE_MAINNET_HEIGHT = 65_000` in `crates/veylon-types/src/wide.rs`). Before height 65 000 nothing changes. This is a consensus change: every node must run the release that contains it before the activation height, or it will refuse wide transactions and fall behind. The owner approved the card on 2026-12-23.

## Problem

A shielded transaction can spend at most 4 notes (`MAX_INPUTS = 4`). A wallet that holds many small notes (for example a miner that was paid in many small coinbase notes) needs many "merge" transactions in many rounds before it can send a large amount. 1132 notes need about 278 transactions in 7 rounds with 4 inputs.

## Why not just raise 4 to 16

The proof is a STARK whose trace size is fixed by the number of input slots. Changing the old scheme would change the meaning of every proof already on the chain. So the old scheme is **left untouched** and a second scheme is added next to it.

## Rule

- Old scheme `veylon-stark-v2-rp128`: unchanged, up to 4 inputs, always valid.
- New scheme `veylon-stark-v3-in16-rp128`: up to **16 inputs**, up to 4 outputs (same output rules), 1024 cycles, trace 16384 rows.
- A bundle that carries the new scheme id is valid only if `wide_active(chain_id, height)` is true. Before that, consensus answers "wide (16-input) transactions are not active on this network yet".
- The two schemes cannot be mixed: a v2 proof does not verify under the wide verifier and the other way round; relabelling a proof to the other id fails.
- The wallet uses the wide scheme only when it needs more than 4 inputs and only where the rule is active; a normal payment stays on the old scheme.
- The proof cache key was bumped (`veylon.proofcache.v2`) and includes the scheme.

## Measured (release build, one thread, 8 runs, `crates/veylon-proof/examples/wide_bench.rs`)

| Scheme | Inputs | Prove | Verify | Proof size |
|---|---|---|---|---|
| old v2 | 1 | 490 ms | 6.6 ms | 65 002 B |
| old v2 | 4 | 528 ms | 6.5 ms | 64 583 B |
| wide | 1 | 2207 ms | 24.2 ms | 74 475 B |
| wide | 4 | 2360 ms | 24.4 ms | 74 893 B |
| wide | 5 | 2398 ms | 24.4 ms | 74 603 B |
| wide | 8 | 2490 ms | 24.2 ms | 74 797 B |
| wide | 16 | 2900 ms | 25.0 ms | 75 085 B |

Security is the same for both schemes: conjectured 127 bits, proven 71 / 41 bits (list-decoding / unique-decoding), same as the old scheme.

## Hostile tests (`crates/veylon-proof/src/tests_wide.rs`, 12 tests, all pass)

Forged note in slot 15, wrong Merkle path in slots 9 and 11, someone else's note, value imbalance, forged nullifier, the same note spent 16 times, every public input bound (fee, binding hash, output swap, nullifier swap/removal, anchor), 17 inputs refused, 5 inputs refused by the old scheme, schemes cannot be mixed, 600 random bit flips + truncation + extra byte + empty proof. Consensus-level tests in `veylon-wallet-core` (wide accepted where active, refused where off, label lies refused).

## Honest limits

- Proving one wide transaction takes about 2.9 s on one thread (about 5.5x the old one), and verifying takes about 25 ms (about 4x). A wide transaction with only a few inputs costs the same as one with 16, so the wallet uses the old scheme whenever 4 inputs are enough. Block verification cost rises for wide transactions; blocks are limited by size and weight as before.
- The gain is mostly in the number of rounds, not in proving time: merging 1132 small notes (6 cores, test chain) took 21 rounds / 878 s with the old settings, 7 rounds / 250 s with 4 inputs and all cores, and 3 rounds / 201 s with 16 inputs. Each round waits at least one block (10 s on mainnet), so 7 -> 3 rounds saves at least 40 s of waiting, but 1132 notes still cost minutes of proving. The real cure for many small notes is not to create them (public payout, 3.0.18).

## Live check (local devnet, 3.0.18 build + this change, loopback, 1 s blocks)

One private transfer of 12 000 test VEY spent **13 notes in one transaction** (13 nullifiers, 2 outputs, proof `veylon-stark-v3-in16-rp128`): built, submitted and committed in 4 s; the recipient's wallet then showed 12 000 VEY. A `send --max` on a wallet with 152 small notes merged them in 3 rounds (about 27 s while the node kept mining new notes into the same wallet) and then sent 9 notes in one transaction.
- Wide transactions are bigger (about 75 KB proof against 65 KB).
- Old nodes would reject wide transactions and, once one is in a block, fork away. All doors and nodes must be upgraded first.
- Not tested on mainnet. Not tested under a public multi-node testnet load yet.
- The ZK variant (`stark_zk.rs`) is not changed and stays at 4 inputs.

## Activation

- Height: 65 000, chosen by the owner on 2026-12-23 together with DEX, TokenLaunch, PoolLock, the fast-payment payout rule and the QIP-0036 guard (one update for everybody). The risk of this short lead time is that a node on 3.0.18 or older falls off the chain if a wide transaction is mined; every public door must run 3.0.19 before the height.
- Rollback: before the height, setting the height back to "off" in a new release is enough. After the height a rollback needs another fork.
- What stays off: nothing else changes with this height.
