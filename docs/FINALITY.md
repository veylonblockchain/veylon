# Finality, forks and the mining guard

Status: the fork-choice and reorg rules below are consensus rules that are live since genesis; nothing
here changes them. The mining guard is node policy (not consensus) and ships with node 2.3.0.

## Which chain wins
The chain with the most accumulated proof of work ("heaviest chain") wins, not the longest one. A node
that mined alone can have many more blocks and still lose.

## What is never rewritten
1. **Reorg limit.** A node never replaces more than `max_reorg_depth` of its own blocks (100 on mainnet,
   about 17 minutes at 10 s blocks). A block with 100 confirmations on your node stays on your node.
2. **Signed checkpoints.** A node may carry checkpoints signed with the key named in genesis, valid only
   below the sunset height. It refuses any reorg below one. Shipped configurations contain none.
3. **Beyond the limit nothing is silent.** A heavier chain that splits off further back is refused, the
   node reports `forked`, mining pauses, and the owner resyncs (below).

What this is not: it is not global finality. Two groups of nodes separated for more than 100 blocks
each keep their own chain until the lighter side resyncs. Stronger finality (for example a
validator-signed gadget) would be a consensus change: it needs a QIP and the owner's written decision.

Wallets should wait 10 confirmations for ordinary payments (`recommended_confirmations` in
`/api/status`) and more for large ones. Rewards mined on a discarded branch do not exist on the winning
chain.

## Mining guard
On by default on mainnet and testnet. `/api/status` carries `health`.

| state | meaning | mining |
|---|---|---|
| `synced` | in contact, no heavier chain known | runs |
| `syncing` | a node has a heavier chain that is being fetched | paused |
| `isolated` | no node answered for `isolated_after_s` (or none yet since start) | paused |
| `forked` | a heavier chain splits off beyond the reorg limit | paused |

A "stale tip" (no new block for `stale_tip_minutes`) is a warning only. If miners stopped whenever no
block arrived, the chain could never produce the next one.

The pause covers the built-in miner, external miners (`/api/mining/template` and `submit`) and the
pool server. It resumes by itself after the node has caught up.

`node.toml`:

```toml
[guard]
enabled = true          # default on mainnet and testnet
isolated_after_s = 90
stale_tip_minutes = 10
override_minutes = 0    # >0: mine anyway for that long after start, with a loud warning
```

The override can also be set for one run with `QV_MINE_ISOLATED_MINUTES=30` (at most 24 hours).
A brand new network, or a deliberate single-node setup, needs the override or `enabled = false`.

## Recovering a forked node
1. Stop the node and miner.
2. Keep the wallet key and `node_identity.key`. Move the rest of the data folder aside (do not delete it
   until you are satisfied).
3. Start the node again; it downloads the public chain and verifies every block.

## Limits
- The guard trusts that a heavier chain claim is real only after the blocks arrive and verify. A node
  that repeatedly claims work it does not deliver is ignored for 10 minutes.
- A node whose every peer is controlled by one attacker ("eclipse") looks `synced`. Several independent
  seeds reduce that risk; they do not remove it.
