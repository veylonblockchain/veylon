# QIP-0038: Difficulty decay after a stall (recovery from a sudden hashrate exit)

Status: **built and tested on devnet and unit tests; OFF on mainnet** (`STALL_DECAY_MAINNET_HEIGHT = u64::MAX` in `crates/veylon-chain/src/lib.rs`). This is a consensus change: every node must run 3.0.16 or later before the activation height, or it will reject blocks and fork away. Activation needs the owner's approval card.

## Problem

Difficulty changes only when a block is found. If most of the mining power leaves at once, the next block can take hours, and the chain looks dead. Veylon's LWMA-1 retarget also limits how fast difficulty may fall per block (`max_down_pct`), so after a big exit many slow blocks are needed before the chain speeds up again.

## Rule

The difficulty a block must meet depends on the gap between the block's own timestamp and its parent's timestamp:

- gap up to **30 s** (grace): no change from the normal LWMA-1 difficulty;
- after that the required difficulty **halves every 20 s** (linear inside a half-life, integer arithmetic only);
- the largest decay is 2^-30 and the result never falls below 1.

Block timestamps stay bounded by the existing future limit and the median of the last 11 timestamps, so a miner cannot claim an arbitrarily large gap to get an easy block; claiming a larger gap also needs a timestamp that is really that late.

## Honest limits

- A miner can delay its own block on purpose to meet a lower difficulty. This helps the whole chain when power is gone, but a selfish miner also gets cheaper blocks when it holds back. The effect on selfish mining was **not** measured on a live network.
- It does not stop a 51% attack. It only shortens the dead time after power leaves.
- Tested: unit tests (monotonic, bounded, gap measured from the parent timestamp), 75 chain tests, simulator `crates/veylon-pow/examples/retarget_sim.rs`. Not tested on mainnet. A live hashrate-drop drill on a multi-node testnet is still open.

## Activation (owner approved height 62,000 on 2026-12-22 by approval card; ships in 3.0.17)

- Activation height: a block height at least about two days after the nodes have been upgraded (mainnet height at the time of writing: 47,946; 10 s blocks are about 8,640 per day). Proposed: 62,000 (about 39 hours from the time of writing).
- **Change 2026-12-23 (owner's written order):** mainnet height moved from 62,000 to **55,300**, because the chain stalled at height 55,298 (difficulty 51.9 M, remaining hashrate about 2 kH/s) and could not reach 62,000: the rule that would lower the difficulty could never switch on. Ships in 3.0.21. Every node and miner must run 3.0.21 or newer before block 55,300, or it forks off there (the new rule makes a different required difficulty). The public testnet keeps 62,000.
- Rollback: not possible after activation without another fork. Before the height, setting the height back to "off" in a new release and re-publishing is enough.
- What stays off: nothing else changes with this height. QIP-0036 (deep reorg guard) remains dormant.
