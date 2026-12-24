# QIP-0036: Protection against deep reorganisations and 51% attacks

Status: **item 3 (subjective weight against hidden forks) is built, unit-tested at depths 5, 20 and 50 and with a late-joining node, and ordered by the owner on 2026-12-23 to activate on mainnet at height 58 000 in release 3.0.19** (`GUARD_MAINNET_HEIGHT = 65_000`). Items 1, 2 and 4 are not part of this release. Not tested: a live multi-node fork test and selfish-mining simulations.

Owner decision 2026-12-22: points 1 to 4 below are approved as work items (not as mainnet activation).

## 1. Honest starting point

- Veylon is a small proof-of-work network (Explorer: about 31 kH/s; single machines mine 10 to 60 H/s). Whoever holds more than half of the mining power can rewrite the most recent blocks. An attack on a small network is cheap, so this is a real risk and not a theory.
- A 51% attacker can reverse their own recent payments (double spend) and block others' transactions. They cannot create coins out of nothing, spend other people's coins, or forge signatures: every node checks the rules.
- Today the node picks the chain with the most accumulated work and refuses a reorganisation deeper than `max_reorg_depth` (default 100 blocks, `crates/veylon-chain/src/lib.rs` line 545, error "operator action needed"). The mainnet genesis value was not found overridden in the repository; confirm on the live node before relying on it.
- No design makes a small PoW chain safe. These items make an attack more expensive, easier to notice, and easier to avoid by waiting the right number of confirmations.

## 2. What other projects do (sources checked 2026-12-22)

| Project | Mechanism | What it teaches |
|---|---|---|
| Ethereum Classic | MESS (Modified Exponential Subjective Scoring): a competing fork needs exponentially more work the longer it was hidden. Probabilistic, not deterministic. Early version rejected blocks and broke later blocks; the fix was to treat them as valid but not best. Enforced only on nodes with at least 10 peers. IOG/ETC Co-op analysis: not a robust guarantee. | Use it as an extra weight, never reject blocks. Beware of nodes with few peers (eclipse). It helps but is not a cure. |
| Ethereum Classic, academic | Checkpointing by outside parties (Karakostas and Kiayias): simulation at N=6 rejected about 63.7% of attacks and cut mean reorg depth to about 1.6 blocks. | Strongest effect, but it needs trusted parties. Simulation, not live data. |
| Komodo | Delayed proof of work: notary nodes write snapshots to Bitcoin. A critic notes about 75% of blocks come from notaries. | Trusts a notary set. Contradicts "no centre". Not recommended. |
| Monero (2025, Qubic) | Pool reached about 23 to 34% share with selfish mining; paper found no reward gain but more orphans and deeper reorgs, up to six blocks. | The damage starts well below 51%. Watch orphan rate and miner share, not only a 50% line. |

Not checked in this research: Kaspa, Verus, Bitcoin Gold, Zcash finality details.

## 3. Work items

Order: 1, 2 (no rule change, patch release), then 3 and 4 (rule change, QIP).

1. **Safe confirmations meter (wallet, explorer, API).** Estimates the mining power from difficulty and block times, then shows "confirmations needed for this amount". Advice only, no consensus change.
2. **Early warning in the node.** Counts reorg depth seen, orphan rate and the share of the last 1000 blocks mined by one payout address. Shows only numbers (no node names). Alerts above thresholds. No consensus change.
3. **Subjective weight against hidden forks (MESS-like).** For a reorganisation of depth `d`, the competing branch must carry more work than the current one by a factor that grows with `d`, up to the existing 100-block ceiling. Blocks stay valid and are kept; only the switch is refused. Fresh sync and nodes with fewer than 10 peers use plain heaviest work, so they cannot be frozen on a bad branch.
4. **Finality depth.** After N confirmations (N to be measured, proposal 30) a node never switches to a branch that rewrites that block, without any outside key. Trade-off, stated plainly: if an attacker beats the limit, honest nodes stay on the old branch and the network splits until people act. Needs a documented recovery step.

Rejected for now: external signed checkpoints by a small key group, Bitcoin anchoring through notaries.

## 4. Proof required before any activation

- Fork test: two groups of nodes with a hidden branch of depth 5, 20, 50, 100, with and without item 3 and 4; numbers in a report.
- Hostile tests: eclipse a node with 3 peers, selfish mining at 25 to 40% share, a late-joining node that must still sync.
- Mixed versions: old and new nodes together must not split on honest chains.
- Activation by height (as in QIP-0035), not by default, and not before the owner's written decision.
