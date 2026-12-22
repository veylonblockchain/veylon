# QIP-0029: Holographic Resonance Treasury (HRT)

Status: testnet design (spending by the three circles and the card lane); mainnet receives 100% of
`.vey` payments into the vault from block 29,900 (release 2.8.6) with spending closed. Spending on
mainnet only after testnet proof and the owner's written decision.
Extends QIP-0028 (100% to the vault, keyless vault, card lane).

## Compared first

| | Cardano | Polkadot | Cosmos SDK | HRT |
|---|---|---|---|---|
| Who approves a spend | DReps + Constitutional Committee | token holders (OpenGov referendum, 6 tracks) | token stakers (x/gov proposal) | miners AND nodes AND holders |
| Thresholds | DRep 67%, committee 2/3 (cardano.org explainer) | approval and support curves per track | quorum 33.4%, yes 50%, veto 33.4% | 90% / 75% / 66% + 20% holder quorum |
| Outflow limit | net change limit, agreed by DReps | cap per track | none on the gov page | 10% of the vault per execution, one execution per window, enforced by consensus |
| Delay | enacted at an epoch boundary | confirmation + enactment periods | voting period | vote window, lock-in, waiting period, fixed height |
| Light client proof of balance | not on the pages read | not on the pages read | not on the pages read | 4-of-6 fragments, commitment in the block |
| Licence of the code read | ledger Apache-2.0, CIP text CC-BY-4.0 | treasury pallet Apache-2.0 | Apache-2.0 | project licence |

"Not on the pages read" means only that: it is not a claim that the project lacks it.

Sources:
- https://github.com/cardano-foundation/CIPs/blob/master/CIP-1694/README.md
- https://cardano.org/constitution/ and https://cardano.org/governance/how-it-works/
- https://developers.polkadot.com/wiki/learn/learn-polkadot-opengov/ and .../learn-polkadot-opengov-treasury/
- https://github.com/paritytech/polkadot-sdk/blob/master/substrate/frame/treasury/src/lib.rs
- https://github.com/cosmos/cosmos-sdk/blob/main/x/gov/README.md

Adopted as ideas: a hard outflow limit (Cardano net change limit, made automatic here), a
waiting period before execution (all three), a deposit against spam (Cosmos, Polkadot),
silence counts as "no" (Cardano DReps). Not taken: conviction multipliers (they let a few
long lockers outweigh many holders), threshold curves that relax with time (for a treasury a
proposal should not get easier by waiting), Polkadot's burn of unspent funds (Polkadot
itself set it to 0%). No code was copied from any of them.

Reused from Veylon: `veylon-storage` (Reed-Solomon N-of-K with per-fragment hashes, on top of
the `reed-solomon-erasure` crate), ML-DSA-65 (PQ-65) signatures, PoW blocks.

## Rules

### One door
The vault is `H("veylon.treasury.v1", chain_id)`. It is not the hash of any public key, so no
key can sign for it. Only a passed resonance proposal moves it, in one of two ways:

- **Spend**: an exact amount to an exact account.
- **Lane**: opens (or closes) the QIP-0028 card lane for named attestors, with a quorum and an
  end height. Buyers are then served immediately inside the curve and the daily limit.
  Attestors can sell at the curve price and freeze; they cannot widen anything.

### Proposal
Anyone, fee + deposit. At most 4 open. The deposit returns if it passes and stays in the
treasury if it fails. It stores the action, a title and the hash of the evidence document.

### Three circles, one window
1. **Miners, 90%**: the share of blocks in the window whose coinbase lists the proposal id.
   A miner approves on purpose (`--treasury-yes`); nothing signals by default.
2. **Nodes, 75%**: PQ-signed votes by registered node identities. The roll and the weights are
   frozen when the proposal opens. A node is on it only if it locked a bond, is older than the
   maturity age and sent recent heartbeats. Weight = heartbeats, capped. A silent node counts
   as "no". At least 3 nodes must be on the roll.
3. **Holders, 66%** of yes + no, with a 20% quorum of transparent coins outside the vault.
   Coins do not move and are not locked. A vote weighs `min(balance when voted, balance at
   the tally)`.

All three, or nothing. Then lock-in, waiting period, execution at a fixed height.

### Holographic balance proof
Every epoch each node builds the same treasury snapshot (height, vault balance, payments in,
burned, sold, spent, previous commitment), splits it 4-of-6 and requires the block at that
height to carry the manifest root in its coinbase. Any node serves the fragments
(`/api/treasury/fragment/{i}`). Any 4 rebuild the snapshot; a forged fragment does not match
its hash and is thrown away; the root is checked against a block header chain protected by
proof of work.

## Proofs

**No coin votes twice.** Let `b1(a)` be account a's balance when it voted and `b2(a)` at the
tally. The counted weight is `sum min(b1(a), b2(a)) <= sum b2(a) <= total supply`. Moving
coins to a second account lowers `b2` of the first by the same amount. Buying just before the
tally does not help, because `b1` caps the weight.

**Nothing is created.** A spend of `x` sets `vault' = vault - x`, `recipient' = recipient + x`
and touches no other balance, so the sum of all balances is unchanged, and `x <= vault / 10`.
Every node checks the whole-chain supply invariant; the execution stores a receipt with the
balances before and after.

**4 of 6.** Reed-Solomon is maximum distance separable: any 4 correct fragments of 6 give the
data back. Correctness of each fragment is checked against the committed hashes first.

**One key opens nothing.** A spend needs a tally over three circles; no transaction type moves
the vault from a signature. A single attestor key can only freeze the lane.

## What this does not prove (read before mainnet)
- Three circles are not three groups of people. One person can mine, run nodes and hold
  coins. With one active miner, the miner circle is one person.
- Node identities cost a bond and time, not a proof of separate hardware. Fresh fake nodes
  weigh zero; a patient, funded attacker can still build identities. The heartbeat proves a
  synced node answered, not that it is a separate machine.
- Shielded coins cannot vote.
- A captured treasury can still lose up to 10% per window.
- The values below are testnet values. Mainnet values are the owner's decision.

## Testnet values
window 60 blocks, wait 24, snapshot epoch 20, node maturity 60, heartbeat valid 3 epochs,
weight cap 10, minimum nodes 3, node bond 5 VEY, deposit 10 VEY, spend cap 10%.

## Acceptance (hostile tests, all on testnet rules)
Forged fragment rejected; 3 fragments are not enough; any 4 rebuild. Each circle alone and
each pair fails. 100 fresh fake nodes do not move the node circle. Vote twice and
move-coins-and-vote-again do not add weight. Spend above the cap, above the balance or twice
fails. One key alone cannot open anything. Supply unchanged after every step.
