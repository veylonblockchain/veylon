# QIP-0021: Short handles (`vey1@name`)

- **Status:** released in node 2.4.0 and apps 2.5.0. Names are not usable on mainnet until the miner vote switches them on.
- **Mainnet:** OFF until activation. The vote counts from block 6,048; see section 10.
- **Owner decision (2026-12-14, translated from Bulgarian):** "Include the rule change if it does not
  contradict or break anything in the core." Release is held until the owner has seen the change and
  its consequences.
- **Owner decision (2026-12-14 02:21 EET):** "Release the names now, I do not want to wait until the 21st."
  This lifts the hold above and moves the start of counting from block 60,480 to block 6,048.
- **Audit:** not externally audited.
- **Date:** 2026-12-13, mainnet activation section added 2026-12-14

## 1. What it is

A short name a person can say aloud instead of a long address, for example `vey1@klomba4821`
(format example only).

| Part | Meaning |
| --- | --- |
| `vey1@` | chain and handle format version. It is a Veylon handle, not an e-mail address |
| word | 2 or 3 generated syllables, easy to say and type (no c, h, j, q, w, x, y) |
| digits | random digits, the last one is a check digit (Damm) |

The owner does not type a name. The wallet offers suggestions generated from its own public key and
the owner picks one. The first valid claim on the chain wins.

## 2. Core change assessment

| Question | Answer |
| --- | --- |
| Immutable rules (1,000,000,000 cap, fair launch, block validation, proof of work) | unchanged |
| What is new | one module in the module registry: `HANDLE` v1 (`crates/veylon-types/src/modules.rs`) |
| New transaction types | `HandleClaim`, `HandleUpdate` |
| New state | handle registry and owner index |
| Switch | BIP9 deployment `vey-handle-v1`, bit 6 |
| Where it can be on | `veylon-mainnet` after miner activation (section 10), and test chains |
| Effect on mainnet today | none: released mainnet nodes reject both transaction types |

Turning it on for mainnet **is a consensus rule change** (new transaction types that old nodes
reject). It needs a new release, miner signalling and the owner's written decision. **Every node has to
be updated before activation:** a node on an older release rejects the first block that carries a name
transaction and stops following the chain until it is updated. Old blocks, balances and wallets stay
valid. A node loaded from a mainnet snapshot written by an older release rebuilds the module status
from the block headers.

## 3. Rules

| Rule | Value |
| --- | --- |
| Fee for claim or change | 0 VEY, balance may be 0 |
| Handles per wallet key | 1, cannot be transferred to another key |
| Name choice | 64 generated suggestions per tier |
| Proof of work per claim or change | 20 bits (about one million hashes), up to 26 bits under load |
| Handle transactions per block | 2 (claims and changes together) |
| Wait between two changes of one handle | 10 blocks |
| Anchor (freshness reference) | one of the last 128 |
| A new claim must point at | the claiming wallet's own address |
| Change (rotate address, disable, enable) | signature of the owner key only, sequence number |

The record holds the **full receiving address** signed by the owner. Payments to a handle are
ordinary payments to that address. On a shielded chain (mainnet is one) they are private transfers:
the amount and the receiver are hidden like any other shielded payment.

## 4. What the payer's wallet checks

1. The name parses and the check digit matches.
2. The claim in the block named by the node is signed by the key the name is generated from.
3. The current address is the one signed by the owner (claim, or the latest change).
4. It shows a fingerprint of the address. The sender compares it with the recipient before a first
   payment and is warned when the address changed or the name looks like one paid before.

**Limit, stated plainly:** these checks do not prove that no earlier claim exists, or that the two
blocks are on the heaviest chain. That needs your own node, or trust in the node you asked. Before
mainnet activation the wallet should either verify headers and proof of work, or compare two
independent nodes. Until then the fingerprint comparison is the protection for a first payment.

An offline **contact card** (name, full address, signature) can be checked without a node. A card
proves the key signed it, not who registered the name first. The chain decides that.

## 5. Privacy

- Public: the name, the owner public key, the full receiving address, when it was claimed or changed.
- Giving one handle to everyone links those people to one identity.
- Shielded payments to it keep amounts and receivers private. On a transparent chain they do not.
- **Future, not built:** one-time payment codes for receiving without a public identity. Until then,
  use a separate wallet for private receiving.

## 6. Name space

| Tier | Word | Digits (incl. check) | Different names | Open while claimed handles are below | Reserve at the tier limit |
| --- | --- | --- | --- | --- | --- |
| 1 | 2 syllables | 4 | 18,116,000 | 1,000,000 | 18x |
| 2 | 2 syllables | 5 | 181,160,000 | 10,000,000 | 20x |
| 3 | 3 syllables | 4 | 2,513,308,000 | 150,000,000 | 18x |
| 4 | 3 syllables | 6 | 251,330,800,000 | no limit | 296x at 1 billion |

Old names stay valid when a longer tier opens. Names are unique because the registry accepts each
name once; the derivation from the key only proposes candidates.

Scenarios (`handles = users x handles per user`, one handle per wallet key, so 50 or 100 handles
means that many wallets). "First choice taken" is the expected number of wallets that find their
first suggestion already registered and use another of the 64.

| Users | Per user | Handles | Longest tier in use | Occupancy of that tier | First choice taken | Days to register at 2 per block |
| --- | --- | --- | --- | --- | --- | --- |
| 10,000 | 1 | 10,000 | 1 | 0.06% | 3 | under 1 |
| 10,000 | 50 | 500,000 | 1 | 2.8% | 6,900 | 29 |
| 10,000 | 100 | 1,000,000 | 1 | 5.5% | 27,600 | 58 |
| 100,000 | 1 | 100,000 | 1 | 0.6% | 276 | 6 |
| 100,000 | 50 | 5,000,000 | 2 | 2.2% | 71,760 | 289 |
| 100,000 | 100 | 10,000,000 | 2 | 5.0% | 251,159 | 579 |
| 1,000,000 | 1 | 1,000,000 | 1 | 5.5% | 27,600 | 58 |
| 1,000,000 | 50 | 50,000,000 | 3 | 1.6% | 569,465 | 2,894 |
| 1,000,000 | 100 | 100,000,000 | 3 | 3.6% | 1,862,581 | 5,787 |
| 10,000,000 | 1 | 10,000,000 | 2 | 5.0% | 251,159 | 579 |
| 10,000,000 | 50 | 500,000,000 | 4 | 0.14% | 4,394,105 | 28,935 |
| 10,000,000 | 100 | 1,000,000,000 | 4 | 0.34% | 5,587,751 | 57,870 |

The name space is large enough in every scenario. The limit of 2 per block (17,280 per day at
10-second blocks) is not: it must be raised, with measured block sizes, before large numbers.

Collisions before registration are normal: with 10,000 wallets in tier 1 there is about a 94% chance
that some two share a first suggestion. Only the first to register gets it.

### Typo detection (20,000 tier-1 names, measured)

| Typo | Tried | Still looked valid | Caught |
| --- | --- | --- | --- |
| one wrong character | 6,276,690 | 13,219 | 99.789% |
| two neighbours swapped | 153,197 | 0 | 100% |
| one missing character | 179,334 | 4,241 | 97.635% |
| one extra character | 7,176,024 | 114,587 | 98.403% |

A typo that still looks valid resolves only if somebody registered that exact name.

## 7. Abuse and known weaknesses

| Risk | Protection | What remains |
| --- | --- | --- |
| Mass registration (Sybil) | proof of work, one per key, 2 per block, generated names | keys are free, so proof of work is only a speed bump |
| **Queue flooding** | per-block cap; work doubles for every 20 name transactions in the previous 100 blocks, up to 64 times | it makes a flood more expensive, it does not stop a well-equipped attacker from delaying honest claims. There is no priority fee |
| Choosing a wanted name | names are generated | keys can be ground (about 300,000 keys for one chosen tier-1 name). Never publish a name before it is registered |
| Look-alike names | check digit, generated names, wallet warning for one-character difference to names paid before | names differing in two places are not flagged. Compare the fingerprint |
| Offensive or impersonating words | blocked word parts (veylon, admin, support, exchange names, vulgar words in four languages) | the list is not complete |
| Lying server | payer verifies the signatures itself | see the limit in section 4 |
| Lost wallet | none: the handle belongs to the key | restore with the recovery phrase |

## 8. Domains and agent handles

- Paid `.vey` domains stay a separate module and are not changed by this QIP. The command-line and web
  wallets resolve `name.vey` to the owner's short name and then verify that name as usual. The link from
  domain to owner account is taken from the node and is not verified by the wallet.
- **FUTURE / OPTION, not built, no launch announced:** handles for software agents (own namespace
  and prefix, owner binding, anti-impersonation rules). It would need its own QIP.

## 9. Open items

| Item | State on 2026-12-14 |
| --- | --- |
| Queue flooding protection | built (section 7), tested on a local chain |
| Header and proof-of-work verification, or two-node comparison, in the payer wallet | NOT built. The protection is the safety code: the payer confirms it with the recipient |
| A public testnet and a test from a real phone | NOT done |
| A review of this module by someone outside the project | NOT done |
| The owner's written, dated decision | given 2026-12-14 (header) |
| Name records: term | NOT an owner decision. The code has no term: a name stays until its owner rotates or disables it. Changing that is a separate decision |

## 10. Mainnet activation

| Step | Rule |
| --- | --- |
| Counting starts | block 6,048 (start of signalling window 3) |
| Who votes | miners running the new release set bit 6 automatically. `--no-signal` opts out |
| Threshold | 90% of the blocks of one 2,016-block window |
| Switch on | one full window after the lock-in |
| Gives up | 260 windows (524,160 blocks) after the start, about 60 days at 10 s per block |
| Earliest switch on | block 10,080 (lock-in at block 8,064) |

Every node must run 2.4.0 before the switch-on block: an older node stops following the chain at the
first name transaction. The 90% threshold measures miners only, not the other nodes.

Before block 6,048 the new software behaves exactly like the old one and adds no data to the state.

**Order of work:** release, update the public seed node, miners update, watch the vote on the Explorer.

**Way back:** before the lock-in, a release without the entry (or miners using `--no-signal`) stops
it. After activation, names that were registered cannot be removed without a new rule change.

**Known and separate:** the deployments created at launch (bits 1 to 4) time out at block 52,416 if
miners do not signal for them. This QIP does not change them.

## 11. Measured results

Run on 2026-12-14, Windows 10 x86-64, release build, throwaway local chain `veylon-devnet-names`
(5 s blocks, private transactions on). Nothing here ran on a public network or on a real phone.

| Check | Result |
|---|---|
| Workspace tests (all crates except the GPU miner) | 204 passed, 0 failed, 2 ignored |
| Command-line drill (`tools/handles_e2e.py`) | 13 of 13 |
| Web wallet drill, 390 px iPhone emulation in desktop Chrome (`tools/handles_web.mjs`) | 10 of 10, no page errors |
| Name module switched on by miner signalling | block 20 |
| Claim from a zero-balance wallet, command line, including its block | 3.8 to 5.8 s |
| Claim from a zero-balance web wallet, including its block | 3.5 to 16 s |
| Claim transaction: build time including proof of work, size, fee | 4.5 s, 13,217 bytes of JSON, fee 0 |
| Private payment to a name: proof time in the test | 3.1 s |

The dictation test (read a name aloud, type it on a phone) has not been run with people.
