# Node Trust Protocol (NTP v1)

Status: **BUILT, tested on private test networks**. Not externally audited.
Networking only: no consensus rule, block format, reward or balance changes.

## What it does

A public node that stays stable is promoted automatically to a **bootstrap node**: other nodes
dial it first and new nodes can enter the network through it. Nobody approves it and nobody can
vote it in. A node that lies is evicted and stays evicted.

A promoted node only supplies addresses and blocks. Every block is still fully verified, so a
promoted node cannot change history, balances or rules. The worst it can do is be unhelpful.

## Three rules

1. **Trust is local and first-hand.** Each node decides from what it measured itself.
2. **Gossip carries only checkable facts:** signed proofs of lying and signed key revocations.
   "I see node X up" is a hint and a witness, never a verdict.
3. **Fail closed.** No authenticated channel, no witness, or a gap in observation means no promotion.

## Identity

Every node has a permanent ML-DSA-65 key (post-quantum signature), separate from any wallet key.
It holds no coins. The node address is derived from the public key.

## Observation and promotion

A node sends each candidate fresh random challenges at random times (so a node cannot be honest
only when it expects a question). The signed answer carries the genesis, height, tip, total work
and the hash of one randomly chosen old block.

Balanced quarantine (owner decision 2026-12-15): a newcomer is listed at once as `QUARANTINE`
(untrusted). It is promoted only after 12 hours and 100 random challenges with at least 99 correct
answers and zero lies. One lie about the tip or the work means eviction and a permanent mark.

| Value | Mainnet |
|---|---|
| Continuous stability a newcomer needs | 12 h |
| Random challenges in that window | 100 (one every 7.2 min on average, each at 0.5x to 1.5x of that) |
| Answers that must be good | 99 of 100 (one miss allowed, zero lies) |
| Longest silence that keeps the window | 25 min |
| Promoted node with no good answer is demoted after | 30 min |
| Promoted node is demoted when its recent good answers fall below | 90 % |
| Allowed lag behind our height | 3 blocks |
| Witnesses from another network range | 1 or more |
| Channel | authenticated: `pq://` (pinned key), `https://` or `wss://` |
| Promoted nodes, total / per range (IPv4 /16, IPv6 /32) | 32 / 2 |
| New promotions per hour | 4 |

The values are the same for everybody and visible at `GET /api/trust`. An operator sees their own
node's status, reason and what is still missing in the `seen_by` list of the same answer.

## Returning nodes

Reputation is proven uptime, capped at 24 h. Absence never resets it; it halves every 30 days.
A node that was promoted before needs a shorter observation: `12 h - (12 h - 10 min) x memory`,
where `memory` is the remaining reputation divided by 24 h. It answers a matching share of the
100 challenges (at least 10), with the same 99 % rule and zero lies.

| Away | Observation needed (full history) | Challenges |
|---|---|---|
| 1 hour | 11 min | 10 |
| 3 days | 58 min | 10 |
| 7 days | 1 h 56 min | 17 |
| 30 days | 6 h 5 min | 51 |
| 90 days | 10 h 31 min | 88 |
| 180 days | 11 h 49 min | 99 |

A new key is a newcomer. An evicted key is never readmitted, however long it was away.

Backup of the identity (never wallet keys): `veylon-node identity backup` / `restore`.

## Threats

| Attack | Defence | What is left |
|---|---|---|
| Man in the middle | answers are signed over a fresh nonce; `pq://` pins the node key; an address answering with another key loses its place; changed bytes break the signature | the address form pins 64 bits of the key id; the signed answer checks the full id |
| Sleeper (behaves, then lies) | the first false signed answer evicts; the proof is passed on and each node checks it itself | a lie that no node can compare with its own chain is found only when it can |
| Stolen node key | evicted like any liar if misused; owner rotates or revokes, optionally with an offline recovery key that beats the stolen key | without a recovery key, the first valid rotation wins |
| Flood of connections or requests | 64 connections per address, 768 total with a quarter kept for proven peers, 1500 requests per 10 s per address, 32 KiB headers, 30 s per request, bounded memory of strangers | a flood that fills the network link needs protection from the hosting provider |
| Many fake nodes (Sybil) | 2 promoted per range, 4 new per hour, 12 h and 100 challenges each, witnesses must come from another range | an attacker with many ranges and patience can take places; blocks are still verified |
| Eclipse (surround one node) | range diversity, outbound peers chosen by the node, memory of promoted nodes across restarts | a brand new node needs one honest reachable entry |

### Proof of lying

* **Equivocation:** two signed answers from one key with different facts about the same block.
* **False history:** a signed answer whose tip is on our chain but whose old block is not.

Both are self-contained and re-checked by every receiver. A node that is merely behind, on a
fork, or offline is never evicted; it only loses its observation window.

## Nodes behind NAT (relay)

A home node usually has no open port. It dials out to public peers and keeps those connections.
It then announces itself, signed with its own key, as `relay://<its node id>@<public peer>`, one
address per public peer it is connected to (at most 6, longest-lived first). A `ws://` peer is
named by its key-pinned `pq://<peer id>@host:port` form, so the hop to the relay is encrypted and
the relay's key is checked.

* A request to `relay://X@P` goes to P as `/p2p/relay/X/p2p/...`. P passes it on over the
  connection X opened, bound to X's id only after X's signed hello was verified.
* Only `/p2p/` requests are carried, never another relay request (one hop), at most 4 MiB,
  200 per 10 s per sender, 20 s each.
* The relay carries bytes, it cannot forge them: every answer that matters (hello, challenge,
  blocks) is signed by X or checked against the chain by the asker. A relay can drop or delay;
  then the node is unreachable through that route, and other routes or doors are used.
* A relayed hello does not move X's connection alias, so a replayed hello cannot hijack it.
* Trust treats a relay address as authenticated only when the hop to the relay is (`pq://` or
  `wss://`). Range diversity uses the relay's host.

Limits: challenges through one relay share that relay's rate limits; a relay that is down
removes that route until the home node reconnects elsewhere.

## Compared with other networks

| Network | Adopted | Adapted | Rejected |
|---|---|---|---|
| Bitcoin | address diversity by network range, remembered anchor peers | seed lists stay as a first door only | anonymous peers with no memory of behaviour |
| Ethereum | signed node records, per-peer scoring | equivocation proofs, without money: the penalty is losing the role | trust tied to stake |
| Solana | long-lived identity keys, gossip of contact data | known-good entries are earned, not configured | stake-weighted priority |

## Upgrade path

Older nodes (2.4.0) stay ordinary peers: they cannot answer challenges, so they are not promoted
and do not count as witnesses. Witnesses are scarce until most nodes are upgraded. The update is a
normal signed release; rolling back means installing the previous release.

## Not covered in v1

No diversity by ASN or country, no proof-of-work requirement on announcements, no incentives,
no external audit.

## Test switches (ignored on mainnet)

`QV_TRUST_SCALE`, `QV_TRUST_CLOCK_FILE`, `QV_TRUST_LIE_FILE`. Drills: `tools/trust_drill.py`.

## Measured results


**Status: TESTNET.** Local test network on one Windows computer, 2026-12-14, `tools/trust_drill.py`:
31 of 31 checks passed. Time is scaled by 360, so a 60 s window stands for 6 hours.

| Test | Result |
|---|---|
| Automatic promotion | nobody before the window; four nodes promoted 66.6 to 71.4 s after start |
| Original seed off | a new node joins through one community node in 1.3 s |
| Restart, seed dead, no address book | back through remembered nodes in 12.5 s |
| Returning node, same identity | 10.3 s after 3 days away; 63.9 s after 180 days (nearly a newcomer) |
| New identity | 80.7 s (full window) |
| Sleeper that starts lying | evicted 1.1 s later; restarting honest does not clear the record; a new node learns the proof |
| Man in the middle | another key at a promoted address rejected in 1.4 s; a node behind a tampering relay is never promoted |
| Stolen node key | revoked with the offline recovery key in 0.8 s; new key promoted after 30.6 s; the thief cannot take over |
| Sybil (8 nodes, one network range) | at most 2 promoted |
| Flood | 64 connections per address; strangers held to 576 of 768; chain sync continued (height 130 reached in 1.0 s) |
| Request flood | 4000 requests in 2.7 s: 1500 answered, 2500 refused; another address unaffected |
| Slow or endless requests | cut off after 30 s; memory 95.4 MB before, 99.1 MB after |
| Signed update | original accepted; one changed byte or another signing key refused |

Not measured: real internet latency, many computers, several operators.
