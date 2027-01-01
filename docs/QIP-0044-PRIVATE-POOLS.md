# QIP-0044: Private mining pools as chain objects

- Author(s): Veylon contributors
- Status: Draft
- Layer: L1 consensus module
- Module: mining-pools v1    Deployment bit: 12
- Created: 2027-01-01

## Summary (plain language)

Anyone can make a mining pool for friends with a name and a fee. Friends join with a link or a QR code and the
owner approves each one. The pool is not on a server: every node keeps it, and once this rule is active its
record is also written in the chain. The owner's computer or node can be switched off and the others keep mining
and keep getting paid.

## Motivation

The earlier private pool lived on one node and was guarded by a shared key. When that node stopped, the pool
stopped. A pool record signed by the owner's wallet and kept by all nodes has no such single point.

## Specification (technical)

### The record

`Tx::MiningPool { object }`, where `object = { pool, sig, pow_nonce }` and `pool` is:

| Field | Meaning |
|---|---|
| `owner_pk` | the owner's wallet public key |
| `salt` | chosen by the creator, below 2^53 (so web pages keep it exactly; the same limit holds for `at` and `until`) |
| `name` | 1 to 32 characters, no spaces at the ends, no control characters or `< > & " ' \`` |
| `fee_bps` | owner fee, 0 to 2000 (20%) |
| `fee_address` | required when the fee is above 0, empty when it is 0 |
| `members` | 1 to 64 account ids, no repeats, the owner is one of them |
| `removed` | up to 64 entries `{account, at}`: shares built at height `at` or later no longer count |
| `invites` | up to 16 entries `{code_hash, until}`: works while the chain is below `until` |
| `seq` | version; every new version is higher |

- Pool id: `H("veylon.pool.id.v1", chain_id, owner_pk, salt)`. It never changes.
- Signed message: `H("veylon.pool.object.v1", chain_id, owner_pk, salt, name, fee_bps, fee_address, members, removed, invites, seq)`,
  each part with its length.
- Signature: the chain's normal signature check for the owner's key (ML-DSA-65).
- Proof of work: 22 leading zero bits over the signed message.

### Chain rules (only while `mining-pools` is active)

- At most 1 pool record per block.
- A new version of a pool must have a higher `seq`, and at least 30 blocks must separate two versions in the chain.
- A wallet owns at most one pool. A migrated account key is refused.
- The record costs no VEY. The proof of work and the per-block limit stand in for a fee, as for short names.
- State: `mining_pools` (id to record), `mining_pool_owners` (owner to id). Both are left out of snapshots while
  empty, so snapshots do not change before the first record.

### Off-chain part (works before activation, changes no chain rule)

- Nodes keep the newest valid version of each record, pass it to their peers at once and compare with peers every
  10 seconds (`/p2p/pool/objects`, `/p2p/pool/object?id=`; only records not yet in the chain are listed). A node keeps
  at most 5,000 records, of them at most 200 that are not in the chain. A record makes room for a new one only when
  the chain does not hold it and nobody has mined in it.
- An invite is 16 random bytes carried in a link (`.../wallet/mine.html#p=<pool id>.<code>`) or a QR code. The
  code is the seed of an ML-DSA-65 invite key. The record holds only a hash of that key, so removing the hash
  revokes the invite.
- To join, the holder signs their own account with the invite key (`H("veylon.pool.join.v1", pool_id, account)`).
  The code itself is never sent to a node, and the request cannot be turned into one for another account. The owner
  approves by signing the next version of the record. At most 32 requests wait per pool, for 24 hours.
- Shares and payouts use the share bank of the public pool (`docs/POOL-SERVER.md`): strictly proportional, shares
  do not expire unpaid, at most 16 payees per block. A private pool counts only shares of its members. The coinbase
  tag carries the pool id, so each pool's blocks pay its own members.
- Off switch: `QV_NO_PRIVATE_POOLS=1`. The node then takes no records over the network and gives no pool work.
  Chain rules are unchanged, so the node stays on the chain.

## Backward compatibility

- Until activation the transaction is refused, and no existing module or encoding changes.
- After activation, a node older than 3.0.50 cannot read a block that holds a pool record. It has to update.
- Public pool, solo mining and key-protected pools work as before.

## Security considerations

- Record flooding: proof of work per record, 1 per block, 30-block cooldown, 200 records outside the chain per
  node. Filling the 5,000 places of a node takes at least 5,000 blocks and proofs of work; the limit is node policy
  and can be raised without a rule change.
- Privacy: a private pool is invite-only, not hidden. Its record, members, shares and payouts are public, like any
  payout on this chain.
- A node cannot change a pool: every field is signed by the owner. It can refuse to pass a record on; other nodes
  still do.
- Invite theft: whoever holds the link can ask to join once it is open, but mines only after the owner approves.
- The pool name is shown in web pages: markup characters are refused by every node, and pages escape it too.
- Supply, ownership and history rules are untouched: a pool record moves no coins.
- Limits that remain: payouts follow the existing public-payout rules, so a node that builds a block decides which
  transactions and which pool job it offers; members check their job (`veylon-miner` refuses a job that does not
  pay them).

## Activation

Bit 12, name `mining-pools`. Mainnet: counting starts at block 133,056 (window 66), window 2016 blocks, threshold
90%, timeout 260 windows, updated nodes signal by default. Earliest active height: 137,088. Test chains have it
from genesis.

## Reference implementation and tests

- `crates/veylon-types/src/miningpool.rs`, `crates/veylon-state/src/miningpool.rs`,
  `crates/veylon-node/src/privpool.rs`, `website-v2/wallet/pools.js`.
- `cargo test --release -p veylon-types miningpool`, `cargo test --release -p veylon-node privpool`.
- `scripts/pools-card-e2e.mjs`: two local nodes and the real pages; the creator's node is stopped mid-test.
