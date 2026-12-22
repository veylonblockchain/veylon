# QIP-0022: paid storage through a protocol vault

**Status: DESIGN. Not built, not active on any network. Nobody can pay for storage today.**
Dated 2026-12-14. Activation needs a test network first, then the owner's written decision with an
activation height. The immutable core does not change; this is a new module in the module registry.

## Money path

```mermaid
flowchart LR
    U[User pays for a file] -->|10 %| M[Miner of that block]
    U -->|90 %| V[(Protocol vault\nno person holds it)]
    N[Storage node] -->|daily proof: I still have my pieces| C[Chain checks the proof]
    C --> V
    V -->|small daily share| A[Earned balance, visible at once]
    A -->|every 7 days, at least 0.1 VEY| P[Payout address chosen by the operator]
    V -->|never earned| R[Reward reserve for miners]
```

## Terms (all numbers are proposals)

| Item | Value |
|---|---|
| Price | 10 VEY per GiB per year, by size and months; minimum 1 base unit |
| Permanent | 10 times one year, paid once |
| Split at purchase | 90 % vault, 10 % miner, nothing burned |
| Grace | 14 days after a term, included in the price; nodes are paid for it |
| Pieces | 6 pieces on 6 different nodes; any 4 rebuild the file (disk used: 1.5 times the file) |
| Proof interval | one epoch = 8,640 blocks, about 1 day |
| Payout interval | every 7 epochs |
| Minimum payout | 0.1 VEY; after 90 epochs without a payout any amount is paid |
| Release, fixed term | rest of the deal / epochs left, shared by the 6 slots |
| Release, permanent | 10 % of what is left per year, shared by the 6 slots |

## Proofs

- Each epoch a block hash picks random chunks of every piece a node holds.
- The node sends **one** combined proof per epoch: the chunks and their Merkle paths (a compact way to
  show a chunk belongs to the file). The fee for this transaction is taken from the earnings.
- It is signed with the node's identity key. That key can only sign; it cannot spend money.
- Payouts go to a separate address the operator types in. **The node machine needs no wallet key and
  holds no funds.**

## When a node stops

| Case | What happens |
|---|---|
| Stops for 1 to 6 days | No pay for the missed days. Its pieces stay assigned to it. |
| Stops for 7 days or more | Each missed piece moves to another node, which rebuilds it from any 4 others. What was already earned stays payable. |
| Comes back | If the piece is still assigned, it just continues. If not, it deletes its old copy and can take new work. |
| 3 or more of the 6 nodes gone at once | The file cannot be rebuilt until they return. If they never do, it is **lost**. |

Money not earned during an outage stays in the deal and raises later releases, which pays for repair.
Whatever is left when a term ends goes to the miners' reward reserve.

## Privacy and deletion

- **Private:** the file is encrypted on the user's device before upload, with a key that comes from the
  wallet. Nodes see only scrambled bytes. Lose the wallet's recovery phrase and the file is unreadable.
- **Public:** anyone can read and copy it. **Deletion cannot be guaranteed** for public files, and copies
  made by others are outside anyone's control.

## What "permanent" means

- A permanent **name**: the record would not expire while the chain exists. (Not available today.)
- A permanent **file or site**: storage is prepaid and nodes are paid from that money while the Veylon
  network exists. It is not a guarantee that the file exists forever. It relies on disks getting cheaper,
  because the yearly payment shrinks by 10 %.

## Honest limits of this first version

- A proof shows the data can be fetched at proof time. It does **not** show that six nodes are six
  separate disks or owners. One operator could run many nodes.
- Today the public network is too small for six independent holders. The module must not be switched on
  until that changes.
- Proofs add chain traffic; limits per block must be set from test network measurements.
- No external audit.

## Reference model

`tools/econ/storage_vault_model.py` implements the accounting rules.
`tools/econ/test_storage_vault.py` checks, among others, that no coins are created or lost over 300
random outage histories, missed days are not paid, pieces move after 7 days, earned money stays
payable, and permanent deals release about 10 % of the rest per year. Proof checking itself is not
modelled.
