# QIP-0024: Genesis mark

Status: **DESIGN**. Nothing in this document is built or active. 2026-12-14.

## Goal (owner request)

A wallet from the launch window carries a Genesis mark. By default only its owner sees it. The owner may activate it, once and for good, so the Explorer shows it next to the `vey1@name` handle. Forged marks must be rejected, and activating one wallet must not reveal any other.

## What the chain can and cannot know

- Creating a wallet writes nothing to the chain.
- Recipients are encrypted. A public block shows the coinbase amount, never who received it.
- So **nobody can count or list Genesis wallets**, including the owner of the project. That matches the privacy goal and limits the numbers below.
- The only usable definition is: *the wallet received at least one coin (note) in a block at height H or below*.

## Boundary proposal (owner decides once)

At height 5,775 (2026-12-14 03:28 EET) there were 5,775 notes and 0 spends, so every note was a mining reward. The number of qualifying wallets is at most the number of notes created up to H. The real number is lower and cannot be measured.

| Option | Last height H | Reached about | Upper bound of qualifying wallets |
|---|---|---|---|
| A | 10,000 | 14 December 2026 | 10,000 plus payment outputs |
| **B (recommended)** | **60,480** | **20 December 2026** | 60,480 plus payment outputs |
| C | 259,200 | mid January 2027 | 259,200 plus payment outputs |

Dates assume about 10.5 seconds per block.

B gives one week: long enough for early people to receive a coin, short enough to stay "genesis". Once chosen it never changes.

## Phase 1: private mark (no rule change)

The wallet already knows the height of every note it received. If the earliest is at or below H, it shows "Genesis" to its owner only. No data leaves the device. This can ship as soon as H is decided.

Limit: a wallet restored from the recovery phrase finds the same notes, so the mark survives. A wallet that never received a coin has no mark.

## Phase 2: public activation (blocked, needs a real zero-knowledge proof)

The owner must prove "I hold the spending keys for a note created at or below H" and bind that to the handle.

| Way | Rejects forgery | Safe for the owner | Verdict |
|---|---|---|---|
| Publish the note opening and sign with the wallet | No. The payer, or the node that built a reward block for a phone miner, also knows the opening | ✓ | Rejected |
| STARK proof with today's proof system | ✓ | — The proof is not zero-knowledge and could leak spending secrets | Rejected |
| New circuit in an audited zero-knowledge system | ✓ | ✓ | Recommended, later |

Public activation therefore waits for the zero-knowledge proof system (see `REAL-STARK-PLAN.md`), its own testnet run, miner signalling and the owner's written decision.

The activation screen must say: "This makes the mark public for good. It cannot be undone."

## Tests required before testnet acceptance

1. A Genesis wallet sees the mark; a later wallet does not.
2. Activation shows the mark in the Explorer next to the handle.
3. A wallet without a qualifying note cannot activate; a payer cannot activate with the recipient's note.
4. Activation reveals nothing about any other wallet.

## Owner decision needed

The height H (A, B or C).
