# QIP-0025: Private mode

Status: **DESIGN**. The switch, one-time codes and payment proofs described here are not built. 2026-12-14.

Line for users: "Your money, your business."

## What exists today

| Item | State |
|---|---|
| Shielded payments: amount, sender and receiver not shown in the Explorer (fee is shown) | LIVE, not audited |
| Proof system | LIVE, sound by design, **not zero-knowledge**, not externally audited |
| Viewing key (sees all incoming coins and which were spent, cannot spend) | LIVE in the command line wallet only |
| Private switch, one-time codes, single-payment proof | DESIGN |

Privacy is not proven and the interface must never claim it is.

## What Private mode adds

No consensus rule changes. All of it lives in the wallet.

1. **Switch**, per payment or always on, off by default. When on, the wallet shows no handle for that operation and asks the payer to use a one-time code.
2. **One-time codes.** Each code is a fresh receiving address derived from the recovery phrase and an index, so a restore finds them again. Two payers cannot link their codes to each other or to the handle. Cost: the wallet tries to decrypt every new output with every issued key, so scan work grows with the number of codes; cap at 100 and reuse the oldest unused.
3. **Single-payment proof.** A small file with: transaction hash, output number, amount, recipient tag and the two random values of the note. Anyone recomputes the commitment and compares it with the chain.
4. **Full viewing key** export stays separate and carries a stronger warning.

## Who learns what

| Shared by the owner | Reveals | Does not reveal |
|---|---|---|
| Single-payment proof | That this transaction created an output of this amount for this recipient tag | Who sent it, other payments, balance |
| Full viewing key | Every incoming coin, amounts, memos, which were spent, so the balance | Nothing can be spent with it |

A recipient can always make a proof. A sender can only if the wallet saved the random values when sending, which it does not do today.

Nothing is ever sent automatically. The owner saves a file and hands it over.

## Transport and ledger are different things

The connection between nodes and wallets is encrypted so outsiders cannot read it on the way. What the ledger shows is a separate question: the rules are public for everyone, the parties of a shielded payment are not.

## Tests required before testnet acceptance

1. A private payment shows no handle, amount or parties in the Explorer.
2. The single-payment proof verifies; a changed amount or recipient fails.
3. Two one-time codes of one wallet cannot be linked from public data.
4. A restored wallet finds coins sent to old codes.
5. Payments with the switch off behave exactly as before.
