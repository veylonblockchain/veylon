# QIP-0027: names under `.vey` names, a grace period, and a cap

- **Status:** APPROVED FOR MAINNET by the owner's written order on 2026-12-17: active on `veylon-mainnet` from block 29,500 (release 2.8.5). Live on `veylon-testnet-v3` from block 240.
- **Date:** 2026-12-17
- **Builds on:** QIP-0023 (1 to 100 characters, 1 day to forever).
- **Activation:** a fixed height (`DOMAIN_V2_CHAINS`), not a miner vote. Every node must run 2.8.5 before it.

## 1. Names under a name

`label.parent.vey`, at most 4 labels before `.vey` (for example `a.pay.shop.vey`).

| Topic | Rule |
| --- | --- |
| Who opens or changes it | only the owner of the direct parent, while the parent is active |
| What it points to | any account (the "target"), which then owns that name |
| Who removes it | the parent owner or the account it points to; everything under it goes too |
| Price | the network fee only; no name price, nothing burned beyond the fee |
| Lifetime | as long as every name above it is active; it never has its own end date |
| New owner of a parent | a fresh registration of a name removes everything under the old one |
| Cap | at most 1,000 names under one registered name, all levels together |
| Transaction | `DomainSubdomain` (new kind), signed with ML-DSA-65, message `veylon.domain.sub.v1` |

## 2. Grace period

After a name expires it stops resolving at once, but for 30 days only its previous owner can renew it.
A late renewal is paid from the moment of renewal. After 30 days anyone can register it, and it arrives
empty.

## 3. Websites

A `.vey` website can be published under a name or a name under a name. The gateway serves it at
`/g/<name>.vey/` (on the test chain `/testnet/g/<name>.vey/`). The ownership proof for a name under a
name is the parent owner's signed `DomainSubdomain` transaction in its block.

## 4. Risks

- The parent owner can change or remove a name under their name at any time. Wallets say so.
- The record stays in state while the parent lives; the cap and the fee bound the growth.
- Look-alike names under a name: the phishing warning checks every label.
- A name can be taken by someone who sees the registration before it is in a block (front-running).
  Two-step registration (commit, then reveal) is a separate later proposal.

## 5. Activation

Per chain and height (`DOMAIN_V2_CHAINS`). Older nodes reject a block that carries the new transaction,
so every node of the chain has to run the new release before the first such transaction is sent.

## 6. Tests

- Unit and chain tests (`veylon-chain`): rights, depth, cap, removal with everything under it, expiry of a
  parent, grace period, renewal, a fresh owner gets an empty name, mainnet rules unchanged.
- Live testnet: recorded in the Drive report.
