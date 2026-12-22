# QIP-0034: when and from where VEY reaches the Genesis Treasury (explanation and options)

Status: explanation of the live code plus options. Nothing in the options is implemented. No rule changes on mainnet
without a QIP, testnet proof and the owner's written decision. The miner's block reward is not touched by anything here.

## 1. What is live today (code in `veylon-state`, mainnet treasury active from height 29,900)

| Money | When it moves | From where | To the Treasury | To the miner |
|---|---|---|---|---|
| `.vey` domain price | in the block that includes the register tx, same tx | the buyer's public balance | 100 % | 0 (the network fee still goes to the miner) |
| Token creation (0.1 VEY) | in the block that includes the `TokenCreate` tx | the creator, through the reward reserve | 0.05 VEY (the half that used to burn) | 0.05 VEY |
| Offline-payment (Purse) bond of a cheater | when the purse is closed after the payer overspent | the rest of the payer's bond | 100 % of the rest (an honest purse returns its rest to the owner) | 0 |
| Donation | at once | any transfer to the Treasury address | 100 % | 0 |
| Ordinary network fee (min 0.00001 VEY) | in the block | the sender | 0 | 100 % (through the coinbase) |
| Block subsidy | every block | the reward reserve (slow start, halving every 4 years) | 0 | 100 % |

Nothing on L1 is burned any more. Treasury spending needs a passed resonance proposal (QIP-0029); the mainnet vault has
no spending rules yet, so it only collects.

## 2. What the DEX adds (testnet only, activation height 1000, dormant on mainnet)

- Swap fee 0.30 % stays in the pool. One sixth of the fee growth (0.05 % of volume) is minted as pool shares for the
  Treasury at the swap itself. The Treasury therefore owns more and more of every pool (protocol-owned liquidity).
  The other 0.25 % belongs to the liquidity providers.

## 3. Options for "when" and "from where" (for the new payments: hosting, storage, DEX, launchpad)

| Option | How it works | For | Against |
|---|---|---|---|
| A. Instant, per event (today) | each tx moves its own share in the block that applies it | simplest, auditable, no new state, already tested | many small writes to the vault account |
| B. Percentage of every network fee | X % of each tx fee goes to the Treasury, the rest to the miner (changes the coinbase rule) | steady income that grows with use | touches miner income and consensus; needs a QIP and a mainnet decision |
| C. Epoch sweep | protocol payments collect in a fee pool and move to the Treasury once per epoch (about one day) | fewer writes, easy to publish one number a day | the money waits; one more account to protect |
| D. Treasury as liquidity maker | part of the Treasury's VEY is placed into DEX pools by a resonance vote | deeper pools, better price for buyers who do not mine | spending needs a vote and spending rules on mainnet, which do not exist yet |

Recommendation (not a decision): keep A for everything already live; use A for hosting, storage and launchpad fees too;
leave the ordinary network fee and the block subsidy with the miners; consider B only after the miner income is
measured; D only after the mainnet spending rules and a vote exist.

## 4. The owner's idea "everything goes to the Treasury, for liquidity and for availability"

- Liquidity: the DEX already gives the Treasury 1/6 of every pool's fee growth as pool shares.
- Availability for buyers who do not mine: the card lane sells VEY from the vault. It is off on mainnet (no price, no
  lane) and has test values on testnet. Turning it on is a separate decision.
- Risk to watch: if miners receive nothing but the falling subsidy, mining pays less and security drops. Option B is the
  place where this trade-off is decided, with numbers from testnet.

## 5. Owner decisions (2026-12-21) and new design ideas

Decided:
- Node operators get no reward of their own. The whole block reward and all fees stay with the miner. Reason given by
  the owner: a server running a node would lose coins otherwise. Nothing changes.
- The token-creation fee keeps its split: 0.05 VEY to the Genesis Treasury, 0.05 VEY to the miner.
- The ordinary network fee `min_fee` stays 0.00001 VEY.

Ideas, design only. Each needs a QIP, testnet proof and the owner's written decision before mainnet:
1. Dynamic payments. A domain, hosting or upload payment is calculated from the chosen time, and the VEY goes to the
   Treasury (option A, already how domains work). Idea: the Treasury then places part of it into DEX pools so that a
   buyer who does not mine can buy VEY. This is option D. It needs mainnet spending rules and a resonance vote first.
2. Vchain mechanism. Not a separate coin. Idea: a holder's VEY earns an uncapped second balance kept on L2 in the
   wallet. It must be designed as an accounting rule of the chain (who earns, how fast, what stops inflation) before any
   code. No token is created now.
3. Fee line. Every purchase, file edit or transaction shows one quiet line with its fee, nothing more. The L2 tab
   already has it; the wallet and the Launchpad get the same line.
