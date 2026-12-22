# QIP-0028: Genesis Treasury, 100% domain payments, card purchases

Status: live on testnet. Owner decision 2026-12-18: NO L1 VEY is burned for `.vey` domains.
Every `.vey` domain payment goes 100% (whole) to the Genesis Treasury; the earlier 90/10 split is
replaced. Burning stays only for VRC-1 tokens where the creator chose it.
**Mainnet:** from block 29,900 (release 2.8.6) the vault receives 100% of every `.vey` payment.
Mainnet has NO spending yet (`hrt_rules` is None there): money can enter and cannot leave until a
later QIP and the owner's written decision. Spending by the three circles and the card lane are
testnet only.

## 1. Split

From the activation height, for every `DomainRegister` (new or renewal):
`burn = 0`, `treasury = price`. So `treasury == price`, exactly, and nothing is burned.
Before activation the old rules still apply (half burned, half to the reward reserve); the miners'
reward reserve receives no domain money from the activation height.
The network fee is separate, paid on top of the price, and goes to the miner of the block.

## 2. The vault has no key

The treasury is the balance of account `H("veylon.treasury.v1", chain_id)`. Wallet accounts are
`H("veylon.account.v0", public key)`, so no public key maps to the vault: nobody, the owner and
developers included, can sign for it. It can receive from anyone. VEY leaves it only by the rules
below, which every node checks. Changing them needs a new QIP and a new release.

## 3. Card, Revolut Pay and other purchases (release rules)

`TreasuryRelease { buyer, currency, paid_cents, receipt, min_vey, fee, attest }`

1. **Quorum.** M of N independent attestors sign (ML-DSA-65). Each asks the licensed provider
   itself whether the payment is paid; none trusts the others' word.
2. **The chain sets the price.** Attestors report money paid; VEY is computed from the on-chain
   step curve. They cannot choose the amount. `min_vey` protects the buyer.
3. **One receipt, one release.** `receipt = SHA-256("<provider>:<payment id>")`.
4. **Always backed.** Accepted only if the vault already holds all VEY owed. Nothing is minted.
5. **Breathing limit.** At most 10% of the vault per day, refilling block by block. What fits is
   delivered at once; the rest waits in an on-chain queue that blocks fill automatically.
6. **Red button.** Any one attestor can freeze releases; unfreezing needs the quorum.
7. The fee comes out of the released VEY, so a new buyer needs no VEY.

Mainnet has no attestors and no curve: releases are impossible there until a later QIP.

### Curve (TEST VALUES, not a mainnet price)

0.10 EUR for the first 1,000 VEY sold, plus 0.001 EUR per further 1,000 VEY. 1 to 10,000 EUR
per purchase. Mainnet values need the owner's written decision. The curve sets what this vault
asks for VEY. It is not a market price and promises nothing about value.

## 4. What was studied, and what was taken

| Source | Idea | Taken |
|---|---|---|
| Solana program derived addresses | an address with no private key | yes, as a domain-separated account id |
| Cosmos community pool | module account spent only by protocol rules | yes |
| Polkadot treasury | periodic burn of unspent funds | no, the owner forbade burning L1 VEY: 100% goes to the vault |
| Chainlink CCIP rate limiter | token bucket on outflows | yes, sized as a share of the vault |
| ERC-7265 circuit breaker | halt or delay outflows | delay by queue, not revert; freeze needs one, unfreeze needs quorum |
| Ethereum EIP-1559 | protocol burn | already present (`total_burned`) |

No outside code was copied: these are patterns, written for Veylon's own state machine.

## 5. Limits and risks

- Mainnet has no premine, so the vault holds only what domain payments bring. It can sell no more.
- If M attestor keys are stolen, false releases are limited to 10% of the vault per day until one
  honest attestor freezes. Keys must live on separate machines.
- A card chargeback after delivery is a loss for the seller: VEY cannot be taken back.
- Selling VEY for money to the public is regulated (EU MiCA). Legal advice before mainnet sales.
