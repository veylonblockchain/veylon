# QIP-0026: Offline payment purses

Status: TESTNET module (`PURSE` v1, deployment `vey-purse-v1`, bit 7). Test chains only: the code has no
path that switches it on for mainnet. The phone-to-phone part is DESIGN. Mainnet needs a new decision of
the owner, in writing, after outside review.

## 1. Goal and the limit

Pay between two phones with no internet, and settle on L1 later.

Two devices with no connection cannot know what the other one has already accepted, so offline double
spending cannot be **prevented** by signatures or hashes. A payer can show the same history to two
disconnected recipients, and each sees exactly what an honest recipient would see. It can only be **paid
for**: this module makes the payer lock enough in advance that honest recipients are still repaid.

## 2. How it works

1. **Online:** the payer locks a value V and a bond B and names the M accounts that may draw from them
   (1 to 64). Every member's device syncs the public purse record.
2. **Offline:** the payer signs a cheque: "member m has received `total` from purse p so far". The total
   only grows. Any amount can be paid; many payments to one member need one redemption.
3. **Online again:** each member signs and submits its latest cheque. L1 pays the difference to what that
   member drew before.
4. **After the deadline:** anybody closes the purse. The rest goes back to the payer, or is destroyed if
   the payer overspent.

## 3. Rules on L1

| Transaction | Signed by | Accepted when |
| --- | --- | --- |
| `PurseOpen {owner_pk, value, bond, members, expiry, redeem_until, fee, nonce}` | payer | value >= 0.01 VEY; 1 to 64 members, sorted, no repeats; expiry in the future, at most 1,000,000 blocks ahead; redeem_until 30 to 1,000,000 blocks after expiry; balance >= value + bond + fee |
| `PurseRedeem {purse, payee, total, fee, cheque, payee_pk}` | **payee** (the cheque is signed by the payer) | payee is a member; height <= redeem_until; fee is exactly the minimum fee; total <= value; total above what the payee drew before; both signatures valid; something is left after the fee |
| `PurseClose {purse}` | nobody | height > redeem_until |

A redemption pays `min(total - drawn, what is still locked)` and takes the fee out of it, so a payee needs
no balance. The first redemption that makes all draws larger than V marks the purse as overspent and adds
one to the payer's public fault counter. No report, judge or vote is needed: the redemption is the proof.

**Why the payee must sign the redemption.** Without it the payer could sign many small cheques for money
already paid and submit them one by one, so that each takes a fee from the payee and almost nothing
arrives. The payer gains nothing, but the guarantee would be false. Test:
`the_payer_cannot_redeem_for_the_payee`.

## 4. The guarantee

**Claim.** If B >= (M - 1) V, every honest member that accepted a total T receives T minus one fee, and
the payer cannot get more out of members than it gives up.

**Assumptions.** (a) ML-DSA-65 signatures cannot be forged. (b) L1 does not revert and includes a valid
redemption sent before `redeem_until`. (c) The member synced the purse record from an honest node,
accepts a cheque only if the offline check passes, remembers the highest total it accepted, and redeems
in time.

**Proof.** Locked: V + B >= M V. A member can never draw more than V, because totals are capped at V and
only the difference to the earlier draw is paid. So the other M - 1 members together draw at most
(M - 1) V, and at least V stays for this member, which covers T. The fee is exactly one minimum fee per
redemption and only the member can cause a redemption.

For the payer: let k honest members hold cheques and the other M - k be the payer's own accounts. The
payer locks V + B >= M V and can get back at most (M - k) V, so it gives up at least k V, while the k
honest members gave goods worth at most k V. With B = (M - 1) V a cheater can at best break even
(minus fees); with a larger bond the rest is destroyed.

**Price of the guarantee:** (M - 1) V in collateral.

| Members | Bond for a 10 VEY purse | What the recipient is told |
| --- | --- | --- |
| 1 (one named shop) | 0 | Guaranteed |
| 3 | 20 VEY | Guaranteed |
| 20 (a small market) | 190 VEY | Guaranteed |
| any, smaller bond | less | Not guaranteed: first come, first served |

## 5. The offline check

The recipient needs the cached purse record and the cheque (`"VC1" | purse | payee | total | signature`).
It refuses when: not a test chain; other purse; made out to somebody else; not a named member; its
height estimate is at or past `expiry`; total above V; total not above what it already has; bad
signature. It reports the new amount and whether the payment is guaranteed.

## 6. Measured

Measured on 2026-12-15 by the chain tests (`veylon-chain/src/purse_tests.rs`, release build, one
desktop PC). These are not phone numbers.

| What | Measured |
| --- | --- |
| Packed cheque (what the recipient receives) | 3,384 bytes |
| Offline check of one cheque | 254 microseconds |
| Redemption transaction | 17,378 bytes of JSON |
| Purse open transaction, 2 members | 10,724 bytes of JSON |
| Purse record kept in state, 2 members | 4,255 bytes of JSON |

Double spend run: value 5 VEY, 3 members, bond 10 VEY. Each recipient was promised 5 VEY by the same
purse and each received 5 VEY minus one fee. The payer lost 15 VEY for 5 VEY of spending power.

The full core suite with this module passed: 127 tests, 0 failed, 1 ignored.

## 7. Limits, stated plainly

- A purse the recipient has never synced cannot be checked offline. The app must refuse it.
- v1 trusts the node the record came from. An inclusion proof against a block header is the next step.
- A recipient that does not redeem before `redeem_until` loses the payment. The app must show that date
  and refuse a purse whose window is too short (the chain minimum of 30 blocks only serves tests).
- A recipient that wipes its device can be shown an old cheque again.
- A payer using the same recovery phrase on two devices could overspend by mistake and lose the bond.
- A received payment cannot be passed on offline: every extra holder could double spend and would need a
  bond of its own.
- Payments are public on L1. No privacy is claimed (there is no standard post-quantum blind signature).
- One ML-DSA-65 signature is 3,309 bytes, more than one QR code holds (2,953 bytes), so a payment takes
  two QR frames, or NFC or Bluetooth.

## 8. Prior work, and why not fixed "cells"

Cumulative cheques are a known technique (payment channels; the Swarm chequebook). Offline e-cash, secure
element payments and bonded tokens exist. No novelty is claimed for them. What is tested here is the
combination: post-quantum signatures, a recipient group fixed on L1, a bond rule with a proof, and a
redemption that is itself the proof of overspending.

The first design used fixed-value cells that move one by one. Cumulative cheques replace them: any
amount without change or splitting, one redemption for many payments, less state and a shorter proof.

## 9. Wallet screen (2026-12-21, testnet, release 3.0.13)

Wallet tab **Offline** (`wallet/purse.js`): open a purse, sign cheques with the network cut, check a cheque offline against the cached purse, keep it, redeem it online. Measured on the live testnet: purse of 2 VEY, two cumulative cheques (0.5 then 0.3), cheque 3,384 bytes, offline check accepted, a replay of the same cheque refused, redemption paid 0.8 VEY minus one fee to a receiver that held 0 coins. The cheque travels by copy and paste (no QR: it does not fit). Not tested: a real double spend through the screen (covered by the chain tests), two phones on a real offline link.
