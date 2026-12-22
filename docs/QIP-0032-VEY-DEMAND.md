# QIP-0032: Where the demand for VEY comes from (economics proposal)

Status: PROPOSAL, written 2026-12-21. Nothing here is built unless said so. No price, return or listing is promised or implied. Every number that changes a mainnet rule needs a QIP, a testnet proof and the owner's written decision.

## 1. The honest starting point

- Supply is capped at 1,000,000,000 VEY. New coins come only from mining. `mined_total` on the live node is 30,330 VEY so far (read 2026-12-21). `docs/ECONOMICS.md` models about 121.9 million VEY in year 1 if blocks come at the 10-second target; reality so far is far below that.
- Fees are near zero on purpose (0.00001 VEY now, proposed 0.000001). Near-zero fees mean that **fees alone cannot create demand**. A lasting demand has to come from things people must hold, lock or pay in VEY.
- No burn on L1 (owner rule). So we cannot create demand by shrinking supply. We create it by **uses** and **locks**.
- Honest limit: no design can promise demand. Demand follows real use by people. This document lists the levers and what each one needs.

## 2. The levers (uses and locks)

| # | Lever | How VEY is needed | Status |
|---|---|---|---|
| 1 | Network fees | every transaction pays VEY | live |
| 2 | `.vey` names | price and rent paid in VEY, 100% to the Genesis Treasury | live code (QIP-0023, QIP-0028); mainnet treasury has no spending yet |
| 3 | Every pool is VEY on one side | every token launch and every pool needs VEY as the base pair; minimum 1 VEY per pool | BUILT-LOCAL, off |
| 4 | LP shares | VEY deposited by liquidity providers sits in pools | BUILT-LOCAL, off |
| 5 | Storage and site rent | prepaid 1 to 5 years in VEY (QIP-0030 section 11) | design |
| 6 | Host bonds | a node that wants to earn site rent bonds VEY, lost if it cheats | design |
| 7 | Bridge committee bonds | each committee member bonds VEY | design; mainnet has `bridge_committees` 0 |
| 8 | Offline purses | payer locks value plus a bond | testnet module |
| 9 | Token creation fee | paid in VEY | live code; see QIP-0031 section 6 about the burn |
| 10 | Holo-App publishing stake | the publisher stakes VEY against abuse; returned when the app is withdrawn | design |
| 11 | Fuel for apps | micro-payments to executors (QIP-0030 HFM) are paid in VEY | design |
| 12 | Card purchase | buyers pay money and receive VEY from the Treasury at a chain-set curve | testnet; mainnet has no attestors and no curve |

## 3. Why locks matter more than fees
Locks take VEY out of circulation without burning it: pool deposits, bonds, prepaid rent, purse bonds. They return to the owner when the use ends, so there is no loss to users, but while they are locked they cannot be sold. A network with many locked uses has less VEY on the market for the same amount of mining.

## 4. Proposed starting parameters (for decision, not decided)

| Parameter | Proposal | Reason |
|---|---|---|
| Host bond | 100 VEY per hosting node | a node that serves paid sites has something to lose; small enough for a home node |
| Bridge committee bond | 10,000 VEY per member, committee of at least 5 | a bridge that holds other people's money needs members with a large stake; mainnet bridge deposits stay off until testnet proof and the owner's decision |
| Holo-App publishing stake | 10 VEY per app | stops free spam of apps; returned after withdrawal |
| Smallest pool | keep 1 VEY; "verified" tier in the Launchpad needs a larger pool, number to be chosen with the owner | keeps the door open and gives a quality signal |
| Domain and storage price | as in QIP-0023 and QIP-0030 section 11 | already proposed |

## 5. A quick size check (illustration, not a forecast)
Example only, to show orders of magnitude: 1,000 hosting nodes x 100 VEY = 100,000 VEY locked; 10,000 token pools x 1 VEY minimum = 10,000 VEY locked; one bridge committee of 5 x 10,000 VEY = 50,000 VEY locked. Total about 160,000 VEY locked, against 30,330 VEY mined so far. These numbers show that the locks are meaningful only if the network has real users and real value flowing through it. They are not a reason for anybody to buy VEY.

## 6. What this document does not do
- It does not set a price, a market-maker plan, a listing, a staking reward or an airdrop. Those need the owner's decision and are not proposed here.
- It does not change the treasury rules. The mainnet Genesis Treasury can receive money but cannot spend it (QIP-0028).
- It does not claim that the combination makes VEY valuable. It only lists the places where VEY is required, so each can be built, tested and measured.

## 7. Order of work
1. Pools on testnet (QIP-0031 D1 to D3): lever 3 and 4.
2. Calm fee and site rent on a test chain (QIP-0030 H3, H4): levers 1, 5.
3. Host bonds with SAE (QIP-0030 H5): lever 6.
4. Bridge bonds with the first working testnet bridge: lever 7.
5. Measure on the testnet: how much VEY is locked per use, and publish the numbers in the status report.
