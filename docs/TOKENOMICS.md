> **PROPOSAL — pending written owner approval (code runs 0-premine fair-launch PoW; do not send to exchanges as live tokenomics).**
> What the code actually runs (mainnet template, testnet-v2): no premine, no allocations, no staking rewards; the full 1,000,000,000 VEY sit in the unmined reward reserve and are released only by PoW mining (`deploy/mainnet/genesis.json`, `allocation_summary`). The table below is an older PoS-era proposal kept for reference only.

# VEY tokenomics — **PROPOSAL for owner approval**

- **Total supply: 1,000,000,000 VEY, fixed.** 1 VEY = 10⁹ base units. No mining, no inflation beyond the pre-allocated reserve.
- Tokens enter circulation only via **(1) the genesis distribution** and **(2) staking rewards paid from the Staking Rewards Reserve**.
- Enforced in code: `Genesis::verify_supply` (genesis must sum to exactly 1e9 VEY) and `State::check_supply` after every block
  (shielded pool + accounts + unvested + bonded + unbonding + reserve = 1e9). The explorer shows the live check.

## Genesis allocation (proposal)

| # | Allocation | VEY | % | Release / vesting | Form at genesis |
|---|---|---:|---:|---|---|
| 1 | Staking rewards reserve | 250,000,000 | 25.0 | emitted per block to stakers (below) | protocol reserve |
| 2 | Ecosystem & community fund | 200,000,000 | 20.0 | linear 4 years, no cliff | vesting account |
| 3 | Core contributors | 150,000,000 | 15.0 | 1-year cliff, 4-year linear | vesting account |
| 4 | Foundation treasury | 150,000,000 | 15.0 | linear 5 years | vesting account |
| 5 | Early supporters / strategic | 100,000,000 | 10.0 | 6-month cliff, 2-year linear | vesting account |
| 6 | Community airdrop & testnet incentives (incl. faucet) | 70,000,000 | 7.0 | liquid | shielded notes |
| 7 | Genesis validators (bonded self-stake) | 50,000,000 | 5.0 | bonded; unbonding applies | bonded stake |
| 8 | Liquidity & market making | 30,000,000 | 3.0 | liquid | shielded notes |
| | **Total** | **1,000,000,000** | **100** | | |

Vesting is linear from genesis over `duration_blocks`; nothing unlocks before `cliff_blocks`. Durations are in blocks
(at 2 s blocks: 1 year = 15,768,000 blocks). Unlocked vested tokens are moved into private notes with `withdraw`.
The local testnet uses exactly this table (faucet = 1M of the 70M community allocation, split into 200 notes).

## Staking rewards — model chosen: **fixed supply, decaying emission from the reserve**

Per block: `reward = reserve_remaining / reward_divisor` (default divisor 157,680,000 → ≈ 1 − e^(−0.1) ≈ **9.5 % of the remaining reserve
per year** at 2 s blocks). Year-1 emission ≈ 23.8M VEY (≈ 2.4 % of supply; APR ≈ 23.8M / bonded stake), declining geometrically, never exhausting.
Distribution each block: pro-rata to stake of active, non-jailed validators; validator takes `commission_bps` (default 10 %), the rest
goes to delegators (including the validator's self-delegation) pro-rata. Rewards accrue to the public staking account and are withdrawn into
a private note. Fees go to the block proposer. (Prototype computes rewards per block for every delegation; TODO lazy F1-style accounting.)

## Staking parameters (defaults in `Params`; testnet values in brackets)
- Unbonding period: 302,400 blocks ≈ 7 days [30 blocks].
- Epoch length: 43,200 blocks ≈ 1 day [60]; active set for epoch e+2 fixed at end of epoch e.
- Max validators 100; min validator stake 100,000 VEY [1,000,000 VEY on testnet].
- Min fee 0.0001 VEY.

## Slashing
- **Double signing** (two votes in the same view for different blocks, proven by `Evidence` tx): slash **5 %** of all stake bonded or unbonding
  to that validator (delegators included), validator jailed (removed from future active sets). Slashed tokens return to the **rewards reserve**
  (supply stays fixed). Implemented + tested.
- Downtime/liveness slashing: TODO (proposal: jail after missing 95 % of votes in an epoch, no burn).
