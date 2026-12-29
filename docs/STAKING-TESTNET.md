# Staking ("Resonance Vault"): test chains only

Status: **built and tested on a local test chain. Not on testnet v3, not on mainnet.**
Mainnet is refused in code (`vault_active`). Every number here is a lab parameter. A mainnet
start needs the owner's written decision.

## What a user does

1. Opens the wallet, tab **Stake**.
2. Types an amount, picks Flexible, 30, 90 or 180 days, presses **Stake**.
3. Takes the reward whenever they like, or stops. The VEY comes back 7 days after stopping.

## Rules

| Lock | Weight | Fee for leaving early |
|---|---|---|
| Flexible | 1.00x | none |
| 30 days | 1.25x | 2 % |
| 90 days | 1.75x | 4 % |
| 180 days | 2.50x | 6 % |

- Smallest lock 1 VEY, at most 32 open locks per account.
- A new lock starts to earn after 1 day, so coins cannot jump in just before a large trade.
- Reward: 0.05 % of the VEY side of every pool swap, split by weight.
- The 0.05 % is the protocol share that otherwise becomes Genesis Treasury pool shares. A trader
  pays the same 0.30 % and a liquidity provider earns the same as without staking.
- While somebody is earning, the Treasury collects no new pool shares from swaps. This is the
  price of the reward.
- Early-exit fees go to the Genesis Treasury. Nothing is burned, nothing is printed.
- No rate is promised. No trading means no reward.

The lab chain counts one day as 10 blocks, so a whole lock can be tried in minutes.

## Examples (illustration, not a forecast)

Assume 10,000,000 VEY of total weight staked. A year of the same daily pool volume would give:

| Daily pool volume | Rewards per day (all stakers) | Per year, per 1,000 VEY flexible |
|---|---|---|
| 10,000 VEY | 5 VEY | 0.18 VEY |
| 1,000,000 VEY | 500 VEY | 18.25 VEY |
| 50,000,000 VEY | 25,000 VEY | 912.5 VEY |

Mainnet pool volume today is zero, so a mainnet reward today would be zero.

## Tests

`cargo test -p veylon-chain vault`: whole life on a mined chain, refused requests (no state
change), wash trading by the only staker who is also the only liquidity provider (loses the
network fees), liquidity providers not worse off, snapshot round trip. Supply invariant is
checked after every block.

## Live run on the local test chain (2026-12-29)

Done through the web wallet by two wallets, one in a phone-sized window.

| Step | Result |
|---|---|
| Stake 100 VEY flexible and 200 VEY for 180 days | confirmed in 4.3 s and 2.8 s |
| Another wallet buys for 2.5 VEY | stakers got 0.00125 VEY, 0.05 % as written |
| Take the 180-day reward | 0.001042 VEY, its 5/6 share by weight |
| Stop both (180 days left early) | 12 VEY fee to the Genesis Treasury |
| Payout after the 7-day delay (70 blocks here) | 288.000208 VEY, exact |
| Stake 2 VEY with too little public VEY | the wallet asked before moving private VEY, then staked |

Also checked: the app page shows the same tab. Screenshots: `stake-phone.png`,
`stake-desktop.png`, `stake-app.png` in the evidence folder.

## Not built

Node bond, slashing and delegation. A per-account cap is not offered: accounts are free, so it
would not stop a large holder. The 2.5x weight cap limits what a long lock adds, not what a
large amount earns.

## API

- `GET /api/vault`: rules and totals.
- `GET /api/vault/<account id>`: the same plus that account's locks.
- Transactions: `vault_lock`, `vault_claim`, `vault_exit`.
