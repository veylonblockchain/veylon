# Veylon economics with a long horizon

> **Correction, 2026-12-22.** The "burned" columns and sentences below describe the first design (2026-12-14) and are no longer true.
> Since block 29,900 on mainnet **nothing from domain or token payments is burned**: a domain payment goes 100 % to the Genesis Treasury
> (QIP-0034 option A), and of the 0.1 VEY token creation fee 0.05 VEY goes to the Genesis Treasury and 0.05 VEY to the miner.
> Burning exists only for VRC-1 tokens where the creator chose it. L1 VEY is never burned (owner decision 2026-12-18).
> Domain prices and terms: 1 to 100 characters, 1 day to forever (QIP-0023). New-coin schedule and supply cap are unchanged.

Dated 2026-12-14. Mainnet is live and has **not** been externally audited. Nothing here is a promise
about price, income or the future of the network.

Labels used: **LIVE** (mainnet does this today), **DESIGN** (written, not built), **PROPOSAL**
(a suggestion that would need a QIP and the owner's written decision).

## The short version

- **LIVE** Supply is capped at 1,000,000,000 VEY. There is no premine and no developer fee. New coins
  go to miners, and the flow shrinks smoothly: the part not yet mined halves about every 4 years.
- **LIVE** The cap is approached but never reached. After 20 years about 96.7 % has been mined.
- Fees are far too small to replace new coins for decades unless use grows by orders of magnitude.
- **LIVE** Nothing pays anyone for storing files today. There is no vault, no storage proof and no
  way to buy storage. The vault below is **DESIGN** ([QIP-0022](QIP-0022-STORAGE-VAULT.md)).

## 1. New coins (LIVE)

Rule in the code: `reward = not-yet-mined reserve / 18,211,197`, with a straight ramp from zero over
the first 1,577,880 blocks (about 6 months). One block every 10 seconds is the target.

| Year | Reward per block at year end (VEY) | Mined in that year | Mined in total | Share of cap |
|---:|---:|---:|---:|---:|
| 1 | 48.22 | 121,873,996 | 121,873,996 | 12.19 % |
| 2 | 40.55 | 139,713,000 | 261,586,996 | 26.16 % |
| 3 | 34.10 | 117,484,160 | 379,071,156 | 37.91 % |
| 4 | 28.67 | 98,792,008 | 477,863,165 | 47.79 % |
| 5 | 24.11 | 83,073,845 | 560,937,010 | 56.09 % |
| 6 | 20.27 | 69,856,498 | 630,793,508 | 63.08 % |
| 8 | 14.34 | 49,396,003 | 738,931,589 | 73.89 % |
| 10 | 10.14 | 34,928,248 | 815,396,759 | 81.54 % |
| 15 | 4.26 | 14,685,519 | 922,383,901 | 92.24 % |
| 20 | 1.79 | 6,174,500 | 967,366,451 | 96.74 % |

```mermaid
xychart-beta
    title "New coins per year, million VEY"
    x-axis [1, 2, 3, 4, 5, 6, 8, 10, 15, 20]
    y-axis "million VEY" 0 --> 150
    bar [121.9, 139.7, 117.5, 98.8, 83.1, 69.9, 49.4, 34.9, 14.7, 6.2]
```

- Highest reward: **52.58 VEY per block** at the end of the ramp (about month 6).
- The reward drops below 10 VEY around year 10, below 1 VEY around year 23, below 0.1 VEY around
  year 37 and below 0.01 VEY around year 50. Whole-number rounding stops it only after about 140 years.
- "Year" means 3,155,760 blocks. If blocks are slower than 10 seconds, calendar time stretches.
- **Checked against the live chain** on 2026-12-14 at height 4,794: total mined 400.152191035 VEY and
  next reward 0.166903919 VEY, exactly what the test computes from the same code.

## 2. Corrections to the earlier estimate

| Earlier estimate | What the code does |
|---|---|
| About 54.9 VEY per block | Peak is 52.58, only at the end of the 6-month ramp |
| About 173.1 million VEY a year | Year 1: 121.9 million. Highest year (2): 139.7 million |
| Cap reached in under 6 years without a lower reward | The reward already falls every block; 63 % is mined after 6 years |
| Halving every 2 years (illustration) | Smooth curve, half-life about 4 years, no steps |
| Name payments: 50 % burned, 50 % to the miner | Old design: 50 % burned, 50 % to the reward reserve. **Since block 29,900 on mainnet: 100 % to the Genesis Treasury, nothing burned** |
| Transfer fee about 0.001 VEY | Minimum and wallet default is 0.00001 VEY |
| Domain about 5 VEY a year | 1 VEY per term for 5+ characters, but a term is about **61 days**, so about 6 VEY a year |
| Storage fees 90 % to storage nodes | No storage payments exist; this is a proposal |

## 3. Where fees go today (LIVE)

Rules in force on mainnet since block 29,900 (corrected 2026-12-27; the older split of 50 % burned is not applied):

| What you pay for | Price | Burned | Genesis Treasury | Miner of the block |
|---|---:|---:|---:|---:|
| Transfer | 0.00001 VEY or more | 0 | 0 | 100 % |
| Token creation | 0.1 VEY + transfer fee | 0 | 0.05 | 0.05 + transfer fee |
| `.vey` name, 5+ characters, per term | 1 VEY + transfer fee | 0 | 1 (100 % of the price) | transfer fee |
| `.vey` name, 4 characters | 5 VEY + transfer fee | 0 | 5 | transfer fee |
| `.vey` name, 3 characters or fewer | 20 VEY + transfer fee | 0 | 20 | transfer fee |

Coins are not used up by paying fees. They go to the miner, or to the Genesis Treasury. No L1 VEY is burned
(measured on mainnet: total burned 0).

**Name terms are shorter than they look.** A term is 525,600 blocks. That is a year at 60-second
blocks, but mainnet uses 10-second blocks, so it lasts about 61 days. The wallet and Explorer already
say this. These term rules apply until mainnet block 29,500.

**From mainnet block 29,500 (QIP-0023, approved by the owner 2026-12-17):** flex names: 1 to 100 characters,
any period from 1 day to forever, with 1 and 2 characters as premium (entry 500 and 100 VEY) instead of
forbidden. Price = entry by length + rent per day (entry / 60); forever = entry + 20 years of rent, and no
period costs more than that. 30-day grace period for the owner. See `docs/QIP-0023-DOMAIN-TERMS.md`.

## 4. Fee scenarios

> **Superseded (2026-12-27).** The scenario tables in this section and the next two use the first design (name money split 50 % burned and 50 % reward reserve). Mainnet no longer does that: all name money goes to the Genesis Treasury and nothing is burned. Read the "Burned" and "Reward reserve" rows as "Genesis Treasury" (their sum); the miner-income tables are not recomputed and should not be quoted.

These usage levels are **assumptions**, the same every year. They are not forecasts.

| Per year | Small | Medium | Large |
|---|---:|---:|---:|
| Active names (5+ characters) | 1,000 | 50,000 | 500,000 |
| Stored data, GiB (**PROPOSAL** price 10 VEY per GiB-year) | 100 | 10,000 | 200,000 |
| Transfers (at 0.00001 VEY) | 100,000 | 10,000,000 | 100,000,000 |
| New tokens | 100 | 1,000 | 10,000 |
| **Paid by users, VEY** | **7,015** | **400,405** | **5,004,055** |
| Burned | 3,007 | 150,153 | 1,501,527 |
| Into the reward reserve | 3,002 | 150,103 | 1,501,027 |
| Straight to miners | 106 | 10,150 | 201,500 |
| To storage nodes (DESIGN) | 900 | 90,000 | 1,800,000 |

### What miners get in years 1, 5, 10 and 20 (VEY)

"From fees" counts the direct part plus the name money that returns through the reward reserve.

| Year | New coins | Small: from fees | Medium: from fees | Large: from fees |
|---:|---:|---:|---:|---:|
| 1 | 121,873,996 | 332 | 21,467 | 314,670 |
| 5 | 83,073,845 | 1,731 | 91,416 | 1,014,164 |
| 10 | 34,928,248 | 2,529 | 131,311 | 1,413,106 |
| 20 | 6,174,500 | 3,006 | 155,136 | 1,651,364 |
| **Share of miner income in year 20** | | 0.05 % | 2.5 % | 21 % |

### Burned so far, and storage nodes' yearly income (VEY)

| Year | Small: burned / to nodes | Medium: burned / to nodes | Large: burned / to nodes |
|---:|---:|---:|---:|
| 1 | 3,007 / 900 | 150,153 / 90,000 | 1,501,527 / 1,800,000 |
| 5 | 15,035 / 900 | 750,764 / 90,000 | 7,507,637 / 1,800,000 |
| 10 | 30,071 / 900 | 1,501,527 / 90,000 | 15,015,274 / 1,800,000 |
| 20 | 60,141 / 900 | 3,003,055 / 90,000 | 30,030,548 / 1,800,000 |

Burning is small next to new coins: even the large case burns about 1.5 million a year, against
83 million new coins in year 5.

### When do fees overtake new coins?

| Scenario | As the chain works today | With a transfer fee of 0.001 | If a name term lasted a year |
|---|---:|---:|---:|
| Small | year 64 | year 64 | year 74 |
| Medium | year 42 | year 41 | year 50 |
| Large | year 28 | year 28 | year 36 |

These years come late mainly because new coins shrink, not because fee income grows. In year 64 new
coins are only a few thousand VEY.

### The transfer fee that would be needed to match new coins

| Transfers a year | Year 5 | Year 10 | Year 20 |
|---|---:|---:|---:|
| 100,000 | 831 VEY | 349 VEY | 62 VEY |
| 10 million | 8.3 VEY | 3.5 VEY | 0.62 VEY |
| 100 million | 0.83 VEY | 0.35 VEY | 0.062 VEY |
| Chain completely full (1.58 billion) | 0.053 VEY | 0.022 VEY | 0.0039 VEY |

## 5. Who can rely on what

- **Miners** live on new coins for many years. Their income per machine depends on how many others mine.
- **Storage nodes** would be paid only from what users pay for storage (DESIGN). New coins never pay
  for storage, so storing files cannot make the supply run out.
- **Nodes that only serve the chain** get nothing from the protocol, today or in this design.

**Security today is weak.** The whole network was about 130 hashes a second on 2026-12-14, while one
4-core server does about 10,000. Somebody with one good server could outpace everyone else and
rewrite recent blocks. More independent miners matter far more right now than fee settings.

## 6. Storage payments (DESIGN)

fee → protocol vault (no person holds it) → proof that pieces are still stored → gradual payment to
the node's payout address. Full rules in [QIP-0022](QIP-0022-STORAGE-VAULT.md); the accounting is
modelled and tested in `tools/econ/storage_vault_model.py`.

## 7. Proposals

Each one changes mainnet rules, so each needs its own QIP and the owner's written decision. None is
active.

1. **Make a name term last a year** (3,155,760 blocks), keeping the price per term. Names become
   6 times cheaper per year, so this also lowers fee income (table above).
2. **Add a grace period for names** (for example 30 days) in which only the owner can renew.
3. **Keep the current fee split.** Name and token money goes to the Genesis Treasury; nothing is burned.
4. **Review prices once a year** with real use numbers instead of guessing now.
5. **No endless emission.** The 1 billion cap is fixed. If fees stay too small, the options are a
   demand-based transfer fee or merged incentives, discussed openly before any change.
6. **Storage price** starts at 10 VEY per GiB-year in the design and must be adjustable.

## 8. Reproduce these numbers

```
cargo test --release -p veylon-pow --test emission_table -- --nocapture
python tools/econ/fee_scenarios.py
python tools/econ/test_storage_vault.py
```
