# QIP-0023: `.vey` domains from 1 day to forever, 1 to 100 characters

- **Status:** APPROVED FOR MAINNET by the owner's written order on 2026-12-17: active on `veylon-mainnet` from block 29,500 (release 2.8.5). Live on `veylon-testnet-v3` from block 139.
- **Date:** 2026-12-15 (replaces the 2026-12-14 design draft)
- **Owner direction (2026-12-14 and 2026-12-15, translated from Bulgarian):** "Any period from 1 day to
  forever, with a live dynamic price. Length from 1 to 100 characters. Short names are premium with a
  price, never forbidden. Rule changes only through a QIP, testnet proof and my written decision."
- **Needs before mainnet:** the owner's written approval of the prices in section 3, the testnet proof
  report, an activation height or deployment vote, then the owner's written "yes".
- **Not covered:** `vey1@name` short names (QIP-0021). They are a different thing.

## 1. Mainnet before block 29,500

A term is 525,600 blocks (about 61 days at 10 s). A user buys 1 to 10 whole terms. Names are 3 to 32
characters. Price per term: 20 / 5 / 1 VEY for 3 / 4 / 5+ characters. At that time half was burned and half went to the
reward reserve (no name was ever registered under that rule on mainnet; the money rule changed at block 29,900, see QIP-0034). No grace period. No permanent option.

## 2. Flex rules (testnet from 139, mainnet from 29,500)

| Topic | Rule |
| --- | --- |
| Length | 1 to 100 characters of `a-z 0-9 -`; no leading or trailing `-`; no `xx--` (punycode look-alikes) |
| Period | any whole number of days from 1 to 36,500 (100 years), or **forever** |
| Price | `entry(length) + entry(length) * min(days, 7,300) / 60`, rounded **up** to the base unit, so no period costs more than forever |
| Forever | `entry + 20 years of rent` = `entry * (60 + 7,300) / 60`; the record never expires |
| Renewal | owner only, while active; pays the same formula; the remaining lifetime may not pass 36,500 days; a name can be upgraded to forever; a forever name cannot be renewed again |
| Split | as written 2026-12: half burned, half to the reward reserve. **Superseded:** from block 29,900 on mainnet 100 % goes to the Genesis Treasury and nothing is burned (QIP-0028, QIP-0034) |
| Day length | `86,400,000 / block_time_ms` blocks (testnet-v3: 17,280 blocks of 5 s) |
| Transaction | the existing `DomainRegister`; on a flex chain its `terms` field counts days, and `u32::MAX` means forever |
| Switch | per chain and height (`DOMAIN_FLEX_CHAINS`): `veylon-mainnet` from block 29,500; `veylon-testnet-v3` from block 139 (its two older registrations at blocks 80 and 89 keep the term rules, so history still validates). |

The node, the command-line wallet and the web wallet (WASM) compute the price with the same Rust code
(`veylon_types::domain_flex_price`). A transaction with any other price is rejected.

## 3. Prices (VEY, proposal for the owner's written approval)

The entry fee equals the current price of one mainnet term, so the price of 60 days is close to today's.

| Name length | Entry | 1 day | 30 days | 1 year | 10 years | Forever |
| --- | --- | --- | --- | --- | --- | --- |
| 1 character (premium) | 500 | 508.33 | 750 | 3,541.67 | 30,916.67 | 61,333.33 |
| 2 characters (premium) | 100 | 101.67 | 150 | 708.33 | 6,183.33 | 12,266.67 |
| 3 characters | 20 | 20.33 | 30 | 141.67 | 1,236.67 | 2,453.33 |
| 4 characters | 5 | 5.08 | 7.50 | 35.42 | 309.17 | 613.33 |
| 5 to 100 characters | 1 | 1.02 | 1.50 | 7.08 | 61.83 | 122.67 |

Figures are rounded for this table; the wallet shows the exact amount before payment. These are fee
levels, not a statement about the value or future price of VEY. No USD amounts are shown anywhere.

## 4. Open points for the owner

- The entry fee is paid again on each renewal (the price formula has no state, so the quote shown is
  always exactly what the chain charges). Alternative: renewals pay rent only; needs one more rule.
- Names of 64 to 100 characters cannot be a DNS label, so a `.vey` gateway can serve them by path
  (`/name`), not as a subdomain.
- Grace period: added by QIP-0027 (30 days, only the previous owner can renew), from the same heights.

## 5. Risks

- Forever names never return. A lost key means lost control; the wallet says so before payment.
- Squatting short and well-known names: premium prices, phishing warnings.
- Each forever record stays in state for good, and every full node keeps it.
- Every mainnet node must run 2.8.5 before block 29,500. An older node stops at the first block that uses the new rules and continues after it is updated.

## 6. Tests (TESTNET)

- Unit (`veylon-types`): normalisation 1 to 100 characters, flex prices, range, mainnet unchanged.
- Chain (`veylon-chain`): 1 char, 2 chars, 100 chars, 1 day, forever, renewal by days, upgrade to forever,
  forever cannot be renewed or taken, wrong price rejected; term chains keep 3 to 32 characters and 1 to 10 terms.
- Live testnet: registrations from the web wallet with screenshots, and the node price API compared with
  the wallet and the on-chain record.
