# QIP-0031: Launchpad v2, token layer choice (L1 or L2), direct DEX listing, liquidity pools, offline payments

Status: DESIGN, written 2026-12-21. The pool module (`Veylon Pools`) exists as consensus code with local tests and is switched off everywhere (activation height `u64::MAX`). Nothing in this document is live on testnet or mainnet. Every mainnet step needs the owner's written decision.

Labels: **BUILT-LOCAL** (code and tests on a developer computer), **DESIGN** (written only), **IDEA** (a known idea from other projects that we would adapt, not yet checked in detail).

## 1. What exists today (measured)

| Part | Status | Numbers |
|---|---|---|
| Pools: create, add liquidity, remove liquidity, swap (`crates/veylon-state/src/dex.rs`, `veylon-types/src/dex.rs`) | BUILT-LOCAL, off | Local test run, 4 of 4 pass: block with pool create about 10.2 ms, swap block about 9.95 ms, add about 10.6 ms, remove about 10.1 ms; 300 swaps in 1,904 ms = 6.3 ms per swap = 158 swaps per second, signature check (ML-DSA-65) included; 3,000 random operations, 2,995 accepted and 1 refused, every invariant held |
| Constant-product pool, VEY on one side, a VRC-1 token on the other | BUILT-LOCAL | swap fee 0.30%, 1,000 shares locked for ever, smallest pool 1 VEY, one swap at most 30% of the input reserve |
| Protocol share of the fee | BUILT-LOCAL | one sixth of the fee (0.05% of volume) goes to the Genesis Treasury as pool shares; never paid out, never burned |
| Safety rules | BUILT-LOCAL | a swap without a price limit (`min_out` = 0) is refused; a deadline is required; a signature of another key is refused |
| Wallet builders, CLI `dex-*`, `dex.html` pool page | not done | |
| Live testnet test | not done | The numbers above are from a local run, not from the live testnet |

## 2. Where the token lives: L1 or L2 (the Launchpad question)

The creator chooses once, at creation. The wizard shows the table below and the default is L1.

| | L1 token (VRC-1) | L2 token (design) |
|---|---|---|
| Where balances live | in L1 state, checked by every node | in L2 state, anchored to L1 by an `L2Commit` |
| Cost of a transfer | the network fee, today 0.00001 VEY (proposed 0.000001, QIP-0030) | near zero (the batch shares one anchor) |
| Speed | L1 block time, 10 s on mainnet | instant inside L2, final only when the anchor is confirmed on L1 |
| Trading on the DEX | direct, pool lives on L1 | must first exit to L1 (waiting period for challenges), or an L2 pool (not designed yet) |
| Trust | the L1 rules only | the L2 operators must publish data; if they do not, users exit with a proof |
| Capacity | all L1 tokens share 500 transactions per block | much higher, limited by the operators |
| Status | token creation is live code on mainnet (`tokens: 0` created so far) | no L2 rollup runs yet (`rollups: 0` on the node); this is the part to design and build last |

Rules:
- A token created on L1 stays on L1. An L2 token cannot be changed into an L1 token later; it can be bridged (exit) one balance at a time.
- Until L2 tokens work on testnet, the wizard shows the L2 choice as "design, not available".
- The wizard shows the cost: token creation fee, optional pool deposit, network fees.

## 3. Create and list in one step ("Token Launch")

**DESIGN.** One transaction `TokenLaunch` does `TokenCreate` and `PoolCreate` together, so a token is either created and listed, or nothing happens:
1. The creator picks name, symbol, supply, and how much of the supply and how many VEY go into the first pool. The ratio is the starting price.
2. The pool needs at least 1 VEY.
3. Optional **LP lock**: the creator's pool shares are locked until a chosen block height, visible on L1 to everybody. A buyer sees "liquidity locked until block N" and can check it themselves. The lock cannot be shortened.
4. The Launchpad lists the new pool at once, since the DEX reads pools from L1; nobody needs to approve a listing.

Why a single transaction: with two separate transactions another account could create the pool for the same token first and set a different price.

## 4. The DEX: what we keep from Uniswap and PancakeSwap and what we change

Kept (known and tested designs): constant-product pools, anybody can create a pool, anybody can add liquidity and receive shares, shares are redeemable, 1,000 shares locked for ever.

Changed or added:
- **Post-quantum signatures** on every pool transaction (ML-DSA-65).
- **No unlimited swaps**: a price limit and a deadline are required; one swap is at most 30% of the pool side.
- **Treasury share without burn**: one sixth of the fee becomes pool shares owned by the Genesis Treasury.
- **LP lock** in L1 state (section 3), checked by the chain, not by a website.
- **Near-zero network fee** after the calm fee activation (QIP-0030), so small trades are not eaten by fees.
- **IDEA, not designed in detail: one price per block.** All swaps in one pool, in one direction, in one block get the same price. This makes sandwich attacks (a miner or bot puts a trade before and after yours) unprofitable. Similar ideas exist in batch-auction exchanges; we would have to test it against our block builder.
- **Version 1 limit:** every pool has VEY on one side. A token for another token is two swaps through VEY. This makes VEY the base of every market.
- **Not in v1:** farms and reward programs (they would spend Treasury money, which has no spending rule on mainnet), concentrated liquidity, flash loans.

## 5. Offline payments in the Launchpad

Based on QIP-0026 (purses). That module is a TESTNET module for VEY; the phone-to-phone part is design; mainnet needs outside review and the owner's decision.

**DESIGN for the Launchpad:**
1. A seller or event organiser opens a purse that names the staff devices as members (1 to 64).
2. The buyer pays in VEY or in a VRC-1 token: the buyer's phone signs a cheque whose total only grows; the seller's phone checks the signature offline.
3. Each device redeems its latest cheque when it is online again; L1 pays the difference.
4. The buyer locks the amount plus a bond in advance, so an overspent purse repays honest recipients (the guarantee in QIP-0026 section 4).
5. Extension needed: purses for VRC-1 tokens (today only VEY). This is new consensus code and needs its own testnet proof.

The honest limit: two disconnected phones cannot stop a double spend, they can only make it cost more than it brings. The Launchpad must say this next to the "offline" button.

## 6. Open consensus questions the owner must decide

1. **Token creation burns L1 VEY today.** `docs/FEE-SCHEDULE-V2.md` says `TokenCreate` costs 0.1 VEY, of which 0.05 VEY is burned (mainnet). This conflicts with the rule of 2026-12-18 ("no L1 VEY is burned; burning only in VRC-1 tokens where the creator chose it"). The node reports `total_burned` 0 because no token has been created yet. Proposal: the whole creation fee goes to the Genesis Treasury, from an activation height, announced in advance. Needs a QIP, testnet proof and the owner's written decision.
2. Minimum pool size (1 VEY now) and whether "verified" pools need more.
3. Whether LP lock is optional (proposed) or required for a Launchpad listing.

## 7. Build order (one at a time, testnet first)

| Step | What | Proof needed |
|---|---|---|
| D1 | wallet builders and CLI `dex-pool-create`, `dex-add`, `dex-remove`, `dex-swap`, quotes | unit tests, then the same actions on a local chain |
| D2 | `dex.html` pool page (create pool, add and remove liquidity, swap, price impact, LP lock display) | browser test on testnet |
| D3 | switch pools on for a test chain: set `DEX_TESTNET_HEIGHT`, release to every testnet node, run create, add, remove, swap on the live testnet with measured numbers | numbers from the live node, supply check after every block |
| D4 | Launchpad wizard and `TokenLaunch` | testnet |
| D5 | LP lock | hostile tests (try to withdraw early) |
| D6 | VRC-1 purses (offline payments in tokens) | hostile tests as in QIP-0026 |
| D7 | one price per block (if the test shows it helps) | sandwich test |
| D8 | L2 tokens | after the L2 rollup exists |

A consensus change on the testnet means every testnet node must run the new release before the activation height. The testnet now has one door; this is checked before choosing the height.

## Status 2026-12-21 (release 3.0.13, testnet)

- Wallet tab **Launch** (`wallet/launch.js`): L1 or L2 choice (L2 shown, locked, "design, not available"), `TokenCreate`, then `PoolCreate`, as two transactions. This is the first part of D4; the single transaction `TokenLaunch` and the LP lock (D5) are NOT built, because they need new consensus code.
- Offline payments for a launch use VEY purses (QIP-0026). Token purses (D6) are NOT built.
- Measured on the live testnet (node 3.0.12): create token, open pool 5 VEY + 5,000 tokens, price 0.001 VEY, nothing burned; script `launch-purse-e2e.mjs`, 29 checks passed, 0 failed.
- D7 and D8 are unchanged (not built).

## Status 2026-12-22 (release 3.0.14, testnet and devnet)

- **D4 built:** transaction `TokenLaunch` creates the token, opens its pool and may lock the creator's pool shares in one step, all or nothing. Fee 0.2 VEY (0.1 VEY to the Genesis Treasury, 0.1 VEY to the miner, nothing burned). Active on `veylon-testnet-v3` from block 1200 and on the local dev chain from block 0; on mainnet the activation height is `u64::MAX` (switched off).
- **D5 built:** transaction `PoolLock` locks pool shares until a block. A lock only grows (the end block is the later of old and new, locked shares can never exceed the shares held). Locked shares cannot be removed; the first 1000 shares of every pool stay locked for ever.
- Wallet: Launch tab "Launch in one step", DEX tab "Lock shares" and the lock line in "My liquidity" (desktop, test wallet, SuperApp/Android, VeilOS windows).
- Measured on the local dev chain (script `launch-lock-e2e.mjs`, 26 checks on `/wallet/`, 26 on `/dev/wallet.html`, 25 plus one expected CSP console message on `/app/index.html`, desktop and 390 px phone width): 1,000,000 supply, 10 VEY + 500,000 tokens in the pool, paid 10.2 VEY, locked 1 day (17,280 blocks at 5 s), unlocked part removable, lock extended to 2 days, `total_burned` unchanged. Rust: 7 DEX tests (3 new for launch and lock), 0 failed.
- NOT done: live proof on the public testnet (the node there still runs 3.0.12 until it is updated), mainnet activation (needs QIP, testnet proof and the owner's written decision).
