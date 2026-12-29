# QIP-0040 (DRAFT, design only): a real L2 with tokens, pools and memes

Status: DESIGN. Nothing here is built yet, nothing runs on mainnet. Owner order 2026-12-24: design and build it.
Rule: testnet first, hostile tests, measured numbers, one approval card before any mainnet step.

## 1. What exists today (read from the code)

`crates/veylon-l2rollup` is a 669-line prototype:
- state: `(balance, nonce)` per account; transactions `transfer` and `withdraw`;
- every batch is one blob of at most `L2_MAX_DATA` = 32 KiB posted in `Tx::L2Commit`; L1 stores the state root and the blob hash;
- NOT built: validity or fraud proof (L1 does not check the transition), deposits (genesis allocation only), L1 payout of withdrawals, tokens, pools, EVM, bond for the sequencer.

## 2. The finding that decides the design (data size)

An ML-DSA-65 transaction carries a signature of about 3.3 KB and a public key of about 1.95 KB. The prototype's own comment says a 32 KiB blob holds about 5 full transactions.
If the signatures are posted as data, an L2 batch is no smaller than an L1 block: L1 already carries 500 transactions per block (`max_block_txs`), each with the same signature. **A rollup that posts signatures gives no capacity gain over L1 and no cheaper fees.** "Cheap and fast for memes" needs the signatures kept out of the posted data.

## 3. Design: optimistic rollup with compact data and a signature challenge

1. **Compact data.** The posted batch holds, per transaction, only: account index (4 B, accounts are registered once with their public key), kind (1 B), counterpart index or token index (4 B), amount (8 B), nonce (4 B). Estimate: about 25 to 40 B per transaction (to be measured, not promised). With 32 KiB that is several hundred transactions per batch; the batch size limit is raised in steps with measured numbers.
2. **Signatures stay with the sequencer, but are committed.** The batch carries the Merkle root of all signatures. Anyone can challenge "transaction i has a bad signature"; the sequencer must reveal signature i and public key within N blocks. A wrong or missing answer reverts the batch and slashes the bond. Withholding counts as fraud.
3. **Sequencer bond.** The sequencer locks VEY on L1. A proven fraud pays part of the bond to the challenger and part to the Genesis Treasury. Nothing is burned (owner rule).
4. **Challenge window.** A batch is final after the window (proposal: 8,640 blocks = about 1 day at 10 s; a parameter, set by testnet measurement). Withdrawals to L1 wait for it. Transfers and swaps inside L2 are instant to the user ("soft final") and become final after the window.
5. **Users never lose funds if the sequencer stops or censors.** (a) Forced inclusion: a user posts the transaction on L1; the sequencer must include it within N blocks or the rollup is frozen and everyone exits. (b) Exit with a Merkle proof against the last final root.
6. **Deposits and exits.** New L1 transactions: `L2Deposit` (VEY or a VRC-1 token locked on L1, credited on L2), `L2ExitClaim` (Merkle proof against a final root, pays out on L1), `L2Challenge`, `L2Bond`. Supply invariant: locked on L1 = total on L2, checked after every block (`check_supply`).
7. **Tokens.** Native L2 ledger: a token table (symbol, supply, kind flags: fixed, capped mint, burnable, NFT id range) and per-account token balances. A token born on L2 stays on L2 until it exits one balance at a time; it then exists on L1 as a wrapped VRC-1.
8. **Pools.** A native constant-product pool in the L2 state machine, same rules as the L1 DEX (0.30% fee, 1/6 of it as pool shares for the Genesis Treasury, 30% trade limit, first 1000 shares locked forever, `PoolLock`). Native, not an EVM contract: simpler, faster, one audited-by-tests code path, no new licence question. VEY/token pools only (no token/token), as the owner decided.
9. **EVM on L2.** The engine step exists (`execute_tx_value`, 17 tests). It is added after tokens and pools, for contracts; chain id `0x5646_0000 + rollup % 65536`.
10. **Anti-rug rules for memes.** A mintable token cannot open a pool until the mint right is locked or capped. Pool shares of the creator can be locked. The wallet shows "creator can print more" in plain words.

## 4. What changes on L1 (consensus, needs QIP vote + owner card)
New transaction kinds `L2Deposit`, `L2ExitClaim`, `L2Challenge`, `L2Bond`; the larger `L2_MAX_DATA`; the supply-invariant entry `l2_locked`. Everything else (L2 state machine, wallet, app) is not consensus.

## 5. Build order (each step tested before the next)
1. L2 state machine in `veylon-l2rollup`: account index registry, compact transactions, tokens, pools. Unit and hostile tests (overflow, replay, wrong signature, duplicate pool, mint after lock).
2. Compact batch format + signature Merkle root + challenge verification (pure function: given batch and revealed signature, true/false).
3. L1 side on the testnet only: the four transaction kinds, bond, window, forced inclusion, exit proof, supply check.
4. Sequencer program + wallet/app screens ("L2" tab inside the Hub).
5. Measured run on a local testnet: transactions per second, bytes per transaction, exit time, hostile cases (lying sequencer, withholding, censoring).
6. One mainnet approval card with the measured numbers. Not before.

## 6. Honest limits
- Optimistic: the safety of the window relies on at least one honest watcher. Watching is built into the node (every full node can challenge).
- Compact-data size is an estimate until measured.
- No ZK/validity proof of signatures: proving ML-DSA inside a STARK is research-level and not planned for the first version.
- One sequencer per rollup at first (bonded); a set of sequencers is later.

## Measured results of the engine (testnet code, `crates/veylon-l2rollup/src/engine.rs`, 14 tests pass)

These replace the estimate above. Measured on the build machine with `cargo test --release -p veylon-l2rollup -- --nocapture`.

| What | Measured |
|---|---|
| Payment on L1 data, realistic account numbers (3 bytes each) | 16 bytes |
| Payment, small account numbers | 12 bytes |
| Swap | 18 bytes |
| Payment to a brand-new account | 41 bytes |
| First spend of an account (public key shown once) | 1,960 bytes, once per account |
| Signature (kept off-chain, committed by `sig_root`) | 3,309 bytes |
| Payments in one 32 KiB L1 data blob | 2,570 (old prototype: 5) |
| Build + check 2,570 payments | 814 ms |
| Follower replay of 2,570 payments with signature checks | about 0.8 s per pass |
| Random run (160 random moves, 24 tokens, pools, burns, locks) | books balanced after every move |

Built and tested: compact transactions, signature Merkle root, tokens (fixed, capped mint with lock, burnable, NFT),
native pools with the L1 rules (0.30 % fee, 1/6 to the Genesis Treasury as shares, 30 % limit, first 1,000 shares
locked, `min_out` and deadline required, share lock), anti-rug rule (open mint right blocks a pool), exits queue,
exit proofs for balances and shares, challenger check (`check_batch`) with fraud kinds (wrong previous state, bad
`sig_root`, invalid transaction, wrong state root, bad deposit), and the small bad-signature proof an L1 contract can
judge alone. Hostile tests: forged and replayed signatures, other-rollup signatures, tampered amounts, key reuse,
nonce replay, overspend, zero amounts, mint theft, cap overflow, NFT abuse, pool abuse, truncated and corrupted data.

NOT built yet (honest list): the L1 transactions `L2Deposit`, `L2ExitClaim`, `L2Challenge`, `L2Bond` and their node
rules (bond, challenge window, forced inclusion, frozen-root escape exit); a stateless one-step proof so L1 itself
can judge a wrong state root (today a wrong root is caught by replay, which every full node can do, but L1 cannot);
the sequencer program; wallet/app screens; token exit to L1; EVM on L2.

## Addendum 2026-12-29: the testnet prototype and the refund-reversal rule

This addendum describes the **test-chain-only** (`QV_L2=1`) prototype that exists in the working tree. It is not
active on mainnet, not released, and the original optimistic design above remains the target.

Built and proven on a local devnet (`veylon-devnet-quiet`, one node):
- L1 `L2Deposit` lock (VEY locked, supply invariant `l2_locked`), `L2DepositRefund` (silent exit when the lane has
  been quiet for 6 blocks), `L2ExitClaim` (Merkle proof against an anchored L2 root).
- Sequencer batches posted as `L2Commit` with the state root, blob hash and data (6 txs per 5,314-byte blob today).
- Wallet L2 tab on the desktop browser: public VEY ↔ L2 VEY with live status, proof text and clear messages.
- **Silent-exit reversal rule.** When an L1 refund returns a still-unspent lock, the L2 credit created by that deposit
  must not survive as unbacked coins. The sequencer watches L1 for `refunded` locks and posts a signed
  `TX_REVOKE_DEPOSIT = 4` transaction in the next batch (same signer as the rollup's genesis allocation account):
  - it debits the credited owner by the deposit amount, bumps the owner's nonce, lowers `total_allocated`, and marks
    the lock revoked so it can never be credited again;
  - it refuses if the credited coins were already moved (transfer/withdraw), if the amount differs, if the lock is
    unknown, or if the signer is not the sequencer;
  - external `POST /api/l2/tx` rejects `revoke`; only the sequencer's own reconciler can queue it;
  - an exit claim is not a refund (`refunded = false`), because the L2 withdrawal already debited the account;
  - `/api/l2` reports `revoked_deposits`; replaying the blob reproduces the same state root.

Measured on the local devnet (two full user cycles, see `veylon/reports/L2-SILENT-EXIT-PROOF-2026-12-29.md`):
quiet exit message in 2.297 s at L1 height 72; revoke batch anchored at height 73; L2 balance returned to 0;
`total_allocated` back to the genesis allocation; `total_burned = 0`; `l1_matches = true`.
Unit tests: `cargo test -p veylon-l2rollup` 18 passed; `cargo test -p veylon-chain l2_` 3 passed.

Still not built: challenge/bond/window, forced inclusion, a stateless one-step proof, multi-sequencer, tokens and
native pools inside this prototype, phone UI, and anything on the public testnet or mainnet.
