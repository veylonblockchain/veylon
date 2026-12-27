# Veylon (VEY): exchange and merchant integration

Status of this page: tested on a local devnet (`veylon-gatevia-dev`, 2 s blocks, one machine, wallet 3.0.31 + the `deposits` command). Nothing on this page was run with real funds. Mainnet numbers are marked as such.

Everything here is done with the command-line wallet `veylon-wallet` and the node's HTTP API. No browser wallet is needed.

## 1. What exists and what does not

| Need | Answer |
|---|---|
| Wallet that a server can drive | Yes: `veylon-wallet` CLI, password from `--password-file`, every result as JSON with `--json`. |
| One deposit address per user | Yes: one wallet file = one address (`new`). Create one per user, or use one wallet and one `--memo` per user (section 4). |
| Automatic deposit detection | Yes: `veylon-wallet deposits --json` (polling; no daemon, no webhook). |
| Detection without spend keys on the server | Yes: scan with a viewing key (can see, cannot spend). |
| Withdrawals without a browser | Yes: `send --json --wait`. |
| HD wallet (many addresses from one seed) | **No.** One seed = one address. |
| Push notification / webhook for deposits | **No.** Poll `deposits` (cheap after the first run). |
| Shorter deposit identifier | The shielded address itself can not be shortened (section 6). Short handles `vey1@name` (about 15 characters) exist on mainnet and resolve to the full address; **not tested end to end by us for exchange use**. The public account id (64 characters) is shorter but has no privacy. |
| Zero-knowledge proofs | **No.** Proof `veylon-stark-v2-rp128` is sound but not zero-knowledge. No external audit. |
| Bridge deposits on mainnet | **No.** Not active. |

## 2. Shielded or transparent

Mainnet (`veylon-mainnet`) has shielded payments on (`shielded_enabled: true` in `/api/status`) and they are the default for `send`. A transparent (public) account also exists on every wallet.

| | Shielded (default) | Transparent (`acct:<64 hex>`) |
|---|---|---|
| Recipient | full address `vey1...` (mainnet) / `veyt1...` (testnet, devnet) | `acct:<account id>` |
| Amount and parties on chain | hidden by the note commitments | public |
| Visible to the scanner after | `scan_confirmations` (3) blocks behind the tip, so 4 confirmations | 1 confirmation |
| How the sender pays | `send --to <address>` | `send --to acct:<id>` (unshield: the amount becomes public) |
| How the receiver spends | `send --to ...` | `send --public --to acct:<id>` |

Measured on mainnet (owner node, last 86 blocks): 9.8 s per block. So 10 confirmations (the node's `recommended_confirmations`) take about 100 s, and a shielded deposit shows up in the scan after about 40 s.

## 3. Commands (tested)

Password file: `pw` (first line = wallet password). Node: `--rpc 127.0.0.1:18900`. On mainnet add `--network mainnet` when you use a viewing key and use the mainnet node's RPC address.

```
V="veylon-wallet --rpc 127.0.0.1:18900 --password-file pw"

# 1. create a deposit wallet for user 2001 (JSON on stdout)
$V --wallet dep-user2001.json --json new
# 2. export the viewing key for the watch-only deposit server
$V --wallet dep-user2001.json export-viewing-key --out dep-user2001.vk
# 3. scan (repeat every few seconds; --state makes every run read only new blocks)
$V --json deposits --viewing-key dep-user2001.vk --state st-2001.json --from-height <height when the wallet was created>
# 4. withdraw, shielded
$V --wallet dep-user2001.json --json send --to @hot.addr --amount 0.03 --wait
# 5. withdraw, transparent balance
$V --wallet dep-user2001.json --json send --public --to acct:<id> --amount 0.015 --wait
```

`--json` prints one JSON document on stdout; all human text goes to stderr, so stdout can be parsed directly. The exit code is non-zero on failure (the error text is on stderr).

### 3.1 Create (real output, address shortened)

```json
{
 "account_id": "cf622c45064317ae18bd7a7ccec9af311fc0e8884171411353e14ed234bce5e0",
 "address": "veyt1004ae333930dc273183... (2511 characters)",
 "deposit_account": "acct:cf622c45064317ae18bd7a7ccec9af311fc0e8884171411353e14ed234bce5e0",
 "network": "TESTNET (beta)",
 "wallet": "dep-user2001.json"
}
```

### 3.2 Deposit scan (real output, `deposits --json`)

Two deposits were sent to this wallet: 0.05 VEY shielded with memo `order-2001-17` (tx `3871ecfd...`), and 0.02 VEY transparent (tx `812a363b...`).

```json
{
  "schema": "veylon.deposits.v1",
  "chain_id": "veylon-gatevia-dev",
  "network": "TESTNET (beta)",
  "tip_height": 1317,
  "wallet_id": "cf622c45064317ae18bd7a7ccec9af311fc0e8884171411353e14ed234bce5e0",
  "deposit_account": "acct:cf622c45...bce5e0",
  "min_confirmations": 10,
  "count": 2,
  "confirmed_count": 2,
  "confirmed_total_base_units": 70000000,
  "confirmed_total_vey": "0.070000000",
  "ignored_own_change_notes": 1,
  "base_units_per_vey": 1000000000,
  "scanned": { "shielded_to_height": 1314, "transparent_to_height": 1317, "shielded_ms": 8, "transparent_ms": 26, "transparent_blocks_read": 31 },
  "deposits": [
    {
      "type": "shielded",
      "txid": "3871ecfd10b6a6b72c02ff5e1fb3d20cf111ae9ada77f96cbfbc28a1ff96cd04",
      "tx_kind": "shielded",
      "height": 1216,
      "confirmations": 102,
      "confirmed": true,
      "amount_base_units": 50000000,
      "amount_vey": "0.050000000",
      "memo": "order-2001-17",
      "spent": true,
      "wallet_id": "cf622c45...bce5e0"
    },
    {
      "type": "transparent",
      "txid": "812a363b9df36eb3a5d4e48ce0ed0ae4f41bf47e35bb85fa5045ee33900ea863",
      "tx_kind": "unshield",
      "height": 1271,
      "confirmations": 47,
      "confirmed": true,
      "amount_base_units": 20000000,
      "amount_vey": "0.020000000",
      "memo": null,
      "wallet_id": "cf622c45...bce5e0"
    }
  ]
}
```

Field notes:

- `amount_base_units` is an integer (1 VEY = 1 000 000 000). Use it for accounting; `amount_vey` is text for display.
- `confirmed` is `confirmations >= min_confirmations` (`--min-confirmations` overrides; default is the node's `recommended_confirmations`).
- `spent: true` (shielded only): the deposit note was later spent, for example by a withdrawal from the same wallet. Spending your own deposit is not a new deposit: the change note that returns to the wallet is skipped (`ignored_own_change_notes`).
- `--with-address` adds `recipient_address` (the full address, about 2 500 characters) to each shielded deposit.
- The transaction id is the same id the node returns in `/api/tx/<txid>` and JSON-RPC `veylon_getTx`, and the same id `send --json` returns for the sender.
- Only the identifier (`txid`) of a deposit is the key. Treat `(txid, wallet_id)` as unique, and credit a deposit once, when `confirmed` becomes true.
- State file (`--state`): holds amounts, memos and the scanned heights; it holds no keys. Without it every run scans from the start. If the chain id differs the state is reset.
- Reorg safety: the transparent scan re-reads the last `min_confirmations + 12` blocks on every run. Do not credit before `confirmed`.

### 3.3 Withdrawal (real output)

```json
{ "confirmations": 1, "height": 1295, "status": "committed",
  "txid": "f21a0d56f0d6c7f5a5283e93f4facb88ca536668dc2f40e7d060c289a4b0d0a1" }
```

`status` is `submitted` (accepted, not yet in a block; only with a timeout) or `committed` (in a block). Check later with `GET /api/tx/<txid>` (`height`, `confirmations`, `status`) or JSON-RPC `veylon_getTx`. A payment spends at most 4 notes (16 from block 58 000); the wallet merges small notes first by itself (`consolidate` does it on demand, `--max` sweeps the whole balance).

## 4. Per-user deposit design

Two sound designs:

1. **One wallet per user** (what was tested). Strong separation. The server keeps only the viewing keys (watch-only) and a separate, offline hot/cold wallet signs sweeps. Cost: one 2 500-character address per user.
2. **One deposit wallet, one memo per user.** The sender puts the user's tag in `--memo`; the scan returns the memo with each shielded deposit. Cheaper to run, but a sender who forgets the memo needs manual handling. Transparent deposits carry no memo, so they can not be assigned this way.

Sweeping deposits into the hot wallet is an ordinary `send` from each deposit wallet (needs the spend key, so use the keystore on a signing machine, not the watch-only server).

## 5. Measured times (devnet, local, 2 s blocks, 2 mining threads)

| Step | Time |
|---|---|
| Create wallet (`new --json`) | 1.5 s |
| Shielded deposit: build proof, submit, committed in a block (`send --wait`) | 7.0 s |
| Transparent deposit (unshield to `acct:<id>`, `send --wait`) | 6.6 s |
| First scan (viewing key, 1 200 blocks) | 1.6 s |
| Next scan with the state file | 0.7 s |
| Scan with the keystore (needs wallet sync) | 5.3 s |
| Shielded withdrawal (`send --wait`) | 2.7 s |
| Transparent withdrawal (`send --public --wait`) | 8.9 s |
| Deposit visible in the scan | tip > deposit height + 3 (about 8 s on devnet) |
| 10 confirmations | about 20 s on devnet, **about 100 s on mainnet** (9.8 s per block measured) |

Devnet numbers say nothing about mainnet load. On mainnet a shielded transaction is about 140 KB; plan the transaction pool and bandwidth for that.

## 6. The address length

A shielded address is about 2 510 characters because it carries the post-quantum public keys (ML-KEM-768 for note encryption, ML-DSA-65 for the account). That is how it is built, not a bug.

- Use copy buttons or QR codes (the wallet app does); do not ask users to type it.
- The address itself can not be made shorter without weakening security: it contains the keys. A short code can only be a **lookup name** that points to the full address.
- Veylon has such lookup names: short handles `vey1@name` (QIP-0021, about 15 characters, free to claim, a small proof of work, no VEY). On mainnet they are switched on (`/api/status` shows `handles.enabled: true`; the owner node lists 4 claimed). A handle record holds the full receiving address signed by the owner; the wallet checks the signature (`handle-show`) and `send --to vey1@name` pays that address as a normal shielded payment. The handle is public and linkable to that address, but the payments stay private. **What we did not test:** the claim and the payment on our devnet (handles are not switched on there), so we make no timing claim for it. One handle per user wallet is the way to try it; it should be proven on the testnet first.
- `.vey` domains are another lookup name; they resolve to a public account.
- The shortest option that exists is the transparent account id: 64 hex characters (`acct:<id>`). Everything about it is public.

## 7. Limits to state honestly

- Proofs are not zero-knowledge; there is no external audit.
- No HD derivation; no webhook; polling only.
- Viewing keys give a full view of a wallet's incoming shielded payments and memos: keep them as secret as account data.
- On mainnet pass `--network mainnet` with a viewing key; the default network is the testnet.
- The tests above used no real funds and no mainnet transaction.
