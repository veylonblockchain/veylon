# Veylon built-in pool server (worker-server mode)

Every `veylon-node` (Linux and Windows) contains an optional pool server. It is **off by default**.

## Operator

```
veylon-node start --pool-enable --pool-name my-pool          # node + pool
veylon-node start --no-pool                                   # node only (saved in node.toml)
veylon-node mine  --pool-enable --address veyt1...            # node mines itself and serves workers
veylon-node pool create --pool-name my-pool [--dir DIR]       # enable in node.toml for the next start
veylon-node pool disable [--dir DIR]
veylon-node pool status [--rpc http://127.0.0.1:8545]
```

Options: `--pool-share-diff N` (fixed; default 0 = per-worker vardiff, ~1 share / 10 s, min 16),
`--pool-window N` (PPLNS window, default 200 shares), `--pool-fee-bps 0..500` (default 0) with
`--pool-fee-address`. Containers (Render / Railway): `QV_POOL_ENABLE=1`, optional `QV_POOL_NAME`.
Settings are stored in `[pool_server]` in node.toml.

Endpoints on the node's existing RPC port (no extra firewall port):

| Endpoint | Purpose |
|---|---|
| `GET /api/pool` | live status: enabled, pool_id, share/network difficulty, workers (shares, share %, hashrate, last seen), blocks, paid |
| `GET /pool/work?address=&worker=[&hashrate=]` | job: job_id, header_pre_hex, algo, network_difficulty, share_difficulty, height, target_payouts_hash, payouts, ram_seed / light_cache_seed, state_id, ram params |
| `POST /pool/submit` | `{job_id, address, worker, nonce}`: real QV-RAM hash verified; invalid, duplicate and stale shares are rejected |

The JSON-RPC interface (`POST /rpc`) is unchanged: read-only plus signed transaction submission.
`/pool/*` returns 404 unless the operator enabled the pool.

## Payouts (non-custodial)

Every job's coinbase already pays the PPLNS split of the share window (weighted by share difficulty,
plus the requesting worker's pending share) using the chain's normal multi-output coinbase
(`PowChain::template`, at most 16 outputs; the remainder is folded into the finder). A share that
also meets the network difficulty is the block: the node commits it and everyone in the window is
paid at once. On shielded networks the outputs are shielded notes that each worker's wallet decrypts;
on transparent networks they are account payouts. The pool never holds funds.

State (window, worker stats) is in memory; a restart starts a new window.

## Workers

```
veylon-miner --pool http://NODE:8545 --address veyt1... --worker rig1 --threads 4
veylon-miner --pool https://pool.example.org --address veyt1... --worker phone --light --cpu-percent 50 --threads 1
```

`--light` mines from the light-verify cache only (256 MiB on mainnet parameters instead of the 2 GiB
dataset; slower per hash). `--cpu-percent` throttles each thread. `--duration S` stops after S seconds.


## Public pool (`--pool-open`)

Off by default. `veylon-node start --pool-enable --pool-open` turns on the share bank. Payouts follow proven work. There is no hashrate cap and no payout cap. A share is never dropped unpaid. The block pays public credits, so a miner can check the coinbase. A big machine and a home machine use the same rule.

The old 100 H/s and 25% cuts are not part of this preset. Hand flags `--pool-max-client-hps`, `--pool-max-client-bps`, `--pool-max-addr-bps` and `--pool-max-network-bps` still exist for the older window mode. The share bank ignores them.

A coinbase holds at most 16 payees. That is a chain rule. The pool does not fix it by cutting someone's work.

## Private pool for friends (`--pool-key`)

`veylon-node start --pool-enable --pool-key <16-128 chars of A-Za-z0-9_-> --pool-public-payout` makes a pool that only
people with the key can use. A private pool pays by work, with no hashrate cap: a weak machine and a strong
one share in proportion to their work. Miners add the key: `veylon-miner --pool https://node --pool-key <key> --address vey1...`
(or env `VEYLON_POOL_KEY`). Without the key `/pool/work` and `/pool/submit` answer 403. The key is never shown in `/api/pool`
(only `"private": true`). The key travels in the request, so put the node behind HTTPS (a plain `http://` link on the open
internet can be read on the way). A coinbase pays at most 16 payees, so a private pool with more than about 16 active
miners folds the smallest ones into the requester; this is a consensus rule and is not changed here.

## Share bank (`--pool-bank`, 3.0.36)

`veylon-node start --pool-enable --pool-bank` pays by a share ledger instead of a window of shares. No change to network rules.

* A share counts for its full work until it has been inside a paid window once; it never expires unpaid.
* Payouts are strictly proportional. The finder gets a small bonus (1%) and is always in his own coinbase, so `veylon-miner` never refuses a job.
* A coinbase pays at most 16 outputs (consensus). The pool pays up to 15 queued miners per block, oldest claim first, and skips balances below 6.67% of the reward until they grow. Every block pays the whole reward, so the average payout is at least about 6.7% of it. In a large pool the finder carries an advance (a negative balance repaid from his later shares).
* The ledger is saved in `pool-ledger.json` (members in `pool-members.json`) in the node data directory, at most every 3 seconds. `GET /api/pool/ledger?address=...` shows the ledger digest, totals and one address's balance.
* Private pool from the app: `POST /api/pool/private` (local only) creates a members-only bank pool and returns the key once; `GET|POST /api/pool/members` (local only) lists, approves, refuses and removes members. A removed member is still paid what the ledger owes.
* Simulated first payout for a 100 H/s machine: about 2.7 to 3.5 hours in pools of 150 to 3000 miners (seeded tests with the real ledger, not live-network numbers).
* Not in this version: signed accounting checkpoints, pool names, holographic ledger copies, long-term withholding statistics.

## The miner checks the job

With public payouts the job carries the block header, the list of transaction hashes and the coinbase. `veylon-miner`
checks that the coinbase is the one inside the header's `tx_root`, that it pays the miner's address, and that the payout list
the pool shows is exactly what the block pays; it prints `pool job checked: the block pays your address X%`, or
`REFUSED pool job: <why>` and does not mine it. `--pool-trust` switches the check off.

## Share-chain pools

Decentralized share-chain pools (`qvpool:` invites, `veylon-node mine --pool qvpool:...`,
`crates/veylon-chain/src/pool.rs`) are a separate mode for full nodes and can run on the same node.

## Tests

* `cargo test --release -p veylon-node poolsrv`: share verification, duplicate/invalid rejection, proportional payout, fee, vardiff, block found paying both workers.
* `scripts/pool-e2e.sh`: local devnet node with `--pool-enable`, 2 real `veylon-miner --pool` workers (one `--light --cpu-percent 50`), blocks committed, on-chain coinbase == pool split, wallets decrypt their notes, supply invariant, then `--no-pool`.
* `scripts/pool-ui-e2e.sh`: headless Chrome against website-v2/pool.html (needs puppeteer-core via `UI_DEPS`).

## Pools in the wallet and the apps (3.0.37)

No change to network rules. The share-bank pool is now visible where people already are:

- **Web wallet** (`wallet/mine.html`, link "Pools" on the wallet home) and **/app** (tab "Light Miner & Pools"): one Pools card (`wallet/pools.js`). It shows the live pool, your balance in it, the exact `veylon-miner` command for Linux, Windows and small devices, accepts a private-pool invite link, and lets the owner of a node on the same computer create a private pool and approve, refuse or remove members.
- **Desktop app**: under the pool address on the Miner page, a live line (workers, blocks, fee, what the pool owes your address). **Console**: `pool status`.
- If the node a page uses runs no pool, the page also asks the known pool doors. The public pool exists only on nodes whose owners turned it on.
- A browser cannot join a pool by itself: pool mining uses the miner program (computer, Raspberry Pi, Termux on a phone). The page says so.
- Check: `scripts/pools-card-e2e.mjs` (headless Chrome; creates a private pool on a local test node).
