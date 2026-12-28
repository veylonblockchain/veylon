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


## Open pool for weak machines (`--pool-open`)

Off by default. `veylon-node start --pool-enable --pool-open` turns on three limits so that phones and
old laptops get a fair share and one strong machine does not take the pool over. Each limit can be set
by hand: `--pool-max-client-hps`, `--pool-max-client-bps`, `--pool-max-addr-bps`, `--pool-max-network-bps` (0 = off).

| Limit | Default | What it does |
|---|---|---|
| Hashrate per connection | 100 H/s | Share difficulty never goes above `max_client_hps x target_share_secs`, whatever the miner claims. Submits above about 14 per minute and more than 30 job requests per minute from one connection are refused before any hashing. A faster machine is simply credited as the cap, not more. |
| Payout per connection | 25% | In the PPLNS split no connection (one IP) holds more than this share of the weights; the excess goes to the others. Splitting one machine over many addresses does not help: the cap is per connection, not per address. |
| Payout per address | 25% | The same cap, counted per payout address over all connections: one address that mines from many IPs still holds at most this share of the split. |
| Pool share of the network | 30% of the last 100 blocks | When the pool's own blocks exceed this share the pool stops handing out jobs ("mine alone or try again later"). Counted only after 20 blocks, and never while the chain is stalled (no block for 2 minutes), so it cannot stop a young chain. |

Status: `/api/pool` shows `open_pool`, the `limits`, `rate_limited`, `jobs_refused` and `connections_seen`.

Honest limits of this design (measured, see the test report):

* A person with many different IP addresses (a botnet, a VPN farm) gets up to the per-connection cap on each of them. The pool cannot tell one person from many; it only makes the splitting attack on one connection useless.
* The miner checks the job (see below) only when the pool pays public credits (`--pool-open` or `--pool-public-payout`). A pool that pays hidden (shielded) notes cannot be checked; the miner then refuses it unless `--pool-trust` is given.
* A coinbase holds at most 16 payees; the weights of the others are folded into the requesting miner.

## Private pool for friends (`--pool-key`)

`veylon-node start --pool-enable --pool-key <16-128 chars of A-Za-z0-9_-> --pool-public-payout` makes a pool that only
people with the key can use. A private pool has **no** limits unless `--pool-open` is added: a weak machine and a strong
one share in proportion to their work. Miners add the key: `veylon-miner --pool https://node --pool-key <key> --address vey1...`
(or env `VEYLON_POOL_KEY`). Without the key `/pool/work` and `/pool/submit` answer 403. The key is never shown in `/api/pool`
(only `"private": true`). The key travels in the request, so put the node behind HTTPS (a plain `http://` link on the open
internet can be read on the way). A coinbase pays at most 16 payees, so a private pool with more than about 16 active
miners folds the smallest ones into the requester; this is a consensus rule and is not changed here.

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
