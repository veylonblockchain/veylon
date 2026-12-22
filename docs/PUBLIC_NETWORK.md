# Public network — honest gap list

Goal (owner): an Ethereum-like experience — people use a website + browser wallet and a public RPC; source/binaries are only for node operators.

## What exists today (local, on one machine)
- Public-RPC-style node (`rpc0`): REST + JSON-RPC, CORS, per-IP submit rate limit, testnet faucet (100 VEY, cooldown), static website
  (landing, explorer, wallet, guide, status). Bound to `0.0.0.0:8545` on the project box.
- Browser wallet with keys generated and stored client-side (WASM), one-click "create wallet & get test VEY", private send, stake.
- 5 validators + RPC node + late-joining full node, all separate processes on real TCP sockets.

## Public access status (updated 2026-12-08)
- **Public testnet `quantaveil-public-testnet-1` is live on Railway**:
  - Website + wallet + explorer + API + faucet: **https://qv-rpc1-production.up.railway.app** (wallet: `/wallet.html`)
  - Validator #0 (also serves the API, used as fallback RPC): **https://qv-val0-production.up.railway.app**
  - P2P: `wss://qv-rpc1-production.up.railway.app/p2p/ws`, `wss://qv-val0-production.up.railway.app/p2p/ws`
  - Validator #1: https://qv-val1-production.up.railway.app (Railway, third service)
  - Validators #2–#3 run on a separate machine and connect outbound over wss. Validator #4: https://qv-val5-render.onrender.com (Render).
  - Static website mirrors (same wallet/explorer, fail over across the RPC list): https://aegisai-sol.github.io/quantaveil-site/ (GitHub Pages, repo `aegisai-sol/quantaveil-site`, website-dist only) and https://quantaveil-testnet.surge.sh/ (surge.sh).
- Railway is on a **trial plan** (credit-limited); when the credit runs out those services stop — the chain keeps running on the remaining
  validators but needs another public host. Costs for permanent hosting: **to be quoted**.
- The earlier Cloudflare quick-tunnel attempt failed and is no longer used.
- v0.1.2 (2026-12-08): rolled out to all 5 public nodes without data loss (box validators migrated `blocks.jsonl` → `blocks.v2`; Railway
  containers re-synced). Idle mode: ≈ 1 block/min without traffic. Railway usage so far: $0.011 total (3 services, ≈ 0.01–0.03 vCPU,
  57–71 MB RAM each).
- Third host: Render (free) runs validator #4 (https://qv-val5-render.onrender.com, 25 % stake) — a Render outage is tolerated (tested); a Railway or box outage still halts the chain (37.5 % each). Hugging Face Docker Spaces need a paid PRO plan (HTTP 402) → only a static website mirror runs there (https://aegisai-sol.github.io/veylon-site/).

## Gaps before a public testnet
| # | Gap | Notes |
|---|---|---|
| 1 | **Sound ZK proofs** | Placeholder proof lets a modified client mint VEY. Acceptable only for a clearly labelled "toy" testnet. |
| 2 | Hosting | ≥ 4 validator VMs in different regions/providers, 2 RPC nodes, 1 bootnode each region (see `STACK_AND_HARDWARE.md`). Cost: **to be quoted**. |
| 3 | Domain + TLS | e.g. `veylon.<tld>`, `rpc.`, `explorer.`; reverse proxy (Caddy/nginx) with automatic certificates. Cost: **to be quoted**. |
| 4 | Independent operators | Today all validator keys are held by the project. Onboard external operators via `RUN_YOUR_OWN_NODE.md` / `DECENTRALIZATION.md`. |
| 5 | Persistence & ops | Compact block log + memory window + idle mode done (v0.1.2). State still rebuilt from the block log on start; needs snapshots, state DB, monitoring (Prometheus/Grafana), alerting, backups. |
| 6 | Abuse protection | Faucet captcha / social login, CDN/WAF in front of RPC, stronger submit limits, proof-verification DoS budget. |
| 7 | P2P hardening | libp2p (or encrypted authenticated transport), peer scoring, gossip size limits. |
| 8 | Wallet hardening | CSP headers, subresource integrity, audited WASM build pipeline, encrypted CLI keystore. |
| 9 | Legal | Token/testnet terms, privacy-coin regulatory review per jurisdiction. Cost: **to be quoted**. |
| 10 | Audits | Cryptography + consensus + wallet audit before any mainnet. Cost: **to be quoted**. |

## Minimal deployment recipe (once a host is available)
```bash
# on each VM (Ubuntu 24.04)
docker compose up -d            # or: cargo build --release + systemd units
# RPC host: Caddy reverse proxy
#   rpc.example.org { reverse_proxy 127.0.0.1:8545 }
```
Point the website's API base at the RPC (`?rpc=https://rpc.example.org` or the "RPC endpoint" setting in the footer).
