# Veylon (VEY) — experimental post-quantum private L1

> **Status (2026-12): Veylon mainnet `veylon-mainnet` is a proof-of-work chain (PowNode, ML-DSA-65 + ML-KEM-768); shielded payments are on by default, transparent accounts also exist.**
> Private transfers use the Winterfell STARK proof `veylon-stark-v2-rp128`: sound, but **not zero-knowledge**. Not externally audited. Testnet coins have no value.
> The text below is the original design write-up; the HotStuff proof-of-stake parts describe the old testnet-1 only. Exchange integration: `docs/EXCHANGE-INTEGRATION.md`.

Veylon is an original layer-1 design that combines:
- **Shielded notes** (UTXO-style private balances; amounts, sender and receiver hidden) — consensus today uses the Winterfell STARK v2 proof system (hash-based, no trusted setup), which is **NOT zero-knowledge** and not externally audited; a zero-knowledge v3 prover exists in code but is not in consensus yet (needs a QIP / coordinated upgrade). Not private by default.
- **ML-DSA-65** (NIST FIPS 204) signatures for blocks, votes, staking and governance; **ML-KEM-768** (FIPS 203) for note encryption.
- **HotStuff BFT** proof-of-stake consensus: blocks only when there is work (plus a 60 s heartbeat when idle); measured on the public
  testnet: CLI private send incl. proof build + submit + 3-chain commit ≈ 6.7–7.4 s, faucet ≈ 5.1 s, browser send ≈ 8 s.
- **VEY**: fixed supply of **1,000,000,000**, distributed only via genesis allocation and staking rewards from a pre-allocated reserve.
- On-chain **governance upgrades** (>2/3 stake, activation height, "upgrade required" halt) and **epoch-based validator-set changes**.

## Public testnet (live, prototype)
- Website / wallet / explorer / API / faucet: **https://qv-rpc1-production.up.railway.app** (wallet: `/wallet.html`)
- Fallback RPC (validator #0): https://qv-val0-production.up.railway.app
- Validator #1: https://qv-val1-production.up.railway.app · static mirrors: https://aegisai-sol.github.io/quantaveil-site/ ,
  https://quantaveil-testnet.surge.sh/ , https://aegisai-sol.github.io/veylon-site/
- Validator #4 (Render): https://qv-val5-render.onrender.com
- Chain `quantaveil-public-testnet-1`: 5 validators on 3 hosts — Railway #0,#1 (37.5 % of stake), a separate machine #2,#3 (outbound-only, 37.5 %),
  Render #4 (25 %) — peering over `wss://`. **A Render outage is tolerated (tested); an outage of Railway or the box pauses the chain** (no data loss;
  it resumes when the host returns): ≥ 4 hosts with < 1/3 each are needed and no free 4th host exists (Hugging Face Docker Spaces need a paid plan).
  See `docs/DECENTRALIZATION.md`. All validator keys are held by one operator.

## What works today (demonstrated in `docs/DEMO_OUTPUT.md`)
- Independent node processes over TCP **or WebSocket (ws/wss, works behind HTTPS-only PaaS, outbound-only `nat://` nodes)**: bootnodes, ML-DSA-65-signed peer exchange, gossip, fast sync; stateless containers re-sync and resume voting safely.
- **Bounded resource use (v0.1.2):** idle-mode block production (heartbeat every 60 s when nothing is pending, normal block time as soon as
  a tx arrives), compact deflate-compressed block log (`blocks.v2`) with only the last 2,000 blocks in memory, pruning of consensus
  votes/blocks, automatic migration from the v0.1.0 `blocks.jsonl`, and a compact wallet scan API (`/api/scan`: only blocks that touch the
  shielded pool, no signatures — 114 KB instead of 28.7 MB for the first 1,050 public blocks).
- Private transfers with ML-KEM-encrypted notes, nullifiers, Merkle anchors; explorer shows "amounts: hidden".
- Staking, delegation, rewards, unbonding, double-sign slashing (5 %) + jailing, vesting accounts.
- Governance upgrade v1 → v2 with a feature flag; an outdated node halts with `UPGRADE REQUIRED`.
- Browser wallet: Rust compiled to WebAssembly, keys never leave the browser; one-click create + faucet; private send; stake.
- CLI wallet, JSON-RPC/REST API, explorer, faucet, supply invariant check (always exactly 1e9 VEY).

## What is a placeholder / missing
Real STARK circuit for the shielded relation (only a toy winterfell STARK demo exists), state DB + state root + snapshots (state is rebuilt
by replaying the block log on start), end-to-end encrypted P2P (today: TLS terminated by the hosting platform for `wss://`, plain `tcp://`/`ws://`
otherwise; messages are ML-DSA-signed), encrypted CLI keystore, smart contracts / L2 (type stubs only), audits, independent validator operators
and ≥ 3–4 independent hosts. See `docs/SECURITY.md`, `docs/PUBLIC_NETWORK.md`, `docs/DECENTRALIZATION.md`.

## Quick start (Linux/macOS)
```bash
./quickstart.sh            # installs Rust if needed, builds, starts a local testnet
# open http://127.0.0.1:8545/wallet.html  → "Create wallet & get 100 free test VEY"
scripts/demo.sh            # full scripted demo
scripts/stop.sh            # stop
```
Docker: `docker compose up --build` then open http://127.0.0.1:8545/ (local all-in-one testnet).
Join the public testnet with one container: see `docs/DEPLOY.md` / `docs/RUN_YOUR_OWN_NODE.md`.

## Repository layout
| Path | Content |
|---|---|
| `crates/veylon-crypto` | BLAKE3 hashing, ML-DSA-65, ML-KEM-768 + ChaCha20-Poly1305 note encryption, keys/addresses, Merkle tree |
| `crates/veylon-types` | Transactions, blocks, QCs, params, genesis, governance, L2 stubs |
| `crates/veylon-proof` | Proof-system interface, relation checker, placeholder proof, toy STARK demo |
| `crates/veylon-state` | State machine: shielded pool, staking, rewards, slashing, vesting, governance, epochs, supply invariant |
| `crates/veylon-consensus` | Chained HotStuff with ML-DSA-65 quorum certificates |
| `crates/veylon-net` | Minimal HTTP/1.1 server/client, multiplexed WebSocket P2P (ws/wss/nat), TLS client (rustls, X25519MLKEM768 offered) |
| `crates/veylon-node` | Node binary: P2P, engine (pacemaker with idle mode), compact block store, RPC (+ `/api/scan`), faucet, genesis builder |
| `crates/veylon-wallet-core`, `veylon-wallet`, `veylon-wasm` | Wallet library, CLI, browser WASM bindings |
| `website/` | Landing page, web wallet, explorer, guide, status |
| `scripts/`, `configs/`, `genesis/` | Testnet lifecycle scripts, config templates, genesis example |
| `deploy/` | Single-node container (env-configured), Railway/Render/Fly/HF Space files, public-testnet genesis, box validator launcher |
| `docs/` | Plan, architecture, security, tokenomics, operations, roadmap |

## Documentation
`docs/IMPLEMENTATION_PLAN.md` · `ARCHITECTURE.md` · `SECURITY.md` · `TOKENOMICS.md` (proposal) · `STACK_AND_HARDWARE.md` ·
`LAUNCH_AND_RUN.md` · `RUN_YOUR_OWN_NODE.md` · `WALLET_UX.md` · `USER_MANUAL.md` · `WEBSITE_AND_TOOLS.md` · `BUILDING_APPS.md` ·
`PUBLIC_NETWORK.md` · `DECENTRALIZATION.md` · `DEPLOY.md` · `MAINNET_PATH.md` · `L2_L3_ROADMAP.md` · `DEMO_OUTPUT.md`

## Tests
`cargo test --workspace` — crypto, types, proof (incl. STARK demo), consensus (safety/QC/equivocation), wallet-core integration tests
(private transfer, double-spend, tampering, staking/rewards/unstake/withdraw, slashing, governance, epoch validator join, compact scan ≡ full
blocks), block store (memory window, disk reads, torn-write recovery).
`node tests/web/wasm_e2e.mjs` — browser wallet engine against a live node. `node tests/web/browser_oneclick.mjs <url>` — real headless
Chrome one-click flow. `tests/web/failover_test.sh` — RPC failover. `scripts/ws-local-test.sh` — WebSocket-only network + stateless restart.

## License
Apache-2.0 (proposed; to be confirmed by the owner).
