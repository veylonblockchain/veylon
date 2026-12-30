# Veylon (VEY)

A post-quantum, proof-of-work Layer 1 blockchain. Mainnet has been running since 12 December 2026.

> **Experimental software.** No independent external security audit has been done. Start with small amounts.

[Website](https://aegisai-sol.github.io/veylon-site/) ·
[Download](https://aegisai-sol.github.io/veylon-site/download.html) ·
[Explorer](https://aegisai-sol.github.io/veylon-site/explorer.html) ·
[Whitepaper](https://aegisai-sol.github.io/veylon-site/whitepaper.html)

## Basics

| | |
|---|---|
| Coin | VEY, 1,000,000,000 at most, all of it mined |
| Premine, token sale, developer fee | none |
| Consensus | proof of work (`qv-ram-v1`), 10 second block target |
| Signatures and encryption | ML-DSA-65, ML-KEM-768, BLAKE3 |
| Mainnet | `veylon-mainnet`, genesis `0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0` |
| Test network | `veylon-testnet-v3` (test coins have no value) |

## What runs where

**Live on mainnet**

- Payments, transparent and shielded. Shielded payments are experimental and **not fully zero-knowledge** yet: do not rely on them for secrecy.
- Mining alone, in the public pool, or in a private invite-only pool.
- `.vey` names.
- Tokens, swap pools and liquidity lock (since block 58,000). New, treat as high risk.
- Smart contracts (EVM). New.
- Protection against sudden hash-rate drops and deep chain rewrites.
- Chain history kept in 4-of-6 coded pieces. Few computers keep pieces so far, so this is not yet a guarantee.

**Test networks only**

- Network files and `.vey` websites.
- Staking.
- Layer 2.
- Cross-chain bridges (mainnet has no bridge committee, so bridges do not work there).
- Launchpad and market practice pages (read-only on mainnet).

**Not built yet**

- External security audit.
- macOS and iOS apps with a window (macOS has command line tools, iPhone uses the web wallet).
- Keeping history pieces on phones.

## Get it

Signed packages for Windows, Linux, macOS (command line) and Android are on the
[download page](https://aegisai-sol.github.io/veylon-site/download.html).
Each release has SHA-256 sums and an ML-DSA-65 signature. With a node you can check them yourself:

```bash
veylon-node release verify --file SHA256SUMS.txt
```

## Run a node

```bash
veylon-node init --network mainnet --dir my-node
veylon-node start --dir my-node
```

Mine with `veylon-miner` (see `veylon-miner --help`), or from the desktop app, the web wallet or a phone browser.

## Build from source

```bash
cargo build --release -p veylon-node -p veylon-miner -p veylon-wallet
```

## Layout

| Path | Content |
|---|---|
| `crates/veylon-node` | node, P2P, API, mining pool |
| `crates/veylon-chain`, `veylon-consensus`, `veylon-pow` | chain rules and proof of work |
| `crates/veylon-crypto` | hashing, signatures, encryption |
| `crates/veylon-wallet`, `veylon-miner` | command line wallet and miner |
| `crates/veylon-wasm`, `veylon-wasm-miner` | wallet and light miner for the browser |
| `website-v2` | website, web wallet, explorer |
| `docs`, `qips` | design notes and improvement proposals. Some describe older or test-only features; this page and the website say what is live. |
