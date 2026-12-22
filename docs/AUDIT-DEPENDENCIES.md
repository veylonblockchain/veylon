# Dependency audit (cargo-audit)

Run: 2026-12-12 (Europe/Sofia), `cargo-audit v0.23.0` (installed with `cargo install cargo-audit --locked`), RustSec advisory DB fetched at run time,
branch `feat/audit-p0-p2`, `Cargo.lock` with 469 crate dependencies. Command: `cargo audit`.

Result: **1 vulnerability, 8 warnings** (5 unmaintained/unsound, 3 yanked). No dependency was bumped in this change (no safe in-range fix exists; see each row).

## Vulnerability

| Crate | Version | Advisory | Path into Veylon | Impact on Veylon | Action |
|---|---|---|---|---|---|
| crypto-bigint | 0.5.5 | RUSTSEC-2026-0387: timing variability in operations meant to be constant-time (fixed in >= 0.7.6) | elliptic-curve 0.13 -> k256 0.13 -> alloy-eip7702 / revm 43 -> `veylon-evm` -> `veylon-wallet` (`evm-sim` developer tool) | Not in consensus, node, miner or key handling: Veylon signs with ML-DSA-65 / SLH-DSA, never secp256k1. The EVM sandbox only verifies public data (ecrecover precompile) on the developer's own machine, so no secret leaks through timing. | Track: needs revm/k256 releases on crypto-bigint 0.7; bump when available. Re-check before enabling any EVM feature on a public network (QIP-001). |

## Warnings

| Crate | Version | Advisory | Path | Note |
|---|---|---|---|---|
| lru | 0.7.8 | RUSTSEC-2026-0253 (unsound: `LruCache::pop()` panic safety; fixed in >= 0.18.2) | reed-solomon-erasure 6.0.0 -> veylon-storage -> veylon-node (T6 holographic archive) | Veylon code never calls `lru` directly; it is the internal inversion-matrix cache of reed-solomon-erasure. Fix needs a reed-solomon-erasure release on lru >= 0.18.2 or a switch of erasure-code crate (follow-up for T6). |
| chrono | 0.4.46 | RUSTSEC-2026-0543 (unmaintained) | transitive | No fixed version; informational. |
| derivative | 2.2.0 | RUSTSEC-2024-0388 (unmaintained) | transitive | No fixed version; informational. |
| instant | 0.1.13 | RUSTSEC-2024-0384 (unmaintained) | transitive | No fixed version; informational. |
| paste | 1.0.15 | RUSTSEC-2024-0436 (unmaintained) | transitive | No fixed version; informational. |
| serde, serde_core, serde_derive | 1.0.229 | yanked | direct + transitive | Yanked from crates.io; works but should move to the next published serde release in the next dependency refresh (needs a full test run). |

## Re-run
```bash
cargo install cargo-audit --locked   # once
cargo audit
```
`scripts/t12-preaudit-checks.sh` runs `cargo audit` when it is installed.
