# Veylon Blockchain

Veylon is a proof-of-work blockchain with post-quantum signatures
(ML-DSA-65, FIPS 204) and post-quantum key exchange between nodes
(ML-KEM-768, FIPS 203). The native coin is **VEY** (1 VEY = 10^9 base units,
maximum supply 1,000,000,000 VEY, created only by mining).

This repository contains the Rust implementation: the node, the miner, the
wallet libraries, the shared crates, the desktop/Linux GUI apps and the
static web wallet / explorer that the node serves.

- Licence: [Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE))
- Current source version: **3.0.14**
- Website: <https://aegisai-sol.github.io/veylon-site/>
- Downloads and signed releases: <https://aegisai-sol.github.io/veylon-site/download.html>

## Honest status

| Area | Status |
|---|---|
| Mainnet (`veylon-mainnet`, 10 s blocks) | Live since 2026-12-12 |
| External security audit | **None yet.** Treat the code as unaudited. |
| Shielded transfers | The shielded proof is **not zero-knowledge** yet. Do not rely on it for privacy. |
| DEX ("Veylon Pools"), TokenLaunch, liquidity lock | Active on the public testnet only; dormant on mainnet |
| Layer 2 | Testnet only; refused on mainnet |
| Cross-chain bridge | Testnet only; no committees on mainnet |
| File storage / hosting | Testnet / design stage; no capacity or size is promised |
| Exchange listings, price | None. Nothing here is a statement about price, return or listing. |

Testnet coins (tVEY) have no value. Mainnet rules change only through a
written proposal (see [qips/](qips) and [docs/](docs)), testnet proof and an
explicit decision.

## Repository layout

| Path | What it is |
|---|---|
| `crates/` | Rust workspace: `veylon-node` (the node binary), `veylon-miner`, `veylon-wallet`, `veylon-wallet-core`, `veylon-crypto`, `veylon-chain`, `veylon-state`, `veylon-net`, `veylon-pow`, `veylon-evm`, ... |
| `apps/` | Desktop / Linux GUI app (separate Cargo workspace, `veylon-app`) |
| `website-v2/` | Static web wallet, explorer, DEX/launchpad UI and VeilOS; some of it is embedded into the node and the apps at build time |
| `genesis/`, `deploy/` | Genesis files and public network descriptors |
| `docs/`, `qips/` | Documentation and Veylon improvement proposals |
| `packaging/release/`, `scripts/` | Release assembly and verification tools |

## Build

Requirements: Rust (stable, 2021 edition; install with <https://rustup.rs>),
a C toolchain (`build-essential` on Debian/Ubuntu) and Git. Linux is the
reference platform; Windows (`x86_64-pc-windows-gnu`) also builds.

```bash
git clone https://github.com/veylonblockchain/veylon.git
cd veylon
cargo build --release --locked          # node, miner, wallet CLI -> target/release/
cargo test --workspace --locked         # unit and integration tests
```

`cargo test` links the optional GPU miner crate, so on Debian/Ubuntu also install
`ocl-icd-opencl-dev` first (`sudo apt install ocl-icd-opencl-dev`); the release
build itself does not need it. Verified on Ubuntu with Rust 1.100: release
build from a fresh clone about 7 minutes, 439 tests passed, 0 failed, 3 ignored.

The node binary is `target/release/veylon-node`.
`veylon-node --version` prints the version and the commit it was built from.

The GUI app is a separate workspace (it needs GTK/WebKit development
packages on Linux):

```bash
cd apps
cargo build --release --locked
```

## Run a node

```bash
# create a node folder (config, genesis, wallet key for mining payouts)
veylon-node init --network mainnet --dir ./veylon-data
# start it (syncs the chain, serves the local API and the web wallet)
veylon-node start --dir ./veylon-data
# optional: mine with the CPU (60 % of the CPU in this example)
veylon-node mine --dir ./veylon-data --threads 2 --cpu-percent 60 --algo cpu
# state of the node
veylon-node status --dir ./veylon-data
```

Use `--network testnet-v3` to try everything with worthless test coins first.
Back up the wallet key that `init` creates; nobody can restore it for you.
More detail: [docs/START-A-NODE.md](docs/START-A-NODE.md),
[docs/RUN_YOUR_OWN_NODE.md](docs/RUN_YOUR_OWN_NODE.md),
[docs/USER_MANUAL.md](docs/USER_MANUAL.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md), [Economics](docs/ECONOMICS.md), [Tokenomics](docs/TOKENOMICS.md)
- [Security notes](docs/SECURITY.md), [Decentralization](docs/DECENTRALIZATION.md)
- [Improvement proposals (QIPs)](docs)

## Releases and verification

Official binaries are published on the website and as GitHub Releases of the
website repository, with a SHA-256 list and an ML-DSA-65 signature
(`veylon-node release verify`, `veylon-node update-check`). Each release of
this source tree is tagged with the same version (`v3.0.14` for 3.0.14).
This repository starts with a fresh history: the first commit is the 3.0.14
source. Binaries built from it print the commit of this repository in
`veylon-node --version`; the signed 3.0.14 packages were built from the same
code in the maintainers' working tree.

## Security

Please report vulnerabilities privately through GitHub's "Report a
vulnerability" feature on this repository. See [docs/SECURITY.md](docs/SECURITY.md).

## Contributing

Issues and pull requests are welcome. Keep changes small, include tests, and
note that consensus-rule changes need a written proposal first.
