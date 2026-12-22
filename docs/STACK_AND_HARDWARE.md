# Software stack & hardware requirements

## Software stack (what the prototype actually uses)

| Layer | Choice | Crate / tool (version) | Notes |
|---|---|---|---|
| Language | Rust stable | rustc 1.100.1 (edition 2021) | `rustup` toolchain |
| PQ signatures | ML-DSA-65 (FIPS 204) | `fips204` 0.5.0 | pure Rust; deterministic keygen from seed, hedged signing |
| PQ KEM (note encryption) | ML-KEM-768 (FIPS 203) | `fips203` 0.5.0 | |
| Hash | BLAKE3 | `blake3` 1.x | domain-separated; to be complemented by a STARK-friendly hash in-circuit |
| AEAD | ChaCha20-Poly1305 | `chacha20poly1305` 0.10 | symmetric, 256-bit key (PQ-acceptable) |
| STARK | winterfell | `winterfell` 0.13.1 | toy AIR only today |
| Serialization | JSON | `serde`, `serde_json` | TODO canonical binary encoding for hashing/wire |
| Config | TOML | `toml` 0.8 | |
| CLI | `clap` 4 | | |
| Networking | std TCP + minimal HTTP/1.1 (`veylon-net`); WebSocket P2P via `tungstenite` 0.26; TLS client `rustls` 0.23 + `aws-lc-rs` (offers X25519MLKEM768) + `webpki-roots` | — | TODO libp2p / app-layer PQ channel (see SECURITY.md) |
| Storage | append-only JSONL block log + in-memory state | — | TODO RocksDB (`rocksdb` 0.25) |
| Browser wallet | WebAssembly | `wasm-bindgen` 0.2.130, target `wasm32-unknown-unknown` | 700 KB .wasm |
| Website | static HTML/CSS/JS | — | served by the RPC node or any static host |
| Ops (optional) | Docker, docker-compose | | see `Dockerfile` |

Planned additions: `tokio` (async I/O), `libp2p`, `rocksdb`, `prometheus` metrics, `tracing`.

## Hardware (estimates — prototype has not been benchmarked under load)

| Role | CPU | RAM | Disk | Network | Notes |
|---|---|---|---|---|---|
| Validator (testnet) | 4 cores x86_64/ARM64 | 8 GB | 100 GB SSD | 100 Mbit/s, static IP, ports P2P open | must be online 24/7; keep key on encrypted disk |
| Validator (mainnet, with real STARK verification) | 8–16 cores | 32 GB | 1 TB NVMe | 1 Gbit/s | STARK verification and ML-DSA QC verification dominate CPU; final numbers after M4 benchmarks |
| Full / RPC node | 4 cores | 8–16 GB | 200 GB SSD | 100 Mbit/s | public RPC: put behind reverse proxy with TLS + rate limits |
| Wallet | any modern browser or laptop | 1 GB free | — | — | browser wallet needs WebAssembly + WebCrypto (HTTPS or localhost) |
| Prover (wallet side, after M4) | 4+ cores | 4–8 GB | — | — | STARK proving per tx may take seconds; mobile needs research/delegated proving |

Prototype measurements on the build box (8 vCPU, 15 GB RAM): 5 validators + 3 full nodes run comfortably; ~1 block/s; RSS per node
tens of MB; release build of whole workspace ≈ 1–2 min from scratch.
