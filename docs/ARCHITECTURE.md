# Architecture

```mermaid
flowchart LR
  subgraph Users
    BW["Web wallet (browser)<br/>Rust→WASM: ML-DSA-65, ML-KEM-768,<br/>scan + tx build, keys in localStorage (AES-GCM)"]
    CLI["veylon-wallet CLI<br/>local keystore"]
    EXP["Explorer page<br/>(privacy-aware)"]
  end
  subgraph Public["Public RPC / full node (rpc0)"]
    API["REST /api/* + JSON-RPC /rpc<br/>CORS, rate limits"]
    FAU["Testnet faucet<br/>(genesis-funded wallet)"]
    WEB["Static website<br/>landing · explorer · wallet · guide · status"]
  end
  subgraph Validators["Validator processes (own config, data dir, P2P+RPC ports)"]
    V0["val0"] --- V1["val1"] --- V2["val2"] --- V3["val3"] --- V4["val4 (joined at epoch)"]
  end
  FN["Other full nodes<br/>(late joiners sync)"]
  BW -- HTTPS/HTTP JSON --> API
  CLI -- HTTP JSON --> API
  EXP --> API
  API --- FAU
  API --- WEB
  Public <-- "P2P gossip: proposals, votes, NewView, txs<br/>sync: /p2p/blocks, /p2p/block/hash" --> Validators
  FN <-- P2P --> Validators
  subgraph Node["Inside every node (veylon-node)"]
    direction TB
    P2P["p2p: tcp:// · ws:// · wss:// · nat://<br/>ML-DSA-65 signed hello, peer exchange,<br/>flooding gossip, fast sync"] --> ENG["engine: pacemaker, mempool"]
    ENG --> CONS["veylon-consensus: chained HotStuff,<br/>ML-DSA-65 QCs, lock/commit"]
    ENG --> ST["veylon-state: nullifiers, note tree, staking,<br/>rewards, slashing, governance, epochs"]
    ST --> PRF["veylon-proof: ShieldedProofSystem<br/>(placeholder today → STARK)"]
    ENG --> STORE["blocks.v2 (deflate log, last 2000 blocks in RAM) + safety.json"]
  end
  subgraph Gov["On-chain governance"]
    GP["GovPropose / GovVote (>2/3 stake)"] --> ACT["activation height → protocol_version++<br/>feature flags by version"]
  end
  ST --- Gov
```

## Transaction lifecycle
1. Wallet syncs via `/api/scan` (only heights with shielded outputs/nullifiers; falls back to full blocks), trial-decrypts outputs
   (ML-KEM-768) to find its notes, rebuilds the commitment tree.
2. Builds a `ShieldedBundle`: nullifiers of spent notes, new encrypted output notes, anchor, fee, proof (placeholder), one-time ML-DSA-65 binding signature.
3. `POST /api/submit` → node validates against speculative state → mempool → gossip to all peers.
4. Leader of the current view includes it in a proposal; replicas re-execute and vote (ML-DSA-65); next leader forms a QC.
5. After a 3-chain the block is committed: nullifiers inserted, commitments appended, fees paid; ~5–7 s end-to-end on the public testnet incl. proof build (pacemaker: block time while txs are pending, 60 s heartbeat when idle).

## Validator set & upgrades
- Active set per epoch: top stake among registered, non-jailed validators with ≥ min stake; set for epoch e+2 fixed at end of epoch e, so all
  nodes agree long before it is used. Consensus verifies each block/QC against the set for that block's height.
- NOTE (checked 2026-12-20, see docs/evidence/2026-12-20-governance-check.md): the stake-vote description above belongs to the older validator design. On the PoW chain (testnet and mainnet) `GovPropose`/`GovVote`/`Stake` are refused ("no staking/validators on the PoW chain"); rule changes are decided by miner signalling (BIP9 style, window 2,016 blocks, 90 % lock-in).
- Blocks carry `protocol_version`; state expects the version scheduled by governance; nodes whose binary is older stop with `UPGRADE REQUIRED`.

## Transports (since v0.1.1)
- `tcp://ip:port` — HTTP/1.1 per message (dedicated P2P port).
- `ws://…/p2p/ws`, `wss://…/p2p/ws` — one persistent, multiplexed, bidirectional WebSocket per peer, served on the same port as the API
  (works behind HTTPS-only PaaS; TLS terminated by the host).
- `nat://name` — node without inbound connectivity; it dials out and receives gossip over its own connection.
- Single-port mode: when no `p2p_listen` is configured, `/p2p/*` (HTTP and WebSocket) is mounted on the RPC port.
