# QIP-0030: Holo-Apps — websites and web apps that live on the chain (L1 + L2 + L3 + L4)

**Status: DESIGN. Nothing in this file is built, nothing is active on any network.**
Dated 2026-12-21. Written after the owner asked for: (1) web apps and sites hosted on the blockchain,
(2) new technology other chains do not have, (3) lightning speed, (4) transactions near 0.000001 VEY or lower.
Activation order is always: test network, hostile tests, measured numbers, then the owner's written decision.
Genesis is never touched; every rule below would start at an activation height.

## What exists today (checked in the code, 2026-12-21)

| Piece | State |
|---|---|
| Site = owner-signed record over file hashes, 8 fragments, any 4 rebuild, 2 MB / 200 files | built, testnet only (`docs/VEY-NAMES.md`) |
| Gateway `/g/<name>.vey/`, browser extension, phone viewer, HoloGate in VeilOS | built, testnet; gateway fragment fix is code-only until the next release |
| Holographic K-of-N storage (`veylon-storage`) | built, tested (12-of-20, 8 carriers killed, 64/64 rebuilt) |
| Paid storage vault (QIP-0022) | design only, nobody can pay for storage today |
| Rollup types L2/L3 (`L2_FEE_PER_BYTE`, `L2Commit`) | stubs only (`docs/L2_L3_ROADMAP.md`) |
| `Params.min_fee` | 10,000 base units = 0.00001 VEY (1 VEY = 10^9 base units) |
| Sites with a server, database or login | **do not work** (static pages in a sandbox) |

Two honest consequences:

- Putting site bytes into L1 transactions is the wrong tool. The current data fee is
  1,000 base units per byte, so 2 MB would cost about 2 VEY. Bytes stay in holographic fragments;
  the chain keeps only small hashes and signatures.
- "Transaction near 0" and "storage is free" are different things. A transaction fee pays for a
  few hundred bytes of consensus work. Disk space for a site is rent and is priced separately (below).

## The four layers

```mermaid
flowchart TB
  subgraph L4["L4 Edge: visitors' devices (VeilOS, browser, phone)"]
    E1["verify every file against the chain root"]
    E2["serve verified fragments to neighbours (Edge Swarm)"]
    E3["local-first app state, instant, no fee"]
  end
  subgraph L3["L3 Cells: app logic"]
    C1["deterministic WASM function, fuel-metered"]
    C2["run by the nodes that hold the app's fragments"]
  end
  subgraph L2["L2: batching"]
    S1["Shared Anchor Epoch: thousands of app roots, one L1 tx"]
    S2["Hash-chain Fuel Meter: millions of micro-payments, two L1 txs"]
  end
  subgraph L1["L1: truth"]
    N1["names and owners"]
    N2["epoch roots, channel open/close, storage vault"]
  end
  E3 --> C1 --> S1 --> N2
  E1 --> N1
  S2 --> N2
```

| Layer | Job | Costs the user |
|---|---|---|
| L1 | who owns the name, one root per epoch, channel open/close, vault accounting | one small tx, about 0.000001 VEY target |
| L2 | pack many updates and many payments into one L1 tx | share of one tx: 0.000001 VEY / N |
| L3 | run app logic (functions) where the data already is | fuel in micro-units, paid through the meter |
| L4 | check, cache, serve, and keep local state on the visitor's device | nothing |

## The mechanisms (names are proposals until added to `MECHANISM-NAMES.md`)

### 1. HAP — Holo-App Package (L1 record + holographic bytes)
A site or app is one signed manifest: file hashes, entry file, version number that only goes up, list of
WASM modules, and a permission list (network: none, storage quota, "may ask the wallet to sign").
The owner's ML-DSA-65 signature covers it. A reader rebuilds from any 4 of 8 fragments and refuses any file
whose hash differs. The version rule stops a hostile node from serving an old, vulnerable version.
Built: the record + fragments (static). New: version rule, module list, permissions.

### 2. Origin per name — real apps, not only pages
Today every site is sandboxed with no storage and no network, so it cannot be an app. With one DNS
name per site (`<name>.<domain>`, wildcard record) each site gets its own browser origin, so a normal
app can use its own storage, while a strict CSP and the permission list still apply.
Limit: a free wildcard certificate covers one label (`*.domain`); and `.vey` itself is not an
internet domain, so only the `<name>.<domain>` route is visible in a normal browser without an extension.

### 3. SAE — Shared Anchor Epoch (L2)
Anyone may act as an aggregator. Each epoch it collects the owners' signed updates `(name, new_root, version)`,
builds one Merkle tree and posts **one** L1 transaction with the tree root and a bond. The batch data goes to
holographic storage. Any node can show that one entry is invalid (bad signature, old version) during a
challenge window; the aggregator loses its bond. Only hashes and ML-DSA signatures are involved, so it stays
post-quantum. Later a STARK proof (see `REAL-STARK-PLAN.md`) replaces the challenge window.
Cost: one L1 fee shared by N updates. At a floor of 1,000 base units: N = 1,000 gives 1 base unit
(0.000000001 VEY) per update; N = 100 gives 10 base units (0.00000001 VEY).

### 4. HFM — Hash-chain Fuel Meter (L2 payments)
The payer opens one channel (one L1 tx, deposit + the last element of a hash chain, signed once).
Each request or each unit of fuel is paid by revealing the next 32-byte hash preimage, with no signature
and no chain traffic. The node closes the channel with the last preimage (one L1 tx). Two L1 txs
at 1,000 base units cover any number of micro-payments: 10,000 requests cost 0.2 base units of chain
overhead each. Hash-based, so post-quantum.
Prior art: PayWord (Rivest and Shamir, 1996). The new part is using it as the meter for shard reads and Cells fuel
inside a post-quantum chain, with the deposit refund on expiry enforced by consensus.

### 5. Cells — app logic (L3)
A Cell is a deterministic WASM module in the HAP, with fuel limits and no clock, no network, no randomness except
a seed derived from the epoch. A call is run by the nodes that already hold the app's fragments (no data
movement). The caller accepts a result when M of K executors agree; any one executor can be challenged by
re-execution, and the loser's bond is cut. Cell state is a Merkle root that goes into SAE.
Open decision: WASM (small, fast, many languages) versus the EVM sandbox in QIP-001. Recommendation: WASM
for Cells, EVM stays for contract compatibility.

### 6. Edge Swarm (L4)
VeilOS desktops, browsers and phones that opened a site keep its verified fragments and hand them to the next visitor,
the same way every node is already an equal door. Reads then come from the nearest holder; the reader asks
8 holders and takes the first 4 answers (first-4-of-8 racing), which cuts the slow tail. Local-first
state (CRDT) makes every action instant; it settles into SAE later. Nothing from a peer is trusted without a hash check.

### 7. Calm fee — near zero when quiet, hard to spam
- Lower `min_fee` from 10,000 to 1,000 base units (0.000001 VEY) at an activation height, testnet first.
  The unit is 10^-9 VEY, so there is room down to 1 base unit later.
- A floor alone is weak. If live parameters equal the defaults (500 tx per block, 2 s blocks),
  filling every block costs 500 x 1,000 = 500,000 base units per block, about 21.6 VEY per day. So add a base fee that stays
  at the floor while blocks are under half full and rises step by step above that (EIP-1559-style), plus
  size-based fees for big transactions. Result: near zero normally, expensive only while someone floods.
- The L2 and L3 mechanisms above make the effective fee per action lower than the L1 floor.

## Fee table (all numbers are proposals; the arithmetic is exact)

| Action | Layer | Cost |
|---|---|---|
| Plain transfer, now | L1 | 10,000 base units = 0.00001 VEY |
| Plain transfer, target | L1 | 1,000 = 0.000001 VEY |
| Publish a new site version | L2 SAE | 1,000 / N; N = 1,000 gives 0.000000001 VEY |
| 10,000 micro-payments (reads, fuel) | L2 HFM | 2 tx = 2,000 base units in total |
| Disk rent for a 2 MB site, if QIP-0022 is accepted at 10 VEY / GiB / year | vault | about 0.0195 VEY per year |
| Disk rent for a 100,000-byte site, same price | vault | about 0.00093 VEY per year |
| Site bytes written into L1 data (`L2Commit`) | L1 | about 1 VEY per MB: **not used for sites** |

## Why this is different (said carefully)
Not checked against every project today; from general knowledge:

| Project | Hosts apps? | Pays | Quantum-safe | Gap this design aims at |
|---|---|---|---|---|
| Internet Computer | yes, canisters in consensus subnets | cycles | no | logic run on the holders of the data, no subnet |
| Arweave / permaweb | static, apps via AO | pay once | no | rent model, per-action micro-fee |
| Walrus Sites (Sui) | static | storage epochs | no | app logic, metering |
| IPFS + ENS | static | none built in | no | payment, version rule, chain-checked names |
| Filecoin | storage only | deals | no | serving and running apps |

Honest claim: each building block (erasure coding, optimistic batching, hash-chain payments, WASM) is known.
What is new is the combination on a post-quantum chain where every node already serves fragments, plus the
meter and anchor batching that push the effective cost below the L1 floor. We make no claim of being
"the first" in public text.

## Plan, one step at a time (testnet first)

| Step | What | Proof needed before the next |
|---|---|---|
| H1 | release the gateway fragment fix; Host-routing for `<name>.<domain>`; Cloudflare wildcard DNS (owner allowed) | real site opens by the live gateway on testnet |
| H2 | HAP v2: version rule, permission list; per-name origin | hostile tests: old version, wrong owner, bad hash |
| H3 | Calm fee on a test chain with a new genesis (the live testnet is not changed) | flood test: numbers for cost to saturate |
| H4 | HFM channel tx types + wallet + node | double-spend of a preimage, early close, expiry refund |
| H5 | SAE optimistic aggregator + challenge | invalid entry caught, bond cut, 1,000-update batch timing |
| H6 | Cells (WASM, fuel) with M-of-K execution | divergent executor caught; determinism test across Windows/Linux/ARM |
| H7 | Edge Swarm in VeilOS and the extension | cold and warm load times measured |
| H8 | STARK proof replaces the SAE challenge window | depends on `REAL-STARK-PLAN.md` |

## Not claimed until measured
Transactions per second, latency "lightning", the 0.000001 VEY target on mainnet, any size promise
(no "1 GB"), "permanent" storage, and any statement that the design is audited. Nothing here is externally audited.

## Needs the owner's written decision
1. Lowering `min_fee` on mainnet (and the activation height) after testnet proof.
2. The storage price (10 VEY / GiB / year is only the QIP-0022 proposal).
3. Any mainnet activation of H3 to H6.

## 11. Dynamic surcharge (calculated) and proposed values for the owner's decision

Status: design with calculated numbers. Nothing here is built, active or tested on any network. Numbers come from a small model (block time 2 s, 500 transactions per block, the current defaults in `Params::default`), not from measuring a running chain.

### 11.1 Why a surcharge is needed
At the calm fee of 1,000 base units (0.000001 VEY), filling every block for a whole day costs an attacker only 21.6 VEY (43,200 blocks x 500 tx x 1,000). That is too cheap to stop spam. The surcharge keeps normal use at the calm fee and makes a flood expensive within minutes.

### 11.2 The rule (proposed name: Calm Fee Governor)
- `fee = base_fee x m`, where `m` is a multiplier that starts at 1 and is stored in the block header (so every node computes the same value).
- Target: blocks 50% full (250 of 500 tx).
- After each block: `m = m x (1 + (fill - 0.5) / 8)`, so a full block raises it 6.25%, an empty block lowers it 6.25%. Limits: `1 <= m <= 1000`.
- Normal use (for example 10 tx/s = 4% full blocks) keeps `m = 1`: the user pays 0.000001 VEY.
- The surcharge part (`fee - base_fee`) is never burned. Proposed split: 50% to the block producer, 50% to the Genesis Treasury. The base part goes to the producer as today.

### 11.3 Calculated results
| Case | Result |
|---|---|
| Time for full blocks to reach 10x | 38 blocks, about 76 s |
| Time to reach the 1000x cap | 114 blocks, about 228 s |
| Fall back from 10x to 1x when blocks are empty | 36 blocks, about 71 s |
| Fall back from 1000x to 1x | 107 blocks, about 214 s |
| Highest fee per transaction at the cap | 1,000,000 base units = 0.001 VEY |
| Flood for 1 hour (blocks full all the time) | about 851 VEY, against 0.9 VEY without the surcharge |
| Flood for 1 day | about 21,551 VEY, against 21.6 VEY without the surcharge |

So a real user pays at most 0.001 VEY during an attack, while the attacker pays roughly 950 to 1,000 times more than without the surcharge. These are model numbers; the real effect must be measured in a flood test on a test chain (see 11.5).

### 11.4 Proposed values for the owner's written decision
The owner asked for adequate proposals for the three open decisions. These are proposals, not decisions.

1. **Lower `min_fee`.** From 10,000 to 1,000 base units (0.000001 VEY), together with the Calm Fee Governor above.
   - Not changed in genesis. A protocol upgrade with an activation height; mainnet activation height set at least 7 days of blocks after the release, so every node can update first.
   - Goes on a fresh test chain first. It moves to mainnet only after 11.5 passes and the owner writes "yes".
2. **Storage price.** Starting value 10 VEY per GiB per year of stored data, counted on the 2x erasure overhead (8 fragments, any 4 rebuild). Examples from the model:
   - 100,000-byte site: 0.0019 VEY per year.
   - 2 MB site: 0.039 VEY per year.
   - 1 GiB: 20 VEY per year.
   - Floor of 0.001 VEY per site per year, so that tiny sites cannot be used to spam the registry.
   - Rent is prepaid for 1 to 5 years. Proposed split: 80% to the nodes that hold the fragments (paid by epoch, see SAE), 20% to the Genesis Treasury. Nothing is burned.
   - This price is a starting value in VEY. It is not linked to any currency price. It is revised after real node costs are measured, and each change needs a QIP.
3. **Switching the rules on.** The code ships switched off (activation height = `u64::MAX`, as the DEX module does). Each part gets its own written decision, in this order: H3 calm fee and governor, H4 fuel channels, H5 Shared Anchor Epoch, H6 Cells. A part that has not passed its tests is not activated.

### 11.5 Tests that must pass before any mainnet decision
- Flood test on a test chain: multiplier reaches the cap in about 4 minutes, mempool stays bounded, normal transactions still go through at 0.001 VEY or less.
- Calm test: 10 tx/s for 1 hour keeps `m = 1`.
- Supply check after every block (`check_supply`) stays exact; no burn anywhere.
- Hostile test: a miner tries to stuff its own blocks to push `m` up or down. The result must show no profit for the miner.
- Two different nodes compute the same `m` for every block (replay of 10,000 blocks).

### 11.6 Honest limits
- The numbers above are from a model with default parameters. Real block times on mainnet may differ.
- A cap of 1000x is a choice; a bigger cap gives better protection and a worse worst-case user fee. It is part of the owner's decision.

### 11.7 Correction: mainnet really targets 10-second blocks
The live mainnet node reports `block_time_ms` 10,000 (not the 2 s of `Params::default` used in 11.3). The surcharge reacts per block, so in real time it is five times slower. Same model, 10 s blocks (capacity 50 tx/s):

| Case | 2 s blocks (11.3) | 10 s blocks (mainnet target) |
|---|---|---|
| Full blocks reach 10x | 76 s | 380 s (about 6 min) |
| Full blocks reach the 1000x cap | 228 s | 1,139 s (about 19 min) |
| 1000x back to 1x | 214 s | 1,070 s |
| Flood for 1 hour, with surcharge | 851 VEY | 131 VEY |
| Flood for 1 hour, without it | 0.9 VEY | 0.18 VEY |
| Flood for 1 day, with surcharge | 21,551 VEY | 4,271 VEY |
| Flood for 1 day, without it | 21.6 VEY | 4.32 VEY |

Consequence for the decision: with 10 s blocks a step of 1/8 is slow for a short burst. Proposal to test: step 1/4 (about 12.5% per full block), which halves the times above. The step is a test parameter, to be chosen from the flood test (11.5), not by this model.
