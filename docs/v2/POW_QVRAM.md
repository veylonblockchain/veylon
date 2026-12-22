# QV-RAM v1 — "Proof of RAM" + state-bound mining

> Status: implemented in testnet-v2 code (`veylon-pow::ram`, `veylon-chain`, `veylon-node`, `veylon-gpu`),
> used by the local devnet. **Not audited, not yet run on a public network.** Measurements below
> are from one shared 8-vCPU Intel Xeon cloud box (no GPU).

## In plain language

Mining Veylon means repeatedly looking things up in a big table (2 GB) held in the
computer's memory. Each lookup tells you where the *next* lookup is, so you can't skip ahead or
do them all at once; you have to wait for memory each time. Ordinary PCs, laptops and servers
wait for memory about equally long, so a huge datacenter or a special chip doesn't get the giant
per-device advantage it gets with Bitcoin's SHA-256.

Every few lookups the miner also has to read a random entry from the chain's own record of
coins (the list of "note commitments"). Only a computer that keeps the blockchain data can do
that, so **mining means running a real node**, which helps keep the network spread out.

Checking someone else's block needs only 256 MB and takes a few milliseconds, so a Raspberry Pi
or a phone can verify blocks without the 2 GB table.

Both CPUs and GPUs can mine it (there is one algorithm, not separate CPU and GPU ones). A
GPU version of the mining code exists and gives exactly the same results as the CPU version.

## Technical section

### Algorithm (`crates/veylon-pow/src/ram.rs`)

Only BLAKE3 (keyed mode, XOF) is used as a primitive; QV-RAM is a *work function*, not new
cryptography.

| Step | Definition (mainnet parameters) |
|------|-------------------------------|
| Epoch seed | hash of the block at `seed_height(h) = floor((h-65)/2048)*2048` (genesis for the first epoch), i.e. seeds change every 2048 blocks (~8.5 h) with a 64-block lag |
| Cache (light mode) | 256 MiB = 4 Mi items of 64 B: `c0 = H(seed)`, `ci = H(c(i-1))`, then 3 data-dependent passes `ci = H(c(i-1) xor c[c(i-1)[0] mod n])` |
| Dataset (fast mode) | 2 GiB = 32 Mi items: `item(i) = H(i ‖ c[i])` followed by 8 rounds `m = H(m xor c[m[r] mod n])` |
| Hash | `s = H_hash(pre_hash ‖ nonce)` (64 B); 2048 times: `idx = (s[k&7] xor rotl(s[(k+3)&7],23)) & mask`; `s = mix(s, dataset[idx])` (xor, multiply by an odd constant, rotate; every lane depends on its neighbour); every 16th step also mix `state[s1 mod len]`; result `H_final(s)` (32 B) |
| Target | first 16 bytes big-endian ≤ 2^128 / difficulty (unchanged) |
| State view | note commitments (in block/tx order) of every block up to `state_height(h) = floor((h-65)/64)*64` on the block's own branch |

One algorithm (header `algo = 0`, `qv-ram-v1`), one LWMA difficulty, work = difficulty. The
legacy dual-Argon2 prototype is still selectable (`veylon-node pow-genesis --pow argon2`) for
comparison and old tests.

Fork safety: the seed block and state view are looked up **on the block's own branch**
(`PowChain::ancestor_at`, `state_view`), so side branches and reorgs verify correctly (test
`qvram_reorg_uses_branch_state_view`). Views are cached per state epoch and extended
incrementally; light caches for the last 2 seeds are kept.

### Measurements (box: Intel Xeon, 8 vCPU, shared, `veylon-pow --example rambench`, `veylon-node bench`)

| What | Result |
|------|--------|
| cache build (256 MiB, 1 thread) | 4.2 s per epoch |
| dataset build (2 GiB, 8 threads) | 14.0 s per epoch (miners only) |
| fast-mode mining, 1 thread | **1 353 H/s** (739 µs/hash) |
| fast-mode mining, 8 threads | **12 619 H/s** (1 577 H/s/thread: near-linear) |
| same walk with a 1 MiB dataset that fits in L2 | 19 258 H/s/thread (52 µs/hash) |
| light-mode verification (256 MiB) | **5.3 ms per block** (Raspberry Pi / phones: not measured yet; expect several times slower, still well under a second) |
| peak RSS while mining | 2.39 GB |
| devnet sizes (4 MiB cache / 64 MiB dataset / 512 reads) | 11 360 H/s/thread, light verify 0.63 ms, dataset 0.24 s |
| OpenCL kernel on PoCL (OpenCL running on this CPU), mainnet sizes | 9 459 H/s (no GPU hardware available) |

What this shows: with the real dataset each hash takes 14× longer than the same instructions
with an L2-resident table, so **~93 % of the time is spent waiting for DRAM** (≈ 360 ns per
dependent access, including TLB misses). 8 threads use only ~1.6 GB/s of memory bandwidth, far
below the DRAM limit, so throughput per thread is latency-bound, not bandwidth-bound.

### GPU path (`crates/veylon-gpu`, OpenCL via the `ocl` crate)

* Kernel `qvram.cl`: BLAKE3 single-block compression + the same walk; dataset in device memory.
* Test `opencl_kernel_matches_cpu_reference`: 256 nonces bit-identical to the CPU reference,
  including with an empty state view; `search` results satisfy `meets()`.
* **Honest limits:** verified only on PoCL (CPU OpenCL); no GPU hardware was available, so real
  GPU hashrates are **not measured**. It is not yet wired into `veylon-node` (linking OpenCL into the
  node would make it depend on GPU drivers); it ships in the standalone Veylon Miner (next
  item). No CUDA kernel.

### Attack analysis (honest)

| Attack | Effect | Mitigation / residual risk |
|--------|--------|----------------------------|
| **GPUs** | A GPU hides latency by running tens of thousands of walks at once; throughput is then limited by memory *bandwidth* (≈ 10× a desktop's). Expect GPUs to be **several times faster per device** than CPUs, though far less than for SHA-256/Ethash-light algorithms. | Not eliminated. This is the same trade-off Ethash made; RandomX goes further by making the work a random CPU program. Possible v2 module: random-program mixing (needs a QIP and its own audit). |
| **ASIC** | Needs ≥ 2 GiB of fast DRAM per hashing unit plus BLAKE3; the speed-up is bounded by DRAM latency/bandwidth, not logic. | Raises cost; does not make ASICs impossible. Parameters (size, reads) can be raised by miner-activated upgrade. |
| **Light-mode mining** (no dataset) | Each read costs 9 BLAKE3 calls instead of one DRAM access: ~5 ms/hash vs 0.7 ms (~7× slower). | Intended: mining without the 2 GiB table does not pay. |
| **TMTO** (store part of the dataset) | Missing items are recomputed from the cache (9 hashes) — the cache itself must be stored (256 MiB). | Same trade-off as RandomX; quantified above. |
| **State binding without a node** | The state view is public data (≈ 32 B per note ever created). Anyone can download it and mine without validating blocks; a pool can ship it to its miners. Early in the chain the view is small (fits in CPU cache) and adds no burden. | **Binds mining to holding chain data, not to validating it.** Honest claim: "mining requires the chain's commitment list", not "requires a full node". Burden grows with usage (1 M notes = 32 MB, 100 M notes = 3.2 GB). |
| **Stale/fake state view** | Changing one commitment changes the hash (test `light_and_full_agree_and_state_binds`); a block mined with a wrong/empty view is rejected (test `qvram_chain_state_bound_and_epochs`). | — |
| **Seed grinding** | The seed block is 65–2112 blocks deep; grinding it means re-mining that deep. | Same as RandomX. |
| **Verification DoS** | Each invalid header costs a verifier ~5 ms (light mode). | Headers are checked for difficulty/timestamp/parent before PoW; peers sending invalid PoW are scored/banned (P2P hardening item). |
| **51 % hashrate** | As with every PoW chain. | Early-phase signed checkpoints (sunset), emergency difficulty escalation, recommended confirmations; see CONSENSUS_V2.md. |

### Prior work (no novelty claim without verification)

* Cache/dataset/light-vs-fast structure follows **RandomX** (Monero, 256 MiB cache / 2080 MiB dataset)
  and **Ethash/Dagger-Hashimoto** (DAG with dependent reads).
* Mining that requires random reads of the chain's own data resembles **Permacoin**
  (Miller et al., IEEE S&P 2014) and **Arweave SPoRA** (random chunks of the stored "weave").
* What we have not found elsewhere is the specific combination of a shielded-note commitment
  list as the state input of a RAM-latency PoW in a post-quantum privacy chain; we do **not**
  claim it is novel until a proper literature review is done.

### Parameters and how they change

`PowParams.ram` (genesis): `cache_mib 256, dataset_mib 2048, item_rounds 8, accesses 2048,
state_every 16, epoch_blocks 2048, epoch_lag 64, state_epoch 64, state_lag 64`. Changes are
consensus upgrades (QIP + miner activation). Devnet: `RamParams::devnet()` (4 MiB / 64 MiB /
512 reads, epochs of 64 blocks).
