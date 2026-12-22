# HOLOGRAPHIC-CORE — configurable K-of-N erasure-coded archive (T6c)

`crates/veylon-storage` encodes a page or epoch into N fragments with systematic Reed-Solomon over GF(2^8)
(`reed-solomon-erasure`). ANY K fragments rebuild it exactly. Each fragment is committed by a domain-separated
BLAKE3 leaf in a Merkle tree whose root, together with all parameters and the payload digest, forms the
manifest id. A corrupted or substituted fragment is rejected before decoding. (K, N) can be set to anything with
1 ≤ K < N ≤ 256 via `encode(label, payload, data_shards = K, total_shards = N)`. The node config sets it with
`[storage] data_shards / total_shards` (node default 4-of-6).

## Muse spec test: 12-of-20, 8 carriers killed (`t6c_holographic_12_of_20_survives_8_dead_carriers`)

| Metric | Value |
|---|---|
| Page | 1,048,576 B (1 MiB, deterministic BLAKE3-XOF bytes) |
| Fragments | N = 20, K = 12, fragment 87,382 B |
| Stored bytes | 1,747,640 B, overhead 1.6667× (= 20/12) |
| Encode time | 7,131 µs (7.1 ms) |
| Failure patterns tested | 64 (first 8, last 8, data fragments 4–11, every other one, plus 60 pseudo-random sets), **8 carriers killed each time** |
| Rebuild time | avg 1,960 µs, max 4,234 µs |
| Result | 64 / 64 rebuilt **byte-for-byte identical**, BLAKE3 `e084527c97140d5d383e1beebc4f4c14cd5af42b996ea0d437966e5827891a00` |
| 9 carriers killed (11 left) | clean `NotEnoughShards { have: 11, need: 12 }` error |
| 7 killed + 1 surviving fragment corrupted | the corrupted fragment is rejected (index 10) and the rebuild is still identical |

Timings come from one run on the build box (release build) and vary with the machine and its load.

## Archive node + holographic epochs (T6d)

Archive nodes (`--archive`, default) keep 100 % of bodies (600 / 600 in the unit test, 91 / 91 in the e2e)
and keep archiving confirmed epochs into holographic fragments (`/api/storage`, P2P fragment serving and
`scripts/t6-holographic-chaos-test.sh`, unchanged). Pruned nodes archive an epoch long before its bodies leave
the keep window (6 confirmations vs N = 2048 blocks).

Command: `cargo test --release -p veylon-storage -- --nocapture t6c`
