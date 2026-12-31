# Binary peer encoding (`wire=1`): measurements

Measured 2026-12-31. Transport only: the chain rules do not change. A transaction id and a signature
are still computed over the same JSON, and the receiving node rebuilds that JSON byte for byte.
ML-DSA-65 stays the chain signature.

## What travels now

- Hex strings travel as raw bytes, field names as small numbers, repeated values once.
- A sender key the other node already knows travels as its 32-byte account id. A node that does not
  know the id answers "send the full key", and the sender does.
- Old nodes keep JSON. A node says it can read the binary form, and only then gets it.
- gzip is used on a binary message only when it saves at least 5 %. On real blocks it saves 0.6 % to
  2.4 %, so binary messages go without it. JSON to old nodes keeps gzip.

## Transfer (real ML-DSA-65 key 1,952 B and signature 3,309 B)

| bytes | JSON | JSON + gzip | binary |
|---|---|---|---|
| gossip message, sender key in full | 10,717 | 5,883 | 5,357 |
| gossip message, sender key known | 10,717 | 5,883 | **3,435** |
| the transaction alone, sender key known | 10,676 | 5,844 | **3,405** |

CPU for one message: gzip of the JSON 354 µs; binary encode 53 µs, decode 12 µs.

On mainnet the block still stores the full key with every transfer. Removing it from the chain is a
rule change (QIP-0042).

## Shielded transactions (mainnet)

| bytes | JSON | JSON + gzip | binary |
|---|---|---|---|
| shielded, block 48,724 | 146,284 | 79,712 | **73,088** |
| largest shielded so far, block 82,145 | 168,540 | 91,845 | **84,244** |
| unshield, block 29,804 | 139,665 | 76,142 | **69,783** |

## Blocks (mainnet)

| bytes | JSON | JSON + gzip | binary |
|---|---|---|---|
| block 48,724 (6 transactions) | 729,358 | 397,487 | **364,199** |
| 1,000 blocks from 48,700 (47 shielded) | 9,973,867 | 5,349,066 | **4,917,738** |
| 1,000 blocks from 116,700 (2 shielded) | 3,309,586 | 1,708,596 | **1,589,090** |

CPU for the 1,000 blocks from 48,700: gzip of the JSON 124 ms; binary encode 77 ms, decode 22 ms.

## Old and new nodes together (private lab chain)

A fresh node downloads and verifies 1,109 blocks (640 transfers, 12 shielded payments) from one other
node. "Old" is the released 3.0.40. Bytes are counted on the wire between the two nodes. Every run
ended on the same tip.

| source → new node | bytes to the new node | seconds, local | seconds, 8 Mbit/s link |
|---|---|---|---|
| old → old (before) | 12,450,920 | 12.6 | 25.5 |
| new → new (after) | **4,830,941** | 13.0 | **17.3** |
| old → new | 12,288,136 | 12.2 | 24.0 |
| new → old | 12,288,147 | 12.5 | 25.3 |

On a local link the time is block verification (about 11 s of CPU in every run), so the binary form
saves time only where the link is the limit.

## Public node before the release

Download from a public node over the internet (median of 5, gzip JSON):

| request | bytes on the wire | seconds |
|---|---|---|
| block 48,724 | 397,487 | 0.123 |
| 100 blocks from 48,700 | 1,734,073 | 0.780 |

The same two downloads in binary form are measured when public nodes run the release.

## Repeat the measurement

    cargo run --release -p veylon-node --example wire_bench -- http://127.0.0.1:9546 --blocks 48724,82145 --range 48700:1000
