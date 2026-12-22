# Anti-fork resilience

Status date: 2026-12-13. Applies to node and miner 2.3.0, apps 2.4.1. Consensus rules are unchanged.
No chain that relies on a network can be promised unforkable; the aim is that a split is noticed,
does not waste mining, and heals by itself.

## What happened on 13 December
A node lost its link to the public seed, kept mining alone to about height 4026, while the public chain
reached 1766 with more accumulated work (12,602,257). The blocks mined alone were orphaned. A second
problem made recovery worse: a heavier but much shorter chain was never downloaded, because block
requests started above the peer's height.

## Protection by item
| item | state | notes |
|---|---|---|
| Mining pauses when isolated, behind or forked | LIVE in 2.3.0 | [FINALITY.md](FINALITY.md) |
| Sync before mining; stale work is rejected | LIVE in 2.3.0 | templates and submissions are gated |
| Heavier chain taken on reconnect, also when shorter | LIVE in 2.3.0 | polled at start and on every new peer |
| Reorg limit 100 blocks, never silent beyond it | LIVE since genesis | node state `forked` |
| Signed checkpoints / stronger finality | DESIGN | needs a QIP and the owner's written decision |
| Orphaned blocks visible | LIVE in 2.3.0 | `/api/orphans`, Explorer. Wallet view of lost rewards: DESIGN |
| Health states in API, apps, Explorer | LIVE in 2.3.0 | `synced`, `syncing`, `isolated`, `forked` |
| Independent bootnodes (target 5 to 10) | 1 LIVE, 4 to 9 MISSING | needs hosts run by different operators |
| Address book, anchors, per-network outbound limits | LIVE | eclipse simulation in the test suite |
| HTTPS relay with curl fallback | LIVE | fixes `IncompleteRead` behind some proxies |
| Persistent relay retry queue and relay health metrics | DESIGN | |
| Tor / I2P transport | OFF | |
| Public status page separate from the Explorer | DESIGN | |
| Telegram alerts (seed down, partition, deep reorg) | OFF | no bot token is stored |

## Comparison with other chains
From general knowledge; not re-checked against current releases.

| chain | what it does about splits | adopt / adapt / reject for Veylon |
|---|---|---|
| Bitcoin | heaviest chain, no finality; refuses block templates while disconnected or in initial download; anchor and diverse outbound peers; several independent DNS seeds | adopt the template refusal, anchors and diversity; adopt several independent seeds (missing) |
| Ethereum | validator finality after about two epochs; validators hold back while syncing; checkpoint sync | adopt "no production while syncing"; adapt a fixed depth as the finality line; reject a validator finality gadget for now (consensus change) |
| Solana | fast optimistic confirmation; has had whole-network halts that needed a coordinated restart; restarting validators wait for enough of the network | adapt "see the network before producing"; reject halting the whole chain and a leader schedule |

## Drills
`tools/guard_drill.py` runs partition-and-heal, seed-kill, relay-kill and long-downtime restart with
real node binaries on one computer. Results are written to `results.json` with the date. A failed drill
stays open until it passes.

Last run: 2026-12-13, private devnet on one computer (not the public network, isolation limit 20 s).

| drill | result | measured |
|---|---|---|
| partition-and-heal | PASS 15:58 | isolation noticed in 20.0 s; 0 blocks mined while paused; 7 orphaned blocks; same chain 34.4 s after healing |
| seed-kill | PASS 16:09 | a new node joined through an ordinary node in 0.7 s (height 8) |
| relay-kill | PASS 16:25 | relay killed at height 36 of 295; node reported `isolated`; recovered 20.1 s after the relay returned |
| long-downtime restart | PASS 16:30 | restarted at height 8, network at 72; 0 blocks mined before contact; synced in 7.7 s |

Update drill (Windows, 2026-12-13): a running 2.4.1 install downloaded a signed test 2.4.2, swapped the
programs and restarted the running node with no action by the user (`tools/watch_swap_test.py`, 5/5).
