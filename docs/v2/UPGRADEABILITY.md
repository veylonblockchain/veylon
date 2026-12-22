# Upgradeability with trust

> Status: testnet-v2 prototype. "Implemented" = code + tests in this repo; "spec" = design only.

## In plain language

People need two promises from a money network that must last decades:

* **"It can improve."** New features, faster proofs, new token types, new cryptography.
* **"It cannot be changed against me."** Nobody can print extra coins, take your coins, or
  rewrite what already happened.

Veylon splits the rules into two layers:

* A **small, fixed core** — the 1 billion VEY supply cap, the rule that only the owner of a coin
  can spend it, and the rule that history already accepted by the network stays accepted. There
  is no switch in the software that changes these. Changing them would need *every* node
  operator to install different software on purpose, and then it would simply be a different coin.
* **Upgradable modules** around the core — token standards, transaction types, smart-contract
  features, new cryptography. A module is added only when a public proposal (QIP) is written,
  the code is published, and most miners signal "yes" over a measuring window. Old modules keep
  working forever, so a token or contract made today is never broken by an upgrade.

There are **no admin keys**: no company, foundation, or developer (including us) holds a key that
can pause the chain, freeze coins, change balances or force an upgrade.

## Technical section

### 1. Layers

| Layer | Contents | How it can change |
|-------|----------|-------------------|
| **L0 immutable core** | supply cap (1 000 000 000 VEY, `State::verify_supply`, `/api/supply.invariant_ok`), spend authorisation (signature + nullifier), validity of all accepted blocks, emission formula, no-premine genesis | never by protocol; only a deliberate hard fork = a different chain |
| **L1 consensus modules** | PoW algorithms, difficulty rules, block size rule, allowed signature algorithms, checkpoints sunset | miner-signalled soft-fork-style deployment (tightening / adding) |
| **L2 standard modules** | VRC-1…7, oracle tx, key migration, WASM VM opcode sets | QIP + deployment; additive, versioned |
| **L3 off-chain** | wallet, explorer, SDKs, pools, Forge | anyone, any time — no consensus |

### 2. Activation mechanism (implemented)

* `veylon_state::POW_DEPLOYMENTS: (bit, name, target_version)` — BIP9-like.
* Miners set bit *b* in the header `version` signal field (`PowHeader::signals`).
* Per `signal_window` blocks: count ≥ `signal_threshold_pct` → `locked_in`; next window → `active`.
  Rules with `target_version > 0` raise `protocol_version` and from then on old-version headers
  are invalid (test `miner_signalling_activates_versioned_rules`). Feature flags (version 0)
  only enable a module (test `signalling_activates_new_signature_algorithm`).
* Status is visible at `/api/status.deployments` and `/api/modules`.
* **Defaults (decided, documented, owner may change):** 2016-block window (~8.4 h at 15 s),
  90 % threshold, timeout after 26 windows → `failed` (implemented; test
  `sunset_lifecycle_and_bip9_timeout`). Devnet uses a 10-block window.
* **Honest gap:** no minimum activation height yet.

### 3. Module registry (implemented, `veylon-types::modules`)

Each module = `(id, version)` with a stage: `Genesis` (live), `Deployable` (code ready, needs
activation) or `Spec`. Current registry: VRC-1 v1 (Genesis), VRC-7 v1 L2 commits (Genesis),
KEY-MIGRATE v1 (Genesis), SIG-SLH-DSA v1 and SIG-HYBRID v1 (Deployable), VRC-2/3/4/5/6, VM-WASM (Spec).

**Backward-compatibility guarantee:** an activated `(id, version)` is never removed or changed.
Fixes ship as `(id, version+1)`; assets created under v1 keep v1 semantics forever unless their
own holders/authority opt into a migration. Tx types and VM opcodes follow the same rule:
unknown future tx types are rejected by old nodes (so new types need a deployment), and old
types stay valid in new nodes.

### 4. Why soft-fork style

New modules only *add* restrictions/meaning to data that old rules would treat as invalid or
non-standard, so a non-upgraded node still follows the heaviest valid chain and never accepts
something the upgraded majority rejects. Where a change is not expressible as a soft fork (e.g.
the PoW algorithm byte meaning), the versioned `protocol_version` rule makes non-upgraded nodes
stop following clearly (they refuse new-version blocks) instead of silently diverging.

### 5. No admin keys — what exists instead

| Thing | Who controls it | Can it change rules? |
|-------|-----------------|----------------------|
| Early-phase checkpoint key (ML-DSA-65) | project, **testnet + early mainnet only, sunsets at a fixed height** | No: can only *refuse deep reorgs*; cannot create blocks, mint, or move coins. Documented in CONSENSUS_V2.md as a temporary trust assumption. |
| Release-manifest signing key | maintainers | No: only signs binaries; nodes never auto-install, users choose. |
| Seed lists / DNS seeds | anyone | No: hints only (PEX + peer book + addnode fallback). |
| Token authorities (VRC-1/4) | token issuer | Only for their own token, revocable to make it immutable. |
| AI advisory module | nobody | No keys: AI agents may file analyses/QIPs; activation is miner signalling only. |

### 6. Upgrade process (QIP)

1. Draft QIP (template in `qips/`, two-audience format) → public discussion.
2. Reference implementation + tests merged behind a deployment bit; status `Deployable`.
3. Release published (signed manifest). Miners/nodes upgrade voluntarily.
4. Signalling window → `locked_in` → `active`. Nodes that disagree can refuse to signal; if the
   threshold is not reached the module simply never activates.
