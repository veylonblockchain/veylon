# Crypto-agility: built for a 50–100 year lifespan

> Status: testnet-v2 prototype, not audited. Honest labels below mark what is **implemented**,
> **deployable** (code + tests exist, needs miner activation), or **spec only**.

## In plain language

Cryptography gets old. An algorithm that is safe today might be weakened in 20 or 40 years by
new math, better computers, or a bug in how it was standardised. A chain that should last for
generations has to be able to **change its locks without changing who owns what**.

Veylon does three things about it:

1. **Every lock carries a label.** Every public key, signature, hash and proof starts with a
   small "algorithm ID". The network always knows which algorithm made something, so new ones
   can be added next to old ones. Nothing on chain is ever reinterpreted.
2. **New algorithms are switched on by miners, not by us.** When the community wants a new
   NIST-standard algorithm (for example the hash-based SLH-DSA, or Falcon / FN-DSA once it is
   final), it is proposed in a public QIP, shipped in node software, and becomes valid only when
   most miners signal support. There is no admin key that can do this.
3. **Your coins can move to a new lock before an old one is retired.** A *key-migration
   transaction* moves funds from an old key type to a new one. An old algorithm is only ever
   *sunset* after a long, announced migration window, and only by the same miner activation.

For very valuable wallets there is a **hybrid signature**: two post-quantum schemes from
different families of mathematics (lattice-based ML-DSA **and** hash-based SLH-DSA). An attacker
must break **both** to steal anything.

We never invent cryptography. Only NIST-standardised algorithms from reference/audited-track
open-source crates are used.

## Technical section

### 1. Algorithm IDs (`veylon-crypto::agility`)

Wire format of every tagged key / signature: `[alg_id: u8][algorithm bytes]`. IDs are permanent
and never reused. Unknown IDs are rejected (no guessing, no panics).

| ID | Algorithm | Kind | Standard | Status in this build |
|----|-----------|------|----------|----------------------|
| 0x01 | ML-DSA-65 | signature | FIPS 204 | **implemented, genesis** |
| 0x02 | SLH-DSA-SHAKE-128s | signature | FIPS 205 | **implemented, deployable** (bit 2) |
| 0x03 | FN-DSA-512 (Falcon) | signature | FIPS 206 draft | reserved, not implemented |
| 0x20 | Hybrid ML-DSA-65 + SLH-DSA-SHAKE-128s | signature | 204 + 205 | **implemented, deployable** (bit 3) |
| 0x40 | ML-KEM-768 | KEM | FIPS 203 | implemented, genesis |
| 0x41 | ML-KEM-1024 | KEM | FIPS 203 | reserved |
| 0x60 | BLAKE3 | hash | BLAKE3 spec | implemented, genesis |
| 0x61 | SHA3-256 | hash | FIPS 202 | reserved |
| 0x80 / 0x81 | qv-argon2id-cpu / qv-argon2d-gpu | PoW | RFC 9106 | implemented, genesis |
| 0xa0 | placeholder proof (UNSOUND) | proof | — | prototype only |
| 0xa1 | STARK v1 | proof | hash-based | reserved |

Crates: `fips204` (ML-DSA), `fips203` (ML-KEM), `fips205` (SLH-DSA), `blake3`. These are
pure-Rust implementations of the NIST standards; they have **not** had a formal third-party audit
we can cite, which is why an external audit is on the roadmap before mainnet.

**Transaction encoding (implemented):** every key/signature field of the testnet-v2 account
txs (`TokenCreate.creator_pk/sig`, `TokenTransfer.from_pk/sig`, `L2Commit.sequencer_pk/sig`,
`KeyMigrate`, and the bundle `binding_pk/binding_sig`) is verified by
`agility::verify_any` through `State::sig_ok`: it accepts a **tagged** blob `[id][bytes]` or the
**legacy untagged** ML-DSA-65 encoding (raw 1952-byte pk + 3309-byte sig = implicit ID 0x01,
valid forever for backward compatibility). Account id = BLAKE3 of the key bytes as encoded, so
pre-existing ML-DSA accounts keep their ids.

**Remaining gap (honest):** the one-time *binding* key that each wallet creates per bundle is
still ML-DSA-65. If ML-DSA-65 were ever retired, wallets must switch binding keys to SLH-DSA (a
wallet change only, consensus already accepts it), or switch to the STARK binding when the real
proof system lands. PoS testnet-v1 txs are unchanged.

### 2. Consensus policy (`State::alg_allowed`)

```
alg_allowed(id) = implemented(id) && (genesis(id) || deployment(id).status == "active")
verify_tagged(pk, msg, sig, |a| state.alg_allowed(a))
```

* Tags on key and signature must match (an ML-DSA sig cannot be presented under a hybrid key).
* Deployments are BIP9-like (`POW_DEPLOYMENTS`, `track_signals`): a header version bit is
  signalled; ≥ `signal_threshold_pct` of a `signal_window` → `locked_in` → `active` one window later.
  Feature-flag deployments have target version 0 and do not bump `protocol_version`.
* Test `veylon-chain::tests::signalling_activates_new_signature_algorithm`: SLH-DSA is refused before
  activation, accepted after; ML-DSA keeps working; the un-signalled hybrid and unimplemented
  FN-DSA stay refused.

### 3. Hybrid signatures

`HybridMlDsa65SlhDsa128s` public key = `mldsa_pk || slh_pk`, signature = `mldsa_sig || slh_sig`,
valid only if **both** verify over the same message and FIPS context string `Veylon/v0`.
Sub-keys are derived from one 32-byte seed with domain-separated BLAKE3 `derive_key`, so one
backup seed still restores the wallet. Tests: corrupting either half fails; truncated/garbage
input returns false.

Measured on the box (Intel Xeon, 8 vCPU, shared, while a 3-node devnet was mining in the
background; single thread, `cargo run --release -p veylon-crypto --example sigbench`):

| Scheme | pk bytes | sig bytes | keygen | sign | verify |
|--------|---------:|----------:|-------:|-----:|-------:|
| ML-DSA-65 | 1 953 | 3 310 | 0.33 ms | 0.49 ms | 0.14 ms |
| SLH-DSA-SHAKE-128s | 33 | 7 857 | 193 ms | 1.52 s | 1.6 ms |
| Hybrid | 1 985 | 11 166 | 210 ms | 1.55 s | 1.7 ms |

So: SLH-DSA verifies fast but **signing is slow (~1.5 s)** and signatures are 2.4× bigger.
Fine for cold storage / treasury accounts and fee-priced per byte; not a default for everyday
payments. The faster "f" parameter sets (bigger sigs, ~17 KB) are a possible future module.

### 4. Key-migration transaction (QIP-0012 — implemented, tested, used in the devnet script)

```
KeyMigrate { bundle /* pays the fee */, old_pk, new_pk /* tagged */, sig_old, sig_new }
sighash = bundle.sighash(chain, "key_migrate", token_extra(old_pk, H(new_pk)))
```

Consensus rules (`veylon-state`):
* both keys well-formed (`key_alg`), different algorithms, different account ids;
* the old account has not migrated before; the new key is not already part of a migration;
* the new algorithm must be **Active** (activated, not being sunset);
* the old algorithm must be Active or Migrating; if **Retired** the tx is refused with a pointer to
  the hash-based proof-of-ownership path (QIP-0013);
* `sig_old` and `sig_new` both verify over the same sighash (the second one proves the new key is
  really controlled, so a typo cannot lock funds).

Effects: all token balances of the old account move to the new one; token authority
(`creator`) and rollup sequencer rights move; `migrations[old] = new` is recorded. Afterwards the
old key can no longer sign token / L2 txs (refused: "account key was migrated"), and tokens sent
to the old account id are credited to the new one (old address books keep working).

Wallet: `veylon-wallet key-migrate --alg hybrid|slh-dsa` derives the new key from the same seed
(`account_key_from_wallet_seed`, domain `veylon.key.account.algXX.v1`), signs with both,
waits for confirmation and then signs with the new key (`WalletData.account_alg`). Shielded VEY
is not signature-locked (notes are owned via the note keys/proof), so it needs no migration tx.

Tests: `key_migration_moves_tokens_and_authority` (refused before activation, tagged hybrid
signature 11 166 B, balances/authority move, replay refused, old key refused, new key works,
transfer to old id redirected, supply invariant), `sunset_lifecycle_and_bip9_timeout`.
Devnet (`scripts/devnet-v2.sh`): miners signal bit 3 → hybrid active at height 20 → alice
migrates → sends DEMO with the hybrid key → all three nodes agree (`docs/v2/devnet-v2-latest-run.txt`).

### 5. Sunset procedure — technical defaults (chosen by the project lead; owner may change)

* **Activation:** BIP9-style, 2016-block window (~8.4 h at 15 s), 90 % threshold, timeout after
  26 windows (~9 days) → `failed` (`PowParams.signal_window / signal_threshold_pct /
  signal_timeout_windows`). A failed deployment never activates; a new QIP needs a new bit.
* **Algorithm lifecycle** (`State::alg_status`): `Disabled → Active → Migrating{until} → Retired`.
  * `Migrating`: sunset deployment (e.g. `sunset-mldsa65`, bit 4) is active; the algorithm still
    verifies for `sunset_migration_blocks` (default **3 years** = 6 311 520 blocks). Wallets must
    show a warning and offer one-click `key-migrate`.
  * `Retired`: direct signatures with it are refused by consensus. Coins/tokens still controlled
    only by it can be moved **only via a hash-based (STARK) proof of ownership** — e.g. proof of
    knowledge of the wallet seed that derived the key — never by the weak algorithm itself
    (QIP-0013; **not implemented yet**, it needs the real STARK prover).
  * A hybrid is retired as soon as **either** half is (conservative default).
* **History is never re-validated**: blocks accepted before retirement stay valid forever.
* Dev fee 0, staking off (unchanged).

### 6. Other primitives

* **KEM** (note encryption, P2P): each encrypted note carries its KEM ID in its version byte;
  ML-KEM-1024 can be added as a module. Old notes stay decryptable by old wallets.
* **Hashes**: commitment tree / nullifier hash function changes would be a new *tree*, not a
  rewrite — old notes migrate by spending. Hash IDs are reserved for this.
* **PoW**: the algorithm byte is already in every header (`header.algo`); new PoW algorithms are
  deployments as well.
* **Proofs**: proof bundles carry a proof-system ID; the placeholder (0xa0) must be replaced by
  a real STARK (0xa1) before any mainnet — see SECURITY_V2.md.
