# REAL-STARK-PLAN — making Veylon shielded proofs zero-knowledge (Muse audit Point 1)

Status: 2026-12-12. Branch `feat/zk-stark-p1`. **Testnet only.** Mainnet stays STOPPED and
`shielded_enabled: false` in mainnet genesis. Staking stays scaffold only.

## 1. Why Muse flagged v2 as "sound, not zero-knowledge"

`veylon-stark-v2-rp128` (crates/veylon-proof/src/stark.rs) is a Winterfell 0.13.1 STARK:
field p = 2^128 - 45*2^40 + 1, quadratic extension, BLAKE3 Merkle commitments, 28 queries,
blowup 16, 16 grinding bits, FRI folding 8, remainder degree <= 31. Trace 4096 x 18
(256 cycles x 16 rows; 6 Rescue-Prime state columns, 4 nibble bits, ACC, V, BAL, BIT,
4 registers). It enforces the full spend relation (membership, nullifier, ownership, opening,
rho, 64-bit ranges, balance). Conjectured security 127 bits (proven: 71 list-decoding, 41
unique-decoding, as reported by winterfell).

Winterfell 0.13.1 has **no zero-knowledge mode**: grep of winter-air/prover/verifier/fri/crypto
0.13.1 finds no ZK option, no trace randomizer rows, no masking polynomial for the composition
or DEEP polynomial, and `MerkleTree` hashes rows with no salt. A v2 proof reveals:

| Opened data | v2 leakage |
|---|---|
| 28 LDE trace rows + OOD frame at z, z*g | linear functionals of the witness-dependent trace; columns are mostly constrained (Rescue rounds, booleans), so the randomness is not "free" |
| Boolean columns (b0..b3, BIT) | only 1 bit of entropy per row: 4096 bits per column vs ~32 opened base-field elements x 128 bits = 4096 bits — information-theoretically the openings can determine the bit column (incl. value nibbles); a practical lattice/knapsack attack was NOT demonstrated |
| BAL column | partial sums (= total input value) entered the trace unmasked |
| Composition segments h_i(x_q), h_i(z) | unmasked nonlinear functions of the whole trace |
| FRI layers / remainder | unmasked linear functionals of the DEEP polynomial |
| Merkle sibling leaves | plain BLAKE3 hashes of unopened LDE rows |

## 2. Options compared

| Option | Version | PQ? | Setup | ZK | Audit status | Measured on this box |
|---|---|---|---|---|---|---|
| (a) Winterfell + ZK emulated inside the AIR (implemented: `veylon-stark-v3-zk`) | winterfell 0.13.1 | yes (hash-based) | transparent | HVZK sketch (see 3) | winterfell audit status not verified here; our AIR + masking: **not audited** | prove 442-615 ms, verify 5.7-7.8 ms, 70.5-72.0 KB, 127-bit conjectured |
| (a') v2 baseline (not ZK) | winterfell 0.13.1 | yes | transparent | no | same | prove 334-429 ms, verify 3.9-8.5 ms, 63.0-63.9 KB, 127-bit conjectured |
| (b) Plonky3 with hiding MMCS + randomized trace (`p3-uni-stark` zk / `HidingFriPcs`) | p3 0.x (pre-1.0 git/crates.io) | yes | transparent | native ZK path (trace randomization + hiding commitments + random FRI codeword) | Plonky3 has had external reviews of parts, ZK path still evolving; not audited for our use | NOT benchmarked here (requires porting the whole AIR; no number claimed) |
| (c1) Halo2 (IPA, Zcash Orchard) | halo2_proofs 0.3 | **no** (discrete log, Pallas/Vesta) | transparent | yes, mature | audited, in production (Orchard) | NOT benchmarked here |
| (c2) Groth16 (arkworks) | ark-groth16 0.4/0.5 | **no** (pairings) | trusted setup per circuit | yes | widely deployed | NOT benchmarked here |

Halo2 and Groth16 are rejected for Veylon: they are not post-quantum, which contradicts the
project's core claim. Groth16 also needs a trusted setup.

Published third-party figures for (b)/(c) are deliberately not copied here as "measured":
only numbers produced on this box are reported.

## 3. What v3 implements (crates/veylon-proof/src/stark_zk.rs, salted.rs)

Same circuit and relation as v2 (re-used column layout and Rescue-Prime schedule), trace
4096 x 24, proof id `veylon-stark-v3-zk` (v2 and v3 proofs are not interchangeable; tested).

1. **Free randomizer rows.** All constraints except the cycle wiring (whose selectors are
   already zero there) are multiplied by a public selector `act` (1 on rows 16..2639). The
   1472 padding rows (cycle 0 and cycles 165..255) are unconstrained and filled with fresh
   uniform field elements in every column (5 cells of row 2640 are pinned: BAL, which is
   asserted = fee + public_out, and the 4 registers). Balance assertions moved to rows 16 and
   2640. For distinct points x_1..x_k outside the trace domain, the matrix L_i(x_j) restricted to
   free rows is a scaled Cauchy matrix and therefore invertible, so any k <= 1400 evaluations of
   a column (28 query points, their next-row neighbours used by the composition, z, z*g, and the
   conjugates of the extension points) are uniform and independent of the witness.
2. **Composition masking.** Columns M1..M4 are uniform random; W = sum_k a_k^4 * M_k per row
   (a_k: public hash-derived periodic columns). The degree-5 constraint sum a_k^4 M_k - W
   contributes alpha * Q(M) to the composition, Q linear in 4*4096 random elements with degree
   <= 16380; the composition has 4 segments (asserted in tests), so Q can span the full segment
   space and the opened h_i(x_q), h_i(z) are masked.
3. **DEEP / FRI masking.** Column M0 is uniform and unconstrained; its DEEP terms add a uniform
   polynomial of degree <= n-2 to the FRI input, masking all FRI layer values and the remainder.
4. **Salted Merkle commitments.** leaf = BLAKE3(row digest || 32-byte OS-RNG salt); only salts of
   opened leaves are revealed (used for trace, composition and FRI layer trees). The pre-parse
   framing check was extended to the salted layout.
5. **Fresh randomness per proof**: same statement + witness twice gives different proofs.

### Exact honest assessment
- Masked: trace openings, OOD frame, composition segment openings, FRI layers/remainder, Merkle
  siblings; per-proof randomness. Measured: no witness bytes or witness field elements in proof
  bytes or in opened trace rows; opened witness-column cells are uniform-looking (bit density
  0.4967-0.4975 for amount=100 vs 0.4998-0.5019 for amount=999,999,999 over two runs; 0 of ~890 cells < 2^64 in every case);
  two proofs of the same witness share only the 37-byte public context prefix, payload byte-equal
  rate 0.3755% (uniform = 0.3906%), longest equal aligned run 2 bytes.
- Not native: winterfell 0.13.1 still has no ZK mode; the masking is emulated inside the AIR.
- The zero-knowledge argument is an honest-verifier statistical ZK **sketch** in the random-oracle
  model. Two steps rely on generic full-rank arguments that are not machine-checked: the rank of
  M -> Q(M) (composition mask) and the joint rank across the conjugate extension-field points.
  Statistical tests cannot prove ZK; they only rule out gross leakage.
- Public by design (not hidden): n_in, n_out, fee, public_out, nullifiers, anchor, output
  commitments, binding-key hash.
- Cost vs v2: about +30-40% prove time, +10-13% proof size, verify still under 10 ms.
- v3 is not yet wired into consensus (`veylon-state` still verifies v2 so that the live
  `veylon-testnet-v2` seeds do not fork). Double-spend protection is enforced at the chain layer
  (nullifier set), independent of the proof system, and its existing test passes.

## 4. Next steps
1. External review (T12) of the AIR, the masking construction and Rescue-Prime parameters.
2. Machine-check the two rank lemmas (small-n exhaustive check, then a written proof).
3. Versioned consensus switch on a NEW testnet (proof id v3), then a coordinated testnet-v2 upgrade.
4. In parallel, prototype the same relation in Plonky3 with its native ZK path and benchmark it on
   this box; pick the final system on measured numbers + audit status.
5. Mainnet: shielded stays OFF until ZK is externally audited.

## 5. Reproduce
```
cargo test --release -p veylon-proof -p veylon-chain        # 17 + 22 tests
cargo test --release -p veylon-proof zk_ -- --nocapture     # prints ZK-METRIC / ZK-REPORT lines
```
Box: shared Linux dev box, release build, single proof per measurement (timings vary +-30% with load).
