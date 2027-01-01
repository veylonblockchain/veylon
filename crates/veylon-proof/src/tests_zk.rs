//! Tests for the zero-knowledge proof system "veylon-stark-v3-zk" (testnet only).
use super::stark_zk::*;
use super::tests::fixture;
use super::*;
use std::time::Instant;
use veylon_crypto::hash::random32;
use veylon_crypto::rescue::{felts, Felt};
use winterfell::math::StarkField;
use winterfell::Proof;

fn felt_bytes(f: Felt) -> [u8; 16] {
    f.as_int().to_le_bytes()
}

/// Every witness secret of a fixture, as raw byte patterns that must never appear in a proof.
fn witness_patterns(w: &Witness) -> Vec<(String, Vec<u8>)> {
    let mut p = vec![];
    let mut add32 = |name: String, b: &[u8; 32]| {
        p.push((name.clone(), b.to_vec()));
        for (h, f) in felts(b).iter().enumerate() {
            p.push((format!("{name}.felt{h}"), felt_bytes(*f).to_vec()));
        }
    };
    for (i, inp) in w.inputs.iter().enumerate() {
        add32(format!("in{i}.ask"), &inp.ask);
        add32(format!("in{i}.nk"), &inp.nk);
        add32(format!("in{i}.rho"), &inp.note.rho);
        add32(format!("in{i}.r"), &inp.note.r);
        add32(format!("in{i}.owner_tag"), &inp.note.owner_tag);
        add32(format!("in{i}.cm"), &inp.note.commitment());
    }
    for (j, o) in w.outputs.iter().enumerate() {
        add32(format!("out{j}.r"), &o.r);
        add32(format!("out{j}.owner"), &o.owner_tag);
    }
    let mut vals: Vec<u64> = w.inputs.iter().map(|i| i.note.value).collect();
    vals.extend(w.outputs.iter().map(|o| o.value));
    for v in vals {
        if v >= 1 << 24 {
            p.push((format!("value {v} u64le"), v.to_le_bytes().to_vec()));
        }
        p.push((format!("value {v} felt"), felt_bytes(Felt::from(v)).to_vec()));
    }
    p
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// Opened main-trace rows (28 query positions x 24 columns).
fn opened_rows(proof: &[u8]) -> Vec<Vec<Felt>> {
    let p = Proof::from_bytes(proof).unwrap();
    let lde = p.context.lde_domain_size();
    let nq = p.num_unique_queries as usize;
    let q = p.trace_queries[0].clone();
    let (_mp, table) = q.parse::<Felt, Blake3H, crate::salted::SaltedMerkle>(lde, nq, TRACE_WIDTH).unwrap();
    table.rows().map(|r| r.to_vec()).collect()
}
type Blake3H = winterfell::crypto::hashers::Blake3_256<Felt>;

#[test]
fn zk_valid_proof_verifies_with_metrics() {
    let (st, w, _) = fixture(&[100, 50], &[120, 20], 7, 3);
    let t0 = Instant::now();
    let p = StarkZkProofSystem.prove(&st, &w).unwrap();
    let prove_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    assert!(StarkZkProofSystem.verify(&st, &p));
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let (conj, ldr, udr) = security_bits(&p).unwrap();
    println!("ZK-METRIC veylon-stark-v3-zk 2in/2out: prove_ms={prove_ms} verify_ms={verify_ms:.1} proof_bytes={} security_bits conjectured={conj} proven_ldr={ldr} proven_udr={udr}", p.len());
    let t2 = Instant::now();
    let p2 = StarkProofSystem.prove(&st, &w).unwrap();
    let v2_prove = t2.elapsed().as_millis();
    let t3 = Instant::now();
    assert!(StarkProofSystem.verify(&st, &p2));
    let v2_verify = t3.elapsed().as_secs_f64() * 1000.0;
    let (c2, l2, u2) = crate::stark::security_bits(&p2).unwrap();
    println!("ZK-METRIC veylon-stark-v2-rp128 2in/2out (not ZK): prove_ms={v2_prove} verify_ms={v2_verify:.1} proof_bytes={} security_bits conjectured={c2} proven_ldr={l2} proven_udr={u2}", p2.len());
    {
        use winterfell::{Air, TraceInfo};
        let air = TxAir::new(TraceInfo::new(TRACE_WIDTH, TRACE_LEN), PubInputs::from_statement(&st).unwrap(), proof_options());
        let segs = air.context().num_constraint_composition_columns();
        println!("ZK-METRIC composition segments={segs} (mask Q spans degree <= 16380 = 4*4096-4)");
        assert_eq!(segs, 4, "mask construction assumes 4 composition segments");
    }
    assert!(conj >= 100, "conjectured security below 100 bits");
    assert!(p.len() <= MAX_PROOF_BYTES);
    // versions are not interchangeable
    assert!(!StarkProofSystem.verify(&st, &p));
    assert!(!StarkZkProofSystem.verify(&st, &p2));
    // every public input is bound
    let mut s = st.clone();
    s.fee += 1;
    assert!(!StarkZkProofSystem.verify(&s, &p));
    let mut s = st.clone();
    s.binding_pk_hash = random32();
    assert!(!StarkZkProofSystem.verify(&s, &p));
}

#[test]
fn zk_corrupted_proof_bytes_fail() {
    let (st, w, _) = fixture(&[77], &[70], 7, 0);
    let p = StarkZkProofSystem.prove(&st, &w).unwrap();
    assert!(StarkZkProofSystem.verify(&st, &p));
    let step = (p.len() / 97).max(1);
    let mut n = 0;
    for pos in (0..p.len()).step_by(step) {
        let mut q = p.clone();
        q[pos] ^= 0x5a;
        assert!(!StarkZkProofSystem.verify(&st, &q), "corruption at byte {pos} accepted");
        n += 1;
    }
    assert!(!StarkZkProofSystem.verify(&st, &p[..p.len() - 1]));
    assert!(!StarkZkProofSystem.verify(&st, &[]));
    println!("ZK-METRIC corrupted proofs rejected: {n}/{n} (+truncated, +empty)");
}

#[test]
fn zk_forged_note_wrong_amount_tampered_commitment_fail() {
    // wrong amount: outputs exceed inputs (STARK must reject even without the wallet check)
    let (st, w, _) = fixture(&[100], &[60, 30], 10, 0);
    let mut w2 = w.clone();
    w2.outputs[0].value = 61;
    let mut st2 = st.clone();
    st2.output_cms[0] = w2.outputs[0].commitment();
    assert!(StarkZkProofSystem.prove(&st2, &w2).is_err(), "wallet check must refuse");
    let forged = prove_unchecked(&st2, &w2);
    assert!(forged.map(|p| !StarkZkProofSystem.verify(&st2, &p)).unwrap_or(true), "imbalanced proof accepted");
    // forged note: spender does not own the input (wrong ask)
    let mut w3 = w.clone();
    w3.inputs[0].ask = random32();
    let forged = prove_unchecked(&st, &w3);
    assert!(forged.map(|p| !StarkZkProofSystem.verify(&st, &p)).unwrap_or(true), "non-owner proof accepted");
    // forged note: value changed but path/commitment kept (commitment opening breaks)
    let mut w4 = w.clone();
    w4.inputs[0].note.value = 1_000_000;
    let forged = prove_unchecked(&st, &w4);
    assert!(forged.map(|p| !StarkZkProofSystem.verify(&st, &p)).unwrap_or(true), "forged input value accepted");
    // tampered public commitment against an honest proof
    let p = StarkZkProofSystem.prove(&st, &w).unwrap();
    let mut st5 = st.clone();
    st5.output_cms[1] = fixture(&[1], &[1], 0, 0).0.output_cms[0];
    assert!(!StarkZkProofSystem.verify(&st5, &p));
    let mut st6 = st.clone();
    st6.anchor = fixture(&[1], &[1], 0, 0).0.anchor;
    assert!(!StarkZkProofSystem.verify(&st6, &p));
}

/// Adversarial proof inspection / distinguishability.
#[test]
fn zk_adversarial_proof_inspection() {
    // 1. same statement + witness twice: fresh randomness, payload never repeats
    let (st, w, _) = fixture(&[999_999_999], &[999_999_000], 999, 0);
    let a = StarkZkProofSystem.prove(&st, &w).unwrap();
    let b = StarkZkProofSystem.prove(&st, &w).unwrap();
    assert!(StarkZkProofSystem.verify(&st, &a) && StarkZkProofSystem.verify(&st, &b));
    assert_ne!(a, b);
    let mut prefix = 0;
    while prefix < a.len().min(b.len()) && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let tail = a.len().min(b.len()) - prefix;
    let same = a[prefix..].iter().zip(&b[prefix..]).filter(|(x, y)| x == y).count();
    let rate = same as f64 / tail as f64;
    // longest identical aligned run after the public context prefix
    let (mut run, mut best) = (0, 0);
    for (x, y) in a[prefix..].iter().zip(&b[prefix..]) {
        run = if x == y { run + 1 } else { 0 };
        best = best.max(run);
    }
    println!("ZK-METRIC same-witness proofs: public context prefix {prefix} B identical (proof options + trace shape), payload {tail} B: byte-equal rate {:.4}% (uniform random = 0.3906%), longest equal aligned run {best} B", rate * 100.0);
    assert!(rate < 0.01, "payload not randomized");
    assert!(best < 16);
    // 2. raw witness never in proof bytes (amounts, keys, note preimage, felt encodings)
    for (name, pat) in witness_patterns(&w) {
        assert!(!contains(&a, &pat), "witness {name} appears in proof bytes");
    }
    // 3. opened trace rows contain no witness field element
    let wfelts: Vec<[u8; 16]> = witness_patterns(&w).into_iter().filter(|(_, p)| p.len() == 16).map(|(_, p)| p.try_into().unwrap()).collect();
    let rows = opened_rows(&a);
    for r in &rows {
        for f in r {
            assert!(!wfelts.contains(&felt_bytes(*f)), "opened trace cell equals a witness element");
        }
    }
    // 4. distinguishability: small vs huge amounts. Opened LDE values of the witness columns
    //    (value V, balance BAL, nibble bits, accumulator) must look uniform for both.
    let n = 4;
    let mut stats = vec![];
    for amount in [100u64, 999_999_999] {
        let (mut small, mut ones, mut bits, mut cells) = (0usize, 0u64, 0u64, 0usize);
        for _ in 0..n {
            let (st, w, _) = fixture(&[amount], &[amount - 1], 1, 0);
            let p = StarkZkProofSystem.prove(&st, &w).unwrap();
            for r in opened_rows(&p) {
                for cell in &r[6..14] {
                    let x = cell.as_int();
                    cells += 1;
                    if x < (1u128 << 64) {
                        small += 1;
                    }
                    ones += x.count_ones() as u64;
                    bits += 128;
                }
            }
        }
        let dens = ones as f64 / bits as f64;
        println!("ZK-METRIC amount={amount}: {n} proofs, {cells} opened witness-column cells, cells < 2^64: {small}, bit density {dens:.4} (uniform ~0.5)");
        assert_eq!(small, 0);
        assert!((dens - 0.5).abs() < 0.02);
        stats.push(dens);
    }
    assert!((stats[0] - stats[1]).abs() < 0.02);
    // 5. explicit report of what is and is not masked
    println!("ZK-REPORT masked: trace openings (1472 free randomizer rows/column, Cauchy full rank), composition segments (4 mask columns, alpha*Q), DEEP/FRI layers + remainder (mask column M0), Merkle leaves (32-byte salts), per-proof fresh OS randomness.");
    println!("ZK-REPORT NOT native in winterfell 0.13: no ZK option in Prover/verifier; masking is emulated inside the AIR. Formal HVZK proof is a sketch (docs/REAL-STARK-PLAN.md), not peer-reviewed; public inputs (n_in, n_out, fee, public_out, nullifiers, anchor, output cms) are public by design.");
}

/// The 16-input (QIP-0039) shape has its own zero-knowledge proof; measure it and attack it.
#[test]
fn zk16_wide_proof_metrics_and_forgeries() {
    use crate::stark_zk16::{self as z16, StarkZk16ProofSystem};
    let vals: Vec<u64> = (0..16).map(|i| 1_000 + i).collect();
    let total: u64 = vals.iter().sum();
    let (st, w, _) = fixture(&vals, &[total - 100, 90], 7, 3);
    let t0 = Instant::now();
    let p = StarkZk16ProofSystem.prove(&st, &w).unwrap();
    let prove_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    assert!(StarkZk16ProofSystem.verify(&st, &p));
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let (conj, ldr, udr) = z16::security_bits(&p).unwrap();
    println!("ZK-METRIC veylon-stark-v3-zk-in16 16in/2out: prove_ms={prove_ms} verify_ms={verify_ms:.1} proof_bytes={} security_bits conjectured={conj} proven_ldr={ldr} proven_udr={udr}", p.len());
    assert!(conj >= 127 && ldr >= 71);
    // not interchangeable with the 4-input systems
    assert!(!StarkZkProofSystem.verify(&st, &p));
    // an unbalanced transfer is refused by the proof itself
    let mut w2 = w.clone();
    w2.outputs[0].value += 1;
    let mut st2 = st.clone();
    st2.output_cms[0] = w2.outputs[0].commitment();
    let forged = z16::prove_unchecked(&st2, &w2);
    assert!(forged.map(|p| !StarkZk16ProofSystem.verify(&st2, &p)).unwrap_or(true), "imbalanced wide proof accepted");
    // the 16th input with a wrong key is refused
    let mut w3 = w.clone();
    w3.inputs[15].ask = random32();
    let forged = z16::prove_unchecked(&st, &w3);
    assert!(forged.map(|p| !StarkZk16ProofSystem.verify(&st, &p)).unwrap_or(true), "non-owner wide proof accepted");
    let mut q = p.clone();
    let mid = q.len() / 2;
    q[mid] ^= 1;
    assert!(!StarkZk16ProofSystem.verify(&st, &q));
}

/// Every attack the live (non-ZK) circuit is tested against, run against both ZK circuits, plus
/// attacks on the boundary between the checked rows and the random (unchecked) padding rows.
macro_rules! zk_attacks {
    ($name:ident, $m:ident, $sys:ident, $flips:expr) => {
        mod $name {
            use crate::tests::fixture;
            use crate::$m::*;
            use crate::*;
            use veylon_crypto::hash::random32;
            use veylon_crypto::note::{derive_rho, Note};
            use veylon_crypto::rescue::{self, felts, Felt};
            use winterfell::math::FieldElement;

            fn rejected(st: &Statement, r: Result<Vec<u8>, String>) -> bool {
                match r {
                    Err(_) => true,
                    Ok(p) => !$sys.verify(st, &p),
                }
            }

            #[test]
            fn forged_note_path_anchor_keys_nullifier_rho_and_imbalance() {
                let (st, w, tree) = fixture(&[100], &[90], 10, 0);
                assert!(!rejected(&st, prove_unchecked(&st, &w)), "the honest proof must pass");
                // a note that was never appended, against the real anchor and another leaf's path
                let mut f = w.clone();
                let fake = Note { value: 1_000_000, owner_tag: f.inputs[0].note.owner_tag, rho: random32(), r: random32() };
                f.inputs[0].note = fake.clone();
                let mut s = st.clone();
                s.nullifiers = vec![fake.nullifier(&f.inputs[0].nk)];
                f.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
                f.outputs[0].value = 999_990;
                s.output_cms = vec![f.outputs[0].commitment()];
                assert!(rejected(&s, prove_unchecked(&s, &f)), "forged note");
                // wrong sibling, wrong direction bit, wrong anchor
                let mut f = w.clone();
                f.inputs[0].path.siblings[5] = random32();
                assert!(rejected(&st, prove_unchecked(&st, &f)), "wrong sibling");
                let mut f = w.clone();
                f.inputs[0].path.position ^= 1;
                assert!(rejected(&st, prove_unchecked(&st, &f)), "wrong direction");
                let mut s = st.clone();
                let mut t2 = tree.clone();
                t2.append(random32());
                s.anchor = t2.root();
                assert!(rejected(&s, prove_unchecked(&s, &w)), "wrong anchor");
                // someone else's note
                let mut f = w.clone();
                f.inputs[0].ask = random32();
                assert!(rejected(&st, prove_unchecked(&st, &f)), "wrong ask");
                let mut f = w.clone();
                f.inputs[0].nk = random32();
                let mut s = st.clone();
                s.nullifiers = vec![f.inputs[0].note.nullifier(&f.inputs[0].nk)];
                f.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
                s.output_cms = vec![f.outputs[0].commitment()];
                assert!(rejected(&s, prove_unchecked(&s, &f)), "wrong nk");
                // double spend with a fresh nullifier
                let mut f = w.clone();
                let mut s = st.clone();
                s.nullifiers = vec![rescue::nullifier(&random32(), &random32())];
                f.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
                s.output_cms = vec![f.outputs[0].commitment()];
                assert!(rejected(&s, prove_unchecked(&s, &f)), "forged nullifier");
                // output rho not derived from the first nullifier
                let mut f = w.clone();
                let mut s = st.clone();
                f.outputs[0].rho = random32();
                s.output_cms = vec![f.outputs[0].commitment()];
                assert!(rejected(&s, prove_unchecked(&s, &f)), "free output rho");
                // one unit more out than in
                let mut f = w.clone();
                let mut s = st.clone();
                f.outputs[0].value = 91;
                s.output_cms = vec![f.outputs[0].commitment()];
                assert!(rejected(&s, prove_unchecked(&s, &f)), "imbalance");
            }

            #[test]
            fn field_wraparound_and_bad_public_inputs() {
                // outputs p-1000 and 1090: balanced in the field, but not 64-bit
                let (st, w, _) = fixture(&[100], &[50, 50], 10, 0);
                let pi = PubInputs::from_statement(&st).unwrap();
                let mut tw = trace_witness(&w, pi.nfs[0]);
                tw.outs[0].value = -Felt::from(1000u64);
                tw.outs[0].range_src = 7;
                tw.outs[1].value = Felt::from(1090u64);
                tw.outs[1].range_src = 1090;
                let mut s = st.clone();
                let o = |slot: &OutSlot, j: u32| {
                    let rho = felts(&derive_rho(&st.nullifiers[0], j));
                    let inner = rescue::inner_elems(slot.owner, rho, slot.r);
                    let mut x = [slot.value, inner[0], inner[1], Felt::ZERO, Felt::new(rescue::DOMAIN_NOTE_CM), Felt::ZERO];
                    rescue::permute(&mut x);
                    rescue::digest_to_bytes(&[x[0], x[1]])
                };
                s.output_cms = vec![o(&tw.outs[0], 0), o(&tw.outs[1], 1)];
                let pi = PubInputs::from_statement(&s).unwrap();
                assert!(rejected(&s, prove_trace(pi, build_trace(&tw, 1, 2))), "wraparound");
                let (st, _, _) = fixture(&[100, 5], &[95], 10, 0);
                let mut s = st.clone();
                s.anchor = [0xff; 32];
                assert!(PubInputs::from_statement(&s).is_err());
                let mut s = st.clone();
                s.nullifiers[1] = s.nullifiers[0];
                assert!(PubInputs::from_statement(&s).is_err());
                let mut s = st.clone();
                s.output_cms[0] = [0xff; 32];
                assert!(PubInputs::from_statement(&s).is_err());
            }

            #[test]
            fn checked_rows_are_enforced_to_both_ends_and_padding_is_free() {
                let (st, w, _) = fixture(&[100], &[60, 30], 10, 0);
                let pi = PubInputs::from_statement(&st).unwrap();
                let tw = trace_witness(&w, pi.nfs[0]);
                let tamper = |col: usize, row: usize| {
                    let mut t = build_trace(&tw, pi.n_in, pi.n_out);
                    let v = winterfell::Trace::main_segment(&t).get(col, row);
                    t.set(col, row, v + Felt::ONE);
                    rejected(&st, prove_trace(pi.clone(), t))
                };
                // state, balance (col 12) and a key register (col 14) at the first and last checked rows
                for (col, row) in [(0, 17), (12, 17), (14, 17), (0, ACTIVE_END - 2), (12, ACTIVE_END - 1), (14, ACTIVE_END - 1), (12, ACTIVE_END)] {
                    assert!(tamper(col, row), "cell ({col},{row}) is not enforced");
                }
                // the padding rows only hide the witness: changing them changes nothing
                for (col, row) in [(0, 3), (12, 3), (0, ACTIVE_END + 5), (TRACE_WIDTH - 12, TRACE_LEN - 1)] {
                    assert!(!tamper(col, row), "padding cell ({col},{row}) is constrained");
                }
            }

            #[test]
            fn random_bit_flips_are_refused() {
                let (st, w, _) = fixture(&[100], &[90], 10, 0);
                let p = $sys.prove(&st, &w).unwrap();
                let n = if cfg!(debug_assertions) { 60 } else { $flips };
                let mut seed = random32();
                for i in 0..n {
                    seed = veylon_crypto::hash::hash("fuzz", &[&seed]);
                    let pos = (u64::from_le_bytes(seed[..8].try_into().unwrap()) as usize) % (p.len() * 8);
                    let mut q = p.clone();
                    q[pos / 8] ^= 1 << (pos % 8);
                    assert!(!$sys.verify(&st, &q), "flip {i} at bit {pos} accepted");
                }
                assert!(!$sys.verify(&st, &p[..p.len() - 1]));
                assert!(!$sys.verify(&st, &[]));
            }
        }
    };
}
zk_attacks!(attacks_narrow, stark_zk, StarkZkProofSystem, 1500);
zk_attacks!(attacks_wide, stark_zk16, StarkZk16ProofSystem, 800);
