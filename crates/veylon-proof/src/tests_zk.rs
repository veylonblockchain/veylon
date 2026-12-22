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
