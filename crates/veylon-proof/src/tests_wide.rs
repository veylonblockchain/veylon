//! QIP-0039: the 16-input scheme ("veylon-stark-v3-in16-rp128"). Same AIR as the 4-input scheme, so
//! these tests repeat the hostile cases of tests.rs for slots far beyond the old cap of 4, and check
//! that the two schemes cannot be mixed up.
use super::tests::fixture;
use super::*;
use crate::stark::StarkProofSystem as P4;
use crate::stark16::{self, Stark16ProofSystem as P16};
use veylon_crypto::hash::random32;
use veylon_crypto::note::{derive_rho, Note};
use veylon_crypto::rescue;

fn vals(n: usize) -> Vec<u64> {
    (0..n).map(|i| 1000 + i as u64).collect()
}

/// Outputs that exactly balance `ins` minus a fee of 5 (two outputs).
fn balanced(ins: &[u64]) -> (Vec<u64>, u64) {
    let total: u64 = ins.iter().sum();
    let fee = 5;
    let a = (total - fee) / 2;
    (vec![a, total - fee - a], fee)
}

fn rejected16(st: &Statement, r: Result<Vec<u8>, String>) -> bool {
    match r {
        Err(_) => true,
        Ok(p) => !P16.verify(st, &p),
    }
}

#[test]
fn wide_ids_and_caps() {
    assert_eq!(stark16::STARK_ID, "veylon-stark-v3-in16-rp128");
    assert_ne!(stark16::STARK_ID, crate::STARK_ID);
    assert_eq!(stark16::MAX_INPUTS, 16);
    assert_eq!(MAX_INPUTS_WIDE, 16);
    assert_eq!(stark16::TRACE_LEN, 16384);
    assert_eq!(crate::stark::TRACE_LEN, 4096);
}

#[test]
fn wide_honest_proofs_verify_for_1_5_8_16_inputs() {
    for n in [1usize, 5, 8, 16] {
        let ins = vals(n);
        let (outs, fee) = balanced(&ins);
        let (st, w, _) = fixture(&ins, &outs, fee, 0);
        let p = P16.prove(&st, &w).unwrap_or_else(|e| panic!("{n} inputs: {e}"));
        assert!(P16.verify(&st, &p), "{n} inputs did not verify");
        assert!(p.len() <= stark16::MAX_PROOF_BYTES, "{n} inputs: proof {} bytes", p.len());
        assert!(p.len() <= 128 * 1024, "state.rs accepts at most 128 KiB, proof is {}", p.len());
    }
}

#[test]
fn wide_16_inputs_4_outputs_with_public_out() {
    let ins = vals(16);
    let total: u64 = ins.iter().sum();
    let (st, w, _) = fixture(&ins, &[1000, 2000, 3000, 4000], 7, total - 10_000 - 7);
    let p = P16.prove(&st, &w).unwrap();
    assert!(P16.verify(&st, &p));
}

#[test]
fn wide_every_public_input_is_bound() {
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, w, _) = fixture(&ins, &outs, fee, 0);
    let p = P16.prove(&st, &w).unwrap();
    let mut s = st.clone();
    s.fee += 1;
    assert!(!P16.verify(&s, &p));
    let mut s = st.clone();
    s.binding_pk_hash = random32();
    assert!(!P16.verify(&s, &p));
    let mut s = st.clone();
    s.output_cms.swap(0, 1);
    assert!(!P16.verify(&s, &p));
    let mut s = st.clone();
    s.nullifiers.swap(3, 14); // order of nullifiers is bound
    assert!(!P16.verify(&s, &p));
    let mut s = st.clone();
    s.nullifiers.pop(); // dropping one input changes the statement
    assert!(!P16.verify(&s, &p));
    let mut s = st.clone();
    s.anchor = random32();
    assert!(!P16.verify(&s, &p));
}

#[test]
fn schemes_cannot_be_mixed() {
    // a 4-input proof is not a wide proof and the other way round, even for the same statement
    let (st, w, _) = fixture(&[100, 50, 30, 20], &[100, 95], 5, 0);
    let p4 = P4.prove(&st, &w).unwrap();
    let p16 = P16.prove(&st, &w).unwrap();
    assert!(P4.verify(&st, &p4) && P16.verify(&st, &p16));
    assert!(!P16.verify(&st, &p4), "a 4-input proof must not pass as a wide proof");
    assert!(!P4.verify(&st, &p16), "a wide proof must not pass as a 4-input proof");
    assert!(p16.len() > p4.len() - 20_000); // sanity: both are real STARK proofs
}

#[test]
fn caps_are_enforced_on_both_sides() {
    // 5 inputs: refused by the old scheme (relation cap), accepted by the wide one
    let ins = vals(5);
    let (outs, fee) = balanced(&ins);
    let (st, w, _) = fixture(&ins, &outs, fee, 0);
    assert!(P4.prove(&st, &w).is_err());
    assert!(P16.prove(&st, &w).is_ok());
    // 17 inputs: refused by the wide scheme, also when the relation check is bypassed
    let ins = vals(17);
    let (outs, fee) = balanced(&ins);
    let (st, w, _) = fixture(&ins, &outs, fee, 0);
    assert!(P16.prove(&st, &w).is_err());
    assert!(stark16::prove_unchecked(&st, &w).is_err());
    assert!(stark16::PubInputs::from_statement(&st).is_err());
    assert!(!P16.verify(&st, &[0u8; 64]));
}

#[test]
fn wide_adv_forged_note_in_a_late_slot_rejected() {
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, mut w, _) = fixture(&ins, &outs, fee, 0);
    // slot 15: a note that was never in the tree, claiming a huge value
    let fake = Note { value: 1_000_000_000, owner_tag: w.inputs[15].note.owner_tag, rho: random32(), r: random32() };
    w.inputs[15].note = fake.clone();
    let mut s = st.clone();
    s.nullifiers[15] = fake.nullifier(&w.inputs[15].nk);
    w.outputs[0].value += 1_000_000_000 - 1015;
    w.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    w.outputs[1].rho = derive_rho(&s.nullifiers[0], 1);
    s.output_cms = w.outputs.iter().map(|o| o.commitment()).collect();
    assert!(check_relation_cap(&s, &w, 16).is_err());
    assert!(rejected16(&s, stark16::prove_unchecked(&s, &w)));
}

#[test]
fn wide_adv_wrong_path_in_a_middle_slot_rejected() {
    let ins = vals(12);
    let (outs, fee) = balanced(&ins);
    let (st, w, _) = fixture(&ins, &outs, fee, 0);
    let mut w1 = w.clone();
    w1.inputs[9].path.siblings[17] = random32();
    assert!(rejected16(&st, stark16::prove_unchecked(&st, &w1)));
    let mut w2 = w.clone();
    w2.inputs[11].path.position ^= 4;
    assert!(rejected16(&st, stark16::prove_unchecked(&st, &w2)));
}

#[test]
fn wide_adv_someone_elses_note_in_one_slot_rejected() {
    // 15 of my notes plus one note I cannot spend (no ask for it)
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, mut w, _) = fixture(&ins, &outs, fee, 0);
    w.inputs[13].ask = random32();
    assert!(rejected16(&st, stark16::prove_unchecked(&st, &w)));
}

#[test]
fn wide_adv_value_imbalance_rejected() {
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, mut w, _) = fixture(&ins, &outs, fee, 0);
    let mut s = st.clone();
    w.outputs[0].value += 1; // one unit out of thin air
    s.output_cms = w.outputs.iter().map(|o| o.commitment()).collect();
    assert!(rejected16(&s, stark16::prove_unchecked(&s, &w)));
}

#[test]
fn wide_adv_forged_nullifier_in_a_late_slot_rejected() {
    // double-spend attempt: a real note under a fresh, unrelated nullifier
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, mut w, _) = fixture(&ins, &outs, fee, 0);
    let mut s = st.clone();
    s.nullifiers[10] = rescue::nullifier(&random32(), &random32());
    w.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    s.output_cms = w.outputs.iter().map(|o| o.commitment()).collect();
    assert!(rejected16(&s, stark16::prove_unchecked(&s, &w)));
}

#[test]
fn wide_adv_the_same_note_twice_rejected() {
    // 16 inputs that are one note listed 16 times would multiply its value by 16
    let (st0, w0, _) = fixture(&[1000], &[900], 100, 0);
    let mut w = w0.clone();
    w.inputs = vec![w0.inputs[0].clone(); 16];
    let mut s = st0.clone();
    s.nullifiers = vec![st0.nullifiers[0]; 16];
    w.outputs[0].value = 15_900;
    w.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    s.output_cms = vec![w.outputs[0].commitment()];
    assert!(check_relation_cap(&s, &w, 16).is_err());
    assert!(stark16::PubInputs::from_statement(&s).is_err(), "duplicate nullifiers must be refused");
    assert!(rejected16(&s, stark16::prove_unchecked(&s, &w)));
}

#[test]
fn wide_verifier_bit_flip_fuzz_sample() {
    let ins = vals(16);
    let (outs, fee) = balanced(&ins);
    let (st, w, _) = fixture(&ins, &outs, fee, 0);
    let p = P16.prove(&st, &w).unwrap();
    let n = if cfg!(debug_assertions) { 60 } else { 600 };
    let mut seed = random32();
    for i in 0..n {
        seed = veylon_crypto::hash::hash("fuzz", &[&seed]);
        let pos = (u64::from_le_bytes(seed[..8].try_into().unwrap()) as usize) % (p.len() * 8);
        let mut q = p.clone();
        q[pos / 8] ^= 1 << (pos % 8);
        assert!(!P16.verify(&st, &q), "flip {i} at bit {pos} accepted");
    }
    assert!(!P16.verify(&st, &p[..p.len() - 1]));
    let mut longer = p.clone();
    longer.push(0);
    assert!(!P16.verify(&st, &longer));
    assert!(!P16.verify(&st, &[]));
}
