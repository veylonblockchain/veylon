use super::stark::*;
use super::*;
use veylon_crypto::hash::random32;
use veylon_crypto::note::{derive_rho, owner_tag, Note};
use veylon_crypto::rescue::{self, felts, Felt};
use veylon_crypto::tree::CommitmentTree;
use winterfell::math::FieldElement;

/// Honest fixture: a commitment tree with decoy notes plus the spender's input notes.
pub(crate) fn fixture(in_vals: &[u64], out_vals: &[u64], fee: u64, public_out: u64) -> (Statement, Witness, CommitmentTree) {
    let (ask, nk) = (random32(), random32());
    let tag = owner_tag(&ask, &nk);
    let mut tree = CommitmentTree::new();
    for _ in 0..3 {
        tree.append(Note { value: 5, owner_tag: random32(), rho: random32(), r: random32() }.commitment());
    }
    let notes: Vec<Note> = in_vals.iter().map(|v| Note { value: *v, owner_tag: tag, rho: random32(), r: random32() }).collect();
    let pos: Vec<u64> = notes.iter().map(|n| tree.append(n.commitment())).collect();
    tree.append(Note { value: 9, owner_tag: random32(), rho: random32(), r: random32() }.commitment());
    let inputs: Vec<InputWitness> =
        notes.iter().zip(&pos).map(|(n, p)| InputWitness { note: n.clone(), path: tree.path(*p).unwrap(), ask, nk }).collect();
    let nfs: Vec<_> = notes.iter().map(|n| n.nullifier(&nk)).collect();
    let outputs: Vec<Note> = out_vals
        .iter()
        .enumerate()
        .map(|(j, v)| Note { value: *v, owner_tag: random32(), rho: derive_rho(&nfs[0], j as u32), r: random32() })
        .collect();
    let st = Statement {
        anchor: tree.root(),
        nullifiers: nfs,
        output_cms: outputs.iter().map(|o| o.commitment()).collect(),
        fee,
        public_out,
        binding_pk_hash: random32(),
    };
    (st, Witness { inputs, outputs }, tree)
}

/// A forged proof is "rejected" if the prover refuses (debug builds validate the trace) or
/// the produced proof does not verify (release builds).
fn rejected(st: &Statement, r: Result<Vec<u8>, String>) -> bool {
    match r {
        Err(_) => true,
        Ok(p) => !StarkProofSystem.verify(st, &p),
    }
}

#[test]
fn check_relation_rejects_imbalance_and_wrong_owner() {
    let (st, w, _) = fixture(&[100], &[60, 30], 10, 0);
    assert!(check_relation(&st, &w).is_ok());
    let (st2, w2, _) = fixture(&[100], &[60, 31], 10, 0);
    assert!(check_relation(&st2, &w2).is_err());
    let mut w3 = w.clone();
    w3.inputs[0].ask = random32();
    assert!(check_relation(&st, &w3).is_err());
}

#[test]
fn stark_valid_proof_verifies_and_is_bound() {
    let (st, w, _) = fixture(&[100, 50], &[120, 20], 7, 3);
    let p = StarkProofSystem.prove(&st, &w).unwrap();
    assert!(StarkProofSystem.verify(&st, &p));
    assert!(p.len() <= MAX_PROOF_BYTES);
    // every public input is bound
    let mut s = st.clone();
    s.fee += 1;
    assert!(!StarkProofSystem.verify(&s, &p));
    let mut s = st.clone();
    s.binding_pk_hash = random32();
    assert!(!StarkProofSystem.verify(&s, &p));
    let mut s = st.clone();
    s.output_cms.swap(0, 1);
    assert!(!StarkProofSystem.verify(&s, &p));
}

#[test]
fn stark_shapes_1_in_0_out_and_4_in_4_out() {
    let (st, w, _) = fixture(&[42], &[], 2, 40);
    let p = StarkProofSystem.prove(&st, &w).unwrap();
    assert!(StarkProofSystem.verify(&st, &p));
    let (st, w, _) = fixture(&[10, 20, 30, 40], &[25, 25, 25, 24], 1, 0);
    let p = StarkProofSystem.prove(&st, &w).unwrap();
    assert!(StarkProofSystem.verify(&st, &p));
}

#[test]
fn adv_forged_note_not_in_tree_rejected() {
    // counterfeit: a note that was never appended, "proved" against the real anchor with
    // the real path of another leaf
    let (st, mut w, _) = fixture(&[100], &[90], 10, 0);
    let fake = Note { value: 1_000_000, owner_tag: w.inputs[0].note.owner_tag, rho: random32(), r: random32() };
    w.inputs[0].note = fake.clone();
    let mut s = st.clone();
    s.nullifiers = vec![fake.nullifier(&w.inputs[0].nk)];
    w.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    w.outputs[0].value = 999_990;
    s.output_cms = vec![w.outputs[0].commitment()];
    assert!(check_relation(&s, &w).is_err());
    assert!(rejected(&s, stark::prove_unchecked(&s, &w)));
}

#[test]
fn adv_wrong_path_or_anchor_rejected() {
    let (st, w, tree) = fixture(&[100], &[90], 10, 0);
    let mut w1 = w.clone();
    w1.inputs[0].path.siblings[5] = random32();
    assert!(rejected(&st, stark::prove_unchecked(&st, &w1)));
    let mut w2 = w.clone();
    w2.inputs[0].path.position ^= 1; // flip a direction bit
    assert!(rejected(&st, stark::prove_unchecked(&st, &w2)));
    let mut s = st.clone();
    let mut t2 = tree.clone();
    t2.append(random32());
    s.anchor = t2.root(); // a different (canonical) anchor
    assert!(rejected(&s, stark::prove_unchecked(&s, &w)));
}

#[test]
fn adv_wrong_ask_or_nk_rejected() {
    let (st, w, _) = fixture(&[100], &[90], 10, 0);
    let mut w1 = w.clone();
    w1.inputs[0].ask = random32(); // someone else's note: no ask
    assert!(rejected(&st, stark::prove_unchecked(&st, &w1)));
    let mut w2 = w.clone();
    w2.inputs[0].nk = random32();
    let mut s = st.clone();
    s.nullifiers = vec![w2.inputs[0].note.nullifier(&w2.inputs[0].nk)];
    w2.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    s.output_cms = vec![w2.outputs[0].commitment()];
    assert!(rejected(&s, stark::prove_unchecked(&s, &w2)));
}

#[test]
fn adv_forged_nullifier_rejected() {
    // double-spend attempt: the real note with a fresh, unrelated nullifier
    let (st, mut w, _) = fixture(&[100], &[90], 10, 0);
    let mut s = st.clone();
    s.nullifiers = vec![rescue::nullifier(&random32(), &random32())];
    w.outputs[0].rho = derive_rho(&s.nullifiers[0], 0);
    s.output_cms = vec![w.outputs[0].commitment()];
    assert!(rejected(&s, stark::prove_unchecked(&s, &w)));
}

#[test]
fn adv_output_rho_not_derived_rejected() {
    let (st, mut w, _) = fixture(&[100], &[90], 10, 0);
    let mut s = st.clone();
    w.outputs[0].rho = random32(); // faerie-gold attempt
    s.output_cms = vec![w.outputs[0].commitment()];
    assert!(rejected(&s, stark::prove_unchecked(&s, &w)));
}

#[test]
fn adv_value_imbalance_rejected() {
    let (st, mut w, _) = fixture(&[100], &[90], 10, 0);
    let mut s = st.clone();
    w.outputs[0].value = 91;
    s.output_cms = vec![w.outputs[0].commitment()];
    assert!(rejected(&s, stark::prove_unchecked(&s, &w)));
}

#[test]
fn adv_field_wraparound_rejected() {
    // output values p-1000 and 1090: balanced in the field, but not 64-bit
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
    assert!(rejected(&s, stark::prove_trace(pi, build_trace(&tw, 1, 2))));
}

#[test]
fn non_canonical_or_duplicate_public_inputs_rejected() {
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
fn stark_verifier_bit_flip_fuzz_sample() {
    let (st, w, _) = fixture(&[100], &[90], 10, 0);
    let p = StarkProofSystem.prove(&st, &w).unwrap();
    let n = if cfg!(debug_assertions) { 150 } else { 1500 };
    let mut seed = random32();
    for i in 0..n {
        seed = veylon_crypto::hash::hash("fuzz", &[&seed]);
        let pos = (u64::from_le_bytes(seed[..8].try_into().unwrap()) as usize) % (p.len() * 8);
        let mut q = p.clone();
        q[pos / 8] ^= 1 << (pos % 8);
        assert!(!StarkProofSystem.verify(&st, &q), "flip {i} at bit {pos} accepted");
    }
    assert!(!StarkProofSystem.verify(&st, &p[..p.len() - 1]));
    assert!(!StarkProofSystem.verify(&st, &[]));
}
