//! Tests of the L2 rollup prototype: honest batch, proofs, replay, and hostile batches.
//! Run with --nocapture for the measured numbers (lines starting with "METRICS").
use super::*;
use veylon_crypto::hash::to_hex;
use veylon_crypto::mldsa::SigningKey;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32])
}
fn id(k: &SigningKey) -> H256 {
    account_id(&k.public_key())
}

fn rollup() -> u32 {
    7
}

#[test]
fn batch_transfers_withdrawals_proofs_and_replay() {
    let (a, b, c) = (key(1), key(2), key(3));
    let genesis = vec![(id(&a), 1_000_000u64), (id(&b), 500)];
    let mut st = RollupState::genesis(rollup(), &genesis);
    let root0 = st.root();
    assert_eq!(st.total_value(), 1_000_500);

    // batch 1: A pays B and withdraws part of its balance
    let t1 = RollupTx::transfer(rollup(), &a, id(&b), 250_000, 0);
    let t2 = RollupTx::withdraw(rollup(), &a, 100_000, 1);
    let blob1 = st.encode_batch(&[t1, t2]).unwrap();
    let s1 = st.apply_batch(&blob1).unwrap();
    assert_eq!(s1.txs_applied, 2);
    assert_eq!(st.height, 1);
    assert_eq!(st.account(&id(&a)), L2Account { balance: 650_000, nonce: 2 });
    assert_eq!(st.account(&id(&b)).balance, 250_500);
    assert_eq!(st.pending_withdrawals().len(), 1);
    assert_eq!(st.pending_withdrawals()[0].amount, 100_000);
    assert_eq!(st.total_value(), 1_000_500, "supply invariant after transfer + withdrawal");

    // proofs: every active account proof verifies against the state root; a lie does not
    for who in [&a, &b, &c] {
        let p = st.proof(&id(who));
        if st.account(&id(who)).balance > 0 || st.account(&id(who)).nonce > 0 {
            let p = p.expect("active account has a proof");
            assert!(p.verify(&s1.state_root), "proof must verify against the committed root");
            let mut lie = p.clone();
            lie.balance += 1;
            assert!(!lie.verify(&s1.state_root), "inflated balance must not verify");
            assert!(!p.verify(&root0), "old root must not accept a new-state proof");
        } else {
            assert!(p.is_none(), "inactive account has no leaf");
        }
    }
    // a proof serialises in JSON (what an RPC would return) and still verifies
    let pj = serde_json::to_string(&st.proof(&id(&b)).unwrap()).unwrap();
    let back: AccountProof = serde_json::from_str(&pj).unwrap();
    assert!(back.verify(&s1.state_root));

    // batch 2: B sends back, C (new account) receives
    let t3 = RollupTx::transfer(rollup(), &b, id(&c), 50_000, 0);
    let t4 = RollupTx::transfer(rollup(), &b, id(&a), 1_000, 1);
    let blob2 = st.encode_batch(&[t3, t4]).unwrap();
    let s2 = st.apply_batch(&blob2).unwrap();
    assert_eq!(s2.state_root, st.root());
    assert_eq!(st.account(&id(&c)).balance, 50_000);
    assert_eq!(st.account(&id(&b)).balance, 250_500 - 50_000 - 1_000);
    assert_eq!(st.total_value(), 1_000_500);

    // replay from genesis with the same blobs: a fresh node reaches exactly the same root
    let mut replay = RollupState::genesis(rollup(), &genesis);
    assert_eq!(replay.root(), root0);
    replay.apply_batch(&blob1).unwrap();
    replay.apply_batch(&blob2).unwrap();
    assert_eq!(replay.root(), s2.state_root, "replay must reach the same state root");
    assert_eq!(replay.account(&id(&a)), st.account(&id(&a)));

    // metrics
    let full = vec![RollupTx::transfer(rollup(), &a, id(&b), 1, 2)];
    let enc = st.encode_batch(&full).unwrap();
    println!("METRICS l2_batch_tx_bytes={} header_bytes={} max_txs_in_32KiB={} state_root={}",
        enc.len() - 27, 27, (L2_MAX_DATA - 27) / (enc.len() - 27), to_hex(&s2.state_root));
}

#[test]
fn hostile_batches_leave_state_untouched() {
    let (a, b) = (key(11), key(12));
    let genesis = vec![(id(&a), 1_000_000u64)];
    let base = RollupState::genesis(rollup(), &genesis);
    let root0 = base.root();

    let check = |bytes: &[u8], needle: &str| {
        let mut s = RollupState::genesis(rollup(), &genesis);
        let e = s.apply_batch(bytes).expect_err("hostile batch must be rejected");
        assert!(e.contains(needle), "error '{e}' should mention '{needle}'");
        assert_eq!(s.root(), root0, "rejected batch must not change state");
        assert_eq!(s.height, 0);
    };

    // 1. bad signature: change the amount after signing
    let mut tx = RollupTx::transfer(rollup(), &a, id(&b), 10, 0);
    tx.amount = 11;
    check(&base.encode_batch(&[tx]).unwrap(), "bad ML-DSA-65 signature");

    // 2. wrong rollup id: the same signed tx replayed under another rollup id
    let tx = RollupTx::transfer(rollup(), &a, id(&b), 10, 0);
    let other = Batch { rollup: rollup() + 1, prev_height: 0, l2_height: 1, txs: vec![tx.clone()] };
    check(&other.encode().unwrap(), "batch is for rollup");
    // the signature is bound to the rollup id: a tx signed for another rollup id does not verify here
    assert!(!RollupTx::transfer(rollup() + 1, &a, id(&b), 10, 0).verify(rollup()));
    assert!(tx.verify(rollup()));

    // 3. bad nonce
    check(&base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 10, 1)]).unwrap(), "bad nonce");

    // 4. overspend
    check(&base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 1_000_001, 0)]).unwrap(), "insufficient L2 balance");

    // 5. transfer to self
    check(&base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&a), 10, 0)]).unwrap(), "same account");

    // 6. zero amount
    check(&base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 0, 0)]).unwrap(), "amount must be above 0");

    // 7. double spend inside one batch: two txs with the same nonce
    let one = RollupTx::transfer(rollup(), &a, id(&b), 600_000, 0);
    check(&base.encode_batch(&[one.clone(), one]).unwrap(), "bad nonce");

    // 8. second tx overspends what the first left
    let one = RollupTx::transfer(rollup(), &a, id(&b), 600_000, 0);
    let two = RollupTx::transfer(rollup(), &a, id(&b), 500_000, 1);
    check(&base.encode_batch(&[one, two]).unwrap(), "insufficient L2 balance");

    // 9. wrong previous height (a batch made for height 1 offered at height 0) and skipped height
    let mut s = base.clone();
    let b1 = s.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 10, 0)]).unwrap();
    let b2 = { s.apply_batch(&b1).unwrap(); s.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 10, 1)]).unwrap() };
    check(&b2, "expects previous L2 height 1");
    let skip = Batch { rollup: rollup(), prev_height: 0, l2_height: 2, txs: vec![] };
    check(&skip.encode().unwrap(), "batch height must be 1");

    // 10. trailing bytes and a bad magic
    let good = base.encode_batch(&[]).unwrap();
    let mut trailing = good.clone();
    trailing.push(0);
    check(&trailing, "trailing bytes");
    let mut magic = good.clone();
    magic[0] = b'X';
    check(&magic, "not an L2 batch blob");
    let mut ver = good.clone();
    ver[4] = 9;
    check(&ver, "unsupported L2 batch version");
    check(&[1, 2, 3], "not an L2 batch blob");

    // 11. wrong kind in the encoded blob
    let mut raw = base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 10, 0)]).unwrap();
    raw[27] = 9;
    check(&raw, "unknown L2 transaction kind");

    // 12. bad public key length: rebuild the blob with a short key
    let mut short = Vec::new();
    short.extend_from_slice(L2_BATCH_MAGIC);
    short.push(L2_BATCH_VERSION);
    short.extend_from_slice(&rollup().to_le_bytes());
    short.extend_from_slice(&0u64.to_le_bytes());
    short.extend_from_slice(&1u64.to_le_bytes());
    short.extend_from_slice(&1u16.to_le_bytes());
    short.push(TX_TRANSFER);
    short.extend_from_slice(&id(&b));
    short.extend_from_slice(&10u64.to_le_bytes());
    short.extend_from_slice(&0u64.to_le_bytes());
    short.extend_from_slice(&8u16.to_le_bytes());
    short.extend_from_slice(&[0u8; 8]);
    short.extend_from_slice(&0u16.to_le_bytes());
    check(&short, "public key must be");

    // 13. cut short
    let good_tx = base.encode_batch(&[RollupTx::transfer(rollup(), &a, id(&b), 10, 0)]).unwrap();
    let cut = &good_tx[..good_tx.len() - 1];
    check(cut, "cut short");
}

#[test]
fn blob_size_is_bounded_by_l1_data_limit() {
    let a = key(21);
    let b = key(22);
    let st = RollupState::genesis(rollup(), &[(id(&a), 1_000_000)]);
    // find the most transfers that fit in one L2_MAX_DATA blob
    let mut fit = 0usize;
    let mut size = 0usize;
    for n in 1..=12 {
        let txs: Vec<RollupTx> = (0..n).map(|i| RollupTx::transfer(rollup(), &a, id(&b), 1, i as u64)).collect();
        match st.encode_batch(&txs) {
            Ok(blob) => {
                assert!(blob.len() <= L2_MAX_DATA);
                // every tx is ML-DSA-65 signed and verifies
                assert!(txs.iter().all(|t| t.verify(rollup())));
                fit = n;
                size = blob.len();
            }
            Err(e) => {
                assert!(e.contains("L1 data blob allows"), "unexpected error: {e}");
                break;
            }
        }
    }
    println!("METRICS l2_max_txs_per_l1_blob={fit} blob_bytes={size} l1_limit={L2_MAX_DATA}");
    assert_eq!(fit, 6, "6 ML-DSA-65 txs fit in 32 KiB, 7 do not");
    // decode(encode) roundtrip for the largest fitting batch
    let txs: Vec<RollupTx> = (0..fit).map(|i| RollupTx::transfer(rollup(), &a, id(&b), 1, i as u64)).collect();
    let blob = st.encode_batch(&txs).unwrap();
    let dec = Batch::decode(&blob).unwrap();
    assert_eq!(dec.txs, txs);
    // the largest fitting batch actually applies on a copy
    let mut s = st.clone();
    let sum = s.apply_batch(&blob).unwrap();
    assert_eq!(sum.txs_applied, fit);
    assert_eq!(s.account(&id(&a)).nonce, fit as u64);
    // an oversized blob is refused at decode
    let mut big = blob.clone();
    big.resize(L2_MAX_DATA + 1, 0);
    assert!(Batch::decode(&big).is_err());
}

#[test]
fn refund_reversal_removes_only_the_deposit_credit() {
    let (user, seq, other) = (key(11), key(12), key(13));
    let lock = [0xAB; 32];
    let mut st = RollupState::genesis(rollup(), &[(id(&seq), 1_000), (id(&user), 50)]);
    let dep = RollupTx::deposit(rollup(), &user, lock, 400, 0);
    let b1 = st.encode_batch(&[dep]).unwrap();
    st.apply_batch(&b1).unwrap();
    assert_eq!(st.account(&id(&user)), L2Account { balance: 450, nonce: 1 });
    assert_eq!(st.total_allocated, 1_450);
    assert_eq!(st.deposit_of(&lock), Some((id(&user), 400)));

    // the same lock cannot be credited twice
    let dup = RollupTx::deposit(rollup(), &user, lock, 400, 1);
    let b_dup = st.encode_batch(&[dup]).unwrap();
    assert!(st.clone().apply_batch(&b_dup).unwrap_err().contains("already credited"));

    // only the sequencer can sign a reversal, and the amount must match the credit
    let bad_signer = RollupTx::revoke_deposit(rollup(), &user, lock, 400, 1);
    let b_bad = Batch { rollup: rollup(), prev_height: st.height, l2_height: st.height + 1, txs: vec![bad_signer] }.encode().unwrap();
    assert!(st.clone().apply_batch(&b_bad).unwrap_err().contains("only the rollup sequencer"));
    let wrong_amt = RollupTx::revoke_deposit(rollup(), &seq, lock, 399, 0);
    let b_wa = st.encode_batch(&[wrong_amt]).unwrap();
    assert!(st.clone().apply_batch(&b_wa).unwrap_err().contains("does not match"));

    // honest reversal: user keeps the 50 that was already theirs, the 400 credit disappears,
    // the sequencer nonce moves, nothing negative and supply is back to 1,050
    let rev = RollupTx::revoke_deposit(rollup(), &seq, lock, 400, 0);
    let b2 = st.encode_batch(&[rev]).unwrap();
    st.apply_batch(&b2).unwrap();
    assert_eq!(st.account(&id(&user)), L2Account { balance: 50, nonce: 2 });
    assert_eq!(st.account(&id(&seq)), L2Account { balance: 1_000, nonce: 1 });
    assert_eq!(st.total_allocated, 1_050);
    assert_eq!(st.deposit_of(&lock), None);
    assert_eq!(st.revoked_count(), 1);
    assert_eq!(st.check_supply(), Ok(()));

    // replay on a fresh state reaches the same root
    let mut fresh = RollupState::genesis(rollup(), &[(id(&seq), 1_000), (id(&user), 50)]);
    fresh.apply_batch(&b1).unwrap();
    fresh.apply_batch(&b2).unwrap();
    assert_eq!(fresh.root(), st.root());

    // a revoked lock can neither be credited again nor revoked twice
    let re = RollupTx::deposit(rollup(), &user, lock, 400, 2);
    let b_re = st.encode_batch(&[re]).unwrap();
    assert!(st.clone().apply_batch(&b_re).unwrap_err().contains("already credited"));
    let rev2 = RollupTx::revoke_deposit(rollup(), &seq, lock, 400, 1);
    let b_r2 = st.encode_batch(&[rev2]).unwrap();
    assert!(st.clone().apply_batch(&b_r2).unwrap_err().contains("no open deposit"));

    // if the credited coins were already moved, the reversal is refused and the batch does not apply
    let mut moved = RollupState::genesis(rollup(), &[(id(&seq), 1_000)]);
    let b3 = moved.encode_batch(&[RollupTx::deposit(rollup(), &user, [0xCD; 32], 400, 0)]).unwrap();
    moved.apply_batch(&b3).unwrap();
    let t = RollupTx::transfer(rollup(), &user, id(&other), 100, 1);
    let b4 = moved.encode_batch(&[t]).unwrap();
    moved.apply_batch(&b4).unwrap();
    let r = RollupTx::revoke_deposit(rollup(), &seq, [0xCD; 32], 400, 0);
    let b5 = moved.encode_batch(&[r]).unwrap();
    let before = moved.root();
    assert!(moved.apply_batch(&b5).unwrap_err().contains("already moved"));
    assert_eq!(moved.root(), before, "a failed reversal leaves the state untouched");
}
