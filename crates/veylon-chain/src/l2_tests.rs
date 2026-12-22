//! L2 rollup v1 anchored on a real mined L1 chain (devnet-flex): the sequencer wallet sends
//! `Tx::L2Commit` with the encoded batch as the data blob; the chain stores the root and the blob
//! hash; a fresh L2 replayed from the blob on L1 reaches exactly the stored root.
use super::*;
use std::time::Instant;
use veylon_crypto::hash::{from_hex32, hash, to_hex};
use veylon_crypto::keys::Address;
use veylon_crypto::mldsa::SigningKey;
use veylon_l2rollup::*;
use veylon_types::{CompactBlock, L2_FEE_PER_BYTE};
use veylon_wallet_core::Wallet;

const CHAIN: &str = "veylon-devnet-flex";
const ROLLUP: u32 = 1;

fn pp() -> PowParams {
    PowParams {
        target_block_ms: 1_000,
        lwma_window: 10,
        initial_difficulty: [2, 2],
        cpu_mem_kib: 8,
        cpu_passes: 1,
        gpu_mem_kib: 8,
        gpu_passes: 1,
        emission_divisor: 1_000_000,
        slow_start_blocks: 0,
        signal_window: 4,
        signal_threshold_pct: 75,
        max_reorg_depth: 20,
        max_future_ms: 3_600_000,
        shielded_enabled: true,
        ..PowParams::mainnet_default()
    }
}

struct T {
    c: PowChain,
    now: u64,
    miner: Wallet,
}

impl T {
    fn new() -> T {
        let c = PowChain::new(pow_genesis(CHAIN, 1_000_000, pp())).unwrap();
        let mut miner = Wallet::generate();
        miner.ingest_genesis(&c.genesis).unwrap();
        T { c, now: 1_000_000, miner }
    }
    fn mine(&mut self, txs: &[Tx]) -> (PowBlock, f64) {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, 0).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        let t0 = Instant::now();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        self.c.state.check_supply().expect("invariant_ok");
        (b, ms)
    }
    fn fee_for(&self, blob_len: usize) -> u64 {
        self.c.state.params.min_fee + blob_len as u64 * L2_FEE_PER_BYTE
    }
}

fn sync_wallet(w: &mut Wallet, b: &PowBlock) {
    let cb: Vec<CompactBlock> = b.compact().into_iter().collect();
    if !cb.is_empty() {
        w.ingest_compact(b.header.height, &cb).unwrap();
    }
}

fn l2_ids() -> (SigningKey, SigningKey, SigningKey) {
    (SigningKey::from_seed(&[1u8; 32]), SigningKey::from_seed(&[2u8; 32]), SigningKey::from_seed(&[3u8; 32]))
}

/// Full flow: two honest batches anchored on L1, a fresh L2 replays them from the L1 blobs and
/// reaches the roots stored on L1; proofs verify; a lying root is accepted by L1 today (honest
/// limit: no validity proof yet) and is caught by replay.
#[test]
fn l2_batches_anchor_on_l1_and_replay_to_the_same_roots() {
    let mut t = T::new();
    // The sequencer is a plain shielded wallet: first it mines a few blocks so it owns spendable
    // notes (the PoW chains have no premine), which pay the L2 anchor fees.
    let mut miner = Wallet::generate();
    miner.ingest_genesis(&t.c.genesis).unwrap();
    t.miner = miner;
    let mut warm = Vec::new();
    for _ in 0..4 {
        let (b, _) = t.mine(&[]);
        warm.push(b);
    }
    let mut seq = std::mem::replace(&mut t.miner, Wallet::generate());
    for b in &warm {
        sync_wallet(&mut seq, b);
    }
    let (a, b, c) = l2_ids();
    let id_of_key = |k: &SigningKey| -> H256 { veylon_crypto::keys::account_id(k.public_key()) };
    let alloc: Vec<(H256, u64)> = vec![(id_of_key(&a), 1_000_000), (id_of_key(&b), 500)];
    let mut l2 = RollupState::genesis(ROLLUP, &alloc);
    let root0 = l2.root();
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut roots: Vec<H256> = Vec::new();
    let mut l1_heights: Vec<u64> = Vec::new();
    let mut mine_ms: Vec<f64> = Vec::new();
    let mut commit_sizes: Vec<usize> = Vec::new();

    // ---- batch 1: A -> B 250,000 and A withdraws 100,000
    let t1 = RollupTx::transfer(ROLLUP, &a, id_of_key(&b), 250_000, 0);
    let t2 = RollupTx::withdraw(ROLLUP, &a, 100_000, 1);
    let blob1 = l2.encode_batch(&[t1, t2]).unwrap();
    let s1 = l2.apply_batch(&blob1).unwrap();
    let fee1 = t.fee_for(blob1.len());
    let tx1 = seq.build_l2_commit(ROLLUP, s1.l2_height, s1.state_root, blob1.clone(), fee1).unwrap();
    let (block1, ms1) = t.mine(&[tx1.clone()]);
    sync_wallet(&mut seq, &block1);
    blobs.push(blob1.clone());
    roots.push(s1.state_root);
    let h1 = t.c.height();
    l1_heights.push(h1);
    mine_ms.push(ms1);
    commit_sizes.push(blob1.len());
    let r = t.c.state.rollups.get(&ROLLUP).expect("rollup record");
    assert_eq!(r.sequencer, to_hex(&seq.current_account_id()));
    assert_eq!(r.l2_height, 1);
    assert_eq!(r.state_root, to_hex(&s1.state_root));
    assert_eq!(r.da_hash, to_hex(&hash("veylon.l2.data.v0", &[&blob1])));
    assert_eq!(r.data_bytes_total, blob1.len() as u64);
    assert_eq!(r.commits, 1);
    assert_eq!(r.last_l1_height, h1);

    // ---- batch 2: B -> C 50,000 (B's first L2 tx)
    let t3 = RollupTx::transfer(ROLLUP, &b, id_of_key(&c), 50_000, 0);
    let blob2 = l2.encode_batch(&[t3]).unwrap();
    let s2 = l2.apply_batch(&blob2).unwrap();
    let fee2 = t.fee_for(blob2.len());
    let tx2 = seq.build_l2_commit(ROLLUP, s2.l2_height, s2.state_root, blob2.clone(), fee2).unwrap();
    let (block2, ms2) = t.mine(&[tx2.clone()]);
    sync_wallet(&mut seq, &block2);
    blobs.push(blob2.clone());
    roots.push(s2.state_root);
    l1_heights.push(t.c.height());
    mine_ms.push(ms2);
    commit_sizes.push(blob2.len());
    let r = t.c.state.rollups.get(&ROLLUP).expect("rollup record");
    assert_eq!(r.l2_height, 2);
    assert_eq!(r.state_root, to_hex(&s2.state_root));
    assert_eq!(r.commits, 2);
    assert_eq!(r.data_bytes_total, (blob1.len() + blob2.len()) as u64);

    // ---- fresh L2 replays from what is on L1 (the tx bodies in the blocks), not from our state
    let mut fresh = RollupState::genesis(ROLLUP, &alloc);
    assert_eq!(fresh.root(), root0);
    let mut replayed = 0usize;
    for h in [l1_heights[0], l1_heights[1]] {
        let blk = t.c.block_at(h).unwrap();
        for tx in &blk.txs {
            if let Tx::L2Commit { rollup, l2_height, state_root, data, .. } = tx {
                // the record on L1 keeps the latest commit; older roots live in the blocks (DA)
                let rec = t.c.state.rollups.get(rollup).unwrap();
                assert!(rec.l2_height >= *l2_height);
                let sum = fresh.apply_batch(data).unwrap();
                assert_eq!(sum.l2_height, *l2_height);
                assert_eq!(sum.state_root, *state_root, "replayed root must equal the anchored root");
                replayed += 1;
            }
        }
    }
    assert_eq!(replayed, 2);
    let rec = t.c.state.rollups.get(&ROLLUP).unwrap();
    assert_eq!(rec.state_root, to_hex(&fresh.root()), "L1 record equals the replayed L2 state");
    assert_eq!(rec.da_hash, to_hex(&hash("veylon.l2.data.v0", &[blobs.last().unwrap().as_slice()])));
    assert_eq!(fresh.root(), s2.state_root, "fresh L2 after replay equals the sequencer's L2");
    assert_eq!(fresh.account(&id_of_key(&b)).balance, 250_500 - 50_000);
    assert_eq!(fresh.account(&id_of_key(&c)).balance, 50_000);

    // proofs against the root read back from the L1 state hex
    let chain_root = from_hex32(&t.c.state.rollups[&ROLLUP].state_root).unwrap();
    for k in [&a, &b, &c] {
        let p = fresh.proof(&id_of_key(k)).unwrap();
        assert!(p.verify(&chain_root), "account proof must verify against the L1 state root");
    }
    assert_eq!(fresh.pending_withdrawals().len(), 1);

    // ---- limits: wrong sequencer is refused (a different funded wallet signs a valid commit)
    t.miner = Wallet::generate();
    t.miner.ingest_genesis(&t.c.genesis).unwrap();
    let mut warm2 = Vec::new();
    for _ in 0..4 {
        let (b, _) = t.mine(&[]);
        warm2.push(b);
    }
    let mut other = std::mem::replace(&mut t.miner, Wallet::generate());
    for b in &warm2 {
        sync_wallet(&mut other, b);
    }
    let blob3 = l2.encode_batch(&[]).unwrap();
    let l2_height3 = 3;
    let e = other.build_l2_commit(ROLLUP, l2_height3, [3u8; 32], blob3.clone(), t.fee_for(blob3.len())).unwrap();
    assert!(t.c.check_tx(&e, &[]).unwrap_err().contains("wrong sequencer"));

    // ---- honest limit: L1 takes any root the sequencer signs. A lying root is NOT rejected by
    // L1 today; replay from the blob on L1 exposes it at once.
    let lie_root = [9u8; 32];
    let lie = seq.build_l2_commit(ROLLUP, l2_height3, lie_root, blob3.clone(), t.fee_for(blob3.len())).unwrap();
    let (block3, ms3) = t.mine(&[lie]);
    sync_wallet(&mut seq, &block3);
    let r = t.c.state.rollups.get(&ROLLUP).unwrap();
    assert_eq!(r.state_root, to_hex(&lie_root), "L1 stored the signed root without a validity proof");
    let mut check = fresh.clone();
    let sum3 = check.apply_batch(&blob3).unwrap();
    assert_eq!(sum3.l2_height, 3);
    assert_ne!(sum3.state_root, lie_root, "replay from the L1 blob disagrees: the lie is visible");
    let honest_root3 = sum3.state_root;
    mine_ms.push(ms3);

    println!(
        "METRICS l2_rollup={} l1_heights={:?} blob_bytes={:?} anchor_l1_ms={:?} replayed_txs={} state_root_after_batch2={} state_root_honest3={} lying_root_detected_by_replay=true",
        ROLLUP, l1_heights, commit_sizes, mine_ms, replayed, to_hex(&s2.state_root), to_hex(&honest_root3)
    );
}
