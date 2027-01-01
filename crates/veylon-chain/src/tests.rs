use super::*;
use veylon_crypto::keys::Address;
use veylon_wallet_core::{Recipient, Wallet};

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
        ..PowParams::mainnet_default()
    }
}

fn addr(w: &Wallet) -> Address {
    Address::decode(&w.address().unwrap()).unwrap()
}

struct T {
    c: PowChain,
    now: u64,
}

impl T {
    fn new(p: PowParams) -> T {
        T { c: PowChain::new(pow_genesis("veylon-devnet-test", 1_000_000, p)).unwrap(), now: 1_000_000 }
    }
    fn mine_on_tip(&mut self, to: &Wallet, mempool: &[Tx], algo: Algo, bits: u32) -> PowBlock {
        self.now += 1_000;
        let t = self.c.template(&[(addr(to), 1)], algo, mempool, self.now, bits).unwrap();
        solve(&self.c.pp, t, 0, 1_000_000).unwrap()
    }
    fn mine(&mut self, to: &Wallet, mempool: &[Tx]) -> PowBlock {
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let b = self.mine_on_tip(to, mempool, algo, 0);
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        b
    }
}

fn sync(w: &mut Wallet, blocks: &[PowBlock]) {
    for b in blocks {
        let to = b.header.height;
        let cb: Vec<CompactBlock> = b.compact().into_iter().collect();
        w.ingest_compact(to, &cb).unwrap();
    }
}

#[test]
fn fair_launch_genesis_has_no_premine() {
    let t = T::new(pp());
    assert_eq!(t.c.state.reward_reserve, TOTAL_SUPPLY);
    assert_eq!(t.c.state.shielded_pool, 0);
    assert!(t.c.state.validators.is_empty());
}

/// mine -> receive mined VEY -> private transfer -> create token -> transfer token
#[test]
fn end_to_end_mine_send_token() {
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut miner = Wallet::generate();
    let mut bob = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    bob.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..4 {
        blocks.push(t.mine(&miner, &[]));
    }
    sync(&mut miner, &blocks);
    let mined = miner.balance().spendable;
    assert!(mined > 0 && mined == t.c.state.shielded_pool, "miner sees all mined VEY ({mined})");
    t.c.state.check_supply().unwrap();
    // private transfer, fee goes to the next miner
    let send = miner.build_send(&[Recipient { address: bob.address().unwrap(), amount: mined / 4, memo: "hi".into() }], 100_000).unwrap();
    t.c.check_tx(&send, &[]).unwrap();
    miner.mark_pending(&send);
    let b = t.mine(&miner, &[send]);
    sync(&mut miner, std::slice::from_ref(&b));
    sync(&mut bob, &[b]);
    assert_eq!(bob.balance().spendable, mined / 4);
    // token creation + transfer (transparent balances, VEY fees)
    let tc = miner.build_token_create("DEMO", "Demo token", 6, 1_000_000, 0).unwrap();
    miner.mark_pending(&tc);
    let b = t.mine(&miner, &[tc]);
    sync(&mut miner, std::slice::from_ref(&b));
    sync(&mut bob, &[b]);
    let (tid, _) = t.c.state.tokens.iter().next().map(|(k, v)| (*k, v.clone())).expect("token created");
    let macc = veylon_crypto::hash::from_hex32(&miner.account_id_hex()).unwrap();
    let bacc = veylon_crypto::hash::from_hex32(&bob.account_id_hex()).unwrap();
    assert_eq!(t.c.state.token_balances.get(&(tid, macc)), Some(&1_000_000));
    if veylon_types::treasury::treasury_active(&t.c.state.chain_id, t.c.state.height) {
        assert_eq!(t.c.state.total_burned, 0, "nothing is burned once the treasury is active");
        let tid_vault = veylon_types::treasury::treasury_id(&t.c.state.chain_id);
        assert_eq!(t.c.state.accounts.get(&tid_vault).map(|a| a.available).unwrap_or(0), veylon_types::fee_schedule(&t.c.state.chain_id).token_create_burn, "the half that used to burn goes to the Genesis Treasury; the other half stays with the miner");
    } else {
        assert_eq!(t.c.state.total_burned, veylon_types::fee_schedule(&t.c.state.chain_id).token_create_burn, "old chains: half the creation fee is burned");
    }
    let tt = miner.build_token_transfer(tid, bacc, 250_000, 100_000).unwrap();
    miner.mark_pending(&tt);
    let b = t.mine(&miner, &[tt]);
    sync(&mut miner, &[b]);
    assert_eq!(t.c.state.token_balances.get(&(tid, bacc)), Some(&250_000));
    assert_eq!(t.c.state.token_balances.get(&(tid, macc)), Some(&750_000));
    // L2 hook: anchor a state root + DA blob
    let l2 = miner.build_l2_commit(7, 1, [9; 32], b"rollup batch #1".to_vec(), 0).unwrap();
    miner.mark_pending(&l2);
    t.mine(&miner, &[l2]);
    assert_eq!(t.c.state.rollups[&7].l2_height, 1);
    t.c.state.check_supply().unwrap();
}

#[test]
fn rejects_bad_pow_difficulty_and_overmint() {
    let mut t = T::new(PowParams { initial_difficulty: [64, 64], ..pp() });
    let m = Wallet::generate();
    t.now += 1000;
    let tpl = t.c.template(&[(addr(&m), 1)], Algo::Cpu, &[], t.now, 0).unwrap();
    // a nonce that does NOT meet the difficulty
    let mut bad = tpl.clone();
    let mut hasher = veylon_pow::Hasher::new(&t.c.pp, Algo::Cpu);
    bad.header.nonce = (0..).find(|n| !veylon_pow::meets(&hasher.hash(&bad.header.pre_hash(), *n), 64)).unwrap();
    assert!(t.c.add_block(bad, t.now, true).unwrap_err().contains("proof of work"));
    // wrong difficulty
    let mut wrong = tpl.clone();
    wrong.header.difficulty = 1;
    let wrong = solve(&t.c.pp, wrong, 0, 1_000_000).unwrap();
    assert!(t.c.add_block(wrong, t.now, true).unwrap_err().contains("difficulty"));
    // over-minting coinbase
    let mut over = tpl.clone();
    let allowed = veylon_pow::subsidy(&t.c.pp, 1, TOTAL_SUPPLY);
    over.txs = vec![Tx::Coinbase { height: 1, outputs: vec![qv_wallet_core_shim::coinbase_output(&addr(&m), allowed + 1, "veylon-devnet-test", 1, 0).unwrap()], extra: vec![], payouts: vec![] }];
    over.header.tx_root = tx_root(&over.txs);
    let over = solve(&t.c.pp, over, 0, 1_000_000).unwrap();
    assert!(t.c.add_block(over, t.now, true).unwrap_err().contains("mints"));
    assert_eq!(t.c.height(), 0);
    // the honest template is accepted
    let ok = solve(&t.c.pp, tpl, 0, 1_000_000).unwrap();
    assert_eq!(t.c.add_block(ok, t.now, true).unwrap(), Added::Tip);
}

/// Two miners on competing branches: the heavier branch wins; state follows it exactly.
#[test]
fn reorg_to_heavier_branch() {
    let mut a = T::new(pp());
    let alice = Wallet::generate();
    let bob = Wallet::generate();
    for _ in 0..3 {
        a.mine(&alice, &[]);
    }
    // b = a second node that saw the same first 3 blocks
    let mut b = T::new(pp());
    for h in 1..=3 {
        b.c.add_block(a.c.block_at(h).unwrap().into_owned(), a.now, true).unwrap();
    }
    b.now = a.now;
    // a mines 2 more (alice), b mines 4 more (bob)
    let mut a_blocks = vec![];
    for _ in 0..2 {
        a_blocks.push(a.mine(&alice, &[]));
    }
    let mut b_blocks = vec![];
    for _ in 0..4 {
        b_blocks.push(b.mine(&bob, &[]));
    }
    assert!(b.c.tip_work() > a.c.tip_work());
    let reserve_b = b.c.state.reward_reserve;
    let res: Vec<Added> = b_blocks.iter().map(|blk| a.c.add_block(blk.clone(), b.now, true).unwrap()).collect();
    assert!(res.contains(&Added::Reorg { depth: 2 }), "{res:?}");
    assert_eq!(a.c.tip(), b.c.tip());
    assert_eq!(a.c.state.reward_reserve, reserve_b);
    a.c.state.check_supply().unwrap();
    // feeding the old (lighter) branch back to b changes nothing
    for blk in &a_blocks {
        assert_eq!(b.c.add_block(blk.clone(), b.now, true).unwrap(), Added::Side);
    }
    assert_eq!(a.c.reorgs, 1);
}

#[test]
fn checkpoints_and_max_reorg_depth() {
    let key = veylon_crypto::mldsa::SigningKey::from_seed(&[5; 32]);
    let p = PowParams { max_reorg_depth: 3, checkpoint_pk_hex: hex::encode(key.public_key()), checkpoint_sunset_height: 1_000, ..pp() };
    let mut a = T::new(p);
    let alice = Wallet::generate();
    let bob = Wallet::generate();
    a.mine(&alice, &[]);
    let mut b = T::new(a.c.pp.clone());
    b.c.add_block(a.c.block_at(1).unwrap().into_owned(), a.now, true).unwrap();
    b.now = a.now;
    for _ in 0..2 {
        a.mine(&alice, &[]);
    }
    // checkpoint at height 2 on a's chain
    let h2 = a.c.best[2];
    let cp = Checkpoint { height: 2, hash: h2, sig: key.sign(&checkpoint_msg("veylon-devnet-test", 2, &h2)) };
    assert!(a.c.add_checkpoint(Checkpoint { sig: key.sign(&[0; 32]), ..cp.clone() }).is_err(), "bad sig rejected");
    a.c.add_checkpoint(cp).unwrap();
    // b builds a heavier conflicting branch from height 1
    let mut bb = vec![];
    for _ in 0..5 {
        bb.push(b.mine(&bob, &[]));
    }
    let res: Vec<_> = bb.into_iter().map(|blk| a.c.add_block(blk, b.now, true)).collect();
    assert!(res.iter().any(|r| r.is_err()), "{res:?}");
    assert_eq!(a.c.best[2], h2, "checkpointed block stays");
    // max reorg depth: without checkpoints, a deep competing branch is refused
    let mut x = T::new(PowParams { max_reorg_depth: 3, ..pp() });
    let mut y = T::new(PowParams { max_reorg_depth: 3, ..pp() });
    x.c.guard_override = Some(u64::MAX); // this test is about the hard ceiling, not the QIP-0036 guard
    for _ in 0..5 {
        x.mine(&alice, &[]);
    }
    y.now = x.now;
    let mut yb = vec![];
    for _ in 0..8 {
        yb.push(y.mine(&bob, &[]));
    }
    let res: Vec<_> = yb.into_iter().map(|blk| x.c.add_block(blk, y.now, true)).collect();
    assert!(res.iter().any(|r| r.as_ref().err().map(|e| e.contains("max_reorg_depth")).unwrap_or(false)), "{res:?}");
    assert_eq!(x.c.height(), 5);
}

/// BIP9-style signalling: >= 75 % of a 4-block window -> locked in -> active next window ->
/// protocol version 2 is required from then on.
#[test]
fn miner_signalling_activates_versioned_rules() {
    let mut t = T::new(pp());
    let m = Wallet::generate();
    let mut versions = vec![];
    for _ in 0..12 {
        let algo = if t.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let b = t.mine_on_tip(&m, &[], algo, 1 << 1);
        t.c.add_block(b, t.now, true).unwrap();
        versions.push(t.c.state.protocol_version);
    }
    assert_eq!(t.c.state.deployments[&1].status, "active");
    assert_eq!(t.c.state.protocol_version, 2);
    assert_eq!(versions.first(), Some(&1));
    // an old-version block after activation is invalid
    t.now += 1000;
    let mut old = t.c.template(&[(addr(&m), 1)], Algo::Cpu, &[], t.now, 0).unwrap();
    old.header.version = 1;
    let old = solve(&t.c.pp, old, 0, 1_000_000).unwrap();
    assert!(t.c.add_block(old, t.now, true).is_err());
}

#[test]
fn orphans_connect_when_parent_arrives() {
    let mut a = T::new(pp());
    let m = Wallet::generate();
    let b1 = a.mine(&m, &[]);
    let b2 = a.mine(&m, &[]);
    let mut b = T::new(pp());
    assert_eq!(b.c.add_block(b2, a.now, true).unwrap(), Added::Orphan);
    assert_eq!(b.c.add_block(b1, a.now, true).unwrap(), Added::Tip);
    assert_eq!(b.c.height(), 2);
}

/// Crypto-agility: SLH-DSA is refused until miners activate its deployment (bit 2); ML-DSA-65
/// (genesis algorithm) keeps working before and after; the hybrid stays off (bit 3 not signalled).
#[test]
fn signalling_activates_new_signature_algorithm() {
    use veylon_crypto::agility::{verify_tagged, AlgId, AnySigningKey};
    let mut t = T::new(pp());
    let m = Wallet::generate();
    let slh = AnySigningKey::from_seed(AlgId::SlhDsaShake128s, &[3; 32]).unwrap();
    let (pk, sig) = (slh.public_key(), slh.sign(b"key migration"));
    let ml = AnySigningKey::from_seed(AlgId::MlDsa65, &[3; 32]).unwrap();
    let st = &t.c.state;
    assert!(!st.alg_allowed(AlgId::SlhDsaShake128s));
    assert!(!verify_tagged(&pk, b"key migration", &sig, |a| st.alg_allowed(a)));
    assert!(st.alg_allowed(AlgId::MlDsa65));
    for _ in 0..12 {
        let algo = if t.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let b = t.mine_on_tip(&m, &[], algo, 1 << 2);
        t.c.add_block(b, t.now, true).unwrap();
    }
    let st = &t.c.state;
    assert_eq!(st.deployments[&2].status, "active");
    assert_eq!(st.protocol_version, 1, "feature-flag deployment does not bump the version");
    assert!(verify_tagged(&pk, b"key migration", &sig, |a| st.alg_allowed(a)));
    assert!(verify_tagged(&ml.public_key(), b"x", &ml.sign(b"x"), |a| st.alg_allowed(a)));
    assert!(!st.alg_allowed(AlgId::HybridMlDsa65SlhDsa128s));
    assert!(!st.alg_allowed(AlgId::FnDsa512), "unimplemented algorithms are never accepted");
}

impl T {
    fn mine_bits(&mut self, to: &Wallet, mempool: &[Tx], bits: u32) -> PowBlock {
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let b = self.mine_on_tip(to, mempool, algo, bits);
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        b
    }
}

/// QIP-0012 key migration: legacy ML-DSA-65 account -> hybrid ML-DSA + SLH-DSA key.
#[test]
fn key_migration_moves_tokens_and_authority() {
    use veylon_crypto::agility::AlgId;
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut m = Wallet::generate();
    let bob = Wallet::generate();
    m.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(t.mine(&m, &[]));
    }
    sync(&mut m, &blocks);
    let tc = m.build_token_create("OLDK", "Old key token", 0, 1_000, 0).unwrap();
    m.mark_pending(&tc);
    let b = t.mine(&m, &[tc]);
    sync(&mut m, &[b]);
    let tid = *t.c.state.tokens.keys().next().unwrap();
    let old_acc = m.current_account_id();
    // hybrid not activated yet -> refused
    let mig = m.build_key_migrate(AlgId::HybridMlDsa65SlhDsa128s, 100_000).unwrap();
    assert!(t.c.check_tx(&mig, &[]).unwrap_err().contains("not active"));
    // miners activate the hybrid (bit 3): >= 75 % of a 4-block window -> locked in -> active
    while t.c.state.deployments[&3].status != "active" {
        let b = t.mine_bits(&m, &[], 1 << 3);
        sync(&mut m, &[b]);
    }
    let mig = m.build_key_migrate(AlgId::HybridMlDsa65SlhDsa128s, 100_000).unwrap();
    if let Tx::KeyMigrate { new_pk, sig_new, .. } = &mig {
        assert_eq!(new_pk[0], AlgId::HybridMlDsa65SlhDsa128s as u8, "tagged key");
        assert_eq!(sig_new.len(), 1 + 3309 + 7856, "tagged hybrid signature");
    }
    t.c.check_tx(&mig, &[]).unwrap();
    m.mark_pending(&mig);
    let b = t.mine(&m, std::slice::from_ref(&mig));
    sync(&mut m, &[b]);
    m.data.account_alg = AlgId::HybridMlDsa65SlhDsa128s as u8;
    let new_acc = m.current_account_id();
    assert_ne!(old_acc, new_acc);
    let st = &t.c.state;
    assert_eq!(st.token_balances.get(&(tid, old_acc)), None);
    assert_eq!(st.token_balances.get(&(tid, new_acc)), Some(&1_000));
    assert_eq!(st.tokens[&tid].creator, veylon_crypto::hash::to_hex(&new_acc));
    assert_eq!(st.migrations.get(&old_acc), Some(&new_acc));
    // replay / second migration of the same account refused
    assert!(t.c.check_tx(&mig, &[]).is_err());
    // the old key can no longer move tokens
    let mut old_w = Wallet::from_seed_hex(&m.seed_hex().unwrap()).unwrap();
    old_w.data = m.data.clone();
    old_w.data.account_alg = 0;
    let bacc = veylon_crypto::hash::from_hex32(&bob.account_id_hex()).unwrap();
    let bad = old_w.build_token_transfer(tid, bacc, 10, 100_000).unwrap();
    assert!(t.c.check_tx(&bad, &[]).unwrap_err().contains("migrated"));
    // the new (tagged hybrid) key can
    let tt = m.build_token_transfer(tid, bacc, 400, 100_000).unwrap();
    t.c.check_tx(&tt, &[]).unwrap();
    m.mark_pending(&tt);
    let b = t.mine(&m, &[tt]);
    sync(&mut m, &[b]);
    assert_eq!(t.c.state.token_balances.get(&(tid, bacc)), Some(&400));
    // tokens sent to the OLD account id (e.g. from an old address book) land on the new key
    // (the miner pays the fee and sends to its own OLD account id)
    let tt = m.build_token_transfer(tid, old_acc, 100, 100_000).unwrap();
    m.mark_pending(&tt);
    t.mine(&m, &[tt]);
    assert_eq!(t.c.state.token_balances.get(&(tid, new_acc)), Some(&600));
    assert_eq!(t.c.state.token_balances.get(&(tid, old_acc)), None);
    t.c.state.check_supply().unwrap();
}

/// Sunset path: ML-DSA-65 sunset activated -> Migrating (still valid, wallets warn) ->
/// Retired after `sunset_migration_blocks` -> direct use refused; KeyMigrate from it points to
/// the hash-based proof-of-ownership path (QIP-0013). BIP9 timeout -> "failed".
#[test]
fn sunset_lifecycle_and_bip9_timeout() {
    use veylon_crypto::agility::AlgId;
    use veylon_state::AlgStatus;
    let mut t = T::new(PowParams { sunset_migration_blocks: 8, signal_timeout_windows: 3, ..pp() });
    let m = Wallet::generate();
    assert_eq!(t.c.state.alg_status(AlgId::MlDsa65), AlgStatus::Active);
    // bit 2 (SLH-DSA) + bit 4 (sunset ML-DSA) signalled; bit 3 (hybrid) never -> fails by timeout
    while t.c.state.deployments[&4].status != "active" {
        t.mine_bits(&m, &[], (1 << 2) | (1 << 4));
    }
    let h = t.c.height();
    assert!(matches!(t.c.state.alg_status(AlgId::MlDsa65), AlgStatus::Migrating { until } if until == h + 8));
    assert!(t.c.state.alg_allowed(AlgId::MlDsa65), "still valid during the migration window");
    assert_eq!(t.c.state.alg_status(AlgId::SlhDsaShake128s), AlgStatus::Active);
    while t.c.state.deployments[&3].status == "started" {
        t.mine_bits(&m, &[], 0);
    }
    assert_eq!(t.c.state.deployments[&3].status, "failed");
    assert_eq!(t.c.state.alg_status(AlgId::HybridMlDsa65SlhDsa128s), AlgStatus::Disabled);
    while t.c.height() < h + 8 {
        t.mine_bits(&m, &[], 0);
    }
    assert_eq!(t.c.state.alg_status(AlgId::MlDsa65), AlgStatus::Retired);
    assert!(!t.c.state.alg_allowed(AlgId::MlDsa65));
    // legacy ML-DSA signatures no longer verify under consensus policy
    let k = veylon_crypto::mldsa::SigningKey::from_seed(&[1; 32]);
    let msg = [5u8; 32];
    assert!(!t.c.state.sig_ok(k.public_key(), &msg, &k.sign(&msg)));
    let s = veylon_crypto::agility::AnySigningKey::from_seed(AlgId::SlhDsaShake128s, &[1; 32]).unwrap();
    assert!(t.c.state.sig_ok(&s.public_key(), &msg, &s.sign(&msg)));
}

fn pp_ram() -> PowParams {
    let r = veylon_pow::ram::RamParams { cache_mib: 1, dataset_mib: 4, accesses: 64, state_every: 4, epoch_blocks: 8, epoch_lag: 2, state_epoch: 4, state_lag: 2, ..veylon_pow::ram::RamParams::devnet() };
    PowParams { ram: Some(r), initial_difficulty: [2, 1], ..pp() }
}

impl T {
    fn mine_ram(&mut self, to: &Wallet, mempool: &[Tx]) -> PowBlock {
        self.now += 1_000;
        let t = self.c.template(&[(addr(to), 1)], Algo::Cpu, mempool, self.now, 0).unwrap();
        let b = solve_on(&self.c, t, 0, 1_000_000).unwrap();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        b
    }
}

/// QV-RAM chain: single algorithm, epochs roll over, the state view grows, light verification
/// accepts honest blocks; a block whose PoW was computed with a WRONG state view or wrong epoch
/// seed is rejected; the GPU algo byte is invalid; private transfer still works.
#[test]
fn qvram_chain_state_bound_and_epochs() {
    use veylon_pow::ram::{Cache, RamInput, Source};
    let mut t = T::new(pp_ram());
    let g = t.c.genesis.clone();
    let mut m = Wallet::generate();
    m.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..20 {
        blocks.push(t.mine_ram(&m, &[]));
    }
    sync(&mut m, &blocks);
    let job = t.c.ram_job(&t.c.tip(), t.c.height() + 1).unwrap().unwrap();
    assert!(!job.state.is_empty(), "state view contains note commitments");
    assert_ne!(job.seed, t.c.genesis_hash, "epoch rolled over");
    // forge: mine the next block with an EMPTY state view (a miner without the chain data)
    t.now += 1_000;
    let tpl = t.c.template(&[(addr(&m), 1)], Algo::Cpu, &[], t.now, 0).unwrap();
    let r = t.c.pp.ram.clone().unwrap();
    let cache = std::sync::Arc::new(Cache::new(&job.seed, &r));
    let wrong = RamInput { src: std::sync::Arc::new(Source::Light(cache.clone())), state: std::sync::Arc::new(vec![]) };
    let right = RamInput { src: std::sync::Arc::new(Source::Light(cache)), state: job.state.clone() };
    let pre = tpl.header.pre_hash();
    let d = tpl.header.difficulty;
    let n = (0..).find(|n| veylon_pow::meets(&veylon_pow::ram::hash(&r, &wrong, &pre, *n), d) && !veylon_pow::meets(&veylon_pow::ram::hash(&r, &right, &pre, *n), d)).unwrap();
    let mut forged = tpl.clone();
    forged.header.nonce = n;
    assert!(t.c.add_block(forged, t.now, true).unwrap_err().contains("proof of work"));
    // GPU algorithm byte is not valid on a QV-RAM chain
    let mut g2 = tpl.clone();
    g2.header.algo = Algo::Gpu as u8;
    assert!(t.c.add_block(g2, t.now, true).is_err());
    // private payment still works on top
    let bob = Wallet::generate();
    let send = m.build_send(&[Recipient { address: bob.address().unwrap(), amount: 1_000, memo: String::new() }], 100_000).unwrap();
    t.c.check_tx(&send, &[]).unwrap();
    t.mine_ram(&m, &[send]);
    t.c.state.check_supply().unwrap();
}

/// Reorg on a QV-RAM chain: a heavier side branch that crosses a state epoch is verified with
/// its OWN state view (fork-aware) and wins.
#[test]
fn qvram_reorg_uses_branch_state_view() {
    let mut a = T::new(pp_ram());
    let mut b = T::new(pp_ram());
    let (wa, wb) = (Wallet::generate(), Wallet::generate());
    let mut common = vec![];
    for _ in 0..6 {
        let blk = a.mine_ram(&wa, &[]);
        b.c.add_block(blk.clone(), a.now, true).unwrap();
        common.push(blk);
    }
    b.now = a.now;
    for _ in 0..3 {
        a.mine_ram(&wa, &[]);
    }
    let mut side = vec![];
    for _ in 0..8 {
        side.push(b.mine_ram(&wb, &[]));
    }
    let res: Vec<Added> = side.into_iter().map(|blk| a.c.add_block(blk, b.now, true).unwrap()).collect();
    assert!(res.iter().any(|r| matches!(r, Added::Reorg { .. })), "{res:?}");
    assert_eq!(a.c.tip(), b.c.tip());
}


// ---------------------------------------------------------------- T2: consensus engine interface
#[test]
fn engine_interface_pow_is_live_and_mines_through_trait() {
    use crate::engine::{ConsensusEngine, EngineStatus};
    let mut t = T::new(pp());
    let miner = Wallet::generate();
    assert_eq!(ConsensusEngine::info(&t.c).status, EngineStatus::Live);
    for i in 1..=5u64 {
        t.now += 1_000;
        let algo = if i % 2 == 0 { Algo::Cpu } else { Algo::Gpu };
        let tpl = t.c.template(&[(addr(&miner), 1)], algo, &[], t.now, 0).unwrap();
        let b = solve(&t.c.pp, tpl, 0, 1_000_000).unwrap();
        let now = t.now;
        assert_eq!(ConsensusEngine::submit_block(&mut t.c, b, now).unwrap(), Added::Tip);
        assert_eq!(ConsensusEngine::height(&t.c), i);
    }
}

#[test]
fn engine_interface_pos_scaffold_refuses_everything() {
    use crate::engine::*;
    let mut pos = PosScaffold::default();
    assert_eq!(pos.info().status, EngineStatus::ScaffoldNotActivated);
    let err = pos.submit_block(PosBlockStub { height: 1, ops: vec![] }, 0).unwrap_err();
    assert!(err.contains("NOT activated"));
    assert_eq!(pos.height(), 0);
    let reg = engine_registry();
    assert_eq!(reg.len(), 3);
    assert_eq!(reg.iter().filter(|e| e.status == EngineStatus::Live).count(), 1, "exactly one live engine");
}

#[test]
fn engine_pos_wallet_form_validates() {
    use crate::engine::*;
    let w = Wallet::generate();
    let good_pk = hex::encode(vec![7u8; veylon_crypto::mldsa::PK_LEN]);
    let ok = StakeForm { validator: w.address().unwrap(), amount: POS_MIN_STAKE, pq_pubkey_hex: good_pk.clone() };
    assert!(matches!(ok.to_bond(), Ok(StakeOp::Bond { .. })));
    let low = StakeForm { amount: POS_MIN_STAKE - 1, ..ok.clone() };
    assert!(low.to_bond().is_err());
    let badkey = StakeForm { pq_pubkey_hex: "abcd".into(), ..ok.clone() };
    assert!(badkey.to_bond().is_err());
    let badaddr = StakeForm { validator: "not-an-address".into(), ..ok };
    assert!(badaddr.to_bond().is_err());
}


/// T5: a shielded transfer carrying a REAL Winterfell STARK is accepted into a mined block by
/// consensus (veylon-state -> StarkProofSystem::verify); a block carrying the same tx with one
/// flipped proof bit, or a proof replayed onto a modified tx, is rejected.
#[test]
fn shielded_tx_with_real_stark_mined_and_verified_in_block() {
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut miner = Wallet::generate();
    let mut bob = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    bob.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(t.mine(&miner, &[]));
    }
    sync(&mut miner, &blocks);
    let mined = miner.balance().spendable;
    let send = miner.build_send(&[Recipient { address: bob.address().unwrap(), amount: mined / 3, memo: "stark".into() }], 100_000).unwrap();
    let bundle = send.bundle().unwrap().clone();
    assert_eq!(bundle.proof.system, veylon_proof::STARK_ID);
    assert!(bundle.proof.bytes.len() > 10_000, "real STARK proof, {} bytes", bundle.proof.bytes.len());
    t.c.check_tx(&send, &[]).unwrap();

    // tampered proof (one bit) -> rejected at mempool and at block level
    let mut bad_bundle = bundle.clone();
    let mid = bad_bundle.proof.bytes.len() / 2;
    bad_bundle.proof.bytes[mid] ^= 0x10;
    let bad = Tx::Shielded { bundle: bad_bundle };
    assert!(t.c.check_tx(&bad, &[]).unwrap_err().contains("STARK"));
    t.now += 1_000;
    let tpl = t.c.template(&[(addr(&miner), 1)], Algo::Cpu, std::slice::from_ref(&send), t.now, 0).unwrap();
    let pos = tpl.txs.iter().position(|x| x.bundle().is_some()).expect("shielded tx in template");
    let mut forged = tpl.clone();
    forged.txs[pos] = bad;
    forged.header.tx_root = tx_root(&forged.txs);
    let forged = solve(&t.c.pp, forged, 0, 1_000_000).unwrap();
    let err = t.c.add_block(forged, t.now, true).unwrap_err();
    assert!(err.contains("STARK"), "{err}");

    // proof replayed onto a different statement (lower fee -> would mint) -> rejected
    let mut replay = bundle.clone();
    replay.fee -= 1;
    assert!(t.c.check_tx(&Tx::Shielded { bundle: replay }, &[]).is_err());
    // proof system downgrade -> rejected
    let mut downgrade = bundle.clone();
    downgrade.proof.system = "qv-placeholder-unsound-v0".into();
    assert!(t.c.check_tx(&Tx::Shielded { bundle: downgrade }, &[]).unwrap_err().contains("unsupported proof system"));

    // the honest block is accepted; the nullifier is spent; bob receives the value
    let ok = solve(&t.c.pp, tpl, 0, 1_000_000).unwrap();
    assert_eq!(t.c.add_block(ok.clone(), t.now, true).unwrap(), Added::Tip);
    for nf in &bundle.nullifiers {
        assert!(t.c.state.nullifiers.contains(nf));
    }
    sync(&mut bob, std::slice::from_ref(&ok));
    assert_eq!(bob.balance().spendable, mined / 3);
    // a second node replaying the block from scratch re-verifies the STARK and agrees
    let mut n2 = T::new(pp());
    for h in 1..=t.c.height() {
        n2.c.add_block(t.c.block_at(h).unwrap().into_owned(), t.now, true).unwrap();
    }
    assert_eq!(n2.c.tip(), t.c.tip());
    // double spend of the same notes is rejected
    assert!(t.c.check_tx(&send, &[]).unwrap_err().contains("double spend"));
    t.c.state.check_supply().unwrap();
}


/// T5 Phase 2: input counterfeiting is stopped by consensus. An attacker invents a note that
/// was never created (not in the commitment tree), proves it with the raw prover (bypassing
/// the wallet-side relation check) against the REAL current anchor, signs a well-formed
/// bundle, and tries to get it into the mempool and into a mined block. Both are rejected.
#[test]
fn counterfeit_shielded_input_rejected_by_consensus() {
    use veylon_crypto::hash::random32;
    use veylon_crypto::merkle::{empty_roots, MerklePath, TREE_DEPTH};
    use veylon_crypto::mldsa::SigningKey;
    use veylon_crypto::note::{derive_rho, encrypt_note, owner_tag, Note};
    use veylon_proof::{InputWitness, Statement, Witness};
    use veylon_types::{binding_pk_hash, OutputNote, ProofBlob, ShieldedBundle};
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut miner = Wallet::generate();
    let bob = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..3 {
        blocks.push(t.mine(&miner, &[]));
    }
    sync(&mut miner, &blocks);
    let honest = miner.build_send(&[Recipient { address: bob.address().unwrap(), amount: 1_000, memo: "h".into() }], 100_000).unwrap();
    let anchor = honest.bundle().unwrap().anchor;

    let (ask, nk) = (random32(), random32());
    let fake = Note { value: 1_000_000_000_000, owner_tag: owner_tag(&ask, &nk), rho: random32(), r: random32() };
    let nf = fake.nullifier(&nk);
    let a = Address::decode(&bob.address().unwrap()).unwrap();
    let fee = 100_000;
    let out = Note { value: fake.value - fee, owner_tag: a.owner_tag, rho: derive_rho(&nf, 0), r: random32() };
    let enc = encrypt_note(&a.ek, &out, "counterfeit").unwrap();
    let binding = SigningKey::generate();
    let st = Statement { anchor, nullifiers: vec![nf], output_cms: vec![out.commitment()], fee, public_out: 0, binding_pk_hash: binding_pk_hash(binding.public_key()) };
    let w = Witness {
        inputs: vec![InputWitness { note: fake, path: MerklePath { position: 0, siblings: empty_roots()[..TREE_DEPTH].to_vec() }, ask, nk }],
        outputs: vec![out.clone()],
    };
    assert!(veylon_proof::check_relation(&st, &w).is_err());
    // release builds emit a (false) proof; debug builds already refuse inside the prover
    let bytes = veylon_proof::stark::prove_unchecked(&st, &w).unwrap_or_else(|_| vec![0u8; 1024]);
    let mut bundle = ShieldedBundle {
        anchor,
        nullifiers: vec![nf],
        outputs: vec![OutputNote { cm: out.commitment(), enc }],
        fee,
        public_out: 0,
        proof: ProofBlob { system: veylon_proof::STARK_ID.to_string(), bytes },
        binding_pk: binding.public_key().to_vec(),
        binding_sig: vec![],
    };
    let sh = bundle.sighash(&g.chain_id, "shielded", &[]);
    bundle.binding_sig = binding.sign(&sh);
    let forged_tx = Tx::Shielded { bundle };
    let err = t.c.check_tx(&forged_tx, &[]).unwrap_err();
    assert!(err.contains("STARK") || err.contains("proof"), "{err}");

    t.now += 1_000;
    let tpl = t.c.template(&[(addr(&miner), 1)], Algo::Cpu, std::slice::from_ref(&honest), t.now, 0).unwrap();
    let pos = tpl.txs.iter().position(|x| x.bundle().is_some()).expect("shielded tx in template");
    let mut forged = tpl.clone();
    forged.txs[pos] = forged_tx;
    forged.header.tx_root = tx_root(&forged.txs);
    let forged = solve(&t.c.pp, forged, 0, 1_000_000).unwrap();
    let h0 = t.c.height();
    assert!(t.c.add_block(forged, t.now, true).is_err());
    assert_eq!(t.c.height(), h0);
    // the honest block with the real spend still goes through
    let ok = solve(&t.c.pp, tpl, 0, 1_000_000).unwrap();
    assert_eq!(t.c.add_block(ok, t.now, true).unwrap(), Added::Tip);
}

// ------------------------------------------------------------------ T7: .vey domain registry
fn funded(t: &mut T, w: &Wallet, amount: u64) -> H256 {
    // test fixture: move VEY from the reward reserve to the account (supply-neutral)
    let id = veylon_crypto::hash::from_hex32(&w.account_id_hex()).unwrap();
    t.c.state.reward_reserve -= amount;
    t.c.state.accounts.entry(id).or_default().available += amount;
    t.c.state.check_supply().unwrap();
    id
}

#[test]
fn domain_register_tiered_pricing_burn_and_resolution() {
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut alice = Wallet::generate();
    alice.ingest_genesis(&g).unwrap();
    t.mine(&alice, &[]);
    let id = funded(&mut t, &alice, 1_000 * UNIT);
    let fee = t.c.state.params.min_fee;
    let cases = [("abc", 1u32, 20 * UNIT), ("Wxyz.VEY", 2, 10 * UNIT), ("alice-pq", 1, UNIT), ("veylon-builders-guild-2026", 3, 3 * UNIT)];
    let mut spent = 0u64;
    let mut burned = t.c.state.total_burned;
    for (nonce, (name, terms, price)) in cases.iter().enumerate() {
        let tx = alice.build_domain_register(name, *terms, fee, nonce as u64, 1).unwrap();
        match &tx {
            Tx::DomainRegister { price: p, .. } => assert_eq!(*p, *price, "{name}: tiered price"),
            _ => unreachable!(),
        }
        t.c.check_tx(&tx, &[]).unwrap();
        let reserve_before = t.c.state.reward_reserve;
        let b = t.mine(&alice, &[tx]);
        spent += price + fee;
        burned += price / 2;
        assert_eq!(t.c.state.total_burned, burned, "{name}: exactly 50% burned");
        let cb: u64 = match b.txs.last() {
            Some(Tx::Coinbase { outputs, payouts, .. }) => outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>(),
            _ => 0,
        };
        // reserve: + half the price + fee, - coinbase (subsidy + fee claimed by the miner)
        assert_eq!(t.c.state.reward_reserve + cb, reserve_before + price - price / 2 + fee);
        t.c.state.check_supply().unwrap();
        let d = t.c.state.resolve_domain(name).expect("resolves");
        assert!(d.active);
        assert_eq!(d.record.owner, veylon_crypto::hash::to_hex(&id));
        assert_eq!(d.record.expires_at_height - d.record.registered_height, DOMAIN_TERM_BLOCKS * *terms as u64);
    }
    assert_eq!(t.c.state.accounts[&id].available, 1_000 * UNIT - spent);
    assert_eq!(t.c.state.resolve_domain("WXYZ").unwrap().record.name, "wxyz.vey");
    assert!(t.c.state.resolve_domain("nobody-here").is_none());
}

#[test]
fn domain_duplicates_invalid_names_and_bad_price_rejected() {
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut alice = Wallet::generate();
    let mut bob = Wallet::generate();
    alice.ingest_genesis(&g).unwrap();
    bob.ingest_genesis(&g).unwrap();
    t.mine(&alice, &[]);
    funded(&mut t, &alice, 500 * UNIT);
    funded(&mut t, &bob, 500 * UNIT);
    let fee = t.c.state.params.min_fee;
    let tx = alice.build_domain_register("satoshi", 1, fee, 0, 1).unwrap();
    t.mine(&alice, &[tx]);
    // duplicate active registration by someone else
    let dup = bob.build_domain_register("SATOSHI.vey", 1, fee, 0, 1).unwrap();
    assert!(t.c.check_tx(&dup, &[]).unwrap_err().contains("already registered"));
    // invalid names never get to a tx
    for bad in ["ab", "-abc", "abc-", "a_b_c", "ab.cd", "xn--abc", "alicé", &"a".repeat(33), "abc.vey.vey"] {
        assert!(bob.build_domain_register(bad, 1, fee, 0, 1).is_err(), "{bad} must be rejected");
    }
    // hand-crafted txs that bypass the wallet: non-canonical name, wrong price, bad terms, bad sig
    let mk = |name: &str, terms: u32, price: u64| {
        let s = bob.account_signer().unwrap();
        let pk = s.public_key();
        let sig = s.sign(&domain_msg(&g.chain_id, &pk, name, terms, price, fee, 0));
        Tx::DomainRegister { owner_pk: pk, name: name.into(), terms, price, fee, nonce: 0, sig }
    };
    assert!(t.c.check_tx(&mk("Bobby", 1, UNIT), &[]).unwrap_err().contains("canonical"));
    assert!(t.c.check_tx(&mk("bobby", 1, 1), &[]).unwrap_err().contains("price must be exactly"));
    assert!(t.c.check_tx(&mk("bobby", 0, 0), &[]).unwrap_err().contains("terms"));
    assert!(t.c.check_tx(&mk("bobby", 11, 11 * UNIT), &[]).unwrap_err().contains("terms"));
    assert!(t.c.check_tx(&mk("bob", 1, 20 * UNIT), &[]).is_ok());
    let mut forged = mk("bobby", 1, UNIT);
    if let Tx::DomainRegister { name, .. } = &mut forged {
        *name = "bobbx".into();
    }
    assert!(t.c.check_tx(&forged, &[]).unwrap_err().contains("signature"));
    // insufficient balance
    let poor = Wallet::generate();
    let tx = poor.build_domain_register("poorman", 1, fee, 0, 1).unwrap();
    assert!(t.c.check_tx(&tx, &[]).unwrap_err().contains("insufficient"));
    t.c.state.check_supply().unwrap();
}

#[test]
fn domain_expiry_renewal_and_reregistration() {
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut alice = Wallet::generate();
    let mut bob = Wallet::generate();
    alice.ingest_genesis(&g).unwrap();
    bob.ingest_genesis(&g).unwrap();
    t.mine(&alice, &[]);
    funded(&mut t, &alice, 500 * UNIT);
    let bob_id = funded(&mut t, &bob, 500 * UNIT);
    let fee = t.c.state.params.min_fee;
    t.mine(&alice, &[alice.build_domain_register("quantum", 1, fee, 0, 1).unwrap()]);
    let exp0 = t.c.state.domains["quantum"].expires_at_height;
    // renewal by the owner extends the expiry and counts the renewal
    t.mine(&alice, &[alice.build_domain_register("quantum", 2, fee, 1, 1).unwrap()]);
    let d = &t.c.state.domains["quantum"];
    assert_eq!(d.expires_at_height, exp0 + 2 * DOMAIN_TERM_BLOCKS);
    assert_eq!(d.renewals, 1);
    assert_eq!(d.total_paid, 3 * UNIT);
    // renewal beyond the max lifetime (3 + 8 > 10 terms) is rejected
    assert!(t.c.check_tx(&alice.build_domain_register("quantum", 8, fee, 2, 1).unwrap(), &[]).unwrap_err().contains("max lifetime"));
    // simulate time passing: the name expires one block from now (test fixture)
    let h = t.c.state.height;
    t.c.state.domains.get_mut("quantum").unwrap().expires_at_height = h + 1;
    t.mine(&alice, &[]);
    t.mine(&alice, &[]);
    assert!(!t.c.state.resolve_domain("quantum").unwrap().active, "expired");
    // after expiry anyone can register it; a fresh record replaces the old one
    let tx = bob.build_domain_register("quantum", 1, fee, 0, 1).unwrap();
    t.c.check_tx(&tx, &[]).unwrap();
    t.mine(&alice, &[tx]);
    let d = t.c.state.resolve_domain("quantum.vey").unwrap();
    assert!(d.active);
    assert_eq!(d.record.owner, veylon_crypto::hash::to_hex(&bob_id));
    assert_eq!(d.record.renewals, 0);
    t.c.state.check_supply().unwrap();
}

// QIP-0023 flex domains (testnet only): 1-100 chars, 1 day .. forever, premium short names.
#[test]
fn domain_flex_short_long_day_and_forever() {
    let mut t = T { c: PowChain::new(pow_genesis("veylon-devnet-flex", 1_000_000, pp())).unwrap(), now: 1_000_000 };
    let g = t.c.genesis.clone();
    let day_blocks = 86_400_000 / g.params.block_time_ms;
    let mut alice = Wallet::generate();
    let mut bob = Wallet::generate();
    alice.ingest_genesis(&g).unwrap();
    bob.ingest_genesis(&g).unwrap();
    t.mine(&alice, &[]);
    let id = funded(&mut t, &alice, 200_000 * UNIT);
    funded(&mut t, &bob, 100_000 * UNIT);
    let fee = t.c.state.params.min_fee;
    let long = "a".repeat(100);
    // (name, days, expected price)
    let cases: [(&str, u32, u64); 5] = [
        ("x", 1, (500 * UNIT * 61).div_ceil(60)),
        ("ai", 1, (100 * UNIT * 61).div_ceil(60)),
        (&long, 1, (UNIT * 61).div_ceil(60)),
        ("oneday", 1, (UNIT * 61).div_ceil(60)),
        ("q", DOMAIN_FOREVER, (500 * UNIT * 7_360).div_ceil(60)),
    ];
    let burned = t.c.state.total_burned;
    let mut spent = 0;
    for (nonce, (name, days, price)) in cases.iter().enumerate() {
        let tx = alice.build_domain_register(name, *days, fee, nonce as u64, 1).unwrap();
        match &tx {
            Tx::DomainRegister { price: p, .. } => assert_eq!(*p, *price, "{name}: flex price"),
            _ => unreachable!(),
        }
        t.c.check_tx(&tx, &[]).unwrap();
        t.mine(&alice, &[tx]);
        spent += price + fee;
        // this chain has the Genesis Treasury: the whole price goes there, nothing is burned
        assert_eq!(t.c.state.total_burned, burned, "{name}: nothing burned");
        assert_eq!(t.c.state.treasury_balance(), spent - fee * (nonce as u64 + 1), "{name}: whole price in the treasury");
        t.c.state.check_supply().unwrap();
        let d = t.c.state.resolve_domain(name).expect("resolves");
        assert!(d.active);
        assert_eq!(d.record.owner, veylon_crypto::hash::to_hex(&id));
        if *days == DOMAIN_FOREVER {
            assert_eq!(d.record.expires_at_height, DOMAIN_NEVER_EXPIRES, "{name}: never expires");
        } else {
            assert_eq!(d.record.expires_at_height - d.record.registered_height, day_blocks * *days as u64, "{name}: {days} day(s)");
        }
    }
    assert_eq!(t.c.state.accounts[&id].available, 200_000 * UNIT - spent);
    // 101 chars and bad syntax are still rejected
    assert!(alice.build_domain_register(&"a".repeat(101), 1, fee, 5, 1).is_err());
    assert!(alice.build_domain_register("-x", 1, fee, 5, 1).is_err());
    // days out of range
    assert!(alice.build_domain_register("abc", 0, fee, 5, 1).is_err());
    assert!(alice.build_domain_register("abc", DOMAIN_FLEX_MAX_DAYS + 1, fee, 5, 1).is_err());
    // a forever name cannot be renewed, nor taken by someone else
    let err = t.c.check_tx(&alice.build_domain_register("q", 1, fee, 5, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("forever"), "{err}");
    let err = t.c.check_tx(&bob.build_domain_register("q", DOMAIN_FOREVER, fee, 0, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("already registered"), "{err}");
    // a 1-day name renews by days and can be upgraded to forever
    let exp0 = t.c.state.domains["oneday"].expires_at_height;
    t.mine(&alice, &[alice.build_domain_register("oneday", 30, fee, 5, 1).unwrap()]);
    assert_eq!(t.c.state.domains["oneday"].expires_at_height, exp0 + 30 * day_blocks);
    let err = t.c.check_tx(&alice.build_domain_register("oneday", DOMAIN_FLEX_MAX_DAYS, fee, 6, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("max lifetime"), "{err}");
    t.mine(&alice, &[alice.build_domain_register("oneday", DOMAIN_FOREVER, fee, 6, 1).unwrap()]);
    assert_eq!(t.c.state.domains["oneday"].expires_at_height, DOMAIN_NEVER_EXPIRES);
    // the 1-day name of bob expires after one day of blocks
    t.mine(&alice, &[bob.build_domain_register("b", 1, fee, 0, 1).unwrap()]);
    let h = t.c.state.height;
    assert!(t.c.state.domains["b"].expires_at_height <= h + day_blocks);
    // hand-crafted wrong price is rejected with the flex wording
    let s = bob.account_signer().unwrap();
    let pk = s.public_key();
    let sig = s.sign(&domain_msg(&g.chain_id, &pk, "bobby", 7, UNIT, fee, 1));
    let bad = Tx::DomainRegister { owner_pk: pk, name: "bobby".into(), terms: 7, price: UNIT, fee, nonce: 1, sig };
    let err = t.c.check_tx(&bad, &[]).unwrap_err();
    assert!(err.contains("7 day(s)"), "{err}");
    t.c.state.check_supply().unwrap();
}

// QIP-0027: names under names, the grace period and the cap. Expiry is forced in the state
// (a fixture like `funded`) instead of mining a day of blocks.
#[test]
fn domain_subdomains_grace_and_cap() {
    let mut t = T { c: PowChain::new(pow_genesis("veylon-devnet-flex", 1_000_000, pp())).unwrap(), now: 1_000_000 };
    let g = t.c.genesis.clone();
    let day_blocks = 86_400_000 / g.params.block_time_ms;
    let (mut alice, mut bob, mut carol) = (Wallet::generate(), Wallet::generate(), Wallet::generate());
    for w in [&mut alice, &mut bob, &mut carol] {
        w.ingest_genesis(&g).unwrap();
    }
    t.mine(&alice, &[]);
    let a = funded(&mut t, &alice, 10_000 * UNIT);
    let b = funded(&mut t, &bob, 10_000 * UNIT);
    let c = funded(&mut t, &carol, 10_000 * UNIT);
    let fee = t.c.state.params.min_fee;
    let hex = |x: &H256| veylon_crypto::hash::to_hex(x);
    t.mine(&alice, &[alice.build_domain_register("shop", 100, fee, 0, 1).unwrap()]);

    // only the owner of the parent can open a name under it
    let err = t.c.check_tx(&bob.build_domain_sub("shop", "pay", b, fee, 0).unwrap(), &[]).unwrap_err();
    assert!(err.contains("only the owner"), "{err}");
    let err = t.c.check_tx(&alice.build_domain_sub("missing", "pay", b, fee, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("not active"), "{err}");
    t.mine(&alice, &[alice.build_domain_sub("shop", "pay", b, fee, 1).unwrap()]);
    let d = t.c.state.resolve_domain("Pay.Shop.VEY").expect("resolves");
    assert!(d.active);
    assert_eq!(d.record.name, "pay.shop.vey");
    assert_eq!(d.record.owner, hex(&b));
    assert_eq!(d.record.expires_at_height, t.c.state.domains["shop"].expires_at_height);
    assert_eq!(d.record.total_paid, 0);
    // the subdomain owner opens one level further; depth stops at 4; 100 characters per part
    let long = "z".repeat(100);
    t.mine(&alice, &[bob.build_domain_sub("pay.shop", &long, c, fee, 0).unwrap()]);
    let l3 = format!("{long}.pay.shop");
    t.mine(&alice, &[carol.build_domain_sub(&l3, "d", c, fee, 0).unwrap()]);
    assert!(t.c.state.resolve_domain(&format!("d.{l3}")).unwrap().active);
    assert!(carol.build_domain_sub(&format!("d.{l3}"), "e", c, fee, 1).is_err(), "depth 4 is the limit");
    assert!(alice.build_domain_sub("shop", &"z".repeat(101), b, fee, 2).is_err());
    t.c.state.check_supply().unwrap();

    // expired parent: nothing under it resolves, and for 30 days only the old owner can come back
    let h = t.c.state.height;
    t.c.state.domains.get_mut("shop").unwrap().expires_at_height = h;
    assert!(!t.c.state.resolve_domain("shop").unwrap().active);
    assert_eq!(t.c.state.resolve_domain("shop").unwrap().held_until_height, Some(h + 30 * day_blocks));
    assert!(!t.c.state.resolve_domain("pay.shop").unwrap().active);
    let err = t.c.check_tx(&carol.build_domain_register("shop", 10, fee, 1, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("held for its previous owner"), "{err}");
    let err = t.c.check_tx(&bob.build_domain_sub("shop", "x", b, fee, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("not active"), "{err}");
    t.mine(&alice, &[alice.build_domain_register("shop", 10, fee, 2, 1).unwrap()]);
    let shop = t.c.state.domains["shop"].clone();
    assert_eq!(shop.expires_at_height, t.c.state.height + 10 * day_blocks, "paid from now, not from the old expiry");
    assert!(t.c.state.resolve_domain("pay.shop").unwrap().active, "a late renewal keeps the names under it");

    // remove: a stranger cannot, the parent owner can, and what hangs below goes too
    let err = t.c.check_tx(&carol.build_domain_sub("shop", "pay", [0u8; 32], fee, 1).unwrap(), &[]).unwrap_err();
    assert!(err.contains("only the owner"), "{err}");
    t.mine(&alice, &[alice.build_domain_sub("shop", "pay", [0u8; 32], fee, 3).unwrap()]);
    assert!(t.c.state.resolve_domain("pay.shop").is_none());
    assert!(t.c.state.resolve_domain(&l3).is_none());
    assert_eq!(t.c.state.domains.len(), 1);

    // after the grace period anyone can take the name, and it arrives empty
    t.mine(&alice, &[alice.build_domain_sub("shop", "mail", a, fee, 4).unwrap()]);
    // fixture: count a day as one block, so the 30 days of grace are 30 blocks
    let block_time = t.c.state.params.block_time_ms;
    t.c.state.params.block_time_ms = 86_400_000;
    t.c.state.domains.get_mut("shop").unwrap().expires_at_height = 1;
    while t.c.state.height < 31 {
        t.mine(&alice, &[]);
    }
    assert_eq!(t.c.state.resolve_domain("shop").unwrap().held_until_height, None);
    t.mine(&alice, &[carol.build_domain_register("shop", 1, fee, 1, 1).unwrap()]);
    assert_eq!(t.c.state.domains["shop"].owner, hex(&c));
    assert!(t.c.state.resolve_domain("mail.shop").is_none());
    t.c.state.params.block_time_ms = block_time;
    t.c.state.check_supply().unwrap();

    // one registration cannot fill the state without end
    t.mine(&alice, &[alice.build_domain_register("big", 100, fee, 5, 1).unwrap()]);
    let sample = t.c.state.domains["big"].clone();
    for i in 0..DOMAIN_MAX_SUBDOMAINS {
        t.c.state.domains.insert(format!("n{i}.big"), sample.clone());
    }
    let err = t.c.check_tx(&alice.build_domain_sub("big", "one-more", a, fee, 6).unwrap(), &[]).unwrap_err();
    assert!(err.contains("already has"), "{err}");
    // pointing an existing one again is still allowed
    t.c.check_tx(&alice.build_domain_sub("big", "n1", b, fee, 6).unwrap(), &[]).unwrap();
}

// Chains without flex domains (and mainnet before its activation block: see veylon-types flex_prices) keep the term rules:
// no 1-2 char names, no forever, terms 1-10. (A "veylon-mainnet" chain id here would switch the
// process-wide address network and break tests running in parallel.)
#[test]
fn domain_term_chain_rules_unchanged() {
    let mut t = T::new(pp());
    assert_eq!(domain_flex_from(&t.c.genesis.chain_id), None);
    let g = t.c.genesis.clone();
    let mut alice = Wallet::generate();
    alice.ingest_genesis(&g).unwrap();
    t.mine(&alice, &[]);
    funded(&mut t, &alice, 1_000 * UNIT);
    let fee = t.c.state.params.min_fee;
    for bad in ["a", "ai", &"a".repeat(33)] {
        assert!(alice.build_domain_register(bad, 1, fee, 0, 1).is_err(), "{bad}");
    }
    assert!(alice.build_domain_register("abc", DOMAIN_FOREVER, fee, 0, 1).is_err());
    assert!(alice.build_domain_register("abc", 11, fee, 0, 1).is_err());
    // a hand-crafted 2-char registration is rejected by consensus
    let s = alice.account_signer().unwrap();
    let pk = s.public_key();
    let sig = s.sign(&domain_msg(&g.chain_id, &pk, "ai", 1, 20 * UNIT, fee, 0));
    let tx = Tx::DomainRegister { owner_pk: pk, name: "ai".into(), terms: 1, price: 20 * UNIT, fee, nonce: 0, sig };
    assert!(t.c.check_tx(&tx, &[]).unwrap_err().contains("3-32"));
    let tx = alice.build_domain_register("abc", 1, fee, 0, 1).unwrap();
    t.mine(&alice, &[tx]);
    let d = t.c.state.resolve_domain("abc").unwrap();
    assert_eq!(d.record.expires_at_height - d.record.registered_height, DOMAIN_TERM_BLOCKS);
    assert_eq!(d.record.total_paid, 20 * UNIT);
}


// ------------------------------------------------------------------ P1b: unshield -> .vey on shielded chains
/// P1b end-to-end on a SHIELDED-enabled PoW chain (like testnet-v2): a miner mines (rewards arrive
/// as shielded notes), unshields part of them into its transparent account with a real STARK
/// proof, registers a ".vey" name from that balance (50% burned), and then still spends its
/// shielded change privately (the note tree is not desynced by transparent txs). The 1B supply
/// invariant holds after every block.
#[test]
fn unshield_then_domain_register_on_shielded_chain() {
    let mut t = T::new(pp());
    assert!(t.c.pp.shielded_enabled, "fixture must be a shielded-enabled chain");
    let g = t.c.genesis.clone();
    let mut miner = Wallet::generate();
    let bob = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..4 {
        blocks.push(t.mine(&miner, &[]));
        t.c.state.check_supply().unwrap();
    }
    sync(&mut miner, &blocks);
    let mined = miner.balance().spendable;
    assert!(mined > 30 * UNIT, "mined {mined}");
    let id = miner.current_account_id();
    // before: the transparent account is empty, so a .vey registration cannot be paid
    let fee = t.c.state.params.min_fee;
    let dr0 = miner.build_domain_register("abc", 1, fee, 0, 1).unwrap();
    assert!(t.c.check_tx(&dr0, &[]).unwrap_err().contains("insufficient"));

    // 1) unshield 25 VEY into the miner's own transparent account
    let amount = 25 * UNIT;
    let un = miner.build_unshield(None, amount, fee).unwrap();
    match &un {
        Tx::Unshield { bundle, to } => {
            assert_eq!(*to, id);
            assert_eq!(bundle.public_out, amount);
            assert_eq!(bundle.fee, fee);
        }
        _ => unreachable!(),
    }
    t.c.check_tx(&un, &[]).unwrap();
    // redirecting the funds to another account breaks the binding signature
    let mut stolen = un.clone();
    if let Tx::Unshield { to, .. } = &mut stolen {
        *to = bob.current_account_id();
    }
    assert!(t.c.check_tx(&stolen, &[]).unwrap_err().contains("binding"));
    // changing the public amount breaks binding sig / proof
    let mut inflated = un.clone();
    if let Tx::Unshield { bundle, .. } = &mut inflated {
        bundle.public_out += UNIT;
    }
    assert!(t.c.check_tx(&inflated, &[]).is_err());
    miner.mark_pending(&un);
    let pool_before = t.c.state.shielded_pool;
    let b = t.mine(&miner, std::slice::from_ref(&un));
    t.c.state.check_supply().unwrap();
    assert!(b.txs.contains(&un));
    assert_eq!(t.c.state.accounts[&id].available, amount, "exactly the unshielded amount is transparent");
    let cb: u64 = match b.txs.last() {
        Some(Tx::Coinbase { outputs, .. }) => outputs.iter().map(|o| o.amount).sum(),
        _ => 0,
    };
    // pool: - (amount + fee) by the unshield, + coinbase notes minted in the same block
    assert_eq!(t.c.state.shielded_pool + amount + fee, pool_before + cb);
    // the same notes cannot be unshielded twice
    assert!(t.c.check_tx(&un, &[]).is_err());
    sync(&mut miner, std::slice::from_ref(&b));

    // 2) register "abc.vey" (3 chars: 20 VEY under FEES_V2) from the unshielded balance
    let price = domain_price_for(&g.chain_id, "abc", 1).unwrap();
    assert_eq!(price, 20 * UNIT);
    let burned0 = t.c.state.total_burned;
    let dr = miner.build_domain_register("abc", 1, fee, 0, 1).unwrap();
    t.c.check_tx(&dr, &[]).unwrap();
    let b2 = t.mine(&miner, &[dr]);
    t.c.state.check_supply().unwrap();
    assert_eq!(t.c.state.total_burned - burned0, price / 2, "50% of the price burned");
    assert_eq!(t.c.state.accounts[&id].available, amount - price - fee);
    let d = t.c.state.resolve_domain("abc.vey").expect("registered");
    assert!(d.active);
    assert_eq!(d.record.owner, veylon_crypto::hash::to_hex(&id));
    sync(&mut miner, std::slice::from_ref(&b2));

    // 3) the wallet's note tree still matches the chain: a private spend of the change works
    let send = miner.build_send(&[Recipient { address: bob.address().unwrap(), amount: UNIT, memo: "after .vey".into() }], fee).unwrap();
    t.c.check_tx(&send, &[]).unwrap();
    t.mine(&miner, &[send]);
    t.c.state.check_supply().unwrap();
    eprintln!(
        "P1b numbers: mined {} VEY in 4 blocks; unshielded {} VEY (fee {} base units); .vey 'abc' price {} VEY, burned {} VEY; transparent left {} base units; total_burned {}",
        mined / UNIT, amount / UNIT, fee, price / UNIT, (price / 2) / UNIT, t.c.state.accounts[&id].available, t.c.state.total_burned
    );
}

/// Fast payments, point 1: a miner may take the reward as public account credits on a shielded chain
/// (where the rule is active). The whole balance then moves in ONE signed transaction.
#[test]
fn public_payout_one_balance_one_transaction() {
    let g = pow_genesis("veylon-devnet-sm", 1_000_000, pp());
    let mut t = T { c: PowChain::new(g.clone()).unwrap(), now: 1_000_000 };
    t.c.public_payout = true;
    assert!(t.c.pp.shielded_enabled);
    let mut miner = Wallet::generate();
    let bob = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    let pool0 = t.c.state.shielded_pool;
    let mut blocks = vec![];
    for _ in 0..30 {
        blocks.push(t.mine(&miner, &[]));
        t.c.state.check_supply().unwrap();
    }
    sync(&mut miner, &blocks);
    let id = miner.current_account_id();
    assert_eq!(addr(&miner).account_id, id, "the payout account is the wallet's account");
    let total = t.c.state.accounts[&id].available;
    assert!(total > 0, "public credits arrived");
    assert_eq!(miner.balance().unspent_notes, 0, "no shielded notes were minted");
    assert_eq!(t.c.state.shielded_pool, pool0, "the shielded pool did not grow");
    // every block carries one public payout and no shielded output
    for b in &blocks {
        match b.txs.last() {
            Some(Tx::Coinbase { outputs, payouts, .. }) => {
                assert!(outputs.is_empty());
                assert_eq!(payouts.len(), 1);
            }
            _ => panic!("no coinbase"),
        }
    }
    // 30 small rewards leave in ONE transaction (no 4-input limit, no merging)
    let fee = t.c.state.params.min_fee;
    let tx = miner.build_transfer(bob.current_account_id(), total - fee, fee, 0).unwrap();
    t.c.check_tx(&tx, &[]).unwrap();
    t.mine(&miner, std::slice::from_ref(&tx));
    t.c.state.check_supply().unwrap();
    assert_eq!(t.c.state.accounts[&bob.current_account_id()].available, total - fee);
    // the shielded tree is untouched by public credits: a later private spend still works
}

/// Where the rule is not active (unknown chains, mainnet before 58 000) the opt-in does nothing and a block
/// that tries to use public payouts on a shielded chain is invalid.
#[test]
fn public_payout_is_refused_where_the_rule_is_not_active() {
    let mut t = T::new(pp()); // "veylon-devnet-test": not in the fast-payment table
    t.c.public_payout = true;
    let miner = Wallet::generate();
    let b = t.mine(&miner, &[]);
    match b.txs.last() {
        Some(Tx::Coinbase { outputs, payouts, .. }) => {
            assert!(!outputs.is_empty() && payouts.is_empty(), "flag ignored: shielded note minted");
        }
        _ => panic!("no coinbase"),
    }
    // hand-built block with a public payout on this chain
    t.now += 1_000;
    let mut blk = t.c.template(&[(addr(&miner), 1)], Algo::Cpu, &[], t.now, 0).unwrap();
    let Some(Tx::Coinbase { height, extra, outputs, .. }) = blk.txs.pop() else { panic!() };
    let amount: u64 = outputs.iter().map(|o| o.amount).sum();
    blk.txs.push(Tx::Coinbase { height, outputs: vec![], extra, payouts: vec![Payout { account: addr(&miner).account_id, amount }] });
    blk.header.tx_root = tx_root(&blk.txs);
    let blk = solve(&t.c.pp, blk, 0, 1_000_000).unwrap();
    assert!(t.c.add_block(blk, t.now, true).is_err(), "public payout must be invalid where the rule is off");
    // and the real mainnet id starts only at block 58 000
    assert!(!veylon_types::fastpay::public_payout_active("veylon-mainnet", 57_999));
    assert!(veylon_types::fastpay::public_payout_active("veylon-mainnet", 58_000));
}

#[test]
fn unshield_rejected_without_amount_and_on_transparent_chains() {
    // zero public_out is not an unshield
    let mut t = T::new(pp());
    let g = t.c.genesis.clone();
    let mut miner = Wallet::generate();
    miner.ingest_genesis(&g).unwrap();
    let mut blocks = vec![];
    for _ in 0..2 {
        blocks.push(t.mine(&miner, &[]));
    }
    sync(&mut miner, &blocks);
    assert!(miner.build_unshield(None, 0, 100_000).is_err());
    // shielded transactions disabled (mainnet at genesis): an unshield bundle is refused
    let mut t2 = T::new(PowParams { shielded_enabled: false, ..pp() });
    let un = miner.build_unshield(None, UNIT, 100_000).unwrap();
    let err = t2.c.check_tx(&un, &[]).unwrap_err();
    assert!(err.contains("DISABLED"), "{err}");
    t2.mine(&miner, &[]);
    t2.c.state.check_supply().unwrap();
}


/// Hostile: anyone can send blocks with made-up parents and no proof of work. The store that holds
/// them must stay inside its limits, forget them, and still accept a real block that arrives early.
#[test]
fn fake_orphan_flood_stays_bounded_and_honest_sync_still_works() {
    let mut a = T::new(pp());
    let m = Wallet::generate();
    let b1 = a.mine(&m, &[]);
    let b2 = a.mine(&m, &[]);
    let mut b = T::new(pp());
    let fake = |parent: u64, child: u64| {
        let mut f = b2.clone();
        f.header.parent = [0xAB; 32];
        f.header.parent[..8].copy_from_slice(&parent.to_le_bytes());
        f.header.timestamp_ms = child;
        f
    };
    for p in 0..5_000u64 {
        for c in 0..20u64 {
            assert_eq!(b.c.add_block(fake(p, c), a.now, true).unwrap(), Added::Orphan);
        }
    }
    let (blocks, bytes) = b.c.orphan_stats();
    println!("after 100000 fake blocks: {blocks} kept, {bytes} bytes");
    assert!(blocks <= ORPHAN_MAX_BLOCKS && bytes <= ORPHAN_MAX_BYTES);
    // a real block that arrives before its parent is still kept and connected
    assert_eq!(b.c.add_block(b2.clone(), a.now, true).unwrap(), Added::Orphan);
    assert_eq!(b.c.add_block(b1, a.now, true).unwrap(), Added::Tip);
    assert_eq!(b.c.height(), 2);
    // fakes expire: the next early block drops everything older than the time limit
    let later = a.now + ORPHAN_TTL_MS + 1;
    b.c.add_block(fake(9_999, 1), later, true).unwrap();
    assert_eq!(b.c.orphan_stats().0, 1);
}

/// The byte limit holds with large blocks, and one oversized block is not kept at all.
#[test]
fn large_fake_orphans_respect_the_byte_limit() {
    let mut a = T::new(pp());
    let m = Wallet::generate();
    a.mine(&m, &[]);
    let b2 = a.mine(&m, &[]);
    let mut b = T::new(pp());
    let big = |i: u64, len: usize| {
        let mut f = b2.clone();
        f.header.parent = [0xCD; 32];
        f.header.parent[..8].copy_from_slice(&i.to_le_bytes());
        f.txs = vec![Tx::DomainRegister { owner_pk: vec![7; len], name: "a".into(), terms: 1, price: 0, fee: 0, nonce: 0, sig: vec![] }];
        f.header.tx_root = veylon_types::tx_root(&f.txs);
        f
    };
    for i in 0..100u64 {
        b.c.add_block(big(i, 1_000_000), a.now, true).unwrap();
    }
    let (blocks, bytes) = b.c.orphan_stats();
    println!("after 100 large fake blocks: {blocks} kept, {bytes} bytes");
    assert!(blocks >= 1 && bytes <= ORPHAN_MAX_BYTES);
    let before = b.c.orphan_stats();
    b.c.add_block(big(1_000, 17 * 1024 * 1024), a.now, true).unwrap();
    assert_eq!(b.c.orphan_stats(), before);
}

/// Hostile: a real header sent with a different body must not make the node refuse the real block.
#[test]
fn a_swapped_body_cannot_poison_a_real_block() {
    let mut a = T::new(pp());
    let m = Wallet::generate();
    let b1 = a.mine(&m, &[]);
    let mut swapped = b1.clone();
    swapped.txs.clear();
    let mut b = T::new(pp());
    assert!(b.c.add_block(swapped, a.now, true).is_err());
    assert_eq!(b.c.add_block(b1, a.now, true).unwrap(), Added::Tip);
}

/// QIP-0036: a hidden branch that is only a little heavier is held; one that is heavy enough
/// still wins; a natural two-block race is never held; with the guard off the old rule applies.
#[test]
fn reorg_guard_holds_hidden_branches() {
    let alice = Wallet::generate();
    let bob = Wallet::generate();
    // common history of 3 blocks, then honest = 8 more, attacker = 9 more (depth 8, barely heavier)
    fn forked(honest: usize, attacker: usize, guard: Option<u64>) -> (T, T, Vec<PowBlock>, Vec<PowBlock>) {
        let alice = Wallet::generate();
        let bob = Wallet::generate();
        let mut a = T::new(pp());
        let mut b = T::new(pp());
        a.c.guard_override = guard;
        for _ in 0..3 {
            let blk = a.mine(&alice, &[]);
            b.c.add_block(blk, a.now, true).unwrap();
        }
        b.now = a.now;
        let ha: Vec<PowBlock> = (0..honest).map(|_| a.mine(&alice, &[])).collect();
        let hb: Vec<PowBlock> = (0..attacker).map(|_| b.mine(&bob, &[])).collect();
        (a, b, ha, hb)
    }
    let _ = (&alice, &bob);
    // 1. barely heavier hidden branch of depth 8: held (needs 160 %), the node stays
    let (mut a, b, _ha, hb) = forked(8, 9, Some(0));
    let tip_before = a.c.tip();
    assert!(b.c.tip_work() > a.c.tip_work());
    for blk in &hb {
        let r = a.c.add_block(blk.clone(), b.now, true).unwrap();
        assert!(matches!(r, Added::Side | Added::Reorg { .. }), "{r:?}");
    }
    assert_eq!(a.c.tip(), tip_before, "a barely heavier hidden branch must not take over");
    assert!(a.c.guard_held > 0 && a.c.guard_held_deepest >= 3);
    assert_eq!(a.c.reorgs, 0);
    // 2. the same blocks with the guard off: the old rule switches
    let (mut a2, b2, _ha2, hb2) = forked(8, 9, Some(u64::MAX));
    for blk in &hb2 {
        a2.c.add_block(blk.clone(), b2.now, true).unwrap();
    }
    assert_eq!(a2.c.tip(), b2.c.tip());
    assert_eq!(a2.c.reorgs, 1);
    // 3. a branch that is much heavier (8 vs 22 blocks) still wins with the guard on
    let (mut a3, b3, _ha3, hb3) = forked(8, 22, Some(0));
    for blk in &hb3 {
        a3.c.add_block(blk.clone(), b3.now, true).unwrap();
    }
    assert_eq!(a3.c.tip(), b3.c.tip(), "an overwhelming branch is not blocked (no permanent split)");
    // 4. a natural race of depth 2 is never held
    let (mut a4, b4, _ha4, hb4) = forked(2, 3, Some(0));
    for blk in &hb4 {
        a4.c.add_block(blk.clone(), b4.now, true).unwrap();
    }
    assert_eq!(a4.c.tip(), b4.c.tip());
    assert_eq!(a4.c.guard_held, 0);
    a4.c.state.check_supply().unwrap();
}

/// QIP-0038: a block stamped long after its parent needs a lower difficulty (halved per
/// half-life beyond the grace); the old difficulty is then refused, and a normal-paced block
/// is unaffected.
#[test]
fn stall_decay_lowers_required_difficulty_after_a_long_gap() {
    let alice = Wallet::generate();
    let mut t = T::new(PowParams { initial_difficulty: [4096, 4096], ..pp() });
    t.c.stall_override = Some(0);
    for _ in 0..4 {
        t.mine(&alice, &[]);
    }
    let parent = t.c.tip();
    let pts = t.c.ancestors(&parent, 1)[0].timestamp_ms;
    let normal = t.c.required_difficulty(&parent, Algo::Cpu, pts + 1_000);
    assert_eq!(normal, t.c.required_difficulty(&parent, Algo::Cpu, pts + STALL_GRACE_MS), "no decay inside the grace");
    let late_ts = pts + 10 * 60 * 1_000;
    let late = t.c.required_difficulty(&parent, Algo::Cpu, late_ts);
    assert!(late < normal / 100, "10 minutes of stall must cut the difficulty a lot: {late} vs {normal}");
    // a template built at that time carries the lowered difficulty and is accepted
    let tpl = t.c.template(&[(addr(&alice), 1)], Algo::Cpu, &[], late_ts, 0).unwrap();
    assert_eq!(tpl.header.difficulty, late);
    let ok = solve(&t.c.pp, tpl.clone(), 0, 1_000_000).unwrap();
    // the same block claiming the undecayed difficulty is refused
    let mut cheat = tpl.clone();
    cheat.header.difficulty = normal;
    let cheat = solve(&t.c.pp, cheat, 0, 1_000_000).unwrap();
    let err = t.c.add_block(cheat, late_ts, true).unwrap_err();
    assert!(err.contains("wrong difficulty"), "{err}");
    assert_eq!(t.c.add_block(ok, late_ts, true).unwrap(), Added::Tip);
    // and the rule is off before its activation height
    t.c.stall_override = Some(u64::MAX);
    assert_eq!(t.c.required_difficulty(&t.c.tip(), Algo::Cpu, late_ts + 1_000_000), t.c.next_difficulty(&t.c.tip(), Algo::Cpu));
}

#[test]
fn stall_decay_mainnet_height_is_the_approved_one() {
    // owner written order 2026-12-23: QIP-0038 activates on mainnet at height 55,300 (moved from 62,000)
    assert_eq!(STALL_DECAY_MAINNET_HEIGHT, 55_300);
    assert_eq!(STALL_DECAY_TESTNET_HEIGHT, 62_000);
}

#[test]
fn reorg_guard_mainnet_height_is_the_ordered_one() {
    // owner's order 2026-12-23: QIP-0036 activates on mainnet at height 58,000 (release 3.0.19)
    assert_eq!(GUARD_MAINNET_HEIGHT, 58_000);
}

/// QIP-0036 sweep: hidden branches of depth 5, 20 and 50 that are one block heavier than the honest one
/// are held; the same attackers with clearly more work win (no permanent split); a node that joins late and
/// receives the honest chain in order follows it with nothing held.
#[test]
fn reorg_guard_depth_sweep_and_late_joiner() {
    fn forked(common: usize, honest: usize, attacker: usize) -> (T, T) {
        let alice = Wallet::generate();
        let bob = Wallet::generate();
        let mut a = T::new(PowParams { max_reorg_depth: 100, ..pp() });
        let mut b = T::new(PowParams { max_reorg_depth: 100, ..pp() });
        a.c.guard_override = Some(0);
        b.c.guard_override = Some(0);
        for _ in 0..common {
            let blk = a.mine(&alice, &[]);
            b.c.add_block(blk, a.now, true).unwrap();
        }
        b.now = a.now;
        for _ in 0..honest {
            a.mine(&alice, &[]);
        }
        for _ in 0..attacker {
            b.mine(&bob, &[]);
        }
        (a, b)
    }
    fn feed(a: &mut T, b: &T) {
        let blocks: Vec<PowBlock> = (1..=b.c.height()).filter_map(|h| b.c.block_at(h).map(|x| x.into_owned())).collect();
        for blk in blocks {
            if let Err(e) = a.c.add_block(blk, b.now, true) {
                if !e.contains("already") && !e.contains("known") { eprintln!("feed err: {e}"); }
            }
        }
    }
    for depth in [5usize, 20, 50] {
        // one block heavier than the honest branch: held
        let (mut a, b) = forked(3, depth, depth + 1);
        let tip = a.c.tip();
        feed(&mut a, &b);
        assert_eq!(a.c.tip(), tip, "depth {depth}: one block more work must not take over");
        assert!(a.c.guard_held > 0, "depth {depth}: the guard must have held");
        // more work than the guard asks for (100 % + 10 % x (depth - 2)): wins
        let (mut a2, b2) = forked(3, depth, depth * (10 + depth - 2) / 10 + 8);
        feed(&mut a2, &b2);
        assert_eq!(a2.c.tip(), b2.c.tip(), "depth {depth}: an overwhelming branch must still win");
    }
    // late joiner: honest chain in order, nothing held, same tip
    let (a, _b) = forked(3, 60, 0);
    let mut late = T::new(PowParams { max_reorg_depth: 100, ..pp() });
    late.c.guard_override = Some(0);
    late.now = a.now;
    feed(&mut late, &a);
    assert_eq!(late.c.tip(), a.c.tip());
    assert_eq!(late.c.guard_held, 0);
}

#[test]
fn a_block_template_never_outgrows_one_peer_message() {
    // a shielded transaction is ~165 KB on the wire: the 23rd fits, the 24th does not
    let tx = 165_500usize;
    let mut used = 0usize;
    let mut n = 0;
    while fits_peer_message(used, tx) {
        used += tx;
        n += 1;
    }
    assert_eq!(n, 23);
    assert!(used + 256 * 1024 <= 4 * 1024 * 1024, "keeps room for the envelope and the coinbase");
    assert!(!fits_peer_message(usize::MAX, 1));
    assert!(fits_peer_message(0, 1_000));
}

/// The queue's view must judge every transaction exactly as replaying everything from the tip does,
/// and a refused one must leave no trace in it.
#[test]
fn pending_view_judges_like_a_full_replay() {
    use veylon_crypto::keys::WalletKeys;
    const CHAIN: &str = "veylon-devnet-flex"; // public payouts are valid here from the start
    let mut t = T { c: PowChain::new(pow_genesis(CHAIN, 1_000_000, pp())).unwrap(), now: 1_000_000 };
    t.c.public_payout = true;
    let senders = [WalletKeys::from_seed([1; 32]), WalletKeys::from_seed([2; 32])];
    for i in 0..8 {
        t.now += 1_000;
        let algo = if t.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let b = t.c.template(&[(senders[i % 2].address(), 1)], algo, &[], t.now, 0).unwrap();
        let b = solve(&t.c.pp, b, 0, 1_000_000).unwrap();
        assert_eq!(t.c.add_block(b, t.now, true).unwrap(), Added::Tip);
    }
    let min_fee = t.c.genesis.params.min_fee;
    let balance = t.c.state.accounts[&senders[0].account_id()].available;
    assert!(balance > 1_000 * min_fee, "the test sender needs coins: {balance}");

    // the old way: a fresh copy of the tip, everything that waits, then the new one
    let replay = |c: &PowChain, waiting: &[Tx], tx: &Tx| {
        let mut s = c.state.clone();
        s.height += 1;
        for w in waiting {
            s.apply_tx(w, u32::MAX).unwrap();
        }
        let r = s.apply_tx(tx, u32::MAX);
        (r, s)
    };

    let mut view = t.c.pending_view();
    let (mut waiting, mut nonces, mut refused): (Vec<Tx>, [u64; 2], usize) = (vec![], [0, 0], 0);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..400 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let who = (x % 2) as usize;
        let key = &senders[who].account;
        let pk = key.public_key().to_vec();
        let kind = (x >> 8) % 10;
        let nonce = match kind {
            0 => nonces[who] + 1,
            1 => nonces[who].saturating_sub(1),
            _ => nonces[who],
        };
        let amount = if kind == 2 { balance.saturating_mul(10) } else { 1 + (x >> 16) % 5 };
        let fee = if kind == 3 { min_fee.saturating_sub(1) } else { min_fee + (x >> 24) % 3 };
        let to = [7u8; 32];
        let mut sig = key.sign(&transfer_msg(CHAIN, &pk, &to, amount, fee, nonce));
        if kind == 4 {
            sig[100] ^= 1;
        }
        let tx = Tx::Transfer { from_pk: pk, to, amount, fee, nonce, sig };

        let (old, _) = replay(&t.c, &waiting, &tx);
        let new = view.push(&tx);
        assert_eq!(new, old, "kind {kind}");
        assert_eq!(t.c.check_tx(&tx, &waiting), old, "kind {kind}");
        match new {
            Ok(()) => {
                nonces[who] += 1;
                waiting.push(tx);
            }
            Err(_) => refused += 1,
        }
    }
    assert!(waiting.len() > 100 && refused > 50, "{} accepted, {refused} refused", waiting.len());

    let last = waiting.pop().unwrap();
    let (_, expected) = replay(&t.c, &waiting, &last);
    assert_eq!(format!("{:?}", view.state.accounts), format!("{:?}", expected.accounts));
    assert_eq!(view.state.reward_reserve, expected.reward_reserve);
    assert_eq!(view.state.total_fees, expected.total_fees);
    assert_eq!(view.state.tree.len(), expected.tree.len());
}

/// A remembered signature answers only for exactly the same key, message and signature bytes.
#[test]
fn signature_cache_answers_only_for_the_same_bytes() {
    use veylon_crypto::keys::WalletKeys;
    let t = T::new(pp());
    let keys = WalletKeys::from_seed([3; 32]);
    let key = &keys.account;
    let pk = key.public_key().to_vec();
    let msg = [5u8; 32];
    let sig = key.sign(&msg);
    assert!(t.c.state.sig_ok(&pk, &msg, &sig));
    assert!(t.c.state.sig_ok(&pk, &msg, &sig), "the remembered answer");
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(!t.c.state.sig_ok(&pk, &msg, &bad));
    assert!(!t.c.state.sig_ok(&pk, &[6u8; 32], &sig));
    let other = WalletKeys::from_seed([4; 32]);
    let other = other.account.public_key().to_vec();
    assert!(!t.c.state.sig_ok(&other, &msg, &sig));
    // bytes moved from one field into the next are a different question
    assert!(!t.c.state.sig_ok(&pk[..pk.len() - 1], &msg, &sig));
}
