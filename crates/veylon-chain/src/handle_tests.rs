//! Module HANDLE v1 (vey1@ names) end to end on a mined test chain: signalling, a free claim by a
//! wallet with no balance, payment to the name, rotation, switch-off and every rejection.
//! Run with --nocapture to see the measured numbers (lines starting with "METRICS").
use super::*;
use std::time::Instant;
use veylon_crypto::hash::to_hex;
use veylon_crypto::keys::Address;
use veylon_types::handle::*;
use veylon_wallet_core::{Recipient, Wallet};

const BIT: u32 = 1 << HANDLE_DEPLOYMENT_BIT;

fn pp() -> PowParams {
    PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [2, 2], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_reorg_depth: 20, max_future_ms: 3_600_000, signal_window: 4, shielded_enabled: false, ..PowParams::mainnet_default() }
}

struct T {
    c: PowChain,
    now: u64,
    miner: Wallet,
}

impl T {
    fn new() -> T {
        T::with(pp())
    }
    fn with(p: PowParams) -> T {
        let c = PowChain::new(pow_genesis("veylon-devnet-handles", 1_000_000, p)).unwrap();
        let mut miner = Wallet::generate();
        miner.ingest_genesis(&c.genesis).unwrap();
        T { c, now: 1_000_000, miner }
    }
    fn mine_bits(&mut self, txs: &[Tx], bits: u32) -> PowBlock {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, bits).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        self.c.state.check_supply().expect("supply invariant");
        b
    }
    fn mine(&mut self, txs: &[Tx]) -> PowBlock {
        self.mine_bits(txs, BIT)
    }
    fn activate(&mut self) {
        for _ in 0..8 {
            self.mine(&[]);
        }
        assert!(self.c.state.handles_enabled(), "{:?}", self.c.state.deployments);
    }
    fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    fn anchor(&self) -> H256 {
        *self.c.state.anchors.back().unwrap()
    }
    fn claim(&self, w: &Wallet) -> Tx {
        let (counter, _) = self.c.state.handle_candidates(&w.current_account_id(), 1)[0].clone();
        w.build_handle_claim(open_tier(self.c.state.handles.len() as u64).id, counter, self.anchor(), self.c.state.handle_pow_bits_hint()).unwrap()
    }
    fn balance(&self, id: &H256) -> u64 {
        self.c.state.accounts.get(id).map(|a| a.available).unwrap_or(0)
    }
    fn rejected(&self, tx: &Tx, want: &str) {
        let e = self.c.check_tx(tx, &[]).expect_err(want);
        assert!(e.contains(want), "expected '{want}', got '{e}'");
    }
    fn proof(&self, name: &str) -> (HandleProof, PowBlock, PowBlock) {
        let v = self.c.state.resolve_handle(name).unwrap().unwrap();
        let rec: HandleProof = serde_json::from_value(serde_json::to_value(&v).unwrap()).unwrap();
        let claim = self.c.block_at(rec.claimed_height).unwrap().clone();
        let last = self.c.block_at(rec.updated_height).unwrap().clone();
        (rec, claim, last)
    }
}

fn name_of(tx: &Tx) -> String {
    match tx {
        Tx::HandleClaim { name, .. } => name.clone(),
        _ => panic!("not a claim"),
    }
}

#[test]
fn zero_balance_wallet_claims_receives_rotates_and_switches_off() {
    let mut t = T::new();
    let friend = t.wallet();
    let friend_id = friend.current_account_id();
    t.mine(&[]);
    // not yet signalled: refused
    t.rejected(&t.claim(&friend), "not switched on");
    t.activate();

    // 1. a wallet that owns nothing claims a free name
    assert!(!t.c.state.accounts.contains_key(&friend_id));
    let t0 = Instant::now();
    let claim = t.claim(&friend);
    let build_ms = t0.elapsed().as_millis();
    let name = name_of(&claim);
    let size = serde_json::to_vec(&claim).unwrap().len();
    t.mine(std::slice::from_ref(&claim));
    let h = t.c.state.resolve_handle(&name.to_uppercase()).unwrap().unwrap();
    assert_eq!((h.pay_to, h.record.active, h.record.seq), (friend_id, true, 0));
    assert_eq!(t.balance(&friend_id), 0);
    println!("METRICS claim {name}: built in {build_ms} ms (incl. proof of work), {size} bytes of JSON, fee 0");

    // 2. somebody else pays the name; the money arrives at the long address
    let mut payer = Wallet::from_seed_hex(&t.miner.seed_hex().unwrap()).unwrap();
    payer.ingest_genesis(&t.c.genesis).unwrap();
    let (rec, cb, lb) = t.proof(&name);
    let signed = verify_proof(&t.c.genesis.chain_id, &name, &rec, &cb, &lb).unwrap();
    assert_eq!(signed, friend.handle_address().unwrap());
    assert_eq!(h.record.fingerprint, handle_fingerprint(&signed));
    // the offline contact card carries the same address; any change to it is noticed
    let card = friend.build_contact_card(&name).unwrap();
    assert_eq!(card.verify().unwrap().account_id, friend_id);
    let mut swapped = card.clone();
    swapped.address = payer.handle_address().unwrap();
    assert!(swapped.verify().unwrap_err().contains("signature"));
    let mut renamed = card.clone();
    renamed.owner_pk = payer.account_pk().unwrap();
    assert!(renamed.verify().unwrap_err().contains("does not come from the key"));
    let amount = 1_000;
    let pay = payer.build_transfer(rec.target, amount, t.c.state.params.min_fee, t.c.state.accounts[&payer.current_account_id()].nonce).unwrap();
    t.mine(&[pay]);
    assert_eq!(t.balance(&friend_id), amount);
    println!("METRICS paid {amount} base units to {name} -> account {}", to_hex(&friend_id));

    // 3. one handle per wallet, names cannot be chosen or taken over
    t.rejected(&t.claim(&friend), "already has the handle");
    let thief = t.wallet();
    let stolen = match claim.clone() {
        Tx::HandleClaim { tier, counter, address, anchor, pow_nonce, sig, .. } => Tx::HandleClaim { owner_pk: thief.account_pk().unwrap(), name: name.clone(), tier, counter, address, anchor, pow_nonce, sig },
        _ => unreachable!(),
    };
    t.rejected(&stolen, "not generated from this wallet's key");
    let good = t.claim(&thief);
    let Tx::HandleClaim { owner_pk, name: n2, tier, counter, address, anchor, pow_nonce, sig } = good.clone() else { unreachable!() };
    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 1;
    t.rejected(&Tx::HandleClaim { owner_pk: owner_pk.clone(), name: n2.clone(), tier, counter, address: address.clone(), anchor, pow_nonce, sig: bad_sig }, "bad handle signature");
    t.rejected(&Tx::HandleClaim { owner_pk: owner_pk.clone(), name: n2.clone(), tier, counter, address: address.clone(), anchor, pow_nonce, sig: vec![] }, "bad handle signature");
    let msg = handle_claim_msg(&t.c.genesis.chain_id, &owner_pk, &n2, tier, counter, &address, &anchor);
    let lazy = (0..).find(|n| !handle_pow_ok(&msg, *n, 20)).unwrap();
    t.rejected(&Tx::HandleClaim { owner_pk: owner_pk.clone(), name: n2.clone(), tier, counter, address: address.clone(), anchor, pow_nonce: lazy, sig: sig.clone() }, "proof of work");
    t.rejected(&Tx::HandleClaim { owner_pk: owner_pk.clone(), name: n2.clone(), tier, counter, address: address.clone(), anchor: [9; 32], pow_nonce, sig: sig.clone() }, "anchor");
    // a new name cannot be pointed at somebody else's address
    t.rejected(&Tx::HandleClaim { owner_pk, name: n2, tier, counter, address: friend.handle_address().unwrap(), anchor, pow_nonce, sig }, "own address");

    // 4. rotation: only the owner, in order, after the cooldown
    let home = t.wallet();
    let (new_home, new_home_id) = (home.handle_address().unwrap(), home.current_account_id());
    for _ in 0..HANDLE_UPDATE_COOLDOWN {
        t.mine(&[]);
    }
    let by_thief = thief.build_handle_update(&name, thief.handle_address().unwrap(), true, 1, t.anchor(), 20).unwrap();
    t.rejected(&by_thief, "only the wallet that owns");
    let rotate = friend.build_handle_update(&name, new_home.clone(), true, 1, t.anchor(), 20).unwrap();
    let forged = match rotate.clone() {
        Tx::HandleUpdate { owner_pk, name, active, seq, anchor, pow_nonce, sig, .. } => Tx::HandleUpdate { owner_pk, name, address: thief.handle_address().unwrap(), active, seq, anchor, pow_nonce, sig },
        _ => unreachable!(),
    };
    // a changed address breaks both the signature and the proof of work
    assert!(t.c.check_tx(&forged, &[]).is_err());
    t.mine(std::slice::from_ref(&rotate));
    assert_eq!(t.c.state.resolve_handle(&name).unwrap().unwrap().pay_to, new_home_id);
    let (rec, cb, lb) = t.proof(&name);
    assert_eq!(verify_proof(&t.c.genesis.chain_id, &name, &rec, &cb, &lb).unwrap(), new_home);
    // a server that lies about the address is caught by the signature check
    let mut lie = rec.clone();
    lie.target = thief.current_account_id();
    assert!(verify_proof(&t.c.genesis.chain_id, &name, &lie, &cb, &lb).is_err());
    let mut old = rec.clone();
    old.seq = 0;
    assert!(verify_proof(&t.c.genesis.chain_id, &name, &old, &cb, &lb).is_err());
    for _ in 0..HANDLE_UPDATE_COOLDOWN {
        t.mine(&[]);
    }
    t.rejected(&rotate, "bad sequence number");

    // 5. switch off: the name stays reserved and resolves as inactive
    let off = friend.build_handle_update(&name, new_home.clone(), false, 2, t.anchor(), 20).unwrap();
    t.mine(&[off]);
    let h = t.c.state.resolve_handle(&name).unwrap().unwrap();
    assert!(!h.record.active);
    let (rec, cb, lb) = t.proof(&name);
    verify_proof(&t.c.genesis.chain_id, &name, &rec, &cb, &lb).unwrap();
}

#[test]
fn per_block_limit_and_duplicate_claims() {
    let mut t = T::new();
    t.activate();
    let wallets: Vec<Wallet> = (0..=HANDLE_MAX_PER_BLOCK).map(|_| t.wallet()).collect();
    let claims: Vec<Tx> = wallets.iter().map(|w| t.claim(w)).collect();
    let (now, rest) = claims.split_at(HANDLE_MAX_PER_BLOCK as usize);
    let e = t.c.check_tx(&rest[0], now).unwrap_err();
    assert!(e.contains("handle queue full"), "{e}");
    assert!(t.c.check_tx(&claims[0], &claims[..1]).is_err(), "the same claim twice");
    t.mine(now);
    t.mine(rest);
    assert_eq!(t.c.state.handles.len(), claims.len());
    for (w, c) in wallets.iter().zip(&claims) {
        assert_eq!(t.c.state.handle_of(&w.current_account_id()).unwrap().name, name_of(c));
    }
}

#[test]
fn only_listed_chains_can_switch_names_on() {
    let genesis = pow_genesis("veylon-some-other-chain", 1_000_000, pp());
    let mut s = State::from_genesis(&genesis).unwrap();
    let mut w = Wallet::generate();
    w.ingest_genesis(&genesis).unwrap();
    let claim = w.build_handle_claim(1, (0..64).find(|c| derive_handle(&w.current_account_id(), 1, *c).is_some()).unwrap(), [0; 32], 20).unwrap();
    assert!(s.apply_tx(&claim, u32::MAX).unwrap_err().contains("not switched on"));
    s.deployments.insert(HANDLE_DEPLOYMENT_BIT, veylon_state::DeploymentState { bit: HANDLE_DEPLOYMENT_BIT, name: HANDLE_DEPLOYMENT.into(), target_version: 0, status: "active".into(), since_height: 0 });
    assert!(!s.handles_enabled());
}

/// Mainnet-like privacy: with shielded transactions on, the payment to a name is a private transfer.
/// A wallet that owned nothing receives it and sees it in its own balance.
#[test]
fn private_payment_to_a_name_arrives_in_the_receivers_wallet() {
    let mut t = T::with(PowParams { shielded_enabled: true, ..pp() });
    let mut friend = t.wallet();
    let mut blocks = vec![];
    for _ in 0..10 {
        blocks.push(t.mine(&[]));
    }
    let claim = t.claim(&friend);
    let name = name_of(&claim);
    blocks.push(t.mine(std::slice::from_ref(&claim)));

    let mut payer = Wallet::from_seed_hex(&t.miner.seed_hex().unwrap()).unwrap();
    payer.ingest_genesis(&t.c.genesis).unwrap();
    sync(&mut payer, &blocks);
    let (rec, cb, lb) = t.proof(&name);
    let signed = verify_proof(&t.c.genesis.chain_id, &name, &rec, &cb, &lb).unwrap();
    let to = unpack_address(&signed).unwrap().encode();
    assert_eq!(to, friend.address().unwrap());
    let amount = payer.balance().spendable / 3;
    let t0 = Instant::now();
    let pay = payer.build_send(&[Recipient { address: to, amount, memo: "for the name".into() }], 100_000).unwrap();
    let prove_ms = t0.elapsed().as_millis();
    blocks.push(t.mine(&[pay]));
    sync(&mut friend, &blocks);
    assert_eq!(friend.balance().spendable, amount);
    println!("METRICS private payment to {name}: proof {prove_ms} ms, {amount} base units visible in the receiver's wallet");
}

fn sync(w: &mut Wallet, blocks: &[PowBlock]) {
    for b in blocks {
        let cb: Vec<CompactBlock> = b.compact().into_iter().collect();
        w.ingest_compact(b.header.height, &cb).unwrap();
    }
}
