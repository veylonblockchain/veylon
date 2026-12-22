//! Module PURSE v1 (offline purses) end to end on a mined test chain: honest offline payments,
//! double spending, sock puppets, a short bond and every rejection.
//! Run with --nocapture to see the measured numbers (lines starting with "METRICS").
use super::*;
use std::time::Instant;
use veylon_crypto::keys::Address;
use veylon_types::purse::*;
use veylon_types::{Tx, UNIT};
use veylon_wallet_core::Wallet;

const BIT: u32 = 1 << PURSE_DEPLOYMENT_BIT;

fn pp() -> PowParams {
    PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [2, 2], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_reorg_depth: 20, max_future_ms: 3_600_000, signal_window: 4, shielded_enabled: false, ..PowParams::mainnet_default() }
}

struct T {
    c: PowChain,
    now: u64,
    payer: Wallet,
    blocks: Vec<PowBlock>,
}

impl T {
    fn new() -> T {
        let c = PowChain::new(pow_genesis("veylon-devnet-purse", 1_000_000, pp())).unwrap();
        let mut payer = Wallet::generate();
        payer.ingest_genesis(&c.genesis).unwrap();
        let mut t = T { c, now: 1_000_000, payer, blocks: vec![] };
        for _ in 0..10 {
            t.mine(&[]);
        }
        assert!(t.c.state.purses_enabled(), "{:?}", t.c.state.deployments);
        t
    }
    fn mine(&mut self, txs: &[Tx]) {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.payer.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, BIT).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        self.blocks.push(b);
        self.c.state.check_supply().expect("supply invariant");
    }
    fn mine_to(&mut self, height: u64) {
        while self.c.height() < height {
            self.mine(&[]);
        }
    }
    fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    fn balance(&self, id: &H256) -> u64 {
        self.c.state.accounts.get(id).map(|a| a.available).unwrap_or(0)
    }
    fn fee(&self) -> u64 {
        self.c.state.params.min_fee
    }
    fn chain_id(&self) -> String {
        self.c.genesis.chain_id.clone()
    }
    fn open_tx(&self, value: u64, bond: u64, members: &[H256], life: u64, grace: u64) -> Tx {
        let nonce = self.c.state.accounts[&self.payer.current_account_id()].nonce;
        let expiry = self.c.height() + life;
        self.payer.build_purse_open(value, bond, members.to_vec(), expiry, expiry + grace, self.fee(), nonce).unwrap()
    }
    /// Open a purse and return the record a member would cache for offline use.
    fn open(&mut self, value: u64, bond: u64, members: &[H256]) -> Purse {
        let tx = self.open_tx(value, bond, members, 10, PURSE_MIN_GRACE);
        let id = tx.hash();
        self.mine(&[tx]);
        self.c.state.purse(&id).unwrap().clone()
    }
    fn pay(&self, p: &Purse, payee: &Wallet, total: u64) -> Cheque {
        self.payer.sign_cheque(p.id, payee.current_account_id(), total).unwrap()
    }
    /// What the payee's phone does with no network: cached record, cached height.
    fn accept(&self, p: &Purse, w: &Wallet, c: &Cheque, had: u64) -> Result<ChequeCheck, String> {
        let c = unpack_cheque(&pack_cheque(c))?;
        check_cheque(&self.chain_id(), p, &c, &w.current_account_id(), self.c.height(), had)
    }
    fn redeem(&self, w: &Wallet, c: &Cheque) -> Tx {
        w.build_purse_redeem(c, self.fee()).unwrap()
    }
    fn rejected(&self, tx: &Tx, want: &str) {
        let e = self.c.check_tx(tx, &[]).expect_err(want);
        assert!(e.contains(want), "expected '{want}', got '{e}'");
    }
}

#[test]
fn honest_offline_payments_are_merged_into_one_redemption() {
    let mut t = T::new();
    let (shop_a, shop_b) = (t.wallet(), t.wallet());
    let (a, b) = (shop_a.current_account_id(), shop_b.current_account_id());
    let payer = t.payer.current_account_id();
    let p = t.open(10 * UNIT, 10 * UNIT, &[a, b]);
    assert!(p.fully_covered());

    // offline: three payments, two to the same shop, amounts of any size (split as needed)
    let c1 = t.pay(&p, &shop_a, 3 * UNIT);
    let t0 = Instant::now();
    assert_eq!(t.accept(&p, &shop_a, &c1, 0).unwrap(), ChequeCheck { amount: 3 * UNIT, guaranteed: true });
    let verify_us = t0.elapsed().as_micros();
    let c2 = t.pay(&p, &shop_a, 4 * UNIT + 5);
    assert_eq!(t.accept(&p, &shop_a, &c2, 3 * UNIT).unwrap().amount, UNIT + 5);
    let c3 = t.pay(&p, &shop_b, 10 * UNIT - (4 * UNIT + 5));
    assert_eq!(t.accept(&p, &shop_b, &c3, 0).unwrap().amount, 6 * UNIT - 5);

    // back online: each shop signs and sends only its latest cheque (any node or relay can carry the
    // signed transaction); the shop needs no balance, the fee comes out of the amount
    let (r2, r3) = (t.redeem(&shop_a, &c2), t.redeem(&shop_b, &c3));
    println!("METRICS cheque {} bytes packed; redemption {} bytes of JSON; offline check {verify_us} us", pack_cheque(&c2).len(), serde_json::to_vec(&r2).unwrap().len());
    println!("METRICS purse record {} bytes of JSON; open tx {} bytes", serde_json::to_vec(&p).unwrap().len(), serde_json::to_vec(&t.open_tx(UNIT, 0, &[a], 10, PURSE_MIN_GRACE)).unwrap().len());
    t.mine(&[r2.clone(), r3]);
    assert_eq!(t.balance(&a), 4 * UNIT + 5 - t.fee());
    assert_eq!(t.balance(&b), 6 * UNIT - 5 - t.fee());
    let now = t.c.state.purse(&p.id).unwrap().clone();
    assert!(!now.conflict);
    assert_eq!(now.locked(), 10 * UNIT);
    t.rejected(&r2, "already redeemed");
    // an older cheque is worth nothing once the later one is in
    t.rejected(&t.redeem(&shop_a, &c1), "already redeemed");

    // after the deadline anybody closes the purse; the whole bond goes back to the payer
    let close = Tx::PurseClose { purse: p.id };
    t.rejected(&close, "members can redeem until");
    t.mine_to(p.redeem_until);
    let before = t.balance(&payer);
    let burned = t.c.state.total_burned;
    t.mine(std::slice::from_ref(&close));
    // the payer also mines here: the balance grows by the returned bond plus the block reward
    assert!(t.balance(&payer) - before >= 10 * UNIT);
    assert_eq!((t.c.state.total_burned, t.c.state.purse_locked, t.c.state.purses.len()), (burned, 0, 0));
    assert!(t.c.state.purse_faults.is_empty());
    t.rejected(&close, "no such purse");

    // a second node replaying the same blocks reaches the same result
    let mut other = PowChain::new(t.c.genesis.clone()).unwrap();
    for blk in &t.blocks {
        other.add_block(blk.clone(), t.now, true).unwrap();
    }
    for id in [a, b, payer] {
        assert_eq!(other.state.accounts[&id].available, t.balance(&id));
    }
    assert_eq!(other.state.supply_breakdown(), t.c.state.supply_breakdown());
    assert_eq!(other.state.purse_locked, 0);
}

#[test]
fn double_spending_is_paid_from_the_bond_and_never_profits() {
    let mut t = T::new();
    let shops: Vec<Wallet> = (0..3).map(|_| t.wallet()).collect();
    let ids: Vec<H256> = shops.iter().map(|w| w.current_account_id()).collect();
    let v = 5 * UNIT;
    let bond = Purse::full_cover_bond(v, 3) as u64;
    assert_eq!(bond, 10 * UNIT);
    let p = t.open(v, bond, &ids);

    // the payer gives the whole value to all three, each of them offline and unaware of the others
    let cheques: Vec<Cheque> = shops.iter().map(|w| t.pay(&p, w, v)).collect();
    for (w, c) in shops.iter().zip(&cheques) {
        assert_eq!(t.accept(&p, w, c, 0).unwrap(), ChequeCheck { amount: v, guaranteed: true });
    }
    let first = t.redeem(&shops[0], &cheques[0]);
    t.mine(&[first]);
    assert!(!t.c.state.purse(&p.id).unwrap().conflict);
    let second = t.redeem(&shops[1], &cheques[1]);
    t.mine(&[second]);
    // proven by the chain itself: no report, no judge, no vote
    assert!(t.c.state.purse(&p.id).unwrap().conflict);
    assert_eq!(t.c.state.purse_faults.values().sum::<u32>(), 1);
    let third = t.redeem(&shops[2], &cheques[2]);
    t.mine(&[third]);
    for id in &ids {
        assert_eq!(t.balance(id), v - t.fee(), "every honest recipient is repaid in full");
    }
    // the payer locked 15 and lost all 15, for goods worth at most 15
    assert_eq!(t.c.state.purse(&p.id).unwrap().locked(), 0);
    println!("METRICS double spend: value {v}, 3 members, bond {bond}; recipients paid 3 x {v} minus one fee; payer's loss {}", v + bond);
}

#[test]
fn an_overspent_purse_burns_what_is_left_of_the_bond() {
    let mut t = T::new();
    let (shop_a, shop_b) = (t.wallet(), t.wallet());
    let p = t.open(10 * UNIT, 10 * UNIT, &[shop_a.current_account_id(), shop_b.current_account_id()]);
    let (ca, cb) = (t.pay(&p, &shop_a, 10 * UNIT), t.pay(&p, &shop_b, 4 * UNIT));
    let (ra, rb) = (t.redeem(&shop_a, &ca), t.redeem(&shop_b, &cb));
    t.mine(&[ra, rb]);
    t.mine_to(p.redeem_until);
    let burned = t.c.state.total_burned;
    t.mine(&[Tx::PurseClose { purse: p.id }]);
    assert_eq!(t.c.state.total_burned - burned, 6 * UNIT);
    assert_eq!(t.c.state.purse_locked, 0);
}

#[test]
fn a_short_bond_is_reported_as_not_guaranteed_and_runs_out() {
    let mut t = T::new();
    let shops: Vec<Wallet> = (0..3).map(|_| t.wallet()).collect();
    let ids: Vec<H256> = shops.iter().map(|w| w.current_account_id()).collect();
    let p = t.open(10 * UNIT, 5 * UNIT, &ids);
    assert!(!p.fully_covered());
    let cheques: Vec<Cheque> = shops.iter().map(|w| t.pay(&p, w, 10 * UNIT)).collect();
    assert!(!t.accept(&p, &shops[2], &cheques[2], 0).unwrap().guaranteed);
    let (r0, r1) = (t.redeem(&shops[0], &cheques[0]), t.redeem(&shops[1], &cheques[1]));
    t.mine(&[r0, r1]);
    assert_eq!(t.balance(&ids[0]), 10 * UNIT - t.fee());
    assert_eq!(t.balance(&ids[1]), 5 * UNIT - t.fee());
    t.rejected(&t.redeem(&shops[2], &cheques[2]), "the purse is empty");
}

#[test]
fn one_named_recipient_needs_no_bond() {
    let mut t = T::new();
    let shop = t.wallet();
    let p = t.open(3 * UNIT, 0, &[shop.current_account_id()]);
    let c = t.pay(&p, &shop, 3 * UNIT);
    assert_eq!(t.accept(&p, &shop, &c, 0).unwrap(), ChequeCheck { amount: 3 * UNIT, guaranteed: true });
    // a second "payment" of the same money is noticed by the recipient's own phone
    assert!(t.accept(&p, &shop, &c, 3 * UNIT).unwrap_err().contains("already have"));
}

#[test]
fn forged_stale_and_late_requests_are_rejected() {
    let mut t = T::new();
    let (shop, other) = (t.wallet(), t.wallet());
    let (s, o) = (shop.current_account_id(), other.current_account_id());
    let p = t.open(10 * UNIT, 0, &[s]);
    let good = t.pay(&p, &shop, UNIT);

    // offline checks
    let mut more = good.clone();
    more.total = 2 * UNIT;
    assert!(t.accept(&p, &shop, &more, 0).unwrap_err().contains("bad signature"));
    let forged = other.sign_cheque(p.id, s, UNIT).unwrap();
    assert!(t.accept(&p, &shop, &forged, 0).unwrap_err().contains("bad signature"));
    assert!(t.accept(&p, &other, &good, 0).unwrap_err().contains("somebody else"));
    assert!(t.accept(&p, &shop, &t.pay(&p, &shop, 11 * UNIT), 0).unwrap_err().contains("larger than the purse"));
    assert!(check_cheque(&t.chain_id(), &p, &good, &s, p.expiry, 0).unwrap_err().contains("expired"));
    assert!(check_cheque("veylon-mainnet", &p, &good, &s, 1, 0).unwrap_err().contains("test networks only"));
    assert!(unpack_cheque(b"VC1").is_err() && unpack_cheque(&[0; 100]).is_err());

    // the chain
    t.rejected(&t.redeem(&shop, &more), "bad cheque signature");
    t.rejected(&t.redeem(&shop, &forged), "bad cheque signature");
    t.rejected(&t.redeem(&other, &Cheque { payee: o, ..good.clone() }), "does not name this payee");
    t.rejected(&shop.build_purse_redeem(&good, t.fee() * 1000).unwrap(), "redemption fee is exactly");
    t.rejected(&t.redeem(&shop, &t.pay(&p, &shop, 11 * UNIT)), "larger than the purse");
    let fee_only = t.pay(&p, &shop, t.fee());
    t.rejected(&t.redeem(&shop, &fee_only), "the fee takes all of it");
    // a cheque of another network does not pass
    let foreign = veylon_crypto::hash::hash("x", &[b"y"]);
    t.rejected(&t.redeem(&shop, &Cheque { purse: foreign, ..good.clone() }), "no such purse");

    // opening: tampering, bad limits, not enough money
    let ok = t.open_tx(UNIT, UNIT, &[s, o], 10, PURSE_MIN_GRACE);
    let Tx::PurseOpen { owner_pk, value, bond, members, expiry, redeem_until, fee, nonce, sig } = ok.clone() else { unreachable!() };
    let with = |value: u64, bond: u64, members: Vec<H256>, expiry: u64, redeem_until: u64| Tx::PurseOpen { owner_pk: owner_pk.clone(), value, bond, members, expiry, redeem_until, fee, nonce, sig: sig.clone() };
    t.rejected(&with(value, bond + 1, members.clone(), expiry, redeem_until), "bad purse signature");
    t.rejected(&with(1, bond, members.clone(), expiry, redeem_until), "at least");
    t.rejected(&with(value, bond, vec![], expiry, redeem_until), "names 1-64 members");
    t.rejected(&with(value, bond, vec![members[1], members[0]], expiry, redeem_until), "sorted");
    t.rejected(&with(value, bond, vec![members[0], members[0]], expiry, redeem_until), "sorted");
    t.rejected(&with(value, bond, members.clone(), 1, redeem_until), "later block");
    t.rejected(&with(value, bond, members.clone(), expiry, expiry + PURSE_MIN_GRACE - 1), "after expiry");
    t.rejected(&with(u64::MAX, bond, members.clone(), expiry, redeem_until), "overflow");
    t.rejected(&with(value, 2_000_000_000 * UNIT, members.clone(), expiry, redeem_until), "insufficient balance");

    // too late
    t.mine_to(p.redeem_until);
    t.rejected(&t.redeem(&shop, &good), "has passed");
}

#[test]
fn the_payer_cannot_redeem_for_the_payee() {
    // the attack this blocks: the payer signs many small cheques for the same money and redeems them
    // one by one, so that a fee is taken from the payee each time and almost nothing arrives
    let mut t = T::new();
    let (shop, relay) = (t.wallet(), t.wallet());
    let s = shop.current_account_id();
    let p = t.open(10 * UNIT, 0, &[s]);
    let step = t.fee() + 1;
    let slice = t.pay(&p, &shop, step);
    let real = t.pay(&p, &shop, 5 * UNIT);
    t.rejected(&t.payer.build_purse_redeem(&slice, t.fee()).unwrap(), "only the payee can redeem");
    t.rejected(&relay.build_purse_redeem(&real, t.fee()).unwrap(), "only the payee can redeem");
    // the payee's public key without the payee's signature is not enough
    let pk = shop.account_pk().unwrap();
    t.rejected(&t.payer.sign_account_tx(redeem_tx(&slice, pk.clone(), t.fee())).unwrap(), "bad payee signature");
    t.rejected(&redeem_tx(&slice, pk, t.fee()), "bad payee signature");
    // a signed redemption cannot be altered to carry an older cheque
    let Tx::PurseRedeem { purse, payee, fee, payee_pk, sig, .. } = t.redeem(&shop, &real) else { unreachable!() };
    t.rejected(&Tx::PurseRedeem { purse, payee, total: slice.total, fee, cheque: slice.sig.clone(), payee_pk, sig }, "bad payee signature");
    let honest = t.redeem(&shop, &real);
    t.mine(&[honest]);
    assert_eq!(t.balance(&s), 5 * UNIT - t.fee());
}

#[test]
fn offline_purses_cannot_be_switched_on_for_mainnet() {
    let mut t = T::new();
    let mut s = t.c.state.clone();
    s.chain_id = "veylon-mainnet".into();
    assert!(!s.purses_enabled(), "even with the deployment marked active");
    let tx = Tx::PurseClose { purse: [1; 32] };
    assert!(s.apply_tx(&tx, u32::MAX).unwrap_err().contains("not switched on"));
    t.mine(&[]);
}
