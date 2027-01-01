//! The swap rules against a cheating counterparty, many thousands of times.
//!
//! One side follows `engine::next`. The other does anything the two chains allow: locks a wrong
//! amount, locks late or for too short a time, never locks, takes at the last moment, refunds as soon
//! as it can. The honest side may also be offline for a while. After every run the honest side must
//! have either the coins it bought or its own coins back.

use veylon_btcswap::engine::{next, BtcSeen, HtlcView, Mine, Role, Seen, Spend, Step};
use veylon_btcswap::keys;
use veylon_btcswap::msg::{Body, Signed, Terms};
use veylon_btcswap::timing::TakerPays;
use veylon_crypto::mldsa::SigningKey;

const CHAIN: &str = "veylon-sim";
const TICK: u64 = 300;
const HORIZON: u64 = 8 * 24 * 3600;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    /// time to the next Bitcoin block, average 600 s
    fn block_gap(&mut self) -> u64 {
        let u = (self.below(1_000_000) + 1) as f64 / 1_000_001.0;
        (-u.ln() * 600.0) as u64 + 1
    }
}

fn sign(key: &SigningKey, body: &Body) -> Signed {
    Signed::new::<()>(CHAIN, body, key.public_key(), |m| Ok(key.sign(m))).unwrap()
}

fn terms(pays: TakerPays) -> Terms {
    let (maker, taker) = (SigningKey::from_seed(&[1; 32]), SigningKey::from_seed(&[2; 32]));
    let (maker_seed, taker_seed) = ([11u8; 32], [22u8; 32]);
    let offer = sign(&maker, &Body::Offer {
        pays,
        vey: 5_000_000_000,
        sats: 100_000,
        btc_key: keys::btc_key(&maker_seed, 7).1.to_string(),
        btc_network: "regtest".into(),
        expires: 100_000,
        nonce: 7,
    });
    let take = sign(&taker, &Body::Take {
        offer: offer.open(CHAIN).unwrap().id,
        hash: hex::encode(keys::swap_secret(&taker_seed, 8).1),
        btc_key: keys::btc_key(&taker_seed, 8).1.to_string(),
        nonce: 8,
        expires: 50_000,
    });
    let accept = sign(&maker, &Body::Accept { take: take.open(CHAIN).unwrap().id, expires: 4 * 3600 });
    Terms::new(CHAIN, &offer, &take, &accept).unwrap()
}

#[derive(Clone, Copy)]
struct BtcLockState {
    timeout: u32,
    exact: bool,
    mined: Option<u32>,
    /// kind, block it was mined in, was it the honest side
    spend: Option<(Spend, Option<u32>, bool)>,
}

#[derive(Clone, Copy)]
struct VeyLockState {
    created: u64,
    refund_height: u64,
    right: bool,
    exact: bool,
    status: &'static str,
}

struct World {
    t: u64,
    btc_tip: u32,
    next_block: u64,
    btc: Option<BtcLockState>,
    vey: Option<VeyLockState>,
    secret_public: bool,
}

impl World {
    fn vey_height(&self) -> u64 {
        1_000 + self.t / 10
    }
    fn mine_blocks(&mut self, rng: &mut Rng) {
        while self.next_block <= self.t {
            self.btc_tip += 1;
            if let Some(l) = &mut self.btc {
                if l.mined.is_none() {
                    l.mined = Some(self.btc_tip);
                } else if let Some((_, at @ None, _)) = &mut l.spend {
                    *at = Some(self.btc_tip);
                }
            }
            self.next_block += rng.block_gap();
        }
    }
    fn seen(&self, terms: &Terms) -> Seen {
        let btc = self.btc.map(|l| BtcSeen {
            timeout: l.timeout,
            exact: l.exact,
            confirmations: l.mined.map_or(0, |h| self.btc_tip - h + 1),
            spend: l.spend.map_or(Spend::None, |s| s.0),
            spend_confirmed: l.spend.is_some_and(|s| s.1.is_some()),
        });
        let (from, to) = match terms.pays {
            TakerPays::Btc => (terms.maker, terms.taker),
            TakerPays::Vey => (terms.taker, terms.maker),
        };
        let htlc = self.vey.filter(|h| h.created <= self.vey_height()).map(|h| HtlcView {
            id: "11".repeat(32),
            sender: hex::encode(from),
            recipient: hex::encode(if h.right { to } else { from }),
            amount: if h.exact { terms.vey } else { terms.vey - 1 },
            hash_alg: "Sha256".into(),
            hashlock: hex::encode(terms.hash),
            refund_height: h.refund_height,
            created_height: h.created,
            status: h.status.into(),
            preimage: String::new(),
        });
        Seen { now: self.t, btc_tip: self.btc_tip, btc, vey_height: self.vey_height(), htlc }
    }
    /// Spend the Bitcoin lock. A second spend of an unconfirmed one may replace it (higher fee).
    fn spend_btc(&mut self, kind: Spend, honest: bool, rng: &mut Rng) {
        let tip = self.btc_tip;
        let Some(l) = &mut self.btc else { return };
        if l.mined.is_none() || (kind == Spend::Refund && tip < l.timeout) {
            return;
        }
        let replace = match l.spend {
            None => true,
            Some((k, None, _)) => k != kind && rng.chance(50),
            Some(_) => false,
        };
        if replace {
            l.spend = Some((kind, None, honest));
            if kind == Spend::Claim {
                self.secret_public = true;
            }
        }
    }
    fn claim_vey(&mut self) {
        let height = self.vey_height();
        if let Some(h) = &mut self.vey {
            if h.status == "locked" && height >= h.created && height < h.refund_height {
                h.status = "claimed";
                self.secret_public = true;
            }
        }
    }
    fn refund_vey(&mut self) {
        let height = self.vey_height();
        if let Some(h) = &mut self.vey {
            if h.status == "locked" && height >= h.refund_height {
                h.status = "refunded";
            }
        }
    }
}

fn honest_is_btc(pays: TakerPays, role: Role) -> bool {
    matches!((pays, role), (TakerPays::Btc, Role::Taker) | (TakerPays::Vey, Role::Maker))
}

struct Honest {
    role: Role,
    mine: Mine,
    online_from: u64,
    max_gap: u64,
}

impl Honest {
    fn act(&mut self, terms: &Terms, w: &mut World, rng: &mut Rng) -> Option<Step> {
        if w.t < self.online_from {
            return None;
        }
        if self.max_gap > 0 && rng.chance(3) {
            self.online_from = w.t + rng.below(self.max_gap);
            return None;
        }
        let step = next(terms, self.role, &self.mine, &w.seen(terms));
        match &step {
            Step::LockBtc { timeout } => {
                self.mine.btc_timeout = Some(*timeout);
                // a person pays from a phone a little later
                if w.btc.is_none() && rng.chance(40) {
                    w.btc = Some(BtcLockState { timeout: *timeout, exact: true, mined: None, spend: None });
                }
            }
            Step::LockVey { refund_height, .. } => {
                assert!(self.mine.vey_htlc.is_none(), "a Veylon lock was asked for twice");
                self.mine.vey_htlc = Some("11".repeat(32));
                if w.vey.is_none() {
                    w.vey = Some(VeyLockState { created: w.vey_height() + 1, refund_height: *refund_height, right: true, exact: true, status: "locked" });
                }
            }
            Step::ClaimBtc => {
                assert!(self.role == Role::Taker || w.secret_public, "claimed without the secret");
                w.spend_btc(Spend::Claim, true, rng);
            }
            Step::ClaimVey { .. } => {
                assert!(self.role == Role::Taker || w.secret_public, "claimed without the secret");
                w.claim_vey();
            }
            Step::RefundBtc => w.spend_btc(Spend::Refund, true, rng),
            Step::RefundVey { .. } => w.refund_vey(),
            _ => {}
        }
        Some(step)
    }
}

/// Anything the chains allow, at random times.
fn cheat(terms: &Terms, honest_role: Role, w: &mut World, rng: &mut Rng, eager: u64) {
    if !rng.chance(eager) {
        return;
    }
    let cheater_role = if honest_role == Role::Taker { Role::Maker } else { Role::Taker };
    let btc_side = honest_is_btc(terms.pays, cheater_role);
    let knows_secret = cheater_role == Role::Taker || w.secret_public;
    match rng.below(3) {
        // lock something, maybe wrong
        0 => {
            if btc_side && w.btc.is_none() {
                let timeout = w.btc_tip + rng.below(300) as u32;
                w.btc = Some(BtcLockState { timeout, exact: rng.chance(80), mined: None, spend: None });
            } else if !btc_side && w.vey.is_none() {
                let longest = if rng.chance(50) { 20_000 } else { 800 };
                let refund_height = w.vey_height() + 1 + rng.below(longest);
                w.vey = Some(VeyLockState { created: w.vey_height() + 1, refund_height, right: rng.chance(85), exact: rng.chance(85), status: "locked" });
            }
        }
        // take the honest side's coins
        1 => {
            if knows_secret {
                if btc_side {
                    w.claim_vey();
                } else {
                    w.spend_btc(Spend::Claim, false, rng);
                }
            }
        }
        // take own coins back as early as possible
        _ => {
            if btc_side {
                w.spend_btc(Spend::Refund, false, rng);
            } else {
                w.refund_vey();
            }
        }
    }
}

#[derive(Default, Debug)]
struct Tally {
    swapped: u32,
    returned: u32,
    nothing_locked: u32,
}

/// Run one swap to the end and check that the honest side lost nothing.
fn run(terms: &Terms, honest_role: Role, seed: u64, max_gap: u64, cheating: bool, tally: &mut Tally) {
    let mut rng = Rng(seed);
    let mut w = World { t: 0, btc_tip: 800_000, next_block: 0, btc: None, vey: None, secret_public: false };
    w.next_block = rng.block_gap();
    let mut a = Honest { role: honest_role, mine: Mine::default(), online_from: 0, max_gap };
    let other_role = if honest_role == Role::Taker { Role::Maker } else { Role::Taker };
    let mut b = Honest { role: other_role, mine: Mine::default(), online_from: 0, max_gap };
    let eager = 1 + rng.below(30);
    while w.t < HORIZON {
        w.mine_blocks(&mut rng);
        if let Some(step) = a.act(terms, &mut w, &mut rng) {
            assert!(step != Step::Lost, "seed {seed}: the honest side lost");
        }
        if cheating {
            cheat(terms, honest_role, &mut w, &mut rng, eager);
        } else if let Some(step) = b.act(terms, &mut w, &mut rng) {
            assert!(step != Step::Lost, "seed {seed}: the second honest side lost");
        }
        w.t += TICK;
    }

    let mine_is_btc = honest_is_btc(terms.pays, honest_role);
    let btc_spend = w.btc.and_then(|l| l.spend);
    let vey_status = w.vey.map(|h| h.status);
    // my own lock
    let (my_lock_exists, taken, back) = if mine_is_btc {
        let honest_paid = a.mine.btc_timeout.is_some() && w.btc.is_some();
        (honest_paid, matches!(btc_spend, Some((Spend::Claim, Some(_), false))), matches!(btc_spend, Some((Spend::Refund, Some(_), true))))
    } else {
        (a.mine.vey_htlc.is_some() && w.vey.is_some(), vey_status == Some("claimed"), vey_status == Some("refunded"))
    };
    // did I receive the other side's coins?
    let received = if mine_is_btc { vey_status == Some("claimed") } else { matches!(btc_spend, Some((Spend::Claim, Some(_), true))) };
    if my_lock_exists {
        assert!(!taken || received, "seed {seed}: the other side took the coins and gave nothing");
        assert!(back || received, "seed {seed}: the coins are still locked at the end");
    }
    if received {
        tally.swapped += 1;
    } else if back {
        tally.returned += 1;
    } else {
        assert!(!my_lock_exists, "seed {seed}");
        tally.nothing_locked += 1;
    }
}

const RUNS: u64 = 3_000;

fn campaign(cheating: bool, max_gap: u64) -> Vec<(TakerPays, Role, Tally)> {
    let mut out = Vec::new();
    for pays in [TakerPays::Btc, TakerPays::Vey] {
        let terms = terms(pays);
        for role in [Role::Taker, Role::Maker] {
            if !cheating && role == Role::Maker {
                continue; // two honest sides: one pass per direction
            }
            let mut tally = Tally::default();
            for seed in 0..RUNS {
                run(&terms, role, seed, max_gap, cheating, &mut tally);
            }
            out.push((pays, role, tally));
        }
    }
    out
}

#[test]
fn two_honest_sides_swap_or_both_keep_their_coins() {
    for (pays, _, t) in campaign(false, 0) {
        println!("honest, always online, taker pays {pays:?}: {t:?}");
        assert!(t.swapped as u64 > RUNS * 9 / 10, "most swaps must complete");
    }
}

#[test]
fn a_cheating_counterparty_cannot_take_coins() {
    for (pays, role, t) in campaign(true, 0) {
        println!("cheating counterparty, taker pays {pays:?}, honest {role:?}: {t:?}");
        assert!(t.returned > 0 && t.swapped + t.returned + t.nothing_locked == RUNS as u32);
    }
}

#[test]
fn a_cheating_counterparty_cannot_use_an_hour_offline() {
    for (pays, role, t) in campaign(true, 3_600) {
        println!("cheating counterparty, honest side away up to 1 h at a time, taker pays {pays:?}, honest {role:?}: {t:?}");
        assert!(t.swapped + t.returned + t.nothing_locked == RUNS as u32);
    }
}
