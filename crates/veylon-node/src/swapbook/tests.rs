use super::*;
use veylon_btcswap::keys;
use veylon_btcswap::msg::BtcRef;
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::SigningKey;

const CHAIN: &str = "veylon-test";
const NOW: u64 = 1_000_000;
const VEY: u64 = UNIT;

struct Who {
    key: SigningKey,
    seed: u8,
    balance: u64,
}

impl Who {
    fn new(seed: u8, balance: u64) -> Who {
        Who { key: SigningKey::from_seed(&[seed; 32]), seed, balance }
    }
    fn id(&self) -> H256 {
        account_id(self.key.public_key())
    }
    fn sign(&self, body: &Body) -> Signed {
        Signed::new::<()>(CHAIN, body, self.key.public_key(), |m| Ok(self.key.sign(m))).unwrap()
    }
    fn offer(&self, pays: TakerPays, vey: u64, sats: u64, nonce: u64) -> Signed {
        self.sign(&Body::Offer { pays, vey, sats, btc_key: keys::btc_key(&[self.seed; 32], nonce).1.to_string(), btc_network: "regtest".into(), expires: NOW + 86_400, nonce })
    }
    fn take(&self, offer: &str, nonce: u64) -> Signed {
        self.sign(&Body::Take { offer: offer.to_string(), hash: hex::encode(keys::swap_secret(&[self.seed; 32], nonce).1), btc_key: keys::btc_key(&[self.seed; 32], nonce).1.to_string(), nonce, expires: NOW + 7_200 })
    }
    fn accept(&self, take: &str) -> Signed {
        self.sign(&Body::Accept { take: take.to_string(), expires: NOW + 3_600 })
    }
    fn locked_btc(&self, take: &str) -> Signed {
        self.sign(&Body::Locked { take: take.to_string(), btc: Some(BtcRef { txid: "ab".repeat(32), vout: 0, timeout: 900 }), vey: None, ts: NOW })
    }
    fn locked_vey(&self, take: &str) -> Signed {
        self.sign(&Body::Locked { take: take.to_string(), btc: None, vey: Some("cd".repeat(32)), ts: NOW })
    }
    fn cancel(&self, offer: &str) -> Signed {
        self.sign(&Body::Cancel { offer: offer.to_string() })
    }
}

fn book() -> Book {
    Book::new(CHAIN, None, Limits::default(), NOW)
}

fn put_at(b: &mut Book, who: &Who, s: &Signed, now: u64) -> Result<bool, Refused> {
    let msg = s.open(CHAIN).expect("signed by this test");
    b.add(s, msg, Sender { balance: who.balance, moved: false, min_fee: 1_000 }, now)
}

fn put(b: &mut Book, who: &Who, s: &Signed) -> Result<bool, Refused> {
    put_at(b, who, s, NOW)
}

fn refused(r: Result<bool, Refused>) -> u16 {
    r.expect_err("must be refused").status
}

fn open(b: &Book, side: &str, now: u64) -> Vec<String> {
    b.offers(now, 200, |_| u64::MAX)[side].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect()
}

#[test]
fn a_swap_goes_through_the_board_and_the_offer_leaves_the_list() {
    let (maker, taker, other) = (Who::new(1, 100 * VEY), Who::new(2, 0), Who::new(3, 0));
    let mut b = book();
    let offer = maker.offer(TakerPays::Btc, 10 * VEY, 100_000, 1);
    let oid = offer.id().unwrap();
    assert_eq!(put(&mut b, &maker, &offer), Ok(true));
    assert_eq!(put(&mut b, &maker, &offer), Ok(false), "the same message twice");
    assert_eq!(open(&b, "sell", NOW), vec![oid.clone()]);

    let take = taker.take(&oid, 7);
    let tid = take.id().unwrap();
    assert_eq!(put(&mut b, &taker, &take), Ok(true));
    let accept = maker.accept(&tid);
    assert_eq!(put(&mut b, &maker, &accept), Ok(true));
    assert!(open(&b, "sell", NOW).is_empty(), "an accepted offer is not offered to others");
    // a third person cannot take it meanwhile
    assert_eq!(refused(put(&mut b, &other, &other.take(&oid, 9))), 409);
    // the taker never locks: after the accept runs out the offer is back
    assert_eq!(open(&b, "sell", NOW + 3_601), vec![oid.clone()]);
    // the taker's own word does not hide it for longer
    assert_eq!(put(&mut b, &taker, &taker.locked_btc(&tid)), Ok(true));
    assert_eq!(open(&b, "sell", NOW + 3_601), vec![oid.clone()]);
    // the maker's lock does
    assert_eq!(put(&mut b, &maker, &maker.locked_vey(&tid)), Ok(true));
    assert!(open(&b, "sell", NOW + 3_601).is_empty());

    let kinds: Vec<Kind> = b.inbox(&taker.id()).into_iter().map(|x| x.0).collect();
    assert_eq!(kinds, vec![Kind::Take, Kind::Accept, Kind::Locked, Kind::Locked]);
    assert_eq!(b.inbox(&maker.id()).len(), 5);
    assert!(b.inbox(&other.id()).is_empty());
}

#[test]
fn strangers_cannot_speak_for_others() {
    let (maker, taker, stranger) = (Who::new(1, 100 * VEY), Who::new(2, 0), Who::new(3, 100 * VEY));
    let mut b = book();
    let offer = maker.offer(TakerPays::Btc, VEY, 100_000, 1);
    let oid = offer.id().unwrap();
    assert_eq!(refused(put(&mut b, &taker, &taker.take(&oid, 1))), 404);
    put(&mut b, &maker, &offer).unwrap();
    assert_eq!(refused(put(&mut b, &maker, &maker.take(&oid, 1))), 400, "own offer");
    let take = taker.take(&oid, 1);
    let tid = take.id().unwrap();
    put(&mut b, &taker, &take).unwrap();
    assert_eq!(refused(put(&mut b, &stranger, &stranger.accept(&tid))), 403);
    assert_eq!(refused(put(&mut b, &taker, &taker.accept(&tid))), 403);
    assert_eq!(refused(put(&mut b, &stranger, &stranger.locked_vey(&tid))), 403);
    assert_eq!(refused(put(&mut b, &stranger, &stranger.cancel(&oid))), 403);
    assert_eq!(open(&b, "sell", NOW), vec![oid]);
}

#[test]
fn coins_that_are_not_there_cannot_be_offered() {
    let (poor, maker, taker) = (Who::new(1, 5 * VEY), Who::new(2, 10 * VEY), Who::new(3, 3 * VEY));
    let mut b = book();
    assert_eq!(refused(put(&mut b, &poor, &poor.offer(TakerPays::Btc, 6 * VEY, 100_000, 1))), 402);
    // the same 10 VEY cannot be offered twice
    put(&mut b, &maker, &maker.offer(TakerPays::Btc, 7 * VEY, 100_000, 1)).unwrap();
    assert_eq!(refused(put(&mut b, &maker, &maker.offer(TakerPays::Btc, 4 * VEY, 100_000, 2))), 402);
    put(&mut b, &maker, &maker.offer(TakerPays::Btc, 3 * VEY, 100_000, 3)).unwrap();
    // an offer to sell coins that have left the wallet is not shown
    assert_eq!(b.offers(NOW, 200, |_| 3 * VEY)["sell"].as_array().unwrap().len(), 1);
    // whoever takes an offer to buy VEY must hold the VEY
    let buy = maker.offer(TakerPays::Vey, 4 * VEY, 100_000, 4);
    put(&mut b, &maker, &buy).unwrap();
    assert_eq!(refused(put(&mut b, &taker, &taker.take(&buy.id().unwrap(), 1))), 402);
    // below the network fee nothing can be claimed
    assert_eq!(refused(put(&mut b, &maker, &maker.offer(TakerPays::Vey, 1_000, 100_000, 5))), 400);
    // an account that moved to a new key
    let s = maker.offer(TakerPays::Vey, VEY, 100_000, 6);
    let msg = s.open(CHAIN).unwrap();
    assert_eq!(refused(b.add(&s, msg, Sender { balance: maker.balance, moved: true, min_fee: 1_000 }, NOW)), 403);
}

#[test]
fn old_and_cancelled_offers_cannot_be_taken() {
    let (maker, taker) = (Who::new(1, 100 * VEY), Who::new(2, 0));
    let mut b = book();
    let offer = maker.offer(TakerPays::Btc, VEY, 100_000, 1);
    let oid = offer.id().unwrap();
    assert_eq!(refused(put_at(&mut b, &maker, &offer, NOW + 86_401)), 400, "expired");
    put(&mut b, &maker, &offer).unwrap();
    put(&mut b, &maker, &maker.cancel(&oid)).unwrap();
    assert!(open(&b, "sell", NOW).is_empty());
    assert_eq!(refused(put(&mut b, &taker, &taker.take(&oid, 1))), 409);

    // the cancel travels faster than the offer
    let late = maker.offer(TakerPays::Btc, VEY, 100_000, 2);
    let lid = late.id().unwrap();
    put(&mut b, &maker, &maker.cancel(&lid)).unwrap();
    // a stranger's early cancel must not work
    let third = maker.offer(TakerPays::Btc, VEY, 100_000, 3);
    put(&mut b, &taker, &taker.cancel(&third.id().unwrap())).unwrap();
    put(&mut b, &maker, &late).unwrap();
    put(&mut b, &maker, &third).unwrap();
    assert_eq!(open(&b, "sell", NOW), vec![third.id().unwrap()]);
    // the cancel stays as long as its offer, the stranger's one for an hour
    b.prune(NOW + 3_601);
    assert!(b.holds(&maker.cancel(&lid).id().unwrap()));
    assert!(!b.holds(&taker.cancel(&third.id().unwrap()).id().unwrap()));
    b.prune(NOW + 86_401);
    assert!(b.ids().is_empty(), "nothing is kept for ever");
}

#[test]
fn one_account_or_many_empty_ones_cannot_fill_the_board() {
    let rich = Who::new(1, 1_000 * VEY);
    let mut b = book();
    for n in 0..20 {
        put(&mut b, &rich, &rich.offer(TakerPays::Btc, VEY, 100_000, n)).unwrap();
    }
    assert_eq!(refused(put(&mut b, &rich, &rich.offer(TakerPays::Btc, VEY, 100_000, 20))), 429);

    let mut b = Book::new(CHAIN, None, Limits { offers: 6, unfunded: 3, early_cancels_each: 2, ..Limits::default() }, NOW);
    let empty: Vec<Who> = (10..14).map(|n| Who::new(n, 0)).collect();
    for w in &empty[..3] {
        put(&mut b, w, &w.offer(TakerPays::Vey, VEY, 100_000, 1)).unwrap();
    }
    assert_eq!(refused(put(&mut b, &empty[3], &empty[3].offer(TakerPays::Vey, VEY, 100_000, 1))), 429);
    // a wallet with coins still has room
    put(&mut b, &rich, &rich.offer(TakerPays::Vey, VEY, 100_000, 1)).unwrap();
    for n in 2..4 {
        put(&mut b, &rich, &rich.offer(TakerPays::Btc, VEY, 100_000, n)).unwrap();
    }
    assert_eq!(refused(put(&mut b, &rich, &rich.offer(TakerPays::Btc, VEY, 100_000, 4))), 429, "board full");
    // an empty wallet keeps two offers at most
    let mut b = book();
    let w = &empty[0];
    put(&mut b, w, &w.offer(TakerPays::Vey, VEY, 100_000, 1)).unwrap();
    put(&mut b, w, &w.offer(TakerPays::Vey, VEY, 100_000, 2)).unwrap();
    assert_eq!(refused(put(&mut b, w, &w.offer(TakerPays::Vey, VEY, 100_000, 3))), 429);
    // cancels for offers nobody has seen are limited too
    let mut b = Book::new(CHAIN, None, Limits { early_cancels_each: 2, ..Limits::default() }, NOW);
    put(&mut b, w, &w.cancel(&"11".repeat(32))).unwrap();
    put(&mut b, w, &w.cancel(&"22".repeat(32))).unwrap();
    assert_eq!(refused(put(&mut b, w, &w.cancel(&"33".repeat(32)))), 429);
}

#[test]
fn the_best_price_comes_first() {
    let maker = Who::new(1, 1_000 * VEY);
    let mut b = book();
    let mut add = |pays, vey: u64, sats: u64, n| {
        let s = maker.offer(pays, vey * VEY, sats, n);
        put(&mut b, &maker, &s).unwrap();
        s.id().unwrap()
    };
    let dear = add(TakerPays::Btc, 10, 300_000, 1);
    let cheap = add(TakerPays::Btc, 20, 200_000, 2);
    let middle = add(TakerPays::Btc, 1, 20_000, 3);
    let low = add(TakerPays::Vey, 10, 50_000, 4);
    let high = add(TakerPays::Vey, 10, 90_000, 5);
    assert_eq!(open(&b, "sell", NOW), vec![cheap, middle, dear]);
    assert_eq!(open(&b, "buy", NOW), vec![high, low]);
}

#[test]
fn the_board_survives_a_restart_and_drops_changed_files() {
    let dir = std::env::temp_dir().join(format!("veylon-swapbook-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (maker, taker) = (Who::new(1, 100 * VEY), Who::new(2, 0));
    let offer = maker.offer(TakerPays::Btc, VEY, 100_000, 1);
    let oid = offer.id().unwrap();
    let take = taker.take(&oid, 1);
    let tid = take.id().unwrap();
    let second = maker.offer(TakerPays::Btc, VEY, 100_000, 2);
    let mut b = Book::new(CHAIN, Some(dir.clone()), Limits::default(), NOW);
    put(&mut b, &maker, &offer).unwrap();
    put(&mut b, &taker, &take).unwrap();
    put(&mut b, &maker, &maker.accept(&tid)).unwrap();
    put(&mut b, &maker, &second).unwrap();
    let before = b.ids();
    let again = Book::new(CHAIN, Some(dir.clone()), Limits::default(), NOW);
    assert_eq!(again.ids(), before);
    assert_eq!(open(&again, "sell", NOW), vec![second.id().unwrap()]);

    // a changed price on disk: the signature no longer fits, the file goes
    let path = dir.join(format!("{}.json", second.id().unwrap()));
    let text = std::fs::read_to_string(&path).unwrap().replace("\\\"sats\\\":100000", "\\\"sats\\\":900000");
    assert!(text.contains("900000"));
    std::fs::write(&path, text).unwrap();
    let again = Book::new(CHAIN, Some(dir.clone()), Limits::default(), NOW);
    assert!(!again.holds(&second.id().unwrap()) && again.holds(&oid));
    assert!(!path.exists());

    // and nothing is left after everything ran out
    let later = Book::new(CHAIN, Some(dir.clone()), Limits::default(), NOW + 30 * 86_400);
    assert!(later.ids().is_empty());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(dir);
}
