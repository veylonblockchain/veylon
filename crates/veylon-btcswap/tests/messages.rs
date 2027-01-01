//! Swap messages: only the signer can write them, and they fit together in one way only.

use veylon_btcswap::keys;
use veylon_btcswap::msg::{Body, MsgError, Signed, Terms, OFFER_MAX_SECS};
use veylon_btcswap::timing::TakerPays;
use veylon_crypto::mldsa::SigningKey;

const CHAIN: &str = "veylon-test";

fn sign(key: &SigningKey, body: &Body) -> Signed {
    Signed::new::<()>(CHAIN, body, key.public_key(), |m| Ok(key.sign(m))).unwrap()
}

struct Set {
    maker: SigningKey,
    taker: SigningKey,
    offer: Signed,
    take: Signed,
    accept: Signed,
}

fn set() -> Set {
    let (maker, taker) = (SigningKey::from_seed(&[1; 32]), SigningKey::from_seed(&[2; 32]));
    let offer = sign(&maker, &Body::Offer {
        pays: TakerPays::Btc,
        vey: 2_500_000_000_000_000,
        sats: 100_000,
        btc_key: keys::btc_key(&[11; 32], 1).1.to_string(),
        btc_network: "bitcoin".into(),
        expires: 10_000,
        nonce: 1,
    });
    let take = sign(&taker, &Body::Take {
        offer: offer.open(CHAIN).unwrap().id,
        hash: hex::encode(keys::swap_secret(&[22; 32], 2).1),
        btc_key: keys::btc_key(&[22; 32], 2).1.to_string(),
        nonce: 2,
        expires: 9_000,
    });
    let accept = sign(&maker, &Body::Accept { take: take.open(CHAIN).unwrap().id, expires: 8_000 });
    Set { maker, taker, offer, take, accept }
}

#[test]
fn three_signed_messages_give_the_terms() {
    let s = set();
    let t = Terms::new(CHAIN, &s.offer, &s.take, &s.accept).unwrap();
    assert_eq!((t.vey, t.sats), (2_500_000_000_000_000, 100_000));
    assert_ne!(t.maker, t.taker);
    // a large VEY amount travels as text, so a browser cannot round it
    assert!(s.offer.body.contains("\"vey\":\"2500000000000000\""));
    let lock = t.btc_lock(900_000).unwrap();
    assert_eq!((lock.claim_key, lock.refund_key), (t.maker_btc, t.taker_btc));
}

#[test]
fn a_node_cannot_change_or_invent_messages() {
    let s = set();
    let mut changed = s.offer.clone();
    changed.body = changed.body.replace("\"sats\":100000", "\"sats\":900000");
    assert_eq!(changed.open(CHAIN), Err(MsgError::Signature));
    assert_eq!(s.offer.open("veylon-main"), Err(MsgError::Chain));
    let mut moved = s.offer.clone();
    moved.chain = "veylon-main".into();
    assert_eq!(moved.open("veylon-main"), Err(MsgError::Signature));
    // a signature by another key under the maker's public key
    let mut forged = s.offer.clone();
    forged.sig = sign(&s.taker, &s.offer.open(CHAIN).unwrap().body).sig;
    assert_eq!(forged.open(CHAIN), Err(MsgError::Signature));
    // unknown fields are refused even when signed
    let extra = r#"{"t":"cancel","offer":"0000000000000000000000000000000000000000000000000000000000000000","x":1}"#;
    let digest = veylon_crypto::hash::hash("veylon.swap.msg.v1", &[CHAIN.as_bytes(), extra.as_bytes()]);
    let odd = Signed { chain: CHAIN.into(), body: extra.into(), pk: hex::encode(s.maker.public_key()), sig: hex::encode(s.maker.sign(&digest)) };
    assert_eq!(odd.open(CHAIN), Err(MsgError::Encoding));
}

#[test]
fn messages_that_do_not_belong_together_are_refused() {
    let s = set();
    // the taker accepts their own take
    let self_accept = sign(&s.taker, &Body::Accept { take: s.take.open(CHAIN).unwrap().id, expires: 8_000 });
    assert!(matches!(Terms::new(CHAIN, &s.offer, &s.take, &self_accept), Err(MsgError::Link(_))));
    // an accept for a different take, and a take for a different offer
    let other = sign(&s.maker, &Body::Accept { take: "ab".repeat(32), expires: 8_000 });
    assert!(matches!(Terms::new(CHAIN, &s.offer, &s.take, &other), Err(MsgError::Link(_))));
    assert!(matches!(Terms::new(CHAIN, &s.take, &s.take, &s.accept), Err(MsgError::Link(_))));
}

#[test]
fn old_and_too_long_messages_are_not_passed_on() {
    let s = set();
    let body = s.offer.open(CHAIN).unwrap().body;
    assert_eq!(body.check_time(9_999), Ok(()));
    assert_eq!(body.check_time(10_000), Err(MsgError::Expired));
    let forever = match body {
        Body::Offer { pays, vey, sats, btc_key, btc_network, nonce, .. } => {
            Body::Offer { pays, vey, sats, btc_key, btc_network, nonce, expires: OFFER_MAX_SECS * 3 }
        }
        _ => unreachable!(),
    };
    assert!(matches!(forever.check_time(0), Err(MsgError::Body(_))));
}

#[test]
fn nonsense_amounts_are_refused() {
    let maker = SigningKey::from_seed(&[1; 32]);
    for (vey, sats) in [(0u64, 100_000u64), (1, 1_000), (u64::MAX, 100_000), (1, u64::MAX)] {
        let offer = sign(&maker, &Body::Offer {
            pays: TakerPays::Vey,
            vey,
            sats,
            btc_key: keys::btc_key(&[11; 32], 1).1.to_string(),
            btc_network: "bitcoin".into(),
            expires: 10_000,
            nonce: 1,
        });
        assert!(matches!(offer.open(CHAIN), Err(MsgError::Body(_))), "vey {vey} sats {sats} must be refused");
    }
}

#[test]
fn real_vey_is_never_traded_for_test_bitcoin() {
    let maker = SigningKey::from_seed(&[1; 32]);
    let body = |net: &str| Body::Offer {
        pays: TakerPays::Btc,
        vey: 1_000_000_000,
        sats: 100_000,
        btc_key: keys::btc_key(&[11; 32], 1).1.to_string(),
        btc_network: net.into(),
        expires: 10_000,
        nonce: 1,
    };
    let on = |chain: &str, net: &str| Signed::new::<()>(chain, &body(net), maker.public_key(), |m| Ok(maker.sign(m))).unwrap().open(chain);
    for net in ["regtest", "signet"] {
        assert!(matches!(on("veylon-mainnet", net), Err(MsgError::Body(_))), "{net} on mainnet");
        assert!(on(CHAIN, net).is_ok(), "{net} on a test network");
    }
    assert!(on("veylon-mainnet", "bitcoin").is_ok());
    // the id is the same whether it is read from the checked message or from the raw one
    let s = Signed::new::<()>(CHAIN, &body("regtest"), maker.public_key(), |m| Ok(maker.sign(m))).unwrap();
    assert_eq!(s.id().unwrap(), s.open(CHAIN).unwrap().id);
}
