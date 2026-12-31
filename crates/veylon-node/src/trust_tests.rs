use super::*;

struct Chain {
    fork: u8,
    len: u64,
}

fn block(fork: u8, h: u64) -> H256 {
    // forks share their first 50 blocks
    let f = if h <= 50 { 0 } else { fork };
    hash("test.block", &[&[f], &h.to_le_bytes()])
}

impl ChainView for Chain {
    fn snapshot(&self, probe: u64) -> (u64, H256, u128, Option<H256>) {
        (self.len, block(self.fork, self.len), self.len as u128, (probe <= self.len).then(|| block(self.fork, probe)))
    }
    fn pair(&self, height: u64, probe: u64) -> (Option<H256>, Option<H256>) {
        (self.snapshot(height).3, self.snapshot(probe).3)
    }
    fn work_of(&self, tip: &H256) -> Option<(u64, u128)> {
        (0..=self.len).find(|h| block(self.fork, *h) == *tip).map(|h| (h, h as u128))
    }
}

const G: &str = "aa";
const CHAIN: Chain = Chain { fork: 0, len: 200 };

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn id(k: &SigningKey) -> String {
    id_of_pk(&hex::encode(k.public_key()))
}

fn say(k: &SigningKey, chain: &Chain, probe: u64, lie: bool) -> Statement {
    let (height, tip, work, block) = chain.snapshot(probe);
    let mut block = block.map(|b| to_hex(&b)).unwrap_or_default();
    if lie {
        block = to_hex(&hash("test.lie", &[]));
    }
    Statement { genesis: G.into(), nonce: "n".into(), ts_ms: 1, height, tip: to_hex(&tip), work: work.to_string(), probe, block, ..Default::default() }.signed(k)
}

fn store() -> Store {
    Store { genesis: G.into(), ..Default::default() }
}

/// Keep a node observed every minute from `from` for `ms`, with one witness from another range.
fn observe(s: &mut Store, k: &SigningKey, addr: &str, from: u64, ms: u64) -> Vec<Event> {
    let mut events = vec![];
    let mut t = from;
    while t <= from + ms {
        let st = say(k, &CHAIN, 10, false);
        s.observe_ok(&id(k), &st, addr, true, 5, t);
        s.witness(&id(k), "ip4:9.9", t);
        events.extend(s.evaluate(t));
        t += MIN;
    }
    events
}

#[test]
fn newcomer_needs_the_full_window() {
    let (mut s, k) = (store(), key(1));
    assert!(observe(&mut s, &k, "ws://10.1.0.1:1/p2p/ws", 1_000_000, 12 * HOUR - 2 * MIN).is_empty());
    assert!(!s.records[&id(&k)].promoted);
    let e = observe(&mut s, &k, "ws://10.1.0.1:1/p2p/ws", 1_000_000 + 12 * HOUR - MIN, 2 * MIN);
    assert!(matches!(e.as_slice(), [Event::Promoted(..)]), "{e:?}");
}

#[test]
fn returning_window_grows_with_absence_and_published_numbers_hold() {
    let p = Params::standard();
    let after = |days: u64| p.required_window(p.decay(p.full_credit_ms, days * 24 * HOUR), true) / MIN;
    assert_eq!(after(0), 10);
    assert!((50..=65).contains(&after(3)), "{}", after(3));
    assert!((105..=125).contains(&after(7)), "{}", after(7));
    assert!((360..=370).contains(&after(30)), "{}", after(30));
    assert!(after(180) >= 700);
    // a node that was never promoted gets no discount
    assert_eq!(p.required_window(p.full_credit_ms, false), p.window_ms);
    // a short history earns a smaller discount
    assert!(p.required_window(6 * HOUR, true) > 8 * HOUR);
    // the owner's balanced model: 12 h, 100 challenges, one miss allowed, a short check on return
    assert_eq!((p.window_ms, p.challenges, p.min_success_pct), (12 * HOUR, 100, 99));
    assert_eq!(p.allowed_misses(100), 1);
    assert_eq!(p.allowed_misses(10), 0);
    assert_eq!(p.required_answers(p.window_ms), 100);
    assert_eq!(p.required_answers(p.min_window_ms), 10);
    for _ in 0..1000 {
        let t = p.next_probe_ms();
        assert!(t >= p.probe_every_ms / 2 && t < p.probe_every_ms * 3 / 2);
    }
    // one missed challenge at the longest spacing does not break the window
    assert!(2 * (p.probe_every_ms * 3 / 2) < p.max_gap_ms + p.probe_every_ms);
}

#[test]
fn a_promoted_node_returns_fast_and_is_never_reset_to_zero() {
    let (mut s, k) = (store(), key(1));
    let addr = "ws://10.1.0.1:1/p2p/ws";
    observe(&mut s, &k, addr, 1_000_000, 25 * HOUR);
    let away_from = s.records[&id(&k)].last_ok_ms;
    let back = away_from + 3 * 24 * HOUR;
    assert!(matches!(s.evaluate(back).as_slice(), [Event::Demoted(..)]));
    let e = observe(&mut s, &k, addr, back, 2 * HOUR);
    assert!(matches!(e.as_slice(), [Event::Promoted(..)]), "{e:?}");
    let r = &s.records[&id(&k)];
    assert!(r.required_ms > 50 * MIN && r.required_ms < 65 * MIN, "{}", r.required_ms / MIN);
    assert_eq!(r.need, 10);
    assert!(r.credit_ms > 20 * HOUR);
}

#[test]
fn honest_answers_never_count_as_proof_of_a_lie() {
    let k = key(2);
    let other = Chain { fork: 1, len: 180 };
    for (a, b) in [(say(&k, &CHAIN, 10, false), say(&k, &CHAIN, 90, false)), (say(&k, &CHAIN, 60, false), say(&k, &other, 60, false))] {
        let p = Proof::Equivocation { a: Box::new(a), b: Box::new(b) };
        assert!(p.check(G, &CHAIN).is_err());
    }
    // an honest node stuck on another fork cannot be judged false
    let p = Proof::FalseHistory { s: Box::new(say(&k, &other, 60, false)) };
    assert_eq!(p.check(G, &CHAIN), Ok(Verdict::Unknown));
    let p = Proof::FalseHistory { s: Box::new(say(&k, &CHAIN, 60, false)) };
    assert!(p.check(G, &CHAIN).is_err());
}

#[test]
fn one_lie_evicts_for_good_and_the_proof_travels() {
    let (mut s, k) = (store(), key(3));
    let addr = "ws://10.1.0.1:1/p2p/ws";
    observe(&mut s, &k, addr, 1_000_000, 7 * HOUR);
    let lie = Proof::FalseHistory { s: Box::new(say(&k, &CHAIN, 20, true)) };
    assert!(matches!(s.add_proof(lie.clone(), &CHAIN), Ok(Some(Event::Evicted(..)))));
    assert!(s.is_banned(&id(&k)) && !s.records[&id(&k)].promoted);
    // good behaviour afterwards changes nothing, not even after a long absence
    assert!(observe(&mut s, &k, addr, 90 * 24 * HOUR, 8 * HOUR).is_empty());
    // another node that never saw it accepts the same evidence
    let mut other = store();
    assert!(matches!(other.add_proof(lie, &CHAIN), Ok(Some(Event::Evicted(..)))));
    // a tampered proof is refused
    let mut bad = say(&key(4), &CHAIN, 20, false);
    bad.block = to_hex(&hash("x", &[]));
    assert_eq!(other.add_proof(Proof::FalseHistory { s: Box::new(bad) }, &CHAIN), Err("bad signature"));
    assert!(!other.is_banned(&id(&key(4))));
}

#[test]
fn equivocation_is_caught_between_two_answers() {
    let (mut s, k) = (store(), key(5));
    let a = say(&k, &CHAIN, 20, false);
    s.observe_ok(&id(&k), &a, "ws://10.1.0.1:1/p2p/ws", true, 1, 1000);
    assert!(s.note_statement(&id(&k), &a, &CHAIN).is_none());
    let b = say(&k, &CHAIN, 20, true);
    assert!(matches!(s.note_statement(&id(&k), &b, &CHAIN), Some(Event::Evicted(..))));
}

#[test]
fn rotation_keeps_history_and_recovery_beats_a_stolen_key() {
    let (mut s, old, new, thief, rec) = (store(), key(6), key(7), key(8), key(9));
    let addr = "ws://10.1.0.1:1/p2p/ws";
    observe(&mut s, &old, addr, 1_000_000, 25 * HOUR);
    s.records.get_mut(&id(&old)).unwrap().recovery = recovery_commit(rec.public_key());
    // the thief rotates to their own key with the stolen identity key
    assert_eq!(s.add_revocation(Revocation::by_identity(G, &old, Some(&thief), 2)), Ok(true));
    assert!(s.records[&id(&thief)].was_promoted);
    // the owner answers with the offline recovery key
    let by_rec = Revocation::by_recovery(G, &hex::encode(old.public_key()), &rec, Some(&new), 3);
    assert_eq!(s.add_revocation(by_rec), Ok(true));
    assert!(s.is_banned(&id(&old)) && s.is_banned(&id(&thief)) && !s.is_banned(&id(&new)));
    assert!(s.records[&id(&new)].was_promoted && s.records[&id(&new)].credit_ms > 20 * HOUR);
    // a stranger's recovery key is refused
    let forged = Revocation::by_recovery(G, &hex::encode(new.public_key()), &key(10), None, 4);
    assert!(s.add_revocation(forged).is_err());
}

#[test]
fn rotation_does_not_wash_a_record() {
    let (mut s, old, new) = (store(), key(11), key(12));
    s.observe_ok(&id(&old), &say(&old, &CHAIN, 10, false), "ws://10.1.0.1:1/p2p/ws", true, 1, 1000);
    s.evict(&id(&old), "signed a false chain history");
    assert_eq!(s.add_revocation(Revocation::by_identity(G, &old, Some(&new), 2)), Ok(true));
    assert!(s.is_banned(&id(&new)));
}

#[test]
fn one_network_range_cannot_take_over() {
    let mut s = store();
    let keys: Vec<SigningKey> = (20..32).map(key).collect();
    for t in 0..(13 * 60) {
        let now = 1_000_000 + t * MIN;
        for (i, k) in keys.iter().enumerate() {
            let st = say(k, &CHAIN, 10, false);
            s.observe_ok(&id(k), &st, &format!("ws://10.66.0.{i}:1/p2p/ws"), true, 1, now);
            s.witness(&id(k), "ip4:9.9", now);
        }
        s.evaluate(now);
    }
    assert_eq!(s.records.values().filter(|r| r.promoted).count(), 2);
    assert!(s.records.len() <= MAX_UNPROMOTED_PER_GROUP + 2);
}

#[test]
fn a_nodes_own_range_is_no_witness_and_plain_transport_is_not_enough() {
    let (mut s, k) = (store(), key(1));
    let st = say(&k, &CHAIN, 10, false);
    s.observe_ok(&id(&k), &st, "ws://10.1.0.1:1/p2p/ws", false, 1, 1000);
    s.witness(&id(&k), "ip4:10.1", 1000);
    assert!(s.records[&id(&k)].witnesses.is_empty());
    let mut t = 1000;
    while t < 13 * HOUR {
        t += MIN;
        s.observe_ok(&id(&k), &st, "ws://10.1.0.1:1/p2p/ws", false, 1, t);
        s.witness(&id(&k), "ip4:9.9", t);
    }
    assert!(s.evaluate(t).is_empty());
    assert!(s.blocker(&s.records[&id(&k)], t).starts_with("needs an authenticated"));
}

#[test]
fn invented_keys_cannot_fill_the_memory_or_block_a_real_revocation() {
    let mut store = Store { genesis: "aa".into(), ..Default::default() };
    for i in 0..400u32 {
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let k = SigningKey::from_seed(&seed);
        assert_eq!(store.add_revocation(Revocation::by_identity("aa", &k, None, 1)), Ok(true));
    }
    assert!(store.records.len() <= 128);
    assert!(store.revocations.len() <= 128);
}

/// Challenges at the real mean spacing (7.2 min); `miss` lists the challenge numbers left unanswered.
fn quarantine(s: &mut Store, k: &SigningKey, addr: &str, miss: &[u32]) -> Vec<Event> {
    let mut events = vec![];
    let step = s.params.probe_every_ms;
    for i in 0..=100u32 {
        let t = 1_000_000 + i as u64 * step;
        if miss.contains(&i) {
            events.extend(s.observe_fail(&id(k), "no answer", false));
        } else {
            s.observe_ok(&id(k), &say(k, &CHAIN, 10, false), addr, true, 5, t);
        }
        s.witness(&id(k), "ip4:9.9", t);
        events.extend(s.evaluate(t));
    }
    events
}

#[test]
fn quarantine_is_12_hours_100_challenges_and_at_most_one_miss() {
    let addr = "ws://10.1.0.1:1/p2p/ws";
    let (mut s, k) = (store(), key(40));
    let e = quarantine(&mut s, &k, addr, &[]);
    assert!(matches!(e.as_slice(), [Event::Promoted(..)]), "{e:?}");
    let (mut s, k) = (store(), key(41));
    let e = quarantine(&mut s, &k, addr, &[50]);
    assert!(matches!(e.as_slice(), [Event::Promoted(..)]), "one miss is allowed: {e:?}");
    assert_eq!(s.records[&id(&k)].misses(), 1);
    let (mut s, k) = (store(), key(42));
    assert!(quarantine(&mut s, &k, addr, &[30, 60]).is_empty(), "two misses restart the quarantine");
    assert!(s.blocker(&s.records[&id(&k)], 1_000_000 + 100 * s.params.probe_every_ms).starts_with("observing"));
    // the owner's alternative (95 answered, still zero lies) is one parameter
    let (mut s, k) = (store(), key(43));
    s.params.min_success_pct = 95;
    let e = quarantine(&mut s, &k, addr, &[10, 40, 70]);
    assert!(matches!(e.as_slice(), [Event::Promoted(..)]), "{e:?}");
}

#[test]
fn a_promoted_node_is_still_challenged_and_demoted_when_it_stops_answering() {
    let addr = "ws://10.1.0.1:1/p2p/ws";
    let (mut s, k) = (store(), key(44));
    quarantine(&mut s, &k, addr, &[]);
    assert!(s.records[&id(&k)].promoted);
    let mut demoted = vec![];
    for _ in 0..20 {
        demoted.extend(s.observe_fail(&id(&k), "behind the network", false));
    }
    assert!(matches!(demoted.as_slice(), [Event::Demoted(..)]), "{demoted:?}");
    assert_eq!(s.records[&id(&k)].status(), "UNTRUSTED");
}

fn say_work(k: &SigningKey, chain: &Chain, extra: u128) -> Statement {
    let mut st = say(k, chain, 10, false);
    st.work = (st.work.parse::<u128>().unwrap() + extra).to_string();
    st.sig.clear();
    st.signed(k)
}

#[test]
fn a_false_chain_work_is_proven_and_an_honest_fork_is_not() {
    let k = key(45);
    let lie = Proof::FalseWork { s: Box::new(say_work(&k, &CHAIN, 1_000)) };
    assert_eq!(lie.check(G, &CHAIN), Ok(Verdict::Proven(id(&k))));
    assert_eq!(Proof::FalseWork { s: Box::new(say_work(&k, &CHAIN, 0)) }.check(G, &CHAIN), Err("the statement is true"));
    // a tip we do not hold cannot be judged: being on another fork is not a lie
    let other = Chain { fork: 1, len: 180 };
    assert_eq!(Proof::FalseWork { s: Box::new(say_work(&k, &other, 0)) }.check(G, &CHAIN), Ok(Verdict::Unknown));
    // the proof expels on any node that holds the block, and cannot be forged for another key
    let mut s = store();
    assert!(matches!(s.add_proof(lie.clone(), &CHAIN), Ok(Some(Event::Evicted(..)))));
    assert_eq!(s.records[&id(&k)].status(), "EXPELLED");
    let mut forged = say_work(&key(46), &CHAIN, 0);
    forged.work = "999999".into();
    assert_eq!(s.add_proof(Proof::FalseWork { s: Box::new(forged) }, &CHAIN), Err("bad signature"));
}

#[test]
fn a_full_table_goes_to_the_longer_clean_record_not_to_who_came_first() {
    let mut s = store();
    s.params.max_promoted = 2;
    let (a, b, c, d) = (key(50), key(51), key(52), key(53));
    let step = s.params.probe_every_ms;
    let mut t = 1_000_000;
    let tick = |s: &mut Store, k: &SigningKey, addr: &str, t: u64| {
        s.observe_ok(&id(k), &say(k, &CHAIN, 10, false), addr, true, 5, t);
        s.witness(&id(k), "ip4:9.9", t);
    };
    for _ in 0..=100 {
        tick(&mut s, &a, "ws://10.1.0.1:1/p2p/ws", t);
        tick(&mut s, &b, "ws://10.2.0.1:1/p2p/ws", t);
        tick(&mut s, &d, "ws://10.4.0.1:1/p2p/ws", t + 1);
        s.evaluate(t + 1);
        t += step;
    }
    assert!(s.records[&id(&a)].promoted && s.records[&id(&b)].promoted && !s.records[&id(&d)].promoted, "first two take the seats");
    // a node with a full day of remembered clean record returns
    s.records.insert(id(&c), Record { was_promoted: true, credit_ms: 24 * HOUR, last_ok_ms: t, ..Default::default() });
    let mut events = vec![];
    for _ in 0..30 {
        tick(&mut s, &a, "ws://10.1.0.1:1/p2p/ws", t);
        tick(&mut s, &b, "ws://10.2.0.1:1/p2p/ws", t);
        tick(&mut s, &c, "ws://10.3.0.1:1/p2p/ws", t);
        tick(&mut s, &d, "ws://10.4.0.1:1/p2p/ws", t);
        events.extend(s.evaluate(t));
        t += MIN;
    }
    assert!(events.iter().any(|e| matches!(e, Event::Demoted(_, why) if why.starts_with("replaced"))), "{events:?}");
    assert!(s.records[&id(&c)].promoted);
    assert_eq!(s.records.values().filter(|r| r.promoted).count(), 2);
    // an equal newcomer never pushes a holder out
    assert!(!s.records[&id(&d)].promoted);
}

#[test]
fn strangers_cannot_delay_the_trusted() {
    let pair = |s: String| (s.clone(), s);
    let trusted: BTreeSet<String> = (0..19).map(|i| format!("t{i}")).collect();
    // oldest first: a thousand strangers are all ahead of the trusted ones
    let due: Vec<_> = (0..1000).map(|i| pair(format!("s{i}"))).chain(trusted.iter().cloned().map(pair)).collect();
    let picked = pick_due(due.clone(), &trusted, &BTreeSet::new());
    assert_eq!(picked.len(), PROBES_PER_TICK);
    assert_eq!(picked.iter().filter(|p| trusted.contains(&p.0)).count(), PROBES_PER_TICK - STRANGERS_PER_TICK);
    // strangers already fill every place they may hold: none more, and the trusted still go
    let asking: BTreeSet<String> = (0..STRANGERS_IN_FLIGHT).map(|i| format!("s{i}")).collect();
    let due: Vec<_> = due.into_iter().filter(|p| !asking.contains(&p.0)).collect();
    let picked = pick_due(due, &trusted, &asking);
    assert_eq!(picked.len(), 2 * PROBES_PER_TICK - STRANGERS_IN_FLIGHT);
    assert!(picked.iter().all(|p| trusted.contains(&p.0)));
    // nobody trusted yet: strangers use the whole tick
    let due: Vec<_> = (0..100).map(|i| pair(format!("s{i}"))).collect();
    assert_eq!(pick_due(due, &BTreeSet::new(), &BTreeSet::new()).len(), PROBES_PER_TICK);
}

#[test]
fn a_crowd_cannot_keep_trusted_or_chosen_nodes_out_of_gossip() {
    let names = |p: &str, n: usize| (0..n).map(|i| format!("{p}{i}")).collect::<Vec<_>>();
    for _ in 0..50 {
        let got = gossip_targets([names("t", 30), names("c", 8), names("a", 500)]);
        assert_eq!(got.len(), GOSSIP_ROUND);
        assert!(got.iter().filter(|x| x.starts_with('t')).count() >= GOSSIP_ROUND / 2);
        assert!(got.iter().filter(|x| x.starts_with('c')).count() >= 4);
        assert_eq!(got.iter().collect::<BTreeSet<_>>().len(), got.len());
    }
    // a small network: everybody is asked, each once
    assert_eq!(gossip_targets([names("t", 3), names("t", 3), names("c", 2)]).len(), 5);
}
