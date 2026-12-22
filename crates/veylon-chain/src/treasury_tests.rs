//! Hostile tests for the Genesis Treasury (QIP-0028 and QIP-0029) on the devnet-flex chain.
use super::*;
use veylon_crypto::keys::Address;
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_state::{rebuild_snapshot, snapshot_fragments, Status};
use veylon_wallet_core::Wallet;

const CHAIN: &str = "veylon-devnet-flex";
const V: u64 = UNIT;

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
        shielded_enabled: false,
        ..PowParams::mainnet_default()
    }
}

fn id(w: &Wallet) -> H256 {
    from_hex32(&w.account_id_hex()).unwrap()
}

struct Net {
    c: PowChain,
    now: u64,
    miner: Wallet,
    blocks: Vec<PowBlock>,
}

impl Net {
    fn new() -> Net {
        let c = PowChain::new(pow_genesis(CHAIN, 1_000_000, pp())).unwrap();
        let mut n = Net { c, now: 1_000_000, miner: Wallet::generate(), blocks: vec![] };
        n.miner = n.wallet();
        n
    }
    fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    /// test fixture: move VEY from the reward reserve to an account (supply-neutral)
    fn fund(&mut self, w: &Wallet, amount: u64) {
        self.c.state.reward_reserve -= amount;
        self.c.state.accounts.entry(id(w)).or_default().available += amount;
        self.c.state.check_supply().unwrap();
    }
    fn block(&mut self, txs: &[Tx]) -> PowBlock {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let to = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(to, 1)], algo, txs, self.now, 0).unwrap();
        solve(&self.c.pp, t, 0, 1_000_000).unwrap()
    }
    /// Mines one block and requires every given transaction to be in it.
    fn mine(&mut self, txs: &[Tx]) -> PowBlock {
        let b = self.block(txs);
        assert_eq!(b.txs.len(), txs.len() + 1, "a transaction was left out: {:?}", txs.iter().map(|t| self.c.check_tx(t, &[]).err()).collect::<Vec<_>>());
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        self.c.state.check_supply().unwrap();
        self.blocks.push(b.clone());
        b
    }
    fn skip(&mut self, n: u64) {
        for _ in 0..n {
            self.mine(&[]);
        }
    }
    fn height(&self) -> u64 {
        self.c.state.height
    }
    fn nonce(&self, w: &Wallet) -> u64 {
        self.c.state.accounts.get(&id(w)).map_or(0, |a| a.nonce)
    }
    fn balance(&self, a: &H256) -> u64 {
        self.c.state.accounts.get(a).map_or(0, |a| a.available)
    }
    fn vault(&self) -> u64 {
        self.c.state.treasury_balance()
    }
    fn fee(&self) -> u64 {
        self.c.state.params.min_fee
    }
    fn refused(&mut self, tx: &Tx, why: &str) {
        let err = self.c.check_tx(tx, &[]).expect_err("must be refused");
        assert!(err.contains(why), "expected '{why}', got '{err}'");
    }

    fn transfer(&self, from: &Wallet, to: H256, amount: u64) -> Tx {
        from.build_transfer(to, amount, self.fee(), self.nonce(from)).unwrap()
    }
    fn propose(&self, w: &Wallet, action: TreasuryAction) -> Tx {
        let tx = Tx::TreasuryPropose { pk: w.account_pk().unwrap(), action, title: "test".into(), evidence: [7; 32], fee: self.fee(), nonce: self.nonce(w), sig: vec![] };
        w.sign_account_tx(tx).unwrap()
    }
    fn vote(&self, w: &Wallet, proposal: u32, approve: bool, node: bool) -> Tx {
        let tx = Tx::TreasuryVote { pk: w.account_pk().unwrap(), proposal, approve, node, fee: self.fee(), nonce: self.nonce(w), sig: vec![] };
        w.sign_account_tx(tx).unwrap()
    }
    fn node(&self, w: &Wallet, op: NodeOp) -> Tx {
        let tx = Tx::TreasuryNode { pk: w.account_pk().unwrap(), op, fee: self.fee(), nonce: self.nonce(w), sig: vec![] };
        w.sign_account_tx(tx).unwrap()
    }
    /// Join, age, and answer one epoch's fragment check.
    fn make_nodes(&mut self, nodes: &[Wallet]) {
        let joins: Vec<Tx> = nodes.iter().map(|w| self.node(w, NodeOp::Join)).collect();
        self.mine(&joins);
        self.skip(5);
        self.beat(nodes);
    }
    fn beat(&mut self, nodes: &[Wallet]) {
        while (self.height() + 1) % 5 == 0 {
            self.skip(1);
        }
        let beats: Vec<Tx> = nodes
            .iter()
            .map(|w| {
                let (epoch, answer) = self.c.state.beat_for(&id(w)).expect("a snapshot for this epoch");
                self.node(w, NodeOp::Beat { epoch, answer })
            })
            .collect();
        self.mine(&beats);
    }
    fn status(&self, proposal: u32) -> Status {
        self.c.state.treasury.proposals.iter().find(|p| p.id == proposal).unwrap().status
    }
    fn last_id(&self) -> u32 {
        self.c.state.treasury.next_proposal
    }
    /// Opens a proposal, lets the chosen circles say yes, and runs past execution.
    fn run_vote(&mut self, action: TreasuryAction, proposer: &Wallet, miners: bool, nodes: &[Wallet], holders: &[Wallet]) -> Status {
        let tx = self.propose(proposer, action);
        self.mine(&[tx]);
        let p = self.last_id();
        self.c.treasury_yes = if miners { vec![p] } else { vec![] };
        let mut votes: Vec<Tx> = nodes.iter().map(|w| self.vote(w, p, true, true)).collect();
        votes.extend(holders.iter().map(|w| self.vote(w, p, true, false)));
        self.mine(&votes);
        self.skip(14);
        self.c.treasury_yes = vec![];
        self.status(p)
    }
}

/// A net with three holders, three node identities and 50,000 VEY in the vault.
fn ready() -> (Net, Vec<Wallet>, Vec<Wallet>) {
    let mut n = Net::new();
    let holders: Vec<Wallet> = (0..3).map(|_| n.wallet()).collect();
    let nodes: Vec<Wallet> = (0..3).map(|_| n.wallet()).collect();
    n.skip(1);
    for w in &holders {
        n.fund(w, 100_000 * V);
    }
    for w in &nodes {
        n.fund(w, 100 * V);
    }
    let donor = n.wallet();
    n.fund(&donor, 50_100 * V);
    let tx = n.transfer(&donor, treasury_id(CHAIN), 50_000 * V);
    n.mine(&[tx]);
    n.make_nodes(&nodes);
    (n, holders, nodes)
}

fn spend(to: &Wallet, amount: u64) -> TreasuryAction {
    TreasuryAction::Spend { to: to_hex(&id(to)), amount }
}

#[test]
fn domain_price_goes_whole_to_the_treasury_and_nothing_is_burned() {
    let mut n = Net::new();
    let mut alice = n.wallet();
    n.skip(1);
    n.fund(&alice, 1_000 * V);
    alice.ingest_genesis(&n.c.genesis).unwrap();
    let burned = n.c.state.total_burned;
    // the smallest price the chain sells, which does not divide evenly
    let cheapest = (V * 61).div_ceil(60);
    let mut paid = 0;
    for (name, days) in [("tiny-name", 1u32), ("abc", 3), ("x", 1)] {
        let tx = alice.build_domain_register(name, days, n.fee(), n.nonce(&alice), 1).unwrap();
        let Tx::DomainRegister { price, .. } = &tx else { unreachable!() };
        let price = *price;
        if name == "tiny-name" {
            assert_eq!(price, cheapest);
        }
        let (vault, mine) = (n.vault(), n.balance(&id(&alice)));
        n.mine(&[tx]);
        assert_eq!(n.vault() - vault, price, "{name}: the vault grows by exactly the price");
        assert_eq!(mine - n.balance(&id(&alice)), price + n.fee());
        paid += price;
        println!("domain {name}.vey: price {price} base units, vault +{price}, burned +0");
    }
    assert_eq!(n.c.state.total_burned, burned, "nothing is burned");
    assert_eq!(n.c.state.treasury.domain_in, paid);
    assert_eq!(n.vault(), paid);
}

#[test]
fn a_plain_transfer_to_the_vault_is_counted_as_donation() {
    let (n, ..) = ready();
    assert_eq!(n.vault(), 50_000 * V);
    assert_eq!(n.c.state.treasury.donated, 50_000 * V);
}

#[test]
fn all_three_circles_together_spend_exactly_and_create_nothing() {
    let (mut n, holders, nodes) = ready();
    let to = n.wallet();
    let supply: u64 = n.c.state.supply_breakdown().iter().map(|x| x.1).sum();
    let status = n.run_vote(spend(&to, 1_000 * V), &holders[0], true, &nodes, &holders);
    let p = n.c.state.treasury.proposals.last().unwrap().clone();
    assert_eq!(status, Status::Executed, "{:?}", p.tally);
    let r = p.receipt.unwrap();
    assert_eq!(r.vault_before - r.vault_after, 1_000 * V);
    assert_eq!(r.to_after - r.to_before, 1_000 * V);
    assert_eq!(r.supply_before, r.supply_after);
    assert_eq!(r.supply_after, supply);
    assert_eq!(n.balance(&id(&to)), 1_000 * V);
    assert_eq!(n.vault(), 49_000 * V);
    println!("tally: {:?}", p.tally.unwrap());
}

#[test]
fn any_one_circle_missing_or_in_minority_stops_the_spend() {
    let (mut n, holders, nodes) = ready();
    let to = n.wallet();
    let cases: [(&str, bool, usize, usize); 8] = [
        ("miners silent", false, 3, 3),
        ("no node yes", true, 0, 3),
        ("two node identities only", true, 2, 3),
        ("no holder yes", true, 3, 0),
        ("one holder, below quorum", true, 3, 1),
        ("miners alone", true, 0, 0),
        ("nodes alone", false, 3, 0),
        ("holders alone", false, 0, 3),
    ];
    for (what, miners, node_yes, holder_yes) in cases {
        n.beat(&nodes);
        let status = n.run_vote(spend(&to, 100 * V), &holders[0], miners, &nodes[..node_yes], &holders[..holder_yes]);
        let t = n.c.state.treasury.proposals.last().unwrap().tally.clone().unwrap();
        println!("{what}: {status:?} (miners {}/{}, nodes {}/{} with {} yes keys, holders {} of {})", t.miner_yes, t.window, t.node_yes, t.node_total, t.node_yes_count, t.holder_yes, t.circulating);
        assert_eq!(status, Status::Rejected, "{what}");
        assert_eq!(n.vault() >= 50_000 * V, true, "{what}: nothing left the vault");
    }
    assert_eq!(n.balance(&id(&to)), 0);
}

#[test]
fn one_whale_alone_never_opens_the_vault() {
    let (mut n, holders, nodes) = ready();
    let whale = n.wallet();
    n.fund(&whale, 100_000_000 * V);
    let status = n.run_vote(spend(&whale, 100 * V), &whale, true, &nodes, std::slice::from_ref(&whale));
    let t = n.c.state.treasury.proposals.last().unwrap().tally.clone().unwrap();
    assert_eq!(status, Status::Rejected, "{t:?}");
    assert!(!t.holders_ok, "one account is capped at 10%, below the 20% quorum");
    assert!(holders.len() == 3 && n.vault() >= 50_000 * V);
    println!("whale with {} of {} coins weighed {} in the holder circle", 100_000_000u64, t.circulating / V, t.holder_yes / V);
}

#[test]
fn coins_bought_during_a_vote_weigh_nothing() {
    let (mut n, holders, nodes) = ready();
    let late = n.wallet();
    let to = n.wallet();
    let tx = n.propose(&holders[0], spend(&to, 100 * V));
    n.mine(&[tx]);
    let p = n.last_id();
    // coins move to a new account after the opening: that account cannot vote
    let tx = n.transfer(&holders[0], id(&late), 50_000 * V);
    n.mine(&[tx]);
    let tx = n.vote(&late, p, true, false);
    n.refused(&tx, "held no VEY");
    // and a voter who buys more after the opening weighs only what it held then
    let tx = n.transfer(&late, id(&holders[1]), 40_000 * V);
    n.mine(&[tx]);
    n.c.treasury_yes = vec![p];
    let mut votes: Vec<Tx> = nodes.iter().map(|w| n.vote(w, p, true, true)).collect();
    votes.push(n.vote(&holders[1], p, true, false));
    n.mine(&votes);
    let recorded = n.c.state.treasury.proposals.last().unwrap().holder_votes[&to_hex(&id(&holders[1]))].1;
    assert!(recorded <= 100_000 * V, "weight {recorded} must not include the 40,000 VEY bought during the vote");
    // moving the coins after voting removes them from the tally
    let back = n.wallet();
    let tx = n.transfer(&holders[1], id(&back), 139_000 * V);
    n.mine(&[tx]);
    n.skip(12);
    let t = n.c.state.treasury.proposals.last().unwrap().tally.clone().unwrap();
    assert!(t.holder_yes < 1_000 * V, "{t:?}");
    assert_eq!(n.status(p), Status::Rejected);
}

#[test]
fn a_hundred_fresh_fake_nodes_do_not_count() {
    let (mut n, holders, nodes) = ready();
    let fakes: Vec<Wallet> = (0..100).map(|_| n.wallet()).collect();
    for w in &fakes {
        n.fund(w, 10 * V);
    }
    for chunk in fakes.chunks(25) {
        let joins: Vec<Tx> = chunk.iter().map(|w| n.node(w, NodeOp::Join)).collect();
        n.mine(&joins);
    }
    n.beat(&nodes);
    let tx = n.propose(&holders[0], spend(&holders[0], V));
    n.mine(&[tx]);
    let p = n.c.state.treasury.proposals.last().unwrap();
    assert_eq!(p.roll.len(), 3, "only the three aged, answering identities are counted");
    let tx = n.vote(&fakes[0], p.id, true, true);
    n.refused(&tx, "not in the node roll");
}

#[test]
fn double_spend_double_vote_and_over_cap_are_refused() {
    let (mut n, holders, nodes) = ready();
    let to = n.wallet();
    let tx = n.propose(&holders[0], spend(&to, 5_001 * V));
    n.refused(&tx, "may spend up to");
    let tx = n.propose(&holders[0], TreasuryAction::Spend { to: to_hex(&treasury_id(CHAIN)), amount: V });
    n.refused(&tx, "cannot be the treasury");

    let tx = n.propose(&holders[0], spend(&to, 1_000 * V));
    n.mine(&[tx]);
    let p = n.last_id();
    n.c.treasury_yes = vec![p];
    let mut votes: Vec<Tx> = nodes.iter().map(|w| n.vote(w, p, true, true)).collect();
    votes.extend(holders.iter().map(|w| n.vote(w, p, true, false)));
    let replay = votes.clone();
    n.mine(&votes);
    for tx in &replay {
        assert!(n.c.check_tx(tx, &[]).is_err(), "a replayed vote is refused");
    }
    let tx = n.vote(&holders[0], p, true, false);
    n.refused(&tx, "already voted");
    let tx = n.vote(&nodes[0], p, false, true);
    n.refused(&tx, "already voted");
    n.skip(14);
    assert_eq!(n.status(p), Status::Executed);
    // the same proposal never pays twice, however long the chain runs
    n.skip(30);
    assert_eq!(n.balance(&id(&to)), 1_000 * V);
    let tx = n.vote(&holders[1], p, true, false);
    n.refused(&tx, "closed");
}

fn release(n: &Net, attestors: &[&Wallet], buyer: H256, cents: u64, receipt: u8) -> Tx {
    let (receipt, fee) = ([receipt; 32], n.fee());
    let msg = release_msg(CHAIN, &buyer, "EUR", cents, &receipt, 0, fee);
    let attest = attestors.iter().map(|w| Attestation { pk: w.account_pk().unwrap(), sig: w.account_signer().unwrap().sign(&msg) }).collect();
    Tx::TreasuryRelease { buyer, currency: "EUR".into(), paid_cents: cents, receipt, min_vey: 0, fee, attest }
}

fn pause(n: &Net, attestors: &[&Wallet], freeze: bool) -> Tx {
    let (seq, fee) = (n.c.state.treasury.freeze_seq, n.fee());
    let msg = freeze_msg(CHAIN, freeze, seq, fee);
    let attest = attestors.iter().map(|w| Attestation { pk: w.account_pk().unwrap(), sig: w.account_signer().unwrap().sign(&msg) }).collect();
    Tx::TreasuryFreeze { freeze, seq, fee, attest }
}

#[test]
fn card_lane_opens_only_by_the_three_circles_and_keeps_its_limits() {
    let (mut n, holders, nodes) = ready();
    let gate: Vec<Wallet> = (0..3).map(|_| n.wallet()).collect();
    let (a, b, c) = (&gate[0], &gate[1], &gate[2]);
    let outsider = n.wallet();
    let buyers: Vec<Wallet> = (0..5).map(|_| n.wallet()).collect();
    let buyer = |i: usize| id(&buyers[i]);

    let tx = release(&n, &[a, b], buyer(0), 1_000, 1);
    n.refused(&tx, "card lane is closed");

    let until = n.height() + 500;
    let lane = TreasuryAction::Lane { attestors: gate.iter().map(|w| to_hex(&id(w))).collect(), quorum: 2, until };
    assert_eq!(n.run_vote(lane, &holders[0], true, &nodes, &holders), Status::Executed);

    let tx = release(&n, &[a], buyer(0), 1_000, 1);
    n.refused(&tx, "attestors must sign");
    let tx = release(&n, &[a, a], buyer(0), 1_000, 1);
    n.refused(&tx, "signed twice");
    let tx = release(&n, &[a, &outsider], buyer(0), 1_000, 1);
    n.refused(&tx, "not an attestor");
    let mut forged = release(&n, &[a, b], buyer(0), 1_000, 1);
    if let Tx::TreasuryRelease { paid_cents, .. } = &mut forged {
        *paid_cents = 9_000;
    }
    n.refused(&forged, "bad attestor signature");

    // 10 EUR at 0.10 EUR per VEY = 100 VEY, fee taken from it
    let vault = n.vault();
    let tx = release(&n, &[a, b], buyer(0), 1_000, 1);
    n.mine(&[tx]);
    assert_eq!(n.balance(&buyer(0)), 100 * V - n.fee());
    assert_eq!(vault - n.vault(), 100 * V);
    assert_eq!(n.c.state.treasury.released, 100 * V - n.fee());

    let tx = release(&n, &[a, b], buyer(0), 1_000, 1);
    n.refused(&tx, "already released");
    let tx = release(&n, &[b, c], buyer(0), 9_001, 2);
    n.refused(&tx, "one buyer may pay");

    // one attestor pauses; restarting needs the quorum; a replayed pause is stale
    let stop = pause(&n, &[c], true);
    n.mine(std::slice::from_ref(&stop));
    let tx = release(&n, &[a, b], buyer(1), 1_000, 3);
    n.refused(&tx, "frozen");
    n.refused(&stop, "stale");
    let tx = pause(&n, &[c], false);
    n.refused(&tx, "must sign");
    let tx = pause(&n, &[a, c], false);
    n.mine(&[tx]);
    n.refused(&stop, "stale");

    // unusual demand pauses the lane by itself: the payment stays queued, nothing leaves
    for (i, receipt) in [(1usize, 4u8), (2, 5)] {
        let tx = release(&n, &[a, b], buyer(i), 10_000, receipt);
        n.mine(&[tx]);
    }
    assert!(!n.c.state.treasury.frozen);
    let tx = release(&n, &[a, b], buyer(3), 10_000, 6);
    n.mine(&[tx]);
    assert!(n.c.state.treasury.frozen, "sales above 300 EUR a day pause the lane");
    assert_eq!(n.balance(&buyer(3)), 0);
    let vault = n.vault();
    n.skip(5);
    assert_eq!(n.vault(), vault);
    println!("paused after {} cents in one window; {} base units queued", n.c.state.treasury.window_cents, n.c.state.treasury.owed());
}

#[test]
fn an_empty_vault_sells_nothing() {
    let (mut n, holders, nodes) = ready();
    let gate: Vec<Wallet> = (0..2).map(|_| n.wallet()).collect();
    let lane = TreasuryAction::Lane { attestors: gate.iter().map(|w| to_hex(&id(w))).collect(), quorum: 2, until: n.height() + 500 };
    assert_eq!(n.run_vote(lane, &holders[0], true, &nodes, &holders), Status::Executed);
    // test fixture: take the inventory away
    let vault = treasury_id(CHAIN);
    let all = n.vault();
    n.c.state.accounts.get_mut(&vault).unwrap().available = 0;
    n.c.state.reward_reserve += all;
    let buyer = n.wallet();
    let tx = release(&n, &[&gate[0], &gate[1]], id(&buyer), 1_000, 1);
    n.refused(&tx, "the vault holds");
}

#[test]
fn a_block_without_the_right_snapshot_commitment_is_refused() {
    let (mut n, ..) = ready();
    while (n.height() + 1) % 5 != 0 {
        n.skip(1);
    }
    // a miner that lies about one figure commits to a different root
    n.c.state.treasury.domain_in += 1;
    let lie = n.block(&[]);
    n.c.state.treasury.domain_in -= 1;
    let err = n.c.add_block(lie, n.now, true).unwrap_err();
    assert!(err.contains("treasury snapshot"), "{err}");
}

/// Doors blocked: only stored fragments and the roots written in blocks are used.
#[test]
fn history_rebuilds_from_fragments_and_block_roots_alone() {
    let mut n = Net::new();
    let mut alice = n.wallet();
    n.skip(1);
    n.fund(&alice, 1_000 * V);
    alice.ingest_genesis(&n.c.genesis).unwrap();
    let mut shelves = vec![];
    for i in 0..60u64 {
        if i % 4 == 0 {
            let name = format!("shop-{i}");
            let tx = alice.build_domain_register(&name, 1, n.fee(), n.nonce(&alice), 1).unwrap();
            n.mine(&[tx]);
        } else {
            n.skip(1);
        }
        let h = n.height();
        if h % 5 == 0 {
            let snap = n.c.state.treasury.snapshot.clone().unwrap();
            assert_eq!(snap.height, h);
            let Some(Tx::Coinbase { extra, .. }) = n.blocks.last().unwrap().txs.last() else { panic!("coinbase last") };
            let root: H256 = extra[..32].try_into().unwrap();
            let (manifest, fragments) = snapshot_fragments(&snap);
            shelves.push((root, manifest, fragments));
        }
    }
    let epochs = shelves.len();
    let last = n.c.state.treasury.snapshot.clone().unwrap();
    let started = std::time::Instant::now();
    let mut rebuilt = vec![];
    for (i, (root, manifest, fragments)) in shelves.iter().enumerate() {
        let mut shelf: Vec<Option<Vec<u8>>> = fragments.iter().cloned().map(Some).collect();
        shelf[i % 6] = None;
        let forged = (i + 3) % 6;
        shelf[forged].as_mut().unwrap()[0] ^= 1;
        let (snap, rejected) = rebuild_snapshot(root, manifest, shelf.clone()).unwrap();
        assert_eq!(rejected, vec![forged], "the forged fragment is thrown away");
        rebuilt.push((root, snap));
        // one more loss leaves three good fragments: not enough, and no guess is made
        shelf[(i + 1) % 6] = None;
        assert!(rebuild_snapshot(root, manifest, shelf).is_err());
    }
    let took = started.elapsed();
    for pair in rebuilt.windows(2) {
        assert_eq!(pair[1].1.previous, to_hex(pair[0].0), "each snapshot names the one before it");
        assert!(pair[1].1.domain_in >= pair[0].1.domain_in);
    }
    assert_eq!(rebuilt.last().unwrap().1, last);
    assert_eq!(last.vault, last.domain_in, "every payment is in the vault");
    println!("{epochs} snapshots rebuilt from 4 of 6 fragments each in {took:?}; vault {} base units", last.vault);
}

#[test]
fn a_reorg_takes_the_treasury_back_to_the_truth() {
    let (mut a, mut b) = (Net::new(), Net::new());
    // the payer spends mined coins, so either branch replays from blocks alone
    a.skip(5);
    for blk in &a.blocks {
        b.c.add_block(blk.clone(), a.now, true).unwrap();
    }
    b.now = a.now;
    let tx = a.miner.build_domain_register("forked-name", 1, a.fee(), a.nonce(&a.miner), 1).unwrap();
    a.mine(&[tx]);
    let paid = a.vault();
    assert!(paid > 0);
    let mut depth = 0;
    for _ in 0..4 {
        let blk = b.mine(&[]);
        if let Added::Reorg { depth: d } = a.c.add_block(blk, b.now, true).unwrap() {
            depth = d;
        }
    }
    assert_eq!(a.c.tip(), b.c.tip(), "the heavier branch wins");
    assert_eq!(a.vault(), 0);
    assert_eq!(a.c.state.treasury.domain_in, 0);
    assert!(a.c.state.resolve_domain("forked-name").is_none());
    a.c.state.check_supply().unwrap();
    println!("reorg of depth {depth} removed a treasury payment of {paid} base units; vault back to 0");
}
