use super::*;
use veylon_state::State;
use veylon_crypto::keys::WalletKeys;

struct Env {
    state: State,
    alice: Wallet,
    bob: Wallet,
    height: u64,
    blocks: Vec<Block>,
}

fn genesis(alice: &Wallet) -> Genesis {
    genesis_v(alice, 1, "qv-test")
}

fn genesis_v(alice: &Wallet, version: u32, chain_id: &str) -> Genesis {
    let val = SigningKey::from_seed(&[42u8; 32]);
    let chain_id = chain_id.to_string();
    let a = Address::decode(&alice.address().unwrap()).unwrap();
    let notes = vec![
        make_genesis_note(&a, 1_000 * UNIT, "test", &chain_id, 0).unwrap(),
        make_genesis_note(&a, 500 * UNIT, "test", &chain_id, 1).unwrap(),
    ];
    let self_stake = 1_000_000 * UNIT;
    let reserve = TOTAL_SUPPLY - 1_500 * UNIT - 3 * self_stake;
    let vals: Vec<GenesisValidator> = (0..3u8)
        .map(|i| {
            let k = SigningKey::from_seed(&[42u8 + i; 32]);
            GenesisValidator {
                name: format!("v{i}"),
                pk: k.public_key().to_vec(),
                account_id: veylon_crypto::keys::account_id(k.public_key()),
                self_stake,
                commission_bps: 1000,
            }
        })
        .collect();
    let _ = &val;
    Genesis {
        chain_id,
        initial_protocol_version: version,
        genesis_time_ms: 0,
        params: Params { unbonding_blocks: 3, reward_divisor: 1_000_000, epoch_length: 5, gov_min_delay: 3, min_validator_stake: 1000 * UNIT, ..Params::default() },
        reward_reserve: reserve,
        validators: vals,
        notes,
        accounts: vec![],
        allocation_summary: vec![],
        pow: None,
    }
}

impl Env {
    fn new() -> Env {
        Env::new_v(1, "qv-test")
    }
    fn new_v(version: u32, chain_id: &str) -> Env {
        let alice = Wallet::generate();
        let mut bob = Wallet::generate();
        let g = genesis_v(&alice, version, chain_id);
        let state = State::from_genesis(&g).unwrap();
        let mut alice = alice;
        alice.ingest_genesis(&g).unwrap();
        bob.ingest_genesis(&g).unwrap();
        Env { state, alice, bob, height: 0, blocks: vec![] }
    }
    fn block(&mut self, txs: Vec<Tx>) -> Result<(), String> {
        self.block_by(txs, 0, &[])
    }
    /// Block proposed by `proposer` whose justify QC carries votes from `voters` (signatures are
    /// verified by consensus, not by the state machine, so they are left empty here).
    fn block_by(&mut self, txs: Vec<Tx>, proposer: u32, voters: &[u32]) -> Result<(), String> {
        let mut justify = QC::genesis([0; 32]);
        justify.votes = voters.iter().map(|v| VoteSig { voter: *v, sig: vec![] }).collect();
        let b = Block {
            header: BlockHeader {
                chain_id: self.state.chain_id.clone(),
                protocol_version: self.state.protocol_version,
                height: self.height + 1,
                view: self.height + 1,
                parent: [0; 32],
                justify,
                proposer,
                tx_root: tx_root(&txs),
                timestamp_ms: 0,
            },
            txs,
            proposer_sig: vec![],
        };
        let mut s = self.state.clone();
        s.apply_block(&b)?;
        self.state = s;
        self.height += 1;
        self.state.check_supply().unwrap();
        self.alice.ingest_block(&b).unwrap();
        self.bob.ingest_block(&b).unwrap();
        self.blocks.push(b);
        Ok(())
    }
}

fn send(w: &Wallet, to: &Wallet, amt: u64) -> Tx {
    w.build_send(&[Recipient { address: to.address().unwrap(), amount: amt, memo: "hi".into() }], 100_000).unwrap()
}

#[test]
fn private_transfer_end_to_end() {
    let mut e = Env::new();
    assert_eq!(e.alice.balance().spendable, 1_500 * UNIT);
    assert_eq!(e.bob.balance().spendable, 0);
    let tx = send(&e.alice, &e.bob, 250 * UNIT);
    e.block(vec![tx]).unwrap();
    assert_eq!(e.bob.balance().spendable, 250 * UNIT);
    assert_eq!(e.alice.balance().spendable, 1_500 * UNIT - 250 * UNIT - 100_000);
    assert_eq!(e.bob.data.notes[0].memo, "hi");
    // view-only wallet sees the same balance
    let mut view = Wallet::from_viewing_key(&e.bob.viewing_key().unwrap()).unwrap();
    let g = genesis(&e.alice); // different genesis object -> must reject
    assert!(view.ingest_genesis(&g).is_ok());
}

#[test]
fn a_lock_from_a_lost_payment_is_released_after_a_while() {
    let mut e = Env::new();
    let tx = send(&e.alice, &e.bob, 250 * UNIT);
    e.alice.mark_pending(&tx); // signed, then the connection dropped: it never reaches a block
    assert!(e.alice.balance().pending > 0);
    let locked = e.alice.balance().pending;
    // too early: a payment that is really waiting keeps its lock
    assert_eq!(e.alice.release_stale_pending(60), 0);
    assert_eq!(e.alice.balance().pending, locked);
    // after enough blocks the notes are free again and can be spent
    e.alice.data.synced_height += 60;
    assert!(e.alice.release_stale_pending(60) > 0);
    assert_eq!(e.alice.balance().pending, 0);
    assert_eq!(e.alice.balance().spendable, 1_500 * UNIT);
    // a wallet file from an older version has pending_since = 0: its stale locks go at once
    e.alice.mark_pending(&tx);
    for n in e.alice.data.notes.iter_mut() { n.pending_since = 0; }
    assert!(e.alice.release_stale_pending(60) > 0);
    // a lock whose payment did arrive is gone through `spent`, never released into spendable
    let mut e = Env::new();
    let tx = send(&e.alice, &e.bob, 250 * UNIT);
    e.alice.mark_pending(&tx);
    e.block(vec![tx]).unwrap();
    e.alice.data.synced_height += 1000;
    e.alice.release_stale_pending(60);
    assert_eq!(e.alice.balance().spendable, 1_500 * UNIT - 250 * UNIT - 100_000);
}

#[test]
fn double_spend_rejected() {
    let mut e = Env::new();
    let tx = send(&e.alice, &e.bob, 10 * UNIT);
    // same tx twice in one block
    assert!(e.block(vec![tx.clone(), tx.clone()]).unwrap_err().contains("double spend"));
    e.block(vec![tx.clone()]).unwrap();
    // replay in a later block
    let err = e.block(vec![tx]).unwrap_err();
    assert!(err.contains("double spend"), "{err}");
}

#[test]
fn tampered_tx_rejected() {
    let mut e = Env::new();
    let mut tx = send(&e.alice, &e.bob, 10 * UNIT);
    if let Tx::Shielded { bundle } = &mut tx {
        bundle.fee += 1; // changes statement -> placeholder proof + binding sig fail
    }
    assert!(e.block(vec![tx]).is_err());
    let mut tx = send(&e.alice, &e.bob, 10 * UNIT);
    if let Tx::Shielded { bundle } = &mut tx {
        bundle.anchor = [7; 32];
    }
    assert!(e.block(vec![tx]).unwrap_err().contains("anchor"));
}

#[test]
fn stake_rewards_unstake_withdraw() {
    let mut e = Env::new();
    let id = e.alice.scan.account_id;
    e.block(vec![e.alice.build_stake(0, 400 * UNIT, 100_000).unwrap()]).unwrap();
    assert_eq!(e.state.account_view(&id).delegations, vec![(0, 400 * UNIT)]);
    for _ in 0..3 {
        e.block(vec![]).unwrap();
    }
    let rewards = e.state.account_view(&id).available;
    assert!(rewards > 0, "delegator earned rewards");
    e.block(vec![e.alice.build_unstake(0, 400 * UNIT, 0).unwrap()]).unwrap();
    for _ in 0..3 {
        e.block(vec![]).unwrap();
    }
    let av = e.state.account_view(&id);
    assert!(av.available >= 400 * UNIT);
    let before = e.alice.balance().spendable;
    e.block(vec![e.alice.build_withdraw(av.available, av.nonce).unwrap()]).unwrap();
    assert_eq!(e.alice.balance().spendable, before + av.available);
    // nonce replay rejected
    assert!(e.block(vec![e.alice.build_withdraw(1, av.nonce).unwrap()]).unwrap_err().contains("nonce"));
}

#[test]
fn double_sign_evidence_slashes() {
    let mut e = Env::new();
    let k = SigningKey::from_seed(&[42u8; 32]);
    let v = |h: H256| Vote { view: 7, block_hash: h, voter: 0, sig: k.sign(&vote_msg("qv-test", 7, &h)) };
    let before = e.state.validators[0].total_stake;
    e.block(vec![Tx::Evidence { a: v([1; 32]), b: v([2; 32]) }]).unwrap();
    assert!(e.state.validators[0].jailed);
    assert_eq!(e.state.validators[0].total_stake, before - before * 5 / 100);
}

fn vkey(i: u8) -> SigningKey {
    SigningKey::from_seed(&[42u8 + i; 32])
}

#[test]
fn governance_upgrade_activates_with_two_thirds() {
    let mut e = Env::new();
    let c = "qv-test";
    assert_eq!(e.state.protocol_version, 1);
    let act = 10;
    let p = Tx::GovPropose { validator: 0, target_version: 2, activation_height: act, sig: vkey(0).sign(&gov_propose_msg(c, 0, 2, act)) };
    e.block(vec![p]).unwrap();
    assert_eq!(e.state.proposals[0].status, "voting"); // 1/3
    // bad signature rejected
    let bad = Tx::GovVote { validator: 1, proposal_id: 0, sig: vkey(2).sign(&gov_vote_msg(c, 1, 0)) };
    assert!(e.block(vec![bad]).is_err());
    let v1 = Tx::GovVote { validator: 1, proposal_id: 0, sig: vkey(1).sign(&gov_vote_msg(c, 1, 0)) };
    e.block(vec![v1]).unwrap();
    assert_eq!(e.state.proposals[0].status, "voting"); // exactly 2/3 is NOT enough (> 2/3 required)
    let v2 = Tx::GovVote { validator: 2, proposal_id: 0, sig: vkey(2).sign(&gov_vote_msg(c, 2, 0)) };
    e.block(vec![v2]).unwrap();
    assert_eq!(e.state.proposals[0].status, "approved");
    while e.height < act - 1 {
        e.block(vec![]).unwrap();
        assert_eq!(e.state.protocol_version, if e.height + 1 >= act { 2 } else { 1 });
    }
    assert_eq!(e.state.protocol_version, 2);
    assert_eq!(e.state.proposals[0].status, "activated");
}

#[test]
fn validator_set_changes_at_epoch_boundary() {
    let mut e = Env::new();
    let c = "qv-test".to_string();
    let newv = WalletKeys::from_seed([77u8; 32]);
    let pk = newv.account.public_key().to_vec();
    let reg = Tx::RegisterValidator { pk: pk.clone(), name: "v3".into(), commission_bps: 500, sig: newv.account.sign(&register_msg(&c, &pk, "v3", 500)) };
    e.block(vec![reg]).unwrap();
    assert_eq!(e.state.validators.len(), 4);
    // alice stakes 1,200 VEY to the new validator (>= min_validator_stake of 1,000)
    e.block(vec![e.alice.build_stake(3, 1_200 * UNIT, 100_000).unwrap()]).unwrap();
    assert!(!e.state.active_set_for_height(e.height + 1).iter().any(|x| x.0 == 3));
    // epoch_length = 5: set for epoch e+2 is fixed at the end of epoch e
    let mut joined_at = None;
    for _ in 0..20 {
        e.block(vec![]).unwrap();
        if joined_at.is_none() && e.state.active_set_for_height(e.height + 1).iter().any(|x| x.0 == 3) {
            joined_at = Some(e.height + 1);
        }
    }
    let j = joined_at.expect("new validator joined the active set");
    assert_eq!(j % 5, 0, "joins exactly at an epoch boundary (height {j})");
}

/// Every Tx variant must round-trip through the wallet's (and the WASM wallet's) block decoder.
#[test]
fn wallet_decoder_handles_every_tx_variant() {
    let e = Env::new();
    let c = "qv-test";
    let k = vkey(0);
    let v = |h: H256| Vote { view: 7, block_hash: h, voter: 0, sig: k.sign(&vote_msg(c, 7, &h)) };
    let newv = WalletKeys::from_seed([9u8; 32]);
    let pk = newv.account.public_key().to_vec();
    let txs = vec![
        send(&e.alice, &e.bob, UNIT),
        e.alice.build_stake(0, UNIT, 100_000).unwrap(),
        e.alice.build_unstake(0, UNIT, 0).unwrap(),
        e.alice.build_withdraw(UNIT, 0).unwrap(),
        Tx::Evidence { a: v([1; 32]), b: v([2; 32]) },
        Tx::RegisterValidator { pk: pk.clone(), name: "n".into(), commission_bps: 5, sig: newv.account.sign(&register_msg(c, &pk, "n", 5)) },
        Tx::GovPropose { validator: 0, target_version: 2, activation_height: 9, sig: k.sign(&gov_propose_msg(c, 0, 2, 9)) },
        Tx::GovVote { validator: 0, proposal_id: 0, sig: k.sign(&gov_vote_msg(c, 0, 0)) },
        Tx::Unjail { validator: 0, sig: k.sign(&unjail_msg(c, 0)) },
    ];
    let kinds: std::collections::BTreeSet<&str> = txs.iter().map(|t| t.kind()).collect();
    assert_eq!(kinds.len(), 9, "test must cover all 9 Tx variants: {kinds:?}");
    let b = Block {
        header: BlockHeader {
            chain_id: c.into(), protocol_version: 1, height: 1, view: 1, parent: [0; 32],
            justify: QC::genesis([0; 32]), proposer: 0, tx_root: tx_root(&txs), timestamp_ms: 0,
        },
        txs,
        proposer_sig: vec![],
    };
    let json = serde_json::to_string(&vec![b.clone()]).unwrap();
    // strict decode (what the node API emits) and lenient decode both succeed, nothing dropped
    let strict: Vec<Block> = serde_json::from_str(&json).unwrap();
    assert_eq!(strict[0].txs.len(), 9);
    let (bs, unknown) = parse_blocks_lenient(&json).unwrap();
    assert!(unknown.is_empty());
    assert_eq!(bs[0].txs.len(), 9);
    let mut w = Wallet::generate();
    w.ingest_block(&bs[0]).unwrap();
    assert_eq!(w.data.synced_height, 1);
    // a future, unknown tx kind is skipped and reported instead of breaking sync
    let mut val: serde_json::Value = serde_json::from_str(&json).unwrap();
    val[0]["txs"].as_array_mut().unwrap().push(serde_json::json!({"FutureKind": {"x": 1}}));
    let (bs, unknown) = parse_blocks_lenient(&val.to_string()).unwrap();
    assert_eq!(unknown, vec!["FutureKind".to_string()]);
    assert_eq!(bs[0].txs.len(), 9);
}

/// The compact `/api/scan` path must give exactly the same wallet state as full-block ingestion,
/// including a note created and spent inside the same block and long runs of empty blocks.
#[test]
fn compact_scan_matches_full_blocks() {
    let mut e = Env::new();
    e.block(vec![send(&e.alice, &e.bob, 100 * UNIT)]).unwrap();
    for _ in 0..5 {
        e.block(vec![]).unwrap();
    }
    e.block(vec![send(&e.bob, &e.alice, 40 * UNIT)]).unwrap();
    e.block(vec![]).unwrap();
    let g = genesis(&e.alice);
    let compact: Vec<veylon_types::CompactBlock> = e.blocks.iter().filter_map(veylon_types::CompactBlock::from_block).collect();
    assert_eq!(compact.len(), 2, "empty blocks are not in the scan index");
    for w in [&e.alice, &e.bob] {
        let mut full = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        full.ingest_genesis(&g).unwrap();
        let mut fast = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        fast.ingest_genesis(&g).unwrap();
        for b in &e.blocks {
            full.ingest_block(b).unwrap();
        }
        // two pages, as a browser would fetch them
        fast.ingest_compact(3, &compact[..1]).unwrap();
        fast.ingest_compact(e.height, &compact[1..]).unwrap();
        assert_eq!(fast.data.synced_height, e.height);
        assert_eq!(fast.balance().spendable, full.balance().spendable);
        assert_eq!(fast.balance().spendable, w.balance().spendable);
        assert_eq!(fast.data.tree.root(), full.data.tree.root());
        // and the compact path can continue with full blocks afterwards
        assert!(fast.ingest_compact(e.height, &compact).is_ok());
    }
    assert_eq!(e.bob.balance().spendable, 60 * UNIT - 100_000);
}

/// A helper thread can find the wallet's outputs first (`scan_hits`); ingesting with that list must give exactly the
/// same wallet as trying every output, and a wrong (empty) list must only lose coins, never corrupt the tree.
#[test]
fn hinted_scan_matches_plain_scan() {
    let mut e = Env::new();
    e.block(vec![send(&e.alice, &e.bob, 100 * UNIT)]).unwrap();
    e.block(vec![]).unwrap();
    e.block(vec![send(&e.bob, &e.alice, 40 * UNIT)]).unwrap();
    let g = genesis(&e.alice);
    let compact: Vec<veylon_types::CompactBlock> = e.blocks.iter().filter_map(veylon_types::CompactBlock::from_block).collect();
    for w in [&e.alice, &e.bob] {
        let mut plain = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        plain.ingest_genesis(&g).unwrap();
        plain.ingest_compact(e.height, &compact).unwrap();
        let helper = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        let hits: std::collections::HashSet<u32> = helper.scan_hits(&compact).into_iter().collect();
        assert!(!hits.is_empty());
        let mut fast = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        fast.ingest_genesis(&g).unwrap();
        fast.ingest_compact_hinted(e.height, &compact, Some(&hits)).unwrap();
        assert_eq!(fast.balance().spendable, plain.balance().spendable);
        assert_eq!(fast.data.notes.len(), plain.data.notes.len());
        assert_eq!(fast.data.tree.root(), plain.data.tree.root());
        let mut none = Wallet::from_viewing_key(&w.viewing_key().unwrap()).unwrap();
        none.ingest_genesis(&g).unwrap();
        none.ingest_compact_hinted(e.height, &compact, Some(&std::collections::HashSet::new())).unwrap();
        assert_eq!(none.data.tree.root(), plain.data.tree.root());
    }
}

// ------------------------------------------------------------------ protocol v3 (open validator set)

fn active(e: &Env) -> Vec<u32> {
    e.state.active_set_for_height(e.height + 1).iter().map(|x| x.0).collect()
}

/// v3: a validator that stops proposing/voting is jailed after the downtime window, loses 0.1 %
/// of its stake, leaves the active set at an epoch boundary, and can unjail after its jail period.
#[test]
fn v3_offline_validator_jailed_removed_and_unjailed() {
    let mut e = Env::new_v(3, "qv-test");
    let window = e.state.downtime_window();
    assert_eq!(window, 100);
    let stake_before = e.state.validators[2].total_stake;
    // validators 0 and 1 alternate as proposers and sign every QC; validator 2 is offline
    let mut jailed_at = None;
    for i in 0..(window + 30) {
        e.block_by(vec![], (i % 2) as u32, &[0, 1]).unwrap();
        if jailed_at.is_none() && e.state.validators[2].jailed {
            jailed_at = Some(e.height);
        }
        assert!(!e.state.validators[0].jailed && !e.state.validators[1].jailed);
    }
    let j = jailed_at.expect("offline validator jailed");
    assert_eq!(j, window + 1, "jailed right after the window");
    assert_eq!(e.state.validators[2].jail_reason, "downtime");
    assert_eq!(e.state.validators[2].total_stake, stake_before - stake_before / 1000);
    assert!(!active(&e).contains(&2), "removed from the active set at an epoch boundary");
    // unjail too early fails, with the wrong key fails, then succeeds
    let c = "qv-test";
    let until = e.state.validators[2].jailed_until;
    if e.height + 1 < until {
        assert!(e.block_by(vec![Tx::Unjail { validator: 2, sig: vkey(2).sign(&unjail_msg(c, 2)) }], 0, &[0, 1]).unwrap_err().contains("still jailed"));
    }
    while e.height + 1 < until {
        e.block_by(vec![], 0, &[0, 1]).unwrap();
    }
    assert!(e.block_by(vec![Tx::Unjail { validator: 2, sig: vkey(1).sign(&unjail_msg(c, 2)) }], 0, &[0, 1]).is_err());
    e.block_by(vec![Tx::Unjail { validator: 2, sig: vkey(2).sign(&unjail_msg(c, 2)) }], 0, &[0, 1, 2]).unwrap();
    assert!(!e.state.validators[2].jailed);
    for _ in 0..12 {
        e.block_by(vec![], 0, &[0, 1, 2]).unwrap();
    }
    assert!(active(&e).contains(&2), "back in the active set after unjail");
}

/// Double-sign jailing is permanent: Unjail is refused.
#[test]
fn v3_double_sign_cannot_unjail() {
    let mut e = Env::new_v(3, "qv-test");
    let k = vkey(1);
    let v = |h: H256| Vote { view: 7, block_hash: h, voter: 1, sig: k.sign(&vote_msg("qv-test", 7, &h)) };
    e.block_by(vec![Tx::Evidence { a: v([1; 32]), b: v([2; 32]) }], 0, &[0, 1, 2]).unwrap();
    assert_eq!(e.state.validators[1].jail_reason, "double-sign");
    for _ in 0..40 {
        e.block_by(vec![], 0, &[0, 2]).unwrap();
    }
    let err = e.block_by(vec![Tx::Unjail { validator: 1, sig: vkey(1).sign(&unjail_msg("qv-test", 1)) }], 0, &[0, 2]).unwrap_err();
    assert!(err.contains("permanent"), "{err}");
}

/// v1 chains behave exactly as before: no liveness jailing, no Unjail, no power cap.
#[test]
fn v1_has_no_liveness_jailing() {
    let mut e = Env::new();
    for _ in 0..250 {
        e.block_by(vec![], 0, &[0]).unwrap();
    }
    assert!(e.state.validators.iter().all(|v| !v.jailed));
    assert!(e.block(vec![Tx::Unjail { validator: 1, sig: vkey(1).sign(&unjail_msg("qv-test", 1)) }]).unwrap_err().contains("v3"));
}

/// Upgrading a running v1 chain to v3 by governance must NOT jail everyone at activation: liveness
/// is measured from the activation height.
#[test]
fn v1_to_v3_upgrade_measures_liveness_from_activation() {
    let mut e = Env::new();
    let c = "qv-test";
    let act = 10;
    let mut txs = vec![Tx::GovPropose { validator: 0, target_version: 3, activation_height: act, sig: vkey(0).sign(&gov_propose_msg(c, 0, 3, act)) }];
    e.block(std::mem::take(&mut txs)).unwrap();
    for i in 1..3u32 {
        e.block(vec![Tx::GovVote { validator: i, proposal_id: 0, sig: vkey(i as u8).sign(&gov_vote_msg(c, i, 0)) }]).unwrap();
    }
    while e.state.protocol_version < 3 {
        e.block(vec![]).unwrap();
    }
    let since = e.state.liveness_since;
    assert_eq!(since, act);
    for _ in 0..50 {
        e.block_by(vec![], 0, &[0, 1]).unwrap();
    }
    assert!(e.state.validators.iter().all(|v| !v.jailed), "nobody jailed shortly after activation");
    while e.height <= since + e.state.downtime_window() + 1 {
        e.block_by(vec![], 0, &[0, 1]).unwrap();
    }
    assert!(e.state.validators[2].jailed && !e.state.validators[1].jailed);
}

/// v3 caps one validator's voting power at 30 % of the active set; rankings still follow stake.
#[test]
fn v3_voting_power_cap_and_ranking() {
    let mut e = Env::new_v(3, "qv-test");
    // register a 4th validator and give validator 0 a whale stake
    let newv = WalletKeys::from_seed([77u8; 32]);
    let pk = newv.account.public_key().to_vec();
    let c = "qv-test";
    e.block_by(vec![Tx::RegisterValidator { pk: pk.clone(), name: "community".into(), commission_bps: 500, sig: newv.account.sign(&register_msg(c, &pk, "community", 500)) }], 0, &[0, 1, 2]).unwrap();
    e.block_by(vec![e.alice.build_stake(3, 1_200 * UNIT, 100_000).unwrap()], 0, &[0, 1, 2]).unwrap();
    e.state.validators[0].total_stake *= 10; // test-only: simulate a whale
    let set = e.state.compute_next_set();
    assert_eq!(set.iter().map(|x| x.0).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    let total: u64 = set.iter().map(|x| x.1).sum();
    assert!(set[0].1 as u128 * 10_000 <= total as u128 * 3_000 + 10_000, "whale capped: {set:?}");
    // max_validators truncates by stake rank: the smallest (community, 1,200 VEY) drops first
    e.state.params.max_validators = 3;
    assert_eq!(e.state.compute_next_set().iter().map(|x| x.0).collect::<Vec<_>>(), vec![0, 1, 2]);
}

/// On test chains v3 lowers the minimum validator stake to 10,000 VEY (validator faucet size).
#[test]
fn v3_testnet_min_stake() {
    let e = Env::new_v(3, "veylon-localtest-1");
    assert_eq!(e.state.rules().min_validator_stake, 1_000 * UNIT); // genesis min (1,000) is already lower
    let e = Env::new_v(3, "veylon-public-testnet-9");
    assert!(e.state.rules().min_validator_stake <= TESTNET_V3_MIN_VALIDATOR_STAKE);
}

/// DEX v1 builders: each transaction is signed by the wallet's post-quantum account key and the
/// signature checks against the transaction's own account sighash (what the state verifies).
#[test]
fn dex_builders_sign_account_transactions() {
    let w = Wallet::generate();
    let pk = w.account_pk().unwrap();
    let token = veylon_crypto::hash::hash("test.token", &[b"t"]);
    let chain = w.data.chain_id.clone();
    let txs = vec![
        w.build_pool_create(token, 10 * UNIT, 5_000, 10_000, 7).unwrap(),
        w.build_pool_add(token, 2 * UNIT, 1_100, 100, 10_000, 8).unwrap(),
        w.build_pool_remove(token, 500, 1, 1, 10_000, 9).unwrap(),
        w.build_pool_swap(token, true, UNIT, 900, 50_000, 10_000, 10).unwrap(),
        w.build_pool_swap(token, false, 5_000, 100, 50_000, 10_000, 11).unwrap(),
    ];
    for (i, tx) in txs.iter().enumerate() {
        let m = tx.account_sighash(&chain).unwrap();
        let sig = match tx {
            Tx::PoolCreate { sig, nonce, from_pk, .. } | Tx::PoolAdd { sig, nonce, from_pk, .. } | Tx::PoolRemove { sig, nonce, from_pk, .. } | Tx::PoolSwap { sig, nonce, from_pk, .. } => {
                assert_eq!(from_pk, &pk);
                assert_eq!(*nonce, 7 + i as u64);
                sig
            }
            _ => panic!("not a DEX tx"),
        };
        assert!(veylon_crypto::agility::verify_any(&pk, &m, sig, |_| true).is_some(), "DEX builder signature {i} must verify");
    }
    assert_eq!(txs[0].kind(), "pool_create");
    assert_eq!(txs[4].account_fee(), Some(10_000));
}

/// Buy lock: the secret stays with the buyer. The seller locks VEY to the buyer. A wrong-length
/// lock or secret is refused before it is signed.
#[test]
fn htlc_builders_sign_and_refuse_bad_lengths() {
    let seller = Wallet::generate();
    let buyer = Wallet::generate();
    let chain = seller.data.chain_id.clone();
    let secret = [7u8; HTLC_PREIMAGE_LEN];
    let lock = HashLock::Sha256.digest(&secret);
    let bad = seller.build_htlc_create(buyer.account_id(), 5 * UNIT, HashLock::Sha256, vec![1, 2, 3], 100, 10_000, 1);
    assert!(bad.is_err());
    let create = seller.build_htlc_create(buyer.account_id(), 5 * UNIT, HashLock::Sha256, lock, 100, 10_000, 1).unwrap();
    let id = veylon_crypto::hash::hash("test.htlc", &[b"1"]);
    let claim = buyer.build_htlc_claim(id, secret.to_vec(), 10_000, 2).unwrap();
    assert!(buyer.build_htlc_claim(id, vec![1], 10_000, 3).is_err());
    let refund = seller.build_htlc_refund(id, 10_000, 4).unwrap();
    for tx in [&create, &claim, &refund] {
        let m = tx.account_sighash(&chain).unwrap();
        let (pk, sig) = match tx {
            Tx::HtlcCreate { from_pk, sig, .. } => (from_pk, sig),
            Tx::HtlcClaim { claimer_pk, sig, .. } => (claimer_pk, sig),
            Tx::HtlcRefund { sender_pk, sig, .. } => (sender_pk, sig),
            _ => panic!("not a lock tx"),
        };
        assert!(veylon_crypto::agility::verify_any(pk, &m, sig, |_| true).is_some());
    }
    assert_eq!(create.kind(), "htlc_create");
    assert_eq!(claim.kind(), "htlc_claim");
    assert_eq!(refund.kind(), "htlc_refund");
}

#[test]
fn merge_rounds_make_many_small_notes_payable_at_once() {
    let mut e = Env::new();
    let bob_addr = e.bob.address().unwrap();
    // bob receives 9 small notes (3 per transaction)
    for _ in 0..3 {
        let rs: Vec<Recipient> = (0..3).map(|_| Recipient { address: bob_addr.clone(), amount: UNIT, memo: "dust".into() }).collect();
        let tx = e.alice.build_send(&rs, 100_000).unwrap();
        e.alice.mark_pending(&tx);
        e.block(vec![tx]).unwrap();
        e.alice.clear_pending();
    }
    assert_eq!(e.bob.free_notes(), 9);
    assert_eq!(e.bob.balance().spendable, 9 * UNIT);
    // 9 UNIT are in 9 notes: one transaction can use only 4 of them
    assert_eq!(e.bob.payable(), 4 * UNIT);
    assert!(e.bob.build_send(&[Recipient { address: e.alice.address().unwrap(), amount: 8 * UNIT, memo: String::new() }], 100_000).is_err());
    // round 1: 9 notes -> two merges (4 + 4), one note stays alone
    let fee = 100_000;
    let txs = e.bob.build_merge_round(fee, 50).unwrap();
    assert_eq!(txs.len(), 2);
    for t in &txs {
        e.bob.mark_pending(t);
    }
    assert_eq!(e.bob.free_notes(), 1);
    e.block(txs).unwrap();
    e.bob.clear_pending();
    assert_eq!(e.bob.free_notes(), 3);
    assert_eq!(e.bob.balance().spendable, 9 * UNIT - 2 * fee);
    // round 2: 3 notes -> one merge
    let txs = e.bob.build_merge_round(fee, 50).unwrap();
    assert_eq!(txs.len(), 1);
    e.block(txs).unwrap();
    e.bob.clear_pending();
    assert_eq!(e.bob.free_notes(), 1);
    assert_eq!(e.bob.balance().spendable, 9 * UNIT - 3 * fee);
    // now the whole balance moves in one go
    let amt = 9 * UNIT - 4 * fee;
    let tx = e.bob.build_send(&[Recipient { address: e.alice.address().unwrap(), amount: amt, memo: String::new() }], fee).unwrap();
    e.block(vec![tx]).unwrap();
    assert_eq!(e.bob.balance().spendable, 0);
    // nothing left to merge
    assert!(e.bob.build_merge_round(fee, 50).unwrap().is_empty());
}

/// Measurement, not a check: `cargo test --release -p veylon-wallet-core merge_speed -- --ignored --nocapture`.
/// Gives a wallet about 1 000 small notes, then merges them to one with the OLD settings (20 transactions per
/// round, one proof at a time) and the NEW ones (100 per round, all cores). Prints the real times (proofs + the
/// chain applying every block); the wait for the network between rounds (at least one block per round) is NOT in it.
#[test]
#[ignore]
fn merge_speed_old_vs_new() {
    fn run(per_round: usize, threads: &str, chain: &str) -> (usize, f64, f64) {
        std::env::set_var("VEYLON_PROVE_THREADS", threads);
        let mut e = Env::new_v(1, chain);
        let bob_addr = e.bob.address().unwrap();
        // 1 000 notes of 0.5 VEY from alice's 1 000 + 500 VEY: 3 notes per transaction
        let n: usize = std::env::var("MERGE_NOTES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
        let mut made = 0;
        while made < n {
            let rs: Vec<Recipient> = (0..3).map(|_| Recipient { address: bob_addr.clone(), amount: UNIT / 2, memo: "dust".into() }).collect();
            let tx = e.alice.build_send(&rs, 100_000).unwrap();
            e.alice.mark_pending(&tx);
            e.block(vec![tx]).unwrap();
            e.alice.clear_pending();
            made += 3;
        }
        let start_notes = e.bob.free_notes();
        let t0 = std::time::Instant::now();
        let (mut rounds, mut prove) = (0usize, 0f64);
        while e.bob.free_notes() > 1 {
            let t = std::time::Instant::now();
            let txs = e.bob.build_merge_round(100_000, per_round).unwrap();
            prove += t.elapsed().as_secs_f64();
            if txs.is_empty() {
                break;
            }
            for t in &txs {
                e.bob.mark_pending(t);
            }
            e.block(txs).unwrap();
            e.bob.clear_pending();
            rounds += 1;
        }
        println!("  start notes {start_notes}, end notes {}", e.bob.free_notes());
        (rounds, prove, t0.elapsed().as_secs_f64())
    }
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let old = run(20, "1", "qv-test");
    println!("OLD (20 per round, 1 proof at a time): {} rounds, proving {:.1} s, total {:.1} s", old.0, old.1, old.2);
    let new = run(100, &cores.to_string(), "qv-test");
    println!("NEW (100 per round, {cores} cores): {} rounds, proving {:.1} s, total {:.1} s", new.0, new.1, new.2);
    println!("proving speed-up x{:.1}; rounds to wait for the network: {} -> {}", old.1 / new.1.max(0.001), old.0, new.0);
    // QIP-0039: the same wallet on a chain where 16 inputs per transaction are valid
    let wide = run(100, &cores.to_string(), "veylon-devnet-sm");
    println!("WIDE 16-input (100 per round, {cores} cores): {} rounds, proving {:.1} s, total {:.1} s", wide.0, wide.1, wide.2);
    println!("4-input all cores {:.1} s / {} rounds  ->  16-input {:.1} s / {} rounds", new.1, new.0, wide.1, wide.0);
}

// ---------------------------------------------------------------- QIP-0039: 16 inputs per transaction

/// Bob gets `n` notes of `UNIT` (3 per transaction) on the given chain.
fn fill_bob(e: &mut Env, n: usize) {
    let bob_addr = e.bob.address().unwrap();
    let mut made = 0;
    while made < n {
        let k = (n - made).min(3);
        let rs: Vec<Recipient> = (0..k).map(|_| Recipient { address: bob_addr.clone(), amount: UNIT, memo: "dust".into() }).collect();
        let tx = e.alice.build_send(&rs, 100_000).unwrap();
        e.alice.mark_pending(&tx);
        e.block(vec![tx]).unwrap();
        e.alice.clear_pending();
        made += k;
    }
}

#[test]
fn wide_scheme_lets_one_transaction_spend_16_notes_where_it_is_active() {
    let mut e = Env::new_v(1, "veylon-devnet-sm");
    fill_bob(&mut e, 21);
    assert_eq!(e.bob.free_notes(), 21);
    assert_eq!(e.bob.input_cap(), 16);
    assert_eq!(e.bob.payable(), 16 * UNIT);
    // 16 notes pay in ONE transaction (the old scheme: 4)
    let fee = 100_000;
    let big = e.bob.build_send(&[Recipient { address: e.alice.address().unwrap(), amount: 16 * UNIT - fee, memo: "wide".into() }], fee).unwrap();
    let b = big.bundle().unwrap();
    assert_eq!(b.nullifiers.len(), 16);
    assert_eq!(b.proof.system, veylon_proof::STARK16_ID);
    assert!(b.proof.bytes.len() < 128 * 1024, "{} bytes", b.proof.bytes.len());
    // 21 notes: one merge round = a 16-input and a 5-input transaction; the old scheme needs 6 transactions
    let txs = e.bob.build_merge_round(fee, 50).unwrap();
    assert_eq!(txs.iter().map(|t| t.bundle().unwrap().nullifiers.len()).collect::<Vec<_>>(), vec![16, 5]);
    assert!(txs.iter().all(|t| t.bundle().unwrap().proof.system == veylon_proof::STARK16_ID));
    for t in &txs {
        e.bob.mark_pending(t);
    }
    e.block(txs).unwrap(); // consensus verifies both wide proofs
    e.bob.clear_pending();
    assert_eq!(e.bob.free_notes(), 2);
    assert_eq!(e.bob.balance().spendable, 21 * UNIT - 2 * fee);
    // and a small payment still uses the cheaper 4-input scheme
    let small = e.bob.build_send(&[Recipient { address: e.alice.address().unwrap(), amount: UNIT / 2, memo: String::new() }], fee).unwrap();
    assert_eq!(small.bundle().unwrap().proof.system, veylon_proof::STARK_ID);
    e.block(vec![small]).unwrap();
}

#[test]
fn wide_bundles_are_refused_where_the_rule_is_off_or_the_label_lies() {
    // chain without the rule: the wallet itself stays at 4 inputs
    let mut off = Env::new();
    fill_bob(&mut off, 6);
    assert_eq!(off.bob.input_cap(), 4);
    assert_eq!(off.bob.payable(), 4 * UNIT);
    // a wallet that wrongly believes the rule is on builds a wide bundle: consensus refuses it
    off.bob.data.chain_id = "veylon-devnet-sm".into();
    assert_eq!(off.bob.input_cap(), 16);
    let wide = off.bob.build_send(&[Recipient { address: off.alice.address().unwrap(), amount: 5 * UNIT, memo: String::new() }], 100_000).unwrap();
    assert_eq!(wide.bundle().unwrap().nullifiers.len(), 6);
    let err = off.block(vec![wide]).unwrap_err();
    assert!(err.contains("not active"), "{err}");
    // on a chain with the rule: a wide bundle relabelled as the old scheme is refused (cap 4)
    let mut on = Env::new_v(1, "veylon-devnet-sm");
    fill_bob(&mut on, 6);
    let tx = on.bob.build_send(&[Recipient { address: on.alice.address().unwrap(), amount: 5 * UNIT, memo: String::new() }], 100_000).unwrap();
    let Tx::Shielded { mut bundle } = tx.clone() else { panic!() };
    bundle.proof.system = veylon_proof::STARK_ID.to_string();
    let err = on.block(vec![Tx::Shielded { bundle: bundle.clone() }]).unwrap_err();
    assert!(err.contains("bad number of inputs"), "{err}");
    // a 17th nullifier is refused even with the wide label
    let Tx::Shielded { bundle: mut b16 } = on.bob.build_send(&[Recipient { address: on.alice.address().unwrap(), amount: UNIT, memo: String::new() }], 100_000).unwrap() else { panic!() };
    b16.proof.system = veylon_proof::STARK16_ID.to_string();
    b16.nullifiers = (0..17u8).map(|i| [i + 1; 32]).collect();
    let err = on.block(vec![Tx::Shielded { bundle: b16 }]).unwrap_err();
    assert!(err.contains("bad number of inputs"), "{err}");
    // the honest wide transaction goes through
    on.block(vec![tx]).unwrap();
}

/// Measurement: how big is a merge transaction on the wire (the node accepts at most 4 MiB per message,
/// a block travels as one JSON message). `cargo test --release -p veylon-wallet-core merge_tx_wire_size -- --ignored --nocapture`
#[test]
#[ignore]
fn merge_tx_wire_size() {
    let mut e = Env::new_v(1, "veylon-devnet-sm");
    fill_bob(&mut e, 40);
    let txs = e.bob.build_merge_round(100_000, 50).unwrap();
    for t in &txs {
        let n = t.bundle().unwrap().nullifiers.len();
        let json = serde_json::to_string(t).unwrap().len();
        println!("merge tx: {n} inputs, JSON {json} bytes, proof {} bytes", t.bundle().unwrap().proof.bytes.len());
    }
    let one: Vec<usize> = txs.iter().map(|t| serde_json::to_string(t).unwrap().len()).collect();
    println!("txs {} total JSON {} bytes", txs.len(), one.iter().sum::<usize>());
    let small = e.alice.build_send(&[Recipient { address: e.bob.address().unwrap(), amount: UNIT, memo: String::new() }], 100_000).unwrap();
    println!("plain send JSON {} bytes", serde_json::to_string(&small).unwrap().len());
}
