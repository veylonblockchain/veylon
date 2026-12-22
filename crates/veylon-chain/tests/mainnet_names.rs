//! vey1@ names on a chain with the mainnet id: the vote starts at a fixed block, old data stays
//! valid, older snapshots catch up from headers and a flood of requests gets more expensive.
//! A separate test binary because the mainnet id switches the global address format.
//! The signalling window is 4 blocks here (2016 on mainnet), so the start block is 12.
use veylon_chain::prune::{ChainSnapshot, HeaderRec, SNAPSHOT_VERSION};
use veylon_chain::*;
use veylon_pow::{Algo, PowParams};
use veylon_crypto::keys::Address;
use veylon_state::{State, MAINNET_LATER_DEPLOYMENTS};
use veylon_types::handle::*;
use veylon_types::*;
use veylon_wallet_core::Wallet;

const ID: &str = "veylon-mainnet";
const W: u64 = 4;
const START: u64 = 3 * W;

fn pp() -> PowParams {
    PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [2, 2], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_reorg_depth: 20, max_future_ms: 3_600_000, signal_window: W, ..PowParams::mainnet_default() }
}

struct T {
    c: PowChain,
    now: u64,
    miner: Wallet,
}

impl T {
    fn new() -> T {
        let c = PowChain::new(pow_genesis(ID, 1_000_000, pp())).unwrap();
        let mut miner = Wallet::generate();
        miner.ingest_genesis(&c.genesis).unwrap();
        T { c, now: 1_000_000, miner }
    }
    /// Mines with no signal bits given: whatever the block says comes from the software itself.
    fn mine(&mut self, txs: &[Tx]) -> PowBlock {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, 0).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        self.c.state.check_supply().expect("supply invariant");
        b
    }
    fn mine_to(&mut self, height: u64) {
        while self.c.height() < height {
            self.mine(&[]);
        }
    }
    fn status(&self) -> Option<(&str, u64)> {
        self.c.state.deployments.get(&HANDLE_DEPLOYMENT_BIT).map(|d| (d.status.as_str(), d.since_height))
    }
    fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    fn claim(&self, w: &Wallet, bits: u32) -> Tx {
        let (counter, _) = self.c.state.handle_candidates(&w.current_account_id(), 1)[0].clone();
        w.build_handle_claim(open_tier(self.c.state.handles.len() as u64).id, counter, *self.c.state.anchors.back().unwrap(), bits).unwrap()
    }
    /// The same chain loaded from a snapshot written by a release that did not know the module.
    fn reload_from_old_snapshot(&mut self) -> PowChain {
        let mut state = self.c.state.clone();
        state.deployments.remove(&HANDLE_DEPLOYMENT_BIT);
        state.signal_counts.remove(&HANDLE_DEPLOYMENT_BIT);
        let height = self.c.height();
        let headers = (1..=height).map(|h| HeaderRec { header: self.c.header_at(h).unwrap().clone(), cum_notes: self.c.cum_notes_at(h).unwrap(), notes: vec![] }).collect();
        let snap = ChainSnapshot { version: SNAPSHOT_VERSION, chain_id: ID.into(), genesis_hash: self.c.genesis_hash, height, hash: self.c.tip(), state };
        let snap: ChainSnapshot = serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        PowChain::from_snapshot(self.c.genesis.clone(), headers, snap, true, self.now).unwrap()
    }
}

#[test]
fn the_vote_starts_at_a_fixed_block_and_upgraded_miners_switch_names_on() {
    assert_eq!(MAINNET_LATER_DEPLOYMENTS[0].start_window, 3); // block 6,048 on mainnet
    let mut t = T::new();
    let friend = t.wallet();
    t.mine_to(START - 1);
    assert_eq!(t.status(), None, "nothing changes before the start block");
    let json = serde_json::to_value(&t.c.state).unwrap();
    assert!(json.as_object().unwrap().keys().all(|k| !k.starts_with("handle")), "no new fields in old state");
    assert_eq!(t.mine(&[]).header.version >> 16, 0);
    assert_eq!(t.status(), Some(("started", START)));
    let early = t.claim(&friend, 20);
    assert!(t.c.check_tx(&early, &[]).unwrap_err().contains("not switched on"));

    assert!(t.mine(&[]).header.signals(HANDLE_DEPLOYMENT_BIT), "an upgraded miner votes by default");
    t.mine_to(START + W);
    assert_eq!(t.status(), Some(("locked_in", START + W)));
    assert!(!t.c.state.handles_enabled());
    t.mine_to(START + 2 * W);
    assert_eq!(t.status(), Some(("active", START + 2 * W)));
    assert!(t.c.state.handles_enabled());

    let claim = t.claim(&friend, t.c.state.handle_pow_bits_hint());
    t.mine(&[claim]);
    let rec = t.c.state.handle_of(&friend.current_account_id()).unwrap();
    assert!(t.c.state.resolve_handle(&rec.name).unwrap().is_some());
    assert_eq!(t.c.state.handle_load, (t.c.height() / HANDLE_LOAD_EPOCH, 1, 0));
}

#[test]
fn without_the_vote_nothing_is_switched_on() {
    let mut t = T::new();
    t.c.no_auto_signal = true;
    t.mine_to(START + W);
    assert_eq!(t.status(), Some(("started", START)));
    assert_eq!(t.mine(&[]).header.version >> 16, 0, "--no-signal leaves the block unmarked");
    let timeout = MAINNET_LATER_DEPLOYMENTS[0].timeout_windows;
    t.mine_to(START + timeout * W - 1);
    assert_eq!(t.status(), Some(("started", START)));
    t.mine(&[]);
    assert_eq!(t.status(), Some(("failed", START + timeout * W)));
    assert!(!t.c.state.handles_enabled());
}

#[test]
fn an_older_snapshot_catches_up_from_the_headers() {
    let mut t = T::new();
    // before the start block, mid-window after it, locked in, and active
    for height in [START - 2, START, START + 2, START + W + 1, START + 3 * W + 1] {
        t.mine_to(height);
        let mut loaded = t.reload_from_old_snapshot();
        assert_eq!(serde_json::to_value(&loaded.state.deployments).unwrap(), serde_json::to_value(&t.c.state.deployments).unwrap(), "at {height}");
        assert_eq!(loaded.state.signal_counts, t.c.state.signal_counts, "at {height}");
        assert_eq!(loaded.state.protocol_version, t.c.state.protocol_version);
        // and it goes on accepting the same blocks
        let next = t.mine(&[]);
        assert_eq!(loaded.add_block(next, t.now, true).unwrap(), Added::Tip);
        assert_eq!(serde_json::to_value(&loaded.state).unwrap(), serde_json::to_value(&t.c.state).unwrap(), "after the next block at {height}");
    }
}

#[test]
fn a_flood_of_requests_makes_the_next_ones_more_expensive() {
    let mut t = T::new();
    // the check below needs a previous load epoch, so go past the first one
    t.mine_to((START + 2 * W).max(HANDLE_LOAD_EPOCH + 8));
    let h = t.c.height();
    let epoch = h / HANDLE_LOAD_EPOCH;
    // many requests in the epoch before: two bits more are needed now
    let mut busy: State = t.c.state.clone();
    busy.handle_load = (epoch - 1, 2 * HANDLE_LOAD_STEP, 0);
    busy.height = h + 1;
    assert_eq!(busy.handle_pow_bits_hint(), HANDLE_POW_BITS + 2);
    let refused = (0..30).any(|_| {
        let w = t.wallet();
        let cheap = t.claim(&w, HANDLE_POW_BITS);
        matches!(busy.clone().apply_tx(&cheap, u32::MAX), Err(e) if e.contains("not enough proof of work"))
    });
    assert!(refused, "the normal amount of work is no longer enough");
    let w = t.wallet();
    let enough = t.claim(&w, busy.handle_pow_bits_hint());
    busy.apply_tx(&enough, u32::MAX).unwrap();

    // a request built just before the next epoch already carries the work that epoch will ask for
    let mut s: State = t.c.state.clone();
    s.handle_load = (epoch, 3 * HANDLE_LOAD_STEP, 0);
    assert_eq!(s.handle_pow_bits_hint(), HANDLE_POW_BITS + 3);
    // and the price falls back once the rush is over
    s.height = (epoch + 2) * HANDLE_LOAD_EPOCH + 1;
    assert_eq!(s.handle_pow_bits_hint(), HANDLE_POW_BITS);
}
