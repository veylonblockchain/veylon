//! Zero-knowledge private payments (QIP-0043) end to end: the miners' vote switches them on, the
//! off switch vote switches them off again, and nothing else changes either way.
use super::*;
use veylon_crypto::keys::Address;
use veylon_proof::{STARK16_ID, STARK_ID, STARK_ZK16_ID, STARK_ZK_ID};
use veylon_types::zk::{ZK_DEPLOYMENT_BIT, ZK_OFF_DEPLOYMENT_BIT};
use veylon_wallet_core::{Recipient, Wallet};

const ON: u32 = 1 << ZK_DEPLOYMENT_BIT;
const OFF: u32 = 1 << ZK_OFF_DEPLOYMENT_BIT;
const REFUSED: &str = "zero-knowledge transactions are not active";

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

#[test]
fn a_small_device_keeps_to_four_coins_only_while_zero_knowledge_is_on() {
    let t = T::new("veylon-devnet-sm");
    let mut w = t.wallet();
    w.small_device = true;
    assert_eq!(w.input_cap(), 16, "without zero-knowledge nothing changes");
    w.set_zk(true);
    assert_eq!(w.input_cap(), 4);
    w.small_device = false;
    assert_eq!(w.input_cap(), 16);
}

struct T {
    c: PowChain,
    now: u64,
    miner: Wallet,
    blocks: Vec<PowBlock>,
}

impl T {
    fn new(chain: &str) -> T {
        let c = PowChain::new(pow_genesis(chain, 1_000_000, pp())).unwrap();
        let mut miner = Wallet::generate();
        miner.ingest_genesis(&c.genesis).unwrap();
        T { c, now: 1_000_000, miner, blocks: vec![] }
    }
    fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    fn template(&mut self, bits: u32, txs: &[Tx]) -> PowBlock {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        self.c.template(&[(a, 1)], algo, txs, self.now, bits).unwrap()
    }
    fn mine(&mut self, bits: u32, txs: &[Tx]) -> PowBlock {
        let t = self.template(bits, txs);
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        assert_eq!(self.c.add_block(b.clone(), self.now, true).unwrap(), Added::Tip);
        self.c.state.check_supply().expect("supply invariant");
        sync(&mut self.miner, std::slice::from_ref(&b));
        self.blocks.push(b.clone());
        b
    }
    /// A payment built the way a wallet builds it when the node reports `zk`.
    fn pay(&mut self, to: &Wallet, amount: u64, zk: bool) -> Tx {
        self.miner.set_zk(zk);
        self.miner.build_send(&[Recipient { address: to.address().unwrap(), amount, memo: "zk".into() }], 100_000).unwrap()
    }
    /// A block that carries `bad` in place of an honest payment must be refused.
    fn forged_block_error(&mut self, honest: &Tx, bad: Tx) -> String {
        let mut b = self.template(0, std::slice::from_ref(honest));
        let pos = b.txs.iter().position(|x| x.bundle().is_some()).expect("payment in template");
        b.txs[pos] = bad;
        b.header.tx_root = tx_root(&b.txs);
        let b = solve(&self.c.pp, b, 0, 1_000_000).unwrap();
        self.c.add_block(b, self.now, true).unwrap_err()
    }
    fn vote_until(&mut self, bits: u32, on: bool) {
        for _ in 0..24 {
            if self.c.state.zk_active() == on {
                return;
            }
            self.mine(bits, &[]);
        }
        panic!("the vote did not pass: {:?}", self.c.state.deployments);
    }
}

fn sync(w: &mut Wallet, blocks: &[PowBlock]) {
    for b in blocks {
        let cb: Vec<CompactBlock> = b.compact().into_iter().collect();
        w.ingest_compact(b.header.height, &cb).unwrap();
    }
}

fn system(tx: &Tx) -> &str {
    &tx.bundle().unwrap().proof.system
}

fn relabel(tx: &Tx, to: &str) -> Tx {
    let mut b = tx.bundle().unwrap().clone();
    b.proof.system = to.into();
    Tx::Shielded { bundle: b }
}

#[test]
fn vote_switches_zk_on_and_off_switch_switches_it_off() {
    let mut t = T::new("veylon-devnet-sm");
    let mut bob = t.wallet();
    for _ in 0..3 {
        t.mine(0, &[]);
    }
    // before the vote: refused in the mempool and inside a block; the old proof is accepted
    let early = t.pay(&bob, 1_000, true);
    assert_eq!(system(&early), STARK_ZK_ID);
    assert!(t.c.check_tx(&early, &[]).unwrap_err().contains(REFUSED));
    let honest = t.pay(&bob, 1_000, false);
    assert_eq!(system(&honest), STARK_ID);
    t.c.check_tx(&honest, &[]).unwrap();
    let err = t.forged_block_error(&honest, early);
    assert!(err.contains(REFUSED), "{err}");

    // the miners' vote
    t.vote_until(ON, true);
    let send = t.pay(&bob, 7_000, true);
    assert_eq!(system(&send), STARK_ZK_ID);
    t.c.check_tx(&send, &[]).unwrap();
    // one flipped bit, or the proof offered under another system's name, is refused
    let mut bad = send.bundle().unwrap().clone();
    let mid = bad.proof.bytes.len() / 2;
    bad.proof.bytes[mid] ^= 0x10;
    assert!(t.c.check_tx(&Tx::Shielded { bundle: bad }, &[]).unwrap_err().contains("STARK"));
    for other in [STARK_ID, STARK16_ID, STARK_ZK16_ID] {
        assert!(t.c.check_tx(&relabel(&send, other), &[]).is_err(), "accepted as {other}");
    }
    let b = t.mine(0, std::slice::from_ref(&send));
    sync(&mut bob, std::slice::from_ref(&b));
    assert_eq!(bob.balance().spendable, 7_000);

    // more than 4 notes in one payment: the wide zero-knowledge proof
    for _ in 0..8 {
        t.mine(0, &[]);
    }
    let amount = t.miner.balance().spendable / 2;
    let wide = t.pay(&bob, amount, true);
    assert!(wide.bundle().unwrap().nullifiers.len() > 4, "payment must be wide");
    assert_eq!(system(&wide), STARK_ZK16_ID);
    t.c.check_tx(&wide, &[]).unwrap();
    assert!(t.c.check_tx(&relabel(&wide, STARK16_ID), &[]).is_err());
    let b = t.mine(0, std::slice::from_ref(&wide));
    sync(&mut bob, std::slice::from_ref(&b));
    assert_eq!(bob.balance().spendable, 7_000 + amount);

    // the off switch: exactly the previous rules again
    t.vote_until(OFF, false);
    let refused = t.pay(&bob, 1_000, true);
    assert!(t.c.check_tx(&refused, &[]).unwrap_err().contains(REFUSED));
    let plain = t.pay(&bob, 1_000, false);
    assert_eq!(system(&plain), STARK_ID);
    t.mine(0, std::slice::from_ref(&plain));
    // voting for the first switch again does not bring it back
    for _ in 0..12 {
        t.mine(ON, &[]);
    }
    assert!(!t.c.state.zk_active());

    // a new node that replays the whole chain accepts the old zero-knowledge blocks
    let mut n2 = T::new("veylon-devnet-sm");
    for b in &t.blocks {
        assert_eq!(n2.c.add_block(b.clone(), t.now, true).unwrap(), Added::Tip);
    }
    assert_eq!(n2.c.tip(), t.c.tip());
}

#[test]
fn half_of_the_blocks_is_not_enough() {
    let mut t = T::new("veylon-devnet-zk");
    for i in 0..24 {
        t.mine(if i % 2 == 0 { ON } else { 0 }, &[]);
    }
    assert!(!t.c.state.zk_active());
}

/// The mainnet table with a 4-block window: nobody sets a bit by hand, upgraded miners signal by
/// themselves from block 256 (64 windows), and the off switch is never signalled on its own.
#[test]
fn mainnet_table_activates_by_upgraded_miners_and_never_switches_itself_off() {
    let mut t = T::new("veylon-mainnet");
    while t.c.height() < 255 {
        t.mine(0, &[]);
    }
    assert!(!t.c.state.deployments.contains_key(&ZK_DEPLOYMENT_BIT));
    t.mine(0, &[]);
    assert_eq!(t.c.state.deployments[&ZK_DEPLOYMENT_BIT].status, "started");
    assert_eq!(t.c.state.auto_signal_bits() & (ON | OFF), ON);
    while t.c.height() < 263 {
        t.mine(0, &[]);
        assert!(!t.c.state.zk_active());
    }
    t.mine(0, &[]);
    assert!(t.c.state.zk_active(), "{:?}", t.c.state.deployments);
    for _ in 0..16 {
        let b = t.mine(0, &[]);
        assert!(!b.header.signals(ZK_OFF_DEPLOYMENT_BIT));
    }
    assert!(t.c.state.zk_active());

    // a saved state from an older release has no entries: they are rebuilt from the headers
    let headers: Vec<PowHeader> = t.blocks.iter().map(|b| b.header.clone()).collect();
    let mut old = t.c.state.clone();
    old.deployments.remove(&ZK_DEPLOYMENT_BIT);
    old.deployments.remove(&ZK_OFF_DEPLOYMENT_BIT);
    assert!(!old.zk_active());
    old.restore_later_deployments(&headers);
    assert!(old.zk_active());
    assert_eq!(old.deployments[&ZK_DEPLOYMENT_BIT].since_height, t.c.state.deployments[&ZK_DEPLOYMENT_BIT].since_height);
    assert_eq!(old.deployments[&ZK_OFF_DEPLOYMENT_BIT].status, "started");
}
