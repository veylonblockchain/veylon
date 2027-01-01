//! Old block bodies left in the block log instead of memory. A node that does this must answer
//! exactly as a node that holds everything, and a damaged log must make a block unavailable, never
//! different.
use super::*;
use std::io::Write;
use std::path::PathBuf;
use veylon_crypto::keys::Address;
use veylon_wallet_core::{Recipient, Wallet};

const DEPTH: u64 = 20;
const KEEP: u64 = DEPTH + 1; // the floor: as cold as a node can be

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
        max_reorg_depth: DEPTH,
        max_future_ms: 3_600_000,
        ..PowParams::mainnet_default()
    }
}

fn genesis() -> Genesis {
    pow_genesis("veylon-devnet-cold", 1_000_000, pp())
}

fn mine(c: &mut PowChain, now: &mut u64, to: &Wallet, txs: &[Tx]) -> PowBlock {
    *now += 1_000;
    let algo = if c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
    let to = Address::decode(&to.address().unwrap()).unwrap();
    let t = c.template(&[(to, 1)], algo, txs, *now, 0).unwrap();
    let b = solve(&c.pp, t, 0, 1_000_000).unwrap();
    c.add_block(b.clone(), *now, true).unwrap();
    b
}

/// A node with a block log, writing it the way the node does.
struct Logged {
    c: PowChain,
    path: PathBuf,
    log: std::fs::File,
    /// (offset, length) of every line, in the order written
    lines: Vec<(u64, usize)>,
    end: u64,
}

impl Logged {
    fn new(name: &str) -> Logged {
        let path = std::env::temp_dir().join(format!("veylon-cold-{name}-{}.jsonl", std::process::id()));
        let log = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&path).unwrap();
        let mut c = PowChain::new(genesis()).unwrap();
        c.use_body_log(&path, 1).unwrap();
        Logged { c, path, log, lines: vec![], end: 0 }
    }

    fn write(&mut self, b: &PowBlock) -> (u64, usize) {
        let line = serde_json::to_string(b).unwrap();
        let at = (self.end, line.len());
        writeln!(self.log, "{line}").unwrap();
        self.end += line.len() as u64 + 1;
        self.lines.push(at);
        at
    }

    fn add(&mut self, b: &PowBlock, now: u64) -> Added {
        let r = self.c.add_block(b.clone(), now, true).unwrap();
        let (off, len) = self.write(b);
        self.c.body_stored(b.hash(), off, len);
        self.c.cool();
        r
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn same_everywhere(cold: &mut PowChain, full: &mut PowChain) {
    assert_eq!(cold.tip(), full.tip());
    assert_eq!(serde_json::to_vec(&cold.state).unwrap(), serde_json::to_vec(&full.state).unwrap());
    for h in 1..=full.height() {
        let want = full.block_at(h).unwrap().into_owned();
        assert_eq!(*cold.block_at(h).expect("held"), want, "block {h}");
        assert_eq!(cold.block_by_hash(&want.hash()).unwrap().into_owned(), want);
        assert_eq!(cold.block_ref(h).unwrap().load().unwrap(), want);
        assert_eq!(cold.hash_at(h), Some(want.hash()));
        assert_eq!(cold.header_at(h), Some(&want.header));
        assert_eq!(cold.cum_notes_at(h), full.cum_notes_at(h), "note count at {h}");
    }
    // a run of blocks read together, forwards and backwards, is the same blocks
    let mut reader = BodyReader::default();
    for h in (1..=full.height()).chain((1..=full.height()).rev()) {
        assert_eq!(reader.load(cold.block_ref(h).unwrap()).expect("read"), *full.block_at(h).unwrap(), "block {h} in a run");
    }
}

/// A chain of `n` blocks with one private payment early on, and what it paid.
fn history(n: u64) -> (PowChain, Vec<PowBlock>, [u8; 32], u64) {
    let mut c = PowChain::new(genesis()).unwrap();
    let (alice, bob) = (Wallet::generate(), Wallet::generate());
    let mut now = 1_000_000;
    let mut blocks = vec![];
    for _ in 0..12 {
        blocks.push(mine(&mut c, &mut now, &alice, &[]));
    }
    let mut payer = Wallet::from_seed_hex(&alice.seed_hex().unwrap()).unwrap();
    payer.ingest_genesis(&c.genesis).unwrap();
    for b in &blocks {
        let cb: Vec<CompactBlock> = b.compact().into_iter().collect();
        payer.ingest_compact(b.header.height, &cb).unwrap();
    }
    let amount = payer.balance().spendable / 3;
    let pay = payer.build_send(&[Recipient { address: bob.address().unwrap(), amount, memo: "cold".into() }], 100_000).unwrap();
    let txh = pay.hash();
    blocks.push(mine(&mut c, &mut now, &alice, std::slice::from_ref(&pay)));
    while c.height() < n {
        blocks.push(mine(&mut c, &mut now, &alice, &[]));
    }
    (c, blocks, txh, now)
}

#[test]
fn old_bodies_leave_memory_and_read_back_the_same() {
    let (mut full, blocks, txh, now) = history(90);
    let mut n = Logged::new("same");
    for b in &blocks {
        n.add(b, now);
    }
    assert_eq!(n.c.cold_bodies(), 90 - KEEP);
    assert_eq!(n.c.bodies_kept(), full.bodies_kept(), "every body is still held");
    for h in 1..=90 - KEEP {
        let hash = n.c.hash_at(h).unwrap();
        assert!(n.c.get(&hash).unwrap().block.txs.is_empty(), "height {h} is still in memory");
    }
    same_everywhere(&mut n.c, &mut full);
    // a payment that is on disk only is still found and proved
    let (a, b) = (full.tx_proof(&txh).unwrap(), n.c.tx_proof(&txh).unwrap());
    assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap());
    n.c.verify_tx_proof(&b).unwrap();
    // the proof-of-work state view of an old block is the same
    for h in [1, 12, 13, 40, 70, 89] {
        let hash = full.hash_at(h).unwrap();
        assert_eq!(*n.c.state_view(hash), *full.state_view(hash), "state view at {h}");
    }
}

#[test]
fn a_damaged_log_makes_a_block_unavailable_never_different() {
    let (full, blocks, _, now) = history(60);
    let mut n = Logged::new("damaged");
    for b in &blocks {
        n.add(b, now);
    }
    let bytes = std::fs::read(&n.path).unwrap();
    // change one digit inside a header field, and one inside a transaction, of two old lines
    let mut bad = bytes.clone();
    for (line, field) in [(4, "\"timestamp_ms\":"), (6, "\"ciphertext\":\"")] {
        let (off, len) = n.lines[line];
        let text = &bytes[off as usize..off as usize + len];
        let at = text.windows(field.len()).position(|w| w == field.as_bytes()).unwrap_or_else(|| panic!("{field} not in line")) + field.len() + off as usize;
        bad[at] = if bad[at] == b'1' { b'2' } else { b'1' };
    }
    // same file, same length: the node's open handle sees the change
    std::fs::write(&n.path, &bad).unwrap();
    for h in [5, 7] {
        assert!(n.c.block_at(h).is_none(), "a changed block {h} was served");
        assert!(n.c.block_ref(h).unwrap().load().is_none());
    }
    for h in [1, 4, 6, 8, 30, 60] {
        assert_eq!(*n.c.block_at(h).unwrap(), *full.block_at(h).unwrap());
    }
    let mut reader = BodyReader::default();
    for h in 1..=60 {
        let got = reader.load(n.c.block_ref(h).unwrap());
        match h {
            5 | 7 => assert!(got.is_none(), "a changed block {h} was served from a run"),
            _ => assert_eq!(got.unwrap(), *full.block_at(h).unwrap()),
        }
    }
    // a log cut short: nothing beyond the cut is invented
    std::fs::write(&n.path, &bytes[..n.lines[10].0 as usize + 20]).unwrap();
    assert!(n.c.block_at(11).is_none());
    assert_eq!(*n.c.block_at(3).unwrap(), *full.block_at(3).unwrap());
    let mut reader = BodyReader::default();
    assert_eq!(reader.load(n.c.block_ref(3).unwrap()).unwrap(), *full.block_at(3).unwrap());
    assert!(reader.load(n.c.block_ref(11).unwrap()).is_none());
}

#[test]
fn a_reorg_next_to_old_bodies_ends_equal_to_a_node_that_holds_everything() {
    let (mut full, blocks, _, mut now) = history(60);
    let mut n = Logged::new("reorg");
    for b in &blocks[..50] {
        n.add(b, now);
    }
    // another miner continues from block 50
    let mut other = PowChain::new(genesis()).unwrap();
    for b in &blocks[..50] {
        other.add_block(b.clone(), now, true).unwrap();
    }
    for b in &blocks[50..] {
        n.add(b, now);
    }
    // the fork is 10 blocks deep, so the switch waits until the branch has well over twice the
    // work of what it replaces (QIP-0036)
    let carol = Wallet::generate();
    let mut reorged = false;
    for _ in 0..80 {
        let b = mine(&mut other, &mut now, &carol, &[]);
        reorged |= matches!(n.add(&b, now), Added::Reorg { .. });
        full.add_block(b, now, true).unwrap();
    }
    assert!(reorged, "work {} vs {}", n.c.tip_work(), other.tip_work());
    assert_eq!(n.c.tip(), other.tip());
    same_everywhere(&mut n.c, &mut full);
    assert_eq!(n.c.height(), 130);
    assert!(n.c.cold_bodies() >= 130 - KEEP);
}

#[test]
fn a_start_from_a_checkpoint_leaves_old_bodies_on_disk() {
    let (mut full, blocks, txh, now) = history(90);
    let mut n = Logged::new("start");
    for b in &blocks {
        n.write(b);
    }
    // the checkpoint: the oldest state a reorg can reach, and every header up to it
    let snap = full.snapshot().unwrap();
    let mut headers = vec![];
    for h in 1..=snap.height {
        headers.push(prune::HeaderRec { header: full.header_at(h).unwrap().clone(), cum_notes: full.cum_notes_at(h).unwrap(), notes: vec![] });
    }
    let mut c = PowChain::from_snapshot(genesis(), headers, snap.clone(), false, now).unwrap();
    c.use_body_log(&n.path, 1).unwrap();
    let text = std::fs::read(&n.path).unwrap();
    for (b, (off, len)) in blocks.iter().zip(n.lines.clone()) {
        let parsed: PowBlock = serde_json::from_slice(&text[off as usize..off as usize + len]).unwrap();
        assert_eq!(&parsed, b);
        if c.known(&b.hash()) {
            if !c.adopt_cold(&parsed, off, len) && c.attach_body(parsed) {
                c.body_stored(b.hash(), off, len);
            }
        } else {
            c.add_block(parsed, now, false).unwrap();
            c.body_stored(b.hash(), off, len);
        }
        c.cool();
    }
    assert_eq!(c.cold_bodies(), 90 - KEEP);
    assert_eq!(c.bodies_kept(), 90);
    same_everywhere(&mut c, &mut full);
    assert!(c.tx_proof(&txh).is_some());
    // a wrong body offered for an old header is refused
    let mut c2 = PowChain::from_snapshot(genesis(), (1..=snap.height).map(|h| prune::HeaderRec { header: full.header_at(h).unwrap().clone(), cum_notes: full.cum_notes_at(h).unwrap(), notes: vec![] }).collect(), snap, false, now).unwrap();
    c2.use_body_log(&n.path, 1).unwrap();
    let mut forged = blocks[3].clone();
    forged.txs.clear();
    assert!(!c2.adopt_cold(&forged, 0, 10) && !c2.attach_body(forged));
    assert!(c2.block_at(4).is_none());
}
