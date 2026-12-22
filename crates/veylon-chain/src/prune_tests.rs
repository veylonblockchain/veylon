//! T6 tests: pruned vs archive vs light nodes on real mined PoW chains (numbers are printed with
//! the T6-METRIC prefix and copied into docs/STORAGE-BUDGET.md).
use super::prune::*;
use super::*;
use std::time::Instant;
use veylon_crypto::keys::Address;
use veylon_wallet_core::Wallet;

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

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("veylon-t6-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

struct Miner {
    now: u64,
    to: Address,
}
impl Miner {
    fn next(&mut self, c: &PowChain) -> PowBlock {
        self.now += 1_000;
        let algo = if c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let t = c.template(&[(self.to.clone(), 1)], algo, &[], self.now, 0).unwrap();
        solve(&c.pp, t, 0, 1_000_000).unwrap()
    }
}

const BLOCKS: u64 = 600;
const KEEP: u64 = 64;
const YEAR_BLOCKS: u64 = 3_153_600;

#[test]
fn t6_pruned_archive_light_nodes() {
    let g = pow_genesis("veylon-devnet-t6", 1_000_000, pp());
    let w = Wallet::generate();
    let mut m = Miner { now: 1_000_000, to: Address::decode(&w.address().unwrap()).unwrap() };
    let (da, dp, dl) = (tmp("archive"), tmp("pruned"), tmp("light"));
    let (mut a, mut sa) = DiskStore::open(&da, StoreMode::Archive, g.clone()).unwrap();
    let (mut p, mut sp) = DiskStore::open(&dp, StoreMode::Pruned { keep: KEEP }, g.clone()).unwrap();
    let mut blocks = vec![];
    let t_mine = Instant::now();
    for _ in 0..BLOCKS {
        let b = m.next(&a);
        assert_eq!(a.add_block(b.clone(), m.now, true).unwrap(), Added::Tip);
        sa.append(&mut a, &b).unwrap();
        blocks.push(b);
    }
    let mine_ms = t_mine.elapsed().as_millis();
    // pruned node syncs the same blocks with full verification (PoW included)
    let t_sync = Instant::now();
    for b in &blocks {
        assert_eq!(p.add_block(b.clone(), m.now, true).unwrap(), Added::Tip);
        sp.append(&mut p, b).unwrap();
    }
    let prune_sync_ms = t_sync.elapsed().as_millis();
    assert_eq!(p.tip(), a.tip());
    assert_eq!(state_digest(&p.state), state_digest(&a.state));
    assert!(sp.compactions > 0);
    let (ab, pb) = (sa.disk_bytes(), sp.disk_bytes());
    assert!(pb < ab, "pruned {pb} must be < archive {ab}");
    assert_eq!(a.bodies_kept(), BLOCKS, "archive keeps 100% of bodies");
    assert!(p.bodies_kept() <= KEEP + KEEP / 8 + 16 + 1, "pruned keeps ~keep bodies, got {}", p.bodies_kept());
    assert!(p.block_at(1).is_none() && p.header_at(1).is_some(), "old body pruned, header kept");
    assert!(a.block_at(1).is_some());
    // projection for one year of 10 s blocks: all headers + snapshot + KEEP(default 2048) bodies
    let hdr_b = sp.file_bytes("pow-headers.jsonl") as f64 / sp.snap_height as f64;
    let body_b = sp.file_bytes("pow-blocks.jsonl") as f64 / p.bodies_kept() as f64;
    let arch_b = sa.file_bytes("pow-blocks.jsonl") as f64 / BLOCKS as f64;
    let snap_b = sp.file_bytes("pow-snapshot.json");
    let proj_pruned = hdr_b * YEAR_BLOCKS as f64 + body_b * DEFAULT_PRUNE_KEEP as f64 + snap_b as f64;
    let proj_archive = arch_b * YEAR_BLOCKS as f64;
    assert!(proj_pruned < 10e9);
    println!("T6-METRIC blocks={BLOCKS} keep={KEEP} mine_ms={mine_ms} pruned_sync_ms={prune_sync_ms} archive_bytes={ab} pruned_bytes={pb} ratio={:.3} compactions={} bodies_archive={} bodies_pruned={} headers_file={} snapshot_file={} pruned_bodies_file={} archive_blocks_file={}",
        pb as f64 / ab as f64, sp.compactions, a.bodies_kept(), p.bodies_kept(), sp.file_bytes("pow-headers.jsonl"), snap_b, sp.file_bytes("pow-blocks.jsonl"), sa.file_bytes("pow-blocks.jsonl"));
    println!("T6-METRIC per_block header_bytes={hdr_b:.1} body_bytes_pruned={body_b:.1} body_bytes_archive={arch_b:.1} year_blocks={YEAR_BLOCKS} projected_pruned_year_bytes={proj_pruned:.0} projected_archive_year_bytes={proj_archive:.0}");

    // ---- power cut: no graceful shutdown + a torn half-written record at the end of each log
    let (tip, height, digest) = (p.tip(), p.height(), state_digest(&p.state));
    drop(sp);
    drop(p);
    for f in ["pow-blocks.jsonl", "pow-headers.jsonl"] {
        let mut x = std::fs::OpenOptions::new().append(true).open(dp.join(f)).unwrap();
        x.write_all(b"{\"header\":{\"chain_id\":\"torn").unwrap();
    }
    let t_restart = Instant::now();
    let (mut p, mut sp) = DiskStore::open(&dp, StoreMode::Pruned { keep: KEEP }, g.clone()).unwrap();
    let restart_ms = t_restart.elapsed().as_millis();
    let invariant_ok = p.tip() == tip && p.height() == height && state_digest(&p.state) == digest && digest == state_digest(&a.state);
    assert!(invariant_ok);
    println!("T6-METRIC power_cut_restart_ms={restart_ms} height={} tip={} invariant_ok={invariant_ok}", p.height(), &to_hex(&p.tip())[..16]);
    // the restarted pruned node keeps validating and following the chain
    for _ in 0..40 {
        let b = m.next(&a);
        a.add_block(b.clone(), m.now, true).unwrap();
        sa.append(&mut a, &b).unwrap();
        assert_eq!(p.add_block(b.clone(), m.now, true).unwrap(), Added::Tip);
        sp.append(&mut p, &b).unwrap();
        blocks.push(b);
    }
    assert_eq!(p.tip(), a.tip());
    assert_eq!(state_digest(&p.state), state_digest(&a.state));
    // archive refuses a pruned data dir; archive reopen keeps everything
    assert!(DiskStore::open(&dp, StoreMode::Archive, g.clone()).is_err());
    drop(sa);
    let (a2, _) = DiskStore::open(&da, StoreMode::Archive, g.clone()).unwrap();
    assert_eq!(a2.bodies_kept(), a.height());
    assert_eq!(a2.tip(), a.tip());

    // ---- fast bootstrap: a NEW pruned node from the snapshot + header chain (PoW re-verified)
    let snap = a.snapshot().unwrap();
    let mut hs = vec![];
    for h in 1..=snap.height {
        hs.push(HeaderRec { header: a.header_at(h).unwrap().clone(), cum_notes: a.cum_notes_at(h).unwrap(), notes: vec![] });
    }
    let t_boot = Instant::now();
    let mut nb = PowChain::from_snapshot(g.clone(), hs, snap.clone(), true, m.now).unwrap();
    for h in snap.height + 1..=a.height() {
        nb.add_block(a.block_at(h).unwrap().clone(), m.now, true).unwrap();
    }
    let boot_ms = t_boot.elapsed().as_millis();
    assert_eq!(nb.tip(), a.tip());
    assert_eq!(state_digest(&nb.state), state_digest(&a.state));
    println!("T6-METRIC snapshot_bootstrap_ms={boot_ms} snapshot_height={} trailing_blocks={}", snap.height, a.height() - snap.height);

    // ---- light node: headers only, all checks incl. PoW
    let (mut l, mut sl) = DiskStore::open(&dl, StoreMode::Light, g.clone()).unwrap();
    let t_light = Instant::now();
    for h in 1..=a.height() {
        let b = a.block_at(h).unwrap();
        let notes = notes_of(b);
        let hh = l.push_header_only(b.header.clone(), None, Some(notes.clone()), m.now, true).unwrap();
        sl.append_light(&l, &hh, &notes).unwrap();
    }
    let light_ms = t_light.elapsed().as_millis();
    assert_eq!(l.tip(), a.tip());
    assert!(l.block_at(5).is_none());
    let light_bytes = sl.disk_bytes();
    assert!(light_bytes < 1_000_000_000);
    // forged header (bad nonce / wrong difficulty) is rejected
    let mut forged = m.next(&a).header;
    forged.difficulty += 1;
    assert!(l.push_header_only(forged.clone(), None, Some(vec![]), m.now, true).is_err());
    let mut forged2 = m.next(&a).header;
    forged2.parent = [9u8; 32];
    assert!(l.push_header_only(forged2, None, Some(vec![]), m.now, true).is_err());
    // tx inclusion proof served by the archive node, verified against the light node's header
    let b = a.block_at(a.height() - 3).unwrap().clone();
    let txh = b.txs[0].hash();
    let proof = a.tx_proof(&txh).unwrap();
    let t_v = Instant::now();
    l.verify_tx_proof(&proof).unwrap();
    let verify_us = t_v.elapsed().as_micros();
    let mut bad = proof.clone();
    bad.tx_hashes[0] = to_hex(&[7u8; 32]);
    assert!(l.verify_tx_proof(&bad).is_err());
    let mut bad2 = proof.clone();
    bad2.index = 5;
    assert!(l.verify_tx_proof(&bad2).is_err());
    let mut bad3 = proof.clone();
    bad3.height -= 1;
    assert!(l.verify_tx_proof(&bad3).is_err());
    // light reopen from disk
    drop(sl);
    let (l2, _) = DiskStore::open(&dl, StoreMode::Light, g.clone()).unwrap();
    assert_eq!(l2.tip(), a.tip());
    // account proof: accounts root cross-checked between two independent full nodes (archive + pruned)
    let n_acc = a.state.accounts.len();
    let mut acc_line = format!("accounts={n_acc}");
    if let Some((id, _)) = a.state.accounts.iter().next() {
        let root_a = a.accounts_root();
        assert_eq!(root_a, p.accounts_root());
        let ap = a.account_proof(id).unwrap();
        assert!(ap.verify(&root_a));
        let mut forged = ap.clone();
        forged.available += 1;
        assert!(!forged.verify(&root_a));
        acc_line = format!("accounts={n_acc} account_proof_ok=true forged_account_rejected=true");
    }
    println!("T6-METRIC light_headers={} light_sync_ms={light_ms} light_disk_bytes={light_bytes} tx_proof_verify_us={verify_us} tx_proof_bytes={} forged_tx_proofs_rejected=3 forged_headers_rejected=2 {acc_line}", l.height(), serde_json::to_vec(&proof).unwrap().len());
    for d in [da, dp, dl] {
        let _ = std::fs::remove_dir_all(d);
    }
}

use std::io::Write;
