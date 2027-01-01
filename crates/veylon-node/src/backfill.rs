//! Range sync in both directions. A node that only dials out (NAT, proxy, relay) cannot be pulled
//! from, so it has to push: find the last block both sides share, then send every block after it in
//! order. Nothing is queued on disk: each sync round compares heights again, so the block log itself
//! is the retry queue and a lost request is repaired on the next round, also after a restart.
//! Every received block goes through the normal `add_block` checks; no consensus rule lives here.
use crate::p2p::Net;
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use veylon_chain::Added;
use veylon_crypto::hash::to_hex;
use veylon_net::{get_json, request};
use veylon_types::PowBlock;

/// Blocks in one request.
pub const BATCH: usize = 100;
const BATCH_BYTES: usize = 1_500_000;
/// A peer one block behind is normal propagation; from two blocks on it gets a backfill.
pub const MIN_LAG: u64 = 2;
/// Unknown-parent blocks further ahead than this are not buffered; the range sync brings them.
pub const ORPHAN_AHEAD: u64 = 16;

#[derive(Serialize, Deserialize)]
pub struct Batch {
    pub from: String,
    pub blocks: Vec<PowBlock>,
}

/// Result of accepting a batch.
pub struct Accepted {
    pub height: u64,
    pub work: u128,
    pub added: usize,
    pub error: Option<String>,
}

/// Receiver side of a batch: add in order, stop at the first block that is rejected or does not connect.
/// The node lock is taken per block so that the API keeps answering during a long catch-up.
pub fn accept(node: &Shared, blocks: Vec<PowBlock>) -> Accepted {
    let (mut added, mut error) = (0, None);
    for b in blocks.into_iter().take(BATCH) {
        let height = b.header.height;
        let mut n = node.lock().unwrap();
        if !n.chain.known(&b.header.parent) {
            error = Some(format!("block {height}: unknown parent"));
            break;
        }
        match n.add_block(b, true) {
            Ok(Added::Duplicate) => {}
            Ok(_) => added += 1,
            Err(e) => {
                error = Some(format!("block {height}: {e}"));
                break;
            }
        }
    }
    let n = node.lock().unwrap();
    Accepted { height: n.chain.height(), work: n.chain.tip_work(), added, error }
}

/// Highest height at which the peer's best block is also ours. `None` when the peer does not answer
/// or the fork is deeper than `max_reorg_depth` (it would refuse our branch).
fn common_height(node: &Shared, peer: &str, peer_height: u64) -> Option<u64> {
    let (my_height, max_reorg) = {
        let n = node.lock().unwrap();
        (n.chain.height(), n.chain.pp.max_reorg_depth)
    };
    let floor = peer_height.saturating_sub(max_reorg);
    let mut h = peer_height.min(my_height);
    let mut step = 1;
    loop {
        if h == 0 {
            return Some(0);
        }
        let (200, body) = veylon_net::get_bytes(peer, &format!("/p2p/pow/blocks?from={h}&limit=1"), Duration::from_secs(10)).ok()? else { return None };
        let theirs: Vec<PowBlock> = serde_json::from_slice(&body).ok()?;
        let theirs = theirs.first()?.hash();
        if node.lock().unwrap().chain.best.get(h as usize) == Some(&theirs) {
            return Some(h);
        }
        if h <= floor {
            return None;
        }
        h = h.saturating_sub(step).max(floor);
        step *= 2;
    }
}

fn next_batch(node: &Shared, from: u64) -> Vec<PowBlock> {
    // places under the lock, reading and measuring outside it
    let refs: Vec<veylon_chain::BlockRef> = {
        let n = node.lock().unwrap();
        (from..from + BATCH as u64).map_while(|h| n.chain.block_ref(h)).collect()
    };
    let (mut out, mut bytes) = (vec![], 0);
    let mut reader = veylon_chain::BodyReader::default();
    for r in refs {
        let Some(b) = reader.load(r) else { break };
        bytes += serde_json::to_vec(&b).map(|v| v.len()).unwrap_or(0);
        if bytes > BATCH_BYTES && !out.is_empty() {
            break;
        }
        out.push(b);
    }
    out
}

fn peer_height(peer: &str) -> Option<u64> {
    get_json::<Value>(peer, "/p2p/pow/status").ok()?["height"].as_u64()
}

/// A peer older than the batch endpoint takes one block per request and handles each in its own
/// thread, so blocks go in small groups and the next group waits until the peer has the last one.
fn push_singly(me: &str, peer: &str, blocks: &[PowBlock], before: u64) -> Result<(), String> {
    for group in blocks.chunks(8) {
        for b in group {
            let body = serde_json::to_vec(&json!({"from": me, "block": b})).map_err(|e| e.to_string())?;
            let (status, _) = request(peer, "POST", "/p2p/pow/block", Some(&body), Duration::from_secs(20))?;
            if status != 200 {
                return Err(format!("block {}: HTTP {status}", b.header.height));
            }
        }
        let last = group.last().map(|b| b.header.height).unwrap_or(0);
        if last <= before {
            std::thread::sleep(Duration::from_millis(300)); // a fork it has not switched to yet
            continue;
        }
        wait_for(peer, last, before)?;
    }
    Ok(())
}

fn wait_for(peer: &str, height: u64, before: u64) -> Result<(), String> {
    let (mut best, mut since) = (before, Instant::now());
    loop {
        match peer_height(peer) {
            Some(h) if h >= height => return Ok(()),
            Some(h) if h > best => (best, since) = (h, Instant::now()),
            _ if since.elapsed() > Duration::from_secs(30) => {
                return Err(format!(
                    "its height stays at {best}. A node without this fix ignores a block it has already seen as an orphan; \
                     it catches up by pulling from a peer that has the blocks, or after a restart"
                ))
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Send `peer` everything it is missing. Returns how many blocks were sent.
pub fn push(node: &Shared, me: &str, peer: &str, their_height: u64, mut wire: bool) -> Result<usize, String> {
    let common = common_height(node, peer, their_height).ok_or("no shared block within the reorg limit")?;
    let (mut from, mut sent, mut height) = (common + 1, 0, their_height);
    let mut batches = true;
    loop {
        let blocks = next_batch(node, from);
        let Some(last) = blocks.last().map(|b| b.header.height) else { break };
        let k = blocks.len();
        if batches {
            let body = serde_json::to_vec(&Batch { from: me.to_string(), blocks: blocks.clone() }).map_err(|e| e.to_string())?;
            let binary = if wire { veylon_net::wire::encode(&body, None) } else { None };
            let (status, reply) = match &binary {
                Some((w, _)) => request(peer, "POST", &veylon_net::wire_path("/p2p/pow/blocks"), Some(w), Duration::from_secs(90))?,
                None => request(peer, "POST", "/p2p/pow/blocks", Some(&body), Duration::from_secs(90))?,
            };
            if binary.is_some() && status != 200 {
                wire = false; // it does not read it after all
                continue;
            }
            match status {
                200 => {
                    let r: Value = serde_json::from_slice(&reply).map_err(|e| e.to_string())?;
                    if let Some(e) = r["error"].as_str() {
                        return Err(e.to_string());
                    }
                    height = r["height"].as_u64().unwrap_or(height);
                }
                404 => {
                    batches = false;
                    continue;
                }
                s => return Err(format!("HTTP {s}")),
            }
        } else {
            push_singly(me, peer, &blocks, height)?;
            height = height.max(last);
        }
        sent += k;
        from = last + 1;
    }
    Ok(sent)
}

#[derive(Default)]
struct Slot {
    running: bool,
    fails: u32,
    wait_until: Option<Instant>,
}

static SLOTS: Mutex<Option<HashMap<String, Slot>>> = Mutex::new(None);

/// Pushes running at the same time, over all peers. A flood of new nodes (or fake identities) that all
/// lag behind must not take every core and every upload slot: the others wait for the next sync round,
/// which compares heights again, so nothing is lost by waiting.
pub const MAX_PUSHES: usize = 4;

/// Start a backfill towards `peer` in the background, one at a time per peer and at most
/// `MAX_PUSHES` in total, with growing pauses after failures (15 s up to 8 minutes).
pub fn spawn(node: Shared, net: Arc<Net>, peer: String, their_height: u64) {
    {
        let mut g = SLOTS.lock().unwrap();
        let slots = g.get_or_insert_with(HashMap::new);
        if slots.values().filter(|s| s.running).count() >= MAX_PUSHES {
            return;
        }
        let s = slots.entry(peer.clone()).or_default();
        if s.running || s.wait_until.is_some_and(|t| Instant::now() < t) {
            return;
        }
        s.running = true;
    }
    let slot = peer.clone();
    let started = crate::p2p::spawn_worker(move || {
        let t = Instant::now();
        let r = push(&node, &net.me(), &peer, their_height, net.reads_wire(&peer));
        let (name, height, tip) = {
            let n = node.lock().unwrap();
            (n.cfg.name.clone(), n.chain.height(), to_hex(&n.chain.tip()))
        };
        let mut g = SLOTS.lock().unwrap();
        let s = g.get_or_insert_with(HashMap::new).entry(peer.clone()).or_default();
        s.running = false;
        match r {
            Ok(k) => {
                s.fails = 0;
                s.wait_until = None;
                if k > 0 {
                    log(&name, &format!("backfill {peer}: sent {k} blocks in {:.1?} (peer was at {their_height}, we are at {height} {})", t.elapsed(), &tip[..12]));
                }
            }
            Err(e) => {
                s.fails = (s.fails + 1).min(6);
                s.wait_until = Some(Instant::now() + Duration::from_secs(15 << (s.fails - 1)));
                log(&name, &format!("backfill {peer} (peer at {their_height}, we are at {height}): {e}"));
            }
        }
    });
    if !started {
        if let Some(s) = SLOTS.lock().unwrap().get_or_insert_with(HashMap::new).get_mut(&slot) {
            s.running = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pownode::{api, p2p_handler, pull, restore_lost, MinerStats, PowConfig, PowNode, Pulled};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use veylon_chain::{pow_genesis, solve};
    use veylon_pow::{Algo, PowParams};
    use veylon_net::{post_json, Handler};
    use veylon_wallet_core::Wallet;

    /// Devnet parameters: cheap proof of work, mainnet reorg limit of 100.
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
            max_reorg_depth: 100,
            max_future_ms: 3_600_000,
            ..PowParams::mainnet_default()
        }
    }

    struct World {
        dir: PathBuf,
        genesis: PathBuf,
    }

    impl World {
        fn new(tag: &str) -> World {
            let dir = std::env::temp_dir().join(format!("qv-backfill-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let genesis = dir.join("genesis.json");
            let g = pow_genesis("veylon-devnet-backfill", crate::genesis_builder::now_ms() - 3_000_000, pp());
            std::fs::write(&genesis, serde_json::to_string(&g).unwrap()).unwrap();
            World { dir, genesis }
        }
        fn node(&self, name: &str) -> Shared {
            let cfg: PowConfig = serde_json::from_value(json!({"name": name, "data_dir": self.dir.join(name), "genesis": Path::new(&self.genesis),
                "no_default_bootnodes": true, "remote_seed_list": false, "update_check": false}))
            .unwrap();
            Arc::new(Mutex::new(PowNode::new(cfg, None).unwrap()))
        }
    }

    /// Mine `k` blocks on `node`.
    fn mine(node: &Shared, k: usize) -> Vec<PowBlock> {
        // a new wallet per call, so that the blocks of two branches differ
        let to = veylon_crypto::keys::Address::decode(&Wallet::generate().address().unwrap()).unwrap();
        (0..k)
            .map(|_| {
                let mut n = node.lock().unwrap();
                let parent_time = n.chain.block_at(n.chain.height()).map(|b| b.header.timestamp_ms).unwrap_or(crate::genesis_builder::now_ms() - 3_000_000);
                let algo = if n.chain.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
                let t = n.chain.template(&[(to.clone(), 1)], algo, &[], parent_time + 1_000, 0).unwrap();
                let b = solve(&n.chain.pp, t, 0, 10_000_000).unwrap();
                n.add_block(b.clone(), true).unwrap();
                b
            })
            .collect()
    }

    fn give(node: &Shared, blocks: &[PowBlock]) {
        for b in blocks {
            node.lock().unwrap().add_block(b.clone(), true).unwrap();
        }
    }

    fn head(node: &Shared) -> (u64, String) {
        let n = node.lock().unwrap();
        (n.chain.height(), to_hex(&n.chain.tip()))
    }

    /// Serve the peer protocol of `node`; `old` hides the batch endpoint like a 2.0.0 node.
    fn listen(node: &Shared, old: bool) -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let url = format!("http://{addr}");
        let genesis = to_hex(&node.lock().unwrap().chain.genesis_hash);
        let net = Net::new(url.clone(), "t".into(), genesis, vec![], [7; 32]);
        let (n, st) = (node.clone(), Arc::new(MinerStats::default()));
        let h: Handler = Arc::new(move |req| {
            if old && req.method == "POST" && req.path == "/p2p/pow/blocks" {
                return veylon_net::Response::error(404, "not found");
            }
            p2p_handler(&n, &net, &st, &req)
        });
        veylon_net::serve(&addr, false, h).unwrap();
        url
    }

    const NAT: &str = "nat://sender";

    /// (bytes, binary, HTTP status) of every request a peer received
    type Seen = Arc<Mutex<Vec<(usize, bool, u16)>>>;

    /// A peer that records what it is sent. `old`: a node from before the binary encoding.
    fn recording(node: &Shared, old: bool) -> (String, Arc<Net>, Seen) {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let url = format!("http://{addr}");
        let genesis = to_hex(&node.lock().unwrap().chain.genesis_hash);
        let net = Net::new(url.clone(), "r".into(), genesis, vec![], [8; 32]);
        let seen: Seen = Default::default();
        let (n, nt, log, st) = (node.clone(), net.clone(), seen.clone(), Arc::new(MinerStats::default()));
        let h: Handler = Arc::new(move |mut req| {
            let binary = veylon_net::wire::is_wire(&req.body);
            let resp = if old && binary {
                veylon_net::Response::error(400, "bad tx msg")
            } else {
                if old {
                    req.query.remove("wire");
                }
                p2p_handler(&n, &nt, &st, &req)
            };
            if req.method == "POST" {
                log.lock().unwrap().push((req.body.len(), binary, resp.status));
            }
            resp
        });
        veylon_net::serve(&addr, false, h).unwrap();
        (url, net, seen)
    }

    fn sender_to(url: &str) -> Arc<Net> {
        let net = Net::new("http://127.0.0.1:1".into(), "s".into(), "00".into(), vec![], [9; 32]);
        net.peers.lock().unwrap().insert(url.to_string(), crate::p2p::PeerInfo { addr: url.to_string(), up: true, outbound: true, ..Default::default() });
        net.set_wire(url, true);
        net.wire_settle_ms.store(0, std::sync::atomic::Ordering::Relaxed);
        net
    }

    fn wait(seen: &Seen, k: usize) -> Vec<(usize, bool, u16)> {
        for _ in 0..200 {
            if seen.lock().unwrap().len() >= k {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        std::thread::sleep(Duration::from_millis(100));
        seen.lock().unwrap().clone()
    }

    fn transfer_msg(w: &Wallet, nonce: u64) -> (Vec<u8>, Vec<u8>) {
        let tx = w.build_transfer([1; 32], 5_000_000, 10_000, nonce).unwrap();
        let body = serde_json::to_vec(&json!({"from": NAT, "tx": tx})).unwrap();
        let veylon_types::Tx::Transfer { from_pk, .. } = tx else { panic!() };
        (body, from_pk)
    }

    #[test]
    fn gossip_is_binary_and_the_sender_key_goes_once() {
        let w = World::new("wire");
        let (url, peer, seen) = recording(&w.node("peer"), false);
        let sender = sender_to(&url);
        let wallet = Wallet::generate();
        let (first, pk) = transfer_msg(&wallet, 0);
        sender.post_all("/p2p/pow/tx", first.clone(), None);
        let got = wait(&seen, 1);
        assert_eq!((got[0].1, got[0].2), (true, 200));
        assert!(got[0].0 < first.len() * 52 / 100, "{} of {}", got[0].0, first.len());

        // the peer does not have the key yet: it asks, and gets the whole message
        sender.post_all("/p2p/pow/tx", transfer_msg(&wallet, 1).0, None);
        let got = wait(&seen, 3);
        assert_eq!((got[1].1, got[1].2), (true, 409));
        assert_eq!((got[2].1, got[2].2), (true, 200));
        assert!(got[2].0 < first.len() * 52 / 100);
        assert!(sender.reads_wire(&url), "409 does not switch the binary form off");

        // once it has the key, the reference is enough
        peer.wire_keys.lock().unwrap().remember(&pk);
        let third = transfer_msg(&wallet, 2).0;
        sender.post_all("/p2p/pow/tx", third.clone(), None);
        let got = wait(&seen, 4);
        assert_eq!((got.len(), got[3].1, got[3].2), (4, true, 200));
        assert!(got[3].0 < 3_500, "{} bytes", got[3].0);
        println!("transfer gossip: JSON {} B, binary {} B, with key reference {} B", third.len(), got[0].0, got[3].0);
    }

    #[test]
    fn an_old_peer_gets_json() {
        let w = World::new("wire-old");
        let (url, _, seen) = recording(&w.node("peer"), true);
        let sender = sender_to(&url);
        let (body, _) = transfer_msg(&Wallet::generate(), 0);
        sender.post_all("/p2p/pow/tx", body.clone(), None);
        let got = wait(&seen, 2);
        assert_eq!(got, vec![(got[0].0, true, 400), (body.len(), false, 200)]);
        assert!(!sender.reads_wire(&url));
        sender.post_all("/p2p/pow/tx", transfer_msg(&Wallet::generate(), 0).0, None);
        assert_eq!(wait(&seen, 3).len(), 3);
    }

    /// Both directions of a mixed network: each side pulls the chain of the other.
    #[test]
    fn old_and_new_nodes_sync_from_each_other() {
        let w = World::new("wire-mixed");
        let (a, b, c) = (w.node("a"), w.node("b"), w.node("c"));
        mine(&a, 120);
        let (old_url, _, _) = recording(&a, true);
        pull(&b, &Arc::new(MinerStats::default()), &old_url, 0);
        assert_eq!(head(&b), head(&a));
        let (new_url, _, _) = recording(&b, false);
        pull(&c, &Arc::new(MinerStats::default()), &new_url, 0);
        assert_eq!(head(&c), head(&a));
        // and the two forms of the same page are the same blocks
        let (_, plain) = veylon_net::request(&new_url, "GET", "/p2p/pow/blocks?from=1&limit=100", None, Duration::from_secs(10)).unwrap();
        let (_, packed) = veylon_net::request(&new_url, "GET", "/p2p/pow/blocks?from=1&limit=100&wire=1", None, Duration::from_secs(10)).unwrap();
        assert!(veylon_net::wire::is_wire(&packed));
        assert_eq!(veylon_net::wire::decode(&packed, 1 << 26, None).unwrap().0, plain);
        println!("100 blocks: JSON {} B, binary {} B", plain.len(), packed.len());
    }

    #[test]
    fn peer_600_blocks_behind_catches_up() {
        let w = World::new("lag");
        let (sender, seed) = (w.node("sender"), w.node("seed"));
        let chain = mine(&sender, 650);
        give(&seed, &chain[..50]);
        let url = listen(&seed, false);
        let t = Instant::now();
        assert_eq!(push(&sender, NAT, &url, 50, true).unwrap(), 600);
        assert_eq!(head(&seed), head(&sender));
        println!("push: 50 -> {} in {:.2?}", head(&seed).0, t.elapsed());
    }

    #[test]
    fn old_receiver_without_batch_endpoint_catches_up() {
        let w = World::new("old");
        let (sender, seed) = (w.node("sender"), w.node("seed"));
        let chain = mine(&sender, 550);
        give(&seed, &chain[..3]);
        let url = listen(&seed, true);
        assert_eq!(push(&sender, NAT, &url, 3, false).unwrap(), 547);
        assert_eq!(head(&seed), head(&sender));
    }

    #[test]
    fn heavier_fork_wins_and_too_deep_fork_is_refused() {
        let w = World::new("fork");
        let (sender, seed) = (w.node("sender"), w.node("seed"));
        let shared = mine(&sender, 100);
        give(&seed, &shared);
        mine(&seed, 60); // the seed's own branch, deeper than the old 20-block look-back
        mine(&sender, 560);
        let url = listen(&seed, false);
        push(&sender, NAT, &url, 160, true).unwrap();
        assert_eq!(head(&seed), head(&sender));

        let deep = w.node("deep");
        give(&deep, &shared[..10]);
        mine(&deep, 150);
        let before = head(&deep);
        let url = listen(&deep, false);
        assert!(push(&sender, NAT, &url, 160, false).unwrap_err().contains("reorg limit"));
        assert_eq!(head(&deep), before);
    }

    #[test]
    fn fresh_and_forked_nodes_sync_from_one_seed() {
        let w = World::new("pull");
        let (seed, fresh, forked) = (w.node("seed"), w.node("fresh"), w.node("forked"));
        let shared = mine(&seed, 100);
        give(&forked, &shared);
        mine(&forked, 60);
        mine(&seed, 540);
        let url = listen(&seed, false);
        let stats = Arc::new(MinerStats::default());
        for n in [&fresh, &forked] {
            let h = head(n).0;
            let t = Instant::now();
            pull(n, &stats, &url, h);
            assert_eq!(head(n), head(&seed));
            println!("pull: {h} -> {} in {:.2?}", head(n).0, t.elapsed());
        }
    }

    #[test]
    fn gaps_bad_blocks_and_restart() {
        let w = World::new("gaps");
        let (a, b) = (w.node("a"), w.node("b"));
        let chain = mine(&a, 40);
        let url = listen(&b, false);

        // a lone tip far ahead is neither buffered nor remembered, so a later copy still works
        let tip = json!({"from": NAT, "block": chain[39]});
        post_json::<Value>(&url, "/p2p/pow/block", &tip).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(head(&b).0, 0);

        // a tampered block stops the batch there
        let mut blocks = chain[..30].to_vec();
        blocks[20].header.difficulty += 1; // a changed field that is always refused
        let r: Value = post_json(&url, "/p2p/pow/blocks", &Batch { from: NAT.into(), blocks }).unwrap();
        assert_eq!((r["ok"].as_bool(), r["height"].as_u64()), (Some(false), Some(20)));

        give(&b, &chain[20..39]);
        post_json::<Value>(&url, "/p2p/pow/block", &tip).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(head(&b), head(&a));

        // blocks that arrive child first are both still there after a restart
        let c = w.node("c");
        give(&c, &chain[1..2]);
        give(&c, &chain[..1]);
        assert_eq!(head(&c).0, 2);
        drop(c);
        assert_eq!(head(&w.node("c")).0, 2);
    }

    /// Like `mine`, with `step_ms` between blocks: fast blocks raise the difficulty, slow ones lower it.
    /// The difficulty compounds, so keep `step_ms` close to the target or mining takes for ever.
    fn mine_paced(node: &Shared, k: usize, step_ms: u64) {
        let to = veylon_crypto::keys::Address::decode(&Wallet::generate().address().unwrap()).unwrap();
        for _ in 0..k {
            let mut n = node.lock().unwrap();
            let h = n.chain.height();
            let parent_time = n.chain.block_at(h).map(|b| b.header.timestamp_ms).unwrap_or(crate::genesis_builder::now_ms() - 3_000_000);
            let algo = if h.is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
            let t = n.chain.template(&[(to.clone(), 1)], algo, &[], parent_time + step_ms, 0).unwrap();
            let b = solve(&n.chain.pp, t, 0, 100_000_000).unwrap();
            n.add_block(b, true).unwrap();
        }
    }

    fn work(node: &Shared) -> u128 {
        node.lock().unwrap().chain.tip_work()
    }

    /// The case seen live: the local chain is much longer, the public one shorter but heavier.
    #[test]
    fn a_shorter_heavier_chain_is_adopted() {
        let w = World::new("short");
        let (public, local) = (w.node("public"), w.node("local"));
        // this test is about catching up, not about the QIP-0036 guard (which would hold a 90-block reorg)
        local.lock().unwrap().chain.guard_override = Some(u64::MAX);
        let shared = mine(&public, 20);
        give(&local, &shared);
        mine_paced(&local, 90, 4_000);
        mine_paced(&public, 45, 500);
        assert!(head(&public).0 + 20 < head(&local).0 && work(&public) > work(&local), "{} vs {}", work(&public), work(&local));
        let url = listen(&public, false);
        pull(&local, &Arc::new(MinerStats::default()), &url, head(&local).0.min(head(&public).0));
        assert_eq!(head(&local), head(&public));
    }

    /// Finality: more than 100 blocks are never rewritten; the node says so and stops mining.
    #[test]
    fn a_fork_beyond_the_limit_is_never_applied_and_pauses_mining() {
        let w = World::new("deep");
        let (public, local) = (w.node("public"), w.node("local"));
        // this test is about the 100-block finality limit, not about the QIP-0036 guard (which would hold the branch first)
        local.lock().unwrap().chain.guard_override = Some(u64::MAX);
        local.lock().unwrap().guard.configure(&crate::guard::GuardConfig { enabled: Some(true), ..Default::default() }, false, Instant::now());
        assert!(local.lock().unwrap().mining_gate().unwrap_err().contains("isolated"));
        let shared = mine(&public, 20);
        give(&local, &shared);
        mine(&local, 120);
        mine(&public, 140);
        let url = listen(&public, false);
        let before = head(&local);
        local.lock().unwrap().guard.report(&url, work(&public), head(&public).0, Instant::now());
        assert!(matches!(pull(&local, &Arc::new(MinerStats::default()), &url, before.0), Pulled::Refused));
        assert_eq!(head(&local), before);
        let n = local.lock().unwrap();
        assert_eq!(n.health().state, "forked");
        assert!(n.mining_gate().is_err());
    }

    /// Hostile drill against a node on this computer only (never a public door): 4,096 blocks with
    /// made-up parents, about 200 KB each on the wire.
    /// VEYLON_FLOOD_URL=http://127.0.0.1:PORT cargo test -p veylon-node -- --ignored flood_a_local_node
    #[test]
    #[ignore]
    fn flood_a_local_node() {
        let url = std::env::var("VEYLON_FLOOD_URL").expect("set VEYLON_FLOOD_URL");
        assert!(url.starts_with("http://127.0.0.1:"), "only a node on this computer");
        let mut real: Vec<PowBlock> = veylon_net::get_json(&url, "/p2p/pow/blocks?from=1&limit=1").unwrap();
        let mut block = real.remove(0);
        block.txs = vec![veylon_types::Tx::DomainRegister { owner_pk: vec![7; 100_000], name: "a".into(), terms: 1, price: 0, fee: 0, nonce: 0, sig: vec![] }];
        block.header.tx_root = veylon_types::tx_root(&block.txs);
        for parent in 0..256u64 {
            block.header.parent = [0xAB; 32];
            block.header.parent[..8].copy_from_slice(&parent.to_le_bytes());
            for child in 0..16u64 {
                block.header.timestamp_ms = child;
                post_json::<Value>(&url, "/p2p/pow/block", &serde_json::json!({"from": "", "block": block})).unwrap();
            }
        }
    }

    // ------------------------------------------------------------ a block lost from the log

    /// `/api/scan` of `node`, called the way a wallet calls it.
    fn scan(node: &Shared, from: u64) -> veylon_net::Response {
        let genesis = to_hex(&node.lock().unwrap().chain.genesis_hash);
        let net = Net::new("http://127.0.0.1:1".into(), "t".into(), genesis, vec![], [7; 32]);
        let query = [("from".to_string(), from.to_string()), ("limit".to_string(), "1000".to_string())].into_iter().collect();
        let req = veylon_net::Request { method: "GET".into(), path: "/api/scan".into(), query, headers: Default::default(), body: vec![], peer: "127.0.0.1:1".parse().unwrap(), conn_id: None };
        api(node, &net, &Arc::new(MinerStats::default()), &req)
    }

    /// The first sync of a new wallet from `node`: Ok(true) if its coin tree ends equal to the
    /// chain's, Ok(false) if not (such a wallet starts over, again and again), Err(HTTP status).
    fn wallet_sync(node: &Shared) -> Result<bool, u16> {
        #[derive(serde::Deserialize)]
        struct Page {
            to: u64,
            tip: u64,
            blocks: Vec<veylon_types::CompactBlock>,
        }
        let mut w = Wallet::generate();
        w.ingest_genesis(&node.lock().unwrap().chain.genesis).unwrap();
        loop {
            let r = scan(node, w.data.synced_height + 1);
            if r.status != 200 {
                return Err(r.status);
            }
            let p: Page = serde_json::from_slice(&r.body).unwrap();
            w.ingest_compact(p.to, &p.blocks).unwrap();
            if p.to >= p.tip {
                break;
            }
        }
        Ok(node.lock().unwrap().chain.state.anchors.back() == Some(&w.data.tree.root()))
    }

    /// Start the node in `name` again; its wallets see the newest block at once.
    fn restart(w: &World, name: &str) -> Shared {
        let n = w.node(name);
        n.lock().unwrap().cfg.scan_confirmations = 0;
        n
    }

    /// The fault seen live: a block that arrived before its parent joined a side branch, the side
    /// branch then became the chain, and that one block never reached the block log. A start from
    /// the checkpoint then knew only its header, and wallets of that node synced for ever.
    #[test]
    fn a_side_block_that_arrived_before_its_parent_is_still_there_after_a_restart() {
        let w = World::new("lost");
        let (main, fork, n) = (w.node("main"), w.node("fork"), w.node("n"));
        let shared = mine(&main, 298);
        give(&fork, &shared);
        give(&n, &shared);
        let x = mine(&main, 2); // 299x, 300x
        let f = mine(&fork, 3); // 299f, 300f, 301f
        give(&n, &x);
        give(&n, &f[1..2]); // 300f before its parent: kept aside
        give(&n, &f[..1]); // 299f: both join beside the chain
        give(&n, &f[2..]); // 301f: that branch wins
        assert_eq!(head(&n), head(&fork));
        let more = mine(&fork, 340); // far enough for the checkpoint to cover block 300
        give(&n, &more);
        let before = head(&n);
        drop(n);
        let n = restart(&w, "n");
        assert_eq!(head(&n), before);
        let missing: Vec<u64> = {
            let g = n.lock().unwrap();
            (1..=g.chain.height()).filter(|&h| g.chain.block_at(h).is_none()).collect()
        };
        let wrong = (0..5).filter(|_| wallet_sync(&n) != Ok(true)).count();
        println!("LOST-BLOCK height {} | blocks missing after restart: {} {:?} | wallet syncs that end wrong: {wrong} of 5", before.0, missing.len(), missing);
        assert!(missing.is_empty() && wrong == 0);
    }

    /// The hole an earlier version already left in a log: the node answers with an error instead of
    /// a gap, takes the block back from a peer and keeps it.
    #[test]
    fn a_block_missing_from_the_log_is_fetched_from_a_peer() {
        let w = World::new("heal");
        let (n, peer) = (w.node("n"), w.node("peer"));
        let chain = mine(&n, 640);
        give(&peer, &chain);
        drop(n);
        let path = w.dir.join("n").join("pow-blocks.jsonl");
        let kept: String = std::fs::read_to_string(&path).unwrap().lines().filter(|l| serde_json::from_str::<PowBlock>(l).unwrap().header.height != 300).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, kept).unwrap();
        let n = restart(&w, "n");
        assert_eq!(n.lock().unwrap().lost_bodies(16), vec![300]);
        assert_eq!(wallet_sync(&n), Err(503)); // an error, never a quiet gap
        let url = listen(&peer, false);
        let t = Instant::now();
        assert_eq!(restore_lost(&n, &[url]), 1);
        println!("HEAL block 300 back from a peer in {:.2?}", t.elapsed());
        assert!(n.lock().unwrap().lost_bodies(16).is_empty());
        let right = (0..5).filter(|_| wallet_sync(&n) == Ok(true)).count();
        println!("HEAL wallet syncs that end right afterwards: {right} of 5");
        assert_eq!(right, 5);
        drop(n);
        assert!(restart(&w, "n").lock().unwrap().lost_bodies(16).is_empty(), "the restored block is in the log");
    }

    // ------------------------------------------------------------ old blocks left in the log

    /// Old block bodies are read from the log, not held in memory: a node started again answers
    /// peers and wallets as before, a new node joins from it, and a line cut in the middle by a
    /// stop is dropped without losing the next block.
    #[test]
    fn old_bodies_are_served_from_the_log() {
        // the floor (the deepest reorg + 1), so that a short test chain has old blocks; every node
        // answers the same with any value, so the other tests are not affected
        std::env::set_var("QV_HOT_BLOCKS", "101");
        let w = World::new("cold");
        let n = w.node("n");
        let chain = mine(&n, 640);
        let same = |n: &Shared, why: &str| {
            let g = n.lock().unwrap();
            assert_eq!(g.chain.height() as usize, chain.len(), "{why}");
            for (i, b) in chain.iter().enumerate() {
                assert_eq!(g.chain.block_at(i as u64 + 1).as_deref(), Some(b), "{why}: block {}", i + 1);
            }
            assert!(g.chain.cold_bodies() >= 500, "{why}: {} old blocks are out of memory", g.chain.cold_bodies());
        };
        same(&n, "running");
        drop(n);
        let n = restart(&w, "n");
        same(&n, "started again");
        assert_eq!(wallet_sync(&n), Ok(true));

        let url = listen(&n, false);
        let first: Vec<PowBlock> = veylon_net::get_json(&url, "/p2p/pow/blocks?from=1&limit=200").unwrap();
        assert_eq!(first, chain[..200]);
        let heads: Vec<veylon_chain::prune::HeaderRec> = veylon_net::get_json(&url, "/p2p/pow/headers?from=1&limit=500").unwrap();
        assert_eq!(heads.len(), 500);
        assert!(heads.iter().zip(&chain).all(|(h, b)| h.header == b.header && !h.notes.is_empty()));
        let fresh = w.node("fresh");
        for _ in 0..10 {
            pull(&fresh, &Arc::new(MinerStats::default()), &url, head(&fresh).0);
            if head(&fresh) == head(&n) {
                break;
            }
        }
        assert_eq!(head(&fresh), head(&n), "a new node joins from it");

        // stopped while writing a line
        drop(n);
        let path = w.dir.join("n").join("pow-blocks.jsonl");
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        std::io::Write::write_all(&mut f, b"{\"header\":{\"height\":641,\"par").unwrap();
        drop(f);
        let n = restart(&w, "n");
        same(&n, "torn last line");
        let next = mine(&n, 1);
        drop(n);
        let n = restart(&w, "n");
        assert_eq!(head(&n).0, 641);
        assert_eq!(n.lock().unwrap().chain.block_at(641).as_deref(), Some(&next[0]));
        assert!(n.lock().unwrap().lost_bodies(16).is_empty());
    }
}
