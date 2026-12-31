//! Veylon Peer Mesh: Kademlia-style lookup over signed peer advertisements, eclipse defence
//! (who we connect to), misbehaviour score and rate limit, and the peer book file that can be
//! carried by hand (also as N-of-K shards). Nothing here touches consensus.
use crate::p2p::{net_group, PeerInfo, MAX_OUTBOUND, MAX_OUT_PER_GROUP};
use crate::seeds::{self, Ad};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use veylon_crypto::hash::hash;

/// Entries returned by one lookup step.
pub const K: usize = 16;
/// Parallel questions per lookup round.
pub const ALPHA: usize = 3;
pub const MAX_LOOKUP_QUERIES: usize = 24;
/// Outbound peers that one informant may have introduced.
pub const MAX_OUT_PER_VIA: usize = 4;
/// "dht" is anybody's word too: the public DHT lets a stranger list any address.
pub const GOSSIP_SOURCES: [&str; 4] = ["pex", "ad", "lan", "dht"];
pub const SEED_SOURCES: [&str; 6] = ["config", "builtin", "seedlist", "dns", "seed-url", "import"];
const BAN_AT: u32 = 100;
const BAN_MS: u64 = 3600 * 1000;
const RATE_PER_WINDOW: u32 = 60;
const RATE_WINDOW_MS: u64 = 10_000;

pub type NodeId = [u8; 20];

pub fn parse_id(text: &str) -> Option<NodeId> {
    hex::decode(text).ok()?.try_into().ok()
}

fn distance(a: &NodeId, b: &NodeId) -> NodeId {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Kademlia bucket: number of leading bits `id` shares with `own`.
pub fn bucket(own: &NodeId, id: &NodeId) -> usize {
    leading_zeros(&distance(own, id)) as usize
}

fn leading_zeros(b: &[u8]) -> u32 {
    let mut n = 0;
    for x in b {
        n += x.leading_zeros();
        if *x != 0 {
            break;
        }
    }
    n
}

/// Proof of work of a node identity: leading zero bits of a hash of its public key.
pub fn id_work(pk: &[u8]) -> u32 {
    leading_zeros(&hash("veylon.nodework.v1", &[pk]))
}

/// The `n` directory entries closest to `target` by XOR distance.
pub fn closest(dir: &BTreeMap<String, Ad>, target: &NodeId, n: usize) -> Vec<(String, Ad)> {
    let mut v: Vec<(NodeId, &String, &Ad)> = dir.iter().filter_map(|(id, a)| parse_id(id).map(|b| (distance(&b, target), id, a))).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.into_iter().take(n).map(|(_, id, a)| (id.clone(), a.clone())).collect()
}

/// The iterative lookup, free of networking so that it can be simulated with thousands of nodes.
/// `next` names the best nodes not asked yet, `ask` queries one and merges its answer.
/// Returns (found, nodes asked, rounds).
pub fn iterate(mut next: impl FnMut(&HashSet<String>) -> Vec<String>, mut ask: impl FnMut(&str), mut found: impl FnMut() -> bool) -> (bool, usize, usize) {
    let mut asked: HashSet<String> = HashSet::new();
    let (mut rounds, mut done) = (0, found());
    while asked.len() < MAX_LOOKUP_QUERIES && !done {
        let batch = next(&asked);
        if batch.is_empty() {
            break;
        }
        rounds += 1;
        for peer in batch.into_iter().take(ALPHA) {
            ask(&peer);
            asked.insert(peer);
        }
        done = found();
    }
    (done, asked.len(), rounds)
}

/// Which entry to drop from a full directory: from the most crowded bucket (so the directory keeps
/// nodes from all over the id space), the one with the least identity work, then the oldest.
pub fn eviction_victim(dir: &BTreeMap<String, Ad>, own: &NodeId) -> Option<String> {
    let mut buckets: BTreeMap<usize, Vec<(&String, &Ad)>> = BTreeMap::new();
    for (id, a) in dir {
        if let Some(b) = parse_id(id) {
            buckets.entry(bucket(own, &b)).or_default().push((id, a));
        }
    }
    let crowded = buckets.values().max_by_key(|v| v.len())?;
    crowded.iter().min_by_key(|(_, a)| (id_work(&hex::decode(&a.node_pk).unwrap_or_default()), a.ts_ms)).map(|(id, _)| (*id).clone())
}

/// Misbehaviour score and request rate per informant.
#[derive(Default)]
pub struct Guard {
    score: HashMap<String, (u32, u64)>,
    rate: HashMap<String, (u64, u32)>,
}

impl Guard {
    /// Add penalty points; returns true when this caused a ban.
    pub fn penalize(&mut self, who: &str, points: u32, now: u64) -> bool {
        if matches!(who, "" | "operator" | "disk" | "builtin" | "seedlist") {
            return false;
        }
        if self.score.len() >= 4096 {
            self.score.retain(|_, v| v.1 > now);
        }
        let e = self.score.entry(who.to_string()).or_default();
        if e.1 > now {
            return false;
        }
        e.0 += points;
        if e.0 >= BAN_AT {
            *e = (0, now + BAN_MS);
            return true;
        }
        false
    }

    pub fn banned(&self, who: &str, now: u64) -> bool {
        self.score.get(who).is_some_and(|v| v.1 > now)
    }

    pub fn banned_count(&self, now: u64) -> usize {
        self.score.values().filter(|v| v.1 > now).count()
    }

    /// Fixed window limit for lookup and store requests.
    pub fn allow(&mut self, who: &str, now: u64) -> bool {
        self.allow_up_to(who, now, RATE_PER_WINDOW)
    }

    /// The same window with another ceiling (use a distinct `who` prefix per kind of request).
    pub fn allow_up_to(&mut self, who: &str, now: u64, max: u32) -> bool {
        if self.rate.len() >= 4096 {
            self.rate.retain(|_, v| v.0 + RATE_WINDOW_MS > now);
            if self.rate.len() >= 4096 {
                return false;
            }
        }
        let e = self.rate.entry(who.to_string()).or_insert((now, 0));
        if e.0 + RATE_WINDOW_MS <= now {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 <= max
    }
}

/// Wait before dialling an address that failed `fails` (>= 3) times in a row. Without any peer the
/// operator's peers and the bootstrap seeds are retried after 5, 10, 20, then every 40 seconds.
fn backoff_ms(p: &PeerInfo, alone: bool) -> u64 {
    let entry_point = p.source == "manual" || p.source == "node" || SEED_SOURCES.contains(&p.source.as_str());
    if alone && entry_point {
        5_000u64 << p.fails.saturating_sub(3).min(3)
    } else {
        60_000 * (p.fails.min(30) as u64)
    }
}

fn group_limit(group: &str) -> usize {
    // every onion / i2p name is one group: names are free to make, so they share a bounded share
    if group == "onion" || group == "i2p" {
        MAX_OUTBOUND / 2
    } else {
        MAX_OUT_PER_GROUP
    }
}

/// Tesseract peering: every node sits on one of the 16 corners of a 4D cube, taken from its own
/// permanent id, and looks for one peer along each of the 4 edges. Honest nodes then always form a
/// connected lattice (at most 4 hops between corners) with no node more important than another.
pub fn vertex(node_address: &str) -> Option<u8> {
    node_address.chars().next()?.to_digit(16).map(|d| d as u8)
}

/// How many of the 4 edges from our corner have a peer.
pub fn edges_covered(mine: u8, peers: impl Iterator<Item = u8>) -> u32 {
    let mut seen = 0u16;
    for v in peers.filter(|v| (v ^ mine).count_ones() == 1) {
        seen |= 1 << v;
    }
    seen.count_ones()
}

#[cfg(test)]
pub fn pick_outbound(book: &BTreeMap<String, PeerInfo>, now: u64, skip: &dyn Fn(&PeerInfo) -> bool, rand: &mut dyn FnMut() -> u64) -> Option<String> {
    pick_outbound_on(book, now, skip, rand, None)
}

/// The next address to fill an empty outbound slot: operator's peers, anchors of the last run,
/// proven entries, then untried ones; never too many from one network group or one informant.
pub fn pick_outbound_on(book: &BTreeMap<String, PeerInfo>, now: u64, skip: &dyn Fn(&PeerInfo) -> bool, rand: &mut dyn FnMut() -> u64, mine: Option<u8>) -> Option<String> {
    // the lattice shapes only the first half of the slots and only among peers that have answered
    // before: corners are cheap to grind, so the other half stays random against eclipse attempts
    let shaping = book.values().filter(|p| p.outbound).count() < MAX_OUTBOUND / 2;
    let covered: Vec<u8> = book.values().filter(|p| p.outbound).filter_map(|p| vertex(&p.node_address)).collect();
    let fills_edge = |p: &PeerInfo| {
        shaping && p.last_ok_ms > 0 && mine.zip(vertex(&p.node_address)).is_some_and(|(me, v)| (me ^ v).count_ones() == 1 && !covered.contains(&v))
    };
    let mut groups: BTreeMap<String, usize> = BTreeMap::new();
    let mut vias: BTreeMap<&str, usize> = BTreeMap::new();
    for p in book.values().filter(|p| p.outbound) {
        *groups.entry(net_group(&p.addr)).or_default() += 1;
        if GOSSIP_SOURCES.contains(&p.source.as_str()) {
            *vias.entry(p.via.as_str()).or_default() += 1;
        }
    }
    // a node with no working peer must not sit out a long back-off on its way back to the network
    let alone = !book.values().any(|p| p.outbound && p.up);
    let mut best: Option<(u64, &PeerInfo)> = None;
    for p in book.values() {
        if p.outbound || p.addr.starts_with("nat://") || skip(p) {
            continue;
        }
        // back off from addresses that keep failing
        if p.fails >= 3 && now.saturating_sub(p.last_seen_ms) <= backoff_ms(p, alone) {
            continue;
        }
        let group = net_group(&p.addr);
        if groups.get(&group).copied().unwrap_or(0) >= group_limit(&group) {
            continue;
        }
        if GOSSIP_SOURCES.contains(&p.source.as_str()) && vias.get(p.via.as_str()).copied().unwrap_or(0) >= MAX_OUT_PER_VIA {
            continue;
        }
        let seed = SEED_SOURCES.contains(&p.source.as_str());
        let rank: u64 = match (p.source == "manual" || p.source == "node", p.anchor, p.last_ok_ms > 0, seed) {
            (true, ..) => 0,
            _ if p.promoted => 1,
            (_, true, true, _) => 1,
            (_, _, true, false) => 2,
            (_, _, true, true) => 3,
            (_, _, false, true) => 4,
            _ => 5,
        };
        let key = (rank << 60) | (u64::from(!fills_edge(p)) << 59) | (rand() >> 5);
        if best.map(|b| key < b.0).unwrap_or(true) {
            best = Some((key, p));
        }
    }
    best.map(|b| b.1.addr.clone())
}

pub const BOOK_FORMAT: &str = "veylon-peerbook-1";

/// A peer list carried by hand (file, USB stick, shards). Advertisements prove themselves; bare
/// addresses are only hints.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerBook {
    pub format: String,
    pub genesis_hash: String,
    pub exported_ms: u64,
    #[serde(default)]
    pub ads: Vec<Ad>,
    #[serde(default)]
    pub peers: Vec<String>,
}

const MAX_BOOK_FILE: usize = 4 * 1024 * 1024;
const MAX_BOOK_PEERS: usize = 256;

pub fn parse_book(bytes: &[u8], genesis_hex: &str) -> Result<PeerBook, String> {
    if bytes.len() > MAX_BOOK_FILE {
        return Err("peer book is too large".into());
    }
    let mut b: PeerBook = serde_json::from_slice(bytes).map_err(|e| format!("peer book: {e}"))?;
    if b.format != BOOK_FORMAT {
        return Err("not a Veylon peer book".into());
    }
    if b.genesis_hash != genesis_hex {
        return Err("peer book is for another network (genesis mismatch)".into());
    }
    b.peers.retain(|a| seeds::valid_address(a));
    b.peers.truncate(MAX_BOOK_PEERS);
    b.ads.truncate(512);
    Ok(b)
}

/// Write `book` as `total` shard files of which any `data` rebuild it.
pub fn write_shards(dir: &std::path::Path, book: &PeerBook, data: usize, total: usize) -> Result<(), String> {
    let payload = serde_json::to_vec(book).map_err(|e| e.to_string())?;
    let label = format!("veylon-peerbook/{}/{}", book.genesis_hash.get(..12).unwrap_or(&book.genesis_hash), book.exported_ms);
    let (manifest, shards) = veylon_storage::encode(&label, &payload, data, total).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("manifest.json"), serde_json::to_vec(&manifest).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    for (i, s) in shards.iter().enumerate() {
        std::fs::write(dir.join(format!("shard-{i}.bin")), s).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Rebuild the peer book bytes from whatever shard files are left in `dir`.
pub fn read_shards(dir: &std::path::Path) -> Result<Vec<u8>, String> {
    let text = std::fs::read(dir.join("manifest.json")).map_err(|e| format!("manifest.json: {e}"))?;
    let manifest: veylon_storage::Manifest = serde_json::from_slice(&text).map_err(|e| format!("manifest.json: {e}"))?;
    if manifest.total_shards > 255 {
        return Err("bad manifest".into());
    }
    let shards = (0..manifest.total_shards).map(|i| std::fs::read(dir.join(format!("shard-{i}.bin"))).ok()).collect();
    veylon_storage::reconstruct(&manifest, shards).map(|r| r.0).map_err(|e| e.to_string())
}

pub fn genesis_hex(cfg: &crate::pownode::PowConfig) -> Result<String, String> {
    let bytes = std::fs::read(&cfg.genesis).map_err(|e| format!("{}: {e}", cfg.genesis.display()))?;
    let g: veylon_types::Genesis = serde_json::from_slice(&bytes).map_err(|e| format!("genesis: {e}"))?;
    Ok(veylon_crypto::hash::to_hex(&g.hash()))
}

/// What a node (running or not) has on disk: unexpired signed advertisements and the addresses it
/// has really talked to.
pub fn export_from_disk(cfg: &crate::pownode::PowConfig) -> Result<PeerBook, String> {
    let genesis_hex = genesis_hex(cfg)?;
    let now = crate::genesis_builder::now_ms();
    let read = |name: &str| std::fs::read(cfg.data_dir.join(name)).unwrap_or_default();
    let mut ads: Vec<Ad> = serde_json::from_slice(&read("nodes.json")).unwrap_or_default();
    let identity = cfg.data_dir.join("node_identity.key");
    let external = cfg.external();
    if identity.exists() && seeds::valid_address(&external) && !seeds::is_private(&external) {
        let key = veylon_crypto::mldsa::SigningKey::from_seed(&crate::config::read_seed(&identity)?);
        ads.push(seeds::make_ad_with(&key, &external, &cfg.alt_addresses, &genesis_hex, 0, now));
    }
    ads.retain(|a| seeds::verify_ad(a, &genesis_hex, now).is_ok());
    let known: Vec<PeerInfo> = serde_json::from_slice(&read("peers.dat")).unwrap_or_default();
    let mut peers: Vec<String> = known.into_iter().filter(|p| p.last_ok_ms > 0).map(|p| p.addr).filter(|a| seeds::valid_address(a)).collect();
    peers.extend(cfg.add_peers.iter().filter(|a| seeds::valid_address(a)).cloned());
    peers.sort();
    peers.dedup();
    peers.truncate(MAX_BOOK_PEERS);
    Ok(PeerBook { format: BOOK_FORMAT.into(), genesis_hash: genesis_hex, exported_ms: now, ads, peers })
}

/// Create the node identity with at least `bits` of work. An existing key is never replaced.
pub fn grind_identity(data_dir: &std::path::Path, bits: u32) -> Result<(), String> {
    if bits > 24 {
        return Err("--identity-work is limited to 24 bits".into());
    }
    let path = data_dir.join("node_identity.key");
    if path.exists() {
        println!("node identity already exists; keeping it");
        return Ok(());
    }
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let started = std::time::Instant::now();
    let mut tries = 0u64;
    loop {
        let seed = veylon_crypto::hash::random32();
        tries += 1;
        let work = id_work(&veylon_crypto::mldsa::SigningKey::from_seed(&seed).public_key());
        if work >= bits {
            std::fs::write(&path, veylon_crypto::hash::to_hex(&seed)).map_err(|e| e.to_string())?;
            println!("node identity: {work} bits of work after {tries} keys in {:.1} s", started.elapsed().as_secs_f64());
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tesseract_edges_are_filled_first_but_not_every_slot() {
        let peer = |i: u8, v: u8| {
            let addr = format!("ws://{}.{}.0.1:9546/p2p/ws", 20 + i, i);
            (addr.clone(), PeerInfo { addr, node_address: format!("{v:x}{i:039}"), source: "peer".into(), via: format!("v{i}"), last_ok_ms: 1, ..Default::default() })
        };
        // our corner is 0: corners 1, 2, 4, 8 are neighbours, 15 is the far corner
        let mut book: BTreeMap<String, PeerInfo> = [peer(1, 15), peer(2, 15), peer(3, 15), peer(4, 1), peer(5, 2), peer(6, 4), peer(7, 8), peer(8, 15)].into_iter().collect();
        let mut n = 0u64;
        let mut rand = move || {
            n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            n
        };
        for _ in 0..4 {
            let a = pick_outbound_on(&book, 1_000_000, &|_| false, &mut rand, Some(0)).unwrap();
            book.get_mut(&a).unwrap().outbound = true;
        }
        let vs = || book.values().filter(|p| p.outbound).filter_map(|p| vertex(&p.node_address));
        assert_eq!(edges_covered(0, vs()), 4);
        assert_eq!(vertex("a3"), Some(10));
        assert_eq!(vertex(""), None);
    }
    use super::*;
    use veylon_crypto::mldsa::SigningKey;

    fn peer(addr: &str, source: &str, via: &str) -> (String, PeerInfo) {
        (addr.to_string(), PeerInfo { addr: addr.into(), source: source.into(), via: via.into(), ..Default::default() })
    }

    fn fill(book: &mut BTreeMap<String, PeerInfo>, seed: u64) -> Vec<String> {
        let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
        let mut rand = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut out = vec![];
        while out.len() < MAX_OUTBOUND {
            let Some(a) = pick_outbound(book, 1_000_000, &|_| false, &mut rand) else { break };
            book.get_mut(&a).unwrap().outbound = true;
            out.push(a);
        }
        out
    }

    /// A node that lost its only seed tries it again within seconds; with another working peer the
    /// long back-off stays.
    #[test]
    fn lost_seed_is_redialled_quickly_when_alone() {
        let seed = "http://127.0.0.1:9700";
        let mut book: BTreeMap<String, PeerInfo> = [peer(seed, "config", "")].into_iter().collect();
        let pick = |book: &BTreeMap<String, PeerInfo>, now| pick_outbound(book, now, &|_| false, &mut || 1);
        let t0 = 10_000_000;
        for (fails, wait) in [(3, 5_000), (4, 10_000), (6, 40_000), (500, 40_000)] {
            let p = book.get_mut(seed).unwrap();
            (p.fails, p.last_seen_ms) = (fails, t0);
            assert_eq!(pick(&book, t0 + wait), None, "fails {fails}");
            assert_eq!(pick(&book, t0 + wait + 1).as_deref(), Some(seed), "fails {fails}");
        }
        let (addr, mut other) = peer("ws://9.9.1.1:9546/p2p/ws", "pex", "x");
        (other.outbound, other.up) = (true, true);
        book.insert(addr, other);
        book.get_mut(seed).unwrap().fails = 4;
        assert_eq!(pick(&book, t0 + 200_000), None);
    }

    /// Eclipse simulation. Prints the measured share of attacker slots (cargo test -- --nocapture).
    #[test]
    fn eclipse_simulation() {
        let honest: Vec<(String, PeerInfo)> = (0..12).map(|i| peer(&format!("ws://{}.{}.1.1:9546/p2p/ws", 20 + i, i), "pex", &format!("honest-{}", i % 4))).collect();
        let attack = |name: &str, addr: &dyn Fn(usize) -> String, via: &dyn Fn(usize) -> String| {
            let (mut worst, mut sum, rounds) = (0, 0, 500u64);
            for round in 0..rounds {
                let mut book: BTreeMap<String, PeerInfo> = honest.iter().cloned().collect();
                book.extend((0..2000).map(|i| peer(&addr(i), "pex", &via(i))));
                let got = fill(&mut book, round + 1);
                let bad = got.iter().filter(|a| !honest.iter().any(|h| &h.0 == *a)).count();
                worst = worst.max(bad);
                sum += bad;
            }
            println!("eclipse sim [{name}]: 2000 attacker addresses vs 12 honest, {rounds} runs: attacker outbound slots average {:.2}, worst {worst} of {MAX_OUTBOUND}", sum as f64 / rounds as f64);
            worst
        };
        let one_net = attack("one /16, one informant", &|i| format!("ws://66.6.{}.{}:9546/p2p/ws", i / 250, i % 250), &|_| "evil".into());
        assert!(one_net <= MAX_OUT_PER_GROUP, "{one_net}");
        let one_informant = attack("many networks, one informant", &|i| format!("ws://{}.{}.7.7:9546/p2p/ws", 100 + i / 200, i % 200), &|_| "evil".into());
        assert!(one_informant <= MAX_OUT_PER_VIA, "{one_informant}");
        // the honest limit of this defence: many networks AND many informants is a real Sybil attack
        attack("many networks, many informants", &|i| format!("ws://{}.{}.7.7:9546/p2p/ws", 100 + i / 200, i % 200), &|i| format!("evil-{i}"));
        // the same worst case when the node still has 2 anchors and 1 built-in seed: those go first
        let mut worst = 0;
        for round in 0..500u64 {
            let mut book: BTreeMap<String, PeerInfo> = (0..2000).map(|i| peer(&format!("ws://{}.{}.7.7:1/p2p/ws", 100 + i / 200, i % 200), "pex", &format!("e{i}"))).collect();
            for n in 0..2 {
                let (a, mut p) = peer(&format!("ws://{}.9.9.9:1/p2p/ws", 30 + n), "pex", "old");
                (p.anchor, p.last_ok_ms) = (true, 1);
                book.insert(a, p);
            }
            let (a, p) = peer("ws://40.9.9.9:1/p2p/ws", "builtin", "");
            book.insert(a, p);
            worst = worst.max(fill(&mut book, round + 1).iter().filter(|a| a.ends_with("7.7:1/p2p/ws")).count());
        }
        println!("eclipse sim [many networks, many informants, 2 anchors + 1 built-in seed]: attacker outbound slots worst {worst} of {MAX_OUTBOUND}");
        assert_eq!(worst, MAX_OUTBOUND - 3);
        // an anchor from the last run is taken before any of the flood
        let mut book: BTreeMap<String, PeerInfo> = (0..2000).map(|i| peer(&format!("ws://{}.{}.7.7:1/p2p/ws", 100 + i / 200, i % 200), "pex", &format!("e{i}"))).collect();
        let (a, mut p) = peer("ws://9.9.9.9:1/p2p/ws", "pex", "old");
        (p.anchor, p.last_ok_ms) = (true, 1);
        book.insert(a.clone(), p);
        assert_eq!(fill(&mut book, 7)[0], a);
    }

    #[test]
    fn distance_lookup_and_eviction() {
        let now = 1_000_000_000_000;
        let dir: BTreeMap<String, Ad> = (1u8..=40)
            .map(|i| {
                let k = SigningKey::from_seed(&[i; 32]);
                (seeds::node_address_id(&k.public_key()), seeds::make_ad(&k, &format!("ws://11.{i}.0.1:1/p2p/ws"), "aa", 0, now))
            })
            .collect();
        let target = parse_id(dir.keys().nth(7).unwrap()).unwrap();
        let near = closest(&dir, &target, K);
        assert_eq!(near.len(), K);
        assert_eq!(near[0].0, *dir.keys().nth(7).unwrap());
        assert!(near.windows(2).all(|w| distance(&parse_id(&w[0].0).unwrap(), &target) < distance(&parse_id(&w[1].0).unwrap(), &target)));
        let own = [0u8; 20];
        let victim = eviction_victim(&dir, &own).unwrap();
        assert_eq!(bucket(&own, &parse_id(&victim).unwrap()), 0, "half of all ids share no leading bit");
    }

    /// SIMULATION (not a live network): 2000 nodes that each keep a few contacts per Kademlia
    /// bucket. Prints how many questions a lookup needs.
    #[test]
    fn lookup_simulation() {
        const N: usize = 2000;
        const PER_BUCKET: usize = 8;
        let id = |i: usize| -> NodeId { hash("sim", &[&(i as u64).to_le_bytes()])[..20].try_into().unwrap() };
        let ids: Vec<NodeId> = (0..N).map(id).collect();
        let tables: Vec<Vec<usize>> = (0..N)
            .map(|me| {
                let mut used: BTreeMap<usize, usize> = BTreeMap::new();
                let step = 2 * me + 1;
                (0..N).map(|k| (k * 7919 + step) % N).filter(|&o| o != me && {
                    let n = used.entry(bucket(&ids[me], &ids[o])).or_default();
                    *n += 1;
                    *n <= PER_BUCKET
                }).collect()
            })
            .collect();
        let near = |of: &mut Vec<usize>, t: &NodeId| {
            of.sort_by_key(|&o| distance(&ids[o], t));
            of.truncate(K);
        };
        let (mut ok, mut asked_sum, mut asked_max, mut rounds_max, runs) = (0, 0, 0, 0, 500);
        for run in 0..runs {
            let (start, goal) = ((run * 37) % N, (run * 911 + 1234) % N);
            let target = ids[goal];
            let known = std::cell::RefCell::new(tables[start].clone());
            let (found, asked, rounds) = iterate(
                |done| {
                    let mut v = known.borrow().clone();
                    near(&mut v, &target);
                    v.into_iter().map(|o| o.to_string()).filter(|a| !done.contains(a)).take(ALPHA).collect()
                },
                |peer| {
                    let mut v = tables[peer.parse::<usize>().unwrap()].clone();
                    near(&mut v, &target);
                    let mut k = known.borrow_mut();
                    for o in v {
                        if !k.contains(&o) {
                            k.push(o);
                        }
                    }
                },
                || known.borrow().contains(&goal),
            );
            ok += found as usize;
            asked_sum += asked;
            asked_max = asked_max.max(asked);
            rounds_max = rounds_max.max(rounds);
        }
        println!("dht sim: {N} nodes, {runs} lookups: found {ok}, questions average {:.2}, max {asked_max}, rounds max {rounds_max}", asked_sum as f64 / runs as f64);
        assert!(ok * 100 >= runs * 99, "{ok}/{runs}");
    }

    #[test]
    fn ban_and_rate_limit() {
        let mut g = Guard::default();
        assert!(!g.penalize("peer-a", 50, 10));
        assert!(g.penalize("peer-a", 50, 10));
        assert!(g.banned("peer-a", 11) && !g.banned("peer-b", 11));
        assert!(!g.banned("peer-a", 10 + BAN_MS + 1));
        assert!(!g.penalize("operator", 500, 10));
        assert_eq!((0..100).filter(|_| g.allow("x", 5)).count(), RATE_PER_WINDOW as usize);
        assert!(g.allow("x", 5 + RATE_WINDOW_MS));
    }

    #[test]
    fn peer_book_survives_lost_shards() {
        let dir = std::env::temp_dir().join(format!("veylon-book-{}", std::process::id()));
        let k = SigningKey::from_seed(&[9; 32]);
        let book = PeerBook { format: BOOK_FORMAT.into(), genesis_hash: "aabbccddeeff00".into(), exported_ms: 5, ads: vec![seeds::make_ad(&k, "wss://a.example/p2p/ws", "aabbccddeeff00", 1, 5)], peers: vec!["wss://b.example/p2p/ws".into(), "file:///x".into()] };
        write_shards(&dir, &book, 3, 8).unwrap();
        for i in [0, 1, 4, 5, 7] {
            std::fs::remove_file(dir.join(format!("shard-{i}.bin"))).unwrap();
        }
        let got = parse_book(&read_shards(&dir).unwrap(), "aabbccddeeff00").unwrap();
        assert_eq!((got.ads.len(), got.peers.len()), (1, 1), "3 of 8 shards rebuild the book; bad address dropped");
        std::fs::remove_file(dir.join("shard-2.bin")).unwrap();
        assert!(read_shards(&dir).is_err(), "2 of 8 are not enough");
        assert!(parse_book(b"{\"format\":\"veylon-peerbook-1\",\"genesis_hash\":\"bb\",\"exported_ms\":1}", "aa").unwrap_err().contains("genesis"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
