//! P2P layer: gossip (flooding with de-duplication), peer discovery via bootnodes + peer exchange,
//! block sync for late-joining / restarted (stateless) nodes.
//! Transports (see veylon-net): `tcp://ip:port` (HTTP over TCP), `ws://…` / `wss://…/p2p/ws` (WebSocket,
//! works behind HTTPS-only PaaS), and `nat://name` for nodes that can only dial out (reached over the
//! connection they opened). Every hello is signed with the node's ML-DSA-65 identity key.
//! `pq://[node_id@]ip:port` is the post-quantum encrypted transport (T4a: ML-KEM-768 + ML-DSA-65 +
//! BLAKE3 + ChaCha20-Poly1305, see veylon_net::pq); it shares the node's port with HTTP/WebSocket.
//! Finding the first peer (see seeds.rs): own address book first, then manual peers, built-in
//! bootnodes, the signed seed list, DNS seeds and plain seed lists; after that signed peer
//! advertisements and peer exchange. No single host is required.
use crate::mesh::{self, Guard, PeerBook, GOSSIP_SOURCES, SEED_SOURCES};
use crate::seeds::{self, Ad, Bootnode, SeedList, SignedList};
use crate::engine::{log, Engine, P2pMsg};
use crate::genesis_builder::now_ms;
use veylon_crypto::hash::{from_hex32, to_hex, H256};
use veylon_net::{get_json, post_json, request, serve, Request, Response};
use veylon_types::Block;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerInfo {
    pub addr: String,
    pub name: String,
    pub role: String,
    pub height: u64,
    pub view: u64,
    pub protocol_version: u32,
    pub peers: usize,
    pub last_seen_ms: u64,
    pub up: bool,
    #[serde(default)]
    pub node_id: String,
    /// permanent address id, set only after this address proved it holds that key
    #[serde(default)]
    pub node_address: String,
    /// mesh mode: we chose this peer as one of our (<= 8) outbound connections
    #[serde(default)]
    pub outbound: bool,
    /// mesh mode: this peer connected to us / talks to us (inbound slot)
    #[serde(default)]
    pub inbound: bool,
    #[serde(default)]
    pub fails: u32,
    /// last successful signed hello with this address (peer database freshness)
    #[serde(default)]
    pub last_ok_ms: u64,
    #[serde(default)]
    pub since_ms: u64,
    /// how we first heard of it: manual | config | builtin | seedlist | dns | seed-url | ad | pex | lan | inbound
    #[serde(default)]
    pub source: String,
    /// who told us (limits how much one peer can put into the book)
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub first_seen_ms: u64,
    #[serde(default)]
    pub successes: u32,
    #[serde(default)]
    pub caps: u32,
    /// long-lived outbound peer, tried first after a restart
    #[serde(default)]
    pub anchor: bool,
    /// we watched it long enough ourselves (Node Trust Protocol)
    #[serde(default)]
    pub promoted: bool,
}

/// Bootstrap sources of this node (set once before start_discovery).
#[derive(Default)]
pub struct Discovery {
    pub builtin: Vec<Bootnode>,
    pub manual: Vec<String>,
    /// permanent node addresses the operator wants to stay connected to
    pub wanted: Vec<String>,
    pub dns_seeds: Vec<String>,
    pub dns_port: u16,
    /// signed seed list mirrors; empty or remote_list = false: no remote updates
    pub list_urls: Vec<String>,
    pub remote_list: bool,
    pub keys: Vec<Vec<u8>>,
    pub list_path: Option<std::path::PathBuf>,
    pub list: Option<(SignedList, SeedList)>,
    /// highest seed list version ever accepted (rollback protection)
    pub floor: u64,
    /// test networks: LAN / loopback addresses may come from strangers
    pub allow_private: bool,
    /// address -> node id the operator said must answer there
    pub expected: BTreeMap<String, String>,
}

const MAX_UNVERIFIED: usize = 512;
const MAX_UNVERIFIED_PER_VIA: usize = 128;
const MAX_ADS: usize = 512;
const MAX_ADS_PER_GROUP: usize = 16;
const ADS_PER_REPLY: usize = 32;
/// An advertisement nobody can vouch for is passed on only this long after its owner signed it.
const AD_SHARE_MAX_AGE_MS: u64 = 30 * 60 * 1000;
const BOOK_KEEP_OK_MS: u64 = 30 * 24 * 3600 * 1000;
const BOOK_KEEP_NEW_MS: u64 = 3 * 24 * 3600 * 1000;

pub struct Net {
    /// how others reach this node; changes when a door opens or the address moves
    me: std::sync::RwLock<String>,
    pub identity: veylon_crypto::mldsa::SigningKey,
    pub node_id: String,
    pub name: String,
    pub genesis_hex: String,
    pub bootnodes: Vec<String>,
    pub peers: Mutex<BTreeMap<String, PeerInfo>>,
    seen: Mutex<(HashSet<H256>, VecDeque<H256>)>,
    /// persisted peer book (survives restarts and the loss of every bootnode)
    pub book_path: Mutex<Option<std::path::PathBuf>>,
    /// HTTPS seed lists (JSON with "endpoints" and/or "peers"): hints only, never required
    pub seed_urls: Mutex<Vec<String>>,
    pub seed_peers: Mutex<Vec<String>>,
    /// Bitcoin-style mesh (PoW nodes): <= MAX_OUTBOUND chosen outbound peers with network-group
    /// diversity + inbound slots; gossip only to the active set. Off = legacy flood-to-all (v1 PoS).
    pub mesh: std::sync::atomic::AtomicBool,
    pub disc: Mutex<Discovery>,
    /// directory: newest verified advertisement of every public node, by permanent node id
    pub ads: Mutex<BTreeMap<String, Ad>>,
    /// node ids reached over an encrypted `ws://` link since the start (see [`link_verdict`])
    pq_reached: Mutex<HashSet<String>>,
    /// local chain height, for our own advertisement
    pub height: AtomicU64,
    pub rejected_ads: AtomicU64,
    pub rejected_lists: AtomicU64,
    pub started: Instant,
    /// (milliseconds after start, address, source) of the first peer that answered
    pub first_peer: Mutex<Option<(u64, String, String)>>,
    own_ad: Mutex<Option<Ad>>,
    /// other ways to reach this node (put into our advertisement)
    pub alt_addrs: Mutex<Vec<String>>,
    pub guard: Mutex<Guard>,
    /// (lookups done, lookups that found their target, questions asked)
    pub dht_stats: [AtomicU64; 3],
    /// Other addresses that turned out to reach this very node (its own public domain, a tunnel).
    own_aliases: Mutex<HashSet<String>>,
    /// first-hand reputation of other nodes (see trust.rs)
    pub trust: Mutex<crate::trust::Store>,
    pub mainnet: std::sync::atomic::AtomicBool,
    /// sender keys seen in gossip, for references (see `veylon_net::wire`)
    pub wire_keys: Mutex<veylon_net::wire::KeyCache>,
    /// how long a key must be known before it goes as a reference, in milliseconds
    pub wire_settle_ms: AtomicU64,
    /// peers that said they read the binary encoding
    wire_peers: Mutex<HashSet<String>>,
}

pub const MAX_PEERS: usize = 256;
/// address database size (peers.dat)
pub const MAX_BOOK: usize = 2048;
pub const MAX_OUTBOUND: usize = 8;
pub const MAX_INBOUND: usize = 117;
pub const MAX_OUT_PER_GROUP: usize = 2;
const INBOUND_FRESH_MS: u64 = 90_000;

/// Network group used for outbound diversity: IPv4 /16, or the last two DNS labels of a host name
/// (same hosting provider / operator domain). Loopback / private test addresses are their own group.
pub fn net_group(addr: &str) -> String {
    // a node reached through a relay shares the relay's network
    if let Some((_, inner)) = seeds::relay_parts(addr) {
        return net_group(inner);
    }
    let rest = addr.split("://").nth(1).unwrap_or(addr);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let host = rest.split(['/', ':']).next().unwrap_or(rest).to_ascii_lowercase();
    if is_local(addr) {
        return addr.to_string();
    }
    let parts: Vec<&str> = host.split('.').collect();
    // hidden-service names cost nothing, so all of them share one diversity group
    if let Some(overlay @ ("onion" | "i2p")) = parts.last().copied() {
        return overlay.to_string();
    }
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return format!("ip4:{}.{}", parts[0], parts[1]);
    }
    if parts.len() >= 2 {
        return format!("dns:{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    }
    format!("dns:{host}")
}

pub(crate) fn rand_u64() -> u64 {
    u64::from_le_bytes(veylon_crypto::hash::random32()[..8].try_into().unwrap())
}

#[derive(Serialize, Deserialize)]
struct Hello {
    from: String,
    name: String,
    genesis_hash: String,
    #[serde(default)]
    ts_ms: u64,
    #[serde(default)]
    node_pk: String,
    #[serde(default)]
    sig: String,
    #[serde(default)]
    ad: Option<Ad>,
}

#[derive(Serialize, Deserialize)]
struct HelloResp {
    name: String,
    genesis_hash: String,
    peers: Vec<String>,
    #[serde(default)]
    node_pk: String,
    #[serde(default)]
    sig: String,
    #[serde(default)]
    ad: Option<Ad>,
}

fn hello_msg(h: &Hello) -> H256 {
    veylon_crypto::hash::hash("veylon.p2p.hello.v1", &[h.genesis_hash.as_bytes(), h.from.as_bytes(), h.name.as_bytes(), &h.ts_ms.to_le_bytes()])
}
fn hello_resp_msg(r: &HelloResp, hello_sig: &str) -> H256 {
    let peers = r.peers.join(",");
    veylon_crypto::hash::hash("veylon.p2p.hello-resp.v1", &[r.genesis_hash.as_bytes(), r.name.as_bytes(), peers.as_bytes(), hello_sig.as_bytes()])
}
fn verify_hex_sig(pk_hex: &str, msg: &H256, sig_hex: &str) -> bool {
    match (hex::decode(pk_hex), hex::decode(sig_hex)) {
        (Ok(pk), Ok(sig)) => veylon_crypto::mldsa::verify(&pk, msg, &sig),
        _ => false,
    }
}
/// pq://<node_id>@host:port -> pq://host:port (other schemes unchanged).
pub fn strip_pin(addr: &str) -> String {
    match addr.strip_prefix("pq://").and_then(|r| r.split_once('@')) {
        Some((_, hp)) => format!("pq://{hp}"),
        None => addr.to_string(),
    }
}

/// Loopback / private addresses are only shared with peers that are themselves local.
fn is_local(a: &str) -> bool {
    seeds::is_private(a)
}

/// True for `…[v6]:port…` when no interface of this computer holds that address any more (the
/// provider changed the prefix, or IPv6 went away). Such an address is a dead door.
fn v6_gone(addr: &str) -> bool {
    let ip = addr.split_once('[').and_then(|(_, r)| r.split_once(']')).and_then(|(h, _)| h.parse::<std::net::Ipv6Addr>().ok());
    ip.is_some_and(|ip| std::net::UdpSocket::bind((ip, 0)).is_err())
}

/// Connection registry key of a node behind NAT that keeps a connection open to us.
pub fn relay_key(node_id: &str) -> String {
    format!("relay-id:{node_id}")
}

pub fn node_id_of(pk_hex: &str) -> String {
    let pk = hex::decode(pk_hex).unwrap_or_default();
    to_hex(&veylon_crypto::hash::hash("veylon.nodeid.v0", &[&pk]))[..16].to_string()
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    from: String,
    msg: P2pMsg,
}

pub type Shared = Arc<Mutex<Engine>>;

impl Net {
    pub fn new(me: String, name: String, genesis_hex: String, bootnodes: Vec<String>, identity_seed: [u8; 32]) -> Arc<Net> {
        let identity = veylon_crypto::mldsa::SigningKey::from_seed(&identity_seed);
        let node_id = node_id_of(&hex::encode(identity.public_key()));
        Arc::new(Net {
            me: std::sync::RwLock::new(me),
            identity,
            node_id,
            name,
            genesis_hex,
            bootnodes,
            peers: Mutex::new(BTreeMap::new()),
            seen: Mutex::new((HashSet::new(), VecDeque::new())),
            book_path: Mutex::new(None),
            seed_urls: Mutex::new(vec![]),
            seed_peers: Mutex::new(vec![]),
            mesh: std::sync::atomic::AtomicBool::new(false),
            disc: Mutex::new(Discovery::default()),
            ads: Mutex::new(BTreeMap::new()),
            pq_reached: Mutex::new(HashSet::new()),
            height: AtomicU64::new(0),
            rejected_ads: AtomicU64::new(0),
            rejected_lists: AtomicU64::new(0),
            started: Instant::now(),
            first_peer: Mutex::new(None),
            own_ad: Mutex::new(None),
            alt_addrs: Mutex::new(vec![]),
            own_aliases: Mutex::new(HashSet::new()),
            guard: Mutex::new(Guard::default()),
            dht_stats: Default::default(),
            trust: Default::default(),
            mainnet: std::sync::atomic::AtomicBool::new(true),
            wire_keys: Default::default(),
            wire_settle_ms: AtomicU64::new(veylon_net::wire::KEY_SETTLE.as_millis() as u64),
            wire_peers: Default::default(),
        })
    }

    /// The address this node gives out for itself. One that this computer no longer holds is never
    /// given out: the node then counts as behind NAT until the address is back.
    pub fn me(&self) -> String {
        let me = self.me.read().unwrap().clone();
        if v6_gone(&me) {
            return format!("nat://{}", self.name);
        }
        me
    }

    pub fn set_me(&self, url: String) {
        *self.me.write().unwrap() = url;
        *self.own_ad.lock().unwrap() = None;
    }

    fn signed_hello(&self) -> Hello {
        let mut h = Hello {
            from: self.me(),
            name: self.name.clone(),
            genesis_hash: self.genesis_hex.clone(),
            ts_ms: now_ms(),
            node_pk: hex::encode(self.identity.public_key()),
            sig: String::new(),
            ad: self.my_ad(),
        };
        h.sig = hex::encode(self.identity.sign(&hello_msg(&h)));
        h
    }

    fn mark_seen(&self, id: H256) -> bool {
        let mut s = self.seen.lock().unwrap();
        if s.0.contains(&id) {
            return false;
        }
        s.0.insert(id);
        s.1.push_back(id);
        if s.1.len() > 20_000 {
            if let Some(old) = s.1.pop_front() {
                s.0.remove(&old);
            }
        }
        true
    }

    /// Forget a block we could not use, so that a later copy (with its parent known) is processed.
    pub fn unmark_seen(&self, id: H256) {
        self.seen.lock().unwrap().0.remove(&id);
    }

    /// True for our own address, also in pinned form (pq://<node_id>@host:port).
    pub fn is_me(&self, addr: &str) -> bool {
        let me = self.me();
        addr == me || strip_pin(addr) == strip_pin(&me) || self.own_aliases.lock().unwrap().contains(&strip_pin(addr))
            || seeds::relay_parts(addr).is_some_and(|(id, _)| id == self.node_id)
    }

    /// `addr` answered with our own identity key: remember it and drop it from the peer list.
    fn mark_self(&self, addr: &str) {
        if self.own_aliases.lock().unwrap().insert(strip_pin(addr)) {
            log(&self.name, &format!("{addr} is this node itself; not using it as a peer"));
        }
        self.peers.lock().unwrap().remove(addr);
    }

    pub fn add_peer(&self, addr: &str, name: &str) {
        if self.is_me(addr) || addr.is_empty() || addr.len() > 200 {
            return;
        }
        let mut p = self.peers.lock().unwrap();
        if p.len() >= MAX_PEERS && !p.contains_key(addr) {
            // evict the stalest peer that is down
            let victim = p.values().filter(|x| !x.up).min_by_key(|x| x.last_seen_ms).map(|x| x.addr.clone());
            match victim {
                Some(v) => {
                    p.remove(&v);
                }
                None => return,
            }
        }
        let e = p.entry(addr.to_string()).or_insert_with(|| PeerInfo {
            addr: addr.to_string(),
            ..Default::default()
        });
        if !name.is_empty() {
            e.name = name.to_string();
        }
        e.up = true;
        e.last_seen_ms = now_ms();
        if self.is_mesh() {
            e.inbound = true;
        }
    }

    pub fn is_mesh(&self) -> bool {
        self.mesh.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Learn an address (peer exchange, seed lists, LAN discovery) WITHOUT treating it as connected.
    pub fn learn(&self, addr: &str) {
        self.learn_from(addr, "pex", "")
    }

    /// May an address that came from somebody else be private (loopback / LAN)?
    pub(crate) fn private_ok(&self) -> bool {
        is_local(&self.me()) || self.disc.lock().unwrap().allow_private
    }

    pub fn learn_from(&self, addr: &str, source: &str, via: &str) {
        if !self.is_mesh() {
            return self.add_peer(addr, "");
        }
        if self.is_me(addr) || addr.is_empty() || addr.len() > 200 || addr.starts_with("nat://") {
            return;
        }
        if matches!(source, "pex" | "ad" | "dns" | "seedlist" | "import" | "dht") && is_local(addr) && !self.private_ok() {
            return;
        }
        if GOSSIP_SOURCES.contains(&source) && self.guard.lock().unwrap().banned(via, now_ms()) {
            return;
        }
        let mut p = self.peers.lock().unwrap();
        if let Some(e) = p.get_mut(addr) {
            // the operator's own entry and a seed source outrank gossip
            if source == "manual" || source == "node" || (SEED_SOURCES.contains(&source) && GOSSIP_SOURCES.contains(&e.source.as_str())) {
                e.source = source.to_string();
            }
            return;
        }
        if GOSSIP_SOURCES.contains(&source) {
            let new: Vec<&PeerInfo> = p.values().filter(|x| x.last_ok_ms == 0 && GOSSIP_SOURCES.contains(&x.source.as_str())).collect();
            if new.len() >= MAX_UNVERIFIED || new.iter().filter(|x| x.via == via).count() >= MAX_UNVERIFIED_PER_VIA {
                return;
            }
        }
        if p.len() >= MAX_BOOK {
            let victim = p.values().filter(|x| !x.up && !x.outbound && !x.inbound && x.source != "manual").max_by_key(|x| (x.fails, u64::MAX - x.last_ok_ms)).map(|x| x.addr.clone());
            match victim {
                Some(v) => {
                    p.remove(&v);
                }
                None => return,
            }
        }
        p.insert(addr.to_string(), PeerInfo { addr: addr.to_string(), source: source.to_string(), via: via.to_string(), first_seen_ms: now_ms(), ..Default::default() });
    }

    /// Our signed advertisement, if we accept incoming connections. Re-signed once a minute.
    /// A node behind NAT advertises itself through the public peers it is connected to.
    pub fn my_ad(&self) -> Option<Ad> {
        let me = self.me();
        let nat = me.starts_with("nat://");
        if !nat && (!seeds::valid_address(&me) || (is_local(&me) && !self.disc.lock().unwrap().allow_private)) {
            return None;
        }
        let mut own = self.own_ad.lock().unwrap();
        if own.as_ref().map(|a| now_ms().saturating_sub(a.ts_ms) > 60_000).unwrap_or(true) {
            let (addr, alt) = if nat {
                let mut v = self.relay_addrs();
                if v.is_empty() {
                    *own = None;
                    return None;
                }
                let first = v.remove(0);
                (first, v)
            } else {
                (me.clone(), self.alt_addrs.lock().unwrap().iter().filter(|a| !v6_gone(a)).cloned().collect())
            };
            *own = Some(seeds::make_ad_with(&self.identity, &addr, &alt, &self.genesis_hex, self.height.load(Ordering::Relaxed), now_ms()));
        }
        own.clone()
    }

    /// `relay://<our id>@<peer>` for the public peers we keep an open connection to, longest-lived
    /// first. A ws:// peer is named by its encrypted, key-pinned pq:// address on the same port.
    pub fn relay_addrs(&self) -> Vec<String> {
        let private_ok = self.private_ok();
        let mut v: Vec<(u64, String)> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.outbound && p.up && p.node_id.len() == 16 && (p.addr.starts_with("ws://") || p.addr.starts_with("wss://")))
            .filter(|p| private_ok || !is_local(&p.addr))
            .filter_map(|p| {
                let inner = match p.addr.strip_prefix("ws://") {
                    Some(rest) => {
                        let hp = rest.split('/').next().unwrap_or(rest);
                        if !hp.contains(':') {
                            return None;
                        }
                        format!("pq://{}@{hp}", p.node_id)
                    }
                    None => p.addr.clone(),
                };
                let a = format!("relay://{}@{inner}", self.node_id);
                seeds::valid_address(&a).then_some((p.since_ms, a))
            })
            .collect();
        v.sort();
        v.into_iter().map(|(_, a)| a).take(1 + seeds::AD_MAX_ALT).collect()
    }

    /// Keep a peer advertisement only if it is signed, current and for this chain. The directory
    /// has one entry per node: when a node moves, its newer advertisement replaces the old address.
    pub fn accept_ad(&self, ad: Ad, via: &str) -> bool {
        if self.is_me(&ad.addr) {
            return false;
        }
        if self.guard.lock().unwrap().banned(via, now_ms()) {
            return false;
        }
        let check = seeds::verify_ad(&ad, &self.genesis_hex, now_ms());
        if check.is_err() || (is_local(&ad.addr) && !self.private_ok()) || (!self.private_ok() && seeds::is_placeholder(&ad.addr)) {
            self.rejected_ads.fetch_add(1, Ordering::Relaxed);
            // honest nodes verify before they pass an advertisement on; a forged one is not an accident
            if matches!(check, Err("bad signature" | "unsigned" | "genesis mismatch")) && self.guard.lock().unwrap().penalize(via, 25, now_ms()) {
                log(&self.name, &format!("{via} banned for 1 h: it keeps sending forged advertisements"));
            }
            return false;
        }
        let id = seeds::node_address_id(&hex::decode(&ad.node_pk).unwrap_or_default());
        if id == self.my_address() || self.trust.lock().unwrap().is_banned(&id) {
            return false;
        }
        let addr = ad.addr.clone();
        let height = ad.height;
        let extra = ad.addrs.clone();
        let own_id = mesh::parse_id(&self.my_address()).unwrap_or_default();
        let old = {
            let mut ads = self.ads.lock().unwrap();
            if ads.get(&id).map(|o| o.ts_ms >= ad.ts_ms).unwrap_or(false) {
                return false;
            }
            let now = now_ms();
            ads.retain(|_, o| o.ts_ms + seeds::AD_MAX_AGE_MS > now);
            if !ads.contains_key(&id) {
                let group = net_group(&addr);
                if ads.values().filter(|a| net_group(&a.addr) == group).count() >= MAX_ADS_PER_GROUP {
                    return false;
                }
                if ads.len() >= MAX_ADS {
                    if let Some(victim) = mesh::eviction_victim(&ads, &own_id) {
                        ads.remove(&victim);
                    }
                }
            }
            ads.insert(id.clone(), ad).map(|o| o.addr)
        };
        if let Some(old) = old.filter(|o| *o != addr) {
            let mut book = self.peers.lock().unwrap();
            if book.get(&old).map(|p| !p.up && p.source != "manual" && p.source != "builtin").unwrap_or(false) {
                book.remove(&old);
                log(&self.name, &format!("node {} moved: {old} -> {addr}", &id[..16]));
            }
        }
        let wanted = self.disc.lock().unwrap().wanted.contains(&id);
        self.learn_from(&addr, if wanted { "node" } else { "ad" }, via);
        for a in &extra {
            self.learn_from(a, "ad", via);
        }
        if let Some(p) = self.peers.lock().unwrap().get_mut(&addr) {
            if p.node_id.is_empty() || id.starts_with(&p.node_id) {
                p.height = height;
                p.caps = seeds::CAP_BLOCKS | seeds::CAP_INBOUND;
                if wanted && !p.up {
                    p.fails = 0;
                }
            }
        }
        true
    }

    /// This node's own permanent address id.
    pub fn my_address(&self) -> String {
        seeds::node_address_id(&self.identity.public_key())
    }

    /// What `/p2p/ads` returns: a random part of the directory, or one node looked up by id.
    pub fn shared_ads(&self, id: Option<&str>) -> Vec<Ad> {
        if let Some(id) = id {
            if id == self.my_address() {
                return self.my_ad().into_iter().collect();
            }
            let one = self.ads.lock().unwrap().get(id).cloned();
            return one.into_iter().filter(|a| self.ad_alive(a, now_ms())).collect();
        }
        let now = now_ms();
        let mut v: Vec<Ad> = self.ads.lock().unwrap().values().cloned().collect();
        v.retain(|a| self.ad_alive(a, now));
        v.sort_by_cached_key(|_| rand_u64());
        v.truncate(ADS_PER_REPLY - 1);
        v.extend(self.my_ad());
        v
    }

    /// May this advertisement be handed on? A running node signs a new one every minute, so an old
    /// signature from an address we cannot vouch for is a node that has gone: no dead addresses.
    fn ad_alive(&self, ad: &Ad, now: u64) -> bool {
        let book = self.peers.lock().unwrap();
        let entry = book.get(&ad.addr);
        if entry.is_some_and(|p| p.up || (p.fails == 0 && p.last_ok_ms > 0 && now.saturating_sub(p.last_ok_ms) < 3600 * 1000)) {
            return true;
        }
        now.saturating_sub(ad.ts_ms) < AD_SHARE_MAX_AGE_MS && entry.is_none_or(|p| p.fails < 3)
    }

    /// What `/p2p/dht/find` returns: the known nodes closest to `target`.
    pub fn closest_ads(&self, target: &str) -> Vec<Ad> {
        let Some(t) = mesh::parse_id(target) else { return vec![] };
        let own = self.my_ad();
        let mut dir = self.ads.lock().unwrap().clone();
        let now = now_ms();
        dir.retain(|_, a| self.ad_alive(a, now));
        if let Some(a) = own {
            dir.insert(self.my_address(), a);
        }
        mesh::closest(&dir, &t, mesh::K).into_iter().map(|x| x.1).collect()
    }

    /// Iterative Kademlia lookup: ask the closest nodes we know for closer ones until the target is
    /// found or nobody new is left. Returns (found, nodes asked, rounds).
    pub fn dht_lookup(&self, target: &str) -> (bool, usize, usize) {
        let Some(t) = mesh::parse_id(target) else { return (false, 0, 0) };
        let next = |asked: &HashSet<String>| {
            let dir = self.ads.lock().unwrap().clone();
            let usable = |a: &str| !asked.contains(a) && !self.is_me(a) && !seeds::test_blocked(a) && !self.guard.lock().unwrap().banned(a, now_ms());
            let near: Vec<String> = mesh::closest(&dir, &t, mesh::K).into_iter().map(|x| x.1.addr).filter(|a| usable(a)).take(mesh::ALPHA).collect();
            if !near.is_empty() {
                return near;
            }
            // nobody in the directory left to ask: fall back to the peers we talk to
            self.peer_addrs().into_iter().filter(|a| usable(a)).take(mesh::ALPHA).collect()
        };
        let ask = |peer: &str| {
            if let Ok(ads) = get_json::<Vec<Ad>>(peer, &format!("/p2p/dht/find?target={target}")) {
                for a in ads.into_iter().take(mesh::K) {
                    self.accept_ad(a, peer);
                }
            }
        };
        let (found, asked, rounds) = mesh::iterate(next, ask, || self.ads.lock().unwrap().contains_key(target));
        self.dht_stats[0].fetch_add(1, Ordering::Relaxed);
        self.dht_stats[1].fetch_add(found as u64, Ordering::Relaxed);
        self.dht_stats[2].fetch_add(asked as u64, Ordering::Relaxed);
        (found, asked, rounds)
    }

    /// Put our advertisement on the nodes closest to our own id, so that lookups for us succeed.
    fn publish_self(&self) {
        let Some(ad) = self.my_ad() else { return };
        let me = self.my_address();
        self.dht_lookup(&me);
        for a in self.closest_ads(&me).into_iter().filter(|a| !self.is_me(&a.addr)).take(8) {
            let _ = post_json::<serde_json::Value>(&a.addr, "/p2p/dht/store", &ad);
        }
    }

    fn look_up_wanted(&self) {
        let wanted = self.disc.lock().unwrap().wanted.clone();
        for id in wanted.into_iter().take(16) {
            if self.peers.lock().unwrap().values().any(|p| p.up && p.node_address == id) {
                continue;
            }
            // forget an entry that stopped answering, so the lookup can find the newer one
            let stale = self.ads.lock().unwrap().get(&id).map(|a| a.addr.clone()).filter(|a| self.peers.lock().unwrap().get(a).is_some_and(|p| p.fails >= 3));
            let older = stale.and_then(|_| self.ads.lock().unwrap().remove(&id));
            if older.is_none() && self.ads.lock().unwrap().contains_key(&id) {
                continue;
            }
            let (found, asked, rounds) = self.dht_lookup(&id);
            if found {
                log(&self.name, &format!("node {} found after asking {asked} node(s) in {rounds} round(s)", &id[..16.min(id.len())]));
            } else if let Some(old) = older {
                self.ads.lock().unwrap().insert(id, old);
            }
        }
    }

    fn import_path(&self) -> Option<std::path::PathBuf> {
        self.book_path.lock().unwrap().as_ref().map(|p| p.with_file_name("import.json"))
    }

    /// A peer book the operator put next to the address book (`veylon-node peers import`).
    pub fn take_import(&self) {
        let Some(path) = self.import_path() else { return };
        let Ok(bytes) = std::fs::read(&path) else { return };
        match mesh::parse_book(&bytes, &self.genesis_hex) {
            Ok(PeerBook { ads, peers, .. }) => {
                let (mut good, total) = (0, ads.len());
                for a in ads {
                    good += self.accept_ad(a, "disk") as usize;
                }
                for a in &peers {
                    self.learn_from(a, "import", "import");
                }
                log(&self.name, &format!("peer book imported: {good} of {total} signed advertisement(s) accepted, {} address(es)", peers.len()));
            }
            Err(e) => log(&self.name, &format!("peer book REJECTED: {e}")),
        }
        let _ = std::fs::remove_file(path);
    }

    fn directory_path(&self) -> Option<std::path::PathBuf> {
        self.book_path.lock().unwrap().as_ref().map(|p| p.with_file_name("nodes.json"))
    }

    fn save_directory(&self) {
        let v: Vec<Ad> = self.ads.lock().unwrap().values().cloned().collect();
        if let (Some(p), false) = (self.directory_path(), v.is_empty()) {
            let _ = std::fs::write(p, serde_json::to_string(&v).unwrap_or_default());
        }
    }

    /// The directory from the last run, checked again; expired entries are dropped.
    fn load_directory(&self) {
        let Some(Ok(text)) = self.directory_path().map(std::fs::read_to_string) else { return };
        let Ok(v) = serde_json::from_str::<Vec<Ad>>(&text) else { return };
        for a in v.into_iter().take(MAX_ADS) {
            if a.ts_ms + seeds::AD_MAX_AGE_MS > now_ms() {
                self.accept_ad(a, "disk");
            }
        }
    }

    /// Verify a seed list from a mirror or a peer; keep it if it is newer than what we have.
    pub fn accept_list(&self, s: SignedList, from: &str) -> bool {
        let mut d = self.disc.lock().unwrap();
        match seeds::verify_list(&s, &self.genesis_hex, &d.keys, now_ms() / 1000, d.floor) {
            Ok(l) => {
                if d.list.as_ref().map(|x| x.1.version >= l.version).unwrap_or(false) {
                    return false;
                }
                log(&self.name, &format!("signed seed list v{} accepted from {from} ({} nodes)", l.version, l.nodes.len()));
                d.floor = l.version;
                if let Some(p) = &d.list_path {
                    let _ = std::fs::write(p, serde_json::to_string(&s).unwrap_or_default());
                }
                d.list = Some((s, l));
                true
            }
            Err(e) => {
                self.rejected_lists.fetch_add(1, Ordering::Relaxed);
                log(&self.name, &format!("seed list from {from} REJECTED: {e}"));
                false
            }
        }
    }

    /// The stored list from the last run (an expired one still sets the rollback floor).
    pub fn load_list(&self) {
        let mut d = self.disc.lock().unwrap();
        let Some(Ok(text)) = d.list_path.as_ref().map(std::fs::read_to_string) else { return };
        let Ok(s) = serde_json::from_str::<SignedList>(&text) else { return };
        let Ok(l) = seeds::open_list(&s, &self.genesis_hex, &d.keys) else { return };
        d.floor = l.version;
        if l.expires > now_ms() / 1000 {
            d.list = Some((s, l));
        }
    }

    /// Put every configured bootstrap source into the address book.
    pub fn learn_sources(&self) {
        let (manual, builtin, list, dns, port) = {
            let d = self.disc.lock().unwrap();
            (d.manual.clone(), d.builtin.clone(), d.list.as_ref().map(|x| x.1.clone()), d.dns_seeds.clone(), d.dns_port)
        };
        for a in &manual {
            self.learn_from(a, "manual", "operator");
        }
        let wanted = self.disc.lock().unwrap().wanted.clone();
        let found: Vec<String> = self.ads.lock().unwrap().iter().filter(|(id, _)| wanted.contains(id)).map(|(_, a)| a.addr.clone()).collect();
        for a in found {
            self.learn_from(&a, "node", "directory");
        }
        for b in &self.bootnodes {
            self.learn_from(b, "config", "node.toml");
        }
        for b in &builtin {
            self.learn_from(&b.addr, "builtin", "builtin");
        }
        for n in list.iter().flat_map(|l| l.nodes.iter()).take(64) {
            if seeds::valid_address(&n.addr) {
                self.learn_from(&n.addr, "seedlist", "seedlist");
            }
        }
        let resolve = !veylon_net::proxy::enabled();
        for name in dns.iter().chain(list.iter().flat_map(|l| l.dns_seeds.iter())).filter(|_| resolve).take(16) {
            for a in seeds::dns_resolve(name, port) {
                self.learn_from(&a, "dns", name);
            }
        }
        for a in self.seed_peers.lock().unwrap().clone() {
            self.learn_from(&a, "seed-url", "seed-url");
        }
    }

    /// Counts for /api/network: (outbound, fresh inbound, known addresses).
    pub fn mesh_counts(&self) -> (usize, usize, usize) {
        let now = now_ms();
        let p = self.peers.lock().unwrap();
        let out = p.values().filter(|x| x.outbound && x.up).count();
        let inb = p.values().filter(|x| x.inbound && !x.outbound && now.saturating_sub(x.last_seen_ms) < INBOUND_FRESH_MS).count();
        (out, inb, p.len())
    }

    /// Dialable addresses we may share with others (never nat:// — those are reachable only over
    /// their own outbound connection).
    pub fn shareable_peers(&self) -> Vec<String> {
        if self.is_mesh() {
            // addr gossip: the freshest dialable addresses we have actually talked to (<= 64)
            let now = now_ms();
            let mut v: Vec<(u64, String)> = self.peers.lock().unwrap().values()
                .filter(|p| !p.addr.starts_with("nat://") && (p.up || now.saturating_sub(p.last_ok_ms) < 24 * 3600 * 1000) && p.last_ok_ms > 0)
                .map(|p| (p.last_ok_ms, p.addr.clone())).collect();
            v.sort_by_key(|x| std::cmp::Reverse(x.0));
            return v.into_iter().take(64).map(|x| x.1).collect();
        }
        self.peers.lock().unwrap().values().filter(|p| p.up && !p.addr.starts_with("nat://")).map(|p| p.addr.clone()).collect()
    }

    /// What anyone who asks is shown: only doors that are connected now, or answered within the
    /// last hour and have not failed since. Private addresses only where the node allows them.
    pub fn public_peers(&self) -> Vec<String> {
        let shared = self.shareable_peers();
        let private_ok = self.private_ok();
        let now = now_ms();
        let book = self.peers.lock().unwrap();
        shared
            .into_iter()
            .filter(|a| private_ok || !crate::seeds::is_private(a))
            .filter(|a| book.get(a).is_some_and(|p| p.up || (p.fails == 0 && now.saturating_sub(p.last_ok_ms) < 3600 * 1000)))
            .collect()
    }

    pub fn load_peer_book(&self) {
        let Some(p) = self.book_path.lock().unwrap().clone() else { return };
        if self.is_mesh() {
            // peers.dat: address database with freshness/failure info (older peers.json list also read)
            if let Ok(s) = std::fs::read_to_string(&p) {
                if let Ok(list) = serde_json::from_str::<Vec<PeerInfo>>(&s) {
                    let mut book = self.peers.lock().unwrap();
                    for mut e in list.into_iter().take(MAX_BOOK) {
                        if e.addr.starts_with("nat://") || self.is_me(&e.addr) {
                            continue;
                        }
                        e.up = false;
                        e.outbound = false;
                        e.inbound = false;
                        e.fails = 0; // retry everything once after a restart
                        if e.first_seen_ms == 0 {
                            e.first_seen_ms = now_ms();
                        }
                        let now = now_ms();
                        let keep = e.source == "manual"
                            || (e.last_ok_ms > 0 && now.saturating_sub(e.last_ok_ms) < BOOK_KEEP_OK_MS)
                            || (e.last_ok_ms == 0 && now.saturating_sub(e.first_seen_ms) < BOOK_KEEP_NEW_MS);
                        if keep {
                            book.insert(e.addr.clone(), e);
                        }
                    }
                }
            }
            if let Ok(s) = std::fs::read_to_string(p.with_file_name("peers.json")) {
                for a in serde_json::from_str::<Vec<String>>(&s).unwrap_or_default() {
                    self.learn(&a);
                }
            }
            return;
        }
        if let Ok(s) = std::fs::read_to_string(&p) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&s) {
                for a in list.into_iter().take(MAX_PEERS) {
                    if !a.starts_with("nat://") {
                        self.add_peer(&a, "");
                    }
                }
            }
        }
    }

    pub fn save_peer_book(&self) {
        self.save_directory();
        let Some(p) = self.book_path.lock().unwrap().clone() else { return };
        if self.is_mesh() {
            let list: Vec<PeerInfo> = {
                let mut book = self.peers.lock().unwrap();
                let mut out: Vec<(u64, String)> = book.values().filter(|e| e.outbound && e.up).map(|e| (e.since_ms, e.addr.clone())).collect();
                if !out.is_empty() {
                    out.sort();
                    for e in book.values_mut() {
                        e.anchor = false;
                    }
                    for (_, a) in out.iter().take(2) {
                        if let Some(e) = book.get_mut(a) {
                            e.anchor = true;
                        }
                    }
                }
                book.values().filter(|e| !e.addr.starts_with("nat://")).cloned().collect()
            };
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, serde_json::to_string(&list).unwrap_or_default()).is_ok() {
                let _ = std::fs::rename(&tmp, &p);
            }
            return;
        }
        let mut list = self.shareable_peers();
        list.extend(self.bootnodes.iter().cloned());
        list.sort();
        list.dedup();
        let _ = std::fs::write(&p, serde_json::to_string_pretty(&list).unwrap_or_default());
    }

    /// Seed lists are plain JSON files on any static host (website mirrors, GitHub, IPFS...):
    /// {"endpoints": ["https://host", ...], "peers": ["wss://host/p2p/ws", ...]}. HTTPS endpoints
    /// become wss://host/p2p/ws peers. Failures are ignored (hints only).
    pub fn fetch_seed_lists(&self) {
        let urls = self.seed_urls.lock().unwrap().clone();
        let mut found = vec![];
        for u in urls {
            let Ok((host, path)) = crate::config::split_url(&u) else { continue };
            let Ok((200, body)) = request(&host, "GET", &path, None, Duration::from_secs(10)) else { continue };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else { continue };
            for e in v["endpoints"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                if let Some(h) = e.strip_prefix("https://") {
                    found.push(format!("wss://{}/p2p/ws", h.trim_end_matches('/')));
                }
            }
            for e in v["peers"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                found.push(e.to_string());
            }
        }
        found.sort();
        found.dedup();
        found.truncate(64);
        found.retain(|a| !seeds::test_blocked(a));
        *self.seed_peers.lock().unwrap() = found;

        // signed list: independent mirrors first, then nodes we are already connected to
        let (urls, remote) = {
            let d = self.disc.lock().unwrap();
            (d.list_urls.clone(), d.remote_list)
        };
        if !remote {
            return;
        }
        let peers = self.peer_addrs().into_iter().take(3).map(|p| (p, "/p2p/seedlist".to_string()));
        let mirrors = urls.iter().filter_map(|u| crate::config::split_url(u).ok());
        for (host, path) in mirrors.chain(peers) {
            if seeds::test_blocked(&host) {
                continue;
            }
            let Ok((200, body)) = request(&host, "GET", &path, None, Duration::from_secs(10)) else { continue };
            let Ok(s) = serde_json::from_slice::<SignedList>(&body) else { continue };
            self.accept_list(s, &host);
        }
    }

    /// What `/p2p/pow/status` of a peer says about the binary encoding.
    pub fn set_wire(&self, peer: &str, reads: bool) {
        let mut w = self.wire_peers.lock().unwrap();
        if reads && w.len() < 4096 {
            w.insert(peer.to_string());
        } else {
            w.remove(peer);
        }
    }

    pub fn reads_wire(&self, peer: &str) -> bool {
        veylon_net::carries_bytes(peer) && self.wire_peers.lock().unwrap().contains(peer)
    }

    /// The binary form of a gossip message (keys the peers already have go as references), and remember
    /// the keys it holds for the next one.
    fn wire_gossip(&self, path: &str, json: &[u8]) -> Option<Vec<u8>> {
        if path != "/p2p/pow/tx" && path != "/p2p/pow/block" {
            return None;
        }
        let mut keys = self.wire_keys.lock().unwrap();
        let settle = Duration::from_millis(self.wire_settle_ms.load(Ordering::Relaxed));
        let (wire, seen) = veylon_net::wire::encode(json, Some((&keys, settle)))?;
        for k in &seen {
            keys.remember(k);
        }
        Some(wire)
    }

    /// POST a JSON body to `path` on every connected peer (used by the PoW gossip), in the binary form
    /// to peers that read it. Anything but a success there is followed by the plain JSON.
    pub fn post_all(self: &Arc<Self>, path: &str, body: Vec<u8>, except: Option<&str>) {
        let wire = self.wire_gossip(path, &body).map(Arc::new);
        let body = Arc::new(body);
        for p in self.peer_addrs() {
            if Some(p.as_str()) == except {
                continue;
            }
            let (b, path) = (body.clone(), path.to_string());
            let binary = wire.clone().filter(|_| self.reads_wire(&p));
            let net = self.clone();
            spawn_worker(move || {
                if let Some(w) = binary {
                    match request(&p, "POST", &veylon_net::wire_path(&path), Some(&w), Duration::from_secs(5)) {
                        // 503: the peer is busy, which says nothing about whether it reads the binary form
                        Ok((200 | 429 | 503, _)) => return,
                        // it does not have a referenced key: send every key whole, still binary
                        Ok((409, _)) => {
                            if let Some((full, _)) = veylon_net::wire::encode(&b, None) {
                                if matches!(request(&p, "POST", &veylon_net::wire_path(&path), Some(&full), Duration::from_secs(5)), Ok((200 | 429 | 503, _))) {
                                    return;
                                }
                            }
                        }
                        Ok(_) => net.set_wire(&p, false),
                        Err(_) => return,
                    }
                }
                let _ = request(&p, "POST", &path, Some(&b), Duration::from_secs(5));
            });
        }
    }

    pub fn mark_seen_pub(&self, id: H256) -> bool {
        self.mark_seen(id)
    }

    /// The active set that gossip goes to: mesh = outbound + fresh inbound; legacy = every live peer.
    pub fn peer_addrs(&self) -> Vec<String> {
        if self.is_mesh() {
            let now = now_ms();
            return self.peers.lock().unwrap().values()
                .filter(|p| p.up && (p.outbound || (p.inbound && now.saturating_sub(p.last_seen_ms) < INBOUND_FRESH_MS)))
                .map(|p| p.addr.clone()).collect();
        }
        self.peers.lock().unwrap().values().filter(|p| p.up).map(|p| p.addr.clone()).collect()
    }

    pub fn broadcast(self: &Arc<Self>, msg: &P2pMsg, except: Option<&str>) {
        let env = Envelope {
            from: self.me(),
            msg: msg.clone(),
        };
        let body = Arc::new(serde_json::to_vec(&env).unwrap());
        for p in self.peer_addrs() {
            if Some(p.as_str()) == except {
                continue;
            }
            let b = body.clone();
            spawn_worker(move || {
                let _ = request(&p, "POST", "/p2p/msg", Some(&b), Duration::from_secs(3));
            });
        }
    }
}

/// A thread for one piece of work (a message to a peer, a block received). False if the system
/// has no thread to give: the work is then left out and asked for again later. `thread::spawn`
/// would stop the caller instead, and the caller may be a mining or a sync loop.
pub(crate) fn spawn_worker(f: impl FnOnce() + Send + 'static) -> bool {
    std::thread::Builder::new().name("veylon-work".into()).spawn(f).is_ok()
}

/// A limit on how many of one kind of costly answer are built at the same time.
pub(crate) struct Gate {
    busy: std::sync::Mutex<usize>,
    free: std::sync::Condvar,
}

/// One place inside a gate, given back when dropped.
pub(crate) struct Turn<'a>(&'a Gate);

impl Gate {
    pub(crate) const fn new() -> Gate {
        Gate { busy: std::sync::Mutex::new(0), free: std::sync::Condvar::new() }
    }

    /// Wait for one of `most` places. None: none came free within `wait`.
    pub(crate) fn enter(&self, most: usize, wait: std::time::Duration) -> Option<Turn<'_>> {
        let busy = self.busy.lock().unwrap();
        let (mut busy, _) = self.free.wait_timeout_while(busy, wait, |n| *n >= most).unwrap();
        if *busy >= most {
            return None;
        }
        *busy += 1;
        Some(Turn(self))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap() -= 1;
        self.0.free.notify_one();
    }
}

/// History (runs of blocks or headers, the wallet scan, the state snapshot) is built from disk and
/// can be large. Only a few answers are built at once, so a crowd of askers cannot take the node's
/// memory; the rest wait their turn, and after 20 seconds are told to ask again.
pub(crate) fn history_turn() -> Option<Turn<'static>> {
    static HISTORY: Gate = Gate::new();
    let most = if veylon_chain::small_host() { 2 } else { 6 };
    HISTORY.enter(most, std::time::Duration::from_secs(20))
}

pub fn flush(engine: &Shared, net: &Arc<Net>) {
    let out = std::mem::take(&mut engine.lock().unwrap().outbox);
    for m in out {
        net.mark_seen(m.id());
        net.broadcast(&m, None);
    }
}

/// Fetch unknown ancestors of `parent` from `peer` and feed them (oldest first).
fn fetch_ancestors(engine: &Shared, peer: &str, mut parent: H256) {
    let mut chain: Vec<Block> = vec![];
    for _ in 0..500 {
        if engine.lock().unwrap().replica.has_block(&parent) {
            break;
        }
        match get_json::<Block>(peer, &format!("/p2p/block/{}", to_hex(&parent))) {
            Ok(b) => {
                parent = b.header.parent;
                chain.push(b);
            }
            Err(_) => return,
        }
    }
    let mut e = engine.lock().unwrap();
    for b in chain.into_iter().rev() {
        let _ = e.handle_proposal(b, true);
    }
}

fn handle_msg(engine: &Shared, net: &Arc<Net>, env: Envelope) {
    let id = env.msg.id();
    if !net.mark_seen(id) {
        return;
    }
    net.add_peer(&env.from, "");
    match &env.msg {
        P2pMsg::Proposal { block } => {
            let known = engine.lock().unwrap().replica.has_block(&block.header.parent);
            if !known {
                fetch_ancestors(engine, &env.from, block.header.parent);
            }
            let r = engine.lock().unwrap().handle_proposal(block.clone(), false);
            if let Err(e) = r {
                if !e.contains("duplicate") {
                    log(&net.name, &format!("rejected proposal h={} view={}: {e}", block.header.height, block.header.view));
                }
            }
        }
        P2pMsg::Vote { vote } => engine.lock().unwrap().handle_vote(vote.clone()),
        P2pMsg::NewView { view, qc, from } => engine.lock().unwrap().handle_newview(*view, qc.clone(), *from),
        P2pMsg::Tx { tx } => {
            let _ = engine.lock().unwrap().submit_tx(tx.clone(), false);
        }
    }
    // re-gossip (flooding) and flush whatever the engine produced
    net.broadcast(&env.msg, Some(&env.from));
    flush(engine, net);
}

/// Discovery loop: signed hello to bootnodes, seed-list peers and known peers every 5 s; learns new
/// peers from hello responses (PEX); persists the peer book.
pub fn start_discovery(net: Arc<Net>) {
    let n = net;
    std::thread::spawn(move || {
        n.load_list();
        n.load_peer_book();
        n.load_directory();
        n.take_import();
        let known = n.peers.lock().unwrap().values().any(|p| p.last_ok_ms > 0);
        if n.is_mesh() && known {
            // the address book comes first; remote seed lists are refreshed in the background
            let bg = n.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(20));
                bg.fetch_seed_lists();
                bg.learn_sources();
            });
        } else {
            n.fetch_seed_lists();
        }
        if n.is_mesh() {
            return mesh_loop(n);
        }
        let mut round = 0u64;
        loop {
            round += 1;
            if round.is_multiple_of(60) {
                n.fetch_seed_lists();
            }
            let mut targets: Vec<String> = n.bootnodes.clone();
            targets.extend(n.seed_peers.lock().unwrap().iter().cloned());
            targets.extend(n.peers.lock().unwrap().keys().cloned());
            targets.sort();
            targets.dedup();
            for t in targets {
                if n.is_me(&t) {
                    continue;
                }
                let hello = n.signed_hello();
                match post_json::<HelloResp>(&t, "/p2p/hello", &hello) {
                    Ok(r) => {
                        if r.genesis_hash == n.genesis_hex && verify_hex_sig(&r.node_pk, &hello_resp_msg(&r, &hello.sig), &r.sig) {
                            if node_id_of(&r.node_pk) == n.node_id {
                                n.mark_self(&t);
                                continue;
                            }
                            if !n.dialed_link_ok(&t, &r.node_pk, r.ad.as_ref()) {
                                continue;
                            }
                            if let Some(p) = n.peers.lock().unwrap().get_mut(&t) {
                                p.node_id = node_id_of(&r.node_pk);
                            }
                            n.add_peer(&t, &r.name);
                            for p in r.peers {
                                if is_local(&p) && !is_local(&n.me()) && !n.bootnodes.contains(&p) {
                                    continue;
                                }
                                if !n.is_me(&p) && !n.peers.lock().unwrap().contains_key(&p) {
                                    log(&n.name, &format!("discovered peer {p} via {t}"));
                                    n.add_peer(&p, "");
                                }
                            }
                        } else {
                            log(&n.name, &format!("peer {t}: genesis mismatch or bad ML-DSA-65 hello-response signature"));
                        }
                    }
                    Err(_) => {
                        if let Some(p) = n.peers.lock().unwrap().get_mut(&t) {
                            p.up = false;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(5));
            if round.is_multiple_of(12) {
                n.save_peer_book();
            }
        }
    });
}

/// What to do with a `ws://` link once the other side's signed hello, or answer, is verified.
#[derive(Debug, PartialEq)]
pub(crate) enum LinkVerdict {
    Keep,
    /// the encrypted channel is run by another key than the one that signed: someone sits in between
    WrongKey,
    /// a plain link to a node that encrypts: the offer was removed on the way
    Downgraded,
}

/// `channel`: node id of the key running the encrypted channel, None on a plain link. `advertised`:
/// the signer's newest signed advertisement says it encrypts (and we do). A plain link to such a
/// node is refused only once it has been reached encrypted, or at once with `strict`.
pub(crate) fn link_verdict(channel: Option<&str>, signer: &str, advertised: bool, reached_before: bool, strict: bool) -> LinkVerdict {
    match channel {
        Some(c) if c != signer => LinkVerdict::WrongKey,
        None if advertised && (reached_before || strict) => LinkVerdict::Downgraded,
        _ => LinkVerdict::Keep,
    }
}

impl Net {
    /// The newest advertisement of this node, from the directory or the one it just showed, says
    /// that it encrypts its links.
    fn advertises_pq(&self, node_pk: &str, shown: Option<&Ad>) -> bool {
        let id = seeds::node_address_id(&hex::decode(node_pk).unwrap_or_default());
        let known = self.ads.lock().unwrap().get(&id).map(|a| (a.ts_ms, a.caps));
        let shown = shown
            .filter(|a| a.node_pk == node_pk && seeds::verify_ad(a, &self.genesis_hex, now_ms()).is_ok())
            .map(|a| (a.ts_ms, a.caps));
        known.into_iter().chain(shown).max_by_key(|x| x.0).is_some_and(|(_, caps)| caps & seeds::CAP_PQWS != 0)
    }

    /// Hold the link to the node that signed: see [`link_verdict`]. `false`: the link was closed.
    pub(crate) fn link_ok(&self, conn_id: u64, node_pk: &str, shown: Option<&Ad>) -> bool {
        use veylon_net::{pqws, ws};
        // only a process that runs its channels with this node's key can hold the other side to it
        if veylon_net::pq::node_id(&veylon_net::pq::identity().public_key()) != self.node_id {
            return true;
        }
        let signer = node_id_of(node_pk);
        let channel = ws::pq_peer(conn_id);
        let advertised = pqws::enabled() && self.advertises_pq(node_pk, shown);
        let verdict = {
            let mut reached = self.pq_reached.lock().unwrap();
            let v = link_verdict(channel.as_deref(), &signer, advertised, reached.contains(&signer), pqws::strict());
            if v == LinkVerdict::Keep && channel.is_some() && reached.len() < MAX_ADS {
                reached.insert(signer);
            }
            v
        };
        match verdict {
            LinkVerdict::Keep => return true,
            LinkVerdict::WrongKey => pqws::note_refused_key(),
            LinkVerdict::Downgraded => pqws::note_refused_plain(),
        }
        log(&self.name, &format!("link refused: {verdict:?}"));
        ws::close(conn_id);
        false
    }

    /// [`Net::link_ok`] for the connection a request to `t` used. Relayed, `pq://` and HTTP
    /// addresses have no `ws` connection of their own.
    fn dialed_link_ok(&self, t: &str, node_pk: &str, shown: Option<&Ad>) -> bool {
        if !(t.starts_with("ws://") || t.starts_with("wss://") || t.starts_with("nat://")) {
            return true;
        }
        veylon_net::ws::lookup(t).is_none_or(|c| self.link_ok(c.id, node_pk, shown))
    }
}

/// One signed hello to `t`; on success learn its peers (addr gossip). Returns true if `t` answered.
fn hello_to(n: &Arc<Net>, t: &str) -> bool {
    if seeds::test_blocked(t) {
        return false;
    }
    let hello = n.signed_hello();
    match post_json::<HelloResp>(t, "/p2p/hello", &hello) {
        Ok(r) if r.genesis_hash == n.genesis_hex && verify_hex_sig(&r.node_pk, &hello_resp_msg(&r, &hello.sig), &r.sig) => {
            if node_id_of(&r.node_pk) == n.node_id {
                n.mark_self(t);
                return false;
            }
            if !n.dialed_link_ok(t, &r.node_pk, r.ad.as_ref()) {
                return false;
            }
            let now = now_ms();
            let source;
            let got = seeds::node_address_id(&hex::decode(&r.node_pk).unwrap_or_default());
            if n.trust.lock().unwrap().is_banned(&got) {
                n.peers.lock().unwrap().remove(t);
                return false;
            }
            if n.disc.lock().unwrap().expected.get(t).is_some_and(|id| *id != got) {
                log(&n.name, &format!("peer {t}: REJECTED, it does not hold the key of the node address you asked for"));
                return false;
            }
            // nobody else can claim this address in the directory
            n.ads.lock().unwrap().retain(|id, a| a.addr != t || *id == got);
            {
                let mut book = n.peers.lock().unwrap();
                let e = book.entry(t.to_string()).or_insert_with(|| PeerInfo { addr: t.to_string(), first_seen_ms: now, ..Default::default() });
                e.successes = e.successes.saturating_add(1);
                source = if e.successes > 1 { "address book".to_string() } else { e.source.clone() };
                e.node_id = node_id_of(&r.node_pk);
                e.node_address = got;
                e.name = r.name.clone();
                e.up = true;
                e.fails = 0;
                e.last_ok_ms = now;
                e.last_seen_ms = now;
            }
            let mut is_first = false;
            {
                let mut first = n.first_peer.lock().unwrap();
                if first.is_none() {
                    is_first = true;
                    let ms = n.started.elapsed().as_millis() as u64;
                    log(&n.name, &format!("first peer {t} (source: {source}) after {ms} ms"));
                    *first = Some((ms, t.to_string(), source));
                }
            }
            if is_first {
                n.save_peer_book(); // keep it even if the node is stopped right away
            }
            if let Some(ad) = r.ad {
                n.accept_ad(ad, t);
            }
            for p in r.peers.iter().take(64) {
                if is_local(p) && !is_local(&n.me()) && !n.bootnodes.iter().any(|b| b == p) && !n.disc.lock().unwrap().allow_private {
                    continue;
                }
                n.learn_from(p, "pex", t);
            }
            true
        }
        Ok(_) => {
            log(&n.name, &format!("peer {t}: genesis mismatch or bad ML-DSA-65 hello-response signature"));
            n.guard.lock().unwrap().penalize(t, 50, now_ms());
            false
        }
        Err(_) => false,
    }
}

/// Mesh discovery (PoW nodes): keep MAX_OUTBOUND outbound peers chosen from the address database
/// with <= MAX_OUT_PER_GROUP per network group; seeds/bootnodes are only a bootstrap source and
/// are dropped once enough community peers are connected; one outbound slot rotates every ~10 min.
fn mesh_loop(n: Arc<Net>) {
    n.learn_sources();
    let mut round = 0u64;
    loop {
        round += 1;
        if round.is_multiple_of(60) {
            n.fetch_seed_lists();
            n.learn_sources();
        }
        // node directory: every node pulls it from its outbound peers, so all nodes hold the same map
        if round % 6 == 2 {
            let outs: Vec<String> = n.peers.lock().unwrap().values().filter(|p| p.outbound && p.up).map(|p| p.addr.clone()).collect();
            for t in &outs {
                if let Ok(ads) = get_json::<Vec<Ad>>(t, "/p2p/ads") {
                    for a in ads.into_iter().take(ADS_PER_REPLY) {
                        n.accept_ad(a, t);
                    }
                }
            }
            n.look_up_wanted();
            if !outs.is_empty() {
                n.save_directory();
            }
        }
        if round.is_multiple_of(6) {
            n.take_import();
        }
        // DHT upkeep: announce ourselves after joining and every ~10 min; walk to a random id to
        // learn nodes that no direct neighbour would tell us about
        if round == 4 || round.is_multiple_of(120) {
            n.publish_self();
        }
        if round % 36 == 9 {
            n.dht_lookup(&to_hex(&veylon_crypto::hash::random32())[..40]);
        }
        // feeler: test one address we have never reached, so the book holds working entries
        if round % 24 == 3 {
            let fresh: Vec<String> = n.peers.lock().unwrap().values().filter(|p| !p.outbound && p.last_ok_ms == 0 && !p.addr.starts_with("nat://")).map(|p| p.addr.clone()).collect();
            if !fresh.is_empty() {
                let t = fresh[(rand_u64() % fresh.len() as u64) as usize].clone();
                if !hello_to(&n, &t) {
                    if let Some(p) = n.peers.lock().unwrap().get_mut(&t) {
                        p.fails += 1;
                        p.last_seen_ms = now_ms();
                    }
                }
            }
        }
        // 1) keepalive / PEX with current outbound peers
        let outs: Vec<String> = n.peers.lock().unwrap().values().filter(|p| p.outbound).map(|p| p.addr.clone()).collect();
        for t in &outs {
            if !hello_to(&n, t) {
                if let Some(p) = n.peers.lock().unwrap().get_mut(t) {
                    p.fails += 1;
                    p.up = false;
                    p.outbound = false;
                    log(&n.name, &format!("outbound peer {t} lost"));
                }
            }
        }
        // 2) drop seed connections once >= 4 community peers are connected (bootstrap only)
        let (community, seed_out): (Vec<String>, Vec<String>) = {
            let b = n.peers.lock().unwrap();
            let (s, c): (Vec<&PeerInfo>, Vec<&PeerInfo>) = b.values().filter(|p| p.outbound && p.up).partition(|p| SEED_SOURCES.contains(&p.source.as_str()));
            (c.into_iter().map(|p| p.addr.clone()).collect(), s.into_iter().map(|p| p.addr.clone()).collect())
        };
        if community.len() >= 4 && !seed_out.is_empty() {
            for a in &seed_out {
                if let Some(p) = n.peers.lock().unwrap().get_mut(a) {
                    p.outbound = false;
                }
            }
        }
        // 3) rotation: every ~10 min free one outbound slot so the graph keeps mixing
        if round.is_multiple_of(120) && community.len() >= MAX_OUTBOUND {
            let v = &community[(rand_u64() % community.len() as u64) as usize];
            if let Some(p) = n.peers.lock().unwrap().get_mut(v) {
                p.outbound = false;
            }
            log(&n.name, &format!("rotating outbound peer {v}"));
        }
        // 4) fill empty outbound slots from the address database (diverse groups, fresh first)
        let mut attempts = 0;
        loop {
            let (have, pick) = {
                let b = n.peers.lock().unwrap();
                let now = now_ms();
                let guard = n.guard.lock().unwrap();
                let skip = |p: &PeerInfo| n.is_me(&p.addr) || guard.banned(&p.addr, now) || (GOSSIP_SOURCES.contains(&p.source.as_str()) && guard.banned(&p.via, now));
                (b.values().filter(|p| p.outbound).count(), mesh::pick_outbound_on(&b, now, &skip, &mut rand_u64, mesh::vertex(&n.my_address())))
            };
            if have >= MAX_OUTBOUND || attempts >= 6 {
                break;
            }
            let Some(t) = pick else { break };
            attempts += 1;
            if hello_to(&n, &t) {
                let mut b = n.peers.lock().unwrap();
                if let Some(p) = b.get_mut(&t) {
                    p.outbound = true;
                    p.since_ms = now_ms();
                }
                drop(b);
                log(&n.name, &format!("outbound peer {t} connected ({}/{MAX_OUTBOUND})", have + 1));
            } else if let Some(p) = n.peers.lock().unwrap().get_mut(&t) {
                p.fails += 1;
                p.last_seen_ms = now_ms();
                p.up = false;
            }
        }
        // inbound that went quiet is no longer part of the active set
        {
            let now = now_ms();
            for p in n.peers.lock().unwrap().values_mut() {
                if p.inbound && now.saturating_sub(p.last_seen_ms) > INBOUND_FRESH_MS {
                    p.inbound = false;
                    if !p.outbound {
                        p.up = false;
                    }
                }
            }
        }
        if round.is_multiple_of(12) {
            n.save_peer_book();
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// LAN discovery (mDNS-style, own tiny protocol): UDP multicast 239.255.70.86:47786 announces
/// {"qv":"lan1","g":<genesis>,"p":<port>} every 30 s; listeners learn ws://<sender-ip>:<port>/p2p/ws.
/// Only nodes whose API listens on a non-loopback address announce (others are not reachable).
pub fn start_lan_discovery(net: Arc<Net>, listen: &str) {
    use std::net::{Ipv4Addr, UdpSocket};
    let port: u16 = listen.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let announce = !listen.starts_with("127.") && !listen.starts_with("localhost") && port > 0;
    let group = Ipv4Addr::new(239, 255, 70, 86);
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 47786)).or_else(|_| UdpSocket::bind(("0.0.0.0", 0))) else { return };
    let _ = sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_multicast_loop_v4(true);
    let g = net.genesis_hex.clone();
    if announce {
        if let Ok(tx) = sock.try_clone() {
            let msg = serde_json::to_vec(&serde_json::json!({"qv": "lan1", "g": g, "p": port})).unwrap();
            std::thread::spawn(move || loop {
                let _ = tx.send_to(&msg, (group, 47786));
                std::thread::sleep(Duration::from_secs(30));
            });
        }
    }
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            let Ok((k, from)) = sock.recv_from(&mut buf) else { continue };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf[..k]) else { continue };
            if v["qv"] != "lan1" || v["g"].as_str() != Some(g.as_str()) {
                continue;
            }
            let Some(p) = v["p"].as_u64() else { continue };
            let a = format!("ws://{}:{p}/p2p/ws", from.ip());
            if !net.is_me(&a) && !net.peers.lock().unwrap().contains_key(&a) {
                log(&net.name, &format!("LAN peer discovered: {a}"));
                net.learn_from(&a, "lan", &from.ip().to_string());
            }
        }
    });
}

/// On a connection that hole punching made and where we are the WebSocket client: send our signed hello,
/// check the signed answer (same chain, the node we expected) and bind the connection to that node id,
/// so that requests for that node use it instead of the relay.
pub(crate) fn hello_over(net: &Arc<Net>, conn: &veylon_net::ws::Conn, expected_id: &str) -> Result<(), String> {
    let hello = net.signed_hello();
    let body = serde_json::to_vec(&hello).map_err(|e| e.to_string())?;
    let (st, rb) = conn.call("POST", "/p2p/hello", Some(&body), Duration::from_secs(10))?;
    if st != 200 {
        return Err(format!("hello answered HTTP {st}"));
    }
    let r: HelloResp = serde_json::from_slice(&rb).map_err(|e| format!("bad hello answer: {e}"))?;
    if r.genesis_hash != net.genesis_hex || !verify_hex_sig(&r.node_pk, &hello_resp_msg(&r, &hello.sig), &r.sig) {
        return Err("genesis mismatch or bad ML-DSA-65 hello-response signature".into());
    }
    let id = node_id_of(&r.node_pk);
    if id != expected_id {
        return Err(format!("the node that answered is {id}, not {expected_id}"));
    }
    if !net.link_ok(conn.id, &r.node_pk, r.ad.as_ref()) {
        return Err("the link is not encrypted by the node that answered".into());
    }
    veylon_net::ws::alias(conn.id, &relay_key(&id));
    Ok(())
}

/// Signed hello / peer exchange (PEX) handler, shared by the BFT (PoS) and PoW node modes.
pub fn handle_hello(net: &Arc<Net>, req: &Request) -> Response {
    let Ok(h) = serde_json::from_slice::<Hello>(&req.body) else {
        return Response::error(400, "bad hello");
    };
    if h.genesis_hash != net.genesis_hex {
        return Response::error(409, "genesis mismatch");
    }
    if now_ms().abs_diff(h.ts_ms) > 300_000 {
        return Response::error(400, "hello timestamp skew > 5 min");
    }
    if !verify_hex_sig(&h.node_pk, &hello_msg(&h), &h.sig) {
        return Response::error(401, "bad ML-DSA-65 hello signature");
    }
    if net.trust.lock().unwrap().is_banned(&crate::trust::id_of_pk(&h.node_pk)) {
        return Response::error(403, "this node identity was evicted or revoked");
    }
    if net.is_mesh() && !net.peers.lock().unwrap().get(&h.from).map(|p| p.inbound || p.outbound).unwrap_or(false) && net.mesh_counts().1 >= MAX_INBOUND {
        return Response::error(503, "inbound slots full; try another peer");
    }
    // a relayed hello came over the relay's connection, which must not be bound to the sender
    if let Some(cid) = req.conn_id.filter(|_| req.q("relayed").is_none()) {
        if !net.link_ok(cid, &h.node_pk, h.ad.as_ref()) {
            return Response::error(401, "the link is not encrypted by the node that signed the hello");
        }
        veylon_net::ws::alias(cid, &h.from); // reach this peer over its own (outbound) connection
        if h.from.starts_with("nat://") {
            // names behind NAT are not unique; the key is, and the hello above was signed with it
            veylon_net::ws::alias(cid, &relay_key(&node_id_of(&h.node_pk)));
        } else if veylon_net::ws::is_punched(cid) {
            // a direct connection made by hole punching: the signed hello proves who is on the other end
            veylon_net::ws::alias(cid, &relay_key(&node_id_of(&h.node_pk)));
        }
    }
    if node_id_of(&h.node_pk) != net.node_id {
        net.add_peer(&h.from, &h.name);
    }
    if let Some(p) = net.peers.lock().unwrap().get_mut(&h.from) {
        p.node_id = node_id_of(&h.node_pk);
        if p.source.is_empty() {
            p.source = "inbound".into();
            p.first_seen_ms = now_ms();
        }
    }
    if let Some(ad) = h.ad.clone() {
        net.accept_ad(ad, &h.from);
    }
    let mut peers = net.shareable_peers();
    peers.push(net.me());
    if !is_local(&h.from) {
        peers.retain(|p| !is_local(p));
    }
    let mut r = HelloResp {
        name: net.name.clone(),
        genesis_hash: net.genesis_hex.clone(),
        peers,
        node_pk: hex::encode(net.identity.public_key()),
        sig: String::new(),
        ad: net.my_ad(),
    };
    r.sig = hex::encode(net.identity.sign(&hello_resp_msg(&r, &h.sig)));
    Response::json(&r)
}

/// Start P2P background loops; returns the HTTP/WebSocket handler for `/p2p/*`. If `listen` is
/// given, also serve it on a dedicated port (otherwise it is mounted on the RPC port).
pub fn start(engine: Shared, net: Arc<Net>, listen: Option<&str>) -> Result<veylon_net::Handler, String> {
    let (e2, n2) = (engine.clone(), net.clone());
    let handler = Arc::new(move |req: Request| -> Response {
        let (engine, net) = (&e2, &n2);
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/p2p/hello") => handle_hello(net, &req),
            ("POST", "/p2p/msg") => {
                let Ok(env) = serde_json::from_slice::<Envelope>(&req.body) else {
                    return Response::error(400, "bad msg");
                };
                let (e3, n3) = (engine.clone(), net.clone());
                let _ = std::thread::Builder::new()
                    .name("veylon-p2p-msg".into())
                    .stack_size(16 * 1024 * 1024)
                    .spawn(move || handle_msg(&e3, &n3, env));
                Response::json(&serde_json::json!({"ok": true}))
            }
            ("GET", "/p2p/status") => {
                let mut s = engine.lock().unwrap().status();
                s["peers"] = serde_json::json!(net.peer_addrs());
                Response::json(&s)
            }
            ("GET", "/p2p/blocks") => {
                let from = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1);
                let limit = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(200usize).min(1000);
                Response::json(&engine.lock().unwrap().blocks_from(from, limit))
            }
            ("GET", p) if p.starts_with("/p2p/block/") => {
                let Ok(h) = from_hex32(&p["/p2p/block/".len()..]) else { return Response::error(400, "bad hash") };
                let e = engine.lock().unwrap();
                match e.replica.get_block(&h).cloned().or_else(|| e.store.get_by_hash(&h)) {
                    Some(b) => Response::json(&b),
                    None => Response::error(404, "unknown block"),
                }
            }
            _ => Response::error(404, "not found"),
        }
    });
    let handler: veylon_net::Handler = handler;
    veylon_net::ws::set_outbound_handler(handler.clone());
    if let Some(listen) = listen {
        serve(listen, false, handler.clone()).map_err(|e| format!("p2p listen {listen}: {e}"))?;
    }

    // pacemaker ticker
    let (e, n) = (engine.clone(), net.clone());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(50));
        e.lock().unwrap().tick();
        flush(&e, &n);
    });

    // discovery: hello to bootnodes + known peers (+ peer book, seed lists)
    start_discovery(net.clone());

    // sync: poll peer status, catch up from the best peer
    let (e, n) = (engine.clone(), net.clone());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        let my_h = e.lock().unwrap().state.height;
        let mut best: Option<(String, u64)> = None;
        let mut max_view = 0u64;
        let mut responded = 0usize;
        for p in n.peer_addrs() {
            if let Ok(s) = get_json::<serde_json::Value>(&p, "/p2p/status") {
                let h = s["height"].as_u64().unwrap_or(0);
                responded += 1;
                max_view = max_view.max(s["view"].as_u64().unwrap_or(0)).max(s["high_qc_view"].as_u64().unwrap_or(0));
                if let Some(pi) = n.peers.lock().unwrap().get_mut(&p) {
                    pi.name = s["node"].as_str().unwrap_or("").to_string();
                    pi.role = s["role"].as_str().unwrap_or("").to_string();
                    pi.height = h;
                    pi.view = s["view"].as_u64().unwrap_or(0);
                    pi.protocol_version = s["protocol_version"].as_u64().unwrap_or(0) as u32;
                    pi.peers = s["peers"].as_array().map(|a| a.len()).unwrap_or(0);
                    pi.last_seen_ms = now_ms();
                    pi.up = true;
                }
                if h > best.as_ref().map(|b| b.1).unwrap_or(my_h) {
                    best = Some((p.clone(), h));
                }
            }
        }
        let best_h = best.as_ref().map(|b| b.1).unwrap_or(my_h);
        if let Some((peer, h)) = best {
            if h > my_h + 2 {
                log(&n.name, &format!("syncing from {peer}: local height {my_h}, peer height {h}"));
            }
            let mut from = my_h + 1;
            while let Ok(blocks) = get_json::<Vec<Block>>(&peer, &format!("/p2p/blocks?from={from}&limit=100")) {
                if blocks.is_empty() {
                    break;
                }
                let n_blocks = blocks.len();
                let mut eng = e.lock().unwrap();
                for b in blocks {
                    from = b.header.height + 1;
                    if eng.replica.has_block(&b.hash()) {
                        continue;
                    }
                    if let Err(err) = eng.handle_proposal(b, true) {
                        log(&n.name, &format!("sync: {err}"));
                        break;
                    }
                }
                drop(eng);
                if n_blocks < 100 {
                    break;
                }
            }
        }
        // Validator restarted without its safety file (stateless container): only start voting once
        // caught up, and never in a view at or below what the network has already reached.
        if responded > 0 {
            let caught_up = e.lock().unwrap().state.height + 3 >= best_h;
            if caught_up {
                e.lock().unwrap().release_vote_guard(max_view);
            }
        }
    });
    Ok(handler)
}

#[cfg(test)]
mod dead_address_tests {
    use super::*;

    const GONE: &str = "ws://[2001:db8::1]:9722/p2p/ws"; // documentation range: on no interface

    #[test]
    fn only_an_ipv6_address_this_computer_lost_counts_as_gone() {
        assert!(v6_gone(GONE));
        assert!(!v6_gone("ws://[::1]:9722/p2p/ws"));
        assert!(!v6_gone("wss://door.example.org/p2p/ws"));
        assert!(!v6_gone("ws://203.0.113.7:9722/p2p/ws"));
    }

    #[test]
    fn a_node_never_advertises_an_address_it_no_longer_holds() {
        let net = Net::new(GONE.into(), "n1".into(), "00".repeat(32), vec![], [7u8; 32]);
        assert_eq!(net.me(), "nat://n1");
        assert!(net.my_ad().is_none(), "no relay yet, so there is nothing true to advertise");
    }
}

#[cfg(test)]
mod pq_link_tests {
    use super::*;

    #[test]
    fn the_signer_runs_the_channel_and_a_node_that_encrypts_is_not_taken_in_plain() {
        use LinkVerdict::*;
        assert_eq!(link_verdict(Some("a"), "a", true, false, false), Keep);
        assert_eq!(link_verdict(Some("b"), "a", false, false, false), WrongKey, "someone in between");
        // older nodes and nodes with the module off
        assert_eq!(link_verdict(None, "a", false, false, false), Keep);
        assert_eq!(link_verdict(None, "a", false, true, true), Keep);
        // a node that says it encrypts: the first contact passes, later ones do not
        assert_eq!(link_verdict(None, "a", true, false, false), Keep);
        assert_eq!(link_verdict(None, "a", true, true, false), Downgraded);
        assert_eq!(link_verdict(None, "a", true, false, true), Downgraded);
    }

    #[test]
    fn the_newest_signed_advertisement_decides() {
        let genesis = "00".repeat(32);
        let net = Net::new("nat://a".into(), "a".into(), genesis.clone(), vec![], [7u8; 32]);
        let key = veylon_crypto::mldsa::SigningKey::from_seed(&[8u8; 32]);
        let pk = hex::encode(key.public_key());
        let t = now_ms();
        let ad = seeds::make_ad_with(&key, "ws://203.0.113.7:9546/p2p/ws", &[], &genesis, 1, t);
        assert!(!net.advertises_pq(&pk, None), "nothing is known about it");
        assert!(net.advertises_pq(&pk, Some(&ad)));
        // a changed advertisement is not believed
        let forged = Ad { caps: ad.caps & !seeds::CAP_PQWS, ts_ms: t + 1000, ..ad.clone() };
        assert!(!net.advertises_pq(&pk, Some(&forged)));
        net.ads.lock().unwrap().insert(seeds::node_address_id(&key.public_key()), ad.clone());
        assert!(net.advertises_pq(&pk, Some(&forged)), "the forged one must not replace the real one");
        // the node switched the module off: its newer advertisement counts, a replayed old one does not
        let off = Ad { caps: seeds::CAP_BLOCKS | seeds::CAP_INBOUND, ts_ms: t + 2000, ..ad.clone() };
        net.ads.lock().unwrap().insert(seeds::node_address_id(&key.public_key()), off);
        assert!(!net.advertises_pq(&pk, Some(&ad)));
    }
}
