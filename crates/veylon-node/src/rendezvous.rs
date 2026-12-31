//! A meeting place that belongs to nobody: the public BitTorrent DHT (BEP 5).
//!
//! On a normal day the built-in doors and the web seed lists are enough. If every one of them is
//! gone, a new node still has this: a node with an open public port lists it in the DHT under an id
//! made from the genesis hash, and any node can ask the DHT for that id. What comes back are only
//! address hints. Each one is dialled like any other peer, must show the same genesis and earns
//! trust the usual way, so a stranger who lists junk there costs failed connections and nothing else.

use crate::engine::log;
use crate::p2p::Net;
use mainline::{Dht, Id};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// How often a node asks and lists itself again. DHT entries are dropped after about half an hour.
const EVERY: Duration = Duration::from_secs(600);
/// A node with no outgoing peer asks much sooner.
const ALONE_EVERY: Duration = Duration::from_secs(60);
/// Most hints taken from one answer.
const PER_LOOK: usize = 32;

static ON: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicU64 = AtomicU64::new(0);
static LISTED: AtomicBool = AtomicBool::new(false);

/// Counts only, never addresses.
pub fn status() -> serde_json::Value {
    serde_json::json!({"on": ON.load(Ordering::Relaxed), "found": FOUND.load(Ordering::Relaxed), "listed": LISTED.load(Ordering::Relaxed)})
}

/// The DHT id of one chain.
pub fn info_id(genesis_hex: &str) -> [u8; 20] {
    let h = veylon_crypto::hash::hash("veylon.rendezvous.v1", &[genesis_hex.as_bytes()]);
    let mut id = [0u8; 20];
    id.copy_from_slice(&h[..20]);
    id
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

/// The peer URL for one DHT answer, if it is worth dialling. Low ports are refused, so that nobody
/// can point the nodes of the network at another host's web or mail server.
pub fn hint(a: SocketAddrV4, private_ok: bool) -> Option<String> {
    if a.port() < 1024 || (!private_ok && !public_v4(*a.ip())) {
        return None;
    }
    Some(format!("ws://{a}/p2p/ws"))
}

/// Our own port, when our advertised address is a public IPv4 one.
pub fn listed_port(me: &str) -> Option<u16> {
    let host = me.strip_prefix("ws://")?.split('/').next()?;
    let a: SocketAddrV4 = host.parse().ok()?;
    (public_v4(*a.ip()) && a.port() >= 1024).then_some(a.port())
}

/// Only the public networks meet here; a private test chain never shows up outside.
pub fn wanted(chain_id: &str) -> bool {
    matches!(chain_id, "veylon-mainnet" | "veylon-testnet-v3") && std::env::var_os("QV_NO_DHT").is_none() && !veylon_net::proxy::enabled()
}

pub fn start(net: Arc<Net>, chain_id: &str, name: String) {
    if !wanted(chain_id) {
        return;
    }
    ON.store(true, Ordering::Relaxed);
    let id = Id::from(info_id(&net.genesis_hex));
    std::thread::spawn(move || run(net, id, name));
}

fn run(net: Arc<Net>, id: Id, name: String) {
    let dht = loop {
        match Dht::client() {
            Ok(d) => break d,
            Err(e) => {
                log(&name, &format!("public DHT not started: {e}"));
                std::thread::sleep(EVERY);
            }
        }
    };
    // give the ordinary ways in a head start, and the door time to learn our address
    std::thread::sleep(Duration::from_secs(10));
    let mut last = u64::MAX;
    loop {
        if !joined(&dht) {
            log(&name, "public DHT: no answer yet (UDP may be blocked on this network)");
            std::thread::sleep(ALONE_EVERY);
            continue;
        }
        let found = look(&dht, id, net.private_ok());
        for url in &found {
            net.learn_from(url, "dht", "dht");
        }
        let n = found.len() as u64;
        FOUND.store(n, Ordering::Relaxed);
        if n != last {
            log(&name, &format!("public DHT: {n} node address(es) found"));
            last = n;
        }
        if let Some(port) = listed_port(&net.me()) {
            let done = announce(&dht, id, port);
            if let Err(e) = &done {
                log(&name, &format!("public DHT: the open door was not listed: {e}"));
            }
            if done.is_ok() && !LISTED.load(Ordering::Relaxed) {
                log(&name, "public DHT: this node's open door is listed there");
            }
            LISTED.store(done.is_ok(), Ordering::Relaxed);
        } else {
            LISTED.store(false, Ordering::Relaxed);
        }
        let alone = net.mesh_counts().0 == 0;
        std::thread::sleep(if alone { ALONE_EVERY } else { EVERY });
    }
}

#[allow(deprecated)]
fn announce(dht: &Dht, id: Id, port: u16) -> Result<(), String> {
    dht.announce_peer(id, Some(port)).map(|_| ()).map_err(|e| e.to_string())
}

#[allow(deprecated)]
fn joined(dht: &Dht) -> bool {
    dht.bootstrapped()
}

/// A random sample of the answers, so that junk listed by a stranger cannot push the honest
/// entries out for long.
#[allow(deprecated)]
fn look(dht: &Dht, id: Id, private_ok: bool) -> Vec<String> {
    let mut all: Vec<SocketAddrV4> = dht.get_peers(id).flatten().take(4096).collect();
    all.sort();
    all.dedup();
    let mut urls: Vec<(u64, String)> = all.into_iter().filter_map(|a| hint(a, private_ok)).map(|u| (crate::p2p::rand_u64(), u)).collect();
    urls.sort();
    urls.into_iter().take(PER_LOOK).map(|(_, u)| u).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sock(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_high_ports_are_taken() {
        assert_eq!(hint(sock("8.8.4.4:9546"), false).as_deref(), Some("ws://8.8.4.4:9546/p2p/ws"));
        for bad in ["8.8.4.4:80", "8.8.4.4:25", "10.0.0.1:9546", "192.168.1.2:9546", "127.0.0.1:9546", "100.64.0.1:9546", "0.0.0.0:9546", "224.0.0.1:9546", "203.0.113.7:9546"] {
            assert_eq!(hint(sock(bad), false), None, "{bad}");
        }
        assert!(hint(sock("127.0.0.1:9546"), true).is_some());
    }

    #[test]
    fn a_node_lists_itself_only_with_a_public_ipv4_address() {
        assert_eq!(listed_port("ws://8.8.4.4:9546/p2p/ws"), Some(9546));
        for me in ["ws://192.168.1.2:9546/p2p/ws", "ws://[2001:db8::1]:9546/p2p/ws", "wss://a.example/p2p/ws", "nat://abc", ""] {
            assert_eq!(listed_port(me), None, "{me}");
        }
    }

    #[test]
    fn chains_meet_under_different_ids_and_test_chains_stay_private() {
        assert_ne!(info_id("aa"), info_id("bb"));
        assert_eq!(info_id("aa"), info_id("aa"));
        assert!(!wanted("veylon-devnet-sm"));
    }

    /// One node lists a port and another finds it, over a DHT made only of local test nodes.
    #[test]
    fn a_listed_node_is_found() {
        let testnet = mainline::Testnet::builder(10).build().unwrap();
        let node = || Dht::builder().bootstrap(&testnet.bootstrap).bind_address(Ipv4Addr::LOCALHOST).build().unwrap();
        let (a, b) = (node(), node());
        let id = Id::from(info_id("test"));
        announce(&a, id, 9546).unwrap();
        let found = look(&b, id, true);
        assert!(found.iter().any(|u| u.ends_with(":9546/p2p/ws")), "{found:?}");
    }

    /// The same against the real public DHT, under a random id so that no Veylon node meets it.
    /// Needs the internet, so it runs only when asked for (`-- --ignored`). Prints no address.
    #[test]
    #[ignore]
    fn real_public_dht_round_trip() {
        let id = Id::from(info_id(&format!("{:x}{:x}", crate::p2p::rand_u64(), crate::p2p::rand_u64())));
        let (a, b) = (Dht::client().unwrap(), Dht::client().unwrap());
        assert!(joined(&a) && joined(&b), "the public DHT did not answer");
        let t = std::time::Instant::now();
        announce(&a, id, 29546).unwrap();
        let listed = t.elapsed();
        let found = look(&b, id, false);
        println!("listed in {listed:?}, found {} in {:?}", found.len(), t.elapsed() - listed);
        assert!(found.iter().any(|u| u.ends_with(":29546/p2p/ws")), "our entry did not come back");
    }
}
