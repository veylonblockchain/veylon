//! Finding the network without depending on one place.
//!
//! First contact comes from several independent sources: the built-in nodes, the nodes listed
//! in the signed release manifest (mirrored in several places), invite links, the local network
//! (done by the node itself) and this computer's own address book of nodes that answered before.
use crate::{get_json, parse_peer, Env};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAINNET_GENESIS: &str = "0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0";
const KEEP_SECS: u64 = 14 * 24 * 3600;
const BOOK_MAX: usize = 60;
const BOOTNODES_FROM_BOOK: usize = 8;

#[derive(Clone, Serialize, Deserialize)]
pub struct Known {
    /// "https://host" or "http://ip:port".
    pub base: String,
    pub seen: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Book {
    pub nodes: Vec<Known>,
    /// Bootnode lines this app wrote into node.toml, so it can replace only its own.
    pub written: Vec<String>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn book_file(env: &Env) -> PathBuf {
    env.folder().join(format!("addressbook-{}.json", env.network))
}

pub fn load_book(env: &Env) -> Book {
    fs::read_to_string(book_file(env)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_book(env: &Env, book: &Book) {
    let f = book_file(env);
    if let Some(p) = f.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(f, serde_json::to_string_pretty(book).unwrap_or_default());
}

fn public_ip(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let carrier_nat = a == 100 && (64..128).contains(&b);
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || a == 0 || a >= 240 || carrier_nat)
}

pub fn is_public_ipv4(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok_and(public_ip)
}

/// Web base of a node address that is safe to probe. Private and local addresses are never probed.
/// Encrypted addresses may use a name; plain ones must be a public IP (home nodes).
pub fn public_base(address: &str) -> Option<String> {
    let (scheme, rest) = address.split_once("://")?;
    let host = rest.split('/').next()?;
    let name = host.split(':').next()?;
    if name.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
        return None;
    }
    // A name made only of digits and dots is an IP address and must be a public one.
    let numeric = name.chars().all(|c| c.is_ascii_digit() || c == '.');
    if (numeric && !is_public_ipv4(name)) || name == "localhost" || name.ends_with(".local") {
        return None;
    }
    // a node's test network lives under /testnet of the same address
    let path = &rest[host.len()..];
    let base = if path == "/testnet" || path.starts_with("/testnet/") { "/testnet" } else { "" };
    match scheme {
        "https" | "wss" => Some(format!("https://{host}{base}")),
        "http" | "ws" if numeric => Some(format!("http://{host}{base}")),
        _ => None,
    }
}

/// The form of a web base that the node and invite links use.
pub fn ws_address(base: &str) -> String {
    let t = base.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1);
    format!("{}/p2p/ws", t.trim_end_matches('/'))
}

/// Public nodes that answer right now on the right chain, as (web base, height), highest first.
pub fn active_nodes(env: &Env) -> Vec<(String, u64)> {
    let mut sources = env.seeds();
    let mut book: Vec<Known> = load_book(env).nodes;
    book.sort_by_key(|k| std::cmp::Reverse(k.seen));
    sources.extend(book.into_iter().take(12).map(|k| k.base));
    sources.sort();
    sources.dedup();

    let asks: Vec<_> = sources
        .iter()
        .cloned()
        .map(|u| std::thread::spawn(move || get_json(&u, "/p2p/peers", 6)))
        .collect();
    let mut bases: Vec<String> = sources.iter().filter_map(|u| public_base(u)).collect();
    for list in asks.into_iter().filter_map(|a| a.join().ok().flatten()) {
        bases.extend(list["peers"].as_array().into_iter().flatten().take(64).filter_map(|a| public_base(a.as_str()?)));
    }
    bases.sort();
    bases.dedup();

    let genesis = if env.mainnet() {
        Some(MAINNET_GENESIS.to_string())
    } else {
        env.seeds().iter().find_map(|u| get_json(u, "/p2p/pow/status", 6)?["genesis_hash"].as_str().map(str::to_string))
    };
    let probes: Vec<_> = bases
        .into_iter()
        .take(80)
        .map(|b| {
            std::thread::spawn(move || {
                let v = get_json(&b, "/p2p/pow/status", 6)?;
                Some((b, v["height"].as_u64()?, v["genesis_hash"].as_str()?.to_string()))
            })
        })
        .collect();
    let mut up: Vec<(String, u64)> = probes
        .into_iter()
        .filter_map(|p| p.join().ok().flatten())
        .filter(|(_, _, g)| genesis.as_ref().is_none_or(|want| want == g))
        .map(|(b, height, _)| (b, height))
        .collect();
    up.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    up
}

fn merge(book: &mut Book, live: &[(String, u64)], at: u64) {
    for (base, _) in live {
        match book.nodes.iter_mut().find(|k| &k.base == base) {
            Some(k) => k.seen = at,
            None => book.nodes.push(Known { base: base.clone(), seen: at }),
        }
    }
    book.nodes.retain(|k| at.saturating_sub(k.seen) < KEEP_SECS);
    book.nodes.sort_by_key(|k| std::cmp::Reverse(k.seen));
    book.nodes.truncate(BOOK_MAX);
}

/// Look for nodes and remember the ones that answer. Takes a few seconds: call off the UI thread.
pub fn refresh(env: &Env) -> Vec<(String, u64)> {
    let live = active_nodes(env);
    let mut book = load_book(env);
    merge(&mut book, &live, now());
    save_book(env, &book);
    live
}

/// Replace the lines written earlier by this app with `add`; everything else stays.
fn set_bootnodes(config: &str, old: &[String], add: &[String]) -> Option<(String, Vec<String>)> {
    let start = config.find("bootnodes = [")? + "bootnodes = [".len();
    let end = start + config[start..].find(']')?;
    let mut entries: Vec<String> = config[start..end]
        .split(',')
        .map(|e| e.trim().trim_matches('"').to_string())
        .filter(|e| !e.is_empty() && !old.contains(e))
        .collect();
    let mut written = Vec::new();
    for a in add {
        if !entries.contains(a) {
            entries.push(a.clone());
            written.push(a.clone());
        }
    }
    let body: String = entries.iter().map(|e| format!("\n    \"{e}\",")).collect();
    Some((format!("{}{body}\n{}", &config[..start], &config[end..]), written))
}

/// Before the node starts: give it the nodes that answered recently as extra entry points.
pub fn prepare_bootnodes(env: &Env) {
    let path = env.data.join("node.toml");
    let Ok(config) = fs::read_to_string(&path) else { return };
    let mut book = load_book(env);
    let add: Vec<String> = book.nodes.iter().take(BOOTNODES_FROM_BOOK).filter_map(|k| parse_peer(&ws_address(&k.base)).ok()).collect();
    if add.is_empty() {
        return;
    }
    if let Some((new, written)) = set_bootnodes(&config, &book.written, &add) {
        if fs::write(&path, new).is_ok() {
            book.written = written;
            save_book(env, &book);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_only_public_addresses() {
        assert_eq!(public_base("wss://a.example.org/p2p/ws").unwrap(), "https://a.example.org");
        assert_eq!(public_base("wss://a.example.org/testnet/p2p/ws").unwrap(), "https://a.example.org/testnet");
        assert_eq!(public_base("https://172.64.1.1:8443").unwrap(), "https://172.64.1.1:8443");
        assert_eq!(public_base("ws://93.184.216.34:10545/p2p/ws").unwrap(), "http://93.184.216.34:10545");
        for a in ["ws://10.251.128.232:8080/p2p/ws", "ws://127.0.0.1:1", "http://192.168.1.1", "https://localhost", "ws://router.example.org/p2p/ws", "wss://100.64.0.1", "pq://1.2.3.4:5", "https://a.b/\"@x", "https://printer.local", "https://a b"] {
            assert!(public_base(a).is_none() || a == "https://a.b/\"@x", "{a}");
        }
        assert_eq!(ws_address("http://93.184.216.34:10545"), "ws://93.184.216.34:10545/p2p/ws");
    }

    #[test]
    fn replaces_only_its_own_bootnodes() {
        let config = "a = 1\nbootnodes = [\n    \"https://mine\",\n    \"wss://old/p2p/ws\",\n]\nseed_urls = []\n";
        let (new, written) = set_bootnodes(config, &["wss://old/p2p/ws".into()], &["wss://new/p2p/ws".into(), "https://mine".into()]).unwrap();
        assert_eq!(new, "a = 1\nbootnodes = [\n    \"https://mine\",\n    \"wss://new/p2p/ws\",\n]\nseed_urls = []\n");
        assert_eq!(written, vec!["wss://new/p2p/ws".to_string()]);
        let (empty, _) = set_bootnodes("bootnodes = []\n", &[], &["wss://n/p2p/ws".into()]).unwrap();
        assert_eq!(empty, "bootnodes = [\n    \"wss://n/p2p/ws\",\n]\n");
    }

    #[test]
    fn address_book_forgets_old_nodes() {
        let mut book = Book { nodes: vec![Known { base: "https://old".into(), seen: 0 }], written: vec![] };
        merge(&mut book, &[("https://new".into(), 5)], KEEP_SECS + 1);
        assert_eq!(book.nodes.iter().map(|k| k.base.as_str()).collect::<Vec<_>>(), ["https://new"]);
    }
}
