//! Where a node finds its first peers when its own address book is empty or dead:
//! built-in bootnodes, an ML-DSA-65 signed seed list, DNS seeds, signed peer advertisements and
//! invite links. Everything here is an address *hint*: a peer is only used after a signed hello
//! with the right genesis hash, and every block is still fully verified.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, ToSocketAddrs};
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_crypto::mldsa::{self, SigningKey};

pub const INVITE: &str = "veylon://peer/";
pub const NODE_INVITE: &str = "veylon://node/";

/// The permanent address of a node: 160 bits of the hash of its public key. It never changes,
/// whatever IP address or tunnel the node uses today.
pub fn node_address_id(pk: &[u8]) -> String {
    to_hex(&hash("veylon.nodeid.v0", &[pk]))[..40].to_string()
}

/// "veylon://node/<id>" or "veylon://node/<id>@<where it was last>" -> (id, hint)
pub fn parse_node(text: &str) -> Option<(String, Option<String>)> {
    let t = text.trim().strip_prefix(NODE_INVITE)?;
    let (id, hint) = match t.split_once('@') {
        Some((id, hint)) => (id, Some(parse_peer(hint).ok()?)),
        None => (t.trim_end_matches('/'), None),
    };
    (id.len() == 40 && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| (id.to_ascii_lowercase(), hint))
}

pub fn node_link(id: &str, addr: Option<&str>) -> String {
    match addr {
        Some(a) => format!("{NODE_INVITE}{id}@{a}"),
        None => format!("{NODE_INVITE}{id}"),
    }
}

/// Text typed by the operator, checked and kept in canonical form.
pub fn parse_entry(text: &str) -> Result<String, String> {
    if text.trim().starts_with(NODE_INVITE) {
        let (id, hint) = parse_node(text).ok_or("not a Veylon node address")?;
        Ok(node_link(&id, hint.as_deref()))
    } else {
        parse_peer(text)
    }
}

/// Compiled into the program. Entries only apply to the chain with their genesis hash.
const BUILTIN_JSON: &str = include_str!("bootnodes.json");
/// Keys allowed to sign seed lists (ML-DSA-65 public keys, hex): the seed-list key and the release key.
const SEEDLIST_PK_HEX: &str = include_str!("seedlist_pk.hex");

/// Mirrors of the signed seed list. Peers also serve it at `/p2p/seedlist`.
pub const SEEDLIST_URLS: &[&str] = &[
    "https://aegisai-sol.github.io/veylon-site/seedlist-mainnet.json",
    "https://raw.githubusercontent.com/aegisai-sol/veylon-site/main/seedlist-mainnet.json",
];

pub const AD_MAX_AGE_MS: u64 = 24 * 3600 * 1000;
pub const AD_MAX_SKEW_MS: u64 = 10 * 60 * 1000;
pub const CAP_BLOCKS: u32 = 1;
pub const CAP_INBOUND: u32 = 2;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Bootnode {
    pub addr: String,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub genesis_hash: String,
}

pub fn builtin(genesis_hex: &str) -> Vec<Bootnode> {
    let all: Vec<Bootnode> = serde_json::from_str(BUILTIN_JSON).unwrap_or_default();
    all.into_iter().filter(|b| b.genesis_hash == genesis_hex).collect()
}

/// Release-manager and seed-list public keys compiled into this binary.
pub fn trusted_keys() -> Vec<Vec<u8>> {
    [SEEDLIST_PK_HEX, crate::release::RELEASE_PK_HEX]
        .iter()
        .filter_map(|h| hex::decode(h.trim()).ok())
        .filter(|k| !k.is_empty())
        .collect()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SeedList {
    pub version: u64,
    /// unix seconds
    pub expires: u64,
    pub genesis_hash: String,
    #[serde(default)]
    pub nodes: Vec<Bootnode>,
    /// host names (optionally host:port) whose A/AAAA records are public nodes
    #[serde(default)]
    pub dns_seeds: Vec<String>,
}

/// `list` is the exact signed JSON text, so no canonical form is needed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedList {
    pub list: String,
    pub sig: String,
}

fn list_msg(list: &str) -> H256 {
    hash("veylon.seedlist.v1", &[list.as_bytes()])
}

pub fn sign_list(key: &SigningKey, list: &str) -> SignedList {
    SignedList { list: list.to_string(), sig: hex::encode(key.sign(&list_msg(list))) }
}

/// Signature and genesis check only; used to find the rollback floor of a stored (maybe expired) list.
pub fn open_list(s: &SignedList, genesis_hex: &str, keys: &[Vec<u8>]) -> Result<SeedList, String> {
    let sig = hex::decode(s.sig.trim()).map_err(|_| "seed list is not signed")?;
    if !keys.iter().any(|k| mldsa::verify(k, &list_msg(&s.list), &sig)) {
        return Err("seed list signature is not from a trusted key".into());
    }
    let l: SeedList = serde_json::from_str(&s.list).map_err(|e| format!("seed list: {e}"))?;
    if l.genesis_hash != genesis_hex {
        return Err("seed list is for another network (genesis mismatch)".into());
    }
    Ok(l)
}

/// Full check of a fetched list: signed, right chain, not expired, not older than `floor`.
pub fn verify_list(s: &SignedList, genesis_hex: &str, keys: &[Vec<u8>], now_s: u64, floor: u64) -> Result<SeedList, String> {
    let l = open_list(s, genesis_hex, keys)?;
    if l.expires <= now_s {
        return Err(format!("seed list v{} has expired", l.version));
    }
    if l.version < floor {
        return Err(format!("seed list v{} is older than v{floor} already seen (rollback refused)", l.version));
    }
    Ok(l)
}

/// Signed peer advertisement: a public node says "reach me here"; others pass it on unchanged.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ad {
    pub addr: String,
    pub genesis_hash: String,
    pub height: u64,
    pub caps: u32,
    pub ts_ms: u64,
    pub node_pk: String,
    /// signature over the fields above (what 2.1.0 nodes check)
    pub sig: String,
    /// more ways to reach the same node (other transport, Tor, I2P)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires_ms: u64,
    /// second signature that also covers `addrs` and `expires_ms`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig2: String,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

pub const AD_MAX_ALT: usize = 4;

fn ad_msg2(a: &Ad) -> H256 {
    hash("veylon.p2p.ad.v2", &[&ad_msg(a)[..], a.addrs.join("\n").as_bytes(), &a.expires_ms.to_le_bytes()])
}

fn ad_msg(a: &Ad) -> H256 {
    hash("veylon.p2p.ad.v1", &[a.genesis_hash.as_bytes(), a.addr.as_bytes(), &a.height.to_le_bytes(), &a.caps.to_le_bytes(), &a.ts_ms.to_le_bytes()])
}

#[cfg(test)]
pub fn make_ad(key: &SigningKey, addr: &str, genesis_hex: &str, height: u64, ts_ms: u64) -> Ad {
    make_ad_with(key, addr, &[], genesis_hex, height, ts_ms)
}

pub fn make_ad_with(key: &SigningKey, addr: &str, alt: &[String], genesis_hex: &str, height: u64, ts_ms: u64) -> Ad {
    let addrs = alt.iter().filter(|a| valid_address(a) && *a != addr).take(AD_MAX_ALT).cloned().collect();
    let mut a = Ad { addr: addr.into(), genesis_hash: genesis_hex.into(), height, caps: CAP_BLOCKS | CAP_INBOUND, ts_ms, node_pk: hex::encode(key.public_key()), addrs, expires_ms: ts_ms + AD_MAX_AGE_MS, ..Default::default() };
    a.sig = hex::encode(key.sign(&ad_msg(&a)));
    a.sig2 = hex::encode(key.sign(&ad_msg2(&a)));
    a
}

pub fn verify_ad(a: &Ad, genesis_hex: &str, now_ms: u64) -> Result<(), &'static str> {
    if a.genesis_hash != genesis_hex {
        return Err("genesis mismatch");
    }
    if a.ts_ms + AD_MAX_AGE_MS < now_ms || (a.expires_ms != 0 && a.expires_ms < now_ms) {
        return Err("expired");
    }
    if a.ts_ms > now_ms + AD_MAX_SKEW_MS {
        return Err("from the future");
    }
    if !valid_address(&a.addr) || a.addrs.len() > AD_MAX_ALT || !a.addrs.iter().all(|x| valid_address(x)) {
        return Err("bad address");
    }
    let (Ok(pk), Ok(sig)) = (hex::decode(&a.node_pk), hex::decode(&a.sig)) else { return Err("unsigned") };
    if !mldsa::verify(&pk, &ad_msg(a), &sig) {
        return Err("bad signature");
    }
    // without sig2 the extra fields are unsigned, so none may be present
    if a.sig2.is_empty() {
        if !a.addrs.is_empty() || a.expires_ms != 0 {
            return Err("bad signature");
        }
    } else if !hex::decode(&a.sig2).map(|s| mldsa::verify(&pk, &ad_msg2(a), &s)).unwrap_or(false) {
        return Err("bad signature");
    }
    Ok(())
}

/// A dialable peer address as it may appear on the wire.
pub fn valid_address(a: &str) -> bool {
    if a.starts_with("relay://") {
        return relay_parts(a).is_some();
    }
    let ok_scheme = ["wss://", "ws://", "pq://"].iter().any(|s| a.starts_with(s) && a.len() > s.len());
    ok_scheme && a.len() <= 200 && a.chars().all(|c| c.is_ascii_alphanumeric() || "._-:/@[]".contains(c))
}

/// `relay://<node id>@<address of a public peer>`: a node behind NAT (a home router), reached through
/// a public peer it keeps a connection open to. Returns (node id, peer address). The relay only
/// carries bytes: every answer is signed by the node itself and checked by the asker, so a relay can
/// drop or delay but not forge. One hop only, no relay inside a relay.
pub fn relay_parts(a: &str) -> Option<(&str, &str)> {
    let (id, inner) = a.strip_prefix("relay://")?.split_once('@')?;
    let ok = a.len() <= 200 && id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit()) && !inner.starts_with("relay://") && valid_address(inner);
    ok.then_some((id, inner))
}

pub fn host_of(addr: &str) -> String {
    let rest = addr.split("://").last().unwrap_or(addr);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let hp = rest.split('/').next().unwrap_or(rest);
    if let Some(v6) = hp.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6).to_ascii_lowercase();
    }
    hp.split(':').next().unwrap_or(hp).to_ascii_lowercase()
}

/// RFC 2606 / test names. Mainnet never lists these as public doors.
pub fn is_placeholder(addr: &str) -> bool {
    let h = host_of(addr);
    h.split('.').any(|label| label == "example") || h.ends_with(".invalid") || h.ends_with(".test") || h.ends_with(".localhost")
}

/// Loopback, LAN and other non-internet addresses. Public nodes never learn these from strangers.
pub fn is_private(addr: &str) -> bool {
    let h = host_of(addr);
    if h == "localhost" || h.ends_with(".local") || h.ends_with(".localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            let o = v.octets();
            v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(IpAddr::V6(v)) => v.is_loopback() || v.is_unspecified() || v.is_multicast() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => false,
    }
}

/// Invite link, peer address, https URL or bare host:port -> the address the node dials.
pub fn parse_peer(text: &str) -> Result<String, String> {
    let t = text.trim();
    let t = t.strip_prefix(INVITE).unwrap_or(t).trim_end_matches('/');
    let bad = || "not a Veylon node address or invite link".to_string();
    if t.starts_with("relay://") {
        return relay_parts(t).map(|_| t.to_string()).ok_or_else(bad);
    }
    let (scheme, rest) = t.split_once("://").unwrap_or(("pq", t));
    let host = rest.split('/').next().unwrap_or(rest);
    if host.is_empty() {
        return Err(bad());
    }
    let out = match scheme {
        "wss" | "https" if host == rest => format!("wss://{host}/p2p/ws"),
        "ws" | "http" if host == rest => format!("ws://{host}/p2p/ws"),
        "wss" | "ws" if rest.ends_with("/p2p/ws") => format!("{scheme}://{rest}"),
        "pq" if host == rest && rest.contains(':') => format!("pq://{rest}"),
        _ => return Err(bad()),
    };
    if valid_address(&out) {
        Ok(out)
    } else {
        Err(bad())
    }
}

/// Resolve a DNS seed ("name" or "name:port") into peer addresses.
pub fn dns_resolve(seed: &str, default_port: u16) -> Vec<String> {
    let target = if seed.rsplit_once(':').map(|(_, p)| p.parse::<u16>().is_ok()).unwrap_or(false) { seed.to_string() } else { format!("{seed}:{default_port}") };
    let Ok(found) = target.to_socket_addrs() else { return vec![] };
    found.take(32).map(|a| format!("ws://{a}/p2p/ws")).collect()
}

/// Test drills only: VEYLON_TEST_BLOCK="text,text" makes matching addresses unreachable, to prove
/// that the node keeps working when a seed is down.
pub fn test_blocked(addr: &str) -> bool {
    std::env::var("VEYLON_TEST_BLOCK").map(|v| v.split(',').any(|x| !x.trim().is_empty() && addr.contains(x.trim()))).unwrap_or(false)
}

pub fn sign_list_file(key: &str, list: &str, out: &str) -> Result<(), String> {
    let seed = std::fs::read_to_string(key).map_err(|e| format!("{key}: {e}"))?;
    let k = SigningKey::from_seed(&veylon_crypto::hash::from_hex32(seed.trim())?);
    let text = std::fs::read_to_string(list).map_err(|e| format!("{list}: {e}"))?;
    let l: SeedList = serde_json::from_str(&text).map_err(|e| format!("{list}: {e}"))?;
    std::fs::write(out, serde_json::to_string_pretty(&sign_list(&k, &text)).unwrap()).map_err(|e| e.to_string())?;
    println!("wrote {out} (seed list v{}, {} node(s), {} DNS seed(s), genesis {})", l.version, l.nodes.len(), l.dns_seeds.len(), l.genesis_hash);
    Ok(())
}

pub fn verify_list_file(file: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let s: SignedList = serde_json::from_str(&text).map_err(|e| format!("{file}: {e}"))?;
    let claimed: SeedList = serde_json::from_str(&s.list).map_err(|e| format!("{file}: {e}"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let l = verify_list(&s, &claimed.genesis_hash, &trusted_keys(), now, 0)?;
    println!("OK: seed list v{}, expires {}, {} node(s), {} DNS seed(s), sha3 {}", l.version, l.expires, l.nodes.len(), l.dns_seeds.len(), &to_hex(&list_msg(&s.list))[..16]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "aa";

    #[test]
    fn relay_addresses() {
        let ok = ["relay://0123456789abcdef@wss://seed.example/p2p/ws", "relay://0123456789abcdef@pq://fedcba9876543210@203.0.113.5:9000"];
        for a in ok {
            assert!(valid_address(a), "{a}");
        }
        assert_eq!(relay_parts(ok[1]), Some(("0123456789abcdef", "pq://fedcba9876543210@203.0.113.5:9000")));
        assert_eq!(host_of(ok[1]), "203.0.113.5");
        let bad = [
            "relay://0123456789abcdef@relay://0123456789abcdef@wss://x/p2p/ws", // nested
            "relay://short@wss://x/p2p/ws",
            "relay://0123456789abcdef@http://x",
            "relay://0123456789abcdef@nat://home",
            "relay://0123456789abcdef",
        ];
        for a in bad {
            assert!(!valid_address(a), "{a}");
            assert!(parse_peer(a).is_err(), "{a}");
        }
        assert_eq!(parse_peer(ok[1]).as_deref(), Ok(ok[1]));
    }

    fn list(version: u64, expires: u64, genesis: &str) -> String {
        serde_json::to_string(&SeedList { version, expires, genesis_hash: genesis.into(), nodes: vec![], dns_seeds: vec![] }).unwrap()
    }

    #[test]
    fn seed_list_rejects_fakes_expired_and_rollback() {
        let (good, evil) = (SigningKey::from_seed(&[1; 32]), SigningKey::from_seed(&[2; 32]));
        let keys = vec![good.public_key().to_vec()];
        let ok = sign_list(&good, &list(5, 100, G));
        assert_eq!(verify_list(&ok, G, &keys, 50, 5).unwrap().version, 5);
        assert!(verify_list(&sign_list(&evil, &list(9, 100, G)), G, &keys, 50, 0).unwrap_err().contains("trusted key"));
        let mut tampered = ok.clone();
        tampered.list = list(6, 100, G);
        assert!(verify_list(&tampered, G, &keys, 50, 0).unwrap_err().contains("trusted key"));
        let unsigned = SignedList { list: list(9, 100, G), sig: String::new() };
        assert!(verify_list(&unsigned, G, &keys, 50, 0).is_err());
        assert!(verify_list(&ok, G, &keys, 100, 0).unwrap_err().contains("expired"));
        assert!(verify_list(&ok, G, &keys, 50, 6).unwrap_err().contains("rollback"));
        assert!(verify_list(&ok, "bb", &keys, 50, 0).unwrap_err().contains("genesis"));
    }

    #[test]
    fn peer_ads_reject_fakes() {
        let k = SigningKey::from_seed(&[3; 32]);
        let now = 1_000_000_000_000;
        let ad = make_ad(&k, "wss://node.example.org/p2p/ws", G, 7, now);
        assert!(verify_ad(&ad, G, now).is_ok());
        let mut moved = ad.clone();
        moved.addr = "wss://evil.example.org/p2p/ws".into();
        assert_eq!(verify_ad(&moved, G, now), Err("bad signature"));
        let mut unsigned = ad.clone();
        unsigned.sig.clear();
        assert!(verify_ad(&unsigned, G, now).is_err());
        assert_eq!(verify_ad(&ad, "bb", now), Err("genesis mismatch"));
        assert_eq!(verify_ad(&ad, G, now + AD_MAX_AGE_MS + 1), Err("expired"));
        assert_eq!(verify_ad(&ad, G, now - AD_MAX_SKEW_MS - 1), Err("from the future"));
        assert_eq!(verify_ad(&make_ad(&k, "file:///etc", G, 7, now), G, now), Err("bad address"));
        // extra addresses and the expiry are signed; a 2.1.0 relay that drops them stays valid
        let two = make_ad_with(&k, "wss://a.example/p2p/ws", &["ws://abc.onion:9546/p2p/ws".into()], G, 7, now);
        assert!(verify_ad(&two, G, now).is_ok());
        let mut swapped = two.clone();
        swapped.addrs = vec!["ws://evil.onion:9546/p2p/ws".into()];
        assert_eq!(verify_ad(&swapped, G, now), Err("bad signature"));
        let mut longer = two.clone();
        longer.expires_ms += 1;
        assert_eq!(verify_ad(&longer, G, now), Err("bad signature"));
        let mut old = two.clone();
        (old.addrs, old.expires_ms, old.sig2) = (vec![], 0, String::new());
        assert!(verify_ad(&old, G, now).is_ok());
        let mut injected = old.clone();
        injected.addrs = vec!["wss://evil.example/p2p/ws".into()];
        assert_eq!(verify_ad(&injected, G, now), Err("bad signature"));
    }

    #[test]
    fn permanent_node_address() {
        let k = SigningKey::from_seed(&[4; 32]);
        let id = node_address_id(&k.public_key());
        assert_eq!(id.len(), 40);
        assert_eq!(parse_node(&node_link(&id, None)), Some((id.clone(), None)));
        assert_eq!(parse_node(&node_link(&id, Some("wss://a.example/p2p/ws"))).unwrap().1.unwrap(), "wss://a.example/p2p/ws");
        assert_eq!(parse_entry("https://a.example").unwrap(), "wss://a.example/p2p/ws");
        for bad in ["veylon://node/abc", "veylon://node/", &format!("veylon://node/{id}@file:///x")] {
            assert!(parse_entry(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses() {
        for a in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.0.1", "100.64.0.1", "localhost", "[::1]", "[fd00::1]"] {
            assert!(is_private(&format!("ws://{a}:9545/p2p/ws")), "{a}");
        }
        for a in ["8.8.8.8", "172.32.0.1", "node.example.org", "[2001:db8::1]"] {
            assert!(!is_private(&format!("ws://{a}:9545/p2p/ws")), "{a}");
        }
        for a in ["auto-b-proof.example", "node.example.org", "foo.invalid", "gate-ordinary.test"] {
            assert!(is_placeholder(&format!("wss://{a}/p2p/ws")), "{a}");
        }
        assert!(!is_placeholder("wss://veylon.fthelper.app/p2p/ws"));
        assert!(!is_placeholder("wss://qv-main-seed-production.up.railway.app/p2p/ws"));
        assert_eq!(parse_peer("veylon://peer/wss://a.example/p2p/ws").unwrap(), "wss://a.example/p2p/ws");
        assert_eq!(parse_peer("https://a.example/").unwrap(), "wss://a.example/p2p/ws");
        assert_eq!(parse_peer("1.2.3.4:9545").unwrap(), "pq://1.2.3.4:9545");
        for bad in ["", "hello", "file:///etc/passwd", "wss://a b/p2p/ws", "wss://a/x\"y"] {
            assert!(parse_peer(bad).is_err(), "{bad}");
        }
        assert_eq!(dns_resolve("localhost:7", 1)[0].ends_with(":7/p2p/ws"), true);
        for b in builtin("0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0") {
            assert!(valid_address(&b.addr) && !is_private(&b.addr));
        }
    }
}
