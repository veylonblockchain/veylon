//! Read-only chain queries (explorer, names), local payment history and
//! file checks for the desktop app.

use crate::Env;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Smallest units in one VEY.
pub const UNIT: u64 = 1_000_000_000;
pub const RELEASE_BASE: &str = "https://aegisai-sol.github.io/veylon-site/downloads/";

/// 12_500_000_000 -> "12.5 VEY"
pub fn vey(base: u64) -> String {
    let (whole, frac) = (base / UNIT, base % UNIT);
    let mut w = whole.to_string();
    let mut i = w.len() as isize - 3;
    while i > 0 {
        w.insert(i as usize, ',');
        i -= 3;
    }
    let f = format!("{frac:09}");
    let f = f.trim_end_matches('0');
    if f.is_empty() {
        format!("{w} VEY")
    } else {
        format!("{w}.{f} VEY")
    }
}

pub fn get_json(base: &str, path: &str, secs: u64) -> Option<Value> {
    ureq::get(&format!("{base}{path}")).timeout(Duration::from_secs(secs)).call().ok()?.into_json().ok()
}

fn discovered_doors_path(env: &Env) -> PathBuf {
    env.data.join("discovered-doors.json")
}

/// Persisted public doors discovered dynamically via /api/peers, merged with bootstrap seeds.
pub fn all_public_doors(env: &Env) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |u: &str| {
        let clean = u.trim().trim_end_matches('/').to_string();
        if clean.starts_with("https://") && public_host(&clean).is_some() && !out.contains(&clean) {
            out.push(clean);
        }
    };
    if let Ok(raw) = fs::read_to_string(discovered_doors_path(env)) {
        if let Ok(saved) = serde_json::from_str::<Vec<String>>(&raw) {
            for u in saved {
                push(&u);
            }
        }
    }
    for s in env.seeds() {
        push(&s);
    }
    out
}

/// Extract healthy public HTTPS origins from a node's /api/peers JSON and merge them locally.
pub fn merge_discovered_doors(env: &Env, peers_json: &Value) -> Vec<String> {
    let mut doors = all_public_doors(env);
    let mut add = |raw: &str| {
        if let Some(host) = public_host(raw) {
            let url = format!("https://{host}");
            if !doors.contains(&url) {
                doors.push(url);
            }
        }
    };
    if let Some(nodes) = peers_json["discovery"]["nodes"].as_array() {
        for n in nodes {
            if n["connected"].as_bool() == Some(false) {
                continue;
            }
            if let Some(addr) = n["addr"].as_str() {
                add(addr);
            }
        }
    }
    if let Some(peers) = peers_json["peers"].as_array() {
        for p in peers {
            if p["up"].as_bool() == Some(false) {
                continue;
            }
            if let Some(addr) = p["addr"].as_str().or_else(|| p["url"].as_str()) {
                add(addr);
            }
        }
    }
    doors.truncate(48);
    if let Some(parent) = discovered_doors_path(env).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&doors) {
        let _ = fs::write(discovered_doors_path(env), json);
    }
    doors
}

/// Status of the public node that is furthest ahead, rotating across all dynamically discovered doors
/// and refreshing discovered doors via /api/peers whenever a live node responds.
pub fn public_status(env: &Env) -> Option<Value> {
    let doors = all_public_doors(env);
    let mut best_archive: Option<(String, Value)> = None;
    let mut best_pruned: Option<(String, Value)> = None;
    for u in doors.into_iter().take(16) {
        if let Some(v) = get_json(&u, "/api/status", 6) {
            let h = v["height"].as_u64().unwrap_or(0);
            let is_pruned = v["pruned"].as_bool() == Some(true)
                || matches!(v["storage_mode"].as_str(), Some("pruned" | "light"));
            let slot = if is_pruned { &mut best_pruned } else { &mut best_archive };
            if slot.as_ref().is_none_or(|(_, cur)| h > cur["height"].as_u64().unwrap_or(0)) {
                *slot = Some((u, v));
            }
        }
    }
    let best = best_archive.or(best_pruned);
    if let Some((best_url, status)) = best {
        if let Some(peers) = get_json(&best_url, "/api/peers", 4) {
            merge_discovered_doors(env, &peers);
        }
        return Some(status);
    }
    None
}

/// Where to read chain data: the local node when it is caught up, else a public node.
pub fn api_base(env: &Env) -> String {
    let (rpc, lite) = crate::wallet_rpc(env);
    if lite {
        rpc
    } else {
        format!("http://{rpc}")
    }
}

// ---------------------------------------------------------------- active nodes

/// Host of a public https/wss address. Private and local addresses are never probed.
pub fn public_host(address: &str) -> Option<String> {
    let rest = address.strip_prefix("https://").or_else(|| address.strip_prefix("wss://"))?;
    let host = rest.split('/').next()?;
    let name = host.split(':').next()?;
    let second = name.strip_prefix("172.").and_then(|r| r.split('.').next()?.parse::<u8>().ok());
    let private = name == "localhost"
        || ["127.", "10.", "192.168.", "169.254.", "0."].iter().any(|p| name.starts_with(p))
        || second.is_some_and(|n| (16..32).contains(&n));
    let safe = host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c));
    (!host.is_empty() && !host.starts_with(':') && safe && !private).then(|| host.to_string())
}

/// An address on the open internet (not this computer and not the home or office network).
fn public_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || a == 0 || a >= 240 || shared)
        }
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_addr(v4.into()),
            None => {
                let first = v6.segments()[0];
                !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
            }
        },
    }
}

/// A peer can advertise any name, so the name is checked again after it is looked up.
fn resolve_public(netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let found: Vec<_> = netloc.to_socket_addrs()?.filter(|a| public_addr(a.ip())).collect();
    if found.is_empty() {
        return Err(std::io::Error::other("not a public address"));
    }
    Ok(found)
}

/// Ask a host that another node told us about: public addresses only, no redirects.
fn probe_json(url: &str, secs: u64) -> Option<Value> {
    let agent = ureq::AgentBuilder::new().redirects(0).resolver(resolve_public).build();
    agent.get(url).timeout(Duration::from_secs(secs)).call().ok()?.into_json().ok()
}

/// Public nodes that answer right now, as (host, height), highest first.
pub fn active_nodes(env: &Env) -> Vec<(String, u64)> {
    let seeds = all_public_doors(env);
    let mut hosts: Vec<String> = seeds.iter().filter_map(|u| public_host(u)).collect();
    for u in &seeds {
        let Some(list) = get_json(u, "/p2p/peers", 6) else { continue };
        hosts.extend(list["peers"].as_array().into_iter().flatten().filter_map(|a| public_host(a.as_str()?)));
    }
    hosts.sort();
    hosts.dedup();
    let genesis = seeds.iter().find_map(|u| get_json(u, "/p2p/pow/status", 6)?["genesis_hash"].as_str().map(str::to_string));
    let probes: Vec<_> = hosts
        .into_iter()
        .take(40)
        .map(|h| {
            std::thread::spawn(move || {
                let v = probe_json(&format!("https://{h}/p2p/pow/status"), 6)?;
                Some((h, v["height"].as_u64()?, v["genesis_hash"].as_str()?.to_string()))
            })
        })
        .collect();
    let mut up: Vec<(String, u64)> = probes
        .into_iter()
        .filter_map(|p| p.join().ok().flatten())
        .filter(|(_, _, g)| genesis.as_ref().is_none_or(|want| want == g))
        .map(|(h, height, _)| (h, height))
        .collect();
    up.sort_by(|a, b| b.1.cmp(&a.1));
    up
}

// ---------------------------------------------------------------- explorer

#[derive(Clone, Default, Debug)]
pub struct Found {
    pub title: String,
    /// One sentence for people who do not know the terms.
    pub explain: String,
    pub rows: Vec<(String, String)>,
}

fn label(key: &str) -> String {
    let mut s = key.replace('_', " ");
    if let Some(c) = s.get_mut(0..1) {
        c.make_ascii_uppercase();
    }
    s
}

fn rows(v: &Value) -> Vec<(String, String)> {
    let Some(o) = v.as_object() else { return Vec::new() };
    o.iter()
        .map(|(k, x)| {
            let money = matches!(k.as_str(), "available" | "coinbase_total" | "public_amount" | "fee" | "price" | "burned");
            let text = match x {
                Value::Number(n) if money => vey(n.as_u64().unwrap_or(0)),
                Value::Number(n) if k == "timestamp_ms" => ago(n.as_u64().unwrap_or(0)),
                Value::String(s) => s.clone(),
                Value::Array(a) if k == "txs" => a.iter().map(|t| format!("{} {}", t["kind"].as_str().unwrap_or("tx"), t["hash"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("\n"),
                Value::Array(a) => {
                    if a.is_empty() {
                        "none".into()
                    } else {
                        x.to_string()
                    }
                }
                _ => x.to_string(),
            };
            (label(if k == "timestamp_ms" { "time" } else { k }), text)
        })
        .collect()
}

pub fn ago(ms: u64) -> String {
    let now = now_ms();
    let s = now.saturating_sub(ms) / 1000;
    match s {
        0..=119 => format!("{s} seconds ago"),
        120..=7199 => format!("{} minutes ago", s / 60),
        7200..=172_799 => format!("{} hours ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn found(title: &str, explain: &str, v: &Value) -> Found {
    Found { title: title.into(), explain: explain.into(), rows: rows(v) }
}

/// Search by block number, block/transaction hash, account id, .vey name or token symbol.
pub fn explore(env: &Env, query: &str) -> Result<Found, String> {
    let q = query.trim().to_lowercase();
    // The query goes into a URL path, so allow only harmless characters.
    if q.is_empty() || !q.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') || q.starts_with('.') {
        return Err("Type a block number, a hash, an account id, a .vey name or a token symbol.".into());
    }
    if q.starts_with(env.address_prefix()) && q.len() > 100 {
        return Err("Payment addresses are private and cannot be looked up. Use the 64-character account id for the public balance.".into());
    }
    let base = api_base(env);
    let get = |p: String| get_json(&base, &p, 10).filter(|v| v.get("error").is_none() && !v.is_null());
    const BLOCK: &str = "A block is one page of the shared ledger. Miners add a new one about every 10 seconds.";
    if q.chars().all(|c| c.is_ascii_digit()) {
        return get(format!("/api/block/{q}")).map(|v| found("Block", BLOCK, &v)).ok_or_else(|| "No block with this number.".into());
    }
    if q.len() == 64 && q.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Some(v) = get(format!("/api/block/{q}")) {
            return Ok(found("Block", BLOCK, &v));
        }
        if let Some(v) = get(format!("/api/tx/{q}")) {
            return Ok(found("Transaction", "One action on the chain: a payment, a mining reward, a name and so on. More confirmations mean it is safer.", &v));
        }
        return get(format!("/api/account/{q}")).map(|v| found("Account", "The public part of a wallet. Shielded (private) coins do not show here.", &v)).ok_or_else(|| "Nothing found.".into());
    }
    if let Some(name) = q.strip_suffix(".vey") {
        return get(format!("/api/domain/{name}.vey")).map(|v| found("Name", "A .vey name is a short, readable label that points to an account.", &v)).ok_or_else(|| "This name is not registered.".into());
    }
    get("/api/tokens".into())
        .and_then(|v| v.as_array().and_then(|a| a.iter().find(|t| t["symbol"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(&q))).cloned()))
        .map(|v| found("Token", "A token is a second kind of coin created on top of Veylon by a user.", &v))
        .ok_or_else(|| "Nothing found. Names end in .vey.".into())
}

pub fn latest_blocks(env: &Env) -> Vec<Value> {
    get_json(&api_base(env), "/api/blocks/latest?limit=12", 8).and_then(|v| v.as_array().cloned()).unwrap_or_default()
}

/// (price, burned, flex) in base units, straight from the node that will check it.
/// Flex rules (QIP-0023) are priced for one year, the older rules for one term.
pub fn name_price(env: &Env, name: &str) -> Result<(u64, u64, bool), String> {
    let n = name.trim().to_lowercase();
    let n = n.strip_suffix(".vey").unwrap_or(&n);
    if n.is_empty() || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("A name is made of letters, digits and dashes.".into());
    }
    let base = api_base(env);
    if get_json(&base, &format!("/api/domain/{n}.vey"), 8).is_some_and(|v| v.get("error").is_none()) {
        return Err(format!("{n}.vey is already registered."));
    }
    let ask = |q: &str| get_json(&base, &format!("/api/domain-price/{n}?{q}"), 8).ok_or("Could not ask the node for the price.");
    let mut v = ask("terms=1")?;
    let flex = v["rules"] == "flex";
    if flex {
        v = ask("days=365")?;
    }
    match (v["price"].as_u64(), v["burned"].as_u64()) {
        (Some(p), Some(b)) => Ok((p, b, flex)),
        _ => Err(v["error"].as_str().unwrap_or("The node gave no price.").to_string()),
    }
}

// ---------------------------------------------------------------- history

/// A payment or action sent from this app. The wallet program keeps no history,
/// so this is a local note, not a chain scan.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct HistoryEntry {
    pub time_ms: u64,
    pub what: String,
    pub detail: String,
}

fn history_file(env: &Env) -> PathBuf {
    env.folder().join("history.jsonl")
}

pub fn add_history(env: &Env, what: &str, detail: &str) {
    let e = HistoryEntry { time_ms: now_ms(), what: what.into(), detail: detail.into() };
    let f = history_file(env);
    if let Some(p) = f.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let (Ok(mut f), Ok(line)) = (fs::OpenOptions::new().create(true).append(true).open(f), serde_json::to_string(&e)) {
        let _ = writeln!(f, "{line}");
    }
}

/// Newest first.
pub fn history(env: &Env) -> Vec<HistoryEntry> {
    fs::read_to_string(history_file(env)).unwrap_or_default().lines().rev().take(100).filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// "abcd...wxyz" for very long addresses.
pub fn short(a: &str) -> String {
    let c: Vec<char> = a.chars().collect();
    if c.len() <= 36 {
        a.to_string()
    } else {
        format!("{}...{}", c[..20].iter().collect::<String>(), c[c.len() - 12..].iter().collect::<String>())
    }
}

// ---------------------------------------------------------------- updates

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_only_public_hosts() {
        assert_eq!(public_host("wss://a.example.org/p2p/ws").unwrap(), "a.example.org");
        assert_eq!(public_host("https://172.64.1.1:8443").unwrap(), "172.64.1.1:8443");
        for a in ["ws://a.example.org/p2p/ws", "https://127.0.0.1:1", "https://10.1.2.3", "https://172.16.0.1", "https://localhost", "https://[::1]", "https://user@host"] {
            assert!(public_host(a).is_none(), "{a}");
        }
    }

    #[test]
    fn a_name_that_points_inside_is_refused() {
        for a in ["127.0.0.1:443", "10.0.0.1:443", "192.168.1.1:443", "100.64.0.1:443", "[::1]:443", "[fd00::1]:443", "[fe80::1]:443", "[::ffff:192.168.1.1]:443", "localhost:443"] {
            assert!(resolve_public(a).is_err(), "{a}");
        }
        assert!(resolve_public("1.1.1.1:443").is_ok());
        assert!(resolve_public("[2606:4700:4700::1111]:443").is_ok());
    }

    #[test]
    fn formats_amounts() {
        assert_eq!(vey(20_000_000_000), "20 VEY");
        assert_eq!(vey(1_234_567_500_000_000), "1,234,567.5 VEY");
        assert_eq!(vey(1), "0.000000001 VEY");
    }

    #[test]
    fn explorer_rejects_path_tricks() {
        let env = Env::for_network(crate::TESTNET);
        assert!(explore(&env, "../status").is_err());
        assert!(explore(&env, "a/b").is_err());
    }

}
