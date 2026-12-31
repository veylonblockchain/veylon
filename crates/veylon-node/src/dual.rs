//! Every node holds mainnet and the public test network as two isolated chains.
//! Mixing is refused by genesis/chain_id on each process. Developer Mode (devnet)
//! is never started as a companion. The test chain has no address of its own: the node
//! serves it under `/testnet`, and it finds other test nodes through the mainnet peers.
use crate::p2p::Net;
use crate::pownode::PowConfig;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// The test network every node carries.
pub const TEST_NET: &str = "testnet-v3";
const HINTS: &str = "companion-hints.txt";
const HINTS_EVERY: Duration = Duration::from_secs(30);
/// Set in the node that has a test companion: where it tells the companion what it knows.
static HINTS_OUT: OnceLock<PathBuf> = OnceLock::new();

/// The same node's test network address: `ws(s)://host/p2p/ws` -> `ws(s)://host/testnet/p2p/ws`.
pub fn testnet_url(addr: &str) -> Option<String> {
    let (scheme, rest) = addr.split_once("://").filter(|(s, _)| *s == "ws" || *s == "wss")?;
    let host = rest.strip_suffix("/p2p/ws")?;
    if host.is_empty() || host.contains(['/', '@']) {
        return None;
    }
    Some(format!("{scheme}://{host}{}/p2p/ws", veylon_net::side::PREFIX))
}

fn is_loopback_url(addr: &str) -> bool {
    let host = crate::seeds::host_of(addr);
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Called by each running node. The node with a companion writes its own address and its live
/// peers; the companion reads them and takes the `/testnet` form of each.
pub fn start_hints(net: Arc<Net>) {
    if let Some(out) = HINTS_OUT.get() {
        let net = net.clone();
        std::thread::spawn(move || loop {
            let mut lines = vec![net.me()];
            lines.extend(net.peer_addrs());
            let _ = std::fs::write(out, lines.join("\n"));
            std::thread::sleep(HINTS_EVERY);
        });
    }
    let Ok(file) = std::env::var("QV_PARENT_HINTS") else { return };
    std::thread::spawn(move || {
        let mut wait = Duration::from_secs(5);
        loop {
            std::thread::sleep(wait);
            wait = HINTS_EVERY;
            let Ok(text) = std::fs::read_to_string(&file) else { continue };
            for (i, line) in text.lines().take(64).enumerate() {
                let Some(url) = testnet_url(line).filter(|u| crate::seeds::valid_address(u) && !is_loopback_url(u)) else { continue };
                if i == 0 {
                    if net.me() != url {
                        net.set_me(url);
                    }
                } else {
                    net.learn_from(&url, "parent", "parent");
                }
            }
        }
    });
}

/// Other public chain this product should also run, if any.
pub fn companion_network_of(chain_id: &str) -> Option<&'static str> {
    let id = chain_id.to_ascii_lowercase();
    if id.contains("devnet") || id.contains("local") {
        return None;
    }
    if id.contains("mainnet") {
        return Some(TEST_NET);
    }
    if id.contains("testnet") {
        return Some("mainnet");
    }
    None
}

pub fn bump_rpc_port(rpc: &str, delta: u16) -> String {
    if let Some((host, port)) = rpc.rsplit_once(':') {
        if let Ok(p) = port.parse::<u16>() {
            return format!("{host}:{}", p.saturating_add(delta));
        }
    }
    rpc.to_string()
}

pub fn chain_id_of(cfg: &PowConfig) -> Option<String> {
    let b = std::fs::read(&cfg.genesis).ok()?;
    serde_json::from_slice::<veylon_types::Genesis>(&b).ok().map(|g| g.chain_id)
}

fn should_hold_both(cfg: &PowConfig) -> bool {
    // the apps ask for both chains; a server node holds both only if its node.toml says so
    match std::env::var("QV_HOLD_BOTH") {
        Ok(v) if v == "0" || v.eq_ignore_ascii_case("false") => false,
        Ok(v) if v == "1" || v.eq_ignore_ascii_case("true") => true,
        _ => cfg.hold_both_chains,
    }
}

/// Ends this process when the parent closes the pipe on standard input.
pub fn exit_with_parent() {
    std::thread::spawn(|| {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
        crate::door::release_mappings();
        std::process::exit(0);
    });
}

/// Start the other public chain next to this node. It is an addition: if it cannot start,
/// this node still runs.
pub fn start_companion(cfg: &PowConfig, node_dir: &Path) {
    match spawn_companion(cfg, node_dir) {
        // the handle is kept open: closing its input would end the companion
        Ok(Some(child)) => std::mem::forget(child),
        Ok(None) => {}
        Err(e) => eprintln!("{e}"),
    }
}

/// Prepare `{parent}/chain-<network>` and start it as a sibling process (own keys, RPC, data).
/// Returns None when this node is not a dual-chain product node.
fn spawn_companion(cfg: &PowConfig, node_dir: &Path) -> Result<Option<Child>, String> {
    if !should_hold_both(cfg) {
        return Ok(None);
    }
    let Some(id) = chain_id_of(cfg) else {
        return Ok(None);
    };
    let Some(net) = companion_network_of(&id) else {
        return Ok(None);
    };
    let dir = node_dir.join(format!("chain-{net}"));
    // the companion answers this computer only; the world reaches it through the node's own port
    let port = bump_rpc_port(&cfg.rpc_listen, 10_000).rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).ok_or("companion: no rpc port")?;
    let rpc = format!("127.0.0.1:{port}");
    let test = net == TEST_NET;
    crate::pow_cli::init(
        net,
        Some(dir.clone()),
        Some(format!("{}-{}", cfg.name, net)),
        None,
        None,
        vec![],
        vec![],
        rpc.clone(),
        None,
        None,
        false,
        false,
    )?;
    let toml_path = dir.join("node.toml");
    let mut other = PowConfig::load(&toml_path)?;
    other.hold_both_chains = false;
    other.update_check = false;
    other.auto_update = false;
    other.mining.enabled = false;
    // a test chain lives only if nodes make its blocks: one thread, only while there is work
    if test && cfg.storage_mode.as_deref() != Some("light") && std::env::var("QV_TEST_MINE").map(|v| v != "0").unwrap_or(true) {
        let seed = crate::config::read_seed(&crate::pow_cli::test_chain_key(&dir)?)?;
        other.mining.address = veylon_crypto::keys::WalletKeys::from_seed(seed).address().encode_for(veylon_crypto::keys::AddrNet::Testnet);
        other.mining.threads = 1;
        other.mining.algo = "cpu".into();
        other.mining.cpu_percent = 50;
        other.mining.enabled = true;
    }
    other.p2p_external = None;
    other.public_door = false;
    other.public_tunnel = false;
    other.public_onion = Some(false);
    other.pool_server = None;
    other.pool = None;
    other.p2p_listen = None;
    other.storage_mode = cfg.storage_mode.clone();
    other.prune_keep_blocks = cfg.prune_keep_blocks;
    // An isolated parent stays isolated; a live parent lets the companion use built-in seeds.
    other.no_default_bootnodes = cfg.no_default_bootnodes;
    if cfg.no_default_bootnodes {
        other.bootnodes.clear();
        other.seed_urls.clear();
        other.remote_seed_list = false;
    }
    other.save(&toml_path)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg("start").arg("--dir").arg(&dir);
    cmd.env("QV_HOLD_BOTH", "0");
    cmd.env("QV_NO_UPDATE_CHECK", "1");
    // nothing the operator chose for this node opens a port, a pool or a faucet on the other chain
    for k in ["VEYLON_PUBLIC_DOOR", "QV_DOOR_FOLLOW", "QV_POOL_ENABLE", "QV_FAUCET", "QV_MINE_ON_DEMAND", "QV_PARENT_HINTS"] {
        cmd.env_remove(k);
    }
    cmd.env("QV_NO_DOOR_PROMPT", "1");
    let hints = node_dir.join(HINTS);
    if test {
        // test coins only: both switches are ignored by the node on a mainnet genesis
        cmd.env("QV_FAUCET", "1");
        cmd.env("QV_MINE_ON_DEMAND", "1");
        cmd.env("QV_NO_LAN", "1");
        cmd.env("QV_PARENT_HINTS", &hints);
    }
    // the pipe closes when this process ends for any reason, and the companion ends with it
    cmd.env("QV_EXIT_WITH_PARENT", "1");
    cmd.stdin(Stdio::piped());
    let log = dir.join("companion.log");
    let err = dir.join("companion.err.log");
    cmd.stdout(Stdio::from(std::fs::File::create(&log).map_err(|e| e.to_string())?));
    cmd.stderr(Stdio::from(std::fs::File::create(&err).map_err(|e| e.to_string())?));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    let child = cmd.spawn().map_err(|e| format!("companion {net}: {e}"))?;
    if test {
        let _ = std::fs::remove_file(&hints);
        let _ = HINTS_OUT.set(hints);
        veylon_net::side::set_target(format!("127.0.0.1:{port}").parse().ok());
    }
    let _ = std::fs::write(dir.join("companion.pid"), child.id().to_string());
    crate::pownode::log(&cfg.name, &format!("companion {net} rpc {rpc} dir {} pid {}", dir.display(), child.id()));
    Ok(Some(child))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_chains_pair_and_devnet_stays_alone() {
        assert_eq!(companion_network_of("veylon-mainnet"), Some("testnet-v3"));
        assert_eq!(companion_network_of("veylon-testnet-v3"), Some("mainnet"));
        assert_eq!(companion_network_of("veylon-testnet-v2"), Some("mainnet"));
        assert_eq!(companion_network_of("veylon-devnet-x"), None);
        assert_eq!(bump_rpc_port("127.0.0.1:9721", 10_000), "127.0.0.1:19721");
        assert_eq!(bump_rpc_port("127.0.0.1:18545", 10_000), "127.0.0.1:28545");
    }

    #[test]
    fn a_nodes_test_address_comes_from_its_main_one() {
        assert_eq!(testnet_url("wss://a.example/p2p/ws").as_deref(), Some("wss://a.example/testnet/p2p/ws"));
        assert_eq!(testnet_url("ws://[2001:db8::1]:19546/p2p/ws").as_deref(), Some("ws://[2001:db8::1]:19546/testnet/p2p/ws"));
        for no in ["nat://abc", "pq://1.2.3.4:9000", "relay://0123456789abcdef@wss://a.example/p2p/ws", "wss://a.example/testnet/p2p/ws", "https://a.example", ""] {
            assert_eq!(testnet_url(no), None, "{no}");
        }
        assert!(crate::seeds::parse_peer("wss://a.example/testnet/p2p/ws").is_ok());
    }
}
