//! Plain-language CLI helpers for testnet-v2: init / status / bench.
use crate::pownode::{MiningConfig, PowConfig};
use veylon_crypto::hash::{random32, to_hex};
use veylon_crypto::keys::WalletKeys;
use veylon_pow::{Algo, PowParams};
use std::path::PathBuf;
use std::time::Instant;

/// Built-in testnet-v2 genesis and seed hints (seed lists are HINTS: the node also uses its saved
/// peer book, --bootnode peers and peer exchange, so it keeps working if every listed host is gone).
pub const TESTNET_V2_GENESIS: &str = include_str!("../../../deploy/testnet-v2/genesis.json");
pub const TESTNET_V2_SEED_URLS: &[&str] = &[];

/// Testnet v2 is retired: none of its seed nodes answers any more.
pub const TESTNET_V2_BOOTNODES: &[&str] = &[];

/// The public test network every node carries next to mainnet. No seed list: a node learns it
/// from its mainnet peers, which serve it under `/testnet` on the same address.
pub const TESTNET_V3_GENESIS: &str = include_str!("../../../deploy/testnet-v3/genesis.json");
/// First doors of testnet v3. Hints only.
pub const TESTNET_V3_BOOTNODES: &[&str] = &[
    "wss://veylon-gcp.fthelper.app/testnet/p2p/ws",
];

/// Built-in mainnet genesis (launch gate: TBA until scripts/launch-mainnet.sh sets the date).
pub const MAINNET_GENESIS: &str = include_str!("../../../deploy/mainnet/genesis.json");
pub const MAINNET_SEED_URLS: &[&str] = &[
    "https://aegisai-sol.github.io/veylon-site/seeds-mainnet.json",
    "https://raw.githubusercontent.com/aegisai-sol/veylon-site/main/seeds-mainnet.json",
];
pub const MAINNET_BOOTNODES: &[&str] = &["wss://veylon-gcp.fthelper.app/p2p/ws"];

/// Where nodes look for the announced mainnet start time (the site's network.json on several
/// independent hosts). All reachable sources must agree, otherwise nothing changes.
pub const MAINNET_LAUNCH_URLS: &[&str] = &[
    "https://aegisai-sol.github.io/veylon-site/network.json",
    "https://raw.githubusercontent.com/aegisai-sol/veylon-site/main/network.json",
];

/// The mainnet genesis for a public start time. Deterministic: anyone can recompute it from the
/// built-in template and the announced time (`veylon-node mainnet-genesis --launch-time-ms T`), so the
/// start time is the ONLY input and no signature or server has to be trusted.
/// SAFETY FLOOR: announced mainnet start times before 2026-12-12T00:00:00Z are ignored. This rejects the
/// obsolete 2026-12-09 genesis that is still published (signed) on legacy QuantaVeil mirrors, so a node
/// can never silently start mining a chain the owner cancelled. The real start is set only by
/// scripts/launch-mainnet.sh after an explicit owner launch date.
pub const MAINNET_MIN_LAUNCH_MS: u64 = 1_797_033_600_000;

/// True if an announced start time may be used (non-zero and not before the safety floor).
pub fn launch_time_allowed(ms: u64) -> bool {
    ms >= MAINNET_MIN_LAUNCH_MS
}

/// True while the built-in mainnet genesis is still a launch-TBA template.
pub fn builtin_mainnet_is_tba() -> bool {
    serde_json::from_str::<veylon_types::Genesis>(MAINNET_GENESIS).ok().and_then(|g| g.pow).map(|p| p.launch_tba).unwrap_or(true)
}

pub fn mainnet_genesis_for(launch_ms: u64) -> Result<veylon_types::Genesis, String> {
    // QV_MAINNET_TEMPLATE: throwaway TBA template for launch rehearsals (never set in production)
    let tj = match std::env::var("QV_MAINNET_TEMPLATE") {
        Ok(p) => std::fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?,
        Err(_) => MAINNET_GENESIS.to_string(),
    };
    let t: veylon_types::Genesis = serde_json::from_str(&tj).map_err(|e| e.to_string())?;
    let mut pp = t.pow.clone().ok_or("template is not PoW")?;
    if launch_ms == 0 {
        return Ok(t);
    }
    pp.launch_tba = false;
    pp.launch_time_ms = launch_ms;
    Ok(veylon_chain::pow_genesis(&t.chain_id, launch_ms, pp))
}

/// Read the announced start time: network.json + network.json.mldsa65.sig from several hosts.
/// Only copies signed by the release key (ML-DSA-65) count, and all valid copies must agree, so a
/// hacked mirror cannot move the start. QV_MAINNET_LAUNCH_MS pins it locally (operators / tests).
pub fn fetch_mainnet_launch() -> Option<u64> {
    if let Some(v) = std::env::var("QV_MAINNET_LAUNCH_MS").ok().and_then(|v| v.parse().ok()) {
        return Some(v);
    }
    let urls: Vec<String> = match std::env::var("QV_MAINNET_LAUNCH_URLS") {
        Ok(v) => v.split_whitespace().map(String::from).collect(),
        Err(_) => MAINNET_LAUNCH_URLS.iter().map(|s| s.to_string()).collect(),
    };
    let mut seen: Vec<u64> = vec![];
    for u in &urls {
        let (Ok(b), Ok(sig)) = (crate::pownode::fetch(u), crate::pownode::fetch(&format!("{u}.mldsa65.sig"))) else { continue };
        if !crate::release::verify_bytes(&b, &String::from_utf8_lossy(&sig)) {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
            seen.push(v["mainnet"]["launch_time_ms"].as_u64().unwrap_or(0));
        }
    }
    let first = *seen.first()?;
    (launch_time_allowed(first) && seen.iter().all(|x| *x == first)).then_some(first)
}

/// Separate default API/P2P ports per network, so a testnet and a mainnet node can never collide.
pub fn default_rpc(network: &str) -> &'static str {
    match network {
        "mainnet" => "127.0.0.1:9545",
        "devnet" => "127.0.0.1:7545",
        _ => "127.0.0.1:8545",
    }
}

/// Network choice confirmation: mainnet needs an explicit "yes" (or --yes in scripts).
pub fn confirm_network(network: &str, yes: bool) -> Result<(), String> {
    use std::io::IsTerminal;
    match network {
        "mainnet" => {
            let g: veylon_types::Genesis = serde_json::from_str(MAINNET_GENESIS).map_err(|e| e.to_string())?;
            let gate = g.pow.as_ref().map(|p| p.launch_gate(crate::genesis_builder::now_ms())).unwrap_or(Ok(()));
            network_banner(&g.chain_id, gate.clone());
            if let Err(e) = &gate {
                eprintln!("note: {e}\n      The node folder can be prepared now; it will not mine or accept transactions before the start.");
            }
            if yes {
                return Ok(());
            }
            if !std::io::stdin().is_terminal() {
                return Err("mainnet holds REAL value: re-run with --yes to confirm (non-interactive)".into());
            }
            eprint!("You are setting up a MAINNET node (real value, separate keys, folder and port 9545). Type 'mainnet' to continue: ");
            let mut l = String::new();
            std::io::stdin().read_line(&mut l).map_err(|e| e.to_string())?;
            if l.trim() != "mainnet" {
                return Err("cancelled".into());
            }
            Ok(())
        }
        "testnet-v2" => {
            network_banner("veylon-testnet-v2", Ok(()));
            Ok(())
        }
        "testnet-v3" => {
            network_banner("veylon-testnet-v3", Ok(()));
            Ok(())
        }
        "devnet" => Ok(()),
        n => Err(format!("unknown --network {n} (testnet-v3 | testnet-v2 | mainnet | devnet)")),
    }
}

pub fn fast_params() -> PowParams {
    PowParams {
        target_block_ms: 5_000,
        lwma_window: 20,
        initial_difficulty: [2_000, 20_000],
        cpu_mem_kib: 1024,
        gpu_mem_kib: 64,
        slow_start_blocks: 0,
        emission_divisor: 1_000_000,
        signal_window: 10,
        max_reorg_depth: 50,
        ..PowParams::mainnet_default()
    }
}

/// Local devnet with QV-RAM v1 (4 MiB cache, 64 MiB dataset: same algorithm, small sizes).
pub fn fast_params_qvram() -> PowParams {
    PowParams { ram: Some(veylon_pow::ram::RamParams::devnet()), initial_difficulty: [20_000, 1], ..fast_params() }
}

pub fn default_dir(network: &str) -> PathBuf {
    let home = std::env::var("QV_HOME").ok().map(PathBuf::from).or_else(|| {
        std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok().map(|h| PathBuf::from(h).join(".veylon"))
    });
    home.unwrap_or_else(|| PathBuf::from(".veylon")).join(network)
}

#[allow(clippy::too_many_arguments)]
/// The key a test chain uses to mine and to pay its faucet (test coins have no value). A folder made
/// by an older version keeps its wallet.key; otherwise faucet.key is made here.
pub fn test_chain_key(dir: &std::path::Path) -> Result<PathBuf, String> {
    let old = dir.join("wallet.key");
    if old.exists() {
        return Ok(old);
    }
    let path = dir.join("faucet.key");
    if !path.exists() {
        std::fs::write(&path, to_hex(&random32())).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(path)
}

/// The node's permanent address; its identity key is created on first use and never changes.
pub fn permanent_address(data_dir: &std::path::Path) -> Result<String, String> {
    let path = data_dir.join("node_identity.key");
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    if !path.exists() {
        std::fs::write(&path, to_hex(&random32())).map_err(|e| e.to_string())?;
    }
    let seed = crate::config::read_seed(&path)?;
    let key = veylon_crypto::mldsa::SigningKey::from_seed(&seed);
    let pk = key.public_key();
    Ok(crate::seeds::node_link(&crate::seeds::node_address_id(&pk), None))
}

pub fn init(network: &str, dir: Option<PathBuf>, name: Option<String>, genesis: Option<PathBuf>, genesis_url: Option<String>, bootnodes: Vec<String>, seed_urls: Vec<String>, rpc: String, public_url: Option<String>, web_root: Option<PathBuf>, force: bool, make_wallet: bool) -> Result<(), String> {
    let dir = dir.unwrap_or_else(|| default_dir(network));
    let cfg_path = dir.join("node.toml");
    if cfg_path.exists() && !force {
        println!("already initialised: {} (use --force to rewrite the config; keys are never overwritten)", cfg_path.display());
        return Ok(());
    }
    std::fs::create_dir_all(dir.join("data")).map_err(|e| e.to_string())?;
    let gbytes: Vec<u8> = if let Some(g) = genesis {
        std::fs::read(&g).map_err(|e| format!("{}: {e}", g.display()))?
    } else if let Some(u) = genesis_url {
        crate::pownode::fetch(&u)?
    } else if network == "testnet-v2" {
        TESTNET_V2_GENESIS.as_bytes().to_vec()
    } else if network == "testnet-v3" {
        TESTNET_V3_GENESIS.as_bytes().to_vec()
    } else if network == "mainnet" && !builtin_mainnet_is_tba() {
        // v2.0.0+: the start time is built in; no network.json can move it
        MAINNET_GENESIS.as_bytes().to_vec()
    } else if network == "mainnet" {
        let lt = fetch_mainnet_launch().unwrap_or(0);
        if lt > 0 {
            println!("mainnet start time announced: {} (unix ms); deriving the genesis from it", lt);
        }
        serde_json::to_string_pretty(&mainnet_genesis_for(lt)?).unwrap().into_bytes()
    } else {
        return Err("devnet needs --genesis FILE (create one with `veylon-node pow-genesis --fast`)".into());
    };
    let g: veylon_types::Genesis = serde_json::from_slice(&gbytes).map_err(|e| format!("genesis: {e}"))?;
    veylon_chain::PowChain::new(g.clone())?;
    std::fs::write(dir.join("genesis.json"), &gbytes).map_err(|e| e.to_string())?;
    // A wallet is made only when somebody asks for one (--make-wallet). An existing key is never touched.
    let key = dir.join("wallet.key");
    if make_wallet && !key.exists() {
        let seed = random32();
        std::fs::write(&key, to_hex(&seed)).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::write(dir.join("wallet.addr"), WalletKeys::from_seed(seed).address().encode()).map_err(|e| e.to_string())?;
    }
    let name = name.unwrap_or_else(|| format!("node-{}", &to_hex(&random32())[..8]));
    let mut seeds: Vec<String> = seed_urls;
    if network == "testnet-v2" && seeds.is_empty() {
        seeds = TESTNET_V2_SEED_URLS.iter().map(|s| s.to_string()).collect();
    }
    if network == "mainnet" && seeds.is_empty() {
        seeds = MAINNET_SEED_URLS.iter().map(|s| s.to_string()).collect();
    }
    let mut bootnodes = bootnodes;
    let builtin: &[&str] = match network {
        "testnet-v2" => TESTNET_V2_BOOTNODES,
        "testnet-v3" => TESTNET_V3_BOOTNODES,
        "mainnet" => MAINNET_BOOTNODES,
        _ => &[],
    };
    {
        for b in builtin {
            if !bootnodes.iter().any(|x| x == b) && public_url.as_deref().map(|u| !b.contains(u.trim_start_matches("https://").trim_end_matches('/'))).unwrap_or(true) {
                bootnodes.push(b.to_string());
            }
        }
    }
    let cfg = PowConfig {
        consensus: "pow".into(),
        name,
        data_dir: PathBuf::from("data"),
        genesis: PathBuf::from("genesis.json"),
        rpc_listen: rpc,
        p2p_external: public_url.map(|u| if u.starts_with("ws") || u.starts_with("pq://") { u } else { format!("wss://{}/p2p/ws", u.trim_start_matches("https://").trim_end_matches('/')) }),
        bootnodes,
        seed_urls: seeds,
        web_root,
        cors: true,
        scan_confirmations: 3,
        mining: MiningConfig::default(),
        guard: Default::default(),
        pool_server: None,
        no_public_pool: false,
        pool: None,
        checkpoints: vec![],
        update_check: true,
        auto_update: true,
        storage: Some(crate::holo::HoloConfig::default()),
        storage_mode: None,
        prune_keep_blocks: None,
        p2p_listen: None,
        no_default_bootnodes: false,
        add_peers: vec![],
        dns_seeds: vec![],
        seed_list_urls: vec![],
        remote_seed_list: true,
        proxy: None,
        alt_addresses: vec![],
        hold_both_chains: matches!(network, "mainnet" | "testnet-v2" | "testnet-v3"),
        public_door: false,
        public_tunnel: false,
        public_onion: None,
        reward_address: None,
    };
    cfg.save(&cfg_path)?;
    println!("Veylon node folder ready: {}", dir.display());
    println!("  node address  : {} (permanent, safe to share)", permanent_address(&dir.join("data"))?);
    println!("  network       : {} (genesis {})", g.chain_id, &to_hex(&g.hash())[..16]);
    match std::fs::read_to_string(dir.join("wallet.addr")) {
        Ok(a) => {
            println!("  your address  : {}", a.trim());
            println!("  wallet key    : {} (KEEP SECRET, back it up)", key.display());
        }
        Err(_) => println!("  wallet        : none. Nothing creates one for you: make or restore yours with veylon-wallet."),
    }
    println!("next: veylon-node start --dir {0}    (full node)\n      veylon-node mine --dir {0} --address vey1...     (full node + mining to your address)", dir.display());
    Ok(())
}

pub fn load(dir: Option<PathBuf>) -> Result<(PowConfig, PathBuf), String> {
    // the current test network first; a folder made for the older one keeps working
    let dir = dir.unwrap_or_else(|| Some(default_dir("testnet-v3")).filter(|d| d.join("node.toml").exists()).unwrap_or_else(|| default_dir("testnet-v2")));
    let p = dir.join("node.toml");
    if !p.exists() {
        return Err(format!("{} not found — run `veylon-node init` first", p.display()));
    }
    let cfg = PowConfig::load(&p)?;
    if let Ok(b) = std::fs::read(&cfg.genesis) {
        if let Ok(g) = serde_json::from_slice::<veylon_types::Genesis>(&b) {
            veylon_crypto::keys::set_addr_net(veylon_crypto::keys::addr_net_for_chain(&g.chain_id, true));
        }
    }
    Ok((cfg, p))
}

/// Persistent network badge printed by every node / miner / tool start (stderr).
pub fn network_banner(chain_id: &str, launch: Result<(), String>) {
    let mainnet = chain_id.contains("mainnet");
    let color = std::env::var("NO_COLOR").is_err();
    let msg = if mainnet {
        match launch {
            Ok(()) => " MAINNET: REAL VALUE ".to_string(),
            Err(e) => format!(" MAINNET: launch date TBA / not started - {e} "),
        }
    } else if chain_id.contains("testnet-v3") {
        " TESTNET v3 (test): coins have NO value - addresses start with veyt1 ".to_string()
    } else if chain_id.contains("testnet-v2") {
        " TESTNET v2 (beta): coins have NO value - addresses start with veyt1 ".to_string()
    } else {
        format!(" PRIVATE DEVNET ({chain_id}): coins have NO value ")
    };
    if color {
        eprintln!("{}{msg}\x1b[0m", if mainnet { "\x1b[1;37;41m" } else { "\x1b[1;30;43m" });
    } else {
        eprintln!("[{}]", msg.trim());
    }
}

pub fn status(dir: Option<PathBuf>, rpc: Option<String>) -> Result<(), String> {
    let rpc = match rpc {
        Some(r) => r,
        None => load(dir).map(|(c, _)| c.rpc_listen).unwrap_or_else(|_| "127.0.0.1:8545".into()),
    };
    let s: serde_json::Value = veylon_net::get_json(&rpc, "/api/status").map_err(|e| format!("node at {rpc} is not running ({e}). Start it with `veylon-node start`."))?;
    let m: serde_json::Value = veylon_net::get_json(&rpc, "/api/mining").unwrap_or_default();
    println!("Veylon node {} — {}", s["node"].as_str().unwrap_or("?"), s["network"].as_str().unwrap_or("?"));
    println!("  height        : {}   peers: {}   mempool: {}", s["height"], s["peers"], s["mempool"]);
    println!("  difficulty    : cpu {}  gpu {}   network hashrate: cpu {:.1} H/s, gpu {:.1} H/s", s["difficulty"]["cpu"], s["difficulty"]["gpu"], s["network_hashrate"]["cpu"].as_f64().unwrap_or(0.0), s["network_hashrate"]["gpu"].as_f64().unwrap_or(0.0));
    println!("  mined so far  : {} (no premine); next block reward {}", veylon_types::fmt_qvl(s["mined_total"].as_u64().unwrap_or(0)), veylon_types::fmt_qvl(s["next_subsidy"].as_u64().unwrap_or(0)));
    if m["enabled"].as_bool() == Some(true) {
        println!("  mining        : ON, {} thread(s), {:.1} H/s, blocks found {}, shares {}{}", m["threads"], m["hashrate"]["total"].as_f64().unwrap_or(0.0), m["blocks_found"], m["shares_found"], m["paused"].as_str().filter(|x| !x.is_empty()).map(|x| format!(" (paused: {x})")).unwrap_or_default());
    } else {
        println!("  mining        : off — this is a full node: it verifies and relays, but earns no block rewards");
    }
    if let Some(p) = s["pool"].as_object() {
        println!("  pool          : {} (share height {}, {} members)", p["pool_id"].as_str().unwrap_or(""), p["share_height"], p["members"]);
    }
    if s["protocol_version"].as_u64().unwrap_or(0) > s["supported_protocol_version"].as_u64().unwrap_or(0) {
        println!("  UPDATE NEEDED : the network activated protocol v{}; install the latest release", s["protocol_version"]);
    }
    Ok(())
}

pub fn bench(seconds: u64, threads: usize) {
    bench_qvram(seconds, threads);
    println!("legacy dual-Argon2 prototype algorithms:");
    let p = PowParams::mainnet_default();
    for algo in Algo::ALL {
        let t = Instant::now();
        let total = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let hs: Vec<_> = (0..threads.max(1))
            .map(|i| {
                let (p, total) = (p.clone(), total.clone());
                std::thread::spawn(move || {
                    let mut h = veylon_pow::Hasher::new(&p, algo);
                    let pre = [i as u8; 32];
                    let mut n = 0u64;
                    while t.elapsed().as_secs() < seconds {
                        h.hash(&pre, n);
                        n += 1;
                    }
                    total.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                })
            })
            .collect();
        for h in hs {
            let _ = h.join();
        }
        let n = total.load(std::sync::atomic::Ordering::SeqCst);
        let el = t.elapsed().as_secs_f64();
        let one = Instant::now();
        veylon_pow::pow_hash(&p, algo, &[1; 32], 1);
        println!("{:<18} {:>9.1} H/s with {} thread(s)  (memory {} KiB/hash; one verification {:?})", algo.name(), n as f64 / el, threads, if algo == Algo::Cpu { p.cpu_mem_kib } else { p.gpu_mem_kib }, one.elapsed());
    }
}

/// QV-RAM v1 at mainnet sizes: cache + dataset build, fast-mode hashrate, light verification.
fn bench_qvram(seconds: u64, threads: usize) {
    use veylon_pow::ram::*;
    use std::sync::Arc;
    let p = RamParams::mainnet();
    println!("QV-RAM v1: building {} MiB light cache ...", p.cache_mib);
    let t = Instant::now();
    let c = Arc::new(Cache::new(&[7; 32], &p));
    println!("  cache: {:.1?}", t.elapsed());
    let t = Instant::now();
    let d = Arc::new(Dataset::new(&c, &p, std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)));
    println!("  {} MiB dataset: {:.1?}", d.bytes() >> 20, t.elapsed());
    let state: Arc<Vec<[u8; 32]>> = Arc::new((0..100_000u32).map(|i| blake3::hash(&i.to_le_bytes()).into()).collect());
    let full = RamInput { src: Arc::new(Source::Full(d)), state: state.clone() };
    let light = RamInput { src: Arc::new(Source::Light(c)), state };
    let t = Instant::now();
    let total = Arc::new(std::sync::atomic::AtomicU64::new(0));
    std::thread::scope(|s| {
        for i in 0..threads.max(1) {
            let (full, total, p) = (full.clone(), total.clone(), p.clone());
            s.spawn(move || {
                let mut n = 0u64;
                while t.elapsed().as_secs() < seconds {
                    hash(&p, &full, &[i as u8; 32], n);
                    n += 1;
                }
                total.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
            });
        }
    });
    let n = total.load(std::sync::atomic::Ordering::SeqCst);
    let one = Instant::now();
    hash(&p, &light, &[1; 32], 1);
    println!("qv-ram-v1          {:>9.1} H/s with {} thread(s)  (light-mode verification {:?}, 256 MiB RAM)", n as f64 / t.elapsed().as_secs_f64(), threads, one.elapsed());
}

#[cfg(test)]
mod mainnet_safety_tests {
    use super::*;
    #[test]
    fn builtin_mainnet_v2_genesis_is_final_and_gated_until_start() {
        let g: veylon_types::Genesis = serde_json::from_str(MAINNET_GENESIS).unwrap();
        assert_eq!(g.chain_id, "veylon-mainnet");
        let pp = g.pow.clone().unwrap();
        assert!(!pp.launch_tba, "v2.0.0: the built-in mainnet genesis is final (owner start time set)");
        assert_eq!(pp.launch_time_ms, 1_797_070_320_000, "2026-12-12T10:12:00Z");
        assert_eq!(g.genesis_time_ms, 1_797_070_320_000);
        assert!(pp.shielded_enabled && pp.evm_enabled && pp.bridges_enabled, "owner decision 2026-12-12");
        assert_eq!(pp.dev_fee_bps, 0);
        assert!(g.accounts.is_empty(), "no premine");
        assert_eq!(g.reward_reserve, veylon_types::TOTAL_SUPPLY);
        assert!(pp.launch_gate(1_797_070_319_999).is_err(), "gate closed 1 ms before the start");
        assert!(pp.launch_gate(1_797_070_320_000).is_ok(), "gate open at the start");
        // the deterministic derivation gives the same genesis
        assert_eq!(mainnet_genesis_for(1_797_070_320_000).unwrap().hash(), g.hash());
        assert_eq!(mainnet_genesis_for(0).unwrap().hash(), g.hash());
        assert!(!launch_time_allowed(0));
        assert!(!launch_time_allowed(1_796_799_600_000), "obsolete 2026-12-09 genesis must be refused");
        assert!(launch_time_allowed(MAINNET_MIN_LAUNCH_MS));
    }
}

#[cfg(test)]
mod own_wallet_tests {
    use super::*;
    use crate::pownode::{own_key_address, unchosen_own_key};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vey-own-{tag}-{}", to_hex(&random32())[..8].to_string()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn mainnet_never_pays_a_key_nobody_chose() {
        let d = tmp("auto");
        std::fs::write(d.join("wallet.addr"), "vey1auto\n").unwrap();
        let mut m = MiningConfig { address: "vey1auto".into(), ..Default::default() };
        assert!(unchosen_own_key("veylon-mainnet", &m, &d), "filled in by an older version");
        assert!(!unchosen_own_key("veylon-testnet-v3", &m, &d), "test coins have no value");
        m.address_chosen = true;
        assert!(!unchosen_own_key("veylon-mainnet", &m, &d), "the user asked for it");
        m.address_chosen = false;
        m.address = "vey1mine".into();
        assert!(!unchosen_own_key("veylon-mainnet", &m, &d), "the user's own address");
        std::fs::remove_file(d.join("wallet.addr")).unwrap();
        assert_eq!(own_key_address(&d), None);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_test_chain_keeps_its_old_key_or_makes_a_faucet_key() {
        let d = tmp("faucet");
        let new = test_chain_key(&d).unwrap();
        assert!(new.ends_with("faucet.key"));
        assert_eq!(test_chain_key(&d).unwrap(), new, "made once");
        assert!(!d.join("wallet.key").exists(), "no wallet appears by itself");
        std::fs::write(d.join("wallet.key"), "11".repeat(32)).unwrap();
        assert!(test_chain_key(&d).unwrap().ends_with("wallet.key"), "an older folder keeps paying from its key");
        std::fs::remove_dir_all(&d).ok();
    }
}
