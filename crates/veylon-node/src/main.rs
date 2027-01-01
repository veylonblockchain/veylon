//! veylon-node: Veylon node (validator or full node), genesis tools and operator commands.
mod backfill;
mod capsule;
mod capsule_files;
mod capsule_worker;
mod config;
mod dexmeta;
mod door;
mod onion;
mod dual;
mod engine;
mod ethrpc;
mod faucet;
mod genesis_builder;
mod guard;
mod holo;
mod guardian;
mod identity;
mod l2seq;
mod mesh;
mod p2p;
mod pownode;
mod poolsrv;
mod privpool;
mod pow_cli;
mod punch;
mod rendezvous;
mod release;
mod selfupdate;
#[cfg(windows)]
mod winservice;
mod rpc;
mod seeds;
mod sharebank;
mod store;
mod swapbook;
mod treasury_api;
mod trust;
mod veilos_rpc;
mod vey;

use clap::{Parser, Subcommand};
use config::{read_seed, NodeConfig};
use veylon_crypto::hash::{random32, to_hex};
use veylon_crypto::keys::WalletKeys;
use veylon_types::*;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(name = "veylon-node", version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("VEYLON_GIT_HASH"), ")"), about = "Veylon node (post-quantum proof of work). Not externally audited.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new key seed file (validator consensus key / wallet seed).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Genesis tools.
    Genesis {
        #[command(subcommand)]
        cmd: GenesisCmd,
    },
    /// Run a node (validator if the config has `validator_key`, otherwise full node).
    /// Without --config the node is configured from QV_* environment variables (containers).
    Run {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Operator transactions signed with a validator key, submitted over RPC.
    Tx {
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        key: PathBuf,
        #[command(subcommand)]
        cmd: TxCmd,
    },
    /// Create a node folder (config and genesis). No wallet is made unless you ask with --make-wallet.
    Init {
        /// also make a new, unencrypted wallet key in the node folder (off: use your own wallet)
        #[arg(long)]
        make_wallet: bool,
        /// mainnet | testnet-v3 (coins have no value) | testnet-v2 (old) | devnet (local, fast)
        #[arg(long, default_value = "testnet-v3")]
        network: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
        /// spend work on the node identity (leading zero bits, 0-24); only when the key is created
        #[arg(long, default_value_t = 0)]
        identity_work: u32,
        /// use this genesis file instead of the built-in one
        #[arg(long)]
        genesis: Option<PathBuf>,
        #[arg(long)]
        genesis_url: Option<String>,
        /// extra peers (pq://[node_id@]host:port post-quantum encrypted, ws://host:port/p2p/ws, wss://host/p2p/ws), repeatable
        #[arg(long)]
        bootnode: Vec<String>,
        #[arg(long)]
        seed_url: Vec<String>,
        /// API/P2P listen address (default 127.0.0.1:8545 testnet, 127.0.0.1:9545 mainnet)
        #[arg(long)]
        rpc: Option<String>,
        /// public ws(s) URL if this computer accepts inbound connections (default: outbound-only)
        #[arg(long)]
        public_url: Option<String>,
        /// serve the local web app (wallet / node / mining UI) from this folder
        #[arg(long)]
        web_root: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        /// skip the interactive mainnet confirmation (scripts / services)
        #[arg(long)]
        yes: bool,
        /// do not keep holographic archive shards (on by default for new nodes)
        #[arg(long)]
        no_storage: bool,
    },
    /// Capsule prototype: one pooled node as its own process (started by a capsule coordinator).
    #[command(hide = true)]
    CapsuleWorker {
        #[arg(long)]
        url: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value_t = 4096)]
        disk_kb: u64,
        #[arg(long, default_value_t = 2000)]
        cpu_mfuel: u64,
        #[arg(long, default_value_t = 20000)]
        net_kb: u64,
    },
    /// Bridge guardians (only for networks whose genesis has a bridge committee): make a key, show its public key, sign a deposit message.
    Guardian {
        #[command(subcommand)]
        cmd: guardian::GuardianCmd,
    },
    /// Websites on .vey names: publish a folder, or resolve a name and download its site.
    Vey {
        #[command(subcommand)]
        cmd: vey::VeyCmd,
    },
    /// The node's permanent key: show, back up, rotate or revoke it (never touches wallet keys).
    Identity {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[command(subcommand)]
        cmd: identity::IdentityCmd,
    },
    /// Start the node in DIR (full node; mining if enabled in node.toml).
    Start {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[command(flatten)]
        pool: PoolArgs,
        #[command(flatten)]
        net: NetArgs,
        /// T6: archive node, keep 100% of block bodies (default)
        #[arg(long, conflicts_with_all = ["pruned", "light_node"])]
        archive: bool,
        /// T6: pruned full node (all headers + state snapshot + last --prune-keep-blocks bodies)
        #[arg(long, conflicts_with = "light_node")]
        pruned: bool,
        /// T6: bodies kept by a pruned node (default 2048; must exceed max_reorg_depth)
        #[arg(long)]
        prune_keep_blocks: Option<u64>,
        /// T6: light node (verified headers only; checks tx proofs from full nodes)
        #[arg(long)]
        light_node: bool,
        /// Optional public payout address (vey1... / veyt1...) for node storage/relay rewards (omitted = Public Protocol Treasury)
        #[arg(long)]
        reward_address: Option<String>,
    },
    /// Start the node and mine to ADDRESS (default: this node's wallet).
    Mine {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        address: Option<String>,
        /// your name for this machine, e.g. "laptop": your wallet history shows which machine mined each reward
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 1)]
        threads: usize,
        /// cpu | gpu | both
        #[arg(long, default_value = "cpu")]
        algo: String,
        #[arg(long, default_value_t = 100)]
        cpu_percent: u64,
        /// join a decentralized pool by invite (qvpool:<id>@endpoints) instead of solo mining
        #[arg(long)]
        pool: Option<String>,
        /// signal support for upgrade deployments (BIP9 bits, repeatable; see /api/status deployments)
        #[arg(long = "signal")]
        signal: Vec<u32>,
        /// do not vote for the modules this release supports (vey1@ names on mainnet)
        #[arg(long)]
        no_signal: bool,
        /// fast payments: take the reward as one public balance (sendable in one transaction); works only where the chain rule is active
        #[arg(long)]
        public_payout: bool,
        /// approve a treasury proposal (id, repeatable) in the blocks this miner finds; nothing is approved by default
        #[arg(long = "treasury-yes")]
        treasury_yes: Vec<u32>,
        #[command(flatten)]
        pool_server: PoolArgs,
        #[command(flatten)]
        net: NetArgs,
    },
    /// Built-in pool server for external workers: create (enable in node.toml) / disable / status.
    Pool {
        #[command(subcommand)]
        cmd: PoolCmd,
    },
    /// Show a plain-language status of the node at --rpc (or the one in DIR).
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        rpc: Option<String>,
    },
    /// Write a fair-launch PoW genesis (no premine). --fast = tiny difficulty/memory for local devnets.
    PowGenesis {
        #[arg(long)]
        chain_id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        fast: bool,
        #[arg(long)]
        block_ms: Option<u64>,
        /// PoW: qvram (QV-RAM v1, default) | argon2 (legacy dual-Argon2 prototype)
        #[arg(long, default_value = "qvram")]
        pow: String,
        /// fair-launch gate: no blocks at all until a start time is set (mainnet before launch)
        #[arg(long)]
        launch_tba: bool,
        /// public start time (unix ms): no block may be earlier; also used as the genesis time
        #[arg(long)]
        launch_time_ms: Option<u64>,
        /// override the BIP9 signalling window (rehearsal chains only)
        #[arg(long)]
        signal_window: Option<u64>,
        /// small QV-RAM sizes (4 MiB cache / 64 MiB dataset) for rehearsal chains
        #[arg(long)]
        small_ram: bool,
        #[arg(long)]
        initial_difficulty: Option<u64>,
        /// mainnet = the final mainnet parameters (10 s, 6-month ramp, 4-year half-life; shielded txs start OFF at genesis and are enabled by the on-chain gate)
        #[arg(long)]
        profile: Option<String>,
    },
    /// Print the mainnet genesis (hash + JSON) for a public start time: deterministic, anyone can check it.
    MainnetGenesis {
        /// unix ms; 0 = the TBA template
        #[arg(long)]
        launch_time_ms: u64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Peer book: carry the known nodes by hand (file, USB stick or N-of-K shards).
    Peers {
        #[command(subcommand)]
        cmd: PeersCmd,
    },
    /// Signed seed list: sign / verify (a list of public entry points, no hard fork needed).
    Seeds {
        #[command(subcommand)]
        cmd: SeedsCmd,
    },
    /// Print the invite link others can use to join through your node (or through a peer you know).
    Invite {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Release tooling: keygen / pubkey / sign / verify / manifest (ML-DSA-65 signed releases).
    Release {
        #[command(subcommand)]
        cmd: ReleaseCmd,
    },
    /// Windows only: entry point used by the Windows service (installed by install-service.ps1).
    ServiceRun {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Check the signed release manifest for a newer version (never installs anything).
    UpdateCheck {
        #[arg(long)]
        url: Vec<String>,
    },
    /// Measure this computer's hashrate for both PoW algorithms (mainnet parameters).
    Bench {
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        #[arg(long, default_value_t = 1)]
        threads: usize,
    },
    /// T6: rebuild the holographic chain archive from peers only (no local data, no central server).
    HoloRestore {
        /// peer RPC/P2P URLs (http://host:port or pq://[node_id@]host:port), comma separated or repeated
        #[arg(long, value_delimiter = ',')]
        peers: Vec<String>,
        /// directory for the restored epoch-<n>.json archives
        #[arg(long)]
        out: Option<String>,
        /// replay the restored blocks from this genesis file and check every proof of work (needs --out)
        #[arg(long)]
        verify_genesis: Option<PathBuf>,
        /// start a new node folder (made with `init`) from the restored blocks, after full verification (needs --out)
        #[arg(long)]
        into: Option<PathBuf>,
    },
    /// Turn holographic archive storage on or off for a node folder (restart the node to apply).
    Storage {
        /// on | off
        state: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// disk cap for shards, MiB
        #[arg(long)]
        max_disk_mb: Option<u64>,
        /// shards kept per epoch (0 = all)
        #[arg(long)]
        shards_per_node: Option<u32>,
    },
    /// Split any file (snapshot, seed list, web page, rollup data) into N-of-K holographic fragments.
    HoloSplit {
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 4)]
        data: usize,
        #[arg(long, default_value_t = 6)]
        total: usize,
        /// sign the manifest with this node folder's permanent identity (ML-DSA-65)
        #[arg(long)]
        sign_dir: Option<PathBuf>,
    },
    /// Rebuild a file from any sufficient set of fragments in DIR.
    HoloJoin {
        dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// the manifest root you trust (printed by holo-split, or committed on chain)
        #[arg(long)]
        root: Option<String>,
        /// only accept a manifest signed by this permanent node address
        #[arg(long)]
        signer: Option<String>,
    },
    /// T6: Reed-Solomon N-of-K encode/decode/verify throughput benchmark.
    HoloBench {
        #[arg(long, default_value_t = 64)]
        mb: usize,
        #[arg(long, default_value_t = 4)]
        n: usize,
        #[arg(long, default_value_t = 6)]
        k: usize,
        #[arg(long, default_value_t = 5)]
        rounds: usize,
    },
    /// Run the toy winterfell STARK (real prove/verify of a toy computation).
    StarkDemo {
        #[arg(long, default_value_t = 1024)]
        steps: usize,
    },
}

/// Pool settings. Every full node serves the public pool with no settings; these options are for
/// operators who want their own pool server, or none (--no-pool).
#[derive(clap::Args, Clone, Default)]
struct PoolArgs {
    /// enable the built-in pool server (/pool/work, /pool/submit, /api/pool) and save it in node.toml
    #[arg(long)]
    pool_enable: bool,
    /// stop serving any pool from this node (the public pool too) and save that in node.toml
    #[arg(long, conflicts_with = "pool_enable")]
    no_pool: bool,
    /// pool name shown to workers
    #[arg(long)]
    pool_name: Option<String>,
    /// fixed share difficulty (default 0 = automatic per-worker vardiff)
    #[arg(long)]
    pool_share_diff: Option<u64>,
    /// PPLNS window in shares (default 200)
    #[arg(long)]
    pool_window: Option<usize>,
    /// operator fee in basis points, 0..=500 (default 0)
    #[arg(long)]
    pool_fee_bps: Option<u64>,
    /// address that receives the fee (required when --pool-fee-bps > 0)
    #[arg(long)]
    pool_fee_address: Option<String>,
    /// public pool: share bank, payouts follow proven work, no hashrate cap and no payout cap
    #[arg(long)]
    pool_open: bool,
    /// highest hashrate (H/s) credited to one connection (0 = no limit)
    #[arg(long)]
    pool_max_client_hps: Option<u64>,
    /// most of the payout weights one connection may hold, basis points (0 = no limit)
    #[arg(long)]
    pool_max_client_bps: Option<u64>,
    /// pause jobs while the pool holds more than this share (basis points) of the last 100 blocks (0 = no limit)
    #[arg(long)]
    pool_max_network_bps: Option<u64>,
    /// most of the payout weights one address may hold, basis points (0 = no limit)
    #[arg(long)]
    pool_max_addr_bps: Option<u64>,
    /// private pool: workers need this secret key (16-128 chars: letters, digits, - _). Share it only with your friends
    #[arg(long)]
    pool_key: Option<String>,
    /// pay the pool reward as public credits, so miners can check the block pays them (on by --pool-open)
    #[arg(long)]
    pool_public_payout: bool,
    /// pool v1 "share bank": strictly proportional payouts from a public ledger, no share expires unpaid,
    /// small balances wait in a payout queue, no hashrate caps. Implies public payouts
    #[arg(long)]
    pool_bank: bool,
}

impl PoolArgs {
    fn any(&self) -> bool {
        self.pool_enable || self.no_pool || self.pool_name.is_some() || self.pool_share_diff.is_some() || self.pool_window.is_some() || self.pool_fee_bps.is_some() || self.pool_fee_address.is_some() || self.pool_open || self.pool_max_client_hps.is_some() || self.pool_max_client_bps.is_some() || self.pool_max_network_bps.is_some() || self.pool_max_addr_bps.is_some() || self.pool_key.is_some() || self.pool_public_payout || self.pool_bank
    }
    /// Apply to the config; returns true if it changed something.
    fn apply(&self, cfg: &mut pownode::PowConfig) -> Result<bool, String> {
        if !self.any() {
            return Ok(false);
        }
        if self.no_pool {
            cfg.pool_server = None;
            cfg.no_public_pool = true;
            return Ok(true);
        }
        if !self.pool_enable && cfg.pool_server.is_none() {
            return Err("pool options need --pool-enable".into());
        }
        let mut c = cfg.pool_server.clone().unwrap_or_default();
        if let Some(v) = &self.pool_name { c.name = v.clone() }
        if let Some(v) = self.pool_share_diff { c.share_diff = v }
        if let Some(v) = self.pool_window { c.window = v }
        if let Some(v) = self.pool_fee_bps { c.fee_bps = v }
        if let Some(v) = &self.pool_fee_address { c.fee_address = v.clone() }
        if self.pool_open { c.open_preset() }
        if let Some(v) = self.pool_max_client_hps { c.max_client_hps = v }
        if let Some(v) = self.pool_max_client_bps { c.max_client_bps = v }
        if let Some(v) = self.pool_max_network_bps { c.max_network_bps = v }
        if let Some(v) = self.pool_max_addr_bps { c.max_addr_bps = v }
        if let Some(v) = &self.pool_key { c.access_key = v.clone() }
        if self.pool_public_payout { c.public_payout = true }
        if self.pool_bank { c.bank_preset() }
        c.validate()?;
        cfg.pool_server = Some(c);
        cfg.no_public_pool = false;
        Ok(true)
    }
}

#[derive(Subcommand)]
enum PoolCmd {
    /// Enable the built-in pool server in DIR/node.toml (takes effect on the next start).
    Create {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[command(flatten)]
        pool: PoolArgs,
    },
    /// Disable the built-in pool server in DIR/node.toml.
    Disable {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show the live pool status of a node (GET /api/pool).
    Status {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// node URL, e.g. http://127.0.0.1:8545 or https://node.example.org
        #[arg(long)]
        rpc: Option<String>,
    },
}

/// How this node finds and serves peers. Given values are saved in node.toml.
#[derive(clap::Args, Clone, Default)]
struct NetArgs {
    /// join through this node: an invite link (veylon://peer/...), wss:// address or host:port
    #[arg(long = "add-peer")]
    add_peer: Vec<String>,
    /// replace nothing, add one more bootstrap address
    #[arg(long = "bootnode")]
    bootnode: Vec<String>,
    /// ignore the compiled-in bootnodes, seed lists and default seed URLs
    #[arg(long)]
    no_default_bootnodes: bool,
    /// public address others can reach this node at (https:// or wss://)
    #[arg(long)]
    public_url: Option<String>,
    /// one-time yes: open an inbound internet door (listen / UPnP / IPv6) and advertise it
    #[arg(long)]
    public_door: bool,
    /// one-time yes: if the router blocks inbound, this node may open its own tunnel
    #[arg(long)]
    public_tunnel: bool,
    /// make this node reachable through its own Tor onion service, even when a direct address works (needs the public-door yes)
    #[arg(long)]
    public_onion: bool,
    /// never start a Tor onion service for this node
    #[arg(long, conflicts_with = "public_onion")]
    no_onion: bool,
    /// extra port that serves only the peer protocol, e.g. 0.0.0.0:9546
    #[arg(long)]
    p2p_listen: Option<String>,
    /// send every outgoing connection through a SOCKS5 proxy (Tor: 127.0.0.1:9050); "off" removes it
    #[arg(long)]
    proxy: Option<String>,
    /// one more address of this node to advertise (e.g. ws://....onion/p2p/ws), repeatable
    #[arg(long = "alt-url")]
    alt_url: Vec<String>,
}

impl NetArgs {
    /// Apply to the config; returns true if it changed something.
    fn apply(&self, cfg: &mut pownode::PowConfig) -> Result<bool, String> {
        let mut changed = false;
        for (given, list, node_ok) in [(&self.add_peer, &mut cfg.add_peers, true), (&self.bootnode, &mut cfg.bootnodes, false)] {
            for text in given {
                let a = if node_ok { seeds::parse_entry(text)? } else { seeds::parse_peer(text)? };
                if !list.contains(&a) {
                    list.push(a);
                    changed = true;
                }
            }
        }
        if self.no_default_bootnodes {
            cfg.no_default_bootnodes = true;
            cfg.bootnodes.retain(|b| !pow_cli::MAINNET_BOOTNODES.contains(&b.as_str()));
            changed = true;
        }
        if let Some(u) = &self.public_url {
            cfg.p2p_external = Some(seeds::parse_peer(u)?);
            changed = true;
        }
        if self.public_door {
            cfg.public_door = true;
            changed = true;
        }
        if self.public_tunnel {
            cfg.public_tunnel = true;
            changed = true;
        }
        if self.public_onion {
            cfg.public_onion = Some(true);
            cfg.public_door = true;
            changed = true;
        }
        if self.no_onion {
            cfg.public_onion = Some(false);
            changed = true;
        }
        if let Some(l) = &self.p2p_listen {
            cfg.p2p_listen = Some(l.clone());
            changed = true;
        }
        if let Some(p) = &self.proxy {
            cfg.proxy = (p != "off").then(|| p.clone());
            changed = true;
        }
        for u in &self.alt_url {
            let a = seeds::parse_peer(u)?;
            if !cfg.alt_addresses.contains(&a) && cfg.alt_addresses.len() < seeds::AD_MAX_ALT {
                cfg.alt_addresses.push(a);
                changed = true;
            }
        }
        Ok(changed)
    }
}

/// Write the [storage] section of node.toml.
fn holo_config(dir: Option<PathBuf>, on: bool, max_disk_mb: Option<u64>, shards_per_node: Option<u32>) -> Result<(), String> {
    let (mut cfg, path) = pow_cli::load(dir)?;
    let mut st = cfg.storage.take().unwrap_or_default();
    st.enabled = on;
    st.max_disk_mb = max_disk_mb.unwrap_or(st.max_disk_mb);
    st.shards_per_node = shards_per_node.unwrap_or(st.shards_per_node);
    println!("holographic storage {} (disk cap {} MiB); restart the node to apply", if on { "on" } else { "off" }, st.max_disk_mb);
    cfg.storage = Some(st);
    cfg.save(&path)
}

#[derive(Subcommand)]
enum PeersCmd {
    /// Write the signed advertisements and proven addresses this node knows.
    Export {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// one JSON file
        #[arg(long)]
        out: Option<PathBuf>,
        /// a folder of shard files; any --data of --total rebuild the book
        #[arg(long)]
        shards: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        data: usize,
        #[arg(long, default_value_t = 8)]
        total: usize,
    },
    /// Give a peer book (file or shard folder) to this node; it is checked and merged at start,
    /// or within a minute if the node is running.
    Import {
        #[arg(long)]
        dir: Option<PathBuf>,
        from: PathBuf,
    },
}

#[derive(Subcommand)]
enum SeedsCmd {
    /// Sign LIST (JSON: version, expires, genesis_hash, nodes, dns_seeds) with the seed-list key
    Sign { #[arg(long)] key: String, #[arg(long)] list: String, #[arg(long)] out: String },
    /// Check a signed seed list against the keys built into this program
    Verify { #[arg(long)] file: String },
}

#[derive(Subcommand)]
enum ReleaseCmd {
    Keygen { #[arg(long)] out: String },
    Pubkey { #[arg(long)] key: String },
    Sign { #[arg(long)] key: String, #[arg(long)] file: String },
    /// Verify FILE against FILE.mldsa65.sig with the built-in release key (or --pk)
    Verify { #[arg(long)] file: String, #[arg(long)] sig: Option<String>, #[arg(long)] pk: Option<String> },
    Manifest {
        #[arg(long)] key: String,
        #[arg(long)] version: String,
        #[arg(long)] sums: String,
        #[arg(long, default_value = "testnet-v2")] channel: String,
        #[arg(long, default_value = "")] notes: String,
        /// git commit the binaries were built from (hex, at least 12 characters); written into the signed manifest
        #[arg(long)] commit: String,
        #[arg(long)] out: String,
    },
}

#[derive(Subcommand)]
enum GenesisCmd {
    Build {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        genesis: PathBuf,
    },
}

#[derive(Subcommand)]
enum TxCmd {
    RegisterValidator {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 1000)]
        commission_bps: u64,
    },
    GovPropose {
        #[arg(long)]
        target_version: u32,
        #[arg(long)]
        activation_height: u64,
    },
    GovVote {
        #[arg(long)]
        proposal: u64,
    },
}

fn main() {
    // an updated node starts itself again: wait a moment so that the old copy has let go of its ports
    if let Some(ms) = std::env::var("QV_START_DELAY_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
        std::env::remove_var("QV_START_DELAY_MS");
        std::thread::sleep(std::time::Duration::from_millis(ms.min(30_000)));
    }
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn my_validator_index(rpc: &str, pk: &[u8]) -> Result<u32, String> {
    let v: serde_json::Value = veylon_net::get_json(rpc, "/api/validators")?;
    let id = to_hex(&veylon_crypto::keys::account_id(pk));
    v["validators"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["account_id"] == id.as_str()))
        .and_then(|x| x["index"].as_u64())
        .map(|x| x as u32)
        .ok_or_else(|| "this key is not a registered validator".to_string())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { out } => {
            if out.exists() {
                return Err(format!("{} exists; refusing to overwrite", out.display()));
            }
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let seed = random32();
            std::fs::write(&out, to_hex(&seed)).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600));
            }
            let k = WalletKeys::from_seed(seed);
            let addr = k.address().encode();
            std::fs::write(out.with_extension("addr"), &addr).map_err(|e| e.to_string())?;
            std::fs::write(out.with_extension("pub"), to_hex(k.account.public_key())).map_err(|e| e.to_string())?;
            println!("seed file      : {} (KEEP SECRET)", out.display());
            println!("ML-DSA-65 pk   : {} ({} bytes)", out.with_extension("pub").display(), k.account.public_key().len());
            println!("account id     : {}", to_hex(&k.account_id()));
            println!("address        : {} ({} chars)", out.with_extension("addr").display(), addr.len());
        }
        Cmd::Genesis { cmd: GenesisCmd::Build { config, out } } => {
            let g = genesis_builder::build(&config)?;
            std::fs::write(&out, serde_json::to_string_pretty(&g).unwrap()).map_err(|e| e.to_string())?;
            println!("genesis written to {} (hash {})", out.display(), to_hex(&g.hash()));
            print_supply(&g)?;
        }
        Cmd::Genesis { cmd: GenesisCmd::Verify { genesis } } => {
            let s = std::fs::read_to_string(&genesis).map_err(|e| e.to_string())?;
            let g: Genesis = serde_json::from_str(&s).map_err(|e| e.to_string())?;
            print_supply(&g)?;
            veylon_state::State::from_genesis(&g)?;
            println!("OK: genesis valid, total supply = {}", fmt_qvl(TOTAL_SUPPLY));
        }
        Cmd::Run { config } => {
            let cfg = match config {
                Some(c) => NodeConfig::load(&c)?,
                None => NodeConfig::from_env()?,
            };
            // ML-DSA-65 node identity for signed P2P hellos: the validator key, else a persistent
            // (or QV_NODE_KEY-provided) per-node key.
            let identity_seed = match &cfg.validator_key {
                Some(p) => veylon_crypto::hash::derive_key("veylon.key.account.mldsa65.v0", &read_seed(p)?), // == validator consensus key
                None => {
                    let p = cfg.data_dir.join("node_identity.key");
                    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
                    if let Some(v) = std::env::var("QV_NODE_KEY").ok().and_then(|v| config::decode_secret(&v)) {
                        std::fs::write(&p, v).map_err(|e| e.to_string())?;
                    }
                    if !p.exists() {
                        std::fs::write(&p, to_hex(&random32())).map_err(|e| e.to_string())?;
                    }
                    read_seed(&p)?
                }
            };
            veylon_net::pq::set_identity_seed(&identity_seed);
            let engine = engine::Engine::new(cfg.clone())?;
            let gh = to_hex(&engine.genesis_hash);
            engine::log(&cfg.name, &format!(
                "starting {} | chain {} | genesis {} | p2p {} | rpc {} | protocol v{} (binary supports up to v{})",
                engine.role(), engine.genesis.chain_id, &gh[..12], cfg.p2p_listen, cfg.rpc_listen, engine.state.protocol_version, engine.max_version
            ));
            let shared = Arc::new(Mutex::new(engine));
            let net = p2p::Net::new(cfg.external(), cfg.name.clone(), gh, cfg.bootnodes.clone(), identity_seed);
            engine::log(&cfg.name, &format!("P2P address {} | node id {} (ML-DSA-65) | bootnodes {:?}", cfg.external(), net.node_id, cfg.bootnodes));
            let p2p_handler = p2p::start(shared.clone(), net.clone(), (!cfg.p2p_listen.is_empty()).then_some(cfg.p2p_listen.as_str()))?;
            rpc::start(shared, net, &cfg.rpc_listen, cfg.cors, cfg.web_root.clone(), Some(p2p_handler))?;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Cmd::Tx { rpc, key, cmd } => {
            let k = WalletKeys::from_seed(read_seed(&key)?);
            let pk = k.account.public_key().to_vec();
            let g: Genesis = veylon_net::get_json(&rpc, "/api/genesis")?;
            let c = g.chain_id.as_str();
            let tx = match cmd {
                TxCmd::RegisterValidator { name, commission_bps } => Tx::RegisterValidator {
                    sig: k.account.sign(&register_msg(c, &pk, &name, commission_bps)),
                    pk,
                    name,
                    commission_bps,
                },
                TxCmd::GovPropose { target_version, activation_height } => {
                    let i = my_validator_index(&rpc, &pk)?;
                    Tx::GovPropose { validator: i, target_version, activation_height, sig: k.account.sign(&gov_propose_msg(c, i, target_version, activation_height)) }
                }
                TxCmd::GovVote { proposal } => {
                    let i = my_validator_index(&rpc, &pk)?;
                    Tx::GovVote { validator: i, proposal_id: proposal, sig: k.account.sign(&gov_vote_msg(c, i, proposal)) }
                }
            };
            let r: serde_json::Value = veylon_net::post_json(&rpc, "/api/submit", &tx)?;
            println!("submitted {} tx {}", tx.kind(), r["tx_hash"].as_str().unwrap_or(""));
        }
        Cmd::Init { make_wallet, network, dir, name, identity_work, genesis, genesis_url, bootnode, seed_url, rpc, public_url, web_root, force, yes, no_storage } => {
            let network = if network == "testnet" { "testnet-v3".to_string() } else { network };
            pow_cli::confirm_network(&network, yes)?;
            let rpc = rpc.unwrap_or_else(|| pow_cli::default_rpc(&network).to_string());
            if identity_work > 0 {
                let d = dir.clone().unwrap_or_else(|| pow_cli::default_dir(&network));
                mesh::grind_identity(&d.join("data"), identity_work)?;
            }
            pow_cli::init(&network, dir.clone(), name, genesis, genesis_url, bootnode, seed_url, rpc, public_url, web_root, force, make_wallet)?;
            if no_storage {
                holo_config(dir.or_else(|| Some(pow_cli::default_dir(&network))), false, None, None)?;
            }
        }
        Cmd::Identity { dir, cmd } => identity::run(dir, cmd)?,
        Cmd::Guardian { cmd } => guardian::run(cmd)?,
        Cmd::Vey { cmd } => vey::run(cmd)?,
        Cmd::CapsuleWorker { url, name, dir, disk_kb, cpu_mfuel, net_kb } => {
            capsule_worker::run(url, name, dir, veylon_capsule::Limits { disk_kb, cpu_mfuel_min: cpu_mfuel, net_kb_min: net_kb })?
        }
        Cmd::Start { dir, pool, net, archive, pruned, prune_keep_blocks, light_node, reward_address } => {
            let (mut cfg, path) = pow_cli::load(dir)?;
            let mut save = pool.apply(&mut cfg)?;
            save |= net.apply(&mut cfg)?;
            if let Some(addr) = reward_address {
                let trimmed = addr.trim();
                if trimmed.is_empty() {
                    cfg.reward_address = None;
                } else {
                    if !trimmed.starts_with("vey1") && !trimmed.starts_with("veyt1") {
                        return Err("invalid --reward-address: expected a public vey1... or veyt1... address".into());
                    }
                    cfg.reward_address = Some(trimmed.to_string());
                }
                save = true;
            }
            let mode = if light_node { Some("light") } else if pruned || prune_keep_blocks.is_some() { Some("pruned") } else if archive { Some("archive") } else { None };
            if let Some(m) = mode {
                cfg.storage_mode = Some(m.into());
                if prune_keep_blocks.is_some() {
                    cfg.prune_keep_blocks = prune_keep_blocks;
                }
                if m == "light" {
                    cfg.mining.enabled = false;
                }
                save = true;
            }
            if save {
                cfg.save(&path)?;
            }
            let node_dir = path.parent().unwrap_or(std::path::Path::new(".")).to_path_buf();
            if std::env::var("QV_EXIT_WITH_PARENT").is_ok() {
                dual::exit_with_parent();
            }
            dual::start_companion(&cfg, &node_dir);
            pownode::run(cfg, Some(path))?;
        }
        Cmd::Pool { cmd } => match cmd {
            PoolCmd::Create { dir, mut pool } => {
                let (mut cfg, path) = pow_cli::load(dir)?;
                pool.pool_enable = true;
                pool.apply(&mut cfg)?;
                cfg.save(&path)?;
                let ps = cfg.pool_server.clone().unwrap_or_default();
                println!("built-in pool server enabled in {} (name {}, share diff {}, window {}, fee {} bps)", path.display(), ps.name, if ps.share_diff > 0 { ps.share_diff.to_string() } else { "vardiff".into() }, ps.window, ps.fee_bps);
                println!("start the node:      veylon-node start --dir {}", path.parent().map(|p| p.display().to_string()).unwrap_or_default());
                println!("workers then run:    veylon-miner --pool http://{} --address vey1... --worker rig1   (add --light --cpu-percent 50 on weak devices)", cfg.rpc_listen);
            }
            PoolCmd::Disable { dir } => {
                let (mut cfg, path) = pow_cli::load(dir)?;
                cfg.pool_server = None;
                cfg.no_public_pool = true;
                cfg.save(&path)?;
                println!("built-in pool server disabled in {} (takes effect on the next start)", path.display());
            }
            PoolCmd::Status { dir, rpc } => {
                let url = match rpc {
                    Some(u) => u,
                    None => format!("http://{}", pow_cli::load(dir)?.0.rpc_listen),
                };
                let u = if url.contains("://") { url } else { format!("http://{url}") };
                let body = pownode::fetch(&format!("{}/api/pool", u.trim_end_matches('/')))?;
                let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                if v["enabled"].as_bool() != Some(true) {
                    println!("pool server: DISABLED on {u}");
                } else {
                    println!("pool {}  ({})", v["pool_id"].as_str().unwrap_or("?"), u);
                    println!("height {}  network difficulty {}  share difficulty {} ({})", v["height"], v["network_difficulty"], v["share_difficulty"], v["share_difficulty_mode"].as_str().unwrap_or(""));
                    println!("workers active {}  shares {} (window {})  rejected {}  blocks found {} ({} on chain)", v["active_workers"], v["total_shares"], v["window_shares"], v["rejected_shares"], v["blocks_found"], v["blocks_on_chain"]);
                    for w in v["workers"].as_array().cloned().unwrap_or_default() {
                        println!("  {} / {}  shares {}  {}%  ~{} H/s", w["address"].as_str().unwrap_or("").chars().take(20).collect::<String>(), w["worker_name"].as_str().unwrap_or(""), w["shares"], w["share_pct"], w["estimated_hashrate"]);
                    }
                }
                if let Some(sc) = v["share_chain"].as_object() {
                    println!("share-chain member: {} (invite {})", sc.get("pool_id").and_then(|x| x.as_str()).unwrap_or("?"), sc.get("invite").and_then(|x| x.as_str()).unwrap_or(""));
                }
            }
        },
        Cmd::Mine { dir, address, name, threads, algo, cpu_percent, pool, signal, no_signal, public_payout, treasury_yes, pool_server, net } => {
            let (mut cfg, path) = pow_cli::load(dir)?;
            pool_server.apply(&mut cfg)?;
            net.apply(&mut cfg)?;
            let node_dir = path.parent().unwrap_or(std::path::Path::new(".")).to_path_buf();
            let addr = match address {
                Some(a) => {
                    cfg.mining.address_chosen = true;
                    a
                }
                None => {
                    let chain = dual::chain_id_of(&cfg).unwrap_or_default();
                    let saved = cfg.mining.address.clone();
                    let own = pownode::own_key_address(&node_dir);
                    if veylon_crypto::keys::Address::decode(&saved).is_ok() && !pownode::unchosen_own_key(&chain, &cfg.mining, &node_dir) {
                        saved
                    } else if let (false, Some(a)) = (chain.contains("mainnet"), own.clone()) {
                        a
                    } else {
                        let hint = if own.is_some() { "\n(this folder holds a key that an older version made by itself; to keep mining to it, give the address written in wallet.addr)" } else { "" };
                        return Err(format!("choose where the rewards go: veylon-node mine --address vey1...{hint}"));
                    }
                }
            };
            veylon_crypto::keys::Address::decode(&addr)?;
            if !["cpu", "gpu", "both"].contains(&algo.as_str()) {
                return Err("--algo cpu|gpu|both".into());
            }
            cfg.mining.enabled = true;
            cfg.mining.address = addr;
            if let Some(name) = name {
                cfg.mining.machine = veylon_types::cbtag::clean_name(&name);
            }
            cfg.mining.threads = threads.max(1);
            cfg.mining.algo = algo;
            cfg.mining.cpu_percent = cpu_percent.clamp(1, 100);
            cfg.mining.signal_bits = signal.iter().filter(|b| **b < 29).fold(0u32, |a, b| a | (1 << b));
            cfg.mining.no_auto_signal = no_signal;
            if public_payout {
                cfg.mining.public_payout = true;
            }
            cfg.mining.treasury_yes = treasury_yes;
            if let Some(inv) = pool {
                let (id, eps) = veylon_chain::pool::PoolParams::parse_invite(&inv)?;
                cfg.pool = Some(pownode::PoolConfig { pool_id: id, ratio: 20, window: 60 });
                for e in eps {
                    if !cfg.bootnodes.contains(&e) {
                        cfg.bootnodes.push(e);
                    }
                }
            }
            cfg.save(&path)?;
            dual::start_companion(&cfg, path.parent().unwrap_or(std::path::Path::new(".")));
            println!("mining to {} with {} thread(s), algo {}, {}% CPU{}", cfg.mining.address, cfg.mining.threads, cfg.mining.algo, cfg.mining.cpu_percent, cfg.pool.as_ref().map(|p| format!(", pool {}", p.pool_id)).unwrap_or_default());
            pownode::run(cfg, Some(path))?;
        }
        Cmd::Status { dir, rpc } => pow_cli::status(dir, rpc)?,
        Cmd::PowGenesis { chain_id, out, fast, block_ms, pow, launch_tba, launch_time_ms, signal_window, small_ram, initial_difficulty, profile } => {
            let mut pp = match (fast, pow.as_str()) {
                _ if profile.as_deref() == Some("mainnet") => veylon_pow::PowParams::mainnet_final(),
                (true, "qvram") => pow_cli::fast_params_qvram(),
                (true, "argon2") => pow_cli::fast_params(),
                (false, "qvram") => veylon_pow::PowParams::qvram_default(),
                (false, "argon2") => veylon_pow::PowParams::mainnet_default(),
                _ => return Err("--pow qvram | argon2".into()),
            };
            if let Some(b) = block_ms {
                pp.target_block_ms = b;
            }
            if let Some(w) = signal_window {
                pp.signal_window = w.max(1);
            }
            if small_ram {
                pp.ram = Some(veylon_pow::ram::RamParams::devnet());
            }
            if let Some(d) = initial_difficulty {
                pp.initial_difficulty[0] = d.max(1);
            }
            pp.launch_tba = launch_tba;
            let mut gt = genesis_builder::now_ms();
            if let Some(t) = launch_time_ms {
                pp.launch_time_ms = t;
                pp.launch_tba = false;
                gt = t; // difficulty reference = public start, not the moment the file was written
            }
            let g = veylon_chain::pow_genesis(&chain_id, gt, pp);
            veylon_chain::PowChain::new(g.clone())?;
            std::fs::write(&out, serde_json::to_string_pretty(&g).unwrap()).map_err(|e| e.to_string())?;
            println!("PoW genesis {} written to {} (hash {}): no premine, {} unmined", chain_id, out.display(), to_hex(&g.hash()), fmt_qvl(TOTAL_SUPPLY));
        }
        Cmd::MainnetGenesis { launch_time_ms, out } => {
            let g = pow_cli::mainnet_genesis_for(launch_time_ms)?;
            veylon_chain::PowChain::new(g.clone())?;
            let j = serde_json::to_string_pretty(&g).unwrap();
            if let Some(o) = out {
                std::fs::write(&o, &j).map_err(|e| e.to_string())?;
            }
            println!("{}", to_hex(&g.hash()));
        }
        Cmd::Peers { cmd } => match cmd {
            PeersCmd::Export { dir, out, shards, data, total } => {
                let (cfg, _) = pow_cli::load(dir)?;
                let book = mesh::export_from_disk(&cfg)?;
                if let Some(o) = &out {
                    std::fs::write(o, serde_json::to_vec_pretty(&book).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                    println!("peer book written to {}", o.display());
                }
                if let Some(s) = &shards {
                    mesh::write_shards(s, &book, data, total)?;
                    println!("{total} shards written to {} (any {data} rebuild the book)", s.display());
                }
                if out.is_none() && shards.is_none() {
                    println!("{}", serde_json::to_string_pretty(&book).map_err(|e| e.to_string())?);
                }
                eprintln!("{} signed advertisement(s), {} address(es)", book.ads.len(), book.peers.len());
            }
            PeersCmd::Import { dir, from } => {
                let (cfg, _) = pow_cli::load(dir)?;
                let bytes = if from.is_dir() { mesh::read_shards(&from)? } else { std::fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))? };
                let book = mesh::parse_book(&bytes, &mesh::genesis_hex(&cfg)?)?;
                std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
                std::fs::write(cfg.data_dir.join("import.json"), &bytes).map_err(|e| e.to_string())?;
                println!("peer book accepted: {} advertisement(s), {} address(es); the node merges it at start or within a minute", book.ads.len(), book.peers.len());
            }
        },
        Cmd::Seeds { cmd } => match cmd {
            SeedsCmd::Sign { key, list, out } => seeds::sign_list_file(&key, &list, &out)?,
            SeedsCmd::Verify { file } => seeds::verify_list_file(&file)?,
        },
        Cmd::Invite { dir } => {
            let (cfg, _) = pow_cli::load(dir)?;
            let permanent = pow_cli::permanent_address(&cfg.data_dir)?;
            let public = |a: &String| seeds::valid_address(a) && !seeds::is_private(a);
            println!("your permanent node address: {permanent}");
            if public(&cfg.external()) {
                println!("invite: {permanent}@{}", cfg.external());
            } else if let Some(a) = cfg.add_peers.iter().chain(cfg.bootnodes.iter()).find(|a| public(a)) {
                println!("your node takes no incoming connections; invite through a public node: {}{a}", seeds::INVITE);
            } else {
                println!("no public address known; start with --public-url or add a peer");
            }
        }
        Cmd::Release { cmd } => match cmd {
            ReleaseCmd::Keygen { out } => release::keygen(&out)?,
            ReleaseCmd::Pubkey { key } => {
                let s = std::fs::read_to_string(&key).map_err(|e| e.to_string())?;
                println!("{}", hex::encode(veylon_crypto::mldsa::SigningKey::from_seed(&veylon_crypto::hash::from_hex32(s.trim())?).public_key()));
            }
            ReleaseCmd::Sign { key, file } => release::sign_file(&key, &file)?,
            ReleaseCmd::Verify { file, sig, pk } => release::verify_file(&file, &sig.unwrap_or_else(|| format!("{file}.mldsa65.sig")), pk.as_deref())?,
            ReleaseCmd::Manifest { key, version, sums, channel, notes, commit, out } => release::make_manifest(&key, &version, &sums, &channel, &notes, &commit, &out)?,
        },
        Cmd::ServiceRun { dir } => {
            #[cfg(windows)]
            winservice::run(dir)?;
            #[cfg(not(windows))]
            {
                let _ = dir;
                return Err("service-run is only for Windows; on Linux use the systemd unit, on macOS launchd".into());
            }
        }
        Cmd::UpdateCheck { url } => {
            let urls = if url.is_empty() { release::MANIFEST_URLS.iter().map(|s| s.to_string()).collect() } else { url };
            println!("{}", release::update_check(&urls)?);
        }
        Cmd::Bench { seconds, threads } => pow_cli::bench(seconds, threads),
        Cmd::Storage { state, dir, max_disk_mb, shards_per_node } => {
            let on = match state.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(format!("unknown state {other} (on | off)")),
            };
            holo_config(dir, on, max_disk_mb, shards_per_node)?;
        }
        Cmd::HoloSplit { file, out, data, total, sign_dir } => {
            let mut info = holo::split_file(&file, &out, data, total)?;
            if let Some(d) = sign_dir {
                let (cfg, _) = pow_cli::load(Some(d))?;
                info["signed_by"] = holo::sign_manifest(&out, &cfg.data_dir)?.into();
            }
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
        }
        Cmd::HoloJoin { dir, out, root, signer } => println!("{}", serde_json::to_string_pretty(&holo::join_file(&dir, &out, root.as_deref(), signer.as_deref())?).unwrap()),
        Cmd::HoloRestore { peers, out, verify_genesis, into } => {
            if (verify_genesis.is_some() || into.is_some()) && out.is_none() {
                return Err("--verify-genesis and --into need --out".into());
            }
            // the folder's own genesis is the one its blocks are verified against
            let (verify_genesis, blocks_out) = match into {
                Some(dir) => {
                    let (cfg, _) = pow_cli::load(Some(dir))?;
                    (Some(cfg.genesis.clone()), Some(cfg.data_dir.join("pow-blocks.jsonl")))
                }
                None => (verify_genesis, None),
            };
            let rep = holo::restore(&peers, None, out.as_deref().map(std::path::Path::new));
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            if rep["epochs_failed"].as_u64().unwrap_or(1) > 0 || !rep["chain_links_ok"].as_bool().unwrap_or(false) {
                return Err("holographic restore incomplete".into());
            }
            if let (Some(g), Some(o)) = (verify_genesis, out) {
                let genesis = serde_json::from_slice(&std::fs::read(&g).map_err(|e| e.to_string())?).map_err(|e| format!("genesis: {e}"))?;
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                println!("{}", serde_json::to_string_pretty(&holo::replay(genesis, std::path::Path::new(&o), now, blocks_out.as_deref())?).unwrap());
            }
        }
        Cmd::HoloBench { mb, n, k, rounds } => println!("{}", serde_json::to_string_pretty(&holo::bench(mb, n, k, rounds)?).unwrap()),
        Cmd::StarkDemo { steps } => {
            let t = std::time::Instant::now();
            let (res, proof) = veylon_proof::stark_demo::prove(3, steps)?;
            let pt = t.elapsed();
            let t = std::time::Instant::now();
            let ok = veylon_proof::stark_demo::verify(3, res, &proof);
            println!("toy STARK (x -> x^3+42, {steps} steps): proof {} bytes, prove {:?}, verify {:?}, valid={ok}", proof.len(), pt, t.elapsed());
            println!("NOTE: toy AIR only — not the shielded-transfer circuit, not zero-knowledge.");
        }
    }
    Ok(())
}

fn print_supply(g: &Genesis) -> Result<(), String> {
    println!("chain_id: {}", g.chain_id);
    println!("{:<45} {:>28} {:>8}", "allocation", "amount", "share");
    let mut tot = 0u128;
    for (c, a) in &g.allocation_summary {
        tot += *a as u128;
        println!("{:<45} {:>28} {:>7.2}%", c, fmt_qvl(*a), *a as f64 * 100.0 / TOTAL_SUPPLY as f64);
    }
    println!("{:<45} {:>28}", "TOTAL (allocation table)", fmt_qvl(tot as u64));
    for (k, v) in g.verify_supply()? {
        println!("  check: {:<40} {}", k, fmt_qvl(v));
    }
    if tot != TOTAL_SUPPLY as u128 {
        return Err("allocation table does not sum to 1,000,000,000 VEY".into());
    }
    Ok(())
}

#[cfg(test)]
mod label_tests {
    use super::*;
    use clap::CommandFactory;

    /// The node runs mainnet: its help must not call the program or its commands testnet-only.
    #[test]
    fn help_does_not_call_the_node_testnet() {
        let c = Cli::command();
        let text = |a: Option<&clap::builder::StyledStr>| a.map(|a| a.to_string().to_lowercase()).unwrap_or_default();
        assert!(!text(c.get_about()).contains("testnet"));
        for sub in c.get_subcommands() {
            assert!(!text(sub.get_about()).contains("testnet"), "{}", sub.get_name());
        }
    }
}
