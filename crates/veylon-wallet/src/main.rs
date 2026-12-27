//! veylon-wallet: command-line wallet. Keys are generated and kept locally in a keystore file;
//! the wallet talks to any Veylon node's public RPC (`--rpc host:port`).
//! Keystores are encrypted (format "veylon-keystore" v1: Argon2id + AES-256-GCM, see keystore.rs).
//! Password source: VEYLON_WALLET_PASS env var, --password-file, or an interactive prompt (no echo).
//! Legacy plaintext keystores and raw node wallet.key files still open; upgrade with migrate.
/// `--json`: the human text of a command goes to stderr and stdout carries only the JSON result,
/// so a script can parse stdout (exchange integration, see docs/EXCHANGE-INTEGRATION.md).
static JSON_OUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn json_mode() -> bool {
    JSON_OUT.load(std::sync::atomic::Ordering::Relaxed)
}
macro_rules! say {
    ($($a:tt)*) => {
        if json_mode() { eprintln!($($a)*) } else { println!($($a)*) }
    };
}
/// One JSON document on stdout (the only thing a `--json` command prints there).
fn emit_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

mod deposits;
mod keystore;
mod treasury_cmd;

use clap::{Parser, Subcommand};
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_crypto::keys::{addr_net, set_addr_net, AddrNet, ViewingKey};
use veylon_net::{get_json as get_json_once, post_json};
use veylon_types::*;
use veylon_wallet_core::{Recipient, Wallet, WalletData};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;
use keystore::{EncryptedKeystore, KdfParams, SealKey};

#[derive(Parser)]
#[command(name = "veylon-wallet", version = concat!(env!("CARGO_PKG_VERSION"), " (commit ", env!("VEYLON_GIT_HASH"), ")"), about = "Veylon CLI wallet (post-quantum keys). Not externally audited.")]
struct Cli {
    /// Keystore file
    #[arg(long, default_value = "wallet.json", global = true)]
    wallet: PathBuf,
    /// Node RPC (host:port)
    #[arg(long, default_value = "127.0.0.1:8545", global = true)]
    rpc: String,
    /// mainnet | testnet-v3 (coins have NO value; default for a new wallet) | testnet-1 (old PoS). An existing wallet keeps its own network.
    #[arg(long, global = true)]
    network: Option<String>,
    /// Read the keystore password from this file (first line). Alternatives: VEYLON_WALLET_PASS, interactive prompt.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,
    /// Machine-readable result: print one JSON document on stdout (human text goes to stderr).
    /// Supported by: new, import, address, balance, send (also to an account id), unshield, deposits.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Genesis Treasury: figures, proposals, votes, node identity, payment attestations.
    Treasury {
        #[command(subcommand)]
        cmd: treasury_cmd::TreasuryCmd,
    },
    /// Create a new encrypted wallet (random seed).
    New {
        /// Also print the seed once (otherwise back it up later with export-seed).
        #[arg(long)]
        show_seed: bool,
    },
    /// Encrypt a legacy plaintext keystore or a node wallet.key into a new encrypted keystore.
    /// Non-destructive: the original file is never modified or deleted.
    Migrate {
        /// Output keystore (default: <name>.keystore.json beside the input).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Re-encrypt the keystore under a new password (new salt). New password: VEYLON_WALLET_NEW_PASS or prompt.
    ChangePassword,
    /// Print the wallet seed (needs the password). Anyone with the seed can spend your funds.
    ExportSeed,
    /// Import a wallet from a 64-hex-char seed or a seed file.
    Import {
        #[arg(long)]
        seed: Option<String>,
        #[arg(long)]
        seed_file: Option<PathBuf>,
    },
    /// Print the receive address (optionally write it to a file).
    Address {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export the viewing key (can see balance/history, cannot spend).
    ExportViewingKey {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sync and show balances (shielded + staking account).
    Balance {
        /// Scan with a viewing key file instead of the keystore.
        #[arg(long)]
        viewing_key: Option<PathBuf>,
        #[arg(long)]
        notes: bool,
    },
    /// Deposit scan for exchanges and merchants: every incoming payment as JSON (always JSON on stdout):
    /// amount, transaction id, block height, confirmations, shielded or transparent, memo.
    /// Shielded deposits are found with the wallet or with a viewing key (which cannot spend);
    /// transparent deposits are payments to this wallet's account id (`acct:<id>`, shown by `address --json`).
    Deposits {
        /// Scan with a viewing key file (from export-viewing-key) instead of the keystore: a watch-only server needs no spend key.
        #[arg(long)]
        viewing_key: Option<PathBuf>,
        /// State file: remembers what was scanned so each run only reads new blocks. It holds amounts and memos but no keys.
        /// Without it every run scans from the start.
        #[arg(long)]
        state: Option<PathBuf>,
        /// A deposit counts as "confirmed" at this many confirmations (default: the node's recommended_confirmations).
        #[arg(long)]
        min_confirmations: Option<u64>,
        /// First block of the transparent scan when there is no state yet (default 1). Use the height at which the deposit wallet was created.
        #[arg(long)]
        from_height: Option<u64>,
        /// Add the full shielded address (about 2 500 characters) to every shielded deposit.
        #[arg(long)]
        with_address: bool,
        /// Skip the transparent (public account) scan; only shielded deposits.
        #[arg(long)]
        no_transparent: bool,
    },
    /// Merge many small notes into few big ones, so any amount can be sent in one payment.
    /// One payment can spend at most 4 notes; mined rewards arrive as one small note per block.
    /// Merging sends the notes back to your own wallet (only the small network fee is paid).
    Consolidate {
        /// Stop as soon as one payment of this amount (plus fee) is possible; omit to merge everything
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        /// Merge transactions sent together in one round
        #[arg(long, default_value_t = 20)]
        per_round: usize,
        /// Stop when this many free notes are left (one payment can spend 4)
        #[arg(long, default_value_t = 1)]
        keep: usize,
        /// Run at most this many rounds, then stop (0 = no limit). The desktop app uses 1 for its quiet background merging.
        #[arg(long, default_value_t = 0)]
        rounds: usize,
    },
    /// Send a private (shielded) payment.
    Send {
        /// Recipient address, or @file containing it
        #[arg(long)]
        to: String,
        #[arg(long, required_unless_present = "max", conflicts_with = "max")]
        amount: Option<String>,
        /// Send the whole spendable balance (minus the fee) in one payment, however many small notes it is in
        #[arg(long)]
        max: bool,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long, default_value = "")]
        memo: String,
        #[arg(long)]
        wait: bool,
        /// Transparent networks only: explicit account nonce (queue several transfers before they confirm)
        #[arg(long)]
        nonce: Option<u64>,
        /// Do not merge small notes first (by default the wallet merges them when one payment cannot cover the amount)
        #[arg(long)]
        no_merge: bool,
        /// Send from the PUBLIC balance (mining rewards taken with --public-payout): one signed transaction, any amount, no merging.
        /// The amount and the recipient account are visible on the chain.
        #[arg(long)]
        public: bool,
    },
    /// Register or renew a ".vey" name (paid from the transparent account balance; tiered price,
    /// 100% goes to the Genesis Treasury, nothing is burned). Shows a phishing warning for look-alike names.
    DomainRegister {
        #[arg(long)]
        name: String,
        /// number of terms (1 term = 525,600 blocks); on flex chains (QIP-0023) the number of days.
        /// Default: 1 term, or 365 days under the flex rules
        #[arg(long)]
        terms: Option<u32>,
        /// flex chains: number of days (1-36500); overrides --terms
        #[arg(long)]
        days: Option<u32>,
        /// flex chains: register forever
        #[arg(long)]
        forever: bool,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// Open, point or remove `<label>.<parent>.vey` (only the parent's owner opens it). Costs the
    /// network fee only.
    DomainSub {
        #[arg(long)]
        parent: String,
        #[arg(long)]
        label: String,
        /// account that will control it (hex); default: this wallet
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        remove: bool,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// Short names (vey1@; switched on on mainnet, check /api/status handles.enabled): show this wallet's handle and the free suggestions.
    Handle,
    /// Claim a free short name such as vey1@klomba4821. Needs no VEY; computes a small proof of work.
    HandleClaim {
        /// suggestion number from `veylon-wallet handle` (default: the first free one)
        #[arg(long)]
        counter: Option<u32>,
        #[arg(long)]
        wait: bool,
    },
    /// Show who a short name pays, after checking the owner's signatures.
    HandleShow {
        #[arg(long)]
        name: String,
    },
    /// Write a signed contact card (name, full address, signature) that can be shared offline.
    /// Pay a card with `send --to @card.json`.
    HandleCard {
        #[arg(long)]
        out: PathBuf,
    },
    /// Change your short name: point it at another account, or switch it off / on again.
    HandleSet {
        /// new receiving address (a full Veylon address); default: unchanged
        #[arg(long)]
        to: Option<String>,
        /// switch the name off (payments to it are refused)
        #[arg(long, conflicts_with = "on")]
        off: bool,
        #[arg(long)]
        on: bool,
        #[arg(long)]
        wait: bool,
    },
    /// Resolve a ".vey" name to its owner account.
    DomainResolve {
        #[arg(long)]
        name: String,
    },
    /// Move shielded VEY (e.g. mined coinbase notes) into your transparent account, so it can pay
    /// `.vey` registrations and transparent transfers on chains with shielded transactions enabled.
    /// The amount becomes public; the spent notes stay private.
    Unshield {
        #[arg(long, required_unless_present = "max", conflicts_with = "max")]
        amount: Option<String>,
        /// Move everything spendable (minus the fee), merging small notes first
        #[arg(long)]
        max: bool,
        /// destination account (64-hex account id or a Veylon address); default: this wallet's account
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// Delegate shielded funds to a validator.
    Stake {
        #[arg(long)]
        validator: u32,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// Start unbonding stake.
    Unstake {
        #[arg(long)]
        validator: u32,
        #[arg(long)]
        amount: String,
        #[arg(long)]
        wait: bool,
    },
    /// Move rewards / unbonded / vested funds into a new shielded note.
    Withdraw {
        /// Amount, or "all"
        #[arg(long, default_value = "all")]
        amount: String,
        #[arg(long)]
        wait: bool,
    },
    /// Request testnet VEY from the node's faucet.
    Faucet {
        #[arg(long)]
        wait: bool,
    },
    /// Show chain status and validators.
    Status,
    /// Create a native token (VRC-1 fixed supply). Fee = the chain's token creation fee (0.1 VEY on mainnet) + the minimum tx fee, from your shielded balance.
    TokenCreate {
        #[arg(long)]
        symbol: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 6)]
        decimals: u8,
        /// total supply in base units of the token
        #[arg(long)]
        supply: u64,
        #[arg(long)]
        wait: bool,
    },
    /// Forge L2: anchor an L2/L3 state root (+ optional data blob) on L1.
    L2Commit {
        /// rollup id: the first commit for an unused id registers you as its sequencer
        #[arg(long)]
        rollup_id: u32,
        #[arg(long)]
        l2_height: u64,
        /// 32-byte state root, hex
        #[arg(long)]
        state_root: String,
        /// optional data-availability blob (file)
        #[arg(long)]
        data_file: Option<PathBuf>,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// Send a native token to an account id (64 hex; `veylon-wallet account-id`).
    TokenSend {
        #[arg(long)]
        token: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value = "0.0001")]
        fee: String,
        #[arg(long)]
        wait: bool,
    },
    /// List your token balances.
    Tokens,
    /// Print this wallet's account id (receives tokens; transparent).
    AccountId,
    /// Crypto-agility (QIP-0012): move token balances/authorities to a new key type derived from
    /// your seed: slh-dsa (FIPS 205, hash-based) or hybrid (ML-DSA-65 + SLH-DSA). The network must
    /// have activated the algorithm (miner signalling). Always waits for confirmation.
    KeyMigrate {
        #[arg(long)]
        alg: String,
        #[arg(long, default_value = "0.0001")]
        fee: String,
    },
    /// Deploy an EVM contract from your post-quantum (ML-DSA-65) account. Needs a network with
    /// smart contracts on (mainnet has them; not externally audited). Fee = max(min fee, gas x 1 veil).
    EvmDeploy {
        /// init code hex (optional 0x) or @file
        #[arg(long)]
        bytecode: String,
        #[arg(long, default_value_t = 1_000_000)]
        gas: u64,
    },
    /// Call an EVM contract (20-byte 0x address).
    EvmCall {
        #[arg(long)]
        to: String,
        /// calldata hex
        #[arg(long, default_value = "")]
        data: String,
        #[arg(long, default_value_t = 1_000_000)]
        gas: u64,
    },
    /// Lock VEY in a hash time-locked contract (HTLC): claimed with a secret, else refunded after a
    /// block height. sha256 = Bitcoin OP_SHA256, hash160 = OP_HASH160, or blake3.
    HtlcCreate {
        /// recipient address (vey1... on mainnet) or 64-hex account id
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "sha256")]
        hash_alg: String,
        /// hashlock hex (32 bytes; 20 for hash160)
        #[arg(long)]
        hashlock: String,
        #[arg(long)]
        refund_height: u64,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// Claim an HTLC with its 32-byte preimage (recipient only, before refund_height).
    HtlcClaim {
        #[arg(long)]
        id: String,
        #[arg(long)]
        preimage: String,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// Refund an expired HTLC (sender only, from refund_height).
    HtlcRefund {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// Bridge: mint wETH / wSOL from a relayer-attested lock event. Needs a relayer committee;
    /// mainnet has none, so it rejects this.
    /// JSON file: {"message": {...}, "attestations": [{"index":0,"sig":"..."}]}
    BridgeDeposit {
        #[arg(long)]
        message: std::path::PathBuf,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// Bridge: burn wETH / wSOL and open a withdrawal ticket (forced-exit timelock). Needs a relayer
    /// committee; mainnet has none, so it rejects this.
    BridgeWithdraw {
        /// ethereum | solana
        #[arg(long)]
        chain: String,
        /// wrapped base units (9 decimals: 1 wETH = 1e9, 1 wSOL = 1e9 lamports)
        #[arg(long)]
        amount: u64,
        /// destination on the source chain, hex (20 bytes ETH, 32 bytes Solana)
        #[arg(long)]
        dest: String,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// DEX ("Veylon Pools"): open the pool of a token against VEY with a first deposit of both sides.
    /// TOKEN: 64-hex token id, or wsol / weth for the bridge's wrapped coins.
    PoolCreate {
        #[arg(long)]
        token: String,
        /// VEY to put in (e.g. 100)
        #[arg(long)]
        vey: String,
        /// token base units to put in
        #[arg(long)]
        tokens: u64,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// DEX: add liquidity at the pool's current ratio.
    PoolAdd {
        #[arg(long)]
        token: String,
        #[arg(long)]
        vey: String,
        /// at most this many token base units are taken
        #[arg(long)]
        token_max: u64,
        #[arg(long, default_value_t = 1)]
        min_shares: u64,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// DEX: swap in one pool. --vey-in true = VEY for the token; false = token for VEY.
    PoolSwap {
        #[arg(long)]
        token: String,
        #[arg(long, action = clap::ArgAction::Set)]
        vey_in: bool,
        /// input amount: VEY when --vey-in true (e.g. 1.5), else token base units
        #[arg(long)]
        amount: String,
        /// the least you accept back (base units): protects against a price move
        #[arg(long)]
        min_out: u64,
        /// last block that accepts the swap (default: current height + 200)
        #[arg(long)]
        deadline: Option<u64>,
        #[arg(long, default_value = "0.00001")]
        fee: String,
    },
    /// Developer tool: run EVM bytecode locally in a gas-metered sandbox (revm). Offline: nothing is
    /// sent to any network. Exit code 0 = success, 3 = revert / exceptional halt.
    EvmSim {
        /// Runtime bytecode (hex, optional 0x prefix), installed at the sandbox contract address
        #[arg(long)]
        code: String,
        /// Calldata (hex, optional 0x prefix)
        #[arg(long)]
        calldata: Option<String>,
        /// Gas limit (21000 intrinsic included; max 30000000)
        #[arg(long, default_value_t = 1_000_000)]
        gas: u64,
    },
}

/// Legacy (pre-T4b) plaintext keystore. Still readable; upgrade with migrate.
#[derive(Serialize, Deserialize)]
struct Keystore {
    version: u32,
    warning: String,
    seed: String,
    data: WalletData,
}

/// How the open wallet must be written back.
enum Session {
    Encrypted { key: SealKey, net: AddrNet },
    LegacyJson,
    RawHex,
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static PASSWORD_FILE: OnceLock<Option<PathBuf>> = OnceLock::new();

fn set_session(x: Session) {
    *SESSION.lock().unwrap() = Some(x);
}
/// Drop the in-memory key material (zeroized on drop).
fn end_session() {
    SESSION.lock().unwrap().take();
}

fn is_raw_hex(t: &str) -> bool {
    t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Password: VEYLON_WALLET_PASS, then --password-file (first line), then an interactive prompt (never echoed).
fn read_password(prompt: &str, confirm: bool) -> Result<Zeroizing<String>, String> {
    if let Ok(v) = std::env::var("VEYLON_WALLET_PASS") {
        std::env::remove_var("VEYLON_WALLET_PASS");
        if !v.is_empty() {
            return Ok(Zeroizing::new(v));
        }
    }
    if let Some(p) = PASSWORD_FILE.get().cloned().flatten() {
        let s = Zeroizing::new(std::fs::read_to_string(&p).map_err(|e| format!("--password-file {}: {e}", p.display()))?);
        return Ok(Zeroizing::new(s.lines().next().unwrap_or("").trim_end_matches('\r').to_string()));
    }
    // An app has no terminal to answer in: a prompt there would wait for ever.
    if std::env::var_os("VEYLON_WALLET_NOPROMPT").is_some() {
        return Err("a wallet password is needed".into());
    }
    prompt_password(prompt, confirm)
}

fn prompt_password(prompt: &str, confirm: bool) -> Result<Zeroizing<String>, String> {
    let err = |e: std::io::Error| format!("cannot read a password ({e}): set VEYLON_WALLET_PASS, use --password-file, or run in a terminal");
    let p1 = Zeroizing::new(rpassword::prompt_password(prompt).map_err(err)?);
    if confirm {
        let p2 = Zeroizing::new(rpassword::prompt_password("Repeat password: ").map_err(err)?);
        if *p1 != *p2 {
            return Err("passwords do not match".into());
        }
    }
    Ok(p1)
}

fn load(path: &Path) -> Result<(Wallet, ()), String> {
    let s = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{}: {e} (create one with: veylon-wallet new)", path.display()))?);
    let t = s.trim();
    // a node folder's wallet.key (raw 64-hex seed written by veylon-node init) works directly
    if is_raw_hex(t) {
        let mut w = Wallet::from_seed_hex(t)?;
        if let Ok(d) = std::fs::read_to_string(raw_sidecar(path)) {
            if let Ok(d) = serde_json::from_str::<WalletData>(&d) {
                w.data = d;
            }
        }
        eprintln!("note: {} is a PLAINTEXT node key; veylon-wallet migrate creates an encrypted copy (the node keeps using this file for mining payouts).", path.display());
        set_session(Session::RawHex);
        return Ok((w, ()));
    }
    if keystore::is_encrypted(t) {
        let ks: EncryptedKeystore = serde_json::from_str(t).map_err(|e| format!("{}: {e}", path.display()))?;
        let pw = read_password(&format!("Password for {}: ", path.display()), false)?;
        let t0 = std::time::Instant::now();
        let (w, key, net) = keystore::unlock(&ks, &pw)?;
        drop(pw);
        if std::env::var("VEYLON_WALLET_TIMING").is_ok() {
            eprintln!("unlock_ms={:.1}", t0.elapsed().as_secs_f64() * 1000.0);
        }
        if net != addr_net() {
            return Err(format!("{} is bound to {} but this command runs on {}", path.display(), net_label(net), net_label(addr_net())));
        }
        set_session(Session::Encrypted { key, net });
        return Ok((w, ()));
    }
    let ks: Keystore = serde_json::from_str(t).map_err(|e| e.to_string())?;
    eprintln!("WARNING: {} is an UNENCRYPTED legacy keystore; run veylon-wallet migrate to encrypt it.", path.display());
    let mut w = Wallet::from_seed(from_hex32(&ks.seed)?);
    w.data = ks.data;
    set_session(Session::LegacyJson);
    Ok((w, ()))
}

/// Sync state for a raw-seed wallet.key is kept beside it (no seed inside), so the node keeps reading its key file unchanged.
fn raw_sidecar(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".walletdata.json");
    PathBuf::from(p)
}

fn save(path: &Path, w: &Wallet) -> Result<(), String> {
    let g = SESSION.lock().unwrap();
    match g.as_ref() {
        Some(Session::Encrypted { key, net }) => {
            let ks = keystore::seal(w, key, *net)?;
            keystore::write_secret_file(path, serde_json::to_string_pretty(&ks).unwrap().as_bytes())
        }
        Some(Session::RawHex) => std::fs::write(raw_sidecar(path), serde_json::to_string(&w.data).unwrap()).map_err(|e| e.to_string()),
        Some(Session::LegacyJson) => {
            let ks = Keystore {
                version: 1,
                warning: "UNENCRYPTED LEGACY KEYSTORE - anyone with this file can spend your funds; run veylon-wallet migrate".into(),
                seed: w.seed_hex().ok_or("no seed")?,
                data: w.data.clone(),
            };
            let out = Zeroizing::new(serde_json::to_string(&ks).unwrap());
            keystore::write_secret_file(path, out.as_bytes())
        }
        None => Err("internal error: no wallet open".into()),
    }
}

/// Write a brand-new encrypted keystore (refuses to overwrite).
fn create_encrypted(path: &Path, w: &Wallet, pw: &str) -> Result<SealKey, String> {
    if path.exists() {
        return Err(format!("{} already exists; refusing to overwrite", path.display()));
    }
    let key = SealKey::new(pw, KdfParams::DEFAULT)?;
    let ks = keystore::seal(w, &key, addr_net())?;
    keystore::write_secret_file(path, serde_json::to_string_pretty(&ks).unwrap().as_bytes())?;
    Ok(key)
}

/// Network a wallet file is bound to, read without decrypting.
fn file_network(path: &Path) -> Option<AddrNet> {
    let s = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let t = s.trim();
    if is_raw_hex(t) {
        let d: WalletData = serde_json::from_str(&std::fs::read_to_string(raw_sidecar(path)).ok()?).ok()?;
        return Some(d.chain_id).filter(|c| !c.is_empty()).map(|c| net_of_chain(&c));
    }
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    if v["format"] == keystore::FORMAT {
        return keystore::network_from_name(v["network"].as_str()?).ok();
    }
    v["data"]["chain_id"].as_str().filter(|c| !c.is_empty()).map(net_of_chain)
}

fn default_migrate_out(input: &Path) -> PathBuf {
    let stem = input.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "wallet".into());
    input.with_file_name(format!("{stem}.keystore.json"))
}

/// Bind the wallet to the node's chain. A test network may be started over (testnet-v2 -> v3):
/// its wallet follows and the keys stay. A wallet of real coins never changes its chain.
/// (synced height, own notes, spent, waiting): what a balance check may change in the file.
fn saved_state(w: &Wallet) -> (u64, usize, usize, usize) {
    let n = &w.data.notes;
    (w.data.synced_height, n.len(), n.iter().filter(|x| x.spent).count(), n.iter().filter(|x| x.pending).count())
}

/// Rewriting a large wallet for every new block wears the disk; a few blocks are cheap to read again.
fn worth_saving(before: (u64, usize, usize, usize), after: (u64, usize, usize, usize)) -> bool {
    (before.1, before.2, before.3) != (after.1, after.2, after.3) || after.0 < before.0 || after.0 >= before.0 + 60
}

/// A network error that may pass (timeout, refused connection, busy node), not an answer such as
/// "HTTP 400: invalid". One lost reply must not end a payment that already took an hour.
fn transient(e: &str) -> bool {
    match e.strip_prefix("HTTP ") {
        Some(rest) => rest.starts_with('5') || rest.starts_with("429") || rest.starts_with("408"),
        None => true,
    }
}

/// Try again after short waits (2, 4, 8, 15, 30 s) while the error looks temporary.
fn retrying<T>(what: &str, mut f: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    let mut wait = 2u64;
    for attempt in 1..=6 {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) if attempt < 6 && transient(&e) => {
                say!("no answer from the node ({what}): {e}; trying again in {wait} s ({attempt}/5)");
                std::thread::sleep(std::time::Duration::from_secs(wait));
                wait = (wait * 2).min(30);
            }
            Err(e) => return Err(e),
        }
    }
    Err("no answer from the node".into())
}

/// A read from the node that tries again on a passing error.
fn get_json<T: serde::de::DeserializeOwned>(host: &str, path: &str) -> Result<T, String> {
    retrying(path.split('?').next().unwrap_or(path), || get_json_once(host, path))
}

fn follow_chain(w: &mut Wallet, rpc: &str) -> Result<(), String> {
    let test = addr_net() == AddrNet::Testnet;
    if w.data.genesis_hash.is_some() && !test {
        return Ok(());
    }
    let g: Genesis = get_json(rpc, "/api/genesis")?;
    if net_of_chain(&g.chain_id) != addr_net() {
        return Err(format!("the node at {rpc} runs {} ({}) but this wallet is {}: refusing to mix networks", net_label(net_of_chain(&g.chain_id)), g.chain_id, net_label(addr_net())));
    }
    if test && w.data.genesis_hash.as_ref().is_some_and(|h| *h != to_hex(&g.hash())) {
        w.data.genesis_hash = None;
    }
    w.ingest_genesis(&g)
}

/// Sync, then free notes whose payment never reached a block (they would stay "pending" for ever).
/// 60 blocks = 10 minutes on mainnet.
fn sync(w: &mut Wallet, rpc: &str) -> Result<(), String> {
    sync_chain(w, rpc)?;
    // One-time (about 15 s on mainnet): without this cache every payment input costs a pass over the whole chain's notes.
    if !w.data.tree.cache_ready() {
        eprintln!("preparing the wallet for fast payments (one time)...");
        w.prepare_paths(usize::MAX);
    }
    // not while this very command is merging: its own merge payments may still be waiting for a block
    if !MERGING.load(std::sync::atomic::Ordering::Relaxed) {
        w.release_stale_pending(60);
    }
    Ok(())
}

static MERGING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `send --to <64-hex account id | acct:<id> | treasury>` on a shielded network is an unshield to that account
/// (e.g. straight to the Genesis Treasury): same merging, same `--max`, no second command to learn.
fn account_send_to_unshield(rpc: &str, cmd: Cmd) -> Cmd {
    let Cmd::Send { to, amount, max, fee, wait, public, .. } = &cmd else { return cmd };
    if *public {
        return cmd;
    }
    let t = to.trim();
    let t = t.strip_prefix("acct:").unwrap_or(t);
    let hex = t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit());
    if !hex && t != "treasury" {
        return cmd;
    }
    let Ok(g) = get_json::<Genesis>(rpc, "/api/genesis") else { return cmd };
    if g.pow.as_ref().map(|p| !p.shielded_enabled).unwrap_or(false) {
        return cmd;
    }
    let dest = if hex { t.to_string() } else { to_hex(&veylon_types::treasury::treasury_id(&g.chain_id)) };
    say!("recipient is an account id: sending from your private balance to that public account (the amount becomes public)");
    Cmd::Unshield { amount: amount.clone(), max: *max, to: Some(dest), fee: fee.clone(), wait: *wait }
}

/// A pruned node keeps only the last blocks (2048 by default) and its compact scan simply skips the
/// older ones, while still saying "scanned up to the tip". A wallet restored from its recovery key
/// starts at block 1, so on such a node it would mark all old history as scanned and show 0.00 for
/// good. This finds a node that really has the blocks the wallet still needs.
/// Order: the node itself (when it holds the next block), then `VEYLON_HISTORY_RPC` (comma list),
/// then the doors file `VEYLON_DOORS_FILE` (JSON list of urls, written by the desktop app).
fn history_source(w: &Wallet, rpc: &str) -> Result<String, String> {
    let from = w.data.synced_height + 1;
    let Ok(st) = get_json_once::<serde_json::Value>(rpc, "/api/status") else { return Ok(rpc.to_string()) };
    let tip = st["height"].as_u64().unwrap_or(0);
    let pruned = st["pruned"].as_bool() == Some(true) || st["full_history"].as_bool() == Some(false) || matches!(st["storage_mode"].as_str(), Some("pruned" | "light"));
    if !pruned || from > tip {
        return Ok(rpc.to_string());
    }
    let has = |host: &str| get_json_once::<serde_json::Value>(host, &format!("/api/block/{from}")).is_ok();
    if has(rpc) {
        return Ok(rpc.to_string());
    }
    let chain = st["chain_id"].as_str().unwrap_or("").to_string();
    let mut cands: Vec<String> = std::env::var("VEYLON_HISTORY_RPC").unwrap_or_default().split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    if let Some(f) = std::env::var_os("VEYLON_DOORS_FILE") {
        if let Ok(raw) = std::fs::read_to_string(f) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
                cands.extend(list);
            }
        }
    }
    cands.dedup();
    say!("this node keeps only recent blocks (pruned); looking for a node with the full history ...");
    for c in cands.iter().take(16) {
        let Ok(s) = get_json_once::<serde_json::Value>(c, "/api/status") else { continue };
        let full = s["pruned"].as_bool() != Some(true) && s["full_history"].as_bool() != Some(false) && !matches!(s["storage_mode"].as_str(), Some("pruned" | "light"));
        if full && s["chain_id"].as_str() == Some(chain.as_str()) && has(c) {
            say!("reading the old blocks from a full-history node");
            return Ok(c.clone());
        }
    }
    Err("HISTORY-MISSING: this node keeps only recent blocks (pruned), but the wallet needs older ones to find its funds, and no full-history node answered. Your funds are safe. Use a node with full history (archive) or try again later.".into())
}

fn sync_chain(w: &mut Wallet, rpc: &str) -> Result<(), String> {
    follow_chain(w, rpc)?;
    // the old part may come from a full-history node, the rest from the node the wallet talks to
    for _ in 0..3 {
        let source = history_source(w, rpc)?;
        scan_from(w, &source)?;
        if source == rpc {
            break;
        }
    }
    Ok(())
}

fn scan_from(w: &mut Wallet, rpc: &str) -> Result<(), String> {
    // fast path: compact scan (v0.1.2+ nodes) — only blocks that touch the shielded pool
    #[derive(serde::Deserialize)]
    struct Scan {
        to: u64,
        tip: u64,
        blocks: Vec<veylon_types::CompactBlock>,
    }
    loop {
        let from = w.data.synced_height + 1;
        match get_json::<Scan>(rpc, &format!("/api/scan?from={from}&limit=1000")) {
            Ok(s) => {
                w.ingest_compact(s.to, &s.blocks)?;
                if s.to >= s.tip {
                    return Ok(());
                }
            }
            Err(_) => break, // older node: fall back to full blocks
        }
    }
    loop {
        let from = w.data.synced_height + 1;
        let blocks: Vec<Block> = get_json(rpc, &format!("/api/blocks?from={from}&limit=200"))?;
        if blocks.is_empty() {
            break;
        }
        for b in &blocks {
            w.ingest_block(b)?;
        }
        if blocks.len() < 200 {
            break;
        }
    }
    Ok(())
}

/// Merge transactions per round when a payment merges small notes by itself. The proofs of one round
/// are made side by side on all processor cores and sent together; more per round means fewer rounds
/// to wait for (a node accepts 1 500 requests per 10 seconds from one source).
const AUTO_PER_ROUND: usize = 100;

/// Merge transactions proved and sent as one piece. A merge is ~165 KB on the wire and a block can
/// carry about 4 MiB, i.e. ~23 of them: a piece of 24 fills one block.
const PIECE: usize = 24;

/// The most merge transactions one round may hold (`--per-round`). 200 merges are ~33 MB for the
/// waiting list of every node and ~9 blocks: more would only queue behind the block size.
const MAX_PER_ROUND: usize = 200;

/// 0 = merge until done; otherwise stop after this many rounds (`consolidate --rounds`).
static ROUND_LIMIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A rough plan for the user: (merge transactions, rounds) to bring `notes` free notes down to `keep`.
/// `cap` = coins one transaction may spend (4 now, 16 from block 58 000).
fn merge_plan(notes: usize, keep: usize, per_round: usize, cap: usize) -> (usize, usize) {
    let cap = cap.max(2);
    let (mut n, mut txs, mut rounds) = (notes, 0usize, 0usize);
    while n > keep.max(1) && rounds < 500 {
        let wanted = (n - keep.max(1)).div_ceil(cap - 1);
        let groups = (n / cap + usize::from(n % cap >= 2)).min(per_round).min(wanted.max(1));
        if groups == 0 {
            break;
        }
        txs += groups;
        n = n.saturating_sub(groups * (cap - 1));
        rounds += 1;
    }
    (txs, rounds)
}

/// One progress line for people and for the desktop app. The app reads the part after `PROGRESS|`:
/// done|total|left|eta_seconds (-1 = not known yet)|elapsed_seconds|round.
fn print_progress(total: usize, left: usize, keep: usize, per_round: usize, cap: usize, rounds_done: usize, elapsed: u64, round: usize) {
    let done = total.saturating_sub(left);
    let eta: i64 = if rounds_done == 0 {
        -1
    } else {
        let per = elapsed as f64 / rounds_done as f64;
        (merge_plan(left, keep, per_round, cap).1 as f64 * per).round() as i64
    };
    let eta_text = if eta < 0 { "calculating the time".to_string() } else if eta < 90 { format!("about {eta} s left") } else { format!("about {} min left", (eta + 30) / 60) };
    say!("merged {done} of {total} small notes, {left} left, {eta_text}");
    say!("PROGRESS|{done}|{total}|{left}|{eta}|{elapsed}|{round}");
}

/// Merge small notes in rounds (each round: groups of 4 notes become 1 note) until one payment of
/// `needed` is possible, or until nothing is left to merge. Waits for each round to confirm.
fn consolidate(w: &mut Wallet, rpc: &str, path: &Path, fee: u64, needed: Option<u64>, keep: usize, per_round: usize) -> Result<(), String> {
    MERGING.store(true, std::sync::atomic::Ordering::Relaxed);
    let r = consolidate_rounds(w, rpc, path, fee, needed, keep, per_round);
    MERGING.store(false, std::sync::atomic::Ordering::Relaxed);
    r
}

/// The desktop app asks its quiet background tidying to stop (a payment of the user must not wait
/// behind it) by creating the file named in VEYLON_STOP_FILE. Every merge sent so far is already saved.
fn stop_requested() -> bool {
    std::env::var_os("VEYLON_STOP_FILE").is_some_and(|p| Path::new(&p).exists())
}

fn consolidate_rounds(w: &mut Wallet, rpc: &str, path: &Path, fee: u64, needed: Option<u64>, keep: usize, per_round: usize) -> Result<(), String> {
    let started = std::time::Instant::now();
    let cap = w.input_cap();
    let (plan_txs, plan_rounds) = merge_plan(w.free_notes(), keep, per_round, cap);
    if plan_txs > 0 {
        say!("plan: {} small notes, about {plan_txs} merge transaction(s) in about {plan_rounds} round(s); network fee about {} in total. Each round waits for the network to confirm.", w.free_notes(), fmt_qvl(fee.saturating_mul(plan_txs as u64)));
    }
    let total_notes = w.free_notes();
    let mut rounds_done = 0usize;
    if plan_txs > 0 {
        print_progress(total_notes, total_notes, keep, per_round, cap, 0, 0, 0);
    }
    let mut sent = 0usize;
    let mut best = usize::MAX;
    let mut stalled = 0u32;
    for round in 1..=500 {
        let limit = ROUND_LIMIT.load(std::sync::atomic::Ordering::Relaxed);
        if limit > 0 && round > limit {
            break;
        }
        if stop_requested() {
            say!("stopped on request: a payment is waiting; merges sent so far stay merged");
            return Ok(());
        }
        if let Some(n) = needed {
            if w.payable() >= n {
                break;
            }
        }
        if w.free_notes() <= keep {
            break;
        }
        let before = w.free_notes();
        // Do not merge more than needed to reach `keep` (a tidy-up should not overshoot and waste fees).
        let this_round = if keep > 0 { per_round.min(before.saturating_sub(keep).div_ceil(cap.max(2) - 1).max(1)) } else { per_round };
        // Proofs are made in pieces of about one block (a block carries ~23 merges); each piece is sent
        // the moment it is ready, so the network confirms it while the next piece is still being proved.
        let mut txs: Vec<veylon_types::Tx> = vec![];
        let mut hashes = vec![];
        while txs.len() < this_round {
            let part = w.build_merge_round(fee, PIECE.min(this_round - txs.len()))?;
            if part.is_empty() {
                break;
            }
            for tx in &part {
                hashes.push(submit(rpc, tx)?);
                w.mark_pending(tx);
            }
            save(path, w)?;
            txs.extend(part);
            if stop_requested() {
                break;
            }
            // The counter moves as soon as the merges are sent, not only after the network confirmed them.
            let sent_left = before.saturating_sub(txs.len() * (cap.max(2) - 1));
            print_progress(total_notes, sent_left, keep, per_round, cap, rounds_done, started.elapsed().as_secs(), round);
        }
        if txs.is_empty() {
            break;
        }
        say!("round {round}: sent {} merge transaction(s), waiting for the network ({} free notes now, {} s so far)", txs.len(), before, started.elapsed().as_secs());
        sent += txs.len();
        if stop_requested() {
            say!("stopped on request: a payment is waiting; {sent} merge transaction(s) already sent stay merged");
            return Ok(());
        }
        for h in &hashes {
            wait_tx(rpc, h)?;
        }
        // The scan shows new notes only after a few confirmations: keep syncing until every merged
        // note has arrived (or a limit of 10 minutes), so the next round sees them.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        loop {
            sync(w, rpc)?;
            if w.balance().pending == 0 || std::time::Instant::now() > deadline || stop_requested() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        save(path, w)?;
        say!("round {round}: {} merge transaction(s) confirmed, {} -> {} free notes, one payment can now move {} ({} s)", txs.len(), before, w.free_notes(), fmt_qvl(w.payable()), started.elapsed().as_secs());
        rounds_done += 1;
        print_progress(total_notes, w.free_notes(), keep, per_round, cap, rounds_done, started.elapsed().as_secs(), round);
        // A miner paying into this very wallet adds notes while we merge. If the count has not gone
        // down for 3 rounds, stop instead of chasing it forever; what is merged so far stays merged.
        if w.free_notes() < best {
            best = w.free_notes();
            stalled = 0;
        } else {
            stalled += 1;
            if stalled >= 3 {
                say!("new notes arrive as fast as they are merged (a miner pays into this wallet); stopping here. Run the command again later.");
                break;
            }
        }
    }
    if let Some(n) = needed {
        if w.payable() < n {
            return Err(format!("could not merge enough notes: one payment can move {} but {} is needed", fmt_qvl(w.payable()), fmt_qvl(n)));
        }
    }
    say!("merging finished: {sent} transaction(s), network fee {} in total", fmt_qvl(fee.saturating_mul(sent as u64)));
    Ok(())
}

fn submit(rpc: &str, tx: &Tx) -> Result<String, String> {
    let mut lost = false;
    let r = retrying("sending the transaction", || {
        let r = post_json::<serde_json::Value>(rpc, "/api/submit", tx);
        match &r {
            Err(e) if transient(e) => lost = true,
            // The first try may have arrived although the answer was lost: the node already knows the transaction.
            Err(_) if lost && get_json_once::<serde_json::Value>(rpc, &format!("/api/tx/{}", to_hex(&tx.hash()))).is_ok() => return Ok(serde_json::json!({ "tx_hash": to_hex(&tx.hash()) })),
            _ => {}
        }
        r
    })?;
    Ok(r["tx_hash"].as_str().unwrap_or("").to_string())
}

fn wait_tx(rpc: &str, h: &str) -> Result<u64, String> {
    for _ in 0..1200 {
        if let Ok(v) = get_json_once::<serde_json::Value>(rpc, &format!("/api/tx/{h}")) {
            if v["status"] == "committed" {
                return Ok(v["height"].as_u64().unwrap_or(0));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Err("timed out waiting for commit".into())
}

/// Fast receipt (no chain rule involved): the node's signed "I have it and it conflicts with nothing I
/// know". Shown within a second; the payment is final only when blocks confirm it.
fn fast_receipt(rpc: &str, h: &str) {
    let t0 = std::time::Instant::now();
    let Ok(hash) = veylon_crypto::hash::from_hex32(h) else { return };
    let Ok(st) = get_json_once::<serde_json::Value>(rpc, "/api/status") else { return };
    let Some(chain_id) = st["chain_id"].as_str() else { return };
    match get_json_once::<veylon_types::fastpay::Receipt>(rpc, &format!("/api/tx/{h}/receipt")) {
        Ok(r) if r.verify(chain_id, &hash) => say!(
            "fast receipt: node {} signed (ML-DSA-65) that it {} in {} ms. This is not final yet: wait for blocks to confirm.",
            r.node_id,
            if r.committed { format!("has the payment in block {}", r.height) } else { "has the payment and sees no conflict".to_string() },
            t0.elapsed().as_millis()
        ),
        Ok(_) => say!("fast receipt: the node's signature did NOT verify; do not rely on it"),
        Err(_) => {} // older node: no receipts
    }
}

fn finish(rpc: &str, h: &str, wait: bool) -> Result<(), String> {
    say!("submitted tx {h}");
    fast_receipt(rpc, h);
    let mut height = None;
    if wait {
        let hh = wait_tx(rpc, h)?;
        say!("committed in block {hh}");
        height = Some(hh);
    }
    if json_mode() {
        let mut v = serde_json::json!({ "txid": h, "status": if height.is_some() { "committed" } else { "submitted" } });
        if let Some(hh) = height {
            v["height"] = serde_json::json!(hh);
            if let Ok(st) = get_json_once::<serde_json::Value>(rpc, "/api/status") {
                if let Some(tip) = st["height"].as_u64() {
                    v["confirmations"] = serde_json::json!(tip.saturating_sub(hh) + 1);
                }
            }
        }
        emit_json(&v);
    }
    Ok(())
}

/// Bind a fresh wallet to the node's chain before it signs anything for it.
fn bound_to(rpc: &str, mut w: Wallet) -> Result<Wallet, String> {
    follow_chain(&mut w, rpc)?;
    Ok(w)
}

/// Resolve a vey1@ name and check the owner's signatures. Returns the signed receiving address.
fn resolve_checked(rpc: &str, chain_id: &str, name: &str) -> Result<(Vec<u8>, veylon_types::handle::HandleProof), String> {
    let name = veylon_types::handle::parse_handle(name)?.name;
    let v: serde_json::Value = get_json(rpc, &format!("/api/handle/{name}"))?;
    let rec: veylon_types::handle::HandleProof = serde_json::from_value(v).map_err(|e| format!("no handle record: {e}"))?;
    let claim: PowBlock = get_json(rpc, &format!("/api/raw-block/{}", rec.claimed_height))?;
    let last: PowBlock = if rec.updated_height == rec.claimed_height { claim.clone() } else { get_json(rpc, &format!("/api/raw-block/{}", rec.updated_height))? };
    let address = veylon_types::handle::verify_proof(chain_id, &name, &rec, &claim, &last)?;
    Ok((address, rec))
}

/// Turn what was typed after `--to` into (long address, account id): a long address, a vey1@ name,
/// a .vey domain or a contact card. Names and cards are checked against the chain first.
fn payee(rpc: &str, chain_id: &str, to: &str) -> Result<(String, Option<veylon_crypto::hash::H256>), String> {
    use veylon_types::handle::*;
    let mut to = to.trim().to_string();
    if to.to_ascii_lowercase().ends_with(".vey") {
        // a paid domain names an owner account; the payment goes to that wallet's short name
        let label = normalize_domain(&to)?;
        let d: serde_json::Value = get_json(rpc, &format!("/api/domain/{label}"))?;
        let owner = d["owner"].as_str().filter(|_| d["active"].as_bool() != Some(false)).ok_or_else(|| format!("{label}.vey is not registered"))?;
        let a: serde_json::Value = get_json(rpc, &format!("/api/account/{owner}"))?;
        to = a["handle"].as_str().ok_or_else(|| format!("{label}.vey belongs to a wallet without a short name: ask for the full address"))?.to_string();
    }
    let to = to.as_str();
    let card: Option<ContactCard> = if to.starts_with('{') { Some(serde_json::from_str(to).map_err(|e| format!("bad contact card: {e}"))?) } else { None };
    if card.is_none() && !to.to_ascii_lowercase().starts_with(HANDLE_PREFIX) {
        return Ok((to.to_string(), None));
    }
    if let Some(c) = &card {
        c.verify()?;
        if c.chain_id != chain_id {
            return Err(format!("this contact card is for another network ({})", c.chain_id));
        }
    }
    let name = card.as_ref().map(|c| c.handle.clone()).unwrap_or_else(|| to.to_string());
    let (address, rec) = resolve_checked(rpc, chain_id, &name)?;
    if !rec.active {
        return Err(format!("{} is switched off by its owner", rec.name));
    }
    if card.as_ref().is_some_and(|c| c.address != address) {
        return Err(format!("the chain shows a different address for {} than the card: do not pay, ask the recipient", rec.name));
    }
    say!("{}: recipient code {} (compare it with the recipient before a first payment)", rec.name, handle_fingerprint(&address));
    let a = unpack_address(&address)?;
    Ok((a.encode(), Some(a.account_id)))
}

fn account(rpc: &str, w: &Wallet) -> Result<serde_json::Value, String> {
    get_json(rpc, &format!("/api/account/{}", w.account_id_hex()))
}

/// Address network of a chain id (wallet side; nodes use PowChain::new).
fn net_of_chain(chain_id: &str) -> AddrNet {
    if chain_id.contains("mainnet") {
        AddrNet::Mainnet
    } else if chain_id == "quantaveil-public-testnet-1" || chain_id.contains("testnet-1") {
        AddrNet::Legacy
    } else {
        AddrNet::Testnet
    }
}
fn net_of_flag(n: &str) -> Result<AddrNet, String> {
    match n {
        "testnet-v2" | "testnet-v3" | "testnet" | "devnet" => Ok(AddrNet::Testnet),
        "mainnet" => Ok(AddrNet::Mainnet),
        "testnet-1" | "v1" => Ok(AddrNet::Legacy),
        _ => Err(format!("unknown --network {n} (testnet-v3 | mainnet | testnet-1)")),
    }
}
fn net_label(n: AddrNet) -> &'static str {
    match n {
        AddrNet::Testnet => "TESTNET (beta)",
        AddrNet::Mainnet => "MAINNET",
        AddrNet::Legacy => "TESTNET v1 (old PoS)",
    }
}
/// Persistent network badge on every command (stderr, so scripts parsing stdout are unaffected).
fn banner(n: AddrNet) {
    let color = std::env::var("NO_COLOR").is_err();
    let (c, msg) = match n {
        AddrNet::Mainnet => ("\x1b[1;37;41m", " MAINNET: REAL VALUE - double-check every address and amount "),
        AddrNet::Testnet => ("\x1b[1;30;43m", " TESTNET (beta): coins have NO value - addresses start with veyt1 "),
        AddrNet::Legacy => ("\x1b[1;30;43m", " TESTNET v1 (old PoS): coins have NO value "),
    };
    if color {
        eprintln!("{c}{msg}\x1b[0m");
    } else {
        eprintln!("[{}]", msg.trim());
    }
}

fn main() {
    let cli = Cli::parse();
    // which network: the wallet file decides (a wallet is bound to one network); --network must agree
    let _ = PASSWORD_FILE.set(cli.password_file.clone());
    let from_file = file_network(&cli.wallet);
    let flag = match cli.network.as_deref().map(net_of_flag).transpose() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let net = match (from_file, flag) {
        (Some(n), Some(f)) if n != f => {
            eprintln!("error: {} is a {} wallet but --network asks for {}.\nNetworks never share wallets: use a separate wallet file per network (e.g. --wallet wallet-mainnet.json).", cli.wallet.display(), net_label(n), net_label(f));
            std::process::exit(2);
        }
        (Some(n), _) => n,
        (None, Some(f)) => f,
        (None, None) => AddrNet::Testnet,
    };
    set_addr_net(net);
    JSON_OUT.store(cli.json, std::sync::atomic::Ordering::Relaxed);
    banner(net);
    let r = run(cli);
    end_session();
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let rpc = cli.rpc.as_str();
    let cmd = account_send_to_unshield(rpc, cli.cmd);
    match cmd {
        Cmd::Treasury { cmd: treasury_cmd::TreasuryCmd::Info } => treasury_cmd::print_info(rpc)?,
        Cmd::Treasury { cmd } => {
            let (w, _) = load(&cli.wallet)?;
            let w = bound_to(rpc, w)?;
            treasury_cmd::run(rpc, &w, cmd)?;
        }
        Cmd::New { .. } | Cmd::Import { .. } => {
            if cli.wallet.exists() {
                return Err(format!("{} already exists; refusing to overwrite", cli.wallet.display()));
            }
            let (w, show_seed) = match &cmd {
                Cmd::Import { seed: Some(s), .. } => (Wallet::from_seed_hex(s)?, false),
                Cmd::Import { seed_file: Some(f), .. } => {
                    let s = Zeroizing::new(std::fs::read_to_string(f).map_err(|e| e.to_string())?);
                    (Wallet::from_seed_hex(s.trim())?, false)
                }
                Cmd::Import { .. } => return Err("need --seed or --seed-file".into()),
                Cmd::New { show_seed } => (Wallet::generate(), *show_seed),
                _ => unreachable!(),
            };
            let pw = read_password(&format!("New password for {} (min {} chars): ", cli.wallet.display(), keystore::MIN_PASSWORD_CHARS), true)?;
            let key = create_encrypted(&cli.wallet, &w, &pw)?;
            drop(pw);
            let p = key.params();
            say!("encrypted wallet created: {}", cli.wallet.display());
            say!("keystore: Argon2id (m={} MiB, t={}, p={}) + AES-256-GCM, file mode 0600, bound to {}", p.m_cost_kib / 1024, p.t_cost, p.p_cost, keystore::network_name(addr_net()));
            say!("keys: ML-DSA-65 account key + ML-KEM-768 note-encryption key + shielded spend key (derived from one 32-byte seed)");
            if show_seed {
                let sh = Zeroizing::new(w.seed_hex().unwrap());
                say!("SEED (write it down offline, never share it): {}", sh.as_str());
            } else {
                say!("back up your seed now: veylon-wallet --wallet {} export-seed (password + this file, or the seed, are needed to recover funds)", cli.wallet.display());
            }
            say!("account id: {}", w.account_id_hex());
            say!("address: {}", w.address().unwrap());
            if json_mode() {
                emit_json(&serde_json::json!({ "wallet": cli.wallet.display().to_string(), "network": net_label(addr_net()), "account_id": w.account_id_hex(), "deposit_account": format!("acct:{}", w.account_id_hex()), "address": w.address().unwrap() }));
            }
        }
        Cmd::Migrate { out } => {
            let src = Zeroizing::new(std::fs::read_to_string(&cli.wallet).map_err(|e| format!("{}: {e}", cli.wallet.display()))?);
            if keystore::is_encrypted(&src) {
                return Err(format!("{} is already an encrypted keystore", cli.wallet.display()));
            }
            drop(src);
            let (w, _) = load(&cli.wallet)?;
            let legacy_addr = w.address().ok_or("no seed")?;
            let out = out.unwrap_or_else(|| default_migrate_out(&cli.wallet));
            let pw = read_password(&format!("New password for {} (min {} chars): ", out.display(), keystore::MIN_PASSWORD_CHARS), true)?;
            create_encrypted(&out, &w, &pw)?;
            // verify from disk before declaring success
            let back: EncryptedKeystore = serde_json::from_str(&std::fs::read_to_string(&out).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let (w2, _, _) = keystore::unlock(&back, &pw)?;
            drop(pw);
            if w2.address().as_deref() != Some(legacy_addr.as_str()) || w2.data.synced_height != w.data.synced_height {
                let _ = std::fs::remove_file(&out);
                return Err("verification failed: the encrypted copy does not reproduce the legacy address; nothing changed".into());
            }
            say!("migrated: {} -> {} (encrypted, verified by re-opening)", cli.wallet.display(), out.display());
            say!("address preserved: {legacy_addr}");
            say!("the original {} was NOT modified. Use --wallet {} from now on.", cli.wallet.display(), out.display());
            say!("If the original is a node wallet.key, the node still reads it for mining payouts; otherwise securely delete it once you have a backup.");
        }
        Cmd::ChangePassword => {
            let (w, _) = load(&cli.wallet)?;
            if !matches!(SESSION.lock().unwrap().as_ref(), Some(Session::Encrypted { .. })) {
                return Err("not an encrypted keystore: use migrate first".into());
            }
            let npw = match std::env::var("VEYLON_WALLET_NEW_PASS") {
                Ok(v) if !v.is_empty() => Zeroizing::new(v),
                _ => prompt_password("New password: ", true)?,
            };
            let key = SealKey::new(&npw, KdfParams::DEFAULT)?;
            drop(npw);
            set_session(Session::Encrypted { key, net: addr_net() });
            save(&cli.wallet, &w)?;
            say!("password changed (new salt + key) for {}", cli.wallet.display());
        }
        Cmd::ExportSeed => {
            let (w, _) = load(&cli.wallet)?;
            let sh = Zeroizing::new(w.seed_hex().ok_or("view-only wallet")?);
            eprintln!("WARNING: anyone who sees this seed can spend your funds. Write it down offline.");
            say!("{}", sh.as_str());
        }
        Cmd::Address { out } => {
            let (w, _) = load(&cli.wallet)?;
            let a = w.address().unwrap();
            if let Some(o) = out {
                std::fs::write(&o, &a).map_err(|e| e.to_string())?;
                say!("address written to {}", o.display());
            }
            say!("{a}");
            if json_mode() {
                emit_json(&serde_json::json!({ "network": net_label(addr_net()), "account_id": w.account_id_hex(), "deposit_account": format!("acct:{}", w.account_id_hex()), "address": a, "address_chars": a.len() }));
            }
        }
        Cmd::ExportViewingKey { out } => {
            let (w, _) = load(&cli.wallet)?;
            std::fs::write(&out, serde_json::to_string_pretty(&w.viewing_key().unwrap()).unwrap()).map_err(|e| e.to_string())?;
            say!("viewing key written to {} (can view, cannot spend)", out.display());
        }
        Cmd::Balance { viewing_key, notes } => {
            let mut w = match &viewing_key {
                Some(p) => {
                    let vk: ViewingKey = serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                    Wallet::from_viewing_key(&vk)?
                }
                None => load(&cli.wallet)?.0,
            };
            let before = saved_state(&w);
            sync(&mut w, rpc)?;
            if viewing_key.is_none() && worth_saving(before, saved_state(&w)) {
                save(&cli.wallet, &w)?;
            }
            let b = w.balance();
            say!("synced to height {}{}", b.synced_height, if viewing_key.is_some() { " (view-only scan)" } else { "" });
            say!("shielded spendable : {}", fmt_qvl(b.spendable));
            say!("shielded pending   : {}", fmt_qvl(b.pending));
            say!("unspent notes      : {}", b.unspent_notes);
            // what one payment can move right now (the largest coins it may spend, minus the usual fee): no merging needed
            say!("instant send max   : {}", fmt_qvl(w.payable().saturating_sub(100_000)));
            say!("coins per payment  : {}", w.input_cap());
            let a = account(rpc, &w)?;
            say!("transparent balance: {} (public balance: mining rewards taken with --public-payout, or any network where shielded txs are disabled; send it with `send --public`)", fmt_qvl(a["available"].as_u64().unwrap_or(0)));
            if a["exists"].as_bool().unwrap_or(false) {
                let g = |k: &str| fmt_qvl(a[k].as_u64().unwrap_or(0));
                say!("account (transparent staking/vesting account {}…):", &w.account_id_hex()[..12]);
                say!("  withdrawable     : {}", g("withdrawable"));
                say!("  vesting total    : {} (unlocked {}, claimed {})", g("vesting_total"), g("vesting_unlocked"), g("vesting_claimed"));
                for d in a["delegations"].as_array().cloned().unwrap_or_default() {
                    say!("  staked           : {} with validator #{}", fmt_qvl(d[1].as_u64().unwrap_or(0)), d[0]);
                }
                for u in a["unbonding"].as_array().cloned().unwrap_or_default() {
                    say!("  unbonding        : {} from validator #{} (release at height {})", fmt_qvl(u[1].as_u64().unwrap_or(0)), u[0], u[2]);
                }
            }
            if notes {
                for n in &w.data.notes {
                    say!("  note {:>12} h={} spent={} pending={} memo={:?}", fmt_qvl(n.note.value), n.height, n.spent, n.pending, n.memo);
                }
            }
            if json_mode() {
                let mut v = serde_json::json!({
                    "network": net_label(addr_net()),
                    "synced_height": b.synced_height,
                    "view_only": viewing_key.is_some(),
                    "shielded_spendable_base_units": b.spendable,
                    "shielded_pending_base_units": b.pending,
                    "unspent_notes": b.unspent_notes,
                    "instant_send_max_base_units": w.payable().saturating_sub(100_000),
                    "coins_per_payment": w.input_cap(),
                    "transparent_available_base_units": a["available"].as_u64().unwrap_or(0),
                    "account_id": w.account_id_hex(),
                    "base_units_per_vey": UNIT,
                });
                if notes {
                    v["notes"] = serde_json::json!(w.data.notes.iter().map(|n| serde_json::json!({ "value_base_units": n.note.value, "height": n.height, "spent": n.spent, "pending": n.pending, "memo": n.memo })).collect::<Vec<_>>());
                }
                emit_json(&v);
            }
        }
        Cmd::Deposits { viewing_key, state, min_confirmations, from_height, with_address, no_transparent } => {
            deposits::run(rpc, deposits::Opts { wallet: cli.wallet.clone(), viewing_key, state, min_confirmations, from_height, with_address, no_transparent })?;
        }
        Cmd::Consolidate { target, fee, per_round, keep, rounds } => {
            ROUND_LIMIT.store(rounds, std::sync::atomic::Ordering::Relaxed);
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            let need = match target {
                Some(t) => Some(parse_qvl(&t)?),
                None => None,
            };
            consolidate(&mut w, rpc, &cli.wallet, parse_qvl(&fee)?, need, keep.max(1), per_round.clamp(1, MAX_PER_ROUND))?;
            let b = w.balance();
            say!("done: {} free note(s), spendable {}, one payment can move {}", w.free_notes(), fmt_qvl(b.spendable), fmt_qvl(w.payable()));
        }
        Cmd::Send { to, amount, max, fee, memo, wait, nonce, no_merge, public } => {
            let (mut w, _) = load(&cli.wallet)?;
            let to = if let Some(f) = to.strip_prefix('@') { std::fs::read_to_string(f).map_err(|e| e.to_string())? } else { to };
            let g: Genesis = get_json(rpc, "/api/genesis")?;
            let (to, handle_account) = payee(rpc, &g.chain_id, &to)?;
            let mut amount = amount.unwrap_or_default();
            let transparent_only = g.pow.as_ref().map(|p| !p.shielded_enabled).unwrap_or(false);
            if transparent_only || public {
                if max && transparent_only && !public {
                    return Err("--max works for shielded payments; this network only has transparent transfers (use --public --max)".into());
                }
                // transparent transfer: the only kind where shielded transactions are off, or the public balance on request
                if w.data.genesis_hash.is_none() {
                    w.ingest_genesis(&g)?;
                }
                let dest = match handle_account {
                    Some(a) => a,
                    None if to.trim() == "treasury" => veylon_types::treasury::treasury_id(&g.chain_id),
                    None if to.trim().starts_with("acct:") => veylon_crypto::hash::from_hex32(to.trim().trim_start_matches("acct:"))?,
                    None => veylon_crypto::keys::Address::decode(to.trim())?.account_id,
                };
                let a = get_json::<serde_json::Value>(rpc, &format!("/api/account/{}", to_hex(&w.current_account_id())))?;
                if max {
                    let f = parse_qvl(&fee)?;
                    let avail = a["available"].as_u64().unwrap_or(0);
                    if avail <= f {
                        return Err(format!("nothing to send: public balance {} does not cover the fee {}", fmt_qvl(avail), fmt_qvl(f)));
                    }
                    let s = avail - f;
                    amount = format!("{}.{:09}", s / UNIT, s % UNIT);
                }
                let tx = w.build_transfer(dest, parse_qvl(&amount)?, parse_qvl(&fee)?, nonce.unwrap_or_else(|| a["nonce"].as_u64().unwrap_or(0)))?;
                let h = submit(rpc, &tx)?;
                save(&cli.wallet, &w)?;
                if public {
                    say!("PUBLIC transfer of {} in one transaction (amount and recipient account are visible on the chain)", fmt_qvl(parse_qvl(&amount)?));
                } else {
                    say!("TRANSPARENT transfer of {} (shielded transactions are switched off on this network)", fmt_qvl(parse_qvl(&amount)?));
                }
                return finish(rpc, &h, wait);
            }
            sync(&mut w, rpc)?;
            if max {
                let f = parse_qvl(&fee)?;
                if !no_merge && w.free_notes() > 4 {
                    say!("one payment can spend at most 4 notes; your balance is in {} small notes. Merging them first (a few minutes) ...", w.free_notes());
                    consolidate(&mut w, rpc, &cli.wallet, f, None, 4, AUTO_PER_ROUND)?;
                }
                let total = w.payable();
                if total <= f {
                    return Err(format!("nothing to send: spendable {} does not cover the fee {}", fmt_qvl(total), fmt_qvl(f)));
                }
                let a = total - f;
                amount = format!("{}.{:09}", a / UNIT, a % UNIT);
                say!("sending everything spendable: {} (fee {})", fmt_qvl(a), fmt_qvl(f));
            } else if !no_merge {
                let need = parse_qvl(&amount)?.saturating_add(parse_qvl(&fee)?);
                if w.payable() < need && w.balance().spendable >= need {
                    say!("one payment can spend at most 4 notes; your balance is in {} small notes. Merging them first (a few minutes) ...", w.free_notes());
                    consolidate(&mut w, rpc, &cli.wallet, parse_qvl(&fee)?, Some(need), 0, AUTO_PER_ROUND)?;
                }
            }
            let tx = w.build_send(&[Recipient { address: to.trim().into(), amount: parse_qvl(&amount)?, memo }], parse_qvl(&fee)?)?;
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            say!("private transfer of {} built: {} nullifier(s), {} output note(s), Winterfell STARK proof, ML-DSA-65 binding sig", fmt_qvl(parse_qvl(&amount)?), tx.nullifiers().len(), tx.output_notes().len());
            finish(rpc, &h, wait)?;
        }
        Cmd::DomainRegister { name, terms, days, forever, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            let label = normalize_domain(&name)?;
            let g: Genesis = get_json(rpc, "/api/genesis")?;
            if w.data.genesis_hash.is_none() {
                w.ingest_genesis(&g)?;
            }
            if let Some(warn) = domain_phishing_warning(&label) {
                eprintln!("WARNING: {warn}");
            }
            let a = get_json::<serde_json::Value>(rpc, &format!("/api/account/{}", to_hex(&w.current_account_id())))?;
            let next = get_json::<serde_json::Value>(rpc, "/api/status")?["height"].as_u64().ok_or("the node did not say its height")? + 1;
            let flex = domain_flex_active(&w.data.chain_id, next);
            let terms = if forever { DOMAIN_FOREVER } else { days.or(terms).unwrap_or(if flex { 365 } else { 1 }) };
            let tx = w.build_domain_register(&label, terms, parse_qvl(&fee)?, a["nonce"].as_u64().unwrap_or(0), next)?;
            let price = match &tx {
                Tx::DomainRegister { price, .. } => *price,
                _ => 0,
            };
            let h = submit(rpc, &tx)?;
            save(&cli.wallet, &w)?;
            let span = match (flex, terms) {
                (true, DOMAIN_FOREVER) => "forever".to_string(),
                (true, d) => format!("{d} day(s)"),
                (false, t) => format!("{t} term(s)"),
            };
            let (burned, to_vault, to_reserve) = domain_split(&w.data.chain_id, next, price);
            let goes = if to_vault > 0 {
                "all to the Genesis Treasury, nothing burned".to_string()
            } else {
                format!("{} burned, {} to the reward reserve", fmt_qvl(burned), fmt_qvl(to_reserve))
            };
            say!("domain {label}{DOMAIN_SUFFIX}: {span}, price {} ({goes}) + fee {}", fmt_qvl(price), fee);
            return finish(rpc, &h, wait);
        }
        Cmd::DomainSub { parent, label, target, remove, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            let g: Genesis = get_json(rpc, "/api/genesis")?;
            if w.data.genesis_hash.is_none() {
                w.ingest_genesis(&g)?;
            }
            let me = w.current_account_id();
            let target = match (remove, target) {
                (true, _) => [0u8; 32],
                (false, Some(t)) => veylon_crypto::hash::from_hex32(t.trim()).map_err(|e| e.to_string())?,
                (false, None) => me,
            };
            let a = get_json::<serde_json::Value>(rpc, &format!("/api/account/{}", to_hex(&me)))?;
            let tx = w.build_domain_sub(&parent, &label, target, parse_qvl(&fee)?, a["nonce"].as_u64().unwrap_or(0))?;
            let full = match &tx {
                Tx::DomainSubdomain { parent, label, .. } => format!("{label}.{parent}{DOMAIN_SUFFIX}"),
                _ => String::new(),
            };
            let h = submit(rpc, &tx)?;
            save(&cli.wallet, &w)?;
            say!("{full}: {} (network fee {fee})", if remove { "removed" } else { "opened" });
            return finish(rpc, &h, wait);
        }
        Cmd::Handle => {
            let (w, _) = load(&cli.wallet)?;
            let v: serde_json::Value = get_json(rpc, &format!("/api/handle-params/{}", to_hex(&w.current_account_id())))?;
            if v["enabled"] != true {
                say!("Short names are not switched on on this network.");
                return Ok(());
            }
            match v["current"]["name"].as_str() {
                Some(n) => say!("your handle: {n}{}", if v["current"]["active"] == true { "" } else { " (switched off)" }),
                None => {
                    say!("no handle yet. Claim one for free with `handle-claim --counter N`:");
                    for c in v["candidates"].as_array().into_iter().flatten() {
                        say!("  {:>2}  {}", c["counter"].as_u64().unwrap_or(0), c["name"].as_str().unwrap_or(""));
                    }
                }
            }
        }
        Cmd::HandleClaim { counter, wait } => {
            let (w, _) = load(&cli.wallet)?;
            let v: serde_json::Value = get_json(rpc, &format!("/api/handle-params/{}", to_hex(&w.current_account_id())))?;
            if v["enabled"] != true {
                return Err("short names are not switched on on this network".into());
            }
            if let Some(n) = v["current"]["name"].as_str() {
                return Err(format!("this wallet already has the handle {n}"));
            }
            let counter = match counter {
                Some(c) => c,
                None => v["candidates"][0]["counter"].as_u64().ok_or("no free suggestion")? as u32,
            };
            let anchor = from_hex32(v["anchor"].as_str().ok_or("node sent no anchor")?).map_err(|e| format!("{e:?}"))?;
            let w = bound_to(rpc, w)?;
            let tx = w.build_handle_claim(v["tier"].as_u64().unwrap_or(1) as u8, counter, anchor, v["pow_bits"].as_u64().unwrap_or(20) as u32)?;
            if let Tx::HandleClaim { name, .. } = &tx {
                say!("claiming {name} (free: no VEY needed). Anyone can see that this name pays your account.");
            }
            return finish(rpc, &submit(rpc, &tx)?, wait);
        }
        Cmd::HandleShow { name } => {
            let g: Genesis = get_json(rpc, "/api/genesis")?;
            let (address, rec) = resolve_checked(rpc, &g.chain_id, &name)?;
            let a = veylon_types::handle::unpack_address(&address)?;
            say!(
                "{}{}\ncompare this code with the recipient: {}\nclaimed in block {}, changed {} time(s)\npays: {}",
                rec.name,
                if rec.active { "" } else { " (switched off)" },
                veylon_types::handle::handle_fingerprint(&address),
                rec.claimed_height,
                rec.seq,
                a.encode()
            );
        }
        Cmd::HandleCard { out } => {
            let (w, _) = load(&cli.wallet)?;
            let w = bound_to(rpc, w)?;
            let v: serde_json::Value = get_json(rpc, &format!("/api/handle-params/{}", to_hex(&w.current_account_id())))?;
            let name = v["current"]["name"].as_str().ok_or("this wallet has no handle")?;
            let card = w.build_contact_card(name)?;
            std::fs::write(&out, serde_json::to_vec_pretty(&card).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            say!("contact card for {name} written to {}", out.display());
        }
        Cmd::HandleSet { to, off, on, wait } => {
            let (w, _) = load(&cli.wallet)?;
            let w = bound_to(rpc, w)?;
            let v: serde_json::Value = get_json(rpc, &format!("/api/handle-params/{}", to_hex(&w.current_account_id())))?;
            let cur: veylon_types::handle::HandleProof = serde_json::from_value(v["current"].clone()).map_err(|_| "this wallet has no handle")?;
            let address = match to.as_deref().map(str::trim) {
                None => resolve_checked(rpc, &w.data.chain_id, &cur.name)?.0,
                Some(t) => veylon_types::handle::pack_address(&veylon_crypto::keys::Address::decode(t)?),
            };
            let active = if off { false } else { on || cur.active };
            let anchor = from_hex32(v["anchor"].as_str().ok_or("node sent no anchor")?).map_err(|e| format!("{e:?}"))?;
            let code = veylon_types::handle::handle_fingerprint(&address);
            let tx = w.build_handle_update(&cur.name, address, active, cur.seq + 1, anchor, v["pow_bits"].as_u64().unwrap_or(20) as u32)?;
            say!("changing {}: recipient code {code} ({})", cur.name, if active { "on" } else { "switched off" });
            return finish(rpc, &submit(rpc, &tx)?, wait);
        }
        Cmd::DomainResolve { name } => {
            let label = normalize_domain(&name)?;
            let v = get_json::<serde_json::Value>(rpc, &format!("/api/domain/{label}"))?;
            say!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
        }
        Cmd::Unshield { amount, max, to, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            let mut amount = amount.unwrap_or_default();
            if max {
                let f = parse_qvl(&fee)?;
                if w.free_notes() > 4 {
                    say!("one payment can spend at most 4 notes; your balance is in {} small notes. Merging them first ...", w.free_notes());
                    consolidate(&mut w, rpc, &cli.wallet, f, None, 4, AUTO_PER_ROUND)?;
                }
                let total = w.payable();
                if total <= f {
                    return Err(format!("nothing to move: spendable {} does not cover the fee {}", fmt_qvl(total), fmt_qvl(f)));
                }
                let a = total - f;
                amount = format!("{}.{:09}", a / UNIT, a % UNIT);
                say!("moving everything spendable: {} (fee {})", fmt_qvl(a), fmt_qvl(f));
            }
            let dest = match to.as_deref().map(str::trim) {
                None => None,
                Some(t) if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) => Some(veylon_crypto::hash::from_hex32(t).map_err(|e| format!("{e:?}"))?),
                Some(t) => Some(veylon_crypto::keys::Address::decode(t)?.account_id),
            };
            if !max {
                let need = parse_qvl(&amount)?.saturating_add(parse_qvl(&fee)?);
                if w.payable() < need && w.balance().spendable >= need {
                    say!("one payment can spend at most 4 notes; your balance is in {} small notes. Merging them first (a few minutes) ...", w.free_notes());
                    consolidate(&mut w, rpc, &cli.wallet, parse_qvl(&fee)?, Some(need), 0, AUTO_PER_ROUND)?;
                }
            }
            let amt = parse_qvl(&amount)?;
            let tx = w.build_unshield(dest, amt, parse_qvl(&fee)?)?;
            let to_acc = match &tx { Tx::Unshield { to, .. } => to_hex(to), _ => unreachable!() };
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            say!("unshield of {} to transparent account {to_acc} built: {} nullifier(s), {} change note(s), Winterfell STARK proof, ML-DSA-65 binding sig (amount is public)", fmt_qvl(amt), tx.nullifiers().len(), tx.output_notes().len());
            finish(rpc, &h, wait)?;
        }
        Cmd::Stake { validator, amount, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            let tx = w.build_stake(validator, parse_qvl(&amount)?, parse_qvl(&fee)?)?;
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            finish(rpc, &h, wait)?;
        }
        Cmd::Unstake { validator, amount, wait } => {
            let (w, _) = load(&cli.wallet)?;
            let a = account(rpc, &w)?;
            let tx = w.build_unstake(validator, parse_qvl(&amount)?, a["nonce"].as_u64().unwrap_or(0))?;
            finish(rpc, &submit(rpc, &tx)?, wait)?;
        }
        Cmd::Withdraw { amount, wait } => {
            let (w, _) = load(&cli.wallet)?;
            let a = account(rpc, &w)?;
            let avail = a["withdrawable"].as_u64().unwrap_or(0);
            let amt = if amount == "all" { avail } else { parse_qvl(&amount)? };
            if amt == 0 {
                return Err("nothing to withdraw".into());
            }
            let tx = w.build_withdraw(amt, a["nonce"].as_u64().unwrap_or(0))?;
            say!("withdrawing {} into a new shielded note", fmt_qvl(amt));
            finish(rpc, &submit(rpc, &tx)?, wait)?;
        }
        Cmd::Faucet { wait } => {
            let (w, _) = load(&cli.wallet)?;
            let r: serde_json::Value = post_json(rpc, "/api/faucet", &serde_json::json!({"address": w.address().unwrap()}))?;
            say!("faucet sent {}", r["amount"]);
            finish(rpc, r["tx_hash"].as_str().unwrap_or(""), wait)?;
        }
        Cmd::TokenCreate { symbol, name, decimals, supply, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            // creation fee (mainnet: the burn share goes to the Genesis Treasury, the rest to the miner) + a normal tx fee
            let creation_fee = fee_schedule(&w.data.chain_id).token_create_fee;
            let tx = w.build_token_create(&symbol, &name, decimals, supply, creation_fee + 100_000)?;
            let id = match &tx {
                Tx::TokenCreate { creator_pk, bundle, .. } => to_hex(&token_id(creator_pk, &symbol, &bundle.nullifiers[0])),
                _ => String::new(),
            };
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            say!("token id {id}");
            finish(rpc, &h, wait)?;
        }
        Cmd::L2Commit { rollup_id, l2_height, state_root, data_file, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            let blob = match data_file { Some(f) => std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?, None => vec![] };
            let tx = w.build_l2_commit(rollup_id, l2_height, from_hex32(&state_root)?, blob, parse_qvl(&fee)?)?;
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            say!("L2 commit: rollup {rollup_id} height {l2_height}");
            finish(rpc, &h, wait)?;
        }
        Cmd::TokenSend { token, to, amount, fee, wait } => {
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            let tx = w.build_token_transfer(from_hex32(&token)?, from_hex32(&to)?, amount, parse_qvl(&fee)?)?;
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            finish(rpc, &h, wait)?;
        }
        Cmd::Tokens => {
            let (w, _) = load(&cli.wallet)?;
            let v: Vec<(String, String, u64)> = get_json(rpc, &format!("/api/tokens/{}", to_hex(&w.current_account_id())))?;
            if v.is_empty() {
                say!("no tokens");
            }
            for (id, sym, bal) in v {
                say!("{sym:<12} {bal:>24}  {id}");
            }
        }
        Cmd::AccountId => {
            let (w, _) = load(&cli.wallet)?;
            say!("{}", to_hex(&w.current_account_id()));
        }
        Cmd::KeyMigrate { alg, fee } => {
            use veylon_crypto::agility::AlgId;
            let a = match alg.as_str() {
                "slh-dsa" => AlgId::SlhDsaShake128s,
                "hybrid" => AlgId::HybridMlDsa65SlhDsa128s,
                _ => return Err("--alg slh-dsa | hybrid".into()),
            };
            let (mut w, _) = load(&cli.wallet)?;
            sync(&mut w, rpc)?;
            say!("signing with old and new key ({} signing takes ~1-2 s)...", a.info().name);
            let tx = w.build_key_migrate(a, parse_qvl(&fee)?)?;
            let h = submit(rpc, &tx)?;
            w.mark_pending(&tx);
            save(&cli.wallet, &w)?;
            finish(rpc, &h, true)?;
            w.data.account_alg = a as u8;
            save(&cli.wallet, &w)?;
            say!("account migrated to {}; new account id {}", a.info().name, to_hex(&w.current_account_id()));
        }
        c @ (Cmd::EvmDeploy { .. } | Cmd::EvmCall { .. } | Cmd::HtlcCreate { .. } | Cmd::HtlcClaim { .. } | Cmd::HtlcRefund { .. } | Cmd::BridgeDeposit { .. } | Cmd::BridgeWithdraw { .. } | Cmd::PoolCreate { .. } | Cmd::PoolAdd { .. } | Cmd::PoolSwap { .. }) => {
            let (mut w, _) = load(&cli.wallet)?;
            let g: Genesis = get_json(rpc, "/api/genesis")?;
            if w.data.genesis_hash.is_none() {
                w.ingest_genesis(&g)?;
            }
            let a = get_json::<serde_json::Value>(rpc, &format!("/api/account/{}", to_hex(&w.current_account_id())))?;
            let nonce = a["nonce"].as_u64().unwrap_or(0);
            let mut c = c;
            if let Cmd::PoolSwap { deadline, .. } = &mut c {
                if deadline.is_none() {
                    let st: serde_json::Value = get_json(rpc, "/api/status")?;
                    *deadline = Some(st["height"].as_u64().ok_or("status: no height")? + 200);
                }
            }
            let tx = build_xchain_tx(&w, c, nonce)?;
            let tx = w.sign_account_tx(tx)?;
            let h = submit(rpc, &tx)?;
            save(&cli.wallet, &w)?;
            say!("{} submitted on {} (post-quantum ML-DSA-65 account signature; nonce {nonce})", tx.kind(), net_label(addr_net()));
            if let Tx::HtlcCreate { .. } = &tx {
                say!("htlc id: {}", to_hex(&htlc_id(&w.data.chain_id, &w.current_account_id(), nonce)));
            }
            if let Tx::BridgeWithdraw { .. } = &tx {
                say!("withdrawal ticket: {}", to_hex(&bridge_ticket_id(&w.data.chain_id, &w.current_account_id(), nonce)));
            }
            return finish(rpc, &h, false);
        }
        Cmd::EvmSim { code, calldata, gas } => {
            let report = evm_sim(&code, calldata.as_deref().unwrap_or(""), gas)?;
            say!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["status"] != "success" {
                std::process::exit(3);
            }
        }
        Cmd::Status => {
            let s: serde_json::Value = get_json(rpc, "/api/status")?;
            say!("{}", serde_json::to_string_pretty(&s).unwrap());
            let v: serde_json::Value = get_json(rpc, "/api/validators").unwrap_or_default();
            for x in v["validators"].as_array().cloned().unwrap_or_default() {
                say!("validator #{} {:<10} stake {:>24} active={} jailed={}", x["index"], x["name"].as_str().unwrap_or(""), fmt_qvl(x["total_stake"].as_u64().unwrap_or(0)), x["active"], x["jailed"]);
            }
            let _ = to_hex(&[0u8]);
        }
    }
    Ok(())
}


fn parse_hex_arg(what: &str, s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    hex::decode(t).map_err(|e| format!("--{what}: not valid hex ({e})"))
}

fn hex_arg(s: &str, what: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let s = match s.strip_prefix('@') {
        Some(f) => std::fs::read_to_string(f).map_err(|e| format!("{what}: {e}"))?,
        None => s.to_string(),
    };
    let s = s.trim();
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| format!("--{what} must be hex"))
}
/// Token argument: a 64-hex token id, or wsol / weth (the bridge's wrapped coins).
fn token_arg(s: &str) -> Result<veylon_crypto::hash::H256, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "wsol" => Ok(veylon_types::wrapped_token_id(BridgeChain::Solana)),
        "weth" => Ok(veylon_types::wrapped_token_id(BridgeChain::Ethereum)),
        _ => h32_arg(s, "token"),
    }
}
fn h32_arg(s: &str, what: &str) -> Result<veylon_crypto::hash::H256, String> {
    hex_arg(s, what)?.try_into().map_err(|_| format!("--{what} must be 32 bytes"))
}

/// Build (unsigned) the T9 / bridge / HTLC tx of a wallet command.
fn build_xchain_tx(w: &Wallet, c: Cmd, nonce: u64) -> Result<Tx, String> {
    let pk = w.account_pk()?;
    let min_fee = Params::default().min_fee;
    Ok(match c {
        Cmd::EvmDeploy { bytecode, gas } => Tx::EvmDeploy { from_pk: pk, bytecode: hex_arg(&bytecode, "bytecode")?, gas_limit: gas, value: 0, fee: min_fee.max(gas * EVM_GAS_PRICE_VEILS), nonce, sig: vec![] },
        Cmd::EvmCall { to, data, gas } => {
            let to = hex_arg(&to, "to")?;
            if to.len() != 20 {
                return Err("--to must be a 20-byte contract address".into());
            }
            Tx::EvmCall { from_pk: pk, to, calldata: hex_arg(&data, "data")?, gas_limit: gas, value: 0, fee: min_fee.max(gas * EVM_GAS_PRICE_VEILS), nonce, sig: vec![] }
        }
        Cmd::HtlcCreate { to, amount, hash_alg, hashlock, refund_height, fee } => {
            let alg = HashLock::parse(&hash_alg).ok_or("--hash-alg: sha256 | hash160 | blake3")?;
            let recipient = match veylon_crypto::keys::Address::decode(to.trim()) {
                Ok(a) => a.account_id,
                Err(_) => h32_arg(&to, "to")?,
            };
            Tx::HtlcCreate { from_pk: pk, recipient, amount: parse_qvl(&amount)?, hash_alg: alg, hashlock: hex_arg(&hashlock, "hashlock")?, refund_height, fee: parse_qvl(&fee)?, nonce, sig: vec![] }
        }
        Cmd::HtlcClaim { id, preimage, fee } => Tx::HtlcClaim { claimer_pk: pk, htlc: h32_arg(&id, "id")?, preimage: hex_arg(&preimage, "preimage")?, fee: parse_qvl(&fee)?, nonce, sig: vec![] },
        Cmd::HtlcRefund { id, fee } => Tx::HtlcRefund { sender_pk: pk, htlc: h32_arg(&id, "id")?, fee: parse_qvl(&fee)?, nonce, sig: vec![] },
        Cmd::BridgeDeposit { message, fee } => {
            #[derive(Deserialize)]
            struct M {
                message: BridgeMessage,
                attestations: Vec<RelayerSig>,
            }
            let m: M = serde_json::from_str(&std::fs::read_to_string(&message).map_err(|e| e.to_string())?).map_err(|e| format!("--message: {e}"))?;
            Tx::BridgeDeposit { submitter_pk: pk, message: m.message, attestations: m.attestations, fee: parse_qvl(&fee)?, nonce, sig: vec![] }
        }
        Cmd::BridgeWithdraw { chain, amount, dest, fee } => {
            let ch = BridgeChain::parse(&chain).ok_or("--chain: ethereum | solana")?;
            Tx::BridgeWithdraw { from_pk: pk, chain: ch, amount, dest: hex_arg(&dest, "dest")?, fee: parse_qvl(&fee)?, nonce, sig: vec![] }
        }
        Cmd::PoolCreate { token, vey, tokens, fee } => Tx::PoolCreate { from_pk: pk, token: token_arg(&token)?, vey_amount: parse_qvl(&vey)?, token_amount: tokens, fee: parse_qvl(&fee)?, nonce, sig: vec![] },
        Cmd::PoolAdd { token, vey, token_max, min_shares, fee } => Tx::PoolAdd { from_pk: pk, token: token_arg(&token)?, vey_amount: parse_qvl(&vey)?, token_max, min_shares, fee: parse_qvl(&fee)?, nonce, sig: vec![] },
        Cmd::PoolSwap { token, vey_in, amount, min_out, deadline, fee } => {
            let amount_in = if vey_in { parse_qvl(&amount)? } else { amount.trim().parse::<u64>().map_err(|_| "--amount: token base units (whole number) when --vey-in false")? };
            Tx::PoolSwap { from_pk: pk, token: token_arg(&token)?, vey_in, amount_in, min_out, deadline: deadline.ok_or("deadline missing")?, fee: parse_qvl(&fee)?, nonce, sig: vec![] }
        }
        _ => return Err("not a cross-chain command".into()),
    })
}

/// evm-sim: execute bytecode in the veylon-evm sandbox and describe the outcome as JSON.
fn evm_sim(code_hex: &str, calldata_hex: &str, gas: u64) -> Result<serde_json::Value, String> {
    let code = parse_hex_arg("code", code_hex)?;
    if code.is_empty() {
        return Err("--code: empty bytecode".into());
    }
    let calldata = parse_hex_arg("calldata", calldata_hex)?;
    let t0 = std::time::Instant::now();
    let out = veylon_evm::execute_call(&code, &calldata, gas, &veylon_evm::StateView::default()).map_err(|e| e.to_string())?;
    let micros = t0.elapsed().as_micros() as u64;
    let (status, halt) = match &out.status {
        veylon_evm::Status::Success => ("success", None),
        veylon_evm::Status::Revert => ("revert", None),
        veylon_evm::Status::Halt(r) => ("halt", Some(r.clone())),
    };
    let storage: Vec<serde_json::Value> = out
        .diff
        .storage
        .iter()
        .map(|((_, slot), ch)| serde_json::json!({ "slot": format!("{slot:#x}"), "old": format!("{:#x}", ch.old), "new": format!("{:#x}", ch.new) }))
        .collect();
    Ok(serde_json::json!({
        "engine": "veylon-evm (revm 43, Prague rules, sandboxed; not part of L1 consensus)",
        "status": status,
        "halt_reason": halt,
        "gas_limit": gas,
        "gas_used": out.gas_used,
        "gas_refunded": out.gas_refunded,
        "output": format!("0x{}", hex::encode(&out.output)),
        "logs": out.logs,
        "storage_changes": storage,
        "elapsed_us": micros,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystore::*;
    use veylon_crypto::keys::kat::{check_addr, KATS};

    /// addr_net is process-global: serialize the tests that switch it.
    static NET_LOCK: Mutex<()> = Mutex::new(());

    fn tmpdir(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!("veylon-t4b-{tag}-{}", hex::encode(r)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    const PW: &str = "correct horse battery staple";

    #[test]
    fn merge_plan_uses_the_input_limit_and_does_not_overshoot() {
        // 126 coins -> ~32 with 4 inputs: 94 coins to remove, 3 per merge => 32 merges
        let (txs4, _) = merge_plan(126, 32, 100, 4);
        assert!((31..=34).contains(&txs4), "{txs4}");
        // with 16 inputs one merge removes 15 coins => 7 merges
        let (txs16, _) = merge_plan(126, 32, 100, 16);
        assert!((6..=8).contains(&txs16), "{txs16}");
        // already tidy: nothing to do
        assert_eq!(merge_plan(32, 32, 100, 4).0, 0);
    }

    #[test]
    fn keystore_roundtrip_default_params_and_wrong_password() {
        let w = Wallet::from_seed([0x42; 32]);
        let key = SealKey::new(PW, KdfParams::DEFAULT).unwrap();
        let ks = seal(&w, &key, AddrNet::Testnet).unwrap();
        assert_eq!((ks.crypto.kdf.as_str(), ks.crypto.cipher.as_str(), ks.version), ("argon2id", "aes-256-gcm", 1));
        assert_eq!((ks.crypto.kdfparams.m_cost_kib, ks.crypto.kdfparams.t_cost, ks.crypto.kdfparams.p_cost), (65536, 3, 1));
        assert!(ks.address.starts_with("veyt1"));
        let t0 = std::time::Instant::now();
        let (w2, _, net) = unlock(&ks, PW).unwrap();
        eprintln!("argon2id default unlock: {:.1} ms", t0.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(net, AddrNet::Testnet);
        assert_eq!(w2.seed_hex(), w.seed_hex());
        let e = unlock(&ks, "correct horse battery stapler").err().unwrap();
        assert!(e.contains("wrong password"), "{e}");
        assert!(unlock(&ks, "").is_err());
    }

    #[test]
    fn keystore_json_contains_no_plaintext_secret() {
        let w = Wallet::from_seed([0x5a; 32]);
        let key = SealKey::new(PW, KdfParams::MIN).unwrap();
        let ks = seal(&w, &key, AddrNet::Mainnet).unwrap();
        let json = serde_json::to_string_pretty(&ks).unwrap();
        let seed_hex = w.seed_hex().unwrap();
        assert!(!json.contains(&seed_hex));
        assert!(!json.contains(&hex::encode(w.spend.as_ref().unwrap().ask)));
        assert!(!json.contains(PW));
        let ct = hex::decode(&ks.crypto.ciphertext).unwrap();
        assert!(!ct.windows(32).any(|x| x == [0x5a; 32]), "raw seed bytes in ciphertext");
        // fresh nonce on every save
        let ks2 = seal(&w, &key, AddrNet::Mainnet).unwrap();
        assert_ne!(ks.crypto.nonce, ks2.crypto.nonce);
        assert_ne!(ks.crypto.ciphertext, ks2.crypto.ciphertext);
    }

    #[test]
    fn keystore_header_tampering_is_rejected() {
        let w = Wallet::from_seed([0x11; 32]);
        let key = SealKey::new(PW, KdfParams::MIN).unwrap();
        let ks = seal(&w, &key, AddrNet::Testnet).unwrap();
        assert!(unlock(&ks, PW).is_ok());
        // re-label for mainnet (network confusion attempt)
        let mut t = ks.clone();
        t.network = "mainnet".into();
        t.address = w.spend.as_ref().unwrap().address().encode_for(AddrNet::Mainnet);
        assert!(unlock(&t, PW).is_err());
        let mut t = ks.clone();
        t.chain_id = "veylon-mainnet".into();
        assert!(unlock(&t, PW).is_err());
        let mut t = ks.clone();
        t.crypto.kdfparams.t_cost += 1;
        assert!(unlock(&t, PW).is_err());
        let mut t = ks.clone();
        let mut ct = hex::decode(&t.crypto.ciphertext).unwrap();
        ct[3] ^= 1;
        t.crypto.ciphertext = hex::encode(ct);
        assert!(unlock(&t, PW).err().unwrap().contains("wrong password"));
        let mut t = ks.clone();
        t.crypto.nonce = "00".repeat(12);
        assert!(unlock(&t, PW).is_err());
        let mut t = ks.clone();
        t.version = 2;
        assert!(unlock(&t, PW).err().unwrap().contains("unsupported"));
    }

    #[test]
    fn kdf_bounds_and_password_policy() {
        assert!(SealKey::new("short", KdfParams::MIN).err().unwrap().contains("too short"));
        assert!(KdfParams { m_cost_kib: 1024, t_cost: 3, p_cost: 1 }.validate().is_err());
        assert!(KdfParams { m_cost_kib: 65536, t_cost: 1, p_cost: 1 }.validate().is_err());
        assert!(KdfParams { m_cost_kib: 8 * 1024 * 1024, t_cost: 3, p_cost: 1 }.validate().is_err());
        assert!(KdfParams { m_cost_kib: 65536, t_cost: 1000, p_cost: 1 }.validate().is_err());
        assert!(KdfParams::DEFAULT.validate().is_ok() && KdfParams::MIN.validate().is_ok());
        // a crafted file asking for 8 GiB is refused before any allocation
        let w = Wallet::from_seed([3; 32]);
        let mut ks = seal(&w, &SealKey::new(PW, KdfParams::MIN).unwrap(), AddrNet::Testnet).unwrap();
        ks.crypto.kdfparams.m_cost_kib = 8 * 1024 * 1024;
        assert!(unlock(&ks, PW).err().unwrap().contains("out of the accepted range"));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_is_0600_and_atomic() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("perm");
        let p = d.join("w.json");
        write_secret_file(&p, b"{}").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        write_secret_file(&p, b"{\"a\":1}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"a\":1}");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!d.join("w.json.tmp").exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn migrate_raw_node_key_preserves_address() {
        let _g = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_addr_net(AddrNet::Testnet);
        let d = tmpdir("mig");
        let raw = d.join("wallet.key");
        let k = &KATS[1];
        std::fs::write(&raw, k.seed_hex).unwrap();
        let (w, _) = load(&raw).unwrap();
        let legacy_addr = w.address().unwrap();
        check_addr(&legacy_addr, k.addrs[0].1, k.addrs[0].2, k.addrs[0].3).unwrap();
        let out = default_migrate_out(&raw);
        assert_eq!(out.file_name().unwrap(), "wallet.keystore.json");
        create_encrypted(&out, &w, PW).unwrap();
        assert!(create_encrypted(&out, &w, PW).err().unwrap().contains("refusing to overwrite"));
        let on_disk = std::fs::read_to_string(&out).unwrap();
        assert!(is_encrypted(&on_disk) && !on_disk.contains(k.seed_hex));
        assert_eq!(file_network(&out), Some(AddrNet::Testnet));
        let ks: EncryptedKeystore = serde_json::from_str(&on_disk).unwrap();
        let (w2, _, _) = unlock(&ks, PW).unwrap();
        assert_eq!(w2.address().unwrap(), legacy_addr);
        assert_eq!(std::fs::read_to_string(&raw).unwrap(), k.seed_hex, "original untouched");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn legacy_plaintext_json_keystore_still_opens() {
        let _g = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_addr_net(AddrNet::Testnet);
        let d = tmpdir("legacy");
        let p = d.join("wallet.json");
        let k = &KATS[2];
        let legacy = serde_json::json!({"version": 1, "warning": "x", "seed": k.seed_hex, "data": WalletData::default()});
        std::fs::write(&p, legacy.to_string()).unwrap();
        let (w, _) = load(&p).unwrap();
        check_addr(&w.address().unwrap(), k.addrs[0].1, k.addrs[0].2, k.addrs[0].3).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    /// The CLI path (seed -> encrypted keystore -> unlock -> address) and the browser wallet core
    /// (veylon-wasm WebWallet) must give byte-identical keys and addresses on every network,
    /// and both must equal the hard-coded KATs.
    #[test]
    fn cli_and_wasm_derive_identical_keys_and_addresses() {
        let _g = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut checked = 0;
        for k in &KATS {
            let seed = from_hex32(k.seed_hex).unwrap();
            for (net, len, head, dig) in k.addrs {
                let name = network_name(net);
                // CLI: encrypted keystore round trip
                let key = SealKey::new(PW, KdfParams::MIN).unwrap();
                let ks = seal(&Wallet::from_seed(seed), &key, net).unwrap();
                let (cli, _, n2) = unlock(&ks, PW).unwrap();
                assert_eq!(n2, net);
                set_addr_net(net);
                let cli_addr = cli.address().unwrap();
                // WASM wallet core
                veylon_wasm::set_network(name).unwrap();
                let web = veylon_wasm::WebWallet::from_seed(k.seed_hex).unwrap();
                assert_eq!(cli_addr, web.address(), "CLI vs WASM address, seed {} {name}", k.seed_hex);
                assert_eq!(cli.account_id_hex(), web.account_id());
                assert_eq!(cli.account_id_hex(), k.account_id);
                assert_eq!(ks.address, cli_addr);
                let vk_cli = serde_json::to_value(cli.viewing_key().unwrap()).unwrap();
                let vk_web: serde_json::Value = serde_json::from_str(&web.viewing_key()).unwrap();
                assert_eq!(vk_cli, vk_web, "viewing key (owner_tag, nk, ek, dk)");
                check_addr(&cli_addr, len, head, dig).unwrap();
                checked += 1;
            }
        }
        set_addr_net(AddrNet::Testnet);
        assert_eq!(checked, 9);
    }

    // evm-sim: PUSH1 0x2a PUSH1 0 MSTORE PUSH1 0x20 PUSH1 0 RETURN  -> returns 42 as a 32-byte word
    const RET42: &str = "602a60005260206000f3";

    #[test]
    fn evm_sim_valid_execution_returns_42_with_exact_gas() {
        let r = evm_sim(RET42, "", 100_000).unwrap();
        assert_eq!(r["status"], "success");
        assert_eq!(r["output"], format!("0x{}{}", "00".repeat(31), "2a"));
        // 21000 intrinsic + 3*PUSH1(3)... : PUSH1,PUSH1,MSTORE(3+3 mem),PUSH1,PUSH1,RETURN = 18
        assert_eq!(r["gas_used"], 21_018);
        // deterministic: same input, same result
        let r2 = evm_sim(&format!("0x{RET42}"), "0x", 100_000).unwrap();
        assert_eq!(r["gas_used"], r2["gas_used"]);
        assert_eq!(r["output"], r2["output"]);
    }

    #[test]
    fn evm_sim_storage_write_is_reported() {
        // PUSH1 7 PUSH1 1 SSTORE STOP
        let r = evm_sim("6007600155" , "", 100_000).unwrap();
        assert_eq!(r["status"], "success");
        assert_eq!(r["storage_changes"][0]["slot"], "0x1");
        assert_eq!(r["storage_changes"][0]["new"], "0x7");
    }

    #[test]
    fn evm_sim_infinite_loop_runs_out_of_gas_and_consumes_all_gas() {
        // JUMPDEST PUSH1 0 JUMP  (infinite loop)
        let r = evm_sim("5b600056", "", 50_000).unwrap();
        assert_eq!(r["status"], "halt");
        assert!(r["halt_reason"].as_str().unwrap().contains("OutOfGas"), "{r}");
        assert_eq!(r["gas_used"], 50_000);
        assert_eq!(r["storage_changes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn evm_sim_revert_returns_unused_gas() {
        // PUSH1 0 PUSH1 0 REVERT
        let r = evm_sim("60006000fd", "", 100_000).unwrap();
        assert_eq!(r["status"], "revert");
        assert!(r["gas_used"].as_u64().unwrap() < 100_000);
    }

    #[test]
    fn xchain_commands_build_pq_signed_txs() {
        let w = Wallet::generate();
        for args in [
            vec!["w", "evm-deploy", "--bytecode", "0x6000"],
            vec!["w", "evm-call", "--to", "0x0000000000000000000000000000000000005645", "--data", "0x01"],
            vec!["w", "htlc-create", "--to", &"11".repeat(32), "--amount", "5", "--hashlock", &"22".repeat(32), "--refund-height", "100"],
            vec!["w", "htlc-claim", "--id", &"33".repeat(32), "--preimage", &"44".repeat(32)],
            vec!["w", "htlc-refund", "--id", &"33".repeat(32)],
            vec!["w", "bridge-withdraw", "--chain", "ethereum", "--amount", "1000000000", "--dest", &"55".repeat(20)],
        ] {
            let cli = Cli::try_parse_from(args.clone()).unwrap_or_else(|e| panic!("{args:?}: {e}"));
            let tx = w.sign_account_tx(build_xchain_tx(&w, cli.cmd, 7).unwrap()).unwrap();
            let m = tx.account_sighash(&w.data.chain_id).unwrap();
            let sig = match &tx {
                Tx::EvmDeploy { sig, .. } | Tx::EvmCall { sig, .. } | Tx::HtlcCreate { sig, .. } | Tx::HtlcClaim { sig, .. } | Tx::HtlcRefund { sig, .. } | Tx::BridgeWithdraw { sig, .. } => sig.clone(),
                _ => unreachable!(),
            };
            assert!(veylon_crypto::mldsa::verify(&w.account_pk().unwrap(), &m, &sig), "{args:?}");
        }
        assert!(build_xchain_tx(&w, Cli::try_parse_from(["w", "evm-call", "--to", "0x01"]).unwrap().cmd, 0).is_err());
    }

    #[test]
    fn evm_sim_rejects_bad_input() {
        assert!(evm_sim("zz", "", 100_000).unwrap_err().contains("--code"));
        assert!(evm_sim("", "", 100_000).is_err());
        assert!(evm_sim(RET42, "0xabc", 100_000).unwrap_err().contains("--calldata"));
        assert!(evm_sim(RET42, "", 1_000).is_err()); // below the 21000 intrinsic cost
        assert!(evm_sim(RET42, "", 31_000_000).is_err()); // above MAX_GAS_LIMIT
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;
    use clap::CommandFactory;

    /// The wallet works on mainnet: only the faucet help may mention the testnet, and no help may
    /// claim a feature is off on mainnet when it is on.
    #[test]
    fn help_does_not_call_the_wallet_testnet() {
        let c = Cli::command();
        let text = |a: Option<&clap::builder::StyledStr>| a.map(|a| a.to_string().to_lowercase()).unwrap_or_default();
        assert!(!text(c.get_about()).contains("testnet"));
        for sub in c.get_subcommands().filter(|s| s.get_name() != "faucet") {
            let mut help = text(sub.get_about()) + &text(sub.get_long_about());
            for arg in sub.get_arguments() {
                help += &text(arg.get_help());
                help += &text(arg.get_long_help());
            }
            for bad in ["testnet", "veyt1", "evm off"] {
                assert!(!help.contains(bad), "{}: {bad}", sub.get_name());
            }
            assert!(!text(sub.get_about()).is_empty(), "{} has no help", sub.get_name());
        }
    }
}
