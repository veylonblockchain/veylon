//! Node configuration file (TOML).
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Human-readable node name (shown to peers and in the explorer).
    pub name: String,
    pub data_dir: PathBuf,
    pub genesis: PathBuf,
    /// Dedicated P2P listen address (tcp). Empty => P2P (HTTP + WebSocket `/p2p/ws`) is served on
    /// the RPC port only — the mode used behind HTTPS-only PaaS hosts.
    #[serde(default)]
    pub p2p_listen: String,
    /// Address advertised to peers (defaults to p2p_listen).
    #[serde(default)]
    pub p2p_external: Option<String>,
    /// RPC / explorer API listen address.
    pub rpc_listen: String,
    #[serde(default)]
    pub bootnodes: Vec<String>,
    /// Path to a validator seed file. Present => validator role; absent => full node.
    #[serde(default)]
    pub validator_key: Option<PathBuf>,
    #[serde(default = "yes")]
    pub cors: bool,
    /// Serve a static website (explorer + web wallet) from this directory on the RPC port.
    #[serde(default)]
    pub web_root: Option<PathBuf>,
    /// Testnet faucet: seed file of a wallet funded at genesis.
    #[serde(default)]
    pub faucet_key: Option<PathBuf>,
    #[serde(default = "faucet_amount")]
    pub faucet_amount_qvl: u64,
    #[serde(default = "faucet_cooldown")]
    pub faucet_cooldown_secs: u64,
    #[serde(default = "submit_rate")]
    pub submit_rate_per_min: u32,
    /// Max protocol version this node accepts (defaults to the binary's maximum;
    /// lower it to simulate an outdated binary in upgrade drills).
    #[serde(default)]
    pub max_protocol_version: Option<u32>,
    #[serde(default = "timeout_ms")]
    pub view_timeout_ms: u64,
    /// Idle mode: with no pending transactions, leaders propose an (empty) heartbeat block only
    /// every `idle_heartbeat_ms`; 0 = always produce blocks at block_time (v0.1.0 behaviour).
    #[serde(default = "heartbeat_ms")]
    pub idle_heartbeat_ms: u64,
    /// Number of most recent committed blocks kept in memory (older ones are read from disk).
    #[serde(default = "block_window")]
    pub block_window: usize,
}

fn heartbeat_ms() -> u64 {
    60_000
}
fn block_window() -> usize {
    2_000
}

fn yes() -> bool {
    true
}
fn faucet_amount() -> u64 {
    100
}
fn faucet_cooldown() -> u64 {
    600
}
fn submit_rate() -> u32 {
    30
}
fn timeout_ms() -> u64 {
    5000
}

impl NodeConfig {
    pub fn load(path: &Path) -> Result<NodeConfig, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut c: NodeConfig = toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        // relative paths are relative to the config file's directory
        let base = path.parent().unwrap_or(Path::new("."));
        let fix = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        fix(&mut c.data_dir);
        fix(&mut c.genesis);
        if let Some(p) = c.validator_key.as_mut() {
            fix(p)
        }
        if let Some(p) = c.web_root.as_mut() {
            fix(p)
        }
        if let Some(p) = c.faucet_key.as_mut() {
            fix(p)
        }
        Ok(c)
    }
    pub fn external(&self) -> String {
        self.p2p_external.clone().unwrap_or_else(|| if self.p2p_listen.is_empty() { format!("ws://{}/p2p/ws", self.rpc_listen) } else { self.p2p_listen.clone() })
    }

    /// Build a config from environment variables (single-node containers on PaaS hosts).
    /// See docs/DEPLOY.md for the full list.
    pub fn from_env() -> Result<NodeConfig, String> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty()).map(|v| v.trim().to_string());
        let data_dir = PathBuf::from(env("QV_DATA_DIR").unwrap_or_else(|| "/tmp/qv-data".into()));
        std::fs::create_dir_all(&data_dir).map_err(|e| format!("{}: {e}", data_dir.display()))?;
        let role = env("QV_ROLE").unwrap_or_else(|| "full".into());
        let name = env("QV_NAME").unwrap_or_else(|| format!("{role}-{}", &crate::config::rand_hex()[..6]));
        let port = env("PORT").unwrap_or_else(|| "8545".into());
        let secret_file = |var: &str, file: &str| -> Result<Option<PathBuf>, String> {
            let Some(v) = env(var) else { return Ok(None) };
            let hexseed = decode_secret(&v).ok_or_else(|| format!("{var}: expected 64 hex chars or base64 of them"))?;
            let p = data_dir.join(file);
            std::fs::write(&p, &hexseed).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
            Ok(Some(p))
        };
        let validator_key = if role == "validator" { Some(secret_file("QV_VALIDATOR_KEY", "validator.key")?.ok_or("QV_ROLE=validator needs QV_VALIDATOR_KEY")?) } else { None };
        let faucet_key = secret_file("QV_FAUCET_KEY", "faucet.key")?;
        let genesis = data_dir.join("genesis.json");
        if let Some(url) = env("QV_GENESIS_URL") {
            let (host, path) = split_url(&url)?;
            let (st, body) = veylon_net::request(&host, "GET", &path, None, std::time::Duration::from_secs(30))?;
            if st != 200 {
                return Err(format!("QV_GENESIS_URL: HTTP {st}"));
            }
            std::fs::write(&genesis, body).map_err(|e| e.to_string())?;
        } else {
            let src = PathBuf::from(env("QV_GENESIS_FILE").unwrap_or_else(|| "/app/genesis.json".into()));
            std::fs::copy(&src, &genesis).map_err(|e| format!("genesis {}: {e}", src.display()))?;
        }
        let public = env("QV_PUBLIC_URL")
            .or_else(|| env("RAILWAY_PUBLIC_DOMAIN"))
            .or_else(|| env("RENDER_EXTERNAL_URL"))
            .or_else(|| env("SPACE_HOST"))
            .or_else(|| env("FLY_APP_NAME").map(|a| format!("{a}.fly.dev")));
        let p2p_external = env("QV_P2P_EXTERNAL").or_else(|| {
            public.map(|u| {
                let host = u.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string();
                format!("wss://{host}/p2p/ws")
            })
        }).unwrap_or_else(|| format!("nat://{name}"));
        let bootnodes = env("QV_BOOTNODES").map(|b| b.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()).map(|x| x.to_string()).collect()).unwrap_or_default();
        let web_root = env("QV_WEB_ROOT").map(PathBuf::from).or_else(|| {
            let p = PathBuf::from("/app/website");
            (role != "validator" && p.exists()).then_some(p)
        });
        Ok(NodeConfig {
            name,
            data_dir,
            genesis,
            p2p_listen: env("QV_P2P_LISTEN").unwrap_or_default(),
            p2p_external: Some(p2p_external),
            rpc_listen: format!("0.0.0.0:{port}"),
            bootnodes,
            validator_key,
            cors: true,
            web_root,
            faucet_key,
            faucet_amount_qvl: env("QV_FAUCET_AMOUNT").and_then(|v| v.parse().ok()).unwrap_or(100),
            faucet_cooldown_secs: env("QV_FAUCET_COOLDOWN").and_then(|v| v.parse().ok()).unwrap_or(600),
            submit_rate_per_min: env("QV_SUBMIT_RATE").and_then(|v| v.parse().ok()).unwrap_or(30),
            max_protocol_version: None,
            view_timeout_ms: env("QV_VIEW_TIMEOUT_MS").and_then(|v| v.parse().ok()).unwrap_or(8000),
            idle_heartbeat_ms: env("QV_IDLE_HEARTBEAT_MS").and_then(|v| v.parse().ok()).unwrap_or(60_000),
            block_window: env("QV_BLOCK_WINDOW").and_then(|v| v.parse().ok()).unwrap_or(2_000),
        })
    }
}

pub fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    veylon_crypto::hash::from_hex32(s.trim())
}

pub fn rand_hex() -> String {
    veylon_crypto::hash::to_hex(&veylon_crypto::hash::random32())
}

/// Accept a 64-hex-char seed, or base64 of it (PaaS secret fields).
pub fn decode_secret(v: &str) -> Option<String> {
    let t = v.trim();
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(t.to_lowercase());
    }
    let bytes = b64decode(t)?;
    let s = String::from_utf8(bytes).ok()?;
    let s = s.trim();
    (s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())).then(|| s.to_lowercase())
}

fn b64decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = vec![];
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = T.iter().position(|x| *x == c)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// "https://host/path" -> ("https://host", "/path")
pub fn split_url(url: &str) -> Result<(String, String), String> {
    let scheme_end = url.find("://").map(|i| i + 3).ok_or_else(|| format!("bad url {url}"))?;
    match url[scheme_end..].find('/') {
        Some(i) => Ok((url[..scheme_end + i].to_string(), url[scheme_end + i..].to_string())),
        None => Ok((url.to_string(), "/".into())),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secrets_hex_or_base64() {
        let hex = "ab".repeat(32);
        assert_eq!(super::decode_secret(&hex).unwrap(), hex);
        // base64 of the hex string (as produced by `base64 -w0 val.key`)
        let b64 = "YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYg==";
        assert_eq!(super::decode_secret(b64).unwrap(), hex);
        assert!(super::decode_secret("nope").is_none());
        assert_eq!(super::split_url("https://h.example/g/genesis.json").unwrap(), ("https://h.example".into(), "/g/genesis.json".into()));
    }
}
