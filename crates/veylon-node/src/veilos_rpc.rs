//! Live VeilOS HTTP JSON RPC endpoints backed by `veylon-capsules` and FIPS 204 `ML-DSA-65`.
//!
//! Routes (all CORS-enabled via `veylon-net`):
//!   GET  /api/veilos/status                    Live chain height, chain_id, counts & node version
//!   POST /api/veilos/anchor                    Verify ML-DSA-65 signed 80B HoloBoundaryAnchor & persist
//!   GET  /api/veilos/anchor/<id>               Look up a persisted anchor by anchor_id
//!   GET  /api/veilos/anchors                   List recent verified anchors
//!   GET  /api/veilos/shares?address=<vey1...>  Query active ML-DSA-65 verified VeyFS shares
//!   POST /api/veilos/share                     Verify ML-DSA-65 signed grant/revoke & persist
//!   GET  /api/veilos/domain/<name>             Resolve a .vey domain from the live DomainRegistry
//!   POST /api/veilos/domain                    Verify ML-DSA-65 signed VeyDomainRecord (register/update)
//!   GET  /api/veilos/domains                   List registered .vey domains
//!
//! Consensus safety: this module NEVER modifies Mainnet/Testnet Genesis or PoW block rules.
//! All state is stored in `<data_dir>/veilos-registry.json` and every persisted `ML-DSA-65`
//! domain record is re-verified on startup.

use crate::p2p::Net;
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use veylon_capsules::{
    verify_ml_dsa_65_with_context, ContentKind, DomainRegistry, HoloBoundaryAnchor, VeyDomainName,
    VeyDomainRecord, HOLO_BOUNDARY_WIRE_LEN,
};
use veylon_crypto::hash::to_hex;
use veylon_net::{Request, Response};

/// Node release label reported by `/api/veilos/status`.
pub const VEILOS_NODE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hybrid P2P & WebRTC signaling mesh protocol version reported by `/api/mesh/peers`.
pub const MESH_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Signaling mailbox entry time-to-live (seconds).
pub const SIGNAL_TTL_SECS: u64 = 60;
const MAX_SIGNAL_PEERS: usize = 256;
const MAX_SIGNALS_PER_PEER: usize = 16;
const MAX_SIGNAL_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_PEER_ID_LEN: usize = 64;

/// Domain separation context for `POST /api/veilos/anchor` ML-DSA-65 signatures.
pub const ANCHOR_SIGN_CONTEXT: &[u8] = b"Veylon/VeilOS/Anchor/v1";
const CTX_ANCHOR_DIGEST: &str = "Veylon/VeilOS/Anchor/v1";
const CTX_ANCHOR_ID: &str = "Veylon/VeilOS/AnchorId/v1";

/// Domain separation context for `POST /api/veilos/share` ML-DSA-65 signatures.
pub const SHARE_SIGN_CONTEXT: &[u8] = b"Veylon/VeilOS/Share/v1";
const CTX_SHARE_DIGEST: &str = "Veylon/VeilOS/Share/v1";

const MAX_LABEL_LEN: usize = 128;
const MAX_FOLDER_LEN: usize = 256;
const MAX_ADDR_LEN: usize = 128;
const MAX_ANCHORS: usize = 50_000;
const MAX_SHARES: usize = 50_000;
const MAX_BLOB_DECODED_BYTES: usize = 25 * 1024 * 1024;
const MAX_BLOB_B64_LEN: usize = (MAX_BLOB_DECODED_BYTES / 3 + 2) * 4;
const MAX_TOTAL_BLOBS: usize = 2_048;
const MAX_OWNER_ID_LEN: usize = 128;
const MAX_FILENAME_LEN: usize = 256;
const MAX_MIME_LEN: usize = 128;
const MAX_KIND_LEN: usize = 32;
const MAX_SHARD_COUNT: u32 = 256;
const CTX_BLOB_ID: &str = "Veylon/VeilOS/HoloBlobId/v1";
static BLOB_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_DOMAINS: usize = 50_000;

static STORE: OnceLock<Arc<Mutex<VeilOsStore>>> = OnceLock::new();
static MARKET_STORE: OnceLock<Arc<Mutex<MarketStore>>> = OnceLock::new();
static FAUCET_STORE: OnceLock<Arc<Mutex<TestnetFaucetStore>>> = OnceLock::new();
static LAUNCHPAD_STORE: OnceLock<Arc<Mutex<LaunchpadStore>>> = OnceLock::new();
static LAUNCHPAD_SEQ: AtomicU64 = AtomicU64::new(1);
static REWARD_ADDRESS: OnceLock<Option<String>> = OnceLock::new();
static SIGNAL_MAILBOX: OnceLock<Arc<Mutex<SignalMailbox>>> = OnceLock::new();

/// Initialize the persistent VeilOS registry in `<data_dir>/veilos-registry.json`.
pub fn start(data_dir: &Path, reward_address: Option<String>) {
    let path = data_dir.join("veilos-registry.json");
    let store = VeilOsStore::load_or_new(Some(path));
    let clean_reward = reward_address
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let reward_mode = if clean_reward.is_some() {
        "operator_address"
    } else {
        "public_protocol_treasury"
    };
    log(
        "veilos",
        &format!(
            "VeilOS RPC registry ready: {} anchors, {} domains, {} active shares (reward_mode={})",
            store.anchors.len(),
            store.domains.len(),
            store.shares.len(),
            reward_mode
        ),
    );
    let _ = REWARD_ADDRESS.set(clean_reward);
    let market_path = data_dir.join("veilos-market").join("state.json");
    let market_store = MarketStore::load_or_new(Some(market_path));
    log(
        "veilos",
        &format!(
            "VeilOS Market & Transparency store ready: {} open orders, {} swaps, {} oracle trades",
            market_store.orders.len(),
            market_store.swaps.len(),
            market_store.trades.len()
        ),
    );
    let _ = MARKET_STORE.set(Arc::new(Mutex::new(market_store)));
    let faucet_path = data_dir.join("veilos-market").join("testnet-faucet.json");
    let _ = FAUCET_STORE.set(Arc::new(Mutex::new(TestnetFaucetStore::load_or_new(Some(faucet_path)))));
    let launchpad_path = data_dir.join("veilos-launchpad").join("state.json");
    let lp_store = LaunchpadStore::load_or_new(Some(launchpad_path));
    log("veilos", &format!("VeilOS L2 Launchpad store ready: {} tokens", lp_store.tokens.len()));
    let _ = LAUNCHPAD_STORE.set(Arc::new(Mutex::new(lp_store)));
    let _ = STORE.set(Arc::new(Mutex::new(store)));
}

fn global_signal_mailbox() -> Arc<Mutex<SignalMailbox>> {
    SIGNAL_MAILBOX
        .get_or_init(|| Arc::new(Mutex::new(SignalMailbox::default())))
        .clone()
}

fn configured_reward_address() -> Option<String> {
    REWARD_ADDRESS.get().cloned().flatten()
}

fn global_store() -> Arc<Mutex<VeilOsStore>> {
    STORE
        .get_or_init(|| Arc::new(Mutex::new(VeilOsStore::load_or_new(None))))
        .clone()
}

/// Canonical signing digest for a VeilOS `HoloBoundaryAnchor` submission.
pub fn anchor_signing_digest(
    anchor_bytes: &[u8; HOLO_BOUNDARY_WIRE_LEN],
    created_unix: u64,
    label: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(CTX_ANCHOR_DIGEST);
    h.update(anchor_bytes);
    h.update(&created_unix.to_le_bytes());
    let lb = label.as_bytes();
    h.update(&(lb.len() as u32).to_le_bytes());
    h.update(lb);
    *h.finalize().as_bytes()
}

/// Deterministic 32-byte anchor ID derived from canonical 80B anchor bytes and owner public key.
pub fn compute_anchor_id(
    anchor_bytes: &[u8; HOLO_BOUNDARY_WIRE_LEN],
    owner_pubkey: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(CTX_ANCHOR_ID);
    h.update(anchor_bytes);
    h.update(&(owner_pubkey.len() as u32).to_le_bytes());
    h.update(owner_pubkey);
    *h.finalize().as_bytes()
}

/// Canonical signing digest for a VeilOS `VeyFS` share grant/revoke action.
pub fn share_signing_digest(
    owner: &str,
    folder: &str,
    grantee: &str,
    action: &str,
    nonce: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(CTX_SHARE_DIGEST);
    for part in [owner.as_bytes(), folder.as_bytes(), grantee.as_bytes(), action.as_bytes()] {
        h.update(&(part.len() as u32).to_le_bytes());
        h.update(part);
    }
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAnchor {
    pub anchor_id: String,
    pub anchor_hex: String,
    pub boundary_root: String,
    pub dedup_tag: String,
    pub bulk_len: u64,
    pub block_count: u32,
    pub owner_pubkey_hex: String,
    pub signature_hex: String,
    pub label: String,
    pub content_kind: String,
    pub created_unix: u64,
    pub recorded_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredShare {
    pub owner: String,
    pub folder: String,
    pub grantee: String,
    pub nonce: u64,
    pub owner_pubkey_hex: String,
    pub signature_hex: String,
    pub recorded_height: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedRegistry {
    #[serde(default)]
    anchors: BTreeMap<String, StoredAnchor>,
    #[serde(default)]
    shares: BTreeMap<String, StoredShare>,
    #[serde(default)]
    share_nonces: BTreeMap<String, u64>,
    #[serde(default)]
    owner_pubkeys: BTreeMap<String, String>,
    #[serde(default)]
    domains: Vec<VeyDomainRecord>,
    #[serde(default)]
    domain_heights: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBlobMeta {
    pub id: String,
    pub owner_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub kind: String,
    pub anchor_hash: String,
    pub iv_hex: String,
    pub shard_count: u32,
    pub stored_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredBlobBundle {
    #[serde(flatten)]
    meta: StoredBlobMeta,
    ciphertext_b64: String,
}

#[derive(Debug, Deserialize)]
struct BlobPostReq {
    owner_id: String,
    filename: String,
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    anchor_hash: String,
    iv_hex: String,
    ciphertext_b64: String,
    #[serde(default)]
    shard_count: u32,
}

/// Persistent, ML-DSA-65 verified store for VeilOS anchors, VeyFS shares, `.vey` domains, and encrypted holographic blobs.
pub struct VeilOsStore {
    path: Option<PathBuf>,
    blobs_dir: Option<PathBuf>,
    pub anchors: BTreeMap<String, StoredAnchor>,
    pub shares: BTreeMap<String, StoredShare>,
    share_nonces: BTreeMap<String, u64>,
    owner_pubkeys: BTreeMap<String, String>,
    pub domains: DomainRegistry,
    domain_records: BTreeMap<String, VeyDomainRecord>,
    domain_heights: BTreeMap<String, u64>,
    pub blobs: BTreeMap<String, StoredBlobMeta>,
    mem_blobs: BTreeMap<String, StoredBlobBundle>,
}

impl VeilOsStore {
    pub fn load_or_new(path: Option<PathBuf>) -> Self {
        let blobs_dir = path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.join("veilos-blobs")));
        let mut store = Self {
            path: path.clone(),
            blobs_dir: blobs_dir.clone(),
            anchors: BTreeMap::new(),
            shares: BTreeMap::new(),
            share_nonces: BTreeMap::new(),
            owner_pubkeys: BTreeMap::new(),
            domains: DomainRegistry::new(),
            domain_records: BTreeMap::new(),
            domain_heights: BTreeMap::new(),
            blobs: BTreeMap::new(),
            mem_blobs: BTreeMap::new(),
        };
        if let Some(ref bdir) = blobs_dir {
            if let Ok(entries) = std::fs::read_dir(bdir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let Some(s) = fname.to_str() else { continue };
                    let Some(id) = s.strip_suffix(".meta.json") else { continue };
                    if !is_valid_blob_id(id) {
                        continue;
                    }
                    if let Ok(raw) = std::fs::read_to_string(entry.path()) {
                        if let Ok(meta) = serde_json::from_str::<StoredBlobMeta>(&raw) {
                            if meta.id == id {
                                store.blobs.insert(meta.id.clone(), meta);
                            }
                        }
                    }
                }
            }
        }
        if let Some(p) = path {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(disk) = serde_json::from_str::<PersistedRegistry>(&raw) {
                    store.anchors = disk.anchors;
                    store.shares = disk.shares;
                    store.share_nonces = disk.share_nonces;
                    store.owner_pubkeys = disk.owner_pubkeys;
                    store.domain_heights = disk.domain_heights;
                    for rec in disk.domains {
                        let name = rec.name.as_str().to_string();
                        if store.domains.register(rec.clone()).is_ok() {
                            store.domain_records.insert(name, rec);
                        }
                    }
                }
            }
        }
        store
    }

    fn persist(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
        let disk = PersistedRegistry {
            anchors: self.anchors.clone(),
            shares: self.shares.clone(),
            share_nonces: self.share_nonces.clone(),
            owner_pubkeys: self.owner_pubkeys.clone(),
            domains: self.domain_records.values().cloned().collect(),
            domain_heights: self.domain_heights.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| format!("serialize: {e}"))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
        std::fs::rename(&tmp, p).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct AnchorPostReq {
    anchor_hex: String,
    #[serde(alias = "pubkey", alias = "pubkey_hex", alias = "owner_pubkey")]
    owner_pubkey_hex: String,
    #[serde(alias = "signature")]
    signature_hex: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    content_kind: String,
    #[serde(default)]
    created_unix: u64,
}

#[derive(Debug, Deserialize)]
struct SharePostReq {
    owner: String,
    folder: String,
    grantee: String,
    action: String,
    #[serde(default = "default_nonce")]
    nonce: u64,
    #[serde(alias = "pubkey", alias = "owner_pubkey_hex")]
    pubkey_hex: String,
    #[serde(alias = "signature")]
    signature_hex: String,
}

fn default_nonce() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
struct DomainPostReq {
    name: String,
    #[serde(alias = "pubkey", alias = "pubkey_hex", alias = "owner_pubkey")]
    owner_pubkey_hex: String,
    content_kind: ContentKind,
    anchor_hex: String,
    version: u64,
    updated_unix: u64,
    ttl_secs: u32,
    #[serde(alias = "signature")]
    signature_hex: String,
}

fn valid_vey_address(addr: &str) -> bool {
    let a = addr.trim();
    if a.len() < 8 || a.len() > MAX_ADDR_LEN {
        return false;
    }
    if !a.starts_with("vey1") {
        return false;
    }
    a.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_'))
}

fn valid_folder_path(folder: &str) -> bool {
    if folder.is_empty() || folder.len() > MAX_FOLDER_LEN || !folder.starts_with('/') {
        return false;
    }
    if folder.contains("..") || folder.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    true
}

fn decode_hex_bytes(s: &str, field: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    hex::decode(trimmed).map_err(|_| format!("invalid hex in '{field}'"))
}

fn decode_anchor80(hex_str: &str) -> Result<(HoloBoundaryAnchor, [u8; HOLO_BOUNDARY_WIRE_LEN]), String> {
    let raw = decode_hex_bytes(hex_str, "anchor_hex")?;
    let arr: [u8; HOLO_BOUNDARY_WIRE_LEN] = raw
        .try_into()
        .map_err(|_| format!("anchor_hex must decode to exactly {HOLO_BOUNDARY_WIRE_LEN} bytes"))?;
    let anchor = HoloBoundaryAnchor::from_bytes(&arr)
        .map_err(|e| format!("invalid HoloBoundaryAnchor: {e}"))?;
    Ok((anchor, arr))
}

/// Snapshot of live chain metadata needed by VeilOS RPC responses.
pub struct ChainMeta {
    pub height: u64,
    pub chain_id: String,
    pub genesis_hash: String,
    pub holography_enabled: bool,
    pub reward_address: Option<String>,
}

fn snapshot_meta(node: &Shared) -> ChainMeta {
    let g = node.lock().unwrap();
    let c = &g.chain;
    ChainMeta {
        height: c.height(),
        chain_id: c.genesis.chain_id.clone(),
        genesis_hash: to_hex(&c.genesis_hash),
        holography_enabled: crate::holo::store().is_some(),
        reward_address: configured_reward_address(),
    }
}

/// Main HTTP router for `/api/veilos/*` called from `pownode::api`.
pub fn api(node: &Shared, req: &Request) -> Response {
    let meta = snapshot_meta(node);
    let store = global_store();
    handle_with_store(&store, &meta, req)
}

/// Core testable handler decoupled from the global node lock.
pub fn handle_with_store(
    store_arc: &Arc<Mutex<VeilOsStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }

    let path = req.path.trim_end_matches('/');

    match (req.method.as_str(), path) {
        ("GET", "/api/veilos/status") => {
            let st = store_arc.lock().unwrap();
            let reward_mode = if meta.reward_address.is_some() {
                "operator_address"
            } else {
                "public_protocol_treasury"
            };
            Response::json(&json!({
                "ok": true,
                "height": meta.height,
                "chain_id": meta.chain_id,
                "genesis_hash": meta.genesis_hash,
                "holography_enabled": meta.holography_enabled,
                "veilos_rpc_enabled": true,
                "anchors_count": st.anchors.len(),
                "domains_count": st.domains.len(),
                "shares_count": st.shares.len(),
                "blobs_count": st.blobs.len(),
                "node_version": VEILOS_NODE_VERSION,
                "mesh_version": MESH_VERSION,
                "reward_mode": reward_mode,
                "reward_address": meta.reward_address,
                "verification": "ML-DSA-65 (FIPS 204)"
            }))
        }

        ("POST", "/api/veilos/anchor") => handle_post_anchor(store_arc, meta, req),

        ("GET", "/api/veilos/anchors") => {
            let st = store_arc.lock().unwrap();
            let list: Vec<&StoredAnchor> = st.anchors.values().take(100).collect();
            Response::json(&json!({
                "ok": true,
                "count": st.anchors.len(),
                "height": meta.height,
                "anchors": list
            }))
        }

        ("GET", "/api/veilos/shares") => handle_get_shares(store_arc, meta, req),

        ("POST", "/api/veilos/share") => handle_post_share(store_arc, meta, req),

        ("POST", "/api/veilos/domain") => handle_post_domain(store_arc, meta, req),

        ("POST", "/api/veilos/blob") => handle_post_blob(store_arc, req),

        ("GET", "/api/veilos/blobs") => handle_list_blobs(store_arc, req),

        ("GET", p) if p.starts_with("/api/veilos/blob/") => {
            let id = p.trim_start_matches("/api/veilos/blob/").trim();
            handle_get_blob(store_arc, id)
        }

        ("DELETE", p) if p.starts_with("/api/veilos/blob/") => {
            let id = p.trim_start_matches("/api/veilos/blob/").trim();
            handle_delete_blob(store_arc, id, req)
        }

        ("GET", "/api/veilos/domains") => {
            let st = store_arc.lock().unwrap();
            let list: Vec<Value> = st
                .domain_records
                .values()
                .map(|r| {
                    let h = st.domain_heights.get(r.name.as_str()).copied().unwrap_or(meta.height);
                    domain_record_json(r, h)
                })
                .collect();
            Response::json(&json!({
                "ok": true,
                "count": list.len(),
                "height": meta.height,
                "domains": list
            }))
        }

        ("GET", p) if p.starts_with("/api/veilos/anchor/") => {
            let id = p.trim_start_matches("/api/veilos/anchor/").trim();
            let st = store_arc.lock().unwrap();
            match st.anchors.get(id) {
                Some(a) => Response::json(&json!({
                    "ok": true,
                    "found": true,
                    "anchor": a,
                    "height": meta.height,
                    "verified_ml_dsa_65": true
                })),
                None => Response::error(404, "anchor not found"),
            }
        }

        ("GET", p) if p.starts_with("/api/veilos/domain/") => {
            let raw_name = p.trim_start_matches("/api/veilos/domain/").trim();
            let name = match VeyDomainName::parse(raw_name) {
                Ok(n) => n,
                Err(e) => return Response::error(400, &format!("invalid .vey domain: {e}")),
            };
            let st = store_arc.lock().unwrap();
            match st.domains.resolve(name.as_str()) {
                Some(rec) => {
                    let rec_h = st
                        .domain_heights
                        .get(rec.name.as_str())
                        .copied()
                        .unwrap_or(meta.height);
                    let mut v = domain_record_json(rec, rec_h);
                    v["ok"] = json!(true);
                    v["found"] = json!(true);
                    v["height"] = json!(meta.height);
                    v["verified_ml_dsa_65"] = json!(true);
                    Response::json(&v)
                }
                None => Response::bytes(
                    404,
                    "application/json",
                    serde_json::to_vec(&json!({
                        "ok": false,
                        "found": false,
                        "name": name.as_str(),
                        "height": meta.height,
                        "error": "domain not registered"
                    }))
                    .unwrap_or_default(),
                ),
            }
        }

        _ => Response::error(404, "unknown /api/veilos route"),
    }
}

fn handle_post_anchor(
    store_arc: &Arc<Mutex<VeilOsStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let body: AnchorPostReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return Response::error(400, &format!("invalid anchor JSON: {e}")),
    };
    if body.label.len() > MAX_LABEL_LEN {
        return Response::error(400, "label exceeds 128 bytes");
    }
    let (anchor, anchor_bytes) = match decode_anchor80(&body.anchor_hex) {
        Ok(a) => a,
        Err(e) => return Response::error(400, &e),
    };
    let pubkey = match decode_hex_bytes(&body.owner_pubkey_hex, "owner_pubkey_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };
    let sig = match decode_hex_bytes(&body.signature_hex, "signature_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };
    let digest = anchor_signing_digest(&anchor_bytes, body.created_unix, &body.label);
    if !verify_ml_dsa_65_with_context(&pubkey, &digest, &sig, ANCHOR_SIGN_CONTEXT) {
        return Response::error(403, "invalid ML-DSA-65 signature over HoloBoundaryAnchor");
    }

    let anchor_id = to_hex(&compute_anchor_id(&anchor_bytes, &pubkey));
    let boundary_root = to_hex(&anchor.boundary_root);
    let dedup_tag = to_hex(&anchor.dedup_tag);

    let stored = StoredAnchor {
        anchor_id: anchor_id.clone(),
        anchor_hex: to_hex(&anchor_bytes),
        boundary_root: boundary_root.clone(),
        dedup_tag: dedup_tag.clone(),
        bulk_len: anchor.bulk_len,
        block_count: anchor.block_count,
        owner_pubkey_hex: to_hex(&pubkey),
        signature_hex: to_hex(&sig),
        label: body.label,
        content_kind: if body.content_kind.is_empty() {
            "Capsule".to_string()
        } else {
            body.content_kind
        },
        created_unix: body.created_unix,
        recorded_height: meta.height,
    };

    let mut st = store_arc.lock().unwrap();
    if st.anchors.len() >= MAX_ANCHORS && !st.anchors.contains_key(&anchor_id) {
        return Response::error(507, "anchor registry capacity reached");
    }
    st.anchors.insert(anchor_id.clone(), stored);
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist anchor: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "anchor_id": anchor_id,
        "boundary_root": boundary_root,
        "dedup_tag": dedup_tag,
        "bulk_len": anchor.bulk_len,
        "block_count": anchor.block_count,
        "height": meta.height,
        "verified_ml_dsa_65": true,
        "storage_tier": "on-node-verified-ml-dsa-65"
    }))
}

fn handle_get_shares(
    store_arc: &Arc<Mutex<VeilOsStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let st = store_arc.lock().unwrap();
    let address = req.query.get("address").map(|s| s.trim()).filter(|s| !s.is_empty());
    let folder_filter = req.query.get("folder").map(|s| s.trim()).filter(|s| !s.is_empty());

    if let Some(addr) = address {
        if !valid_vey_address(addr) {
            return Response::error(400, "invalid vey1 address");
        }
        let shared_by_me: Vec<&StoredShare> = st
            .shares
            .values()
            .filter(|s| {
                s.owner.eq_ignore_ascii_case(addr)
                    && folder_filter.map(|f| s.folder == f).unwrap_or(true)
            })
            .collect();
        let shared_with_me: Vec<&StoredShare> = st
            .shares
            .values()
            .filter(|s| {
                s.grantee.eq_ignore_ascii_case(addr)
                    && folder_filter.map(|f| s.folder == f).unwrap_or(true)
            })
            .collect();
        Response::json(&json!({
            "ok": true,
            "address": addr,
            "height": meta.height,
            "verified_ml_dsa_65": true,
            "shared_by_me": shared_by_me,
            "shared_with_me": shared_with_me,
            "count": shared_by_me.len() + shared_with_me.len()
        }))
    } else {
        Response::json(&json!({
            "ok": true,
            "height": meta.height,
            "total_active_shares": st.shares.len(),
            "verified_ml_dsa_65": true
        }))
    }
}

fn handle_post_share(
    store_arc: &Arc<Mutex<VeilOsStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let body: SharePostReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return Response::error(400, &format!("invalid share JSON: {e}")),
    };
    let owner = body.owner.trim();
    let grantee = body.grantee.trim();
    let folder = body.folder.trim();
    let action = body.action.trim().to_ascii_lowercase();

    if !valid_vey_address(owner) {
        return Response::error(400, "invalid owner vey1 address");
    }
    if !valid_vey_address(grantee) {
        return Response::error(400, "invalid grantee vey1 address");
    }
    if owner.eq_ignore_ascii_case(grantee) {
        return Response::error(400, "owner and grantee must differ");
    }
    if !valid_folder_path(folder) {
        return Response::error(400, "invalid folder path (must start with '/' and omit '..')");
    }
    if action != "grant" && action != "revoke" {
        return Response::error(400, "action must be 'grant' or 'revoke'");
    }
    if body.nonce == 0 {
        return Response::error(400, "nonce must be >= 1");
    }

    let pubkey = match decode_hex_bytes(&body.pubkey_hex, "pubkey_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };
    let sig = match decode_hex_bytes(&body.signature_hex, "signature_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };

    let digest = share_signing_digest(owner, folder, grantee, &action, body.nonce);
    if !verify_ml_dsa_65_with_context(&pubkey, &digest, &sig, SHARE_SIGN_CONTEXT) {
        return Response::error(403, "invalid ML-DSA-65 signature over VeyFS share request");
    }

    let pubkey_hex = to_hex(&pubkey);
    let owner_key = owner.to_ascii_lowercase();
    let share_key = format!("{}|{}|{}", owner_key, folder, grantee.to_ascii_lowercase());

    let mut st = store_arc.lock().unwrap();

    if let Some(bound_pk) = st.owner_pubkeys.get(&owner_key) {
        if bound_pk != &pubkey_hex {
            return Response::error(403, "owner pubkey does not match bound ML-DSA-65 key");
        }
    }
    if let Some(&last_nonce) = st.share_nonces.get(&share_key) {
        if body.nonce <= last_nonce {
            return Response::error(409, "share nonce must be strictly greater than previous nonce");
        }
    }

    st.owner_pubkeys.entry(owner_key).or_insert_with(|| pubkey_hex.clone());
    st.share_nonces.insert(share_key.clone(), body.nonce);

    if action == "grant" {
        if st.shares.len() >= MAX_SHARES && !st.shares.contains_key(&share_key) {
            return Response::error(507, "share registry capacity reached");
        }
        st.shares.insert(
            share_key,
            StoredShare {
                owner: owner.to_string(),
                folder: folder.to_string(),
                grantee: grantee.to_string(),
                nonce: body.nonce,
                owner_pubkey_hex: pubkey_hex,
                signature_hex: to_hex(&sig),
                recorded_height: meta.height,
            },
        );
    } else {
        st.shares.remove(&share_key);
    }

    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist share: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "action": action,
        "owner": owner,
        "folder": folder,
        "grantee": grantee,
        "nonce": body.nonce,
        "height": meta.height,
        "verified_ml_dsa_65": true,
        "storage_tier": "on-node-verified-ml-dsa-65"
    }))
}

fn handle_post_domain(
    store_arc: &Arc<Mutex<VeilOsStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let body: DomainPostReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return Response::error(400, &format!("invalid domain JSON: {e}")),
    };
    let name = match VeyDomainName::parse(&body.name) {
        Ok(n) => n,
        Err(e) => return Response::error(400, &format!("invalid .vey domain: {e}")),
    };
    let (anchor, _) = match decode_anchor80(&body.anchor_hex) {
        Ok(a) => a,
        Err(e) => return Response::error(400, &e),
    };
    let owner_pubkey = match decode_hex_bytes(&body.owner_pubkey_hex, "owner_pubkey_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };
    let signature = match decode_hex_bytes(&body.signature_hex, "signature_hex") {
        Ok(b) => b,
        Err(e) => return Response::error(400, &e),
    };

    let record = VeyDomainRecord {
        name: name.clone(),
        owner_pubkey,
        content_kind: body.content_kind,
        anchor: anchor.clone(),
        version: body.version,
        updated_unix: body.updated_unix,
        ttl_secs: body.ttl_secs,
        signature,
    };

    if let Err(e) = record.verify() {
        return Response::error(403, &format!("ML-DSA-65 domain verification failed: {e}"));
    }

    let mut st = store_arc.lock().unwrap();
    let is_existing = st.domains.resolve(name.as_str()).is_some();
    let action = if is_existing {
        if let Err(e) = st.domains.update_record(record.clone()) {
            return Response::error(403, &format!("domain update rejected: {e}"));
        }
        "updated"
    } else {
        if st.domains.len() >= MAX_DOMAINS {
            return Response::error(507, "domain registry capacity reached");
        }
        if let Err(e) = st.domains.register(record.clone()) {
            return Response::error(400, &format!("domain registration rejected: {e}"));
        }
        "registered"
    };

    let key = name.as_str().to_string();
    st.domain_records.insert(key.clone(), record);
    st.domain_heights.insert(key, meta.height);
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist domain: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "action": action,
        "name": name.as_str(),
        "version": body.version,
        "content_kind": body.content_kind,
        "boundary_root": to_hex(&anchor.boundary_root),
        "anchor_hex": to_hex(&anchor.to_bytes()),
        "height": meta.height,
        "verified_ml_dsa_65": true,
        "storage_tier": "on-node-verified-ml-dsa-65"
    }))
}

fn domain_record_json(rec: &VeyDomainRecord, recorded_height: u64) -> Value {
    let anchor_bytes = rec.anchor.to_bytes();
    json!({
        "name": rec.name.as_str(),
        "owner_pubkey_hex": to_hex(&rec.owner_pubkey),
        "content_kind": rec.content_kind,
        "anchor_hex": to_hex(&anchor_bytes),
        "boundary_root": to_hex(&rec.anchor.boundary_root),
        "dedup_tag": to_hex(&rec.anchor.dedup_tag),
        "bulk_len": rec.anchor.bulk_len,
        "block_count": rec.anchor.block_count,
        "version": rec.version,
        "updated_unix": rec.updated_unix,
        "ttl_secs": rec.ttl_secs,
        "signature_hex": to_hex(&rec.signature),
        "recorded_height": recorded_height
    })
}


// ---------------------------------------------------------------------------
// Hybrid P2P Peer Discovery & WebRTC Signaling (/api/mesh/peers, /api/mesh/signal)
// ---------------------------------------------------------------------------

/// Normalized peer record returned by `GET /api/mesh/peers`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeshPeerInfo {
    pub addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wss: Option<String>,
    pub up: bool,
    pub height: u64,
}

/// One queued WebRTC SDP/ICE signaling envelope (ephemeral, 60s TTL, in-memory only).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignalEnvelope {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub payload: Value,
    pub created_unix: u64,
}

#[derive(Debug, Deserialize)]
struct SignalPostReq {
    from: String,
    to: String,
    kind: String,
    payload: Value,
}

/// Bounded in-memory WebRTC signaling mailbox (zero disk writes, zero private keys).
#[derive(Default)]
pub struct SignalMailbox {
    queues: BTreeMap<String, VecDeque<SignalEnvelope>>,
}

impl SignalMailbox {
    /// Remove all entries older than `SIGNAL_TTL_SECS`.
    pub fn prune(&mut self, now_secs: u64) {
        self.queues.retain(|_, q| {
            while let Some(front) = q.front() {
                if now_secs.saturating_sub(front.created_unix) >= SIGNAL_TTL_SECS {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    pub fn active_peer_count(&self) -> usize {
        self.queues.len()
    }

    pub fn enqueue(&mut self, env: SignalEnvelope, now_secs: u64) -> Result<(), &'static str> {
        self.prune(now_secs);
        if !self.queues.contains_key(&env.to) && self.queues.len() >= MAX_SIGNAL_PEERS {
            return Err("signaling mailbox capacity reached");
        }
        let q = self.queues.entry(env.to.clone()).or_default();
        if q.len() >= MAX_SIGNALS_PER_PEER {
            q.pop_front();
        }
        q.push_back(env);
        Ok(())
    }

    pub fn drain(&mut self, peer_id: &str, now_secs: u64) -> Vec<SignalEnvelope> {
        self.prune(now_secs);
        self.queues
            .remove(peer_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn valid_peer_id(id: &str) -> bool {
    let s = id.trim();
    !s.is_empty()
        && s.len() <= MAX_PEER_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn derive_https_origin(addr: &str) -> Option<String> {
    let a = addr.trim();
    if a.is_empty() || a.starts_with("nat://") || a.starts_with("pq://") || a.contains("example") {
        return None;
    }
    let rest = if let Some(r) = a.strip_prefix("https://") {
        r
    } else if let Some(r) = a.strip_prefix("wss://") {
        r
    } else {
        return None;
    };
    let host = rest.split('/').next().unwrap_or("").trim();
    if host.is_empty() || host.contains(".trycloudflare.com") {
        return None;
    }
    Some(format!("https://{host}"))
}

fn derive_wss_url(addr: &str) -> Option<String> {
    let a = addr.trim();
    if a.starts_with("wss://") || a.starts_with("ws://") {
        return Some(a.to_string());
    }
    derive_https_origin(a).map(|h| format!("wss://{}/p2p/ws", h.trim_start_matches("https://")))
}

fn collect_mesh_peers(net: &Arc<Net>, self_height: u64) -> Vec<MeshPeerInfo> {
    let mut by_addr: BTreeMap<String, MeshPeerInfo> = BTreeMap::new();

    let self_addr = net.me();
    if !self_addr.is_empty() && !self_addr.starts_with("nat://") {
        by_addr.insert(
            self_addr.clone(),
            MeshPeerInfo {
                https: derive_https_origin(&self_addr),
                wss: derive_wss_url(&self_addr),
                addr: self_addr,
                up: true,
                height: self_height,
            },
        );
    }

    if let Ok(peers) = net.peers.lock() {
        for p in peers.values().take(128) {
            if !p.up && !p.outbound && !p.inbound {
                continue;
            }
            let addr = p.addr.trim().to_string();
            if addr.is_empty() {
                continue;
            }
            let rec = MeshPeerInfo {
                https: derive_https_origin(&addr),
                wss: derive_wss_url(&addr),
                addr: addr.clone(),
                up: p.up,
                height: p.height,
            };
            by_addr
                .entry(addr)
                .and_modify(|e| {
                    e.up |= rec.up;
                    if rec.height > e.height {
                        e.height = rec.height;
                    }
                })
                .or_insert(rec);
        }
    }

    if let Ok(ads) = net.ads.lock() {
        for ad in ads.values().take(128) {
            let addr = ad.addr.trim().to_string();
            if addr.is_empty() {
                continue;
            }
            by_addr.entry(addr.clone()).or_insert_with(|| MeshPeerInfo {
                https: derive_https_origin(&addr),
                wss: derive_wss_url(&addr),
                addr,
                up: true,
                height: 0,
            });
        }
    }

    by_addr.into_values().take(64).collect()
}

/// Main HTTP router for `/api/mesh/*` called from `pownode::api`.
pub fn mesh_api(node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let meta = snapshot_meta(node);
    let peers = collect_mesh_peers(net, meta.height);
    let mailbox = global_signal_mailbox();
    handle_mesh_with_mailbox(&mailbox, &meta, &peers, req, unix_now_secs())
}

/// Testable handler for `/api/mesh/peers` and `/api/mesh/signal`.
pub fn handle_mesh_with_mailbox(
    mailbox: &Arc<Mutex<SignalMailbox>>,
    meta: &ChainMeta,
    peers: &[MeshPeerInfo],
    req: &Request,
    now_secs: u64,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }

    let path = req.path.trim_end_matches('/');

    match (req.method.as_str(), path) {
        ("GET", "/api/mesh/peers") => {
            let active_signal_peers = {
                let mut mb = mailbox.lock().unwrap();
                mb.prune(now_secs);
                mb.active_peer_count()
            };
            Response::json(&json!({
                "ok": true,
                "mesh_version": MESH_VERSION,
                "node_version": VEILOS_NODE_VERSION,
                "chain_id": meta.chain_id,
                "genesis_hash": meta.genesis_hash,
                "height": meta.height,
                "loading": false,
                "signaling_enabled": true,
                "signal_ttl_secs": SIGNAL_TTL_SECS,
                "active_signal_peers": active_signal_peers,
                "peer_count": peers.len(),
                "peers": peers
            }))
        }

        ("POST", "/api/mesh/signal") => {
            if req.body.len() > MAX_SIGNAL_PAYLOAD_BYTES {
                return Response::error(413, "signaling payload exceeds 16 KiB limit");
            }
            let body: SignalPostReq = match serde_json::from_slice(&req.body) {
                Ok(b) => b,
                Err(e) => return Response::error(400, &format!("invalid signal JSON: {e}")),
            };
            let from = body.from.trim().to_string();
            let to = body.to.trim().to_string();
            let kind = body.kind.trim().to_ascii_lowercase();
            if !valid_peer_id(&from) || !valid_peer_id(&to) {
                return Response::error(400, "invalid peer_id (1..=64 ASCII [a-zA-Z0-9._-])");
            }
            if from == to {
                return Response::error(400, "from and to peer_id must differ");
            }
            if !matches!(kind.as_str(), "offer" | "answer" | "ice" | "ping") {
                return Response::error(400, "kind must be offer, answer, ice, or ping");
            }
            let env = SignalEnvelope {
                from,
                to: to.clone(),
                kind,
                payload: body.payload,
                created_unix: now_secs,
            };
            let mut mb = mailbox.lock().unwrap();
            match mb.enqueue(env, now_secs) {
                Ok(()) => Response::json(&json!({
                    "ok": true,
                    "queued": true,
                    "to": to,
                    "ttl_secs": SIGNAL_TTL_SECS
                })),
                Err(e) => Response::error(503, e),
            }
        }

        ("GET", "/api/mesh/signal") => {
            let peer_id = match req.query.get("peer_id").map(|s| s.trim()) {
                Some(id) if valid_peer_id(id) => id,
                _ => return Response::error(400, "missing or invalid peer_id query parameter"),
            };
            let mut mb = mailbox.lock().unwrap();
            let messages = mb.drain(peer_id, now_secs);
            Response::json(&json!({
                "ok": true,
                "peer_id": peer_id,
                "count": messages.len(),
                "messages": messages,
                "ttl_secs": SIGNAL_TTL_SECS
            }))
        }

        _ => Response::error(404, "unknown /api/mesh endpoint"),
    }
}


fn is_valid_blob_id(id: &str) -> bool {
    id.len() >= 16
        && id.len() <= 64
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_owner_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OWNER_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn is_valid_hex_str(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.len() % 2 == 0
        && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_b64_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn handle_post_blob(store_arc: &Arc<Mutex<VeilOsStore>>, req: &Request) -> Response {
    let body: BlobPostReq = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(e) => return Response::error(400, &format!("invalid blob JSON: {e}")),
    };
    let owner_id = body.owner_id.trim().to_string();
    if !is_valid_owner_id(&owner_id) {
        return Response::error(400, "invalid owner_id");
    }
    let filename = body.filename.trim().to_string();
    if filename.is_empty() || filename.len() > MAX_FILENAME_LEN {
        return Response::error(400, "invalid filename (1..=256 bytes)");
    }
    let mime_type = if body.mime_type.trim().is_empty() {
        "application/octet-stream".to_string()
    } else if body.mime_type.len() > MAX_MIME_LEN {
        return Response::error(400, "mime_type exceeds 128 bytes");
    } else {
        body.mime_type.trim().to_string()
    };
    let kind = if body.kind.trim().is_empty() {
        "file".to_string()
    } else if body.kind.len() > MAX_KIND_LEN {
        return Response::error(400, "kind exceeds 32 bytes");
    } else {
        body.kind.trim().to_string()
    };
    let iv_hex = body.iv_hex.trim().to_ascii_lowercase();
    if !is_valid_hex_str(&iv_hex, 64) {
        return Response::error(400, "invalid iv_hex");
    }
    let anchor_hash = body.anchor_hash.trim().to_ascii_lowercase();
    if !anchor_hash.is_empty() && !is_valid_hex_str(&anchor_hash, 160) {
        return Response::error(400, "invalid anchor_hash");
    }
    let ciphertext_b64 = body.ciphertext_b64.trim();
    if ciphertext_b64.len() > MAX_BLOB_B64_LEN {
        return Response::error(413, "blob exceeds 25 MiB decoded limit");
    }
    if !is_valid_b64_str(ciphertext_b64) {
        return Response::error(400, "invalid base64 ciphertext_b64");
    }
    let approx_decoded = (ciphertext_b64.len() / 4) * 3;
    if approx_decoded > MAX_BLOB_DECODED_BYTES {
        return Response::error(413, "blob exceeds 25 MiB decoded limit");
    }
    let shard_count = body.shard_count.clamp(1, MAX_SHARD_COUNT);
    let stored_at_ms = now_unix_ms();
    let seq = BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let id_digest = veylon_crypto::hash::hash(
        CTX_BLOB_ID,
        &[
            owner_id.as_bytes(),
            anchor_hash.as_bytes(),
            iv_hex.as_bytes(),
            &stored_at_ms.to_le_bytes(),
            &seq.to_le_bytes(),
        ],
    );
    let id = to_hex(&id_digest)[..32].to_string();

    let meta = StoredBlobMeta {
        id: id.clone(),
        owner_id: owner_id.clone(),
        filename,
        mime_type,
        size_bytes: if body.size_bytes > 0 { body.size_bytes } else { approx_decoded as u64 },
        kind,
        anchor_hash: if anchor_hash.is_empty() { to_hex(&id_digest) } else { anchor_hash },
        iv_hex,
        shard_count,
        stored_at_ms,
    };
    let bundle = StoredBlobBundle {
        meta: meta.clone(),
        ciphertext_b64: ciphertext_b64.to_string(),
    };

    let mut st = store_arc.lock().unwrap();
    if st.blobs.len() >= MAX_TOTAL_BLOBS {
        return Response::error(429, "holographic blob capacity reached");
    }

    if let Some(ref bdir) = st.blobs_dir {
        if let Err(e) = std::fs::create_dir_all(bdir) {
            return Response::error(500, &format!("create blobs dir failed: {e}"));
        }
        let blob_path = bdir.join(format!("{id}.blob.json"));
        let blob_tmp = bdir.join(format!("{id}.blob.json.tmp"));
        let meta_path = bdir.join(format!("{id}.meta.json"));
        let meta_tmp = bdir.join(format!("{id}.meta.json.tmp"));

        let blob_bytes = match serde_json::to_vec(&bundle) {
            Ok(b) => b,
            Err(e) => return Response::error(500, &format!("serialize blob failed: {e}")),
        };
        let meta_bytes = match serde_json::to_vec(&meta) {
            Ok(b) => b,
            Err(e) => return Response::error(500, &format!("serialize meta failed: {e}")),
        };
        if let Err(e) = std::fs::write(&blob_tmp, &blob_bytes)
            .and_then(|_| std::fs::rename(&blob_tmp, &blob_path))
            .and_then(|_| std::fs::write(&meta_tmp, &meta_bytes))
            .and_then(|_| std::fs::rename(&meta_tmp, &meta_path))
        {
            let _ = std::fs::remove_file(&blob_tmp);
            let _ = std::fs::remove_file(&meta_tmp);
            return Response::error(500, &format!("persist blob failed: {e}"));
        }
    } else {
        st.mem_blobs.insert(id.clone(), bundle);
    }

    st.blobs.insert(id.clone(), meta.clone());
    Response::json(&json!({
        "ok": true,
        "id": id,
        "anchor_hash": meta.anchor_hash,
        "shards_stored": meta.shard_count,
        "stored_at_ms": meta.stored_at_ms,
    }))
}

fn handle_list_blobs(store_arc: &Arc<Mutex<VeilOsStore>>, req: &Request) -> Response {
    let owner = req.q("owner").unwrap_or("").trim();
    if !is_valid_owner_id(owner) {
        return Response::error(400, "missing or invalid owner query parameter");
    }
    let st = store_arc.lock().unwrap();
    let mut list: Vec<StoredBlobMeta> = st
        .blobs
        .values()
        .filter(|m| m.owner_id == owner)
        .cloned()
        .collect();
    list.sort_by(|a, b| b.stored_at_ms.cmp(&a.stored_at_ms).then_with(|| b.id.cmp(&a.id)));
    Response::json(&json!({
        "ok": true,
        "owner_id": owner,
        "count": list.len(),
        "blobs": list,
    }))
}

fn handle_get_blob(store_arc: &Arc<Mutex<VeilOsStore>>, id: &str) -> Response {
    if !is_valid_blob_id(id) {
        return Response::error(400, "invalid blob id (must be 16..=64 lowercase hex chars)");
    }
    let bdir_opt = {
        let st = store_arc.lock().unwrap();
        if !st.blobs.contains_key(id) {
            return Response::error(404, "blob not found");
        }
        if let Some(ref bdir) = st.blobs_dir {
            Some(bdir.clone())
        } else {
            return match st.mem_blobs.get(id) {
                Some(bundle) => Response::json(&json!({
                    "ok": true,
                    "id": bundle.meta.id,
                    "owner_id": bundle.meta.owner_id,
                    "filename": bundle.meta.filename,
                    "mime_type": bundle.meta.mime_type,
                    "size_bytes": bundle.meta.size_bytes,
                    "kind": bundle.meta.kind,
                    "anchor_hash": bundle.meta.anchor_hash,
                    "iv_hex": bundle.meta.iv_hex,
                    "shard_count": bundle.meta.shard_count,
                    "stored_at_ms": bundle.meta.stored_at_ms,
                    "ciphertext_b64": bundle.ciphertext_b64,
                })),
                None => Response::error(404, "blob not found"),
            };
        }
    };

    if let Some(bdir) = bdir_opt {
        let blob_path = bdir.join(format!("{id}.blob.json"));
        match std::fs::read(&blob_path) {
            Ok(raw) => match serde_json::from_slice::<StoredBlobBundle>(&raw) {
                Ok(bundle) => Response::json(&json!({
                    "ok": true,
                    "id": bundle.meta.id,
                    "owner_id": bundle.meta.owner_id,
                    "filename": bundle.meta.filename,
                    "mime_type": bundle.meta.mime_type,
                    "size_bytes": bundle.meta.size_bytes,
                    "kind": bundle.meta.kind,
                    "anchor_hash": bundle.meta.anchor_hash,
                    "iv_hex": bundle.meta.iv_hex,
                    "shard_count": bundle.meta.shard_count,
                    "stored_at_ms": bundle.meta.stored_at_ms,
                    "ciphertext_b64": bundle.ciphertext_b64,
                })),
                Err(_) => Response::error(500, "corrupt blob on disk"),
            },
            Err(_) => Response::error(404, "blob not found"),
        }
    } else {
        Response::error(404, "blob not found")
    }
}

fn handle_delete_blob(store_arc: &Arc<Mutex<VeilOsStore>>, id: &str, req: &Request) -> Response {
    if !is_valid_blob_id(id) {
        return Response::error(400, "invalid blob id (must be 16..=64 lowercase hex chars)");
    }
    let owner = req.q("owner").unwrap_or("").trim();
    if !is_valid_owner_id(owner) {
        return Response::error(400, "missing or invalid owner query parameter");
    }
    let mut st = store_arc.lock().unwrap();
    let Some(meta) = st.blobs.get(id) else {
        return Response::error(404, "blob not found");
    };
    if meta.owner_id != owner {
        return Response::error(403, "owner mismatch");
    }
    if let Some(ref bdir) = st.blobs_dir {
        let _ = std::fs::remove_file(bdir.join(format!("{id}.blob.json")));
        let _ = std::fs::remove_file(bdir.join(format!("{id}.meta.json")));
    } else {
        st.mem_blobs.remove(id);
    }
    st.blobs.remove(id);
    Response::json(&json!({
        "ok": true,
        "deleted": true,
        "id": id,
    }))
}


// ============================================================================
// Live Protocol Transparency, Shared P2P Market Orderbook & Dual-Hash HTLC Swaps
// ============================================================================

const MAX_MARKET_ORDERS: usize = 500;
const MAX_MARKET_SWAPS: usize = 500;
const MAX_ORACLE_TRADES: usize = 2_000;
const MAX_ORDER_ASSET_LEN: usize = 64;
const MAX_ORDER_NOTE_LEN: usize = 280;
const MAX_SIG_HEX_LEN: usize = 8_192;
const MAX_PUBKEY_HEX_LEN: usize = 4_096;
const MAX_CHAIN_LEN: usize = 32;
const MAX_MECHANISM_LEN: usize = 96;
const MAX_SWAP_TIMELOCK_SECS: u64 = 30 * 86_400;
static MARKET_SEQ: AtomicU64 = AtomicU64::new(1);

const ALLOWED_CURRENCIES: &[&str] = &[
    "VEY", "BTC", "ETH", "SOL", "POL", "MATIC", "AVAX", "BNB", "TRX", "XRP",
    "XLM", "ZEC", "NEAR", "LINK", "ARB", "OP", "BASE", "USDC", "USDT", "WBTC",
    "RLUSD", "CARD",
];

fn is_allowed_currency(c: &str) -> bool {
    ALLOWED_CURRENCIES.contains(&c)
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn default_liquidity_pool() -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    for k in [
        "VEY", "USDC", "USDT", "BTC", "ETH", "SOL", "POL", "AVAX", "BNB",
        "TRX", "XRP", "XLM", "ZEC", "NEAR", "LINK", "WBTC", "RLUSD",
    ] {
        m.insert(k.to_string(), 0.0);
    }
    m
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketOrder {
    pub id: String,
    pub side: String,
    pub listing_type: String,
    pub asset: String,
    pub price_usd: f64,
    pub quantity: f64,
    pub total_usd: f64,
    pub payment_currency: String,
    pub chain: String,
    pub owner: String,
    pub counterparty_address: String,
    pub note: String,
    pub signature: Option<String>,
    pub pubkey: Option<String>,
    pub status: String,
    pub created_unix: u64,
    pub height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketSwap {
    pub id: String,
    pub state: String, // "Open" | "Locked" | "Claimed" | "Refunded"
    pub sha256_lock: String,
    pub blake3_lock: String,
    pub base_asset: String,
    pub quote_asset: String,
    pub chain: String,
    pub mechanism: String,
    pub amount: f64,
    pub quote_amount: Option<f64>,
    pub price_usd: Option<f64>,
    pub initiator: String,
    pub counterparty: Option<String>,
    pub counterparty_address: Option<String>,
    pub order_id: Option<String>,
    pub timelock_unix: u64,
    pub created_unix: u64,
    pub claimed_unix: Option<u64>,
    pub revealed_secret_hex: Option<String>,
    pub height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleTrade {
    pub swap_id: String,
    pub base_asset: String,
    pub quote_asset: String,
    pub chain: String,
    pub amount: f64,
    pub price_usd: f64,
    pub executed_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMarketState {
    #[serde(default)]
    orders: BTreeMap<String, MarketOrder>,
    #[serde(default)]
    swaps: BTreeMap<String, MarketSwap>,
    #[serde(default = "default_liquidity_pool")]
    liquidity_pool: BTreeMap<String, f64>,
    #[serde(default)]
    trades: Vec<OracleTrade>,
}

pub struct MarketStore {
    path: Option<PathBuf>,
    pub orders: BTreeMap<String, MarketOrder>,
    pub swaps: BTreeMap<String, MarketSwap>,
    pub liquidity_pool: BTreeMap<String, f64>,
    pub trades: Vec<OracleTrade>,
}

impl MarketStore {
    pub fn load_or_new(path: Option<PathBuf>) -> Self {
        let mut store = Self {
            path: path.clone(),
            orders: BTreeMap::new(),
            swaps: BTreeMap::new(),
            liquidity_pool: default_liquidity_pool(),
            trades: Vec::new(),
        };
        if let Some(p) = path {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(disk) = serde_json::from_str::<PersistedMarketState>(&raw) {
                    store.orders = disk.orders;
                    store.swaps = disk.swaps;
                    for (k, v) in disk.liquidity_pool {
                        store.liquidity_pool.insert(k, v);
                    }
                    store.trades = disk.trades;
                }
            }
        }
        store
    }

    fn persist(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
        let disk = PersistedMarketState {
            orders: self.orders.clone(),
            swaps: self.swaps.clone(),
            liquidity_pool: self.liquidity_pool.clone(),
            trades: self.trades.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| format!("serialize: {e}"))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
        std::fs::rename(&tmp, p).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    }

    fn oracle_json(&self, now: u64) -> Value {
        let cutoff = now.saturating_sub(86_400);
        let mut trades_24h: usize = 0;
        let mut weighted_sum = 0.0_f64;
        let mut total_vol = 0.0_f64;
        for t in &self.trades {
            if t.price_usd.is_finite() && t.price_usd > 0.0 && t.amount.is_finite() && t.amount > 0.0 {
                if t.executed_unix >= cutoff {
                    trades_24h += 1;
                    weighted_sum += t.price_usd * t.amount;
                    total_vol += t.amount;
                }
            }
        }
        let last_price = self.trades.last().map(|t| t.price_usd);
        let vwap = if total_vol > 0.0 {
            Some(weighted_sum / total_vol)
        } else {
            last_price
        };
        let status = if last_price.is_some() {
            "live"
        } else {
            "price_discovery_open"
        };
        json!({
            "status": status,
            "last_price_usd": last_price,
            "vwap_usd": vwap,
            "trades_24h": trades_24h,
            "total_trades": self.trades.len(),
            "open_orders": self.orders.len()
        })
    }
}

fn global_market_store() -> Arc<Mutex<MarketStore>> {
    MARKET_STORE
        .get_or_init(|| Arc::new(Mutex::new(MarketStore::load_or_new(None))))
        .clone()
}

/// Snapshot of live chain & treasury metadata for `GET /api/protocol/transparency`.
pub struct TransparencySnapshot {
    pub network: String,
    pub genesis_hash: String,
    pub height: u64,
    pub mined_total_units: u64,
    pub treasury_address: String,
    pub treasury_balance_units: u64,
    pub active_peers: usize,
    pub holography_enabled: bool,
    pub reward_address: Option<String>,
}

fn snapshot_transparency(node: &Shared, net: &Arc<Net>) -> TransparencySnapshot {
    let g = node.lock().unwrap();
    let c = &g.chain;
    let chain_id = c.genesis.chain_id.clone();
    let (out_c, in_c, _) = net.mesh_counts();
    let active_peers = (out_c + in_c).max(net.peer_addrs().len());
    TransparencySnapshot {
        network: chain_id.clone(),
        genesis_hash: to_hex(&c.genesis_hash),
        height: c.height(),
        mined_total_units: c.state.total_mined,
        treasury_address: to_hex(&veylon_types::treasury_id(&chain_id)),
        treasury_balance_units: c.state.treasury_balance(),
        active_peers,
        holography_enabled: crate::holo::store().is_some(),
        reward_address: configured_reward_address(),
    }
}

/// Main HTTP handler for `GET /api/protocol/transparency`.
pub fn protocol_transparency_api(node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let snap = snapshot_transparency(node, net);
    let market = global_market_store();
    handle_transparency_with_store(&market, &snap, req)
}

/// Testable handler for `GET /api/protocol/transparency`.
pub fn handle_transparency_with_store(
    market_arc: &Arc<Mutex<MarketStore>>,
    snap: &TransparencySnapshot,
    req: &Request,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }
    if req.method != "GET" {
        return Response::error(405, "method not allowed");
    }
    let now = unix_now_secs();
    let st = market_arc.lock().unwrap();
    let unit = veylon_types::UNIT as f64;
    let circulating_supply_vey = (snap.mined_total_units as f64) / unit;
    let treasury_balance_vey = (snap.treasury_balance_units as f64) / unit;
    let reward_mode = if snap.reward_address.is_some() {
        "operator_address"
    } else {
        "public_protocol_treasury"
    };
    let active_swaps = st
        .swaps
        .values()
        .filter(|s| (s.state == "Open" || s.state == "Locked") && s.timelock_unix >= now)
        .count();
    let completed_swaps = st.swaps.values().filter(|s| s.state == "Claimed").count();

    Response::json(&json!({
        "ok": true,
        "network": snap.network,
        "genesis_hash": snap.genesis_hash,
        "premine": 0,
        "dev_fee": 0,
        "height": snap.height,
        "circulating_supply_vey": circulating_supply_vey,
        "mined_total_units": snap.mined_total_units,
        "max_supply_vey": veylon_types::TOTAL_SUPPLY_QVL,
        "active_peers": snap.active_peers,
        "holography_enabled": snap.holography_enabled,
        "node_version": VEILOS_NODE_VERSION,
        "treasury": {
            "address": snap.treasury_address,
            "balance_vey": treasury_balance_vey,
            "balance_units": snap.treasury_balance_units,
            "fee_split": {
                "node_rewards_pct": 60,
                "protocol_treasury_pct": 40,
                "burn_pct": 0
            },
            "reward_mode": reward_mode,
            "reward_address": snap.reward_address
        },
        "liquidity_pool": st.liquidity_pool,
        "oracle": st.oracle_json(now),
        "market_summary": {
            "open_orders": st.orders.len(),
            "active_swaps": active_swaps,
            "completed_swaps": completed_swaps,
            "total_trades": st.trades.len()
        },
        "supported_ecosystems": [
            "bitcoin", "ethereum", "solana", "polygon", "avalanche", "bnb",
            "tron", "xrpl", "stellar", "zcash", "near", "evm-l2", "veylon", "card"
        ]
    }))
}

/// Mainnet safety gate: the order book and swap records are an unsigned, off-chain notice board
/// (no escrow, no signatures). It must not accept writes on the real network. Reads stay open.
pub fn market_mainnet_gate(meta: &ChainMeta, req: &Request) -> Option<Response> {
    let write = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if write && meta.chain_id.to_ascii_lowercase().contains("mainnet") {
        return Some(Response::error(
            403,
            "The market is closed on mainnet: orders and swaps are not yet escrowed or signed on layer 1. It works on the test network (test coins, no value).",
        ));
    }
    None
}

/// Main HTTP router for `/api/market/*`.
pub fn market_api(node: &Shared, req: &Request) -> Response {
    let meta = snapshot_meta(node);
    if let Some(r) = market_mainnet_gate(&meta, req) {
        return r;
    }
    let market = global_market_store();
    handle_market_with_store(&market, &meta, req)
}

/// Testable HTTP router for `/api/market/*`.
pub fn handle_market_with_store(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }
    let path = req.path.trim_end_matches('/');
    match (req.method.as_str(), path) {
        ("GET", "/api/market/orders") => handle_get_orders(market_arc, meta, req),
        ("POST", "/api/market/order") | ("POST", "/api/market/orders") => {
            handle_post_order(market_arc, meta, req)
        }
        ("DELETE", p) if p.starts_with("/api/market/order/") => {
            let id = p.trim_start_matches("/api/market/order/").trim();
            handle_delete_order(market_arc, id, req)
        }
        ("GET", "/api/market/swaps") => handle_get_swaps(market_arc, meta, req),
        ("POST", "/api/market/swap/init") => handle_post_swap_init(market_arc, meta, req),
        ("POST", "/api/market/swap/claim") => handle_post_swap_claim(market_arc, meta, req),
        ("DELETE", p) if p.starts_with("/api/market/swap/") => {
            let id = p.trim_start_matches("/api/market/swap/").trim();
            handle_delete_swap(market_arc, id, req)
        }
        _ => Response::error(404, "unknown /api/market route"),
    }
}

fn next_market_id(prefix: &str, seed: &str) -> String {
    let seq = MARKET_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = blake3::Hasher::new();
    h.update(prefix.as_bytes());
    h.update(&unix_now_secs().to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(seed.as_bytes());
    let hex_id = to_hex(h.finalize().as_bytes());
    format!("{prefix}_{}", &hex_id[..16])
}

fn handle_get_orders(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let side_f = req.query.get("side").map(|s| s.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let asset_f = req.query.get("asset").map(|s| s.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let cur_f = req.query.get("currency").map(|s| s.as_str()).map(|s| s.trim().to_ascii_uppercase());
    let owner_f = req.query.get("owner").map(|s| s.as_str()).map(|s| s.trim().to_string());

    let st = market_arc.lock().unwrap();
    let mut list: Vec<&MarketOrder> = st
        .orders
        .values()
        .filter(|o| {
            if let Some(ref s) = side_f {
                if !s.is_empty() && o.side != *s {
                    return false;
                }
            }
            if let Some(ref a) = asset_f {
                if !a.is_empty() && !o.asset.to_ascii_lowercase().contains(a) {
                    return false;
                }
            }
            if let Some(ref c) = cur_f {
                if !c.is_empty() && o.payment_currency != *c {
                    return false;
                }
            }
            if let Some(ref ow) = owner_f {
                if !ow.is_empty() && o.owner != *ow {
                    return false;
                }
            }
            true
        })
        .collect();
    list.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then_with(|| b.id.cmp(&a.id)));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "height": meta.height,
        "count": list.len(),
        "orders": list
    }))
}

fn handle_post_order(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };

    let side = v
        .get("side")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if side != "buy" && side != "sell" {
        return Response::error(400, "side must be 'buy' or 'sell'");
    }

    let asset = v
        .get("asset")
        .and_then(|x| x.as_str())
        .unwrap_or("VEY")
        .trim()
        .to_string();
    if asset.is_empty() || asset.len() > MAX_ORDER_ASSET_LEN {
        return Response::error(400, "invalid asset (1..64 chars)");
    }

    let listing_type = v
        .get("listing_type")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "vey" | "domain" | "capsule"))
        .unwrap_or_else(|| {
            if asset.to_ascii_lowercase().ends_with(".vey") {
                "domain".to_string()
            } else if asset.to_ascii_lowercase().starts_with("capsule:") {
                "capsule".to_string()
            } else {
                "vey".to_string()
            }
        });

    let price_usd = v.get("price_usd").and_then(|x| x.as_f64()).unwrap_or(0.0);
    if !price_usd.is_finite() || price_usd <= 0.0 || price_usd > 1_000_000_000.0 {
        return Response::error(400, "price_usd must be a positive finite number");
    }

    let quantity = v.get("quantity").and_then(|x| x.as_f64()).unwrap_or(0.0);
    if !quantity.is_finite() || quantity <= 0.0 || quantity > 1_000_000_000.0 {
        return Response::error(400, "quantity must be a positive finite number");
    }

    let payment_currency = v
        .get("payment_currency")
        .and_then(|x| x.as_str())
        .unwrap_or("USDC")
        .trim()
        .to_ascii_uppercase();
    if !is_allowed_currency(&payment_currency) {
        return Response::error(400, "unsupported payment_currency");
    }

    let chain = v
        .get("chain")
        .and_then(|x| x.as_str())
        .unwrap_or("veylon")
        .trim()
        .to_ascii_lowercase();
    if chain.is_empty() || chain.len() > MAX_CHAIN_LEN {
        return Response::error(400, "invalid chain");
    }

    let owner = v
        .get("owner")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if owner.is_empty() || owner.len() > MAX_OWNER_ID_LEN {
        return Response::error(400, "owner is required (1..128 chars)");
    }

    let counterparty_address = v
        .get("counterparty_address")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if counterparty_address.len() > MAX_ADDR_LEN {
        return Response::error(400, "counterparty_address too long");
    }

    let note = v
        .get("note")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if note.len() > MAX_ORDER_NOTE_LEN {
        return Response::error(400, "note too long (max 280 chars)");
    }

    let signature = v
        .get("signature")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref s) = signature {
        if s.len() > MAX_SIG_HEX_LEN {
            return Response::error(400, "signature too long");
        }
    }

    let pubkey = v
        .get("pubkey")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref p) = pubkey {
        if p.len() > MAX_PUBKEY_HEX_LEN {
            return Response::error(400, "pubkey too long");
        }
    }

    let mut st = market_arc.lock().unwrap();
    if st.orders.len() >= MAX_MARKET_ORDERS {
        return Response::error(429, "orderbook capacity reached");
    }

    let id = next_market_id("ord", &format!("{owner}:{asset}:{side}:{price_usd}"));
    let order = MarketOrder {
        id: id.clone(),
        side,
        listing_type,
        asset,
        price_usd,
        quantity,
        total_usd: price_usd * quantity,
        payment_currency,
        chain,
        owner,
        counterparty_address,
        note,
        signature,
        pubkey,
        status: "open".to_string(),
        created_unix: unix_now_secs(),
        height: meta.height,
    };

    st.orders.insert(id, order.clone());
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist market order: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "order": order
    }))
}

fn handle_delete_order(
    market_arc: &Arc<Mutex<MarketStore>>,
    id: &str,
    req: &Request,
) -> Response {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Response::error(400, "invalid order id");
    }
    let owner = req.query.get("owner").map(|s| s.as_str()).unwrap_or("").trim();
    if owner.is_empty() {
        return Response::error(400, "owner query parameter is required");
    }

    let mut st = market_arc.lock().unwrap();
    let Some(existing) = st.orders.get(id) else {
        return Response::error(404, "order not found");
    };
    if existing.owner != owner {
        return Response::error(403, "owner mismatch");
    }
    st.orders.remove(id);
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist order deletion: {e}"));
    }
    Response::json(&json!({
        "ok": true,
        "deleted": true,
        "id": id
    }))
}

fn handle_get_swaps(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let now = unix_now_secs();
    let state_f = req.query.get("state").map(|s| s.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let chain_f = req.query.get("chain").map(|s| s.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let mut st = market_arc.lock().unwrap();
    let mut changed = false;
    for s in st.swaps.values_mut() {
        if (s.state == "Open" || s.state == "Locked") && now > s.timelock_unix {
            s.state = "Refunded".to_string();
            changed = true;
        }
    }
    if changed {
        let _ = st.persist();
    }

    let mut list: Vec<&MarketSwap> = st
        .swaps
        .values()
        .filter(|s| {
            if let Some(ref sf) = state_f {
                if !sf.is_empty() && s.state.to_ascii_lowercase() != *sf {
                    return false;
                }
            }
            if let Some(ref cf) = chain_f {
                if !cf.is_empty() && s.chain.to_ascii_lowercase() != *cf {
                    return false;
                }
            }
            true
        })
        .collect();
    list.sort_by(|a, b| b.created_unix.cmp(&a.created_unix).then_with(|| b.id.cmp(&a.id)));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "height": meta.height,
        "count": list.len(),
        "swaps": list
    }))
}

fn handle_post_swap_init(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };

    let sha256_lock = v
        .get("sha256_lock")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let blake3_lock = v
        .get("blake3_lock")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !is_hex_64(&sha256_lock) || !is_hex_64(&blake3_lock) {
        return Response::error(400, "sha256_lock and blake3_lock must be 64-char hex strings");
    }

    let base_asset = v
        .get("base_asset")
        .and_then(|x| x.as_str())
        .unwrap_or("VEY")
        .trim()
        .to_ascii_uppercase();
    if base_asset.is_empty() || base_asset.len() > 32 {
        return Response::error(400, "invalid base_asset");
    }

    let quote_asset = v
        .get("quote_asset")
        .and_then(|x| x.as_str())
        .unwrap_or("USDC")
        .trim()
        .to_ascii_uppercase();
    if !is_allowed_currency(&quote_asset) {
        return Response::error(400, "unsupported quote_asset");
    }

    let chain = v
        .get("chain")
        .and_then(|x| x.as_str())
        .unwrap_or("ethereum")
        .trim()
        .to_ascii_lowercase();
    if chain.is_empty() || chain.len() > MAX_CHAIN_LEN {
        return Response::error(400, "invalid chain");
    }

    let mechanism = v
        .get("mechanism")
        .and_then(|x| x.as_str())
        .unwrap_or("Dual-Hash SHA-256 + BLAKE3 HTLC")
        .trim()
        .to_string();
    if mechanism.is_empty() || mechanism.len() > MAX_MECHANISM_LEN {
        return Response::error(400, "invalid mechanism");
    }

    let amount = v.get("amount").and_then(|x| x.as_f64()).unwrap_or(0.0);
    if !amount.is_finite() || amount <= 0.0 || amount > 1_000_000_000.0 {
        return Response::error(400, "amount must be a positive finite number");
    }

    let quote_amount = v
        .get("quote_amount")
        .and_then(|x| x.as_f64())
        .filter(|x| x.is_finite() && *x > 0.0);
    let price_usd = v
        .get("price_usd")
        .and_then(|x| x.as_f64())
        .filter(|x| x.is_finite() && *x > 0.0);

    let initiator = v
        .get("initiator")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if initiator.is_empty() || initiator.len() > MAX_OWNER_ID_LEN {
        return Response::error(400, "initiator is required (1..128 chars)");
    }

    let counterparty = v
        .get("counterparty")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= MAX_OWNER_ID_LEN);

    let counterparty_address = v
        .get("counterparty_address")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= MAX_ADDR_LEN);

    let order_id = v
        .get("order_id")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 64);

    let now = unix_now_secs();
    let timelock_unix = v
        .get("timelock_unix")
        .and_then(|x| x.as_u64())
        .unwrap_or(now + 3600);
    if timelock_unix < now + 30 || timelock_unix > now + MAX_SWAP_TIMELOCK_SECS {
        return Response::error(400, "timelock_unix must be between 30s and 30d in the future");
    }

    let initial_state = match v.get("state").and_then(|x| x.as_str()) {
        Some("Open") => "Open".to_string(),
        _ => "Locked".to_string(),
    };

    let mut st = market_arc.lock().unwrap();
    if st.swaps.len() >= MAX_MARKET_SWAPS {
        return Response::error(429, "swap registry capacity reached");
    }

    let id = next_market_id("swp", &format!("{sha256_lock}:{blake3_lock}:{initiator}"));
    let swap = MarketSwap {
        id: id.clone(),
        state: initial_state,
        sha256_lock,
        blake3_lock,
        base_asset,
        quote_asset,
        chain,
        mechanism,
        amount,
        quote_amount,
        price_usd,
        initiator,
        counterparty,
        counterparty_address,
        order_id,
        timelock_unix,
        created_unix: now,
        claimed_unix: None,
        revealed_secret_hex: None,
        height: meta.height,
    };

    st.swaps.insert(id, swap.clone());
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist swap: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "swap": swap
    }))
}

fn handle_post_swap_claim(
    market_arc: &Arc<Mutex<MarketStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };

    let swap_id = v
        .get("swap_id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if swap_id.is_empty() || swap_id.len() > 64 {
        return Response::error(400, "swap_id is required");
    }

    let preimage: Vec<u8> = if let Some(s_hex) = v.get("secret_hex").and_then(|x| x.as_str()) {
        let trimmed = s_hex.trim();
        if trimmed.is_empty() || trimmed.len() > 1024 {
            return Response::error(400, "invalid secret_hex length");
        }
        match hex::decode(trimmed) {
            Ok(b) if !b.is_empty() => b,
            _ => return Response::error(400, "secret_hex must be valid non-empty hex"),
        }
    } else if let Some(s_txt) = v.get("secret").and_then(|x| x.as_str()) {
        if s_txt.is_empty() || s_txt.len() > 512 {
            return Response::error(400, "secret must be 1..512 bytes");
        }
        s_txt.as_bytes().to_vec()
    } else {
        return Response::error(400, "secret or secret_hex is required");
    };

    let now = unix_now_secs();
    let mut st = market_arc.lock().unwrap();
    let Some(swap) = st.swaps.get_mut(&swap_id) else {
        return Response::error(404, "swap not found");
    };

    if swap.state == "Claimed" {
        return Response::error(409, "swap already claimed");
    }
    if swap.state == "Refunded" || now > swap.timelock_unix {
        swap.state = "Refunded".to_string();
        let _ = st.persist();
        return Response::error(410, "swap timelock expired (Refunded)");
    }

    let sha256_digest = hex::encode(Sha256::digest(&preimage));
    let blake3_digest = hex::encode(blake3::hash(&preimage).as_bytes());
    if sha256_digest != swap.sha256_lock || blake3_digest != swap.blake3_lock {
        return Response::error(400, "invalid preimage: SHA-256 / BLAKE3 hashlock mismatch");
    }

    swap.state = "Claimed".to_string();
    swap.claimed_unix = Some(now);
    swap.revealed_secret_hex = Some(hex::encode(&preimage));
    let claimed_swap = swap.clone();

    // Record real executed trade in VeyOracle when a positive USD price is known
    let effective_price = claimed_swap.price_usd.or_else(|| {
        if matches!(claimed_swap.quote_asset.as_str(), "USDC" | "USDT" | "RLUSD") {
            claimed_swap.quote_amount.map(|q| q / claimed_swap.amount)
        } else {
            None
        }
    });
    if let Some(p_usd) = effective_price {
        if p_usd.is_finite() && p_usd > 0.0 {
            st.trades.push(OracleTrade {
                swap_id: claimed_swap.id.clone(),
                base_asset: claimed_swap.base_asset.clone(),
                quote_asset: claimed_swap.quote_asset.clone(),
                chain: claimed_swap.chain.clone(),
                amount: claimed_swap.amount,
                price_usd: p_usd,
                executed_unix: now,
            });
            if st.trades.len() > MAX_ORACLE_TRADES {
                let overflow = st.trades.len() - MAX_ORACLE_TRADES;
                st.trades.drain(0..overflow);
            }
        }
    }

    let oracle = st.oracle_json(now);
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist swap claim: {e}"));
    }

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "verified_sha256": sha256_digest,
        "verified_blake3": blake3_digest,
        "swap": claimed_swap,
        "oracle": oracle
    }))
}

fn handle_delete_swap(
    market_arc: &Arc<Mutex<MarketStore>>,
    id: &str,
    req: &Request,
) -> Response {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Response::error(400, "invalid swap id");
    }
    let initiator = req.query.get("initiator").map(|s| s.as_str()).unwrap_or("").trim();
    if initiator.is_empty() {
        return Response::error(400, "initiator query parameter is required");
    }
    let mut st = market_arc.lock().unwrap();
    let Some(existing) = st.swaps.get(id) else {
        return Response::error(404, "swap not found");
    };
    if existing.initiator != initiator {
        return Response::error(403, "initiator mismatch");
    }
    if existing.state == "Claimed" {
        return Response::error(409, "cannot delete a claimed swap");
    }
    st.swaps.remove(id);
    if let Err(e) = st.persist() {
        return Response::error(500, &format!("failed to persist swap deletion: {e}"));
    }
    Response::json(&json!({
        "ok": true,
        "deleted": true,
        "id": id
    }))
}


// ─────────────────────────────────────────────────────────────────────────────
// Testnet Faucet (STRICTLY Testnet-Only — ALWAYS HTTP 403 on Mainnet)
// ─────────────────────────────────────────────────────────────────────────────

const FAUCET_COOLDOWN_SECS: u64 = 600;
const FAUCET_GRANT_TVEY: f64 = 25.0;
const MAX_FAUCET_GRANTS_STORED: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaucetGrant {
    pub id: String,
    pub address: String,
    pub amount_tvey: f64,
    pub network: String,
    pub granted_unix: u64,
    pub next_eligible_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedFaucetState {
    #[serde(default)]
    grants: Vec<FaucetGrant>,
    #[serde(default)]
    last_claim_by_addr: BTreeMap<String, u64>,
    #[serde(default)]
    total_by_addr: BTreeMap<String, f64>,
}

pub struct TestnetFaucetStore {
    path: Option<PathBuf>,
    grants: Vec<FaucetGrant>,
    last_claim_by_addr: BTreeMap<String, u64>,
    total_by_addr: BTreeMap<String, f64>,
}

impl TestnetFaucetStore {
    pub fn load_or_new(path: Option<PathBuf>) -> Self {
        let mut s = Self {
            path: path.clone(),
            grants: Vec::new(),
            last_claim_by_addr: BTreeMap::new(),
            total_by_addr: BTreeMap::new(),
        };
        if let Some(p) = path {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok(disk) = serde_json::from_str::<PersistedFaucetState>(&raw) {
                    s.grants = disk.grants;
                    s.last_claim_by_addr = disk.last_claim_by_addr;
                    s.total_by_addr = disk.total_by_addr;
                }
            }
        }
        s
    }

    fn persist(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
        let disk = PersistedFaucetState {
            grants: self.grants.clone(),
            last_claim_by_addr: self.last_claim_by_addr.clone(),
            total_by_addr: self.total_by_addr.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| format!("serialize: {e}"))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
        std::fs::rename(&tmp, p).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    }
}

fn global_faucet_store() -> Arc<Mutex<TestnetFaucetStore>> {
    FAUCET_STORE
        .get_or_init(|| Arc::new(Mutex::new(TestnetFaucetStore::load_or_new(None))))
        .clone()
}

fn is_valid_faucet_address(addr: &str) -> bool {
    let a = addr.trim();
    a.starts_with("vey1")
        && a.len() >= 8
        && a.len() <= 128
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'@')
}

/// Main HTTP handler for `GET/POST /api/testnet/faucet`.
pub fn testnet_faucet_api(node: &Shared, req: &Request) -> Response {
    let chain_id = {
        let g = node.lock().unwrap();
        g.chain.genesis.chain_id.clone()
    };
    let store = global_faucet_store();
    handle_testnet_faucet_with_store(&store, &chain_id, req)
}

/// Testable handler for `GET/POST /api/testnet/faucet`.
/// Mainnet ALWAYS returns HTTP 403.
pub fn handle_testnet_faucet_with_store(
    faucet_arc: &Arc<Mutex<TestnetFaucetStore>>,
    chain_id: &str,
    req: &Request,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }
    let is_testnet = veylon_types::is_test_chain(chain_id)
        && !chain_id.to_ascii_lowercase().contains("mainnet");
    if !is_testnet {
        return Response::bytes(
            403,
            "application/json",
            serde_json::to_vec(&json!({
                "ok": false,
                "error": "Faucet is disabled on Mainnet",
                "network": chain_id
            }))
            .unwrap_or_default(),
        );
    }

    match req.method.as_str() {
        "GET" => {
            let st = faucet_arc.lock().unwrap();
            let total_tvey: f64 = st.total_by_addr.values().sum();
            Response::json(&json!({
                "ok": true,
                "enabled": true,
                "network": chain_id,
                "amount_tvey": FAUCET_GRANT_TVEY,
                "cooldown_secs": FAUCET_COOLDOWN_SECS,
                "total_grants": st.grants.len(),
                "total_tvey_granted": total_tvey,
                "note": "Testnet Faucet Ledger — free tVEY for testing only (zero monetary value)."
            }))
        }
        "POST" => {
            let body: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return Response::error(400, "invalid JSON body"),
            };
            let address = body
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if !is_valid_faucet_address(&address) {
                return Response::error(400, "invalid Veylon address (must start with vey1...)");
            }
            let now = unix_now_secs();
            let mut st = faucet_arc.lock().unwrap();
            if let Some(&last_ts) = st.last_claim_by_addr.get(&address) {
                let elapsed = now.saturating_sub(last_ts);
                if elapsed < FAUCET_COOLDOWN_SECS {
                    let retry_after = FAUCET_COOLDOWN_SECS - elapsed;
                    return Response::bytes(
                        429,
                        "application/json",
                        serde_json::to_vec(&json!({
                            "ok": false,
                            "error": format!("Rate limit: please wait {}s before claiming again", retry_after),
                            "retry_after_secs": retry_after,
                            "next_eligible_unix": last_ts + FAUCET_COOLDOWN_SECS
                        }))
                        .unwrap_or_default(),
                    );
                }
            }
            let seq = BLOB_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"Veylon/TestnetFaucet/v1:");
            hasher.update(chain_id.as_bytes());
            hasher.update(b":");
            hasher.update(address.as_bytes());
            hasher.update(&now.to_le_bytes());
            hasher.update(&seq.to_le_bytes());
            let grant_id = format!("faucet_{}", &to_hex(hasher.finalize().as_bytes())[..16]);

            let next_eligible = now + FAUCET_COOLDOWN_SECS;
            let grant = FaucetGrant {
                id: grant_id.clone(),
                address: address.clone(),
                amount_tvey: FAUCET_GRANT_TVEY,
                network: chain_id.to_string(),
                granted_unix: now,
                next_eligible_unix: next_eligible,
            };
            st.last_claim_by_addr.insert(address.clone(), now);
            let new_total = *st.total_by_addr.get(&address).unwrap_or(&0.0) + FAUCET_GRANT_TVEY;
            st.total_by_addr.insert(address.clone(), new_total);
            st.grants.push(grant.clone());
            if st.grants.len() > MAX_FAUCET_GRANTS_STORED {
                let overflow = st.grants.len() - MAX_FAUCET_GRANTS_STORED;
                st.grants.drain(0..overflow);
            }
            if let Err(e) = st.persist() {
                return Response::error(500, &format!("failed to persist faucet ledger: {e}"));
            }
            Response::json(&json!({
                "ok": true,
                "network": chain_id,
                "grant_id": grant_id,
                "address": address,
                "amount_tvey": FAUCET_GRANT_TVEY,
                "total_received_tvey": new_total,
                "cooldown_secs": FAUCET_COOLDOWN_SECS,
                "next_eligible_unix": next_eligible,
                "note": "Recorded in Testnet Faucet Ledger (free test tVEY — zero real monetary value)."
            }))
        }
        _ => Response::error(405, "method not allowed"),
    }
}


// ============================================================================
// L2 Veylon Launchpad (VeyTokens) — /api/launchpad/*
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedLaunchpadState {
    #[serde(default)]
    tokens: BTreeMap<String, veylon_capsules::launchpad::LaunchpadToken>,
    #[serde(default)]
    recent_activity: Vec<veylon_capsules::launchpad::ActivityItem>,
}

#[derive(Debug, Default)]
pub struct LaunchpadStore {
    pub tokens: BTreeMap<String, veylon_capsules::launchpad::LaunchpadToken>,
    pub recent_activity: Vec<veylon_capsules::launchpad::ActivityItem>,
    path: Option<PathBuf>,
}

impl LaunchpadStore {
    pub fn load_or_new(path: Option<PathBuf>) -> Self {
        let mut s = Self {
            tokens: BTreeMap::new(),
            recent_activity: Vec::new(),
            path: path.clone(),
        };
        if let Some(p) = path {
            if let Ok(raw) = std::fs::read(&p) {
                if let Ok(disk) = serde_json::from_slice::<PersistedLaunchpadState>(&raw) {
                    s.tokens = disk.tokens;
                    s.recent_activity = disk.recent_activity;
                }
            }
        }
        s
    }

    fn push_activity(&mut self, item: veylon_capsules::launchpad::ActivityItem) {
        self.recent_activity.insert(0, item);
        self.recent_activity.truncate(60);
    }

    fn persist(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
        let disk = PersistedLaunchpadState {
            tokens: self.tokens.clone(),
            recent_activity: self.recent_activity.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| format!("serialize: {e}"))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
        std::fs::rename(&tmp, p).map_err(|e| format!("rename: {e}"))?;
        Ok(())
    }
}

fn global_launchpad_store() -> Arc<Mutex<LaunchpadStore>> {
    LAUNCHPAD_STORE
        .get_or_init(|| Arc::new(Mutex::new(LaunchpadStore::load_or_new(None))))
        .clone()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_launchpad_id(prefix: &str, seed: &str) -> String {
    let seq = LAUNCHPAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = blake3::Hasher::new();
    h.update(prefix.as_bytes());
    h.update(&unix_now_ms().to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(seed.as_bytes());
    let hex_id = to_hex(h.finalize().as_bytes());
    format!("{prefix}_{}", &hex_id[..16])
}

fn launchpad_err_response(e: veylon_capsules::launchpad::LaunchpadError) -> Response {
    use veylon_capsules::launchpad::LaunchpadError;
    let status = match &e {
        LaunchpadError::NotFound(_) => 404,
        LaunchpadError::Unauthorized(_) | LaunchpadError::CannotDeleteTradedToken => 403,
        LaunchpadError::AntiSniperCapExceeded { .. } => 429,
        _ => 400,
    };
    Response::bytes(
        status,
        "application/json",
        serde_json::to_vec(&json!({
            "ok": false,
            "error": e.to_string(),
        }))
        .unwrap_or_default(),
    )
}

/// Main HTTP router for `/api/launchpad/*`.
pub fn launchpad_api(node: &Shared, req: &Request) -> Response {
    let meta = snapshot_meta(node);
    if let Some(r) = launchpad_mainnet_gate(&meta, req) {
        return r;
    }
    let store = global_launchpad_store();
    handle_launchpad_with_store(&store, &meta, req)
}

/// The Launchpad is a play-money ledger kept by the node: it does not move real VEY on layer 1,
/// and its requests are not signed. So on mainnet it is read-only. Buying, selling, creating,
/// minting and burning work on the test network (test coins, no value) until the trades are
/// settled by real signed layer-1 transactions (needs a QIP and the owner's written decision).
pub fn launchpad_mainnet_gate(meta: &ChainMeta, req: &Request) -> Option<Response> {
    let write = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if write && meta.chain_id.to_ascii_lowercase().contains("mainnet") {
        return Some(Response::error(
            403,
            "Launchpad trading is closed on mainnet: it is not yet settled by real layer-1 transactions. It works on the test network (test coins, no value).",
        ));
    }
    None
}

/// Testable HTTP router for `/api/launchpad/*`.
pub fn handle_launchpad_with_store(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    if req.method == "OPTIONS" {
        return Response::bytes(204, "text/plain", Vec::new());
    }
    let path = req.path.trim_end_matches('/');
    match (req.method.as_str(), path) {
        ("GET", "/api/launchpad/tokens") => handle_lp_list_tokens(store_arc, meta, req),
        ("GET", p) if p.starts_with("/api/launchpad/token/") => {
            let id = p.trim_start_matches("/api/launchpad/token/").trim();
            handle_lp_get_token(store_arc, meta, id)
        }
        ("POST", "/api/launchpad/create") => handle_lp_create(store_arc, meta, req),
        ("POST", "/api/launchpad/buy") => handle_lp_buy(store_arc, meta, req),
        ("POST", "/api/launchpad/sell") => handle_lp_sell(store_arc, meta, req),
        ("POST", "/api/launchpad/mint") => handle_lp_mint(store_arc, meta, req),
        ("POST", "/api/launchpad/burn") => handle_lp_burn(store_arc, meta, req),
        ("POST", "/api/launchpad/comment") => handle_lp_comment(store_arc, req),
        ("DELETE", p) if p.starts_with("/api/launchpad/token/") => {
            let id = p.trim_start_matches("/api/launchpad/token/").trim();
            handle_lp_delete(store_arc, id, req)
        }
        _ => Response::error(404, "unknown /api/launchpad route"),
    }
}

fn handle_lp_list_tokens(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{select_king_of_the_veil, LaunchMode, TokenSummary};

    let cat_f = req.query.get("category").map(|s| s.trim().to_ascii_lowercase());
    let q_f = req.query.get("search").map(|s| s.trim().to_ascii_lowercase());
    let mode_f = req.query.get("mode").map(|s| s.trim().to_ascii_lowercase());
    let sort_f = req
        .query
        .get("sort")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "trending".to_string());

    let now_ms = unix_now_ms();
    let st = store_arc.lock().unwrap();
    let king_id = select_king_of_the_veil(st.tokens.values());

    let mut total_volume_vey = 0.0;
    let mut total_fees_vey = 0.0;
    let mut total_node_rewards_vey = 0.0;
    let mut total_treasury_vey = 0.0;
    let mut total_trades = 0u64;
    let mut graduated_count = 0usize;

    for t in st.tokens.values() {
        total_volume_vey += t.volume_vey;
        total_fees_vey += t.total_fees_vey;
        total_node_rewards_vey += t.node_rewards_vey;
        total_treasury_vey += t.treasury_fees_vey;
        total_trades += t.trades_count;
        if t.graduated {
            graduated_count += 1;
        }
    }

    let king_summary = king_id
        .as_deref()
        .and_then(|id| st.tokens.get(id))
        .map(|t| t.to_summary(now_ms, true));

    let mut summaries: Vec<TokenSummary> = st
        .tokens
        .values()
        .filter(|t| {
            if let Some(ref c) = cat_f {
                if !c.is_empty() && c != "all" && t.category.to_ascii_lowercase() != *c {
                    return false;
                }
            }
            if let Some(ref m) = mode_f {
                if !m.is_empty() && m != "all" {
                    let matches = match m.as_str() {
                        "bonding_curve" | "fair" => t.launch_mode == LaunchMode::BondingCurve,
                        "direct" | "utility" => t.launch_mode == LaunchMode::Direct,
                        _ => true,
                    };
                    if !matches {
                        return false;
                    }
                }
            }
            if let Some(ref q) = q_f {
                if !q.is_empty() {
                    let hay = format!(
                        "{} {} {} {}",
                        t.name.to_ascii_lowercase(),
                        t.ticker.to_ascii_lowercase(),
                        t.vey_domain.to_ascii_lowercase(),
                        t.description.to_ascii_lowercase()
                    );
                    if !hay.contains(q) {
                        return false;
                    }
                }
            }
            if sort_f == "graduated" && !t.graduated {
                return false;
            }
            true
        })
        .map(|t| t.to_summary(now_ms, king_id.as_deref() == Some(t.id.as_str())))
        .collect();

    match sort_f.as_str() {
        "newest" => summaries.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms)),
        "near_graduation" => summaries.sort_by(|a, b| {
            a.graduated
                .cmp(&b.graduated)
                .then_with(|| {
                    b.progress_pct
                        .partial_cmp(&a.progress_pct)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
        }),
        "graduated" => summaries.sort_by(|a, b| {
            b.volume_vey
                .partial_cmp(&a.volume_vey)
                .unwrap_or(std::cmp::Ordering::Equal)
        }),
        _ => summaries.sort_by(|a, b| {
            b.volume_vey
                .partial_cmp(&a.volume_vey)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.trades_count.cmp(&a.trades_count))
                .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
        }),
    }

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "height": meta.height,
        "king_of_the_veil": king_summary,
        "stats": {
            "total_tokens": st.tokens.len(),
            "graduated_tokens": graduated_count,
            "total_trades": total_trades,
            "total_volume_vey": total_volume_vey,
            "total_fees_vey": total_fees_vey,
            "node_rewards_vey": total_node_rewards_vey,
            "treasury_fees_vey": total_treasury_vey,
        },
        "tokens": summaries,
        "recent_activity": st.recent_activity,
    }))
}

fn handle_lp_get_token(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    id: &str,
) -> Response {
    use veylon_capsules::launchpad::select_king_of_the_veil;

    let now_ms = unix_now_ms();
    let st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get(id) else {
        return Response::error(404, "launchpad token not found");
    };
    let king_id = select_king_of_the_veil(st.tokens.values());
    let is_king = king_id.as_deref() == Some(tok.id.as_str());
    let summary = tok.to_summary(now_ms, is_king);

    // Top holders sorted descending by balance
    let mut holders_vec: Vec<Value> = tok
        .holders
        .iter()
        .map(|(addr, bal)| {
            let pct = if tok.total_supply > 0.0 {
                (*bal / tok.total_supply) * 100.0
            } else {
                0.0
            };
            json!({ "address": addr, "balance": bal, "pct": pct })
        })
        .collect();
    holders_vec.sort_by(|a, b| {
        let ba = a.get("balance").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let bb = b.get("balance").and_then(|v| v.as_f64()).unwrap_or(0.0);
        bb.partial_cmp(&ba).unwrap_or(std::cmp::Ordering::Equal)
    });

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "height": meta.height,
        "summary": summary,
        "holders_ranked": holders_vec,
        "token": tok,
    }))
}

fn handle_lp_create(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{ActivityItem, CreateTokenInput, LaunchpadToken};

    let input: CreateTokenInput = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid create token payload: {e}")),
    };
    let now_ms = unix_now_ms();
    let id = next_launchpad_id("vtk", &format!("{}:{}:{}", input.ticker, input.creator, now_ms));
    let token = match LaunchpadToken::create(id.clone(), input, now_ms) {
        Ok(t) => t,
        Err(e) => return launchpad_err_response(e),
    };

    let mut st = store_arc.lock().unwrap();
    if st.tokens.len() >= 5_000 {
        return Response::error(429, "launchpad token capacity reached");
    }
    let summary = token.to_summary(now_ms, false);
    st.push_activity(ActivityItem {
        kind: "launch".to_string(),
        token_id: token.id.clone(),
        ticker: token.ticker.clone(),
        actor: token.creator.clone(),
        vey_amount: token.volume_vey,
        token_amount: token.total_supply,
        ts_ms: now_ms,
    });
    st.tokens.insert(id, token.clone());
    let _ = st.persist();

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "summary": summary,
        "token": token,
    }))
}

fn handle_lp_buy(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{select_king_of_the_veil, ActivityItem};

    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };
    let token_id = v.get("token_id").and_then(|x| x.as_str()).unwrap_or("").trim();
    let buyer = v.get("buyer").and_then(|x| x.as_str()).unwrap_or("").trim();
    let vey_amount = v.get("vey_amount").and_then(|x| x.as_f64()).unwrap_or(0.0);

    let now_ms = unix_now_ms();
    let trade_id = next_launchpad_id("trb", &format!("{token_id}:{buyer}"));

    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get_mut(token_id) else {
        return Response::error(404, "launchpad token not found");
    };
    let outcome = match tok.buy(trade_id, buyer, vey_amount, now_ms) {
        Ok(o) => o,
        Err(e) => return launchpad_err_response(e),
    };
    let ticker = tok.ticker.clone();
    let tid = tok.id.clone();
    let grad_now = outcome.graduated_now;
    let tok_out = outcome.trade.token_amount;

    st.push_activity(ActivityItem {
        kind: if grad_now { "graduated".into() } else { "buy".into() },
        token_id: tid.clone(),
        ticker,
        actor: buyer.to_string(),
        vey_amount,
        token_amount: tok_out,
        ts_ms: now_ms,
    });
    let _ = st.persist();

    let king_id = select_king_of_the_veil(st.tokens.values());
    let summary = st
        .tokens
        .get(&tid)
        .map(|t| t.to_summary(now_ms, king_id.as_deref() == Some(tid.as_str())));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "outcome": outcome,
        "summary": summary,
    }))
}

fn handle_lp_sell(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{select_king_of_the_veil, ActivityItem};

    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };
    let token_id = v.get("token_id").and_then(|x| x.as_str()).unwrap_or("").trim();
    let seller = v.get("seller").and_then(|x| x.as_str()).unwrap_or("").trim();
    let token_amount = v.get("token_amount").and_then(|x| x.as_f64()).unwrap_or(0.0);

    let now_ms = unix_now_ms();
    let trade_id = next_launchpad_id("trs", &format!("{token_id}:{seller}"));

    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get_mut(token_id) else {
        return Response::error(404, "launchpad token not found");
    };
    let outcome = match tok.sell(trade_id, seller, token_amount, now_ms) {
        Ok(o) => o,
        Err(e) => return launchpad_err_response(e),
    };
    let ticker = tok.ticker.clone();
    let tid = tok.id.clone();
    let vey_out = outcome.trade.vey_amount;

    st.push_activity(ActivityItem {
        kind: "sell".into(),
        token_id: tid.clone(),
        ticker,
        actor: seller.to_string(),
        vey_amount: vey_out,
        token_amount: outcome.trade.token_amount,
        ts_ms: now_ms,
    });
    let _ = st.persist();

    let king_id = select_king_of_the_veil(st.tokens.values());
    let summary = st
        .tokens
        .get(&tid)
        .map(|t| t.to_summary(now_ms, king_id.as_deref() == Some(tid.as_str())));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "outcome": outcome,
        "summary": summary,
    }))
}

fn handle_lp_mint(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{select_king_of_the_veil, ActivityItem};

    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };
    let token_id = v.get("token_id").and_then(|x| x.as_str()).unwrap_or("").trim();
    let creator = v.get("creator").and_then(|x| x.as_str()).unwrap_or("").trim();
    let to = v.get("to").and_then(|x| x.as_str()).unwrap_or(creator).trim();
    let amount = v.get("amount").and_then(|x| x.as_f64()).unwrap_or(0.0);

    let now_ms = unix_now_ms();
    let ev_id = next_launchpad_id("mnt", &format!("{token_id}:{creator}:{to}"));

    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get_mut(token_id) else {
        return Response::error(404, "launchpad token not found");
    };
    let event = match tok.mint(ev_id, creator, to, amount, now_ms) {
        Ok(ev) => ev,
        Err(e) => return launchpad_err_response(e),
    };
    let ticker = tok.ticker.clone();
    let tid = tok.id.clone();

    st.push_activity(ActivityItem {
        kind: "mint".into(),
        token_id: tid.clone(),
        ticker,
        actor: creator.to_string(),
        vey_amount: 0.0,
        token_amount: event.amount,
        ts_ms: now_ms,
    });
    let _ = st.persist();

    let king_id = select_king_of_the_veil(st.tokens.values());
    let summary = st
        .tokens
        .get(&tid)
        .map(|t| t.to_summary(now_ms, king_id.as_deref() == Some(tid.as_str())));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "event": event,
        "summary": summary,
    }))
}

fn handle_lp_burn(
    store_arc: &Arc<Mutex<LaunchpadStore>>,
    meta: &ChainMeta,
    req: &Request,
) -> Response {
    use veylon_capsules::launchpad::{select_king_of_the_veil, ActivityItem};

    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };
    let token_id = v.get("token_id").and_then(|x| x.as_str()).unwrap_or("").trim();
    let holder = v.get("holder").and_then(|x| x.as_str()).unwrap_or("").trim();
    let amount = v.get("amount").and_then(|x| x.as_f64()).unwrap_or(0.0);

    let now_ms = unix_now_ms();
    let ev_id = next_launchpad_id("brn", &format!("{token_id}:{holder}"));

    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get_mut(token_id) else {
        return Response::error(404, "launchpad token not found");
    };
    let event = match tok.burn(ev_id, holder, amount, now_ms) {
        Ok(ev) => ev,
        Err(e) => return launchpad_err_response(e),
    };
    let ticker = tok.ticker.clone();
    let tid = tok.id.clone();

    st.push_activity(ActivityItem {
        kind: "burn".into(),
        token_id: tid.clone(),
        ticker,
        actor: holder.to_string(),
        vey_amount: 0.0,
        token_amount: event.amount,
        ts_ms: now_ms,
    });
    let _ = st.persist();

    let king_id = select_king_of_the_veil(st.tokens.values());
    let summary = st
        .tokens
        .get(&tid)
        .map(|t| t.to_summary(now_ms, king_id.as_deref() == Some(tid.as_str())));

    Response::json(&json!({
        "ok": true,
        "network": meta.chain_id,
        "event": event,
        "summary": summary,
    }))
}

fn handle_lp_comment(store_arc: &Arc<Mutex<LaunchpadStore>>, req: &Request) -> Response {
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
    };
    let token_id = v.get("token_id").and_then(|x| x.as_str()).unwrap_or("").trim();
    let author = v.get("author").and_then(|x| x.as_str()).unwrap_or("").trim();
    let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");

    let now_ms = unix_now_ms();
    let cid = next_launchpad_id("cmt", &format!("{token_id}:{author}"));

    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get_mut(token_id) else {
        return Response::error(404, "launchpad token not found");
    };
    let comment = match tok.add_comment(cid, author, text, now_ms) {
        Ok(c) => c,
        Err(e) => return launchpad_err_response(e),
    };
    let comments_count = tok.comments.len();
    let _ = st.persist();

    Response::json(&json!({
        "ok": true,
        "comment": comment,
        "comments_count": comments_count,
    }))
}

fn handle_lp_delete(store_arc: &Arc<Mutex<LaunchpadStore>>, id: &str, req: &Request) -> Response {
    let creator = req
        .query
        .get("creator")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut st = store_arc.lock().unwrap();
    let Some(tok) = st.tokens.get(id) else {
        return Response::error(404, "launchpad token not found");
    };
    if tok.creator != creator {
        return Response::error(403, "only the token creator may delete an untraded smoke-test token");
    }
    if tok.trades_count > 0 {
        return Response::error(403, "traded tokens are immutable and can never be deleted");
    }
    st.tokens.remove(id);
    st.recent_activity.retain(|a| a.token_id != id);
    let _ = st.persist();
    Response::json(&json!({ "ok": true, "deleted": id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use veylon_capsules::MlDsaKeypair;

    fn test_meta() -> ChainMeta {
        ChainMeta {
            height: 38_550,
            chain_id: "veylon-mainnet".to_string(),
            genesis_hash: "0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0"
                .to_string(),
            holography_enabled: true,
            reward_address: None,
        }
    }

    fn mk_req(method: &str, path: &str, query: &[(&str, &str)], body: Value) -> Request {
        let mut q = HashMap::new();
        for (k, v) in query {
            q.insert((*k).to_string(), (*v).to_string());
        }
        Request {
            method: method.to_string(),
            path: path.to_string(),
            query: q,
            headers: HashMap::new(),
            body: if body.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&body).unwrap()
            },
            peer: "127.0.0.1:50000".parse().unwrap(),
            conn_id: None,
        }
    }

    fn resp_json(r: &Response) -> Value {
        serde_json::from_slice(&r.body).expect("valid JSON response")
    }

    #[test]
    fn anchor_rejects_forged_sig_and_accepts_valid_ml_dsa_65() {
        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(None)));
        let meta = test_meta();
        let kp = MlDsaKeypair::generate().unwrap();
        let anchor = HoloBoundaryAnchor::project(b"veylon-test-payload", 4, b"mainnet").unwrap();
        let anchor_bytes = anchor.to_bytes();
        let label = "demo-doc.pdf";
        let created_unix = 1_766_198_400u64;
        let digest = anchor_signing_digest(&anchor_bytes, created_unix, label);
        let mut sig = kp.sign_with_context(&digest, ANCHOR_SIGN_CONTEXT).unwrap();

        // 1. Forged signature must be rejected (HTTP 403)
        sig[0] ^= 0xff;
        let bad_req = mk_req(
            "POST",
            "/api/veilos/anchor",
            &[],
            json!({
                "anchor_hex": to_hex(&anchor_bytes),
                "owner_pubkey_hex": to_hex(kp.public_key()),
                "signature_hex": to_hex(&sig),
                "label": label,
                "created_unix": created_unix
            }),
        );
        let bad_res = handle_with_store(&store, &meta, &bad_req);
        assert_eq!(bad_res.status, 403);

        // 2. Valid signature must succeed and round-trip
        sig[0] ^= 0xff;
        let ok_req = mk_req(
            "POST",
            "/api/veilos/anchor",
            &[],
            json!({
                "anchor_hex": to_hex(&anchor_bytes),
                "owner_pubkey_hex": to_hex(kp.public_key()),
                "signature_hex": to_hex(&sig),
                "label": label,
                "created_unix": created_unix
            }),
        );
        let ok_res = handle_with_store(&store, &meta, &ok_req);
        assert_eq!(ok_res.status, 200);
        let j = resp_json(&ok_res);
        assert_eq!(j["ok"], true);
        assert_eq!(j["height"], 38_550);
        let id = j["anchor_id"].as_str().unwrap();

        let get_res = handle_with_store(
            &store,
            &meta,
            &mk_req("GET", &format!("/api/veilos/anchor/{id}"), &[], Value::Null),
        );
        assert_eq!(get_res.status, 200);
        assert_eq!(resp_json(&get_res)["found"], true);
    }

    #[test]
    fn shares_reject_forged_and_roundtrip_grant_and_revoke() {
        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(None)));
        let meta = test_meta();
        let owner_kp = MlDsaKeypair::generate().unwrap();
        let attacker_kp = MlDsaKeypair::generate().unwrap();
        let owner = "vey1owner0001";
        let grantee = "vey1friend002";
        let folder = "/root/Documents/plan.pdf";

        // Forged signature rejected
        let d1 = share_signing_digest(owner, folder, grantee, "grant", 1);
        let mut s1 = owner_kp.sign_with_context(&d1, SHARE_SIGN_CONTEXT).unwrap();
        s1[10] ^= 0x01;
        let r_bad = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/share",
                &[],
                json!({
                    "owner": owner,
                    "folder": folder,
                    "grantee": grantee,
                    "action": "grant",
                    "nonce": 1,
                    "pubkey_hex": to_hex(owner_kp.public_key()),
                    "signature_hex": to_hex(&s1)
                }),
            ),
        );
        assert_eq!(r_bad.status, 403);

        // Valid grant succeeds
        s1[10] ^= 0x01;
        let r_ok = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/share",
                &[],
                json!({
                    "owner": owner,
                    "folder": folder,
                    "grantee": grantee,
                    "action": "grant",
                    "nonce": 1,
                    "pubkey_hex": to_hex(owner_kp.public_key()),
                    "signature_hex": to_hex(&s1)
                }),
            ),
        );
        assert_eq!(r_ok.status, 200);

        // Query returns 1 share for both owner and grantee
        let q_owner = handle_with_store(
            &store,
            &meta,
            &mk_req("GET", "/api/veilos/shares", &[("address", owner)], Value::Null),
        );
        assert_eq!(q_owner.status, 200);
        assert_eq!(resp_json(&q_owner)["shared_by_me"].as_array().unwrap().len(), 1);

        // Attacker with different key cannot revoke owner's share
        let d_atk = share_signing_digest(owner, folder, grantee, "revoke", 2);
        let s_atk = attacker_kp.sign_with_context(&d_atk, SHARE_SIGN_CONTEXT).unwrap();
        let r_atk = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/share",
                &[],
                json!({
                    "owner": owner,
                    "folder": folder,
                    "grantee": grantee,
                    "action": "revoke",
                    "nonce": 2,
                    "pubkey_hex": to_hex(attacker_kp.public_key()),
                    "signature_hex": to_hex(&s_atk)
                }),
            ),
        );
        assert_eq!(r_atk.status, 403);

        // Owner revokes with nonce 2
        let s_rev = owner_kp.sign_with_context(&d_atk, SHARE_SIGN_CONTEXT).unwrap();
        let r_rev = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/share",
                &[],
                json!({
                    "owner": owner,
                    "folder": folder,
                    "grantee": grantee,
                    "action": "revoke",
                    "nonce": 2,
                    "pubkey_hex": to_hex(owner_kp.public_key()),
                    "signature_hex": to_hex(&s_rev)
                }),
            ),
        );
        assert_eq!(r_rev.status, 200);

        let q_after = handle_with_store(
            &store,
            &meta,
            &mk_req("GET", "/api/veilos/shares", &[("address", owner)], Value::Null),
        );
        assert_eq!(resp_json(&q_after)["shared_by_me"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn domains_reject_forged_and_persist_across_reload() {
        let tmp = std::env::temp_dir().join(format!(
            "veilos-rpc-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(Some(tmp.clone()))));
        let meta = test_meta();
        let owner = MlDsaKeypair::generate().unwrap();
        let rogue = MlDsaKeypair::generate().unwrap();
        let anchor = HoloBoundaryAnchor::project(b"<html>hello vey</html>", 4, b"site").unwrap();
        let name = VeyDomainName::parse("alpha.vey").unwrap();
        let mut rec = VeyDomainRecord::create_signed(
            &owner,
            name.clone(),
            ContentKind::Website,
            anchor.clone(),
            1,
            1_766_198_400,
            300,
        )
        .unwrap();

        // Tampered signature rejected
        rec.signature[5] ^= 0x55;
        let bad = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/domain",
                &[],
                json!({
                    "name": "alpha.vey",
                    "owner_pubkey_hex": to_hex(&rec.owner_pubkey),
                    "content_kind": "Website",
                    "anchor_hex": to_hex(&rec.anchor.to_bytes()),
                    "version": rec.version,
                    "updated_unix": rec.updated_unix,
                    "ttl_secs": rec.ttl_secs,
                    "signature_hex": to_hex(&rec.signature)
                }),
            ),
        );
        assert_eq!(bad.status, 403);

        // Valid registration accepted
        rec.signature[5] ^= 0x55;
        let ok = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/domain",
                &[],
                json!({
                    "name": "alpha.vey",
                    "owner_pubkey_hex": to_hex(&rec.owner_pubkey),
                    "content_kind": "Website",
                    "anchor_hex": to_hex(&rec.anchor.to_bytes()),
                    "version": rec.version,
                    "updated_unix": rec.updated_unix,
                    "ttl_secs": rec.ttl_secs,
                    "signature_hex": to_hex(&rec.signature)
                }),
            ),
        );
        assert_eq!(ok.status, 200);
        assert_eq!(resp_json(&ok)["action"], "registered");

        // Rogue owner cannot hijack domain with version 2
        let rogue_rec = VeyDomainRecord::create_signed(
            &rogue,
            name.clone(),
            ContentKind::Website,
            anchor.clone(),
            2,
            1_766_198_500,
            300,
        )
        .unwrap();
        let hijack = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/domain",
                &[],
                json!({
                    "name": "alpha.vey",
                    "owner_pubkey_hex": to_hex(&rogue_rec.owner_pubkey),
                    "content_kind": "Website",
                    "anchor_hex": to_hex(&rogue_rec.anchor.to_bytes()),
                    "version": 2,
                    "updated_unix": 1_766_198_500,
                    "ttl_secs": 300,
                    "signature_hex": to_hex(&rogue_rec.signature)
                }),
            ),
        );
        assert_eq!(hijack.status, 403);

        // Reload from disk and verify domain still resolves + status counts match
        let reloaded = Arc::new(Mutex::new(VeilOsStore::load_or_new(Some(tmp.clone()))));
        let res = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("GET", "/api/veilos/domain/alpha.vey", &[], Value::Null),
        );
        assert_eq!(res.status, 200);
        let j = resp_json(&res);
        assert_eq!(j["found"], true);
        assert_eq!(j["name"], "alpha.vey");
        assert_eq!(j["version"], 1);

        let st_res = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("GET", "/api/veilos/status", &[], Value::Null),
        );
        assert_eq!(st_res.status, 200);
        let sj = resp_json(&st_res);
        assert_eq!(sj["domains_count"], 1);
        assert_eq!(sj["node_version"], VEILOS_NODE_VERSION);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn veilos_status_reports_reward_mode_treasury_or_operator() {
        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(None)));
        let req = mk_req("GET", "/api/veilos/status", &[], Value::Null);

        let meta_treasury = test_meta();
        let r1 = handle_with_store(&store, &meta_treasury, &req);
        assert_eq!(r1.status, 200);
        let j1 = resp_json(&r1);
        assert_eq!(j1["reward_mode"], "public_protocol_treasury");
        assert!(j1["reward_address"].is_null());
        assert_eq!(j1["node_version"], VEILOS_NODE_VERSION);

        let mut meta_op = test_meta();
        meta_op.reward_address = Some("vey1@operator".to_string());
        let r2 = handle_with_store(&store, &meta_op, &req);
        assert_eq!(r2.status, 200);
        let j2 = resp_json(&r2);
        assert_eq!(j2["reward_mode"], "operator_address");
        assert_eq!(j2["reward_address"], "vey1@operator");
    }

    #[test]
    fn mesh_peers_and_webrtc_signal_exchange_with_ttl_cleanup() {
        let mailbox = Arc::new(Mutex::new(SignalMailbox::default()));
        let meta = test_meta();
        let peers = vec![
            MeshPeerInfo {
                addr: "wss://veylon-gcp.fthelper.app/p2p/ws".to_string(),
                https: Some("https://veylon-gcp.fthelper.app".to_string()),
                wss: Some("wss://veylon-gcp.fthelper.app/p2p/ws".to_string()),
                up: true,
                height: 38_550,
            },
        ];

        // 1. GET /api/mesh/peers
        let r_peers = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req("GET", "/api/mesh/peers", &[], Value::Null),
            1_000,
        );
        assert_eq!(r_peers.status, 200);
        let jp = resp_json(&r_peers);
        assert_eq!(jp["ok"], true);
        assert_eq!(jp["mesh_version"], MESH_VERSION);
        assert_eq!(jp["height"], 38_550);
        assert_eq!(jp["peer_count"], 1);
        assert_eq!(jp["peers"][0]["https"], "https://veylon-gcp.fthelper.app");

        // 2. POST /api/mesh/signal (offer from peer-alpha -> peer-beta)
        let r_offer = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req(
                "POST",
                "/api/mesh/signal",
                &[],
                json!({
                    "from": "peer-alpha",
                    "to": "peer-beta",
                    "kind": "offer",
                    "payload": { "type": "offer", "sdp": "v=0\r\no=- 123 2 IN IP4 127.0.0.1" }
                }),
            ),
            1_000,
        );
        assert_eq!(r_offer.status, 200);
        assert_eq!(resp_json(&r_offer)["queued"], true);

        // 3. GET /api/mesh/signal?peer_id=peer-beta drains the offer
        let r_recv = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req("GET", "/api/mesh/signal", &[("peer_id", "peer-beta")], Value::Null),
            1_010,
        );
        assert_eq!(r_recv.status, 200);
        let jr = resp_json(&r_recv);
        assert_eq!(jr["count"], 1);
        assert_eq!(jr["messages"][0]["from"], "peer-alpha");
        assert_eq!(jr["messages"][0]["kind"], "offer");

        // Second poll should be empty (drained)
        let r_empty = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req("GET", "/api/mesh/signal", &[("peer_id", "peer-beta")], Value::Null),
            1_011,
        );
        assert_eq!(resp_json(&r_empty)["count"], 0);

        // 4. TTL expiration test: enqueue at t=2000, poll at t=2061 -> expired & pruned
        let r_ans = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req(
                "POST",
                "/api/mesh/signal",
                &[],
                json!({
                    "from": "peer-beta",
                    "to": "peer-alpha",
                    "kind": "answer",
                    "payload": { "type": "answer", "sdp": "v=0" }
                }),
            ),
            2_000,
        );
        assert_eq!(r_ans.status, 200);

        let r_expired = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req("GET", "/api/mesh/signal", &[("peer_id", "peer-alpha")], Value::Null),
            2_000 + SIGNAL_TTL_SECS + 1,
        );
        assert_eq!(r_expired.status, 200);
        assert_eq!(resp_json(&r_expired)["count"], 0);

        // 5. Validation rejects self-send and bad kind
        let r_bad = handle_mesh_with_mailbox(
            &mailbox,
            &meta,
            &peers,
            &mk_req(
                "POST",
                "/api/mesh/signal",
                &[],
                json!({ "from": "peer-a", "to": "peer-a", "kind": "offer", "payload": {} }),
            ),
            2_100,
        );
        assert_eq!(r_bad.status, 400);
    }

    #[test]
    fn veilos_blob_round_trip_post_list_get_delete_and_reload() {
        let dir = std::env::temp_dir().join(format!(
            "veilos-blobs-test-{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let reg_path = dir.join("veilos-registry.json");
        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(Some(reg_path.clone()))));
        let meta = test_meta();

        // 1. POST encrypted blob
        let r_post = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/blob",
                &[],
                json!({
                    "owner_id": "owner_alpha_01",
                    "filename": "sunset.jpg",
                    "mime_type": "image/jpeg",
                    "size_bytes": 1234,
                    "kind": "photo",
                    "anchor_hash": "ab".repeat(32),
                    "iv_hex": "cd".repeat(12),
                    "ciphertext_b64": "SGVsbG9WZWlsT1NIb2xvU2hhcmQ=",
                    "shard_count": 6
                }),
            ),
        );
        assert_eq!(r_post.status, 200);
        let jp = resp_json(&r_post);
        assert_eq!(jp["ok"], true);
        assert_eq!(jp["shards_stored"], 6);
        let blob_id = jp["id"].as_str().unwrap().to_string();
        assert!(is_valid_blob_id(&blob_id));

        // 2. GET list for owner
        let r_list = handle_with_store(
            &store,
            &meta,
            &mk_req("GET", "/api/veilos/blobs", &[("owner", "owner_alpha_01")], Value::Null),
        );
        assert_eq!(r_list.status, 200);
        let jl = resp_json(&r_list);
        assert_eq!(jl["count"], 1);
        assert_eq!(jl["blobs"][0]["id"], blob_id);
        assert_eq!(jl["blobs"][0]["filename"], "sunset.jpg");

        // 3. Reload store from disk and verify persistence + GET blob
        let reloaded = Arc::new(Mutex::new(VeilOsStore::load_or_new(Some(reg_path.clone()))));
        let r_get = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("GET", &format!("/api/veilos/blob/{blob_id}"), &[], Value::Null),
        );
        assert_eq!(r_get.status, 200);
        let jg = resp_json(&r_get);
        assert_eq!(jg["ciphertext_b64"], "SGVsbG9WZWlsT1NIb2xvU2hhcmQ=");
        assert_eq!(jg["iv_hex"], "cd".repeat(12));

        // 4. Wrong owner cannot delete
        let r_wrong = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("DELETE", &format!("/api/veilos/blob/{blob_id}"), &[("owner", "intruder")], Value::Null),
        );
        assert_eq!(r_wrong.status, 403);

        // 5. Correct owner deletes blob
        let r_del = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("DELETE", &format!("/api/veilos/blob/{blob_id}"), &[("owner", "owner_alpha_01")], Value::Null),
        );
        assert_eq!(r_del.status, 200);
        assert_eq!(resp_json(&r_del)["deleted"], true);

        // 6. Subsequent GET returns 404
        let r_gone = handle_with_store(
            &reloaded,
            &meta,
            &mk_req("GET", &format!("/api/veilos/blob/{blob_id}"), &[], Value::Null),
        );
        assert_eq!(r_gone.status, 404);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn veilos_blob_rejects_path_traversal_and_oversize() {
        let store = Arc::new(Mutex::new(VeilOsStore::load_or_new(None)));
        let meta = test_meta();

        for bad_id in ["../etc/passwd", "..\\windows", "ABCDEF0123456789", "short", "0123456789abcdef/../../x"] {
            let r_get = handle_with_store(
                &store,
                &meta,
                &mk_req("GET", &format!("/api/veilos/blob/{bad_id}"), &[], Value::Null),
            );
            assert_eq!(r_get.status, 400, "GET must reject bad id: {bad_id}");

            let r_del = handle_with_store(
                &store,
                &meta,
                &mk_req("DELETE", &format!("/api/veilos/blob/{bad_id}"), &[("owner", "alice")], Value::Null),
            );
            assert_eq!(r_del.status, 400, "DELETE must reject bad id: {bad_id}");
        }

        // Oversize payload (> 25 MiB decoded) returns 413
        let huge_b64 = "A".repeat(MAX_BLOB_B64_LEN + 4);
        let r_big = handle_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/veilos/blob",
                &[],
                json!({
                    "owner_id": "alice",
                    "filename": "huge.bin",
                    "iv_hex": "aa".repeat(12),
                    "ciphertext_b64": huge_b64
                }),
            ),
        );
        assert_eq!(r_big.status, 413);
    }

    #[test]
    fn protocol_transparency_reports_real_chain_and_empty_pool() {
        let store = Arc::new(Mutex::new(MarketStore::load_or_new(None)));
        let snap = TransparencySnapshot {
            network: "veylon-mainnet".into(),
            genesis_hash: "0bdad840f6befb54224aca819f593ec5482bd8fbdac0d4fef73a1099122d4cc0".into(),
            height: 38_640,
            mined_total_units: 25_977_204_610_835,
            treasury_address: "aa".repeat(32),
            treasury_balance_units: 12_500_000_000,
            active_peers: 6,
            holography_enabled: true,
            reward_address: None,
        };
        let r = handle_transparency_with_store(
            &store,
            &snap,
            &mk_req("GET", "/api/protocol/transparency", &[], Value::Null),
        );
        assert_eq!(r.status, 200);
        let j = resp_json(&r);
        assert_eq!(j["ok"], true);
        assert_eq!(j["network"], "veylon-mainnet");
        assert_eq!(j["premine"], 0);
        assert_eq!(j["dev_fee"], 0);
        assert_eq!(j["height"], 38_640);
        assert!((j["circulating_supply_vey"].as_f64().unwrap() - 25977.204610835).abs() < 1e-6);
        assert!((j["treasury"]["balance_vey"].as_f64().unwrap() - 12.5).abs() < 1e-6);
        assert_eq!(j["treasury"]["fee_split"]["node_rewards_pct"], 60);
        assert_eq!(j["treasury"]["fee_split"]["protocol_treasury_pct"], 40);
        assert_eq!(j["treasury"]["fee_split"]["burn_pct"], 0);
        assert_eq!(j["liquidity_pool"]["VEY"], 0.0);
        assert_eq!(j["liquidity_pool"]["USDC"], 0.0);
        assert_eq!(j["oracle"]["status"], "price_discovery_open");
        assert!(j["oracle"]["last_price_usd"].is_null());
    }

    #[test]
    fn market_orders_post_get_filter_delete_and_owner_check() {
        let dir = std::env::temp_dir().join(format!("veylon_mkt_orders_{}", unix_now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.json");
        let store = Arc::new(Mutex::new(MarketStore::load_or_new(Some(path.clone()))));
        let meta = test_meta();

        // 1. POST valid order
        let r_post = handle_market_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/market/order",
                &[],
                json!({
                    "side": "sell",
                    "asset": "VEY",
                    "price_usd": 1.25,
                    "quantity": 100.0,
                    "payment_currency": "USDC",
                    "chain": "solana",
                    "owner": "vey1alice_test",
                    "note": "P2P HTLC preferred"
                }),
            ),
        );
        assert_eq!(r_post.status, 200);
        let order_id = resp_json(&r_post)["order"]["id"].as_str().unwrap().to_string();

        // 2. Reload from disk and GET with filter
        let reloaded = Arc::new(Mutex::new(MarketStore::load_or_new(Some(path))));
        let r_get = handle_market_with_store(
            &reloaded,
            &meta,
            &mk_req("GET", "/api/market/orders", &[("side", "sell"), ("currency", "USDC")], Value::Null),
        );
        assert_eq!(r_get.status, 200);
        assert_eq!(resp_json(&r_get)["count"], 1);

        // 3. Wrong owner DELETE -> 403
        let r_forbid = handle_market_with_store(
            &reloaded,
            &meta,
            &mk_req("DELETE", &format!("/api/market/order/{order_id}"), &[("owner", "vey1bob")], Value::Null),
        );
        assert_eq!(r_forbid.status, 403);

        // 4. Correct owner DELETE -> 200
        let r_del = handle_market_with_store(
            &reloaded,
            &meta,
            &mk_req("DELETE", &format!("/api/market/order/{order_id}"), &[("owner", "vey1alice_test")], Value::Null),
        );
        assert_eq!(r_del.status, 200);
        assert_eq!(resp_json(&r_del)["deleted"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn market_swap_dual_hash_htlc_rejects_wrong_secret_and_claims_valid_secret() {
        let store = Arc::new(Mutex::new(MarketStore::load_or_new(None)));
        let meta = test_meta();

        let secret = b"veylon-quantum-atomic-preimage-2026";
        let sha256_lock = hex::encode(Sha256::digest(secret));
        let blake3_lock = hex::encode(blake3::hash(secret).as_bytes());

        // 1. Init swap
        let r_init = handle_market_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/market/swap/init",
                &[],
                json!({
                    "sha256_lock": sha256_lock,
                    "blake3_lock": blake3_lock,
                    "base_asset": "VEY",
                    "quote_asset": "RLUSD",
                    "chain": "xrpl",
                    "mechanism": "XRPL Crypto-Conditions Escrow",
                    "amount": 50.0,
                    "quote_amount": 75.0,
                    "price_usd": 1.5,
                    "initiator": "vey1alice",
                    "counterparty_address": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
                }),
            ),
        );
        assert_eq!(r_init.status, 200);
        let swap_id = resp_json(&r_init)["swap"]["id"].as_str().unwrap().to_string();

        // 2. Wrong secret -> 400
        let r_bad = handle_market_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/market/swap/claim",
                &[],
                json!({ "swap_id": swap_id, "secret": "wrong-secret" }),
            ),
        );
        assert_eq!(r_bad.status, 400);

        // 3. Valid secret -> 200 Claimed & Oracle updated
        let r_ok = handle_market_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/market/swap/claim",
                &[],
                json!({ "swap_id": swap_id, "secret_hex": hex::encode(secret) }),
            ),
        );
        assert_eq!(r_ok.status, 200);
        let j = resp_json(&r_ok);
        assert_eq!(j["swap"]["state"], "Claimed");
        assert_eq!(j["oracle"]["status"], "live");
        assert!((j["oracle"]["last_price_usd"].as_f64().unwrap() - 1.5).abs() < 1e-6);

        // 4. Double claim -> 409
        let r_dup = handle_market_with_store(
            &store,
            &meta,
            &mk_req(
                "POST",
                "/api/market/swap/claim",
                &[],
                json!({ "swap_id": swap_id, "secret_hex": hex::encode(secret) }),
            ),
        );
        assert_eq!(r_dup.status, 409);
    }


    #[test]
    fn testnet_faucet_strictly_blocked_on_mainnet() {
        let store = Arc::new(Mutex::new(TestnetFaucetStore::load_or_new(None)));
        let r_post = handle_testnet_faucet_with_store(
            &store,
            "veylon-mainnet",
            &mk_req(
                "POST",
                "/api/testnet/faucet",
                &[],
                json!({ "address": "vey1testaddress1234" }),
            ),
        );
        assert_eq!(r_post.status, 403);
        let j = resp_json(&r_post);
        assert_eq!(j["ok"], false);
        assert_eq!(j["error"], "Faucet is disabled on Mainnet");

        let r_get = handle_testnet_faucet_with_store(
            &store,
            "veylon-mainnet",
            &mk_req("GET", "/api/testnet/faucet", &[], Value::Null),
        );
        assert_eq!(r_get.status, 403);
    }

    #[test]
    fn testnet_faucet_grants_and_rate_limits_on_testnet() {
        let store = Arc::new(Mutex::new(TestnetFaucetStore::load_or_new(None)));
        // Invalid address -> 400
        let r_bad = handle_testnet_faucet_with_store(
            &store,
            "veylon-testnet-v3",
            &mk_req(
                "POST",
                "/api/testnet/faucet",
                &[],
                json!({ "address": "0xnotaveylonaddr" }),
            ),
        );
        assert_eq!(r_bad.status, 400);

        // Valid address -> 200 with 25 tVEY
        let r_ok = handle_testnet_faucet_with_store(
            &store,
            "veylon-testnet-v3",
            &mk_req(
                "POST",
                "/api/testnet/faucet",
                &[],
                json!({ "address": "vey1alice_testnet" }),
            ),
        );
        assert_eq!(r_ok.status, 200);
        let j_ok = resp_json(&r_ok);
        assert_eq!(j_ok["ok"], true);
        assert_eq!(j_ok["amount_tvey"], 25.0);
        assert!(j_ok["grant_id"].as_str().unwrap().starts_with("faucet_"));

        // Immediate repeat -> 429 rate limited
        let r_rl = handle_testnet_faucet_with_store(
            &store,
            "veylon-testnet-v3",
            &mk_req(
                "POST",
                "/api/testnet/faucet",
                &[],
                json!({ "address": "vey1alice_testnet" }),
            ),
        );
        assert_eq!(r_rl.status, 429);
        let j_rl = resp_json(&r_rl);
        assert_eq!(j_rl["ok"], false);
        assert!(j_rl["retry_after_secs"].as_u64().unwrap() > 0);

        // GET summary -> 200 with total_grants == 1
        let r_get = handle_testnet_faucet_with_store(
            &store,
            "veylon-testnet-v3",
            &mk_req("GET", "/api/testnet/faucet", &[], Value::Null),
        );
        assert_eq!(r_get.status, 200);
        let j_get = resp_json(&r_get);
        assert_eq!(j_get["total_grants"], 1);
        assert_eq!(j_get["total_tvey_granted"], 25.0);
    }


    #[test]
    fn market_is_read_only_on_mainnet() {
        let m = ChainMeta { height: 1, chain_id: "veylon-mainnet".into(), genesis_hash: String::new(), holography_enabled: false, reward_address: None };
        assert_eq!(market_mainnet_gate(&m, &mk_req("POST", "/api/market/order", &[], Value::Null)).expect("closed").status, 403);
        assert_eq!(market_mainnet_gate(&m, &mk_req("DELETE", "/api/market/order/x", &[], Value::Null)).expect("closed").status, 403);
        assert!(market_mainnet_gate(&m, &mk_req("GET", "/api/market/orders", &[], Value::Null)).is_none());
        let t = ChainMeta { chain_id: "veylon-testnet-v3".into(), ..m };
        assert!(market_mainnet_gate(&t, &mk_req("POST", "/api/market/order", &[], Value::Null)).is_none());
    }

    #[test]
    fn launchpad_is_read_only_on_mainnet() {
        let mk = |chain: &str, method: &str| {
            (
                ChainMeta { height: 1, chain_id: chain.to_string(), genesis_hash: String::new(), holography_enabled: false, reward_address: None },
                mk_req(method, "/api/launchpad/create", &[], Value::Null),
            )
        };
        let (m, r) = mk("veylon-mainnet", "POST");
        assert_eq!(launchpad_mainnet_gate(&m, &r).expect("closed").status, 403);
        let (m, r) = mk("veylon-mainnet", "GET");
        assert!(launchpad_mainnet_gate(&m, &r).is_none());
        let (m, r) = mk("veylon-testnet-v3", "POST");
        assert!(launchpad_mainnet_gate(&m, &r).is_none());
    }

    #[test]
    fn launchpad_rpc_fair_launch_and_custom_studio_roundtrip() {
        let store = Arc::new(Mutex::new(LaunchpadStore::load_or_new(None)));
        let meta = ChainMeta {
            chain_id: "veylon-testnet-v3".into(),
            height: 750,
            genesis_hash: "00".repeat(32),
            holography_enabled: true,
            reward_address: None,
        };

        // 1. Create Fair Launch token
        let req_create = Request {
            method: "POST".into(),
            path: "/api/launchpad/create".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "name": "Veil Doge",
                "ticker": "VDOGE",
                "category": "Meme",
                "description": "Fair launch test",
                "creator": "vey1creator1",
                "burnable": true
            }))
            .unwrap(),
        };
        let resp = handle_launchpad_with_store(&store, &meta, &req_create);
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        let tid = body["token"]["id"].as_str().unwrap().to_string();
        assert_eq!(body["token"]["fair_launch_verified"], true);
        assert_eq!(body["token"]["vey_domain"], "vdoge.vey");

        // 2. Anti-sniper blocks >2% buy within 60s
        let req_snipe = Request {
            method: "POST".into(),
            path: "/api/launchpad/buy".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": tid,
                "buyer": "vey1sniper99",
                "vey_amount": 25.0
            }))
            .unwrap(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_snipe).status, 429);

        // 3. Normal buy under 2% succeeds
        let req_buy = Request {
            method: "POST".into(),
            path: "/api/launchpad/buy".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": tid,
                "buyer": "vey1alice99",
                "vey_amount": 5.0
            }))
            .unwrap(),
        };
        let buy_resp = handle_launchpad_with_store(&store, &meta, &req_buy);
        assert_eq!(buy_resp.status, 200);
        let buy_json: Value = serde_json::from_slice(&buy_resp.body).unwrap();
        let bought = buy_json["outcome"]["trade"]["token_amount"].as_f64().unwrap();
        assert!(bought > 0.0);

        // 4. Traded token cannot be deleted
        let mut q = HashMap::new();
        q.insert("creator".into(), "vey1creator1".into());
        let req_del = Request {
            method: "DELETE".into(),
            path: format!("/api/launchpad/token/{tid}"),
            query: q,
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: Vec::new(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_del).status, 403);

        // 5. Post comment
        let req_cmt = Request {
            method: "POST".into(),
            path: "/api/launchpad/comment".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": tid,
                "author": "vey1alice99",
                "text": "King of the Veil!"
            }))
            .unwrap(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_cmt).status, 200);

        // 6. Custom Token Studio (Direct Utility, mintable with cap, burnable)
        let req_custom = Request {
            method: "POST".into(),
            path: "/api/launchpad/create".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "name": "Nexus Credits",
                "ticker": "NXC",
                "category": "Game",
                "description": "In-game utility token",
                "creator": "vey1studio1",
                "total_supply": 1000000.0,
                "decimals": 2,
                "mintable": true,
                "max_supply": 1500000.0,
                "burnable": true,
                "launch_mode": "direct"
            }))
            .unwrap(),
        };
        let c_resp = handle_launchpad_with_store(&store, &meta, &req_custom);
        assert_eq!(c_resp.status, 200);
        let c_json: Value = serde_json::from_slice(&c_resp.body).unwrap();
        let cid = c_json["token"]["id"].as_str().unwrap().to_string();

        // Mint 200k to player -> ok
        let req_mint = Request {
            method: "POST".into(),
            path: "/api/launchpad/mint".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": cid,
                "creator": "vey1studio1",
                "to": "vey1player1",
                "amount": 200000.0
            }))
            .unwrap(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_mint).status, 200);

        // Mint past max_supply -> 400
        let req_over = Request {
            method: "POST".into(),
            path: "/api/launchpad/mint".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": cid,
                "creator": "vey1studio1",
                "to": "vey1player1",
                "amount": 500000.0
            }))
            .unwrap(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_over).status, 400);

        // Burn 50k -> ok
        let req_burn = Request {
            method: "POST".into(),
            path: "/api/launchpad/burn".into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: serde_json::to_vec(&json!({
                "token_id": cid,
                "holder": "vey1player1",
                "amount": 50000.0
            }))
            .unwrap(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_burn).status, 200);

        // Untraded direct token can be deleted by creator
        let mut q2 = HashMap::new();
        q2.insert("creator".into(), "vey1studio1".into());
        let req_del2 = Request {
            method: "DELETE".into(),
            path: format!("/api/launchpad/token/{cid}"),
            query: q2,
            headers: HashMap::new(),
            peer: "127.0.0.1:0".parse().unwrap(),
            conn_id: Some(1),
            body: Vec::new(),
        };
        assert_eq!(handle_launchpad_with_store(&store, &meta, &req_del2).status, 200);
    }

}
