//! Developer testnet only: Capsule v2, files up to 1 GiB on pooled nodes (prototype).
//!
//! The browser sends a file in 2 MiB chunks (encrypted on the device first when it is private).
//! The coordinator splits each chunk into 8 Reed-Solomon pieces (any 4 rebuild it) and puts them on
//! 8 different worker processes, each inside its owner's disk, traffic and concurrency limits. It
//! keeps only the record: per-chunk manifests and SHA-256 hashes, who holds which piece, visibility,
//! share codes (as hashes of hashes) and the payment state. L1 gets no file bytes at all: finished
//! capsules are batched into one Merkle root per L2 data commit, and each capsule keeps its path.
//!
//! Blocks and transfers come first: uploads pause while the node's mempool is backed up, and the
//! coordinator serves a fixed number of uploads and reads at a time (`503` + `Retry-After` beyond).
//! One coordinator is a single point of control; this measures the mechanics, it is not the
//! decentralised network, and it changes no consensus rule.
//!
//! Routes (all under `/api/capsule/f/`): info, quote, new, list, share/open, takedown (this machine
//! only), `<id>` (record), `<id>/c/<i>` (POST upload, GET read), `<id>/status`, `<id>/finish`,
//! `<id>/raw` (Range), `<id>/ticket`, `<id>/site/<ticket>/<path>`, `<id>/set`, `<id>/share`,
//! `<id>/revoke`, `<id>/report`, `<id>/delete`, `<id>/tamper` (this machine only).
//! Owner: `?t=<owner token>`. Share: `?s=<hex sha256 of the code>`; the coordinator never sees a code.

use crate::genesis_builder::now_ms;
use crate::pownode::{log, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use veylon_net::{Request, Response};
use veylon_storage::Manifest;

pub const CHUNK: u64 = 2 << 20;
const K: usize = 4;
const N: usize = 8;
/// A chunk is accepted once this many pieces are placed; repair adds the rest.
const MIN_PLACED: usize = 6;
/// AES-GCM adds this tag to every chunk the browser encrypts.
const SEAL: u64 = 16;
const MIB: u64 = 1 << 20;
const DAY_MS: u64 = 86_400_000;
const FREE_BYTES: u64 = 25 * MIB;
const FREE_DAYS: u64 = 7;
const MAX_DAYS: u64 = 365;
/// Test price: base units per MiB per day (1 VEY = 10^9 base units).
const PRICE_MIB_DAY: u64 = 20_000;
const MIN_PRICE: u64 = 1_000_000;
/// Test price of deleting a finished capsule (base units). Uploading and deleting cost VEY, editing costs
/// nothing (owner decision 2026-12-22). A flat fee also stops free-tier recycling (upload, delete, upload).
const DELETE_FEE: u64 = 100_000;
const UPLOAD_SLOTS: usize = 3;
const READ_SLOTS: usize = 6;
const CACHE_CHUNKS: usize = 12;
const UP_WITHIN: Duration = Duration::from_millis(3500);
const REPAIR_AFTER: Duration = Duration::from_secs(30);
const SHARD_TIMEOUT: Duration = Duration::from_secs(5);
const GUESSES_PER_MIN: u32 = 12;
const MAX_CAPSULES: usize = 300;
/// Uploads wait while more transactions than this are waiting for a block.
const MEMPOOL_YIELD: usize = 200;
const BATCH_EVERY: Duration = Duration::from_secs(90);
const ROLLUP: u32 = 5_645_002;
const STALE_UPLOAD_MS: u64 = 3 * 3600 * 1000;
const MAX_NAME: usize = 200;
const MAX_ZIP_ENTRIES: usize = 50_000;
const MAX_ZIP_RATIO: u64 = 100;
const MAX_UNZIPPED: u64 = 8 << 30;
const MAX_SITE_FILE: u64 = 32 * MIB;
const TICKET_LIFE: Duration = Duration::from_secs(1800);

#[derive(Clone, Serialize, Deserialize, Default)]
struct Share {
    id: String,
    label: String,
    /// sha256 of the hex proof the device sends; the proof itself is sha256 of the code
    proof: String,
    /// the file key, wrapped on the owner's device with a key derived from the code (private only)
    wrapped: String,
    download: bool,
    created_ms: u64,
    expires_ms: u64,
    one_time: bool,
    opens: u32,
    first_open_ms: Option<u64>,
    reads: u64,
    last_ms: Option<u64>,
    revoked_ms: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Pay {
    mode: String,
    days: u64,
    price: u64,
    paid: u64,
    paid_ms: Option<u64>,
    memo: String,
    /// Exact amount to send to the Genesis Treasury (price plus a few base units that tie it to this capsule).
    #[serde(default)]
    due: u64,
    #[serde(default)]
    tx: String,
    /// Chain height to start looking for the payment at (0 = set on the first check).
    #[serde(default)]
    from_h: u64,
}

/// Payment for deleting a finished capsule: the owner asks, pays with the memo, then deletes.
#[derive(Clone, Serialize, Deserialize, Default)]
struct DelPay {
    fee: u64,
    paid: u64,
    memo: String,
    asked_ms: Option<u64>,
    paid_ms: Option<u64>,
    #[serde(default)]
    due: u64,
    #[serde(default)]
    tx: String,
    #[serde(default)]
    from_h: u64,
}

/// Keeping a file longer: the owner asks, pays the Genesis Treasury the exact amount, and the end date moves.
#[derive(Clone, Serialize, Deserialize, Default)]
struct Renew {
    price: u64,
    days: u64,
    due: u64,
    tx: String,
    from_h: u64,
    asked_ms: Option<u64>,
    count: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Proof {
    batch: u64,
    index: usize,
    count: usize,
    leaf: String,
    path: Vec<String>,
    batch_root: String,
    tx: Option<String>,
    tx_bytes: usize,
    height: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Cap {
    id: String,
    name: String,
    kind: String,
    mime: String,
    size: u64,
    chunks: u64,
    encrypted: bool,
    visibility: String,
    licence: String,
    owner: String,
    created_ms: u64,
    expires_ms: u64,
    sha256: Option<String>,
    manifests: Vec<Option<Manifest>>,
    chunk_sha: Vec<String>,
    place: Vec<Vec<String>>,
    first_chunk_ms: Option<u64>,
    finished_ms: Option<u64>,
    root: Option<String>,
    safety: Vec<String>,
    rejected: Option<String>,
    takedown: Option<String>,
    reports: Vec<(u64, String)>,
    shares: Vec<Share>,
    views: u64,
    reads: u64,
    pay: Pay,
    #[serde(default)]
    del: DelPay,
    #[serde(default)]
    renew: Renew,
    key: Option<String>,
    proof: Option<Proof>,
    site: bool,
}

impl Cap {
    fn chunk_len(&self, i: u64) -> u64 {
        let plain = CHUNK.min(self.size - i * CHUNK);
        plain + if self.encrypted { SEAL } else { 0 }
    }
    fn done(&self) -> usize {
        self.manifests.iter().filter(|m| m.is_some()).count()
    }
    fn live(&self) -> bool {
        self.finished_ms.is_some() && self.rejected.is_none() && self.takedown.is_none()
    }
    fn paid(&self) -> bool {
        self.pay.price == 0 || self.pay.paid >= self.pay.price
    }
    /// What deleting costs now: nothing for an unfinished, rejected or taken-down capsule (clean-up
    /// must stay free), otherwise the flat fee. `None` = free.
    fn delete_due(&self, fee: u64) -> Option<u64> {
        (fee > 0 && self.live()).then_some(fee)
    }
}

/// A few base units (1 to 9999, under 0.00001 VEY) that tie one payment to one capsule and one purpose.
fn pay_tag(id: &str, what: &str) -> u64 {
    let h = veylon_capsule::hash("veylon.capsule2.paytag.v1", &[id.as_bytes(), what.as_bytes()]);
    1 + u64::from_le_bytes(h[..8].try_into().unwrap()) % 9999
}

fn hex32(h: &[u8; 32]) -> String {
    veylon_crypto::hash::to_hex(h)
}

/// Transfers to the Genesis Treasury in blocks `from..=tip`: (amount, tx hash). The chain, not this
/// service, holds the money: nobody here can spend it.
fn treasury_in(node: &Shared, from: u64) -> (u64, Vec<(u64, String)>) {
    let n = node.lock().unwrap();
    let tip = n.chain.height();
    let vault = veylon_types::treasury::treasury_id(&n.chain.genesis.chain_id);
    let mut out = vec![];
    for h in from.max(1)..=tip {
        if let Some(b) = n.chain.block_at(h) {
            for t in &b.txs {
                if let veylon_types::Tx::Transfer { to, amount, .. } = t {
                    if *to == vault {
                        out.push((*amount, hex32(&t.hash())));
                    }
                }
            }
        }
    }
    (tip, out)
}

fn vault_hex(node: &Shared) -> String {
    let n = node.lock().unwrap();
    hex32(&veylon_types::treasury::treasury_id(&n.chain.genesis.chain_id))
}

fn delete_fee() -> u64 {
    env_u64("QV_CAPSULE_DELETE_FEE", DELETE_FEE)
}

struct Store {
    url: String,
    token: String,
    seen: Instant,
    bad: u32,
}

#[derive(Default, Serialize, Clone)]
struct Counters {
    bytes_in: u64,
    bytes_out: u64,
    chunks_in: u64,
    chunks_out: u64,
    cache_hits: u64,
    busy_upload: u64,
    busy_read: u64,
    yield_to_chain: u64,
    shards_rejected: u64,
    shards_missing: u64,
    repaired_shards: u64,
    repair_bytes: u64,
    audits_ok: u64,
    audits_bad: u64,
    gc_capsules: u64,
    guesses_refused: u64,
    zip_rejected: u64,
    spoof_rejected: u64,
    meta_rejected: u64,
}

#[derive(Default)]
struct St {
    caps: BTreeMap<String, Cap>,
    stores: BTreeMap<String, Store>,
    cache: VecDeque<((String, u64), Arc<Vec<u8>>)>,
    guesses: HashMap<String, (Instant, u32)>,
    tickets: HashMap<String, (String, Option<String>, Instant)>,
    new_at: HashMap<String, Instant>,
    batch_seq: u64,
    batches: Vec<Value>,
    events: VecDeque<(u64, String)>,
    reads: VecDeque<Value>,
    n: Counters,
    unsaved: HashSet<String>,
}

impl St {
    fn event(&mut self, t: impl Into<String>) {
        self.events.push_front((now_ms(), t.into()));
        self.events.truncate(80);
    }
    fn up(&self) -> Vec<(String, String, String)> {
        self.stores.iter().filter(|(_, s)| s.seen.elapsed() < UP_WITHIN).map(|(k, s)| (k.clone(), s.url.clone(), s.token.clone())).collect()
    }
    #[allow(dead_code)]
    fn is_up(&self, node: &str) -> bool {
        self.stores.get(node).is_some_and(|s| s.seen.elapsed() < UP_WITHIN)
    }
}

struct Files {
    dir: PathBuf,
    max_bytes: u64,
    st: Mutex<St>,
    uploads: AtomicUsize,
    readers: AtomicUsize,
    audit_seq: AtomicU64,
}

static FILES: OnceLock<Arc<Files>> = OnceLock::new();

/// Releases a slot when dropped.
struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
fn take(c: &AtomicUsize, max: usize) -> Option<Slot<'_>> {
    if c.fetch_add(1, Ordering::SeqCst) >= max {
        c.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(Slot(c))
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
fn rand_hex(n: usize) -> String {
    hex::encode(&veylon_crypto::hash::random32()[..n])
}
fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}
fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

/// The one live price: size and time, once or per 30-day period. Test coins only.
pub fn quote(bytes: u64, days: u64, mode: &str) -> Value {
    let mib = bytes.div_ceil(MIB).max(1);
    let period = mode == "period";
    let days = if period { 30 } else { days.clamp(1, MAX_DAYS) };
    let free = !period && bytes <= FREE_BYTES && days <= FREE_DAYS;
    let raw = mib * days * PRICE_MIB_DAY;
    let price = if free { 0 } else { raw.max(MIN_PRICE) };
    json!({"bytes": bytes, "mib": mib, "days": days, "mode": if period {"period"} else {"once"}, "free": free, "price": price,
        "price_vey": format!("{}.{:09}", price / 1_000_000_000, price % 1_000_000_000),
        "per": if period {"every 30 days"} else {"once"}, "rate_per_mib_day": PRICE_MIB_DAY,
        "free_tier": {"bytes": FREE_BYTES, "days": FREE_DAYS}, "delete_fee": delete_fee(), "edit_fee": 0,
        "stored_as": "8 pieces, any 4 rebuild it (2x the size on nodes); the price already includes it",
        "goes_to": "the Genesis Treasury, by a plain transfer; nobody here holds your money (nothing is burned)",
        "hidden_fees": 0, "note": "TESTNET test coins; not a mainnet price"})
}

// ------------------------------------------------------------------ piece transport

fn blob_put(url: &str, token: &str, name: &str, data: &[u8]) -> Result<(), String> {
    let (st, b) = veylon_net::request(url, "POST", &format!("/blob/{name}?k={token}"), Some(data), SHARD_TIMEOUT)?;
    if st == 200 {
        Ok(())
    } else {
        Err(format!("{st} {}", String::from_utf8_lossy(&b).chars().take(120).collect::<String>()))
    }
}
fn blob_get(url: &str, token: &str, name: &str) -> Result<Vec<u8>, String> {
    let (st, b) = veylon_net::request(url, "GET", &format!("/blob/{name}?k={token}"), None, SHARD_TIMEOUT)?;
    if st == 200 {
        Ok(b)
    } else {
        Err(format!("{st}"))
    }
}
fn blob_del(url: &str, token: &str, name: &str) {
    let _ = veylon_net::request(url, "DELETE", &format!("/blob/{name}?k={token}"), None, SHARD_TIMEOUT);
}
fn piece(id: &str, i: u64, j: usize) -> String {
    format!("{id}-{i}-{j}")
}

/// Free bytes on the storage processes that answer, how many of them still take a full piece, and how many answered.
fn free_space(up: &[(String, String, String)]) -> (u64, usize, usize) {
    let piece_max = (CHUNK + SEAL) / K as u64 + 1;
    let free: Vec<u64> = std::thread::scope(|s| {
        let hs: Vec<_> = up
            .iter()
            .map(|u| {
                s.spawn(move || {
                    let (st, b) = veylon_net::request(&u.1, "GET", &format!("/blob-info?k={}", u.2), None, SHARD_TIMEOUT).ok()?;
                    let v: Value = serde_json::from_slice(&b).ok().filter(|_| st == 200)?;
                    Some(v["disk"].as_u64()?.saturating_sub(v["used"].as_u64()?))
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    });
    (free.iter().sum(), free.iter().filter(|f| **f >= piece_max).count(), free.len())
}

/// Nodes in a fixed pseudo-random order for one chunk, so pieces spread evenly.
fn order(up: &[(String, String, String)], id: &str, i: u64) -> Vec<(String, String, String)> {
    let mut v: Vec<([u8; 32], (String, String, String))> =
        up.iter().map(|u| (veylon_capsule::hash("veylon.capsule2.place.v1", &[id.as_bytes(), &i.to_le_bytes(), u.0.as_bytes()]), u.clone())).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.into_iter().map(|x| x.1).collect()
}

// ------------------------------------------------------------------ the zip check

#[derive(Clone, Debug)]
struct ZEntry {
    name: String,
    method: u16,
    csize: u64,
    usize: u64,
    offset: u64,
}

fn u16le(b: &[u8], i: usize) -> u64 {
    b.get(i..i + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as u64).unwrap_or(0)
}
fn u32le(b: &[u8], i: usize) -> u64 {
    b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as u64).unwrap_or(0)
}
fn u64le(b: &[u8], i: usize) -> u64 {
    b.get(i..i + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap())).unwrap_or(0)
}

/// Read the central directory of a ZIP. `read(start, len)` reads bytes of the file.
fn zip_entries(size: u64, read: &dyn Fn(u64, u64) -> Result<Vec<u8>, String>) -> Result<Vec<ZEntry>, String> {
    let tail_len = size.min(65_557);
    let tail = read(size - tail_len, tail_len)?;
    let e = (0..tail.len().saturating_sub(21)).rev().find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]).ok_or("not a ZIP: no end record")?;
    let (mut count, mut cd_size, mut cd_off) = (u16le(&tail, e + 10), u32le(&tail, e + 12), u32le(&tail, e + 16));
    if count == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff {
        // ZIP64: the locator sits just before the end record
        let l = e.checked_sub(20).ok_or("broken ZIP64 locator")?;
        if tail[l..l + 4] != [0x50, 0x4b, 0x06, 0x07] {
            return Err("broken ZIP64 locator".into());
        }
        let rec = read(u64le(&tail, l + 8), 56)?;
        if rec.len() < 56 || rec[..4] != [0x50, 0x4b, 0x06, 0x06] {
            return Err("broken ZIP64 end record".into());
        }
        count = u64le(&rec, 32);
        cd_size = u64le(&rec, 40);
        cd_off = u64le(&rec, 48);
    }
    if count as usize > MAX_ZIP_ENTRIES {
        return Err(format!("too many entries ({count}, limit {MAX_ZIP_ENTRIES})"));
    }
    if cd_size > 16 * MIB || cd_off.saturating_add(cd_size) > size {
        return Err("central directory out of range".into());
    }
    let cd = read(cd_off, cd_size)?;
    let mut out = vec![];
    let mut p = 0usize;
    while out.len() < count as usize {
        if cd.get(p..p + 4) != Some(&[0x50, 0x4b, 0x01, 0x02][..]) {
            return Err("broken central directory".into());
        }
        let (method, mut csize, mut usz) = (u16le(&cd, p + 10) as u16, u32le(&cd, p + 20), u32le(&cd, p + 24));
        let (nl, el, cl) = (u16le(&cd, p + 28) as usize, u16le(&cd, p + 30) as usize, u16le(&cd, p + 32) as usize);
        let mut offset = u32le(&cd, p + 42);
        let name_b = cd.get(p + 46..p + 46 + nl).ok_or("broken entry name")?;
        let name = String::from_utf8_lossy(name_b).to_string();
        let mut x = p + 46 + nl;
        let xend = x + el;
        while x + 4 <= xend {
            let (tag, len) = (u16le(&cd, x), u16le(&cd, x + 2) as usize);
            if tag == 1 {
                let mut q = x + 4;
                if usz == 0xffff_ffff {
                    usz = u64le(&cd, q);
                    q += 8;
                }
                if csize == 0xffff_ffff {
                    csize = u64le(&cd, q);
                    q += 8;
                }
                if offset == 0xffff_ffff {
                    offset = u64le(&cd, q);
                }
            }
            x += 4 + len;
        }
        out.push(ZEntry { name, method, csize, usize: usz, offset });
        p = xend + cl;
    }
    Ok(out)
}

/// Zip bomb, overlapping entries and path traversal. Returns notes for the record.
fn zip_check(size: u64, entries: &[ZEntry]) -> Result<Vec<String>, String> {
    let mut notes = vec![];
    for z in entries {
        let n = &z.name;
        if n.contains("..") || n.starts_with('/') || n.contains('\\') || n.contains(':') || n.contains('\0') {
            return Err(format!("path traversal in entry name: {}", n.chars().take(80).collect::<String>()));
        }
        if z.usize > 50 * MIB && z.csize > 0 && z.usize / z.csize > 1000 {
            return Err(format!("zip bomb: one entry expands {}x", z.usize / z.csize));
        }
    }
    let total: u64 = entries.iter().map(|z| z.usize).sum();
    if total > MAX_UNZIPPED {
        return Err(format!("zip bomb: expands to {} MiB (limit {} MiB)", total / MIB, MAX_UNZIPPED / MIB));
    }
    if total > 64 * MIB && total / size.max(1) > MAX_ZIP_RATIO {
        return Err(format!("zip bomb: expands {}x overall (limit {MAX_ZIP_RATIO}x)", total / size.max(1)));
    }
    // entries that share bytes (the overlapping kind of bomb)
    let mut spans: Vec<(u64, u64)> = entries.iter().filter(|z| !z.name.ends_with('/')).map(|z| (z.offset, z.offset + 30 + z.name.len() as u64 + z.csize)).collect();
    spans.sort();
    if spans.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err("zip bomb: entries overlap each other".into());
    }
    let nested = entries.iter().filter(|z| z.name.to_ascii_lowercase().ends_with(".zip")).count();
    if nested > 0 {
        notes.push(format!("{nested} archives inside; the viewer never opens nested archives by itself"));
    }
    if entries.iter().any(|z| z.name.to_ascii_lowercase().contains("vbaproject.bin")) {
        notes.push("contains Office macros; they are never run here".into());
    }
    notes.push(format!("ZIP checked: {} entries, {} MiB unpacked, no traversal, no overlap", entries.len(), total.div_ceil(MIB)));
    Ok(notes)
}

// ------------------------------------------------------------------ what a file is

/// What the bytes are, from their first bytes, not from the name.
fn sniff(head: &[u8]) -> (&'static str, &'static str) {
    let s = |p: &[u8]| head.starts_with(p);
    let at = |i: usize, p: &[u8]| head.get(i..i + p.len()) == Some(p);
    if at(4, b"ftyp") {
        return if at(8, b"M4A ") { ("audio", "audio/mp4") } else { ("video", "video/mp4") };
    }
    if s(&[0x1a, 0x45, 0xdf, 0xa3]) {
        return ("video", "video/webm");
    }
    if s(b"ID3") || (head.len() > 1 && head[0] == 0xff && head[1] & 0xe0 == 0xe0) {
        return ("audio", "audio/mpeg");
    }
    if s(b"RIFF") && at(8, b"WAVE") {
        return ("audio", "audio/wav");
    }
    if s(b"OggS") {
        return ("audio", "audio/ogg");
    }
    if s(b"fLaC") {
        return ("audio", "audio/flac");
    }
    if s(b"%PDF-") {
        return ("pdf", "application/pdf");
    }
    if s(&[0x89, b'P', b'N', b'G']) {
        return ("image", "image/png");
    }
    if s(&[0xff, 0xd8, 0xff]) {
        return ("image", "image/jpeg");
    }
    if s(b"GIF8") {
        return ("image", "image/gif");
    }
    if s(b"RIFF") && at(8, b"WEBP") {
        return ("image", "image/webp");
    }
    if s(b"PK\x03\x04") || s(b"PK\x05\x06") {
        return ("zip", "application/zip");
    }
    if s(&[0xd0, 0xcf, 0x11, 0xe0]) {
        return ("office-old", "application/octet-stream");
    }
    if s(b"MZ") {
        return ("program", "application/octet-stream");
    }
    if s(&[0x7f, b'E', b'L', b'F']) {
        return ("program", "application/octet-stream");
    }
    if s(&[0x1f, 0x8b]) {
        return ("archive", "application/gzip");
    }
    if s(&[0xfd, b'7', b'z', b'X', b'Z']) || s(b"7z\xbc\xaf") || s(b"Rar!") || s(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return ("archive", "application/octet-stream");
    }
    let sample = &head[..head.len().min(4096)];
    let text = std::str::from_utf8(sample).is_ok() || std::str::from_utf8(&sample[..sample.len().saturating_sub(3)]).is_ok();
    if text && !sample.contains(&0) {
        let lower = String::from_utf8_lossy(&sample[..sample.len().min(512)]).to_ascii_lowercase();
        if lower.contains("<svg") || lower.contains("<!doctype html") || lower.contains("<html") || lower.contains("<script") {
            return ("markup", "text/plain; charset=utf-8");
        }
        return ("text", "text/plain; charset=utf-8");
    }
    ("binary", "application/octet-stream")
}

/// The family a name promises. None: no promise (any content is fine, offered as a download).
fn promised(name: &str) -> Option<&'static [&'static str]> {
    let ext = name.rsplit_once('.').map(|x| x.1.to_ascii_lowercase()).unwrap_or_default();
    Some(match ext.as_str() {
        "mp4" | "m4v" | "mov" | "webm" | "mkv" => &["video"],
        "mp3" | "wav" | "ogg" | "oga" | "flac" | "m4a" | "opus" => &["audio", "video"],
        "pdf" => &["pdf"],
        "png" | "jpg" | "jpeg" | "gif" | "webp" => &["image"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "jar" | "apk" => &["zip"],
        "doc" | "xls" | "ppt" => &["office-old"],
        "txt" | "md" | "csv" | "json" | "rs" | "py" | "js" | "ts" | "c" | "h" | "cpp" | "go" | "java" | "toml" | "yaml" | "yml" | "sh" | "log" => &["text"],
        "html" | "htm" | "svg" | "xml" => &["markup", "text"],
        "exe" | "dll" | "msi" | "elf" | "bin" | "so" => &["program", "binary"],
        "gz" | "tgz" | "xz" | "7z" | "rar" | "zst" => &["archive"],
        _ => return None,
    })
}

// ------------------------------------------------------------------ the coordinator side

impl Files {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn save(&self, st: &St, id: &str) {
        if let Some(c) = st.caps.get(id) {
            if let Ok(b) = serde_json::to_vec(c) {
                let tmp = self.dir.join(format!("{id}.tmp"));
                if std::fs::write(&tmp, b).is_ok() {
                    let _ = std::fs::rename(tmp, self.path(id));
                }
            }
        } else {
            let _ = std::fs::remove_file(self.path(id));
        }
    }

    fn load(&self) {
        let mut st = self.lock();
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "json") {
                    if let Some(c) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Cap>(&b).ok()) {
                        st.batch_seq = st.batch_seq.max(c.proof.as_ref().map(|p| p.batch).unwrap_or(0));
                        st.caps.insert(c.id.clone(), c);
                    }
                }
            }
        }
        let n = st.caps.len();
        st.event(format!("coordinator loaded {n} capsule records"));
    }

    fn owner_of(c: &Cap, req: &Request) -> bool {
        req.q("t").is_some_and(|t| t.len() >= 32 && sha_hex(t.as_bytes()) == c.owner)
    }

    /// Who may read this capsule: owner, a valid share, or anyone when public and live.
    /// Returns the share index when a share was used.
    fn access(st: &mut St, id: &str, req: &Request) -> Result<(bool, Option<usize>), (u16, String)> {
        let ip = req.client_ip();
        let c = st.caps.get(id).ok_or((404, "no such capsule".to_string()))?;
        if Self::owner_of(c, req) {
            return Ok((true, None));
        }
        if c.takedown.is_some() {
            return Err((451, "taken down".into()));
        }
        if let Some(s) = req.q("s") {
            if !hex_ok(s, 64) {
                return Err((400, "bad share proof".into()));
            }
            let h = sha_hex(s.as_bytes());
            let now = now_ms();
            let found = c.shares.iter().position(|x| x.proof == h);
            let Some(i) = found else {
                return Err(Self::guess(st, &ip));
            };
            let sh = &c.shares[i];
            if sh.revoked_ms.is_some() {
                return Err((410, "this code was revoked by the owner".into()));
            }
            if now > sh.expires_ms {
                return Err((410, "this code has expired".into()));
            }
            if !c.live() {
                return Err((409, "not ready yet".into()));
            }
            return Ok((false, Some(i)));
        }
        if c.visibility == "public" && c.live() && c.paid() {
            return Ok((false, None));
        }
        // private capsules do not exist for anyone else
        Err((404, "no such capsule".into()))
    }

    fn guess(st: &mut St, ip: &str) -> (u16, String) {
        let e = st.guesses.entry(ip.to_string()).or_insert((Instant::now(), 0));
        if e.0.elapsed() > Duration::from_secs(60) {
            *e = (Instant::now(), 0);
        }
        e.1 += 1;
        if e.1 > GUESSES_PER_MIN {
            st.n.guesses_refused += 1;
            return (429, "too many wrong codes; wait a minute".into());
        }
        (404, "no capsule for this code".into())
    }

    fn new_capsule(&self, req: &Request) -> Result<Value, (u16, String)> {
        if req.body.len() > 4096 {
            self.lock().n.meta_rejected += 1;
            return Err((413, "metadata over 4 KiB".into()));
        }
        let b: Value = serde_json::from_slice(&req.body).map_err(|_| (400, "need JSON".to_string()))?;
        let name = b["name"].as_str().unwrap_or("").trim().to_string();
        let size = b["size"].as_u64().unwrap_or(0);
        let encrypted = b["encrypted"].as_bool().unwrap_or(false);
        let visibility = if b["visibility"].as_str() == Some("public") { "public" } else { "private" };
        let licence = b["licence"].as_str().unwrap_or("all rights reserved").chars().take(64).collect::<String>();
        let mode = b["mode"].as_str().unwrap_or("once");
        let days = b["days"].as_u64().unwrap_or(FREE_DAYS);
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
            self.lock().n.meta_rejected += 1;
            return Err((400, format!("file name: 1 to {MAX_NAME} bytes, no slashes or control characters")));
        }
        if size == 0 || size > self.max_bytes {
            return Err((413, format!("size: 1 byte to {} MiB on this test node", self.max_bytes / MIB)));
        }
        if encrypted && visibility == "public" {
            return Err((400, "a public capsule is not encrypted; choose private to encrypt".into()));
        }
        let sha = b["sha256"].as_str().filter(|s| hex_ok(s, 64)).map(String::from);
        let q = quote(size, days, mode);
        // refuse before any payment when the pieces cannot fit: never take money and stop half way
        let (up, promised) = {
            let st = self.lock();
            // room that paid uploads still in progress will take
            let promised: u64 = st.caps.values().filter(|c| c.finished_ms.is_none() && c.pay.price > 0 && c.paid()).map(|c| (c.chunks - c.done() as u64) * (CHUNK + SEAL) * N as u64 / K as u64).sum();
            (st.up(), promised)
        };
        if up.len() >= MIN_PLACED {
            let need = (size + SEAL * size.div_ceil(CHUNK)) * N as u64 / K as u64;
            let (free, open, answered) = free_space(&up);
            let free = free.saturating_sub(promised);
            if answered >= MIN_PLACED && (open < MIN_PLACED || need + need / 10 > free) {
                return Err((507, format!("not enough free space on the storage nodes: this file needs {} MiB of pieces, {} MiB are free; nothing is to be paid", need.div_ceil(MIB), free / MIB)));
            }
        }
        let ip = req.client_ip();
        let mut st = self.lock();
        if !crate::pownode::is_local(req) {
            if st.new_at.get(&ip).is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
                return Err((429, "one new capsule every 5 seconds".into()));
            }
            st.new_at.retain(|_, t| t.elapsed() < Duration::from_secs(5));
            st.new_at.insert(ip, Instant::now());
        }
        if st.caps.len() >= MAX_CAPSULES {
            return Err((507, "the test is full; try again after old capsules expire".into()));
        }
        let ups = st.up().len();
        if ups < MIN_PLACED {
            return Err((503, format!("only {ups} storage nodes are up; need {MIN_PLACED}")));
        }
        let token = rand_hex(32);
        let id = rand_hex(16);
        let chunks = size.div_ceil(CHUNK);
        let now = now_ms();
        let qd = q["days"].as_u64().unwrap_or(FREE_DAYS);
        let price = q["price"].as_u64().unwrap_or(0);
        let c = Cap {
            id: id.clone(),
            name: name.clone(),
            size,
            chunks,
            encrypted,
            visibility: visibility.into(),
            licence,
            owner: sha_hex(token.as_bytes()),
            created_ms: now,
            expires_ms: now + qd * DAY_MS,
            sha256: sha,
            manifests: vec![None; chunks as usize],
            chunk_sha: vec![String::new(); chunks as usize],
            place: vec![vec![]; chunks as usize],
            pay: Pay { mode: q["mode"].as_str().unwrap_or("once").into(), days: qd, price, paid: 0, paid_ms: None, memo: format!("capsule:{id}"), due: if price > 0 { price + pay_tag(&id, "up") } else { 0 }, tx: String::new(), from_h: 0 },
            kind: "pending".into(),
            mime: "application/octet-stream".into(),
            ..Default::default()
        };
        st.caps.insert(id.clone(), c);
        st.event(format!("{id}: new capsule, {} MiB in {chunks} chunks, {visibility}{}", size.div_ceil(MIB), if encrypted { ", encrypted on the device" } else { "" }));
        self.save(&st, &id);
        Ok(json!({"id": id, "owner_token": token, "chunk": CHUNK, "chunks": chunks, "seal": if encrypted { SEAL } else { 0 }, "quote": q, "pay_due": st.caps.get(&id).map(|c| c.pay.due).unwrap_or(0)}))
    }

    fn upload(&self, node: &Shared, id: &str, i: u64, req: &Request) -> Result<Value, (u16, String)> {
        let t0 = Instant::now();
        if node.lock().map(|n| n.mempool.len()).unwrap_or(0) > MEMPOOL_YIELD {
            self.lock().n.yield_to_chain += 1;
            return Err((503, "blocks and transfers go first: the chain is busy, retry in a few seconds".into()));
        }
        let Some(_slot) = take(&self.uploads, UPLOAD_SLOTS) else {
            self.lock().n.busy_upload += 1;
            return Err((503, "uploads are full; retry in a second".into()));
        };
        let up = {
            let st = self.lock();
            let c = st.caps.get(id).ok_or((404, "no such capsule".to_string()))?;
            if !Self::owner_of(c, req) {
                return Err((403, "only the owner uploads".into()));
            }
            if c.finished_ms.is_some() {
                return Err((409, "already finished".into()));
            }
            if !c.paid() {
                return Err((402, format!("payment required: send exactly {} base units to the Genesis Treasury first (the capsule opens when the transfer is in a block)", c.pay.due)));
            }
            if i >= c.chunks {
                return Err((400, "no such chunk".into()));
            }
            if req.body.len() as u64 != c.chunk_len(i) {
                return Err((400, format!("chunk {i} must be {} bytes, got {}", c.chunk_len(i), req.body.len())));
            }
            st.up()
        };
        let sha = sha_hex(&req.body);
        if req.q("h").is_some_and(|h| h != sha) {
            return Err((400, "the chunk changed on the way (hash differs); send it again".into()));
        }
        let (m, shards) = veylon_storage::encode(&format!("capsule2/{id}/{i}"), &req.body, K, N).map_err(|e| (500, e.to_string()))?;
        let cands = order(&up, id, i);
        let placed = Self::place(id, i, &shards, &cands);
        let count = placed.iter().filter(|p| !p.is_empty()).count();
        if count < MIN_PLACED {
            for (j, p) in placed.iter().enumerate() {
                if let Some(u) = cands.iter().find(|c| &c.0 == p) {
                    blob_del(&u.1, &u.2, &piece(id, i, j));
                }
            }
            let (_, open, answered) = free_space(&up);
            if answered >= MIN_PLACED && open < MIN_PLACED {
                return Err((507, "the storage nodes are full; free space or add a node, then upload again".into()));
            }
            return Err((503, format!("only {count} of 8 pieces could be placed (need {MIN_PLACED}); retry")));
        }
        let mut st = self.lock();
        let c = st.caps.get_mut(id).ok_or((404, "removed meanwhile".to_string()))?;
        c.manifests[i as usize] = Some(m);
        c.chunk_sha[i as usize] = sha;
        c.place[i as usize] = placed;
        c.first_chunk_ms.get_or_insert(now_ms());
        let done = c.done();
        st.n.bytes_in += req.body.len() as u64;
        st.n.chunks_in += 1;
        if done % 8 == 0 {
            self.save(&st, id);
        } else {
            st.unsaved.insert(id.to_string());
        }
        Ok(json!({"ok": true, "chunk": i, "placed": count, "done": done, "ms": t0.elapsed().as_millis() as u64}))
    }

    /// Put the 8 pieces on 8 different nodes, in parallel; a full or busy node is skipped.
    fn place(id: &str, i: u64, shards: &[Vec<u8>], cands: &[(String, String, String)]) -> Vec<String> {
        let mut placed = vec![String::new(); N];
        let first: Vec<Option<bool>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..N)
                .map(|j| {
                    let c = cands.get(j).cloned();
                    let data = &shards[j];
                    s.spawn(move || c.map(|c| blob_put(&c.1, &c.2, &piece(id, i, j), data).is_ok()))
                })
                .collect();
            hs.into_iter().map(|h| h.join().ok().flatten()).collect()
        });
        let mut spare = cands.iter().skip(N);
        for j in 0..N {
            if first[j] == Some(true) {
                placed[j] = cands[j].0.clone();
                continue;
            }
            for c in spare.by_ref() {
                if blob_put(&c.1, &c.2, &piece(id, i, j), &shards[j]).is_ok() {
                    placed[j] = c.0.clone();
                    break;
                }
            }
        }
        placed
    }

    fn finish(&self, id: &str, req: &Request) -> Result<Value, (u16, String)> {
        let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let (name, size, encrypted) = {
            let mut st = self.lock();
            let c = st.caps.get_mut(id).ok_or((404, "no such capsule".to_string()))?;
            if !Self::owner_of(c, req) {
                return Err((403, "only the owner".into()));
            }
            if c.finished_ms.is_some() {
                return Ok(self.record(c, true, None));
            }
            let missing: Vec<usize> = c.manifests.iter().enumerate().filter(|(_, m)| m.is_none()).map(|(i, _)| i).take(20).collect();
            if !missing.is_empty() {
                return Err((409, format!("chunks still missing: {missing:?}")));
            }
            if let Some(s) = b["sha256"].as_str().filter(|s| hex_ok(s, 64)) {
                c.sha256 = Some(s.to_string());
            }
            (c.name.clone(), c.size, c.encrypted)
        };
        // safety checks on the real bytes, read back through the pieces
        let mut notes = vec![];
        let mut verdict: Result<(), String> = Ok(());
        let (mut kind, mut mime, mut site) = ("encrypted".to_string(), "application/octet-stream".to_string(), false);
        if encrypted {
            notes.push("end-to-end encrypted on the owner's device: the coordinator and the nodes cannot read or scan it".to_string());
        } else {
            let head = self.read_range(id, 0, size.min(8192)).map_err(|e| (503, e))?;
            let (k, m) = sniff(&head);
            kind = k.into();
            mime = m.into();
            if let Some(allowed) = promised(&name) {
                if !allowed.contains(&k) {
                    verdict = Err(format!("content type spoofing: the name promises {} but the bytes are {k}", allowed[0]));
                    self.lock().n.spoof_rejected += 1;
                }
            }
            if verdict.is_ok() && k == "zip" {
                let rd = |s: u64, l: u64| self.read_range(id, s, l);
                match zip_entries(size, &rd).and_then(|e| zip_check(size, &e).map(|n| (e, n))) {
                    Ok((e, n)) => {
                        notes.extend(n);
                        let lower = name.to_ascii_lowercase();
                        kind = if lower.ends_with(".docx") {
                            "word".into()
                        } else if lower.ends_with(".xlsx") {
                            "excel".into()
                        } else if lower.ends_with(".pptx") {
                            "powerpoint".into()
                        } else {
                            "zip".into()
                        };
                        site = kind == "zip" && site_root(&e).is_some();
                    }
                    Err(e) => {
                        self.lock().n.zip_rejected += 1;
                        verdict = Err(e);
                    }
                }
            }
            if k == "program" {
                notes.push("a program: offered as a download only, never run by the viewer".into());
            }
            if k == "markup" {
                notes.push("HTML/SVG: shown as text, never run outside a site capsule's sandbox".into());
            }
        }
        let mut st = self.lock();
        let c = st.caps.get_mut(id).ok_or((404, "removed meanwhile".to_string()))?;
        c.kind = kind;
        c.mime = mime;
        c.site = site;
        c.safety = notes;
        c.finished_ms = Some(now_ms());
        let leaves: Vec<String> = c.chunk_sha.clone();
        c.root = Some(merkle_hex(&leaves));
        let out = match &verdict {
            Ok(()) => {
                let t = c.first_chunk_ms.map(|f| now_ms().saturating_sub(f)).unwrap_or(0);
                let msg = format!("{id}: finished, {} MiB in {:.1} s, kind {}", size.div_ceil(MIB), t as f64 / 1000.0, c.kind);
                st.event(msg);
                Ok(())
            }
            Err(e) => {
                c.rejected = Some(e.clone());
                let msg = format!("{id}: rejected ({e})");
                st.event(msg);
                Err(e.clone())
            }
        };
        self.save(&st, id);
        st.unsaved.remove(id);
        let c = st.caps[id].clone();
        drop(st);
        if let Err(e) = out {
            self.drop_pieces(&c);
            return Err((422, format!("rejected: {e}")));
        }
        Ok(self.record(&c, true, None))
    }

    /// Bytes `start..start+len` of a capsule, through its chunks.
    fn read_range(&self, id: &str, start: u64, len: u64) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len as usize);
        let mut pos = start;
        let end = start + len;
        while pos < end {
            let i = pos / CHUNK;
            let (data, _) = self.chunk(id, i).map_err(|e| e.1)?;
            let off = (pos - i * CHUNK) as usize;
            let take = ((end - pos) as usize).min(data.len().saturating_sub(off));
            if take == 0 {
                break;
            }
            out.extend_from_slice(&data[off..off + take]);
            pos += take as u64;
        }
        Ok(out)
    }

    /// One chunk, rebuilt from any 4 good pieces. Pieces that fail their hash are refused.
    fn chunk(&self, id: &str, i: u64) -> Result<(Arc<Vec<u8>>, Value), (u16, String)> {
        let t0 = Instant::now();
        let (m, sha, cands) = {
            let mut st = self.lock();
            if let Some(hit) = st.cache.iter().find(|x| x.0 .0 == id && x.0 .1 == i).map(|x| x.1.clone()) {
                st.n.cache_hits += 1;
                return Ok((hit, json!({"cache": true, "ms": 0})));
            }
            let c = st.caps.get(id).ok_or((404, "no such capsule".to_string()))?;
            let m = c.manifests.get(i as usize).cloned().flatten().ok_or((404, "chunk not uploaded".to_string()))?;
            let sha = c.chunk_sha[i as usize].clone();
            let mut cands: Vec<(usize, String, String, String)> = vec![];
            for (j, n) in c.place[i as usize].iter().enumerate() {
                if let Some(s) = st.stores.get(n).filter(|s| s.seen.elapsed() < UP_WITHIN) {
                    cands.push((j, n.clone(), s.url.clone(), s.token.clone()));
                }
            }
            (m, sha, cands)
        };
        let Some(_slot) = take(&self.readers, READ_SLOTS) else {
            self.lock().n.busy_read += 1;
            return Err((503, "reads are full; retry in a second".into()));
        };
        if cands.len() < K {
            return Err((503, format!("only {} of 8 pieces are on nodes that are up (need {K})", cands.len())));
        }
        // data pieces first: with all four, nothing has to be decoded
        let mut cands = cands;
        cands.sort_by_key(|c| c.0 >= K);
        let mut slots: Vec<Option<Vec<u8>>> = vec![None; N];
        let (mut good, mut bad, mut missing, mut used) = (0usize, vec![], vec![], vec![]);
        let mut next = 0usize;
        while good < K && next < cands.len() {
            let want = (K - good).min(cands.len() - next);
            let wave: Vec<(usize, String, String, String)> = cands[next..next + want].to_vec();
            next += want;
            let got: Vec<(usize, String, Result<Vec<u8>, String>)> = std::thread::scope(|s| {
                let hs: Vec<_> = wave.iter().map(|c| s.spawn(move || (c.0, c.1.clone(), blob_get(&c.2, &c.3, &piece(id, i, c.0))))).collect();
                hs.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            for (j, node, r) in got {
                match r {
                    Ok(d) if m.verify_shard(j, &d, &m.proof(j)).is_ok() => {
                        slots[j] = Some(d);
                        good += 1;
                        used.push(json!({"piece": j, "node": node}));
                    }
                    Ok(_) => bad.push((j, node)),
                    Err(_) => missing.push((j, node)),
                }
            }
        }
        if good < K {
            let mut st = self.lock();
            st.n.shards_rejected += bad.len() as u64;
            st.n.shards_missing += missing.len() as u64;
            return Err((503, format!("only {good} good pieces (need {K}); {} refused by hash, {} unreachable", bad.len(), missing.len())));
        }
        let (data, _) = veylon_storage::reconstruct(&m, slots).map_err(|e| (500, e.to_string()))?;
        if sha_hex(&data) != sha {
            return Err((500, "rebuilt chunk does not match its SHA-256".into()));
        }
        let data = Arc::new(data);
        let ms = t0.elapsed().as_millis() as u64;
        let stat = json!({"chunk": i, "ms": ms, "used": used, "refused": bad.iter().map(|b| json!({"piece": b.0, "node": b.1})).collect::<Vec<_>>(),
            "unreachable": missing.iter().map(|b| json!({"piece": b.0, "node": b.1})).collect::<Vec<_>>()});
        let mut st = self.lock();
        st.n.shards_rejected += bad.len() as u64;
        st.n.shards_missing += missing.len() as u64;
        if !bad.is_empty() {
            let msg = format!("{id}: chunk {i}: {} damaged piece(s) refused by hash and rebuilt from others", bad.len());
            st.event(msg);
        }
        if let Some(c) = st.caps.get_mut(id) {
            for (j, _) in &bad {
                // a damaged piece is replaced by the repair loop
                c.place[i as usize][*j] = String::new();
            }
        }
        st.cache.push_front(((id.to_string(), i), data.clone()));
        st.cache.truncate(CACHE_CHUNKS);
        st.reads.push_front(stat.clone());
        st.reads.truncate(40);
        Ok((data, stat))
    }

    fn drop_pieces(&self, c: &Cap) {
        let st = self.lock();
        let stores: Vec<(String, String, String)> = st.stores.iter().map(|(k, s)| (k.clone(), s.url.clone(), s.token.clone())).collect();
        drop(st);
        let id = c.id.clone();
        let place = c.place.clone();
        std::thread::spawn(move || {
            for (i, row) in place.iter().enumerate() {
                for (j, n) in row.iter().enumerate() {
                    if let Some(s) = stores.iter().find(|s| &s.0 == n) {
                        blob_del(&s.1, &s.2, &piece(&id, i as u64, j));
                    }
                }
            }
        });
    }

    /// What a reader may see. Owners also see shares, reports and the payment.
    fn record(&self, c: &Cap, owner: bool, share: Option<&Share>) -> Value {
        let placed: usize = c.place.iter().map(|r| r.iter().filter(|n| !n.is_empty()).count()).sum();
        let mut v = json!({"id": c.id, "name": c.name, "kind": c.kind, "mime": c.mime, "size": c.size, "chunk": CHUNK, "chunks": c.chunks,
            "seal": if c.encrypted { SEAL } else { 0 }, "encrypted": c.encrypted, "visibility": c.visibility, "licence": c.licence, "site": c.site,
            "created_ms": c.created_ms, "expires_ms": c.expires_ms, "finished_ms": c.finished_ms, "first_chunk_ms": c.first_chunk_ms,
            "uploaded": c.done(), "sha256": c.sha256, "root": c.root, "chunk_sha": c.chunk_sha, "safety": c.safety, "rejected": c.rejected,
            "takedown": c.takedown, "views": c.views, "pieces_placed": placed, "pieces_total": c.chunks as usize * N, "key": c.key,
            "paid": c.paid(), "proof": c.proof, "status": status(c)});
        if owner {
            v["owner"] = json!(true);
            v["pay"] = json!(c.pay);
            v["delete_pay"] = json!(c.del);
            v["renew"] = json!({"waiting": c.renew.due > 0, "send_amount": c.renew.due, "price": c.renew.price, "days": c.renew.days, "times": c.renew.count});
            v["reports"] = json!(c.reports);
            v["shares"] = json!(c
                .shares
                .iter()
                .map(|s| json!({"id": s.id, "label": s.label, "download": s.download, "created_ms": s.created_ms, "expires_ms": s.expires_ms,
                    "one_time": s.one_time, "opens": s.opens, "reads": s.reads, "last_ms": s.last_ms, "revoked_ms": s.revoked_ms}))
                .collect::<Vec<_>>());
        }
        if let Some(s) = share {
            v["share"] = json!({"id": s.id, "label": s.label, "download": s.download, "expires_ms": s.expires_ms, "one_time": s.one_time, "wrapped": s.wrapped});
        }
        v
    }

    fn set(&self, id: &str, req: &Request) -> Result<Value, (u16, String)> {
        let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let mut st = self.lock();
        let c = st.caps.get_mut(id).ok_or((404, "no such capsule".to_string()))?;
        if !Self::owner_of(c, req) {
            return Err((404, "no such capsule".into()));
        }
        let mut msg = None;
        if let Some(v) = b["visibility"].as_str() {
            match v {
                "private" => {
                    c.visibility = "private".into();
                    c.key = None;
                    msg = Some(format!("{id}: now private (only the owner and share codes)"));
                }
                "public" => {
                    if c.encrypted {
                        // the owner publishes the file key so anyone can decrypt
                        let key = b["key"].as_str().filter(|k| k.len() <= 128).ok_or((400, "an encrypted capsule needs its key to become public".to_string()))?;
                        c.key = Some(key.to_string());
                    }
                    c.visibility = "public".into();
                    msg = Some(format!("{id}: now public"));
                }
                _ => return Err((400, "visibility: public or private".into())),
            }
        }
        if let Some(l) = b["licence"].as_str() {
            c.licence = l.chars().take(64).collect();
        }
        let out = self.record(c, true, None);
        if let Some(m) = msg {
            st.event(m);
        }
        self.save(&st, id);
        st.cache.retain(|x| x.0 .0 != id);
        Ok(out)
    }

    fn share(&self, id: &str, req: &Request) -> Result<Value, (u16, String)> {
        let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let proof = b["proof"].as_str().filter(|p| hex_ok(p, 64)).ok_or((400, "need proof: hex sha256 of the code".to_string()))?;
        let hours = b["hours"].as_u64().unwrap_or(24).clamp(1, 24 * 365);
        let mut st = self.lock();
        let c = st.caps.get_mut(id).ok_or((404, "no such capsule".to_string()))?;
        if !Self::owner_of(c, req) {
            return Err((404, "no such capsule".into()));
        }
        if c.shares.iter().filter(|s| s.revoked_ms.is_none()).count() >= 50 {
            return Err((429, "at most 50 active codes per capsule".into()));
        }
        let wrapped = b["wrapped"].as_str().unwrap_or("").chars().take(256).collect::<String>();
        if c.encrypted && wrapped.is_empty() {
            return Err((400, "an encrypted capsule needs the wrapped key".into()));
        }
        let now = now_ms();
        let s = Share {
            id: rand_hex(6),
            label: b["label"].as_str().unwrap_or("").chars().take(60).collect(),
            proof: sha_hex(proof.as_bytes()),
            wrapped,
            download: b["download"].as_bool().unwrap_or(false),
            created_ms: now,
            expires_ms: (now + hours * 3_600_000).min(c.expires_ms),
            one_time: b["one_time"].as_bool().unwrap_or(false),
            ..Default::default()
        };
        let sid = s.id.clone();
        c.shares.push(s);
        let msg = format!("{id}: share code {sid} made ({} h, {})", hours, if b["download"].as_bool().unwrap_or(false) { "view + download" } else { "view only" });
        st.event(msg);
        self.save(&st, id);
        Ok(json!({"ok": true, "share": sid}))
    }

    fn revoke(&self, id: &str, req: &Request) -> Result<Value, (u16, String)> {
        let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let sid = b["share"].as_str().unwrap_or("");
        let mut st = self.lock();
        let c = st.caps.get_mut(id).ok_or((404, "no such capsule".to_string()))?;
        if !Self::owner_of(c, req) {
            return Err((404, "no such capsule".into()));
        }
        let now = now_ms();
        let s = c.shares.iter_mut().find(|s| s.id == sid).ok_or((404, "no such code".to_string()))?;
        s.revoked_ms.get_or_insert(now);
        let sid = s.id.clone();
        // site tickets made with this code die with it
        st.tickets.retain(|_, t| t.1.as_deref() != Some(sid.as_str()));
        st.event(format!("{id}: share code {sid} revoked"));
        self.save(&st, id);
        Ok(json!({"ok": true, "revoked_ms": now}))
    }

    fn open_share(&self, req: &Request) -> Result<Value, (u16, String)> {
        let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let proof = b["proof"].as_str().filter(|p| hex_ok(p, 64)).ok_or((400, "need proof".to_string()))?;
        let h = sha_hex(proof.as_bytes());
        let ip = req.client_ip();
        let mut st = self.lock();
        let found = st.caps.iter().find_map(|(id, c)| c.shares.iter().position(|s| s.proof == h).map(|i| (id.clone(), i)));
        let Some((id, i)) = found else {
            return Err(Self::guess(&mut st, &ip));
        };
        let now = now_ms();
        let c = st.caps.get_mut(&id).expect("capsule");
        if c.takedown.is_some() {
            return Err((451, "taken down".into()));
        }
        let s = &mut c.shares[i];
        if s.revoked_ms.is_some() {
            return Err((410, "this code was revoked by the owner".into()));
        }
        if now > s.expires_ms {
            return Err((410, "this code has expired".into()));
        }
        if s.one_time && s.opens >= 1 && s.first_open_ms.is_some_and(|f| now - f > 2 * 3_600_000) {
            return Err((410, "this one-time code was already used".into()));
        }
        if s.one_time && s.opens >= 1 {
            return Err((410, "this one-time code was already used".into()));
        }
        s.opens += 1;
        s.first_open_ms.get_or_insert(now);
        s.last_ms = Some(now);
        let share = s.clone();
        c.views += 1;
        let out = self.record(c, false, Some(&share));
        st.event(format!("{id}: opened with share code {}", share.id));
        self.save(&st, &id);
        Ok(out)
    }

    fn count_read(&self, id: &str, share: Option<usize>, bytes: u64) {
        let mut st = self.lock();
        st.n.bytes_out += bytes;
        st.n.chunks_out += 1;
        if let Some(c) = st.caps.get_mut(id) {
            c.reads += 1;
            if let Some(s) = share.and_then(|i| c.shares.get_mut(i)) {
                s.reads += 1;
                s.last_ms = Some(now_ms());
            }
        }
    }

    // -------------------------------------------------------------- housekeeping

    fn tick(self: &Arc<Self>, node: &Shared, last_batch: &mut Instant, last_pay: &mut Instant) {
        let now = now_ms();
        // write records that changed during uploads
        {
            let mut st = self.lock();
            let ids: Vec<String> = st.unsaved.drain().collect();
            for id in ids {
                self.save(&st, &id);
            }
            st.tickets.retain(|_, t| t.2.elapsed() < TICKET_LIFE);
        }
        // garbage: expired, abandoned uploads, taken down
        let gone: Vec<Cap> = {
            let mut st = self.lock();
            let ids: Vec<String> = st
                .caps
                .values()
                .filter(|c| now > c.expires_ms || (c.finished_ms.is_none() && now.saturating_sub(c.created_ms) > STALE_UPLOAD_MS) || (c.rejected.is_some() && now.saturating_sub(c.created_ms) > DAY_MS))
                .map(|c| c.id.clone())
                .collect();
            let mut out = vec![];
            for id in ids {
                if let Some(c) = st.caps.remove(&id) {
                    self.save(&st, &id);
                    st.n.gc_capsules += 1;
                    st.event(format!("{id}: removed (expired or abandoned); its pieces are deleted from the nodes"));
                    out.push(c);
                }
            }
            out
        };
        for c in gone {
            self.drop_pieces(&c);
        }
        self.repair_some();
        self.audit_one();
        if last_pay.elapsed() >= Duration::from_secs(15) {
            *last_pay = Instant::now();
            self.check_payments(node);
        }
        if last_batch.elapsed() >= BATCH_EVERY {
            *last_batch = Instant::now();
            self.batch(node);
        }
    }

    /// Replace pieces whose node is gone for a while, a few chunks per tick and only when no
    /// upload is running, so repair never competes with people or with the chain.
    fn repair_some(&self) {
        if self.uploads.load(Ordering::SeqCst) > 0 {
            return;
        }
        let work: Vec<(String, u64, Vec<usize>)> = {
            let st = self.lock();
            let long_gone = |n: &str| n.is_empty() || st.stores.get(n).is_none_or(|s| s.seen.elapsed() > REPAIR_AFTER);
            let mut v = vec![];
            'outer: for c in st.caps.values().filter(|c| c.live()) {
                for (i, row) in c.place.iter().enumerate() {
                    let lost: Vec<usize> = (0..N).filter(|&j| row.get(j).is_none_or(|n| long_gone(n))).collect();
                    if !lost.is_empty() {
                        v.push((c.id.clone(), i as u64, lost));
                        if v.len() >= 4 {
                            break 'outer;
                        }
                    }
                }
            }
            v
        };
        for (id, i, lost) in work {
            let Ok((data, _)) = self.chunk(&id, i) else { continue };
            let Ok((m, shards)) = veylon_storage::encode(&format!("capsule2/{id}/{i}"), &data, K, N) else { continue };
            let (holders, up) = {
                let st = self.lock();
                let Some(c) = st.caps.get(&id) else { continue };
                if c.manifests[i as usize].as_ref() != Some(&m) {
                    continue;
                }
                (c.place[i as usize].clone(), st.up())
            };
            let mut row = holders.clone();
            let mut fixed = 0;
            for j in lost {
                let free: Vec<&(String, String, String)> = up.iter().filter(|u| !row.contains(&u.0)).collect();
                let cands = order(&free.into_iter().cloned().collect::<Vec<_>>(), &id, i * 64 + j as u64);
                for c in cands.iter().take(3) {
                    if blob_put(&c.1, &c.2, &piece(&id, i, j), &shards[j]).is_ok() {
                        row[j] = c.0.clone();
                        fixed += 1;
                        break;
                    }
                }
            }
            if fixed > 0 {
                let mut st = self.lock();
                if let Some(c) = st.caps.get_mut(&id) {
                    c.place[i as usize] = row;
                }
                st.n.repaired_shards += fixed;
                st.n.repair_bytes += fixed * m.shard_size;
                st.unsaved.insert(id.clone());
                if i % 16 == 0 {
                    st.event(format!("{id}: chunk {i}: {fixed} piece(s) rebuilt on other nodes"));
                }
            }
        }
    }

    /// Ask one node for one random piece and check its hash.
    fn audit_one(&self) {
        let n = self.audit_seq.fetch_add(1, Ordering::SeqCst);
        if n % 10 != 0 {
            return;
        }
        let pick = {
            let st = self.lock();
            let live: Vec<&Cap> = st.caps.values().filter(|c| c.live()).collect();
            if live.is_empty() {
                return;
            }
            let h = veylon_capsule::hash("veylon.capsule2.audit.v1", &[&veylon_crypto::hash::random32()]);
            let r = u64::from_le_bytes(h[..8].try_into().unwrap());
            let c = live[(r % live.len() as u64) as usize];
            let i = (r >> 16) % c.chunks;
            let j = ((r >> 40) % N as u64) as usize;
            let node = c.place[i as usize].get(j).cloned().unwrap_or_default();
            let Some(s) = st.stores.get(&node).filter(|s| s.seen.elapsed() < UP_WITHIN) else { return };
            let Some(m) = c.manifests[i as usize].clone() else { return };
            (c.id.clone(), i, j, node, s.url.clone(), s.token.clone(), m)
        };
        let (id, i, j, node, url, token, m) = pick;
        let ok = blob_get(&url, &token, &piece(&id, i, j)).is_ok_and(|d| m.verify_shard(j, &d, &m.proof(j)).is_ok());
        let mut st = self.lock();
        if ok {
            st.n.audits_ok += 1;
        } else {
            st.n.audits_bad += 1;
            if let Some(s) = st.stores.get_mut(&node) {
                s.bad += 1;
            }
            if let Some(c) = st.caps.get_mut(&id) {
                c.place[i as usize][j] = String::new();
            }
            st.event(format!("{node}: failed the audit of {id} chunk {i} piece {j}; the piece will be rebuilt elsewhere"));
        }
    }

    /// Payments: a plain transfer of VEY to the Genesis Treasury (the chain's own vault, no key, no
    /// custody here). The exact amount (price plus a small tag) says which capsule and which purpose.
    fn check_payments(&self, node: &Shared) {
        let need = {
            let st = self.lock();
            st.caps.values().any(|c| (c.pay.price > 0 && c.pay.paid < c.pay.price) || (c.del.fee > 0 && c.del.paid < c.del.fee) || c.renew.due > 0)
        };
        if !need {
            return;
        }
        let tip = node.lock().unwrap().chain.height();
        let from = {
            let mut st = self.lock();
            let mut lo = u64::MAX;
            for c in st.caps.values_mut() {
                if c.pay.price > 0 && c.pay.paid < c.pay.price {
                    if c.pay.from_h == 0 {
                        c.pay.from_h = tip.saturating_sub(30).max(1);
                    }
                    lo = lo.min(c.pay.from_h);
                }
                if c.del.fee > 0 && c.del.paid < c.del.fee {
                    if c.del.from_h == 0 {
                        c.del.from_h = tip.saturating_sub(30).max(1);
                    }
                    lo = lo.min(c.del.from_h);
                }
                if c.renew.due > 0 {
                    if c.renew.from_h == 0 {
                        c.renew.from_h = tip.saturating_sub(30).max(1);
                    }
                    lo = lo.min(c.renew.from_h);
                }
            }
            lo
        };
        if from == u64::MAX {
            return;
        }
        let (_, got) = treasury_in(node, from);
        let mut st = self.lock();
        let used: HashSet<String> = st.caps.values().flat_map(|c| [c.pay.tx.clone(), c.del.tx.clone(), c.renew.tx.clone()]).filter(|t| !t.is_empty()).collect();
        let mut used = used;
        let mut done = vec![];
        for c in st.caps.values_mut() {
            if c.pay.price > 0 && c.pay.paid < c.pay.price && c.pay.due > 0 {
                if let Some(g) = got.iter().find(|g| g.0 == c.pay.due && !used.contains(&g.1)) {
                    used.insert(g.1.clone());
                    c.pay.paid = g.0;
                    c.pay.tx = g.1.clone();
                    c.pay.paid_ms = Some(now_ms());
                    if c.pay.mode == "period" {
                        c.expires_ms = c.expires_ms.max(now_ms() + 30 * DAY_MS);
                    }
                    done.push(format!("{}: paid {} VEY to the Genesis Treasury (tx {})", c.id, g.0 as f64 / 1e9, &g.1[..16]));
                    continue;
                }
            }
            if c.renew.due > 0 {
                if let Some(g) = got.iter().find(|g| g.0 == c.renew.due && !used.contains(&g.1)) {
                    used.insert(g.1.clone());
                    let days = c.renew.days.clamp(1, MAX_DAYS);
                    c.expires_ms = c.expires_ms.max(now_ms()) + days * DAY_MS;
                    c.renew.tx = g.1.clone();
                    c.renew.due = 0;
                    c.renew.from_h = 0;
                    c.renew.count += 1;
                    done.push(format!("{}: kept {} more days; paid {} VEY to the Genesis Treasury", c.id, days, g.0 as f64 / 1e9));
                    continue;
                }
            }
            if c.del.fee > 0 && c.del.paid < c.del.fee && c.del.due > 0 {
                if let Some(g) = got.iter().find(|g| g.0 == c.del.due && !used.contains(&g.1)) {
                    used.insert(g.1.clone());
                    c.del.paid = g.0;
                    c.del.tx = g.1.clone();
                    c.del.paid_ms = Some(now_ms());
                    done.push(format!("{}: delete fee paid to the Genesis Treasury; the owner can delete now", c.id));
                }
            }
        }
        for line in done {
            let id = line.split(':').next().unwrap_or("").to_string();
            st.event(line);
            self.save(&st, &id);
        }
    }

    /// One L2 data commit for all finished capsules not yet anchored: L1 sees one root.
    fn batch(&self, node: &Shared) {
        // find blocks for batches already sent
        let sent: Vec<(String, String)> = {
            let st = self.lock();
            st.caps.values().filter_map(|c| c.proof.as_ref().filter(|p| p.height.is_none() && p.tx.is_some()).map(|p| (c.id.clone(), p.tx.clone().unwrap()))).collect()
        };
        if !sent.is_empty() {
            let hashes: HashSet<String> = sent.iter().map(|s| s.1.clone()).collect();
            let found: HashMap<String, u64> = {
                let n = node.lock().unwrap();
                let tip = n.chain.height();
                let mut f = HashMap::new();
                for h in (tip.saturating_sub(300).max(1)..=tip).rev() {
                    if let Some(b) = n.chain.block_at(h) {
                        for t in &b.txs {
                            let x = veylon_crypto::hash::to_hex(&t.hash());
                            if hashes.contains(&x) {
                                f.insert(x, h);
                            }
                        }
                    }
                }
                f
            };
            let mut st = self.lock();
            for (id, tx) in sent {
                if let Some(h) = found.get(&tx) {
                    if let Some(p) = st.caps.get_mut(&id).and_then(|c| c.proof.as_mut()) {
                        p.height = Some(*h);
                    }
                    self.save(&st, &id);
                }
            }
        }
        let todo: Vec<(String, String)> = {
            let st = self.lock();
            st.caps.values().filter(|c| c.live() && c.proof.is_none()).map(|c| (c.id.clone(), leaf_of(c))).collect()
        };
        if todo.is_empty() {
            return;
        }
        let leaves: Vec<String> = todo.iter().map(|t| t.1.clone()).collect();
        let root = merkle_hex(&leaves);
        let seq = self.lock().batch_seq + 1;
        let Ok(r) = veylon_crypto::hash::from_hex32(&root) else { return };
        let data = format!("capsule2 batch {seq} n={}", todo.len()).into_bytes();
        match crate::faucet::anchor(node, ROLLUP, seq, r, data) {
            Ok(tx) => {
                let txh = veylon_crypto::hash::to_hex(&tx.hash());
                let bytes = serde_json::to_vec(&tx).map(|v| v.len()).unwrap_or(0);
                let mut st = self.lock();
                st.batch_seq = seq;
                for (k, (id, leaf)) in todo.iter().enumerate() {
                    if let Some(c) = st.caps.get_mut(id) {
                        c.proof = Some(Proof { batch: seq, index: k, count: todo.len(), leaf: leaf.clone(), path: merkle_path(&leaves, k), batch_root: root.clone(), tx: Some(txh.clone()), tx_bytes: bytes, height: None });
                    }
                    self.save(&st, id);
                }
                st.batches.push(json!({"batch": seq, "count": todo.len(), "tx": txh, "tx_bytes": bytes, "per_capsule_bytes": bytes / todo.len().max(1), "at_ms": now_ms()}));
                let msg = format!("L1: batch {seq} anchors {} capsules in one transaction of {bytes} bytes ({} bytes each)", todo.len(), bytes / todo.len().max(1));
                st.event(msg);
            }
            Err(e) => log("capsule2", &format!("batch {seq} waits: {e}")),
        }
    }

    fn info(&self, vault: &str) -> Value {
        let st = self.lock();
        let stores: Vec<Value> = st.stores.iter().map(|(k, s)| json!({"node": k, "up": s.seen.elapsed() < UP_WITHIN, "silent_ms": s.seen.elapsed().as_millis() as u64, "bad": s.bad})).collect();
        let pieces: HashMap<&str, usize> = st.caps.values().flat_map(|c| c.place.iter().flatten()).filter(|n| !n.is_empty()).fold(HashMap::new(), |mut m, n| {
            *m.entry(n.as_str()).or_insert(0) += 1;
            m
        });
        json!({"enabled": true, "chunk": CHUNK, "pieces": N, "need": K, "max_bytes": self.max_bytes, "free_tier": {"bytes": FREE_BYTES, "days": FREE_DAYS},
            "delete_fee": delete_fee(), "edit_fee": 0, "price_per_mib_day": PRICE_MIB_DAY, "upload_slots": UPLOAD_SLOTS, "read_slots": READ_SLOTS, "uploads_now": self.uploads.load(Ordering::SeqCst),
            "reads_now": self.readers.load(Ordering::SeqCst), "mempool_yield": MEMPOOL_YIELD, "stores": stores, "pieces_per_node": pieces,
            "capsules": st.caps.len(), "counters": st.n, "batches": st.batches, "recent_reads": st.reads, "rollup": ROLLUP,
            "events": st.events.iter().map(|(t, e)| json!({"t": t, "text": e})).collect::<Vec<_>>(),
            "pay_to_account": vault, "pay_to_name": "Genesis Treasury", "note": "payments are plain transfers to the Genesis Treasury; this service never holds your money"})
    }
}

fn status(c: &Cap) -> &'static str {
    if c.takedown.is_some() {
        "taken down"
    } else if c.rejected.is_some() {
        "rejected"
    } else if c.finished_ms.is_none() {
        "uploading"
    } else if !c.paid() {
        "waiting for payment"
    } else {
        "ready"
    }
}

fn leaf_of(c: &Cap) -> String {
    let s = format!("veylon.capsule2.leaf.v1|{}|{}|{}|{}|{}", c.id, c.root.clone().unwrap_or_default(), c.size, c.owner, c.created_ms);
    sha_hex(s.as_bytes())
}

fn merkle_level(v: &[String]) -> Vec<String> {
    v.chunks(2).map(|p| if p.len() == 2 { sha_hex(format!("{}{}", p[0], p[1]).as_bytes()) } else { p[0].clone() }).collect()
}
fn merkle_hex(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha_hex(b"");
    }
    let mut v = leaves.to_vec();
    while v.len() > 1 {
        v = merkle_level(&v);
    }
    v[0].clone()
}
fn merkle_path(leaves: &[String], mut i: usize) -> Vec<String> {
    let mut v = leaves.to_vec();
    let mut out = vec![];
    while v.len() > 1 {
        let sib = i ^ 1;
        out.push(if sib < v.len() { format!("{}{}", if sib < i { "L" } else { "R" }, v[sib]) } else { "-".into() });
        v = merkle_level(&v);
        i /= 2;
    }
    out
}

/// The folder of a site inside a ZIP: where `index.html` is, at the top or one level down.
fn site_root(e: &[ZEntry]) -> Option<String> {
    if e.iter().any(|z| z.name == "index.html") {
        return Some(String::new());
    }
    e.iter().filter_map(|z| z.name.strip_suffix("index.html").filter(|p| p.matches('/').count() == 1 && p.ends_with('/')).map(String::from)).min()
}

// ------------------------------------------------------------------ public entry points

/// Called from the node protocol: a local worker told us where its store listens.
pub fn seen(node: &str, blob: Option<&str>, token: &str) {
    let Some(f) = FILES.get() else { return };
    let Some(url) = blob.filter(|u| u.starts_with("http://127.0.0.1:")) else { return };
    let mut st = f.lock();
    let s = st.stores.entry(node.to_string()).or_insert(Store { url: url.into(), token: token.into(), seen: Instant::now(), bad: 0 });
    s.url = url.into();
    s.token = token.into();
    s.seen = Instant::now();
}

pub fn start(node: Shared, dir: PathBuf) {
    let dir = dir.join("files");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let max_bytes = env_u64("QV_CAPSULE_MAX_MB", 1024).clamp(1, 1024) * MIB;
    let f = Arc::new(Files { dir, max_bytes, st: Mutex::new(St::default()), uploads: AtomicUsize::new(0), readers: AtomicUsize::new(0), audit_seq: AtomicU64::new(0) });
    f.load();
    if FILES.set(f.clone()).is_err() {
        return;
    }
    std::thread::spawn(move || {
        let (mut b, mut p) = (Instant::now(), Instant::now());
        loop {
            std::thread::sleep(Duration::from_millis(500));
            f.tick(&node, &mut b, &mut p);
        }
    });
}

pub fn api(node: &Shared, req: &Request) -> Response {
    let Some(f) = FILES.get() else { return Response::error(404, "Capsule v2 is not switched on on this node") };
    let rest = req.path.trim_start_matches("/api/capsule/f/");
    let parts: Vec<&str> = rest.split('/').collect();
    let reply = |r: Result<Value, (u16, String)>| match r {
        Ok(v) => Response::json(&v),
        Err((c, e)) => {
            let r = Response::error(c, &e);
            if c == 503 {
                r.with_header("Retry-After", "1")
            } else {
                r
            }
        }
    };
    let m = req.method.as_str();
    match (m, parts.as_slice()) {
        ("GET", ["info"]) => Response::json(&f.info(&vault_hex(node))),
        ("GET", ["quote"]) => {
            let n = |k: &str| req.q(k).and_then(|v| v.parse::<u64>().ok());
            Response::json(&quote(n("bytes").unwrap_or(MIB), n("days").unwrap_or(FREE_DAYS), req.q("mode").unwrap_or("once")))
        }
        ("POST", ["new"]) => {
            let vault = vault_hex(node);
            reply(f.new_capsule(req).map(|mut v| {
                let due = v["pay_due"].as_u64().unwrap_or(0);
                if due > 0 {
                    v["pay"] = json!({"send_amount": due, "send_vey": format!("{}.{:09}", due / 1_000_000_000, due % 1_000_000_000), "pay_to_account": vault, "pay_to_name": "Genesis Treasury",
                        "how": "send exactly send_amount from your wallet as a plain transfer to the Genesis Treasury; the capsule opens when the transfer is in a block"});
                }
                v
            }))
        }
        ("GET", ["list"]) => {
            let st = f.lock();
            let list: Vec<Value> = st
                .caps
                .values()
                .filter(|c| c.visibility == "public" && c.live() && c.paid())
                .map(|c| json!({"id": c.id, "name": c.name, "kind": c.kind, "size": c.size, "created_ms": c.created_ms, "expires_ms": c.expires_ms, "views": c.views, "licence": c.licence, "site": c.site}))
                .collect();
            Response::json(&json!({"public": list}))
        }
        ("POST", ["share", "open"]) => reply(f.open_share(req)),
        ("POST", ["takedown"]) => {
            if !crate::pownode::is_local(req) {
                return Response::error(403, "the operator does this on the node's own machine");
            }
            let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let id = b["id"].as_str().unwrap_or("").to_string();
            let reason = b["reason"].as_str().unwrap_or("operator takedown").chars().take(200).collect::<String>();
            let c = {
                let mut st = f.lock();
                let Some(c) = st.caps.get_mut(&id) else { return Response::error(404, "no such capsule") };
                c.takedown = Some(reason.clone());
                let c = c.clone();
                st.event(format!("{id}: taken down ({reason}); the record stays, the pieces are deleted"));
                f.save(&st, &id);
                st.cache.retain(|x| x.0 .0 != id);
                c
            };
            f.drop_pieces(&c);
            Response::json(&json!({"ok": true}))
        }
        (_, [id, ..]) if !hex_ok(id, 32) => Response::error(400, "bad capsule id"),
        ("GET", [id]) => {
            let mut st = f.lock();
            match Files::access(&mut st, id, req) {
                Ok((owner, share)) => {
                    let c = st.caps[*id].clone();
                    let sh = share.and_then(|i| c.shares.get(i).cloned());
                    drop(st);
                    Response::json(&f.record(&c, owner, sh.as_ref()))
                }
                Err((c, e)) => Response::error(c, &e),
            }
        }
        ("GET", [id, "status"]) => {
            let st = f.lock();
            let Some(c) = st.caps.get(*id).filter(|c| Files::owner_of(c, req)) else { return Response::error(404, "no such capsule") };
            let done: Vec<bool> = c.manifests.iter().map(|m| m.is_some()).collect();
            Response::json(&json!({"done": done, "uploaded": c.done(), "chunks": c.chunks, "status": status(c)}))
        }
        ("POST", [id, "c", i]) => {
            let Ok(i) = i.parse::<u64>() else { return Response::error(400, "bad chunk") };
            reply(f.upload(node, id, i, req))
        }
        ("GET", [id, "c", i]) => {
            let Ok(i) = i.parse::<u64>() else { return Response::error(400, "bad chunk") };
            let share = {
                let mut st = f.lock();
                match Files::access(&mut st, id, req) {
                    Ok((_, s)) => s,
                    Err((c, e)) => return Response::error(c, &e),
                }
            };
            match f.chunk(id, i) {
                Ok((d, stat)) => {
                    f.count_read(id, share, d.len() as u64);
                    Response::bytes(200, "application/octet-stream", d.to_vec())
                        .with_header("X-Capsule-Chunk-Ms", stat["ms"].to_string())
                        .with_header("X-Capsule-Pieces", stat["used"].as_array().map(|a| a.iter().map(|u| u["node"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(",")).unwrap_or_else(|| "cache".into()))
                        .with_header("X-Capsule-Refused", stat["refused"].as_array().map(|a| a.len()).unwrap_or(0).to_string())
                        .with_header("Access-Control-Expose-Headers", "X-Capsule-Chunk-Ms, X-Capsule-Pieces, X-Capsule-Refused")
                        .with_header("Cache-Control", "no-store")
                }
                Err((c, e)) => reply(Err((c, e))),
            }
        }
        ("GET", [id, "raw"]) => raw(f, id, req),
        ("POST", [id, "finish"]) => reply(f.finish(id, req)),
        ("POST", [id, "set"]) => reply(f.set(id, req)),
        ("POST", [id, "share"]) => reply(f.share(id, req)),
        ("POST", [id, "revoke"]) => reply(f.revoke(id, req)),
        ("POST", [id, "ticket"]) => {
            let mut st = f.lock();
            match Files::access(&mut st, id, req) {
                Ok((_, share)) => {
                    if !st.caps[*id].site {
                        return Response::error(400, "not a site capsule");
                    }
                    let sid = share.map(|i| st.caps[*id].shares[i].id.clone());
                    let t = rand_hex(16);
                    st.tickets.insert(t.clone(), (id.to_string(), sid, Instant::now()));
                    Response::json(&json!({"ticket": t, "url": format!("/api/capsule/f/{id}/site/{t}/")}))
                }
                Err((c, e)) => Response::error(c, &e),
            }
        }
        ("GET", [id, "site", t, ..]) => site(f, id, t, &parts[3..].join("/"), req),
        ("POST", [id, "report"]) => {
            let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let reason = b["reason"].as_str().unwrap_or("").chars().take(300).collect::<String>();
            let ip = req.client_ip();
            let mut st = f.lock();
            if st.new_at.get(&format!("r{ip}")).is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
                return Response::error(429, "one report every 10 seconds");
            }
            st.new_at.insert(format!("r{ip}"), Instant::now());
            let Some(c) = st.caps.get_mut(*id) else { return Response::error(404, "no such capsule") };
            if c.reports.len() < 100 {
                c.reports.push((now_ms(), reason));
            }
            let n = c.reports.len();
            st.event(format!("{id}: reported ({n} reports); the operator reviews reports"));
            f.save(&st, id);
            Response::json(&json!({"ok": true}))
        }
        ("POST", [id, "renew"]) => {
            let vault = vault_hex(node);
            let b: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let mut st = f.lock();
            let Some(c) = st.caps.get_mut(*id).filter(|c| Files::owner_of(c, req)) else { return Response::error(404, "no such capsule") };
            if !c.live() {
                return Response::error(409, "only a finished, live capsule can be kept longer");
            }
            let days = if c.pay.mode == "period" { 30 } else { b["days"].as_u64().unwrap_or(30).clamp(1, MAX_DAYS) };
            if c.expires_ms.saturating_sub(now_ms()) + days * DAY_MS > MAX_DAYS * DAY_MS {
                return Response::error(400, "a file can be kept at most 365 days ahead");
            }
            let q = quote(c.size, days, if c.pay.mode == "period" { "period" } else { "once" });
            let price = q["price"].as_u64().unwrap_or(0).max(MIN_PRICE);
            if c.renew.due == 0 || c.renew.price != price || c.renew.days != days {
                c.renew.price = price;
                c.renew.days = days;
                c.renew.due = price + pay_tag(id, &format!("renew{}", c.renew.count));
                c.renew.from_h = 0;
                c.renew.asked_ms = Some(now_ms());
            }
            let body = json!({"error": "payment_required", "price": price, "days": days, "send_amount": c.renew.due, "pay_to_account": vault, "pay_to_name": "Genesis Treasury",
                "note": "keeping the file longer is paid by a plain transfer to the Genesis Treasury; send exactly send_amount; the end date moves when it is in a block"});
            f.save(&st, id);
            Response { status: 402, content_type: "application/json".into(), body: serde_json::to_vec(&body).unwrap_or_default(), headers: vec![] }
        }
        ("POST", [id, "delete"]) => {
            let vault = vault_hex(node);
            let c = {
                let mut st = f.lock();
                let fee = delete_fee();
                let Some(c) = st.caps.get_mut(*id).filter(|c| Files::owner_of(c, req)) else { return Response::error(404, "no such capsule") };
                if let Some(due) = c.delete_due(fee) {
                    if c.del.paid < due {
                        if c.del.memo.is_empty() {
                            c.del.memo = format!("capsule-del:{id}");
                            c.del.fee = due;
                            c.del.due = due + pay_tag(id, "del");
                            c.del.asked_ms = Some(now_ms());
                        }
                        let body = json!({"error": "payment_required", "fee": due, "fee_vey": format!("{}.{:09}", due / 1_000_000_000, due % 1_000_000_000), "paid": c.del.paid,
                            "send_amount": c.del.due, "pay_to_account": vault, "pay_to_name": "Genesis Treasury", "memo": c.del.memo,
                            "note": "deleting a stored capsule costs a small fee, paid by a plain transfer to the Genesis Treasury; send exactly send_amount; editing is free"});
                        f.save(&st, id);
                        return Response { status: 402, content_type: "application/json".into(), body: serde_json::to_vec(&body).unwrap_or_default(), headers: vec![] };
                    }
                }
                let Some(c) = st.caps.get(*id).cloned() else { return Response::error(404, "no such capsule") };
                st.caps.remove(*id);
                f.save(&st, id);
                st.cache.retain(|x| x.0 .0 != *id);
                st.event(format!("{id}: deleted by its owner"));
                c
            };
            f.drop_pieces(&c);
            Response::json(&json!({"ok": true}))
        }
        ("POST", [id, "tamper"]) => {
            if !crate::pownode::is_local(req) {
                return Response::error(403, "test button for this machine only");
            }
            let pick = {
                let st = f.lock();
                let Some(c) = st.caps.get(*id) else { return Response::error(404, "no such capsule") };
                let h = veylon_crypto::hash::random32();
                let i = u64::from_le_bytes(h[..8].try_into().unwrap()) % c.chunks;
                let i = req.q("chunk").and_then(|v| v.parse().ok()).filter(|x| *x < c.chunks).unwrap_or(i);
                let j = (h[9] as usize) % N;
                let node = c.place[i as usize].get(j).cloned().unwrap_or_default();
                let Some(s) = st.stores.get(&node) else { return Response::error(409, "that piece has no node") };
                (i, j, node, s.url.clone(), s.token.clone())
            };
            let (i, j, node, url, token) = pick;
            let _ = veylon_net::request(&url, "POST", &format!("/tamper/{}?k={token}", piece(id, i, j)), Some(b""), SHARD_TIMEOUT);
            let mut st = f.lock();
            st.cache.retain(|x| x.0 .0 != *id);
            st.event(format!("{node}: piece {j} of {id} chunk {i} damaged on purpose (test)"));
            Response::json(&json!({"ok": true, "chunk": i, "piece": j, "node": node}))
        }
        _ => Response::error(404, "unknown Capsule v2 endpoint"),
    }
}

/// `GET <id>/raw`: the plain bytes with HTTP ranges, for players. Encrypted capsules are decrypted
/// in the browser instead. HTML and SVG are never rendered from here.
fn raw(f: &Files, id: &str, req: &Request) -> Response {
    let (share, c) = {
        let mut st = f.lock();
        match Files::access(&mut st, id, req) {
            Ok((owner, s)) => {
                let c = st.caps[id].clone();
                if s.is_some_and(|i| !c.shares[i].download) && req.q("dl").is_some() {
                    return Response::error(403, "this code allows viewing only");
                }
                let _ = owner;
                (s, c)
            }
            Err((code, e)) => return Response::error(code, &e),
        }
    };
    if c.encrypted || c.finished_ms.is_none() {
        return Response::error(409, "encrypted or unfinished: read the chunks");
    }
    let (mut start, mut end) = (0u64, c.size - 1);
    let ranged = req.headers.get("range").and_then(|r| r.strip_prefix("bytes=")).map(|r| {
        let (a, b) = r.split_once('-').unwrap_or((r, ""));
        (a.trim().parse::<u64>().ok(), b.trim().parse::<u64>().ok())
    });
    if let Some((a, b)) = ranged {
        match (a, b) {
            (Some(a), b) => {
                start = a;
                end = b.unwrap_or(c.size - 1).min(c.size - 1);
            }
            (None, Some(n)) => {
                start = c.size.saturating_sub(n);
            }
            _ => {}
        }
        if start > end || start >= c.size {
            return Response::error(416, "range not satisfiable").with_header("Content-Range", format!("bytes */{}", c.size));
        }
    }
    // never more than 2 chunks per answer; players ask again for the rest
    end = end.min(start + 2 * CHUNK - 1);
    let body = match f.read_range(id, start, end - start + 1) {
        Ok(b) => b,
        Err(e) => return Response::error(503, &e).with_header("Retry-After", "1"),
    };
    f.count_read(id, share, body.len() as u64);
    let partial = ranged.is_some() || end + 1 < c.size;
    let inline = matches!(c.kind.as_str(), "video" | "audio" | "image" | "pdf");
    let ct = if inline { c.mime.as_str() } else if c.kind == "text" || c.kind == "markup" { "text/plain; charset=utf-8" } else { "application/octet-stream" };
    let disp = if inline && req.q("dl").is_none() { "inline".to_string() } else { format!("attachment; filename=\"{}\"", c.name.replace(['"', '\r', '\n'], "_")) };
    let mut r = Response::bytes(if partial { 206 } else { 200 }, ct, body)
        .with_header("Accept-Ranges", "bytes")
        .with_header("Content-Disposition", disp)
        .with_header("Content-Security-Policy", "sandbox; default-src 'none'; media-src 'self'; img-src 'self'")
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Cache-Control", "no-store")
        .with_header("Access-Control-Expose-Headers", "Content-Range, Accept-Ranges");
    if partial {
        r = r.with_header("Content-Range", format!("bytes {start}-{end}/{}", c.size));
    }
    r
}

/// `GET <id>/site/<ticket>/<path>`: one file of a site capsule, unpacked from its ZIP, sandboxed.
fn site(f: &Files, id: &str, ticket: &str, path: &str, req: &Request) -> Response {
    let (c, share) = {
        let st = f.lock();
        let Some((tid, sid, _)) = st.tickets.get(ticket).filter(|t| t.2.elapsed() < TICKET_LIFE) else { return Response::error(403, "this view has ended; open it again") };
        if tid != id {
            return Response::error(403, "wrong ticket");
        }
        let Some(c) = st.caps.get(id).filter(|c| c.live() && c.site) else { return Response::error(404, "no such site") };
        let share = match sid {
            Some(s) => match c.shares.iter().position(|x| &x.id == s) {
                Some(i) if c.shares[i].revoked_ms.is_none() && now_ms() <= c.shares[i].expires_ms => Some(i),
                _ => return Response::error(410, "the code for this view was revoked or expired"),
            },
            None => None,
        };
        (c.clone(), share)
    };
    let rd = |s: u64, l: u64| f.read_range(id, s, l);
    let entries = match zip_entries(c.size, &rd) {
        Ok(e) => e,
        Err(e) => return Response::error(503, &e),
    };
    let Some(root) = site_root(&entries) else { return Response::error(404, "no index.html") };
    let path = if path.is_empty() || path.ends_with('/') { format!("{path}index.html") } else { path.to_string() };
    if path.contains("..") {
        return Response::error(400, "bad path");
    }
    let want = format!("{root}{path}");
    let Some(z) = entries.iter().find(|z| z.name == want) else { return Response::error(404, "no such file in this site") };
    if z.usize > MAX_SITE_FILE || z.csize > MAX_SITE_FILE {
        return Response::error(413, "file too large for the site viewer");
    }
    let head = match f.read_range(id, z.offset, 30) {
        Ok(h) if h.len() == 30 && h[..4] == [0x50, 0x4b, 0x03, 0x04] => h,
        _ => return Response::error(500, "broken local header"),
    };
    let start = z.offset + 30 + u16le(&head, 26) + u16le(&head, 28);
    let packed = match f.read_range(id, start, z.csize) {
        Ok(b) => b,
        Err(e) => return Response::error(503, &e),
    };
    let data = match z.method {
        0 => packed,
        8 => {
            let mut out = vec![];
            let mut d = flate2::read::DeflateDecoder::new(&packed[..]).take(MAX_SITE_FILE + 1);
            if d.read_to_end(&mut out).is_err() || out.len() as u64 > MAX_SITE_FILE {
                return Response::error(422, "cannot unpack this file");
            }
            out
        }
        _ => return Response::error(415, "unsupported compression"),
    };
    f.count_read(id, share, data.len() as u64);
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    let host = if !host.is_empty() && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'-' | b'[' | b']')) { host } else { "invalid.invalid" };
    let own = format!("http://{host}/api/capsule/f/{id}/site/{ticket}/ https://{host}/api/capsule/f/{id}/site/{ticket}/");
    let csp = format!(
        "sandbox allow-scripts; default-src 'none'; script-src {own} 'unsafe-inline'; style-src {own} 'unsafe-inline'; img-src {own} data:; media-src {own} data:; font-src {own} data:; connect-src 'none'; form-action 'none'; base-uri 'none'"
    );
    Response::bytes(200, veylon_vey::content_type(&path), data)
        .with_header("Content-Security-Policy", csp)
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header("Cache-Control", "no-store")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        // stored (method 0) ZIP, enough for the parser
        let mut out = vec![];
        let mut cd = vec![];
        for (name, data) in entries {
            let off = out.len() as u32;
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]); // extra, comment, disk, internal and external attributes
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn entries_of(z: &[u8]) -> Result<Vec<ZEntry>, String> {
        let rd = |s: u64, l: u64| Ok(z[s as usize..(s + l) as usize].to_vec());
        zip_entries(z.len() as u64, &rd)
    }

    #[test]
    fn zip_checks() {
        let ok = zip_with(&[("index.html", b"<h1>hi</h1>"), ("css/a.css", b"body{}")]);
        let e = entries_of(&ok).unwrap();
        assert_eq!(e.len(), 2);
        assert!(zip_check(ok.len() as u64, &e).is_ok());
        assert_eq!(site_root(&e), Some(String::new()));
        let bad = zip_with(&[("../../etc/passwd", b"x")]);
        assert!(zip_check(bad.len() as u64, &entries_of(&bad).unwrap()).unwrap_err().contains("traversal"));
        let bad = zip_with(&[("C:\\x", b"x")]);
        assert!(zip_check(bad.len() as u64, &entries_of(&bad).unwrap()).is_err());
        // a claimed expansion of 10 GiB from a tiny file
        let mut e = entries_of(&ok).unwrap();
        e[0].usize = 10 << 30;
        e[0].csize = 1000;
        assert!(zip_check(ok.len() as u64, &e).unwrap_err().contains("bomb"));
        // two entries over the same bytes
        let mut e = entries_of(&ok).unwrap();
        e[1].offset = e[0].offset;
        assert!(zip_check(ok.len() as u64, &e).unwrap_err().contains("overlap"));
    }

    #[test]
    fn sniff_and_spoofing() {
        assert_eq!(sniff(b"\0\0\0\x20ftypisom").0, "video");
        assert_eq!(sniff(b"ID3\x04").0, "audio");
        assert_eq!(sniff(b"%PDF-1.7").0, "pdf");
        assert_eq!(sniff(b"MZ\x90\0").0, "program");
        assert_eq!(sniff(b"<!DOCTYPE html><html>").0, "markup");
        assert_eq!(sniff(b"hello world\n").0, "text");
        assert!(!promised("song.mp3").unwrap().contains(&sniff(b"MZ\x90\0").0));
        assert!(promised("report.docx").unwrap().contains(&sniff(b"PK\x03\x04").0));
        assert!(promised("noext").is_none());
    }

    #[test]
    fn price_is_one_simple_number() {
        assert_eq!(quote(10 * MIB, 7, "once")["price"], 0);
        assert_eq!(quote(10 * MIB, 8, "once")["free"], false);
        let q = quote(1 << 30, 30, "once");
        assert_eq!(q["price"], 1024 * 30 * PRICE_MIB_DAY);
        assert_eq!(quote(1 << 30, 99, "period")["days"], 30);
        assert_eq!(quote(1, 1, "once")["price"], 0);
        assert_eq!(quote(30 * MIB, 1, "once")["price"], MIN_PRICE.max(30 * PRICE_MIB_DAY));
    }

    #[test]
    fn deleting_costs_a_fee_only_for_live_capsules() {
        let mut c = Cap { finished_ms: Some(1), ..Default::default() };
        assert_eq!(c.delete_due(100_000), Some(100_000));
        assert_eq!(c.delete_due(0), None);
        c.takedown = Some("x".into());
        assert_eq!(c.delete_due(100_000), None);
        let unfinished = Cap::default();
        assert_eq!(unfinished.delete_due(100_000), None);
        let q = quote(MIB, 1, "once");
        assert_eq!(q["edit_fee"], 0);
        assert!(q["delete_fee"].as_u64().unwrap() > 0);
    }

    #[test]
    fn merkle_paths_lead_to_the_root() {
        let leaves: Vec<String> = (0..7).map(|i| sha_hex(&[i as u8])).collect();
        let root = merkle_hex(&leaves);
        for (k, leaf) in leaves.iter().enumerate() {
            let mut h = leaf.clone();
            for step in merkle_path(&leaves, k) {
                if step == "-" {
                    continue;
                }
                let (side, sib) = step.split_at(1);
                h = if side == "L" { sha_hex(format!("{sib}{h}").as_bytes()) } else { sha_hex(format!("{h}{sib}").as_bytes()) };
            }
            assert_eq!(h, root);
        }
    }
}
