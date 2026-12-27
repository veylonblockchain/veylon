//! `veylon-wallet deposits`: machine-readable deposit detection for exchanges and merchants.
//!
//! One JSON document on stdout (all human text goes to stderr). Two kinds of incoming payment:
//!  * shielded: found by trial-decrypting every output with the wallet (or with a viewing key, which
//!    cannot spend); amount, memo and recipient come from the decrypted note, transaction id and block
//!    height from the node's block summary;
//!  * transparent: a public payment to this wallet's account id (`send --to acct:<id>`, an unshield, or
//!    a transparent transfer); read from the public block summaries.
//!
//! Nothing here changes a chain rule or needs a new node: it only reads `/api/status`, `/api/scan` and
//! `/api/block/<height>`, which every node already serves.
use super::{emit_json, get_json, json_mode, load, save, saved_state, sync_chain, worth_saving};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use veylon_crypto::hash::to_hex;
use veylon_crypto::keys::{Address, ViewingKey};
use veylon_types::UNIT;
use veylon_wallet_core::{Wallet, WalletData};

pub struct Opts {
    pub wallet: PathBuf,
    pub viewing_key: Option<PathBuf>,
    pub state: Option<PathBuf>,
    pub min_confirmations: Option<u64>,
    pub from_height: Option<u64>,
    pub with_address: bool,
    pub no_transparent: bool,
}

/// What is remembered between runs (`--state`). No keys: only chain facts and the deposits found.
#[derive(Serialize, Deserialize, Default)]
struct State {
    version: u32,
    chain_id: String,
    /// Watch-only scan state (viewing-key mode); a keystore wallet keeps its own scan state in the keystore.
    #[serde(default)]
    wallet: Option<WalletData>,
    /// note commitment -> the transaction that created it
    #[serde(default)]
    txids: BTreeMap<String, TxRef>,
    /// first block the next transparent scan reads (0 = never scanned)
    #[serde(default)]
    transparent_next: u64,
    #[serde(default)]
    transparent: Vec<TDep>,
}

#[derive(Clone, Serialize, Deserialize)]
struct TxRef {
    txid: String,
    kind: String,
    /// the transaction also spent a note of this wallet: the output is the wallet's own change, not a deposit
    own_spend: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct TDep {
    height: u64,
    txid: String,
    kind: String,
    amount: u64,
    from_account: Option<String>,
}

fn vey(v: u64) -> String {
    format!("{}.{:09}", v / UNIT, v % UNIT)
}

fn read_state(p: &Path) -> State {
    match std::fs::read_to_string(p) {
        Ok(t) => serde_json::from_str(&t).unwrap_or_else(|e| {
            eprintln!("note: state file {} is unreadable ({e}); scanning from the start", p.display());
            State::default()
        }),
        Err(_) => State::default(),
    }
}

fn write_state(p: &Path, s: &State) -> Result<(), String> {
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(s).map_err(|e| e.to_string())?).map_err(|e| format!("{}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Block summaries for `heights`, fetched by a few threads side by side (a public node allows 1 500 requests per 10 s per source).
fn fetch_blocks(rpc: &str, heights: &[u64]) -> Result<Vec<(u64, Value)>, String> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new(Vec::with_capacity(heights.len()));
    let err = std::sync::Mutex::new(None::<String>);
    std::thread::scope(|sc| {
        for _ in 0..6 {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= heights.len() || err.lock().unwrap().is_some() {
                    return;
                }
                match get_json::<Value>(rpc, &format!("/api/block/{}", heights[i])) {
                    Ok(v) => out.lock().unwrap().push((heights[i], v)),
                    Err(e) => *err.lock().unwrap() = Some(format!("block {}: {e}", heights[i])),
                }
            });
        }
    });
    if let Some(e) = err.into_inner().unwrap() {
        return Err(e);
    }
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|x| x.0);
    Ok(v)
}

pub fn run(rpc: &str, o: Opts) -> Result<(), String> {
    let mut state = o.state.as_deref().map(read_state).unwrap_or_default();

    // 1. which wallet: a viewing key (watch-only server) or the keystore
    let (mut w, vk_file): (Wallet, Option<ViewingKey>) = match &o.viewing_key {
        Some(p) => {
            let vk: ViewingKey = serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?).map_err(|e| format!("{}: {e}", p.display()))?;
            let mut w = Wallet::from_viewing_key(&vk)?;
            if let Some(d) = state.wallet.take() {
                w.data = d;
            }
            (w, Some(vk))
        }
        None => (load(&o.wallet)?.0, None),
    };

    // 2. a state file from another chain (a test network that was reset) is not reused
    let st0: Value = get_json(rpc, "/api/status")?;
    let chain_id = st0["chain_id"].as_str().ok_or("the node did not say its chain id")?.to_string();
    if !state.chain_id.is_empty() && state.chain_id != chain_id {
        eprintln!("note: the state file belongs to chain {}, this node runs {chain_id}: scanning from the start", state.chain_id);
        state = State::default();
        if vk_file.is_some() {
            w.data = WalletData::default();
        }
    }
    state.chain_id = chain_id.clone();
    state.version = 1;

    // 3. shielded scan (only blocks that touch the shielded pool; the node serves them up to tip - scan_confirmations)
    let before = saved_state(&w);
    let t0 = std::time::Instant::now();
    sync_chain(&mut w, rpc)?;
    let scan_ms = t0.elapsed().as_millis() as u64;
    let st: Value = get_json(rpc, "/api/status")?;
    let tip = st["height"].as_u64().ok_or("the node did not say its height")?;
    let min_conf = o.min_confirmations.or(st["recommended_confirmations"].as_u64()).unwrap_or(10).max(1);
    let wallet_id = w.account_id_hex();
    let vk = match vk_file {
        Some(v) => v,
        None => w.viewing_key().ok_or("this keystore has no viewing key")?,
    };
    let own_nfs: HashSet<String> = w.data.notes.iter().map(|n| to_hex(&n.nf)).collect();
    let address = if o.with_address { Some(Address { owner_tag: vk.owner_tag, account_id: vk.account_id, ek: vk.ek.clone() }.encode()) } else { None };

    let mut deposits: Vec<Value> = Vec::new();
    let mut ignored_change = 0u64;
    let mut cache: HashMap<u64, Value> = HashMap::new();
    for n in w.data.notes.iter().filter(|n| n.note.value > 0) {
        let cm = to_hex(&n.cm);
        let r = match state.txids.get(&cm) {
            Some(r) => r.clone(),
            None => {
                if !cache.contains_key(&n.height) {
                    let b: Value = get_json(rpc, &format!("/api/block/{}", n.height))?;
                    cache.insert(n.height, b);
                }
                let b = &cache[&n.height];
                let mut found = None;
                for t in b["txs"].as_array().into_iter().flatten() {
                    let has = t["commitments"].as_array().is_some_and(|c| c.iter().any(|x| x.as_str() == Some(cm.as_str())));
                    if has {
                        let own = t["nullifiers"].as_array().is_some_and(|ns| ns.iter().any(|x| x.as_str().is_some_and(|s| own_nfs.contains(s))));
                        found = Some(TxRef { txid: t["hash"].as_str().unwrap_or("").to_string(), kind: t["kind"].as_str().unwrap_or("").to_string(), own_spend: own });
                        break;
                    }
                }
                match found {
                    Some(r) => {
                        state.txids.insert(cm.clone(), r.clone());
                        r
                    }
                    None => TxRef { txid: String::new(), kind: "unknown".into(), own_spend: false },
                }
            }
        };
        if r.own_spend {
            ignored_change += 1;
            continue;
        }
        let conf = tip.saturating_sub(n.height) + 1;
        let mut d = json!({
            "type": "shielded",
            "txid": r.txid,
            "tx_kind": r.kind,
            "height": n.height,
            "confirmations": conf,
            "confirmed": conf >= min_conf,
            "amount_base_units": n.note.value,
            "amount_vey": vey(n.note.value),
            "wallet_id": wallet_id,
            "memo": n.memo,
            "spent": n.spent,
        });
        if let Some(a) = &address {
            d["recipient_address"] = json!(a);
        }
        deposits.push(d);
    }

    // 4. transparent scan: public payments to this account id, read from the block summaries
    let mut transparent_to = Value::Null;
    let mut t_blocks = 0u64;
    let t1 = std::time::Instant::now();
    if !o.no_transparent {
        let window = min_conf + 12; // blocks near the tip are read again each run: a short reorg then corrects itself
        let start = if state.transparent_next > 0 { state.transparent_next.saturating_sub(window).max(1) } else { o.from_height.unwrap_or(1).max(1) };
        state.transparent.retain(|d| d.height < start);
        let mut h = start;
        while h <= tip {
            let end = (h + 599).min(tip);
            let hs: Vec<u64> = (h..=end).collect();
            for (bh, b) in fetch_blocks(rpc, &hs)? {
                for t in b["txs"].as_array().into_iter().flatten() {
                    if t["to_account"].as_str() != Some(wallet_id.as_str()) {
                        continue;
                    }
                    let Some(amount) = t["amount"].as_u64().or(t["public_amount"].as_u64()) else { continue };
                    if amount == 0 {
                        continue;
                    }
                    state.transparent.push(TDep {
                        height: bh,
                        txid: t["hash"].as_str().unwrap_or("").to_string(),
                        kind: t["kind"].as_str().unwrap_or("").to_string(),
                        amount,
                        from_account: t["from_account"].as_str().map(|s| s.to_string()),
                    });
                }
            }
            t_blocks += end - h + 1;
            if t_blocks % 3000 < 600 && end < tip {
                eprintln!("transparent scan: block {end} of {tip}");
            }
            h = end + 1;
        }
        state.transparent_next = tip + 1;
        transparent_to = json!(tip);
    }
    let transparent_ms = t1.elapsed().as_millis() as u64;
    for t in &state.transparent {
        let conf = tip.saturating_sub(t.height) + 1;
        let mut d = json!({
            "type": "transparent",
            "txid": t.txid,
            "tx_kind": t.kind,
            "height": t.height,
            "confirmations": conf,
            "confirmed": conf >= min_conf,
            "amount_base_units": t.amount,
            "amount_vey": vey(t.amount),
            "wallet_id": wallet_id,
            "memo": Value::Null,
        });
        if let Some(f) = &t.from_account {
            d["from_account"] = json!(f);
        }
        deposits.push(d);
    }
    deposits.sort_by(|a, b| (a["height"].as_u64(), a["txid"].as_str()).cmp(&(b["height"].as_u64(), b["txid"].as_str())));

    // 5. remember the scan
    if vk_file_mode(&o) {
        state.wallet = Some(w.data.clone());
    } else if worth_saving(before, saved_state(&w)) {
        save(&o.wallet, &w)?;
    }
    if let Some(p) = &o.state {
        write_state(p, &state)?;
    }

    let confirmed_total: u64 = deposits.iter().filter(|d| d["confirmed"] == true).filter_map(|d| d["amount_base_units"].as_u64()).sum();
    say!("scanned: shielded to block {}, {} deposit(s), {} confirmed", w.data.synced_height, deposits.len(), deposits.iter().filter(|d| d["confirmed"] == true).count());
    emit_json(&json!({
        "schema": "veylon.deposits.v1",
        "chain_id": chain_id,
        "network": super::net_label(veylon_crypto::keys::addr_net()),
        "tip_height": tip,
        "wallet_id": wallet_id,
        "deposit_account": format!("acct:{wallet_id}"),
        "min_confirmations": min_conf,
        "scanned": { "shielded_to_height": w.data.synced_height, "transparent_to_height": transparent_to, "shielded_ms": scan_ms, "transparent_ms": transparent_ms, "transparent_blocks_read": t_blocks },
        "count": deposits.len(),
        "confirmed_count": deposits.iter().filter(|d| d["confirmed"] == true).count(),
        "confirmed_total_base_units": confirmed_total,
        "confirmed_total_vey": vey(confirmed_total),
        "ignored_own_change_notes": ignored_change,
        "base_units_per_vey": UNIT,
        "deposits": deposits,
    }));
    Ok(())
}

fn vk_file_mode(o: &Opts) -> bool {
    o.viewing_key.is_some()
}
