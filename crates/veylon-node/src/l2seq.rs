//! Veylon L2 sequencer (TESTNET ONLY, switched on with `QV_L2=1`; ignored on mainnet).
//!
//! The node runs one sequencer for one rollup id. People send ML-DSA-65 signed L2 transfers to
//! `POST /api/l2/tx`; the sequencer confirms them at once on L2 (soft confirmation), packs them into a
//! batch blob (at most 32 KiB, about 6 signed transactions), and anchors the blob and the new state root
//! on L1 with `Tx::L2Commit` signed by the node's own wallet. Anyone can read the blob back from L1/`/api/l2/batch/<h>`
//! and replay it to the same root.
//!
//! Public VEY can be locked on L1, credited 1:1 on L2 and moved back by the account that locked it.
//! The sequencer credits only a lock that L1 holds, and accepts only a withdrawal that such a lock can pay.
//!
//! Honest limits (also returned by `GET /api/l2`): no validity proof (L1 stores the root, it does not check the
//! transition), L2 VEY received from somebody else cannot be moved to L1 yet, one sequencer, and a signed
//! transaction is about 5.3 KB so a batch holds few of them.
//!
//! API: `GET /api/l2` | `GET /api/l2/account/<id>` | `GET /api/l2/locks/<id>` | `GET /api/l2/batches` |
//! `GET /api/l2/batch/<l2_height>` | `POST /api/l2/tx` | `POST|GET /api/l2/faucet`.

use crate::pownode::Shared;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use veylon_crypto::hash::{from_hex32, to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::SigningKey;
use veylon_l2rollup::{Batch, RollupState, RollupTx};
use veylon_net::{Request, Response};
use veylon_types::{is_test_chain, L2_FEE_PER_BYTE, L2_MAX_DATA, UNIT};

/// Rollup id of the testnet L2 (the capsule hub uses another one).
pub const ROLLUP: u32 = 7_002_001;
/// Test coins the sequencer faucet account starts with.
const FAUCET_ALLOC: u64 = 1_000_000 * UNIT;
/// Test coins per faucet request.
const DRIP: u64 = 100 * UNIT;
const DRIP_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 64;
/// Encoded size of one signed transaction (1+32+8+8 + 2+1952 + 2+3309).
const TX_BYTES: usize = 5_314;
const TICK: Duration = Duration::from_secs(3);

pub fn enabled(chain_id: &str) -> bool {
    std::env::var("QV_L2").map(|v| v == "1" || v == "true").unwrap_or(false) && is_test_chain(chain_id) && !chain_id.contains("mainnet")
}

struct BatchRec {
    l2_height: u64,
    txs: usize,
    bytes: usize,
    state_root: H256,
    l1_tx: Option<String>,
    at_ms: u64,
    blob: Vec<u8>,
}

struct Seq {
    dir: PathBuf,
    state: RollupState,
    key: SigningKey,
    key_id: H256,
    pending: Vec<RollupTx>,
    batches: Vec<BatchRec>,
    drips: HashMap<H256, Instant>,
    last_error: Option<String>,
    /// Replay from disk did not match what L1 holds: the sequencer refuses to continue.
    desync: Option<String>,
}

static SEQ: OnceLock<Mutex<Seq>> = OnceLock::new();

fn random_seed(path: &std::path::Path) -> Result<[u8; 32], String> {
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(b) = hex::decode(s.trim()) {
            if let Ok(a) = <[u8; 32]>::try_from(b) {
                return Ok(a);
            }
        }
    }
    let seed = veylon_crypto::hash::random32();
    std::fs::write(path, hex::encode(seed)).map_err(|e| e.to_string())?;
    Ok(seed)
}

fn append_blob(dir: &std::path::Path, blob: &[u8]) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("batches.bin")) {
        let _ = f.write_all(&(blob.len() as u32).to_le_bytes());
        let _ = f.write_all(blob);
    }
}

/// Start the sequencer on a test chain when `QV_L2=1`.
pub fn start(node: Shared, data_dir: &std::path::Path, chain_id: &str) {
    if !enabled(chain_id) {
        return;
    }
    let dir = data_dir.join("l2");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let seed = match random_seed(&dir.join("seq.seed")) {
        Ok(s) => s,
        Err(e) => {
            crate::pownode::log("l2", &format!("cannot create the sequencer key: {e}"));
            return;
        }
    };
    let key = SigningKey::from_seed(&seed);
    let key_id = account_id(key.public_key());
    let mut state = RollupState::genesis(ROLLUP, &[(key_id, FAUCET_ALLOC)]);
    let mut batches = Vec::new();
    // replay the saved batches: the same blobs that sit on L1 give the same root
    if let Ok(bytes) = std::fs::read(dir.join("batches.bin")) {
        let mut at = 0usize;
        while at + 4 <= bytes.len() {
            let n = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if at + n > bytes.len() {
                break;
            }
            let blob = &bytes[at..at + n];
            at += n;
            match state.apply_batch(blob) {
                Ok(s) => batches.push(BatchRec { l2_height: s.l2_height, txs: s.txs_applied, bytes: blob.len(), state_root: s.state_root, l1_tx: None, at_ms: 0, blob: blob.to_vec() }),
                Err(e) => {
                    crate::pownode::log("l2", &format!("saved batch does not replay: {e}"));
                    break;
                }
            }
        }
    }
    let mut desync = None;
    {
        let n = node.lock().unwrap();
        if let Some(r) = n.chain.state.rollups.get(&ROLLUP) {
            if r.l2_height > state.height {
                desync = Some(format!("L1 holds L2 height {} but this node replayed only {}: the sequencer data is incomplete", r.l2_height, state.height));
            } else if r.l2_height == state.height && r.state_root != to_hex(&state.root()) {
                desync = Some("replayed L2 root differs from the root anchored on L1".into());
            }
        }
    }
    if let Some(d) = &desync {
        crate::pownode::log("l2", &format!("sequencer stopped: {d}"));
    }
    crate::pownode::log("l2", &format!("testnet sequencer on: rollup {ROLLUP}, L2 height {}, faucet account {}", state.height, to_hex(&key_id)));
    let seq = Seq { dir, state, key, key_id, pending: Vec::new(), batches, drips: HashMap::new(), last_error: None, desync };
    if SEQ.set(Mutex::new(seq)).is_err() {
        return;
    }
    std::thread::spawn(move || loop {
        std::thread::sleep(TICK);
        tick(&node);
    });
}

/// How many of the first pending transactions fit into one blob.
fn pick(state: &RollupState, pending: &[RollupTx]) -> usize {
    let mut k = pending.len().min(L2_MAX_DATA / TX_BYTES + 1);
    while k > 0 && state.encode_batch(&pending[..k]).is_err() {
        k -= 1;
    }
    k
}

/// After a silence exit the L1 lock is closed and the coins are back in the public balance.
/// The matching unspent L2 credit must disappear too, otherwise the lane would still show coins
/// that no L1 lock backs. The reversal is a signed `TX_REVOKE_DEPOSIT` queued by the sequencer.
fn reconcile_refunds(node: &Shared) {
    let Some(m) = SEQ.get() else { return };
    let refunded: Vec<(H256, u64)> = {
        let n = node.lock().unwrap();
        n.chain
            .state
            .l2_locks
            .iter()
            .filter(|(_, l)| l.refunded && l.rollup == ROLLUP)
            .filter_map(|(k, l)| from_hex32(k).ok().map(|lock| (lock, l.amount)))
            .collect()
    };
    if refunded.is_empty() {
        return;
    }
    let mut s = m.lock().unwrap();
    if s.desync.is_some() {
        return;
    }
    for (lock, amount) in refunded {
        // a credit that was still waiting must never be written: the coins are already back on L1
        while let Some(i) = s.pending.iter().position(|t| t.kind == veylon_l2rollup::TX_DEPOSIT && t.to == lock) {
            drop_pending(&mut s, i);
        }
        let Some((owner, credited)) = s.state.deposit_of(&lock) else { continue };
        if credited != amount {
            continue;
        }
        if s.pending.iter().any(|t| t.kind == veylon_l2rollup::TX_REVOKE_DEPOSIT && t.to == lock) {
            continue;
        }
        // the same coins must not leave on L2 while the reversal waits behind them
        while s.state.account(&owner).balance as u128 >= amount as u128 && (s.state.account(&owner).balance as u128) < pending_of(&s, &owner).1 + amount as u128 {
            let Some(i) = s.pending.iter().rposition(|t| t.from_account() == owner && (t.kind == veylon_l2rollup::TX_TRANSFER || t.kind == veylon_l2rollup::TX_WITHDRAW)) else { break };
            drop_pending(&mut s, i);
        }
        let nonce = s.state.account(&s.key_id).nonce + pending_of(&s, &s.key_id).0 as u64;
        let tx = RollupTx::revoke_deposit(ROLLUP, &s.key, lock, amount, nonce);
        match queue(&mut s, tx) {
            Ok(_) => crate::pownode::log("l2", &format!("refund on L1 for lock {}: queued the L2 credit reversal", to_hex(&lock))),
            Err(e) => crate::pownode::log("l2", &format!("refund reversal for lock {} waits: {e}", to_hex(&lock))),
        }
    }
}

fn tick(node: &Shared) {
    let Some(m) = SEQ.get() else { return };
    // 0. close the L2 side of locks that were refunded on L1
    reconcile_refunds(node);
    // 1. decide what to anchor (state is not changed yet)
    let (blob, k, height, next_root, start_state) = {
        let mut s = m.lock().unwrap();
        if s.desync.is_some() || s.pending.is_empty() {
            return;
        }
        let k = pick(&s.state, &s.pending);
        if k == 0 {
            return;
        }
        let Ok(blob) = s.state.encode_batch(&s.pending[..k]) else { return };
        let mut next = s.state.clone();
        match next.apply_batch(&blob) {
            Ok(sum) => (blob, k, sum.l2_height, sum.state_root, s.state.clone()),
            Err(e) => {
                // only the transaction that fails leaves the queue; good payments ahead of it stay
                let bad = first_failing(&s.state, &s.pending[..k]);
                s.last_error = Some(format!("dropped a transaction: {e}"));
                drop_pending(&mut s, bad);
                return;
            }
        }
    };
    // 2. anchor on L1 (the node's wallet pays the L1 fee)
    let anchored = crate::faucet::anchor(node, ROLLUP, height, next_root, blob.clone());
    let mut s = m.lock().unwrap();
    match anchored {
        Ok(tx) => {
            let mut next = start_state;
            if next.apply_batch(&blob).is_err() || next.height != s.state.height + 1 {
                s.last_error = Some("state moved while anchoring".into());
                return;
            }
            s.state = next;
            s.pending.drain(..k);
            append_blob(&s.dir.clone(), &blob);
            s.batches.push(BatchRec { l2_height: height, txs: k, bytes: blob.len(), state_root: next_root, l1_tx: Some(to_hex(&tx.hash())), at_ms: crate::genesis_builder::now_ms(), blob });
            s.last_error = None;
            crate::pownode::log("l2", &format!("batch {height}: {k} transactions, {} bytes, anchored on L1", s.batches.last().map(|b| b.bytes).unwrap_or(0)));
        }
        Err(e) => {
            s.last_error = Some(format!("anchor waits: {e}"));
        }
    }
}

/// Index of the first pending transaction that no longer applies.
fn first_failing(state: &RollupState, pending: &[RollupTx]) -> usize {
    for n in 1..=pending.len() {
        let ok = state.encode_batch(&pending[..n]).is_ok_and(|blob| state.clone().apply_batch(&blob).is_ok());
        if !ok {
            return n - 1;
        }
    }
    0
}

/// Remove one pending transaction and the later ones of the same signer: their nonces no longer fit.
fn drop_pending(s: &mut Seq, at: usize) {
    if at >= s.pending.len() {
        return;
    }
    let signer = s.pending[at].from_account();
    let mut i = 0;
    s.pending.retain(|t| {
        let keep = i < at || t.from_account() != signer;
        i += 1;
        keep
    });
}

/// Withdrawals of `account` that sit in a batch and have not paid an L1 lock yet: (L2 height, data hash, amount).
fn unused_withdrawals(batches: &[BatchRec], account: &H256, used: &BTreeMap<String, u32>) -> Vec<(u64, String, u64)> {
    let mut out = Vec::new();
    for b in batches {
        let Ok(batch) = Batch::decode(&b.blob) else { continue };
        let mut pays: BTreeMap<u64, u32> = BTreeMap::new();
        for t in batch.txs.iter().filter(|t| t.kind == veylon_l2rollup::TX_WITHDRAW && &t.from_account() == account) {
            *pays.entry(t.amount).or_default() += 1;
        }
        if pays.is_empty() {
            continue;
        }
        let da = to_hex(&veylon_crypto::hash::hash("veylon.l2.data.v0", &[&b.blob]));
        for (amount, n) in pays {
            let paid = used.get(&format!("{da}:{}:{amount}", to_hex(account))).copied().unwrap_or(0);
            for _ in paid..n {
                out.push((b.l2_height, da.clone(), amount));
            }
        }
    }
    out
}

/// A withdrawal only burns L2 coins unless an open, credited lock of the same size can pay it on L1.
fn withdrawal_has_a_lock(s: &Seq, account: &H256, amount: u64, locks: usize, used: &BTreeMap<String, u32>) -> bool {
    let waiting = s.pending.iter().filter(|t| t.kind == veylon_l2rollup::TX_WITHDRAW && t.amount == amount && &t.from_account() == account).count()
        + unused_withdrawals(&s.batches, account, used).iter().filter(|w| w.2 == amount).count();
    locks > waiting
}

/// `GET /api/l2/locks/<id>`: the open L1 locks of one account. It is read from the chain, so it
/// also answers on a node whose lane is off, and a closed browser tab loses nothing.
fn locks_of(node: &Shared, account: H256) -> Response {
    let (locks, moved, quiet_in, used, anchored) = {
        let n = node.lock().unwrap();
        let st = &n.chain.state;
        let locks: Vec<(String, u64, bool)> = st
            .l2_locks
            .iter()
            .filter(|(_, l)| l.rollup == ROLLUP && l.account == account && !l.closed)
            .map(|(k, l)| (k.clone(), l.amount, l.credited))
            .collect();
        let last = st.rollups.get(&ROLLUP).map(|r| r.last_l1_height).unwrap_or(0);
        let anchored: Vec<String> = st.l2_da.iter().filter(|(r, _)| *r == ROLLUP).map(|(_, h)| h.clone()).collect();
        (
            locks,
            st.l2_moved.contains(&format!("{ROLLUP}:{}", to_hex(&account))),
            last.saturating_add(veylon_types::L2_HALT_BLOCKS).saturating_sub(st.height),
            st.l2_exit_used.clone(),
            anchored,
        )
    };
    let mut lane = false;
    let mut waiting = Vec::new();
    let mut queued_credit = Vec::new();
    let mut queued_out = Vec::new();
    if let Some(m) = SEQ.get() {
        let s = m.lock().unwrap();
        lane = s.desync.is_none();
        waiting = unused_withdrawals(&s.batches, &account, &used);
        for t in &s.pending {
            if t.kind == veylon_l2rollup::TX_DEPOSIT {
                queued_credit.push(to_hex(&t.to));
            } else if t.kind == veylon_l2rollup::TX_WITHDRAW && t.from_account() == account {
                queued_out.push(t.amount);
            }
        }
    }
    let rows: Vec<Value> = locks
        .into_iter()
        .map(|(lock, amount, credited)| {
            // one withdrawal pays one lock
            let mut claim_batch = None;
            let mut withdraw_waiting = false;
            if credited {
                if let Some(i) = waiting.iter().position(|w| w.2 == amount) {
                    let (height, da, _) = waiting.remove(i);
                    withdraw_waiting = true;
                    if anchored.contains(&da) {
                        claim_batch = Some(height);
                    }
                } else if let Some(i) = queued_out.iter().position(|a| *a == amount) {
                    queued_out.remove(i);
                    withdraw_waiting = true;
                }
            }
            json!({ "lock": lock, "amount": amount.to_string(), "credited": credited, "credit_queued": queued_credit.contains(&lock),
                "withdraw_waiting": withdraw_waiting, "claim_batch": claim_batch })
        })
        .collect();
    Response::json(&json!({ "lane": lane, "moved": moved, "quiet_in_blocks": quiet_in, "locks": rows }))
}

fn pending_of(s: &Seq, id: &H256) -> (usize, u128) {
    let mine: Vec<&RollupTx> = s.pending.iter().filter(|t| &t.from_account() == id).collect();
    // Only transfers and withdrawals take coins out of the signer's account. A deposit credit and
    // a refund reversal move coins of another balance (or none), so they do not count as outgoing.
    let outs = mine
        .iter()
        .filter(|t| t.kind == veylon_l2rollup::TX_TRANSFER || t.kind == veylon_l2rollup::TX_WITHDRAW)
        .map(|t| t.amount as u128)
        .sum();
    (mine.len(), outs)
}

fn queue(s: &mut Seq, tx: RollupTx) -> Result<usize, String> {
    if s.desync.is_some() {
        return Err("the sequencer is stopped (data mismatch with L1)".into());
    }
    if s.pending.len() >= MAX_PENDING {
        return Err("L2 queue is full; try again in a minute".into());
    }
    if !tx.verify(ROLLUP) {
        return Err("bad ML-DSA-65 signature".into());
    }
    if tx.amount == 0 {
        return Err("amount must be above 0".into());
    }
    let from = tx.from_account();
    if tx.kind == veylon_l2rollup::TX_TRANSFER && tx.to == from {
        return Err("transfer to the same account is not allowed".into());
    }
    if tx.kind == veylon_l2rollup::TX_REVOKE_DEPOSIT {
        if from != s.key_id {
            return Err("only the sequencer can reverse a deposit credit".into());
        }
        let Some((_owner, credited)) = s.state.deposit_of(&tx.to) else {
            return Err("this L1 lock has no open deposit credit on L2".into());
        };
        if credited != tx.amount {
            return Err("the reversal amount does not match the deposit".into());
        }
    } else if tx.kind != veylon_l2rollup::TX_TRANSFER && tx.kind != veylon_l2rollup::TX_WITHDRAW && tx.kind != veylon_l2rollup::TX_DEPOSIT {
        return Err("unknown L2 transaction kind".into());
    }
    if tx.kind == veylon_l2rollup::TX_DEPOSIT {
        if s.state.deposit_of(&tx.to).is_some() {
            return Err("this L1 lock is already credited on L2".into());
        }
        if s.pending.iter().any(|t| t.kind == veylon_l2rollup::TX_DEPOSIT && t.to == tx.to) {
            return Err("the credit for this L1 lock is already waiting".into());
        }
    }
    let acc = s.state.account(&from);
    let (n_pending, out_pending) = pending_of(s, &from);
    if tx.nonce != acc.nonce + n_pending as u64 {
        return Err(format!("bad nonce {}, expected {}", tx.nonce, acc.nonce + n_pending as u64));
    }
    let debits_signer = tx.kind == veylon_l2rollup::TX_TRANSFER || tx.kind == veylon_l2rollup::TX_WITHDRAW;
    if debits_signer && (acc.balance as u128) < out_pending + tx.amount as u128 {
        return Err("insufficient L2 balance".into());
    }
    s.pending.push(tx);
    Ok(s.pending.len())
}

fn hex_or_err(x: &str) -> Result<H256, Response> {
    from_hex32(x).map_err(|_| Response::error(400, "bad account id"))
}

fn disabled() -> Response {
    Response::json(&json!({ "enabled": false, "note": "the L2 sequencer runs only on a test chain started with QV_L2=1" }))
}

/// `/api/l2` and below.
pub fn api(node: &Shared, req: &Request) -> Response {
    let seg: Vec<&str> = req.path.trim_start_matches("/api/l2").trim_matches('/').split('/').filter(|x| !x.is_empty()).collect();
    if let ("GET", ["locks", id]) = (req.method.as_str(), seg.as_slice()) {
        return match hex_or_err(id) { Ok(id) => locks_of(node, id), Err(r) => r };
    }
    let Some(m) = SEQ.get() else { return disabled() };
    let l1 = node.lock().unwrap().chain.state.rollups.get(&ROLLUP).cloned();
    match (req.method.as_str(), seg.as_slice()) {
        ("GET", []) => {
            let s = m.lock().unwrap();
            let full_blob_fee = node.lock().unwrap().chain.genesis.params.min_fee + L2_MAX_DATA as u64 * L2_FEE_PER_BYTE;
            let per_batch = (L2_MAX_DATA - 27) / TX_BYTES;
            Response::json(&json!({
                "enabled": true, "rollup": ROLLUP, "l2_height": s.state.height, "state_root": to_hex(&s.state.root()),
                "pending": s.pending.len(), "batches": s.batches.len(), "last_error": s.last_error, "stopped": s.desync,
                "faucet_account": to_hex(&s.key_id), "faucet_drip": DRIP, "faucet_cooldown_s": DRIP_COOLDOWN.as_secs(),
                "total_allocated": s.state.total_allocated, "withdrawals_pending": s.state.pending_withdrawals().len(),
                "revoked_deposits": s.state.revoked_count(),
                "l1": l1, "l1_matches": l1.as_ref().map(|r| r.l2_height == s.state.height && r.state_root == to_hex(&s.state.root())),
                "limits": { "tx_bytes": TX_BYTES, "txs_per_batch": per_batch, "blob_max_bytes": L2_MAX_DATA, "full_batch_l1_fee": full_blob_fee, "queue": MAX_PENDING },
                "honest": [
                    "no validity proof: L1 stores the state root but does not check the transition; anyone can replay the data blob to check it",
                    "test lane: the faucet coins and locked public VEY share one L2 balance and have no real value",
                    "you can move back to L1 what you locked yourself; L2 VEY received from somebody else cannot be moved to L1 yet",
                    "one sequencer; a signed ML-DSA-65 transaction is about 5.3 KB, so one L1 data blob holds about 6 of them",
                    "if the lane stops, an untouched lock returns after 6 quiet L1 blocks; after you have sent on L2 it returns only with a withdrawal from the running lane",
                ],
            }))
        }
        ("GET", ["account", id]) => {
            let id = match hex_or_err(id) { Ok(i) => i, Err(r) => return r };
            let s = m.lock().unwrap();
            let acc = s.state.account(&id);
            let (n_pending, out_pending) = pending_of(&s, &id);
            let incoming: u128 = s.pending.iter().filter(|t| t.to == id && t.kind == veylon_l2rollup::TX_TRANSFER).map(|t| t.amount as u128).sum();
            let root = s.state.root();
            let proof = s.state.proof(&id).map(|p| {
                let ok = p.verify(&root);
                let on_l1 = l1.as_ref().is_some_and(|r| r.l2_height == p.l2_height && r.state_root == to_hex(&root));
                json!({ "proof": p, "verifies": ok, "root_is_on_l1": on_l1 })
            });
            Response::json(&json!({ "account": to_hex(&id), "balance": acc.balance, "nonce": acc.nonce, "next_nonce": acc.nonce + n_pending as u64,
                "pending_out": out_pending.to_string(), "pending_in": incoming.to_string(), "pending_txs": n_pending, "l2_height": s.state.height, "proof": proof }))
        }
        ("GET", ["batches"]) => {
            let s = m.lock().unwrap();
            let rows: Vec<Value> = s.batches.iter().rev().take(30).map(|b| json!({ "l2_height": b.l2_height, "txs": b.txs, "bytes": b.bytes, "state_root": to_hex(&b.state_root), "l1_tx": b.l1_tx, "at_ms": b.at_ms })).collect();
            Response::json(&json!({ "batches": rows, "total": s.batches.len() }))
        }
        ("GET", ["batch", h]) => {
            let Ok(h) = h.parse::<u64>() else { return Response::error(400, "batch/<l2_height>") };
            let s = m.lock().unwrap();
            let Some(b) = s.batches.iter().find(|b| b.l2_height == h) else { return Response::error(404, "no such batch") };
            let txs = Batch::decode(&b.blob).map(|x| x.txs.iter().map(|t| json!({ "kind": RollupTx::kind_name(t.kind), "from": to_hex(&t.from_account()), "to": to_hex(&t.to), "amount": t.amount, "nonce": t.nonce })).collect::<Vec<_>>()).unwrap_or_default();
            Response::json(&json!({ "l2_height": b.l2_height, "state_root": to_hex(&b.state_root), "l1_tx": b.l1_tx, "bytes": b.bytes, "txs": txs, "blob_hex": hex::encode(&b.blob) }))
        }
        ("POST", ["tx"]) => {
            let Ok(v) = serde_json::from_slice::<Value>(&req.body) else { return Response::error(400, "send the signed transaction as JSON") };
            let tx = match RollupTx::from_json(&v) { Ok(t) => t, Err(e) => return Response::error(400, &e) };
            if tx.kind == veylon_l2rollup::TX_REVOKE_DEPOSIT {
                return Response::error(400, "a deposit credit is reversed only by the sequencer after an L1 refund");
            }
            let id = to_hex(&tx.id());
            // what L1 holds for this account, read before the sequencer is locked
            let (credit_ok, open_locks, used) = {
                let n = node.lock().unwrap();
                let st = &n.chain.state;
                let from = tx.from_account();
                let mine = |l: &veylon_state::L2Lock| l.rollup == ROLLUP && l.account == from && l.amount == tx.amount && !l.closed;
                (
                    st.l2_locks.get(&to_hex(&tx.to)).is_some_and(&mine),
                    st.l2_locks.values().filter(|l| mine(l) && l.credited).count(),
                    st.l2_exit_used.clone(),
                )
            };
            if tx.kind == veylon_l2rollup::TX_DEPOSIT && !credit_ok {
                return Response::error(400, "no open L1 lock of this account with this amount; lock first and wait for a block");
            }
            let mut s = m.lock().unwrap();
            if tx.kind == veylon_l2rollup::TX_WITHDRAW && !withdrawal_has_a_lock(&s, &tx.from_account(), tx.amount, open_locks, &used) {
                return Response::error(400, "nothing to move back with this amount: only an amount you locked yourself can return to L1");
            }
            match queue(&mut s, tx) {
                Ok(pos) => Response::json(&json!({ "queued": true, "id": id, "queue_position": pos, "note": "confirmed by the sequencer on L2 now; anchored on L1 in the next batch (a few seconds)" })),
                Err(e) => Response::error(400, &e),
            }
        }
        ("GET", ["faucet"]) | ("POST", ["faucet"]) => {
            let account = if req.method == "POST" {
                serde_json::from_slice::<Value>(&req.body).ok().and_then(|v| v.get("account").and_then(|a| a.as_str().map(String::from)))
            } else {
                req.q("account").map(String::from)
            };
            let Some(account) = account else { return Response::error(400, "account=<64 hex account id>") };
            let to = match hex_or_err(account.trim()) { Ok(i) => i, Err(r) => return r };
            let mut s = m.lock().unwrap();
            if let Some(t) = s.drips.get(&to) {
                if t.elapsed() < DRIP_COOLDOWN {
                    return Response::error(429, &format!("wait {} s before the next L2 test coins", (DRIP_COOLDOWN - t.elapsed()).as_secs() + 1));
                }
            }
            let id = s.key_id;
            let nonce = s.state.account(&id).nonce + pending_of(&s, &id).0 as u64;
            let tx = RollupTx::transfer(ROLLUP, &s.key, to, DRIP, nonce);
            match queue(&mut s, tx) {
                Ok(pos) => {
                    s.drips.insert(to, Instant::now());
                    Response::json(&json!({ "queued": true, "amount": DRIP, "queue_position": pos }))
                }
                Err(e) => Response::error(503, &e),
            }
        }
        _ => Response::error(404, "unknown L2 endpoint"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_on_mainnet() {
        std::env::set_var("QV_L2", "1");
        assert!(!enabled("veylon-mainnet"));
        assert!(enabled("veylon-testnet-v3"));
        std::env::remove_var("QV_L2");
        assert!(!enabled("veylon-testnet-v3"));
    }

    #[test]
    fn six_transactions_fit_one_blob() {
        let key = SigningKey::from_seed(&[7u8; 32]);
        let id = account_id(key.public_key());
        let st = RollupState::genesis(ROLLUP, &[(id, 1_000)]);
        let txs: Vec<RollupTx> = (0..8).map(|n| RollupTx::transfer(ROLLUP, &key, [9u8; 32], 1, n)).collect();
        let k = pick(&st, &txs);
        assert!((5..=6).contains(&k), "k = {k}");
        assert!(st.encode_batch(&txs[..k]).unwrap().len() <= L2_MAX_DATA);
    }

    #[test]
    fn queue_checks_nonce_balance_and_signature() {
        let dir = std::env::temp_dir().join("veylon-l2-queue-test");
        let key = SigningKey::from_seed(&[1u8; 32]);
        let id = account_id(key.public_key());
        let mut s = Seq { dir, state: RollupState::genesis(ROLLUP, &[(id, 10)]), key: SigningKey::from_seed(&[2u8; 32]), key_id: [0; 32], pending: vec![], batches: vec![], drips: HashMap::new(), last_error: None, desync: None };
        assert!(queue(&mut s, RollupTx::transfer(ROLLUP, &key, [5; 32], 4, 0)).is_ok());
        assert!(queue(&mut s, RollupTx::transfer(ROLLUP, &key, [5; 32], 4, 0)).unwrap_err().contains("nonce"));
        assert!(queue(&mut s, RollupTx::transfer(ROLLUP, &key, [5; 32], 7, 1)).unwrap_err().contains("insufficient"));
        assert!(queue(&mut s, RollupTx::transfer(ROLLUP, &key, [5; 32], 6, 1)).is_ok());
        let mut bad = RollupTx::transfer(ROLLUP, &key, [5; 32], 1, 2);
        bad.amount = 2;
        assert!(queue(&mut s, bad).unwrap_err().contains("signature"));
    }

    fn lane(funds: &[(H256, u64)]) -> Seq {
        let dir = std::env::temp_dir().join("veylon-l2-lane-test");
        Seq { dir, state: RollupState::genesis(ROLLUP, funds), key: SigningKey::from_seed(&[2u8; 32]), key_id: [0; 32], pending: vec![], batches: vec![], drips: HashMap::new(), last_error: None, desync: None }
    }

    #[test]
    fn only_the_failing_transaction_leaves_the_queue() {
        let a = SigningKey::from_seed(&[1u8; 32]);
        let b = SigningKey::from_seed(&[3u8; 32]);
        let mut s = lane(&[(account_id(a.public_key()), 10), (account_id(b.public_key()), 10)]);
        s.pending = vec![
            RollupTx::transfer(ROLLUP, &a, [5; 32], 4, 0),
            RollupTx::transfer(ROLLUP, &b, [5; 32], 99, 0), // no such balance
            RollupTx::transfer(ROLLUP, &b, [5; 32], 1, 1),
            RollupTx::transfer(ROLLUP, &a, [5; 32], 4, 1),
        ];
        let bad = first_failing(&s.state, &s.pending);
        assert_eq!(bad, 1);
        drop_pending(&mut s, bad);
        assert_eq!(s.pending.len(), 2);
        assert!(s.pending.iter().all(|t| t.from_account() == account_id(a.public_key())));
    }

    #[test]
    fn a_withdrawal_needs_a_lock_that_is_still_unpaid() {
        let a = SigningKey::from_seed(&[1u8; 32]);
        let id = account_id(a.public_key());
        let mut s = lane(&[(id, 10)]);
        let used = BTreeMap::new();
        assert!(!withdrawal_has_a_lock(&s, &id, 4, 0, &used));
        assert!(withdrawal_has_a_lock(&s, &id, 4, 1, &used));
        queue(&mut s, RollupTx::withdraw(ROLLUP, &a, 4, 0)).unwrap();
        assert!(!withdrawal_has_a_lock(&s, &id, 4, 1, &used), "one lock pays one withdrawal");
        // the same after the withdrawal is in a batch, until L1 marks it paid
        let blob = s.state.encode_batch(&s.pending).unwrap();
        s.pending.clear();
        s.batches.push(BatchRec { l2_height: 1, txs: 1, bytes: blob.len(), state_root: [0; 32], l1_tx: None, at_ms: 0, blob: blob.clone() });
        assert!(!withdrawal_has_a_lock(&s, &id, 4, 1, &used));
        let da = to_hex(&veylon_crypto::hash::hash("veylon.l2.data.v0", &[&blob]));
        let paid = BTreeMap::from([(format!("{da}:{}:4", to_hex(&id)), 1u32)]);
        assert!(unused_withdrawals(&s.batches, &id, &paid).is_empty());
    }
}
