//! Node engine: consensus driver (pacemaker), mempool, committed-chain storage, execution.
use crate::config::{read_seed, NodeConfig};
use crate::store::BlockStore;
use crate::genesis_builder::now_ms;
use veylon_consensus::{Replica, ValidatorSet};
use veylon_crypto::hash::{short, to_hex, H256};
use veylon_crypto::keys::WalletKeys;
use veylon_state::State;
use veylon_types::*;
use veylon_wallet_core::Wallet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum P2pMsg {
    Proposal { block: Block },
    Vote { vote: Vote },
    NewView { view: u64, qc: QC, from: u32 },
    Tx { tx: Tx },
}

impl P2pMsg {
    pub fn id(&self) -> H256 {
        veylon_crypto::hash::hash("veylon.p2p.msg.v0", &[&serde_json::to_vec(self).unwrap_or_default()])
    }
}

pub fn log(name: &str, msg: &str) {
    let t = chrono_like();
    println!("{t} [{name}] {msg}");
    let _ = std::io::stdout().flush();
}

fn chrono_like() -> String {
    let ms = now_ms();
    let s = ms / 1000;
    format!("{:02}:{:02}:{:02}.{:03}Z", (s / 3600) % 24, (s / 60) % 60, s % 60, ms % 1000)
}

pub struct FaucetState {
    pub wallet: Wallet,
    pub outstanding: Vec<(H256, Instant)>,
    pub by_addr: HashMap<String, Instant>,
    pub by_ip: HashMap<String, Instant>,
}

pub struct Engine {
    pub cfg: NodeConfig,
    pub genesis: Genesis,
    pub genesis_hash: H256,
    pub replica: Replica,
    pub state: State,
    pub store: BlockStore,
    /// Compact wallet-scan index (only blocks touching the shielded pool).
    pub scan: Vec<CompactBlock>,
    was_idle: bool,
    persisted: u64,
    pub tx_index: HashMap<H256, (u64, usize)>,
    pub mempool: VecDeque<Tx>,
    mempool_set: HashSet<H256>,
    pub cur_view: u64,
    view_started: Instant,
    proposed: bool,
    newviews: HashMap<u64, HashSet<u32>>,
    pending_votes: Vec<Vote>,
    pub outbox: Vec<P2pMsg>,
    pub halted: Option<String>,
    validator_keys: Option<WalletKeys>,
    pub max_version: u32,
    pub faucet: Option<FaucetState>,
    pub started: Instant,
    pub last_commit_ms: u64,
    /// false while a validator that lost its safety file re-syncs (see release_vote_guard).
    pub vote_ready: bool,
}

impl Engine {
    pub fn new(cfg: NodeConfig) -> Result<Engine, String> {
        std::fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
        let gs = std::fs::read_to_string(&cfg.genesis).map_err(|e| format!("{}: {e}", cfg.genesis.display()))?;
        let genesis: Genesis = serde_json::from_str(&gs).map_err(|e| e.to_string())?;
        let genesis_hash = genesis.hash();
        let state = State::from_genesis(&genesis)?;
        let set = ValidatorSet::from_genesis(&genesis);
        let replica = Replica::new(None, None, set, genesis.params.epoch_length, genesis.chain_id.clone(), genesis_hash);
        let validator_keys = match &cfg.validator_key {
            Some(p) => Some(WalletKeys::from_seed(read_seed(p)?)),
            None => None,
        };
        let faucet = match &cfg.faucet_key {
            Some(p) => {
                let mut w = Wallet::from_seed(read_seed(p)?);
                w.ingest_genesis(&genesis)?;
                Some(FaucetState { wallet: w, outstanding: vec![], by_addr: HashMap::new(), by_ip: HashMap::new() })
            }
            None => None,
        };
        let max_version = cfg.max_protocol_version.unwrap_or(SUPPORTED_PROTOCOL_VERSION).min(SUPPORTED_PROTOCOL_VERSION);
        let cfg_data_dir = cfg.data_dir.clone();
        let cfg_window = cfg.block_window;
        let mut e = Engine {
            cfg,
            genesis,
            genesis_hash,
            replica,
            state,
            store: BlockStore::new(cfg_data_dir.join("blocks.v2"), cfg_window),
            scan: vec![],
            was_idle: false,
            persisted: 0,
            tx_index: HashMap::new(),
            mempool: VecDeque::new(),
            mempool_set: HashSet::new(),
            cur_view: 1,
            view_started: Instant::now(),
            proposed: false,
            newviews: HashMap::new(),
            pending_votes: vec![],
            outbox: vec![],
            halted: None,
            validator_keys,
            max_version,
            faucet,
            started: Instant::now(),
            last_commit_ms: 0,
            vote_ready: true,
        };
        e.refresh_validator_identity();
        e.replay()?;
        Ok(e)
    }

    pub fn name(&self) -> String {
        self.cfg.name.clone()
    }

    pub fn role(&self) -> &'static str {
        if self.validator_keys.is_some() {
            "validator"
        } else {
            "full-node"
        }
    }

    fn legacy_blocks_path(&self) -> std::path::PathBuf {
        self.cfg.data_dir.join("blocks.jsonl")
    }
    fn safety_path(&self) -> std::path::PathBuf {
        self.cfg.data_dir.join("safety.json")
    }

    /// Called by the sync loop once caught up with peers. Ensures a validator restarted without its
    /// safety file never votes in a view it may already have voted in before the restart.
    pub fn release_vote_guard(&mut self, network_view: u64) {
        if self.vote_ready {
            return;
        }
        self.replica.last_voted_view = self.replica.last_voted_view.max(network_view);
        if self.cur_view <= network_view {
            self.cur_view = network_view + 1;
            self.view_started = Instant::now();
            self.proposed = false;
        }
        self.vote_ready = true;
        let _ = std::fs::write(self.safety_path(), format!("{{\"last_voted_view\":{}}}", self.replica.last_voted_view));
        log(&self.cfg.name, &format!("caught up at height {}; voting enabled from view {} (stateless-restart guard)", self.state.height, self.replica.last_voted_view + 1));
    }

    fn replay(&mut self) -> Result<(), String> {
        if self.validator_keys.is_some() && !self.cfg.bootnodes.is_empty() && !self.safety_path().exists() {
            self.vote_ready = false;
            log(&self.name(), "no safety.json (fresh or stateless start): will vote only after syncing with peers");
        }
        if let Ok(s) = std::fs::read_to_string(self.safety_path()) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                self.replica.last_voted_view = v["last_voted_view"].as_u64().unwrap_or(0);
                self.cur_view = self.replica.last_voted_view + 1;
            }
        }
        let v2 = self.cfg.data_dir.join("blocks.v2");
        let mut n = 0;
        if v2.exists() {
            let blocks = BlockStore::read_log(&v2)?;
            self.persisted = blocks.len() as u64;
            for b in blocks {
                n += 1;
                self.handle_proposal(b, true)?;
            }
        } else if let Ok(s) = std::fs::read_to_string(self.legacy_blocks_path()) {
            // one-time migration from v0.1.0 JSONL storage (re-written compactly as it replays)
            for line in s.lines().filter(|l| !l.trim().is_empty()) {
                let b: Block = serde_json::from_str(line).map_err(|e| format!("blocks.jsonl: {e}"))?;
                n += 1;
                self.handle_proposal(b, true)?;
            }
            let _ = std::fs::rename(self.legacy_blocks_path(), self.cfg.data_dir.join("blocks.jsonl.migrated"));
            log(&self.name(), &format!("migrated {n} blocks from blocks.jsonl to compact blocks.v2 (old file kept as blocks.jsonl.migrated)"));
        }
        log(&self.name(), &format!("replayed {n} stored blocks; committed height {}", self.state.height));
        Ok(())
    }

    /// Rebuild the replica's epoch -> validator-set map from committed state and detect
    /// whether our key is (now) a registered validator.
    fn refresh_validator_identity(&mut self) {
        let mut sets = std::collections::BTreeMap::new();
        for (e, members) in &self.state.active_sets {
            sets.insert(
                *e,
                ValidatorSet {
                    members: members.iter().map(|m| m.0).collect(),
                    pks: members.iter().map(|m| self.state.validators[m.0 as usize].pk.clone()).collect(),
                    powers: members.iter().map(|m| m.1.max(1)).collect(),
                },
            );
        }
        // keep older sets the replica already knows (needed to verify recent QCs)
        for (e, s) in sets {
            self.replica.sets.insert(e, s);
        }
        if let Some(k) = &self.validator_keys {
            if self.replica.idx.is_none() {
                if let Some(v) = self.state.validators.iter().find(|v| v.pk == k.account.public_key()) {
                    let seed = k.seed;
                    self.replica.set_key(v.index, veylon_crypto::keys::account_signing_key(&seed));
                    log(&self.cfg.name, &format!("consensus key recognised as validator #{} ({})", v.index, v.name));
                }
            }
        }
    }

    fn apply_committed(&mut self, b: Block) -> Result<(), String> {
        self.state.apply_block(&b).map_err(|e| format!("STATE DIVERGENCE at height {}: {e}", b.header.height))?;
        self.state.check_supply()?;
        let h = b.header.height;
        for (i, tx) in b.txs.iter().enumerate() {
            let th = tx.hash();
            self.tx_index.insert(th, (h, i));
            if self.mempool_set.remove(&th) {
                self.mempool.retain(|t| t.hash() != th);
            }
        }
        if let Some(f) = self.faucet.as_mut() {
            let _ = f.wallet.ingest_block(&b);
            f.outstanding.retain(|(th, _)| !b.txs.iter().any(|t| &t.hash() == th));
        }
        // records at heights <= persisted are already in blocks.v2 (replay); new ones are appended
        let new = h > self.persisted;
        self.store.push(&b, new);
        if new {
            self.persisted = h;
        }
        if let Some(c) = CompactBlock::from_block(&b) {
            self.scan.push(c);
        }
        self.replica.prune(self.cfg.block_window.min(500) as u64);
        let ntx = b.txs.len();
        let kinds: Vec<&str> = b.txs.iter().map(|t| t.kind()).collect();
        if ntx > 0 || h.is_multiple_of(20) {
            log(&self.cfg.name, &format!("COMMIT height={h} view={} proposer=#{} txs={ntx} {:?} v{}", b.header.view, b.header.proposer, kinds, b.header.protocol_version));
        }
        self.last_commit_ms = now_ms();
        Ok(())
    }

    /// Speculative state after the uncommitted chain ending at `tip`.
    fn spec_state(&self, tip: &H256) -> Result<State, String> {
        let mut s = self.state.clone();
        for b in self.replica.uncommitted_chain(tip) {
            s.apply_block(&b)?;
        }
        Ok(s)
    }

    pub fn handle_proposal(&mut self, b: Block, from_sync: bool) -> Result<(), String> {
        if let Some(h) = &self.halted {
            return Err(h.clone());
        }
        if b.header.protocol_version > self.max_version {
            let msg = format!(
                "UPGRADE REQUIRED: block {} uses protocol v{} but this node supports up to v{}. Install the new release and restart.",
                b.header.height, b.header.protocol_version, self.max_version
            );
            log(&self.cfg.name, &msg);
            self.halted = Some(msg.clone());
            return Err(msg);
        }
        let view = b.header.view;
        let committed = self.replica.on_proposal(&b)?;
        for c in committed {
            if let Err(e) = self.apply_committed(c) {
                log(&self.cfg.name, &e);
                self.halted = Some(e.clone());
                return Err(e);
            }
        }
        self.refresh_validator_identity();
        if !from_sync && self.replica.is_validator() && self.vote_ready {
            let valid = self.spec_state(&b.header.parent).and_then(|mut s| s.apply_block(&b));
            match valid {
                Ok(()) => {
                    if let Some(v) = self.replica.vote(&b) {
                        let _ = std::fs::write(self.safety_path(), format!("{{\"last_voted_view\":{}}}", self.replica.last_voted_view));
                        self.outbox.push(P2pMsg::Vote { vote: v.clone() });
                        self.handle_vote(v);
                    }
                }
                Err(e) => log(&self.cfg.name, &format!("not voting for block h={} view={view}: {e}", b.header.height)),
            }
        }
        if view >= self.cur_view {
            self.cur_view = view + 1;
            self.view_started = Instant::now();
            self.proposed = false;
        }
        let pv = std::mem::take(&mut self.pending_votes);
        for v in pv {
            self.handle_vote(v);
        }
        Ok(())
    }

    pub fn handle_vote(&mut self, v: Vote) {
        if !self.replica.has_block(&v.block_hash) {
            if self.pending_votes.len() < 1000 {
                self.pending_votes.push(v);
            }
            return;
        }
        if let Some(_qc) = self.replica.on_vote(&v) {}
        while let Some((a, b)) = self.replica.evidence.pop() {
            log(&self.cfg.name, &format!("EQUIVOCATION by validator #{} in view {} -> submitting evidence", a.voter, a.view));
            let _ = self.submit_tx(Tx::Evidence { a, b }, true);
        }
    }

    pub fn handle_newview(&mut self, view: u64, qc: QC, from: u32) {
        let _ = self.replica.update_high_qc(&qc);
        self.newviews.entry(view).or_default().insert(from);
    }

    /// Validate against committed state (+ pending chain) and add to mempool.
    pub fn submit_tx(&mut self, tx: Tx, gossip: bool) -> Result<H256, String> {
        let h = tx.hash();
        if self.tx_index.contains_key(&h) {
            return Err("already committed".into());
        }
        if self.mempool_set.contains(&h) {
            return Ok(h);
        }
        let tip = self.replica.high_qc.block_hash;
        let mut s = self.spec_state(&tip).unwrap_or_else(|_| self.state.clone());
        s.height += 1;
        for t in &self.mempool {
            let _ = s.apply_tx(t, 0);
        }
        s.apply_tx(&tx, 0)?;
        if self.mempool.len() >= 5000 {
            return Err("mempool full".into());
        }
        self.mempool.push_back(tx.clone());
        self.mempool_set.insert(h);
        if gossip {
            self.outbox.push(P2pMsg::Tx { tx });
        }
        Ok(h)
    }

    pub fn quorum_newviews(&self, view: u64) -> bool {
        let set = self.replica.set_for_height(self.replica.next_height());
        let p: u64 = self
            .newviews
            .get(&view)
            .map(|s| s.iter().filter_map(|i| set.position(*i)).map(|p| set.powers[p]).sum())
            .unwrap_or(0);
        p >= set.quorum()
    }

    /// Pending transactions, or uncommitted blocks that still need follow-up blocks to commit them.
    pub fn has_pending_work(&self) -> bool {
        !self.mempool.is_empty() || self.replica.uncommitted_chain(&self.replica.high_qc.block_hash).iter().any(|b| !b.txs.is_empty())
    }

    /// Pacemaker tick (called every ~50 ms).
    pub fn tick(&mut self) {
        if self.halted.is_some() || !self.replica.is_validator() {
            return;
        }
        let bt = self.genesis.params.block_time_ms;
        // Idle mode: nothing pending -> heartbeat blocks only; when work appears, restart the view
        // clock so the leader proposes immediately and replicas use the normal (short) timeout.
        let hb = self.cfg.idle_heartbeat_ms;
        let idle = hb > 0 && !self.has_pending_work();
        if self.was_idle && !idle {
            self.view_started = Instant::now() - std::time::Duration::from_millis(bt);
        }
        self.was_idle = idle;
        let elapsed = self.view_started.elapsed().as_millis() as u64;
        let timeout = self.cfg.view_timeout_ms.max(bt * 3) + if idle { hb } else { 0 };
        if self.vote_ready && self.replica.is_leader(self.cur_view) && !self.proposed {
            let have_qc = self.replica.high_qc.view + 1 == self.cur_view;
            let ready = elapsed >= bt && (!idle || elapsed >= hb) && (have_qc || self.quorum_newviews(self.cur_view) || elapsed >= timeout / 2);
            if ready {
                self.propose();
            }
        }
        if elapsed >= timeout {
            log(&self.cfg.name, &format!("view {} timed out (no proposal/QC) -> view {}", self.cur_view, self.cur_view + 1));
            self.cur_view += 1;
            self.view_started = Instant::now();
            self.proposed = false;
            if let Some(i) = self.replica.idx {
                let qc = self.replica.high_qc.clone();
                self.newviews.entry(self.cur_view).or_default().insert(i);
                self.outbox.push(P2pMsg::NewView { view: self.cur_view, qc, from: i });
            }
            self.newviews.retain(|v, _| *v + 10 >= self.cur_view);
        }
        // faucet housekeeping: forget faucet txs that never made it in
        if let Some(f) = self.faucet.as_mut() {
            let before = f.outstanding.len();
            f.outstanding.retain(|(_, t)| t.elapsed().as_secs() < 60);
            if f.outstanding.is_empty() && before > 0 {
                f.wallet.clear_pending();
            }
        }
    }

    fn propose(&mut self) {
        self.proposed = true;
        let parent = self.replica.high_qc.block_hash;
        let mut spec = match self.spec_state(&parent) {
            Ok(s) => s,
            Err(e) => {
                log(&self.cfg.name, &format!("cannot build on {}: {e}", short(&parent)));
                return;
            }
        };
        let in_flight: HashSet<H256> = self.replica.uncommitted_chain(&parent).iter().flat_map(|b| b.txs.iter().map(|t| t.hash())).collect();
        let version = spec.protocol_version;
        spec.height += 1;
        let mut txs = vec![];
        let mut invalid = vec![];
        for tx in self.mempool.iter() {
            if txs.len() >= self.genesis.params.max_block_txs as usize {
                break;
            }
            let h = tx.hash();
            if in_flight.contains(&h) {
                continue;
            }
            match spec.apply_tx(tx, self.replica.idx.unwrap_or(0)) {
                Ok(()) => txs.push(tx.clone()),
                Err(_) => invalid.push(h),
            }
        }
        // drop txs that are invalid against committed state as well
        for h in invalid {
            let mut s = self.state.clone();
            s.height += 1;
            if let Some(t) = self.mempool.iter().find(|t| t.hash() == h).cloned() {
                if s.apply_tx(&t, 0).is_err() {
                    self.mempool.retain(|x| x.hash() != h);
                    self.mempool_set.remove(&h);
                }
            }
        }
        let Some(b) = self.replica.propose(self.cur_view, version, txs, now_ms()) else { return };
        log(
            &self.cfg.name,
            &format!("PROPOSE view={} height={} txs={} justify=QC(view {}, {} sigs)", b.header.view, b.header.height, b.txs.len(), b.header.justify.view, b.header.justify.votes.len()),
        );
        self.outbox.push(P2pMsg::Proposal { block: b.clone() });
        if let Err(e) = self.handle_proposal(b, false) {
            log(&self.cfg.name, &format!("own proposal rejected: {e}"));
        }
    }

    /// Committed blocks + the current uncommitted chain (for peers syncing).
    pub fn blocks_from(&self, from: u64, limit: usize) -> Vec<Block> {
        let mut out: Vec<Block> = self.store.range(from, limit);
        if out.len() < limit {
            for b in self.replica.uncommitted_chain(&self.replica.high_qc.block_hash) {
                if b.header.height >= from && out.len() < limit {
                    out.push(b);
                }
            }
        }
        out
    }

    pub fn status(&self) -> serde_json::Value {
        let s = &self.state;
        serde_json::json!({
            "node": self.cfg.name,
            "role": self.role(),
            "validator_index": self.replica.idx,
            "chain_id": self.genesis.chain_id,
            "genesis_hash": to_hex(&self.genesis_hash),
            "protocol_version": s.protocol_version,
            "supported_protocol_version": self.max_version,
            "height": s.height,
            "view": self.cur_view,
            "high_qc_view": self.replica.high_qc.view,
            "epoch": s.epoch_of(s.height + 1),
            "active_set": s.active_set_for_height(s.height + 1),
            "mempool": self.mempool.len(),
            "shielded_pool": s.shielded_pool,
            "reward_reserve": s.reward_reserve,
            "total_rewards_paid": s.total_rewards_paid,
            "notes": s.tree.len(),
            "nullifiers": s.nullifiers.len(),
            "scheduled_upgrade": s.scheduled_upgrade,
            "halted": self.halted,
            "faucet": self.faucet.is_some(),
            "block_time_ms": self.genesis.params.block_time_ms,
            "last_commit_ms": self.last_commit_ms,
            "uptime_s": self.started.elapsed().as_secs(),
            "proof_system": veylon_proof::STARK_ID,
            "vote_ready": self.vote_ready,
            "idle": self.cfg.idle_heartbeat_ms > 0 && !self.has_pending_work(),
            "idle_heartbeat_ms": self.cfg.idle_heartbeat_ms,
            "store": { "blocks": self.store.len(), "in_memory": self.store.mem_blocks(), "disk_bytes": self.store.disk_bytes(), "scan_blocks": self.scan.len() },
            "ws_connections": veylon_net::ws::connection_count(),
        })
    }

    pub fn faucet_request(&mut self, address: &str, ip: &str) -> Result<H256, String> {
        let cooldown = self.cfg.faucet_cooldown_secs;
        let amount = self.cfg.faucet_amount_qvl * UNIT;
        let f = self.faucet.as_mut().ok_or("faucet disabled on this node")?;
        veylon_crypto::keys::Address::decode(address)?;
        // per-IP limit (loopback exempt so local operators/scripts are not throttled)
        let checks: Vec<(&HashMap<String, Instant>, &str)> =
            if ip == "127.0.0.1" || ip == "::1" { vec![(&f.by_addr, address)] } else { vec![(&f.by_addr, address), (&f.by_ip, ip)] };
        for (map, key) in checks {
            if let Some(t) = map.get(key) {
                if t.elapsed().as_secs() < cooldown {
                    return Err(format!("rate limited: try again in {} s", cooldown - t.elapsed().as_secs()));
                }
            }
        }
        let tx = f
            .wallet
            .build_send(&[veylon_wallet_core::Recipient { address: address.to_string(), amount, memo: "Veylon testnet faucet".into() }], self.genesis.params.min_fee)
            .map_err(|e| format!("faucet busy or empty ({e}); retry in a few seconds"))?;
        f.wallet.mark_pending(&tx);
        let h = tx.hash();
        f.outstanding.push((h, Instant::now()));
        f.by_addr.insert(address.to_string(), Instant::now());
        f.by_ip.insert(ip.to_string(), Instant::now());
        self.submit_tx(tx, true)
    }
}
