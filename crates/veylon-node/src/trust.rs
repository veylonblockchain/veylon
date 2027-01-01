//! Node Trust Protocol (NTP v1). Design and limits: docs/NODE-TRUST-PROTOCOL.md.
//!
//! Three rules shape everything here:
//!  * trust is local and first-hand: nobody can vote a node in,
//!  * gossip carries only what the receiver can check by itself (signed proofs and revocations),
//!  * a promoted node only supplies addresses and blocks. Every block is still verified by
//!    consensus, and nothing in this module touches consensus.

use crate::genesis_builder::now_ms;
use crate::p2p::Net;
use crate::seeds::{self, node_address_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use veylon_crypto::hash::{from_hex32, hash, random32, to_hex, H256};
use veylon_crypto::mldsa::{self, SigningKey};
use veylon_net::{Request, Response};

const STATEMENT_DOMAIN: &str = "veylon.trust.statement.v1";
const REVOKE_DOMAIN: &str = "veylon.trust.revoke.v1";
const RECOVERY_DOMAIN: &str = "veylon.trust.recovery.v1";

const MAX_RECORDS: usize = 512;
const MAX_UNPROMOTED_PER_GROUP: usize = 8;
const MAX_PROOFS: usize = 256;
const MAX_REVOCATIONS: usize = 256;
const MAX_HINTS: usize = 64;
/// Bans and revocations about keys never seen here. Anyone can mint such keys, so the oldest go first.
const MAX_STRANGERS: usize = 128;
const MAX_WITNESSES: usize = 16;
const RECENT_STATEMENTS: usize = 4;
const PROBES_PER_TICK: usize = 16;
/// Of the `2 * PROBES_PER_TICK` challenges in flight, strangers may hold this many; the rest is for
/// nodes already trusted.
const STRANGERS_IN_FLIGHT: usize = 24;
const STRANGERS_PER_TICK: usize = 4;
const GOSSIP_ROUND: usize = 16;
const CLOCK_SKEW_MS: u64 = 300_000;

/// All timing is public and identical for every node. Test networks may divide it by a factor
/// (`QV_TRUST_SCALE`) so drills finish in minutes; mainnet ignores that variable.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Params {
    /// continuous observed stability before a newcomer is promoted
    pub window_ms: u64,
    /// shortest observation a returning node can get
    pub min_window_ms: u64,
    pub probe_every_ms: u64,
    /// a longer silence breaks the continuous window
    pub max_gap_ms: u64,
    /// a promoted node without a good answer for this long is demoted
    pub stale_ms: u64,
    /// half life of remembered reputation while a node is away
    pub half_life_ms: u64,
    /// proven uptime that gives the full returning-node discount
    pub full_credit_ms: u64,
    /// span used for the "new promotions" limit
    pub rate_span_ms: u64,
    /// share of the last `challenges` challenges that must be answered correctly before promotion
    pub min_success_pct: u32,
    /// random challenges a newcomer must face (a returning node faces a share of them)
    pub challenges: u32,
    /// a promoted node is demoted when fewer of its last challenges succeed
    pub keep_pct: u32,
    pub max_lag: u64,
    /// other peers (different network range) that must also see the node up
    pub min_witnesses: usize,
    pub max_promoted: usize,
    pub max_per_group: usize,
    pub max_new_per_span: usize,
}

const MIN: u64 = 60_000;
const HOUR: u64 = 60 * MIN;

impl Params {
    pub fn standard() -> Params {
        Params {
            // owner decision 2026-12-15 (balanced quarantine): 12 h, 100 random challenges,
            // at least 99% correct, zero lies
            window_ms: 12 * HOUR,
            min_window_ms: 10 * MIN,
            // mean spacing; each challenge comes at a random 0.5x to 1.5x of it
            probe_every_ms: 12 * HOUR / 100,
            // one missed challenge with the longest spacing still fits
            max_gap_ms: 25 * MIN,
            stale_ms: 30 * MIN,
            half_life_ms: 30 * 24 * HOUR,
            full_credit_ms: 24 * HOUR,
            rate_span_ms: HOUR,
            min_success_pct: 99,
            challenges: 100,
            keep_pct: 90,
            max_lag: 3,
            min_witnesses: 1,
            max_promoted: 32,
            max_per_group: 2,
            max_new_per_span: 4,
        }
    }

    pub fn scaled(scale: u64) -> Params {
        let p = Params::standard();
        let s = scale.max(1);
        Params {
            window_ms: p.window_ms / s,
            min_window_ms: p.min_window_ms / s,
            probe_every_ms: (p.probe_every_ms / s).max(1_000),
            max_gap_ms: (p.max_gap_ms / s).max(4_000),
            stale_ms: (p.stale_ms / s).max(12_000),
            half_life_ms: p.half_life_ms / s,
            full_credit_ms: p.full_credit_ms / s,
            rate_span_ms: p.rate_span_ms / s,
            ..p
        }
    }

    /// Reputation left after being away for `gap` ms. It halves every `half_life_ms`; it is never
    /// reset to zero by absence alone.
    pub fn decay(&self, credit_ms: u64, gap: u64) -> u64 {
        (credit_ms as f64 * 0.5f64.powf(gap as f64 / self.half_life_ms.max(1) as f64)) as u64
    }

    /// Misses allowed among `n` challenges: 1 of 100 at 99%, none of 10.
    pub fn allowed_misses(&self, n: u32) -> u32 {
        n - (n * self.min_success_pct).div_ceil(100).min(n)
    }

    /// Challenges a node must answer before (re)promotion: all of them for a newcomer, a share
    /// matching the shorter window (at least 10) for a returning node.
    pub fn required_answers(&self, required_ms: u64) -> u32 {
        let share = (self.challenges as u64 * required_ms).div_ceil(self.window_ms.max(1)) as u32;
        share.clamp(10.min(self.challenges), self.challenges)
    }

    /// Next challenge time: random, so a node cannot be honest only when it expects a question.
    pub fn next_probe_ms(&self) -> u64 {
        let p = self.probe_every_ms;
        p / 2 + rand_below(p.max(1))
    }

    /// Observation needed before (re)promotion. `credit_ms` is already decayed for the absence.
    pub fn required_window(&self, credit_ms: u64, was_promoted: bool) -> u64 {
        if !was_promoted {
            return self.window_ms;
        }
        let memory = (credit_ms as f64 / self.full_credit_ms.max(1) as f64).min(1.0);
        self.window_ms - ((self.window_ms - self.min_window_ms) as f64 * memory) as u64
    }
}

/// A node's signed answer to a fresh challenge. It is the only evidence that can evict.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Statement {
    pub node_pk: String,
    pub genesis: String,
    pub nonce: String,
    pub ts_ms: u64,
    pub height: u64,
    pub tip: String,
    pub work: String,
    /// height the challenger asked about
    pub probe: u64,
    /// block hash at `probe` ("" if this node does not hold it)
    pub block: String,
    pub addr: String,
    /// hash of the offline recovery public key ("" = none)
    pub recovery: String,
    pub version: String,
    pub sig: String,
}

fn statement_msg(s: &Statement) -> H256 {
    hash(STATEMENT_DOMAIN, &[s.genesis.as_bytes(), s.nonce.as_bytes(), &s.ts_ms.to_le_bytes(), &s.height.to_le_bytes(), s.tip.as_bytes(), s.work.as_bytes(), &s.probe.to_le_bytes(), s.block.as_bytes(), s.addr.as_bytes(), s.recovery.as_bytes(), s.version.as_bytes()])
}

fn signed_by(pk_hex: &str, msg: &H256, sig_hex: &str) -> bool {
    match (hex::decode(pk_hex), hex::decode(sig_hex)) {
        (Ok(pk), Ok(sig)) => mldsa::verify(&pk, msg, &sig),
        _ => false,
    }
}

pub fn id_of_pk(pk_hex: &str) -> String {
    node_address_id(&hex::decode(pk_hex).unwrap_or_default())
}

impl Statement {
    pub fn signed(mut self, key: &SigningKey) -> Statement {
        self.node_pk = hex::encode(key.public_key());
        self.sig = hex::encode(key.sign(&statement_msg(&self)));
        self
    }

    /// Node address of the signer, if size limits, chain and signature all hold.
    pub fn verify(&self, genesis: &str) -> Result<String, &'static str> {
        if self.node_pk.len() > 4_000 || self.sig.len() > 7_000 || self.addr.len() > 200 || self.nonce.len() > 64 || self.tip.len() > 64 || self.block.len() > 64 || self.work.len() > 40 || self.recovery.len() > 64 || self.version.len() > 32 {
            return Err("oversized statement");
        }
        if self.genesis != genesis {
            return Err("genesis mismatch");
        }
        if !signed_by(&self.node_pk, &statement_msg(self), &self.sig) {
            return Err("bad signature");
        }
        Ok(id_of_pk(&self.node_pk))
    }
}

/// What this module needs from the local chain. Both calls read one consistent view.
pub trait ChainView: Send + Sync {
    /// (height, tip, total work, block hash at `probe`)
    fn snapshot(&self, probe: u64) -> (u64, H256, u128, Option<H256>);
    /// (block hash at `height`, block hash at `probe`)
    fn pair(&self, height: u64, probe: u64) -> (Option<H256>, Option<H256>);
    /// (height, total work) of any block this node holds, on the best chain or not
    fn work_of(&self, _block: &H256) -> Option<(u64, u128)> {
        None
    }
    /// this node checked the block and refused it under the consensus rules
    fn invalid(&self, _block: &H256) -> bool {
        false
    }
}

/// Self-contained evidence of a lie. Anyone can check it; nobody can forge it without the key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Proof {
    /// the same key signed two different facts about the same block
    Equivocation { a: Box<Statement>, b: Box<Statement> },
    /// a signed tip that is on the chain, with a wrong block below it
    FalseHistory { s: Box<Statement> },
    /// a signed tip that this node holds, with a wrong height or chain work for it
    FalseWork { s: Box<Statement> },
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Proven(String),
    /// the local chain does not hold the named tip, so it cannot judge yet
    Unknown,
}

impl Proof {
    fn accused(&self) -> &str {
        match self {
            Proof::Equivocation { a, .. } => &a.node_pk,
            Proof::FalseHistory { s } | Proof::FalseWork { s } => &s.node_pk,
        }
    }

    pub fn check(&self, genesis: &str, chain: &dyn ChainView) -> Result<Verdict, &'static str> {
        match self {
            Proof::Equivocation { a, b } => {
                let (ia, ib) = (a.verify(genesis)?, b.verify(genesis)?);
                if ia != ib || a.tip != b.tip {
                    return Err("not about the same node and block");
                }
                let same_probe_differs = a.probe == b.probe && !a.block.is_empty() && !b.block.is_empty() && a.block != b.block;
                if a.height != b.height || a.work != b.work || same_probe_differs {
                    Ok(Verdict::Proven(ia))
                } else {
                    Err("the statements agree")
                }
            }
            Proof::FalseHistory { s } => {
                let id = s.verify(genesis)?;
                if s.probe == 0 || s.probe >= s.height || s.block.is_empty() {
                    return Err("nothing to check");
                }
                let tip = from_hex32(&s.tip).map_err(|_| "bad tip")?;
                let block = from_hex32(&s.block).map_err(|_| "bad block")?;
                match chain.pair(s.height, s.probe) {
                    (Some(t), Some(p)) if t == tip => {
                        if p == block {
                            Err("the statement is true")
                        } else {
                            Ok(Verdict::Proven(id))
                        }
                    }
                    _ => Ok(Verdict::Unknown),
                }
            }
            Proof::FalseWork { s } => {
                let id = s.verify(genesis)?;
                let tip = from_hex32(&s.tip).map_err(|_| "bad tip")?;
                let work: u128 = s.work.parse().map_err(|_| "bad work")?;
                match chain.work_of(&tip) {
                    // height and total work of a block follow from its headers alone
                    Some((h, w)) if h == s.height && w == work => Err("the statement is true"),
                    Some(_) => Ok(Verdict::Proven(id)),
                    None => Ok(Verdict::Unknown),
                }
            }
        }
    }
}

/// "This key is finished" (optionally: "and this new key is the same operator").
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Revocation {
    pub genesis: String,
    pub old_pk: String,
    /// "" = revoke only
    pub new_pk: String,
    /// "" = signed with the old identity key; else the offline recovery key
    pub recovery_pk: String,
    pub ts_ms: u64,
    pub sig: String,
    /// the new key accepts the rotation
    pub new_sig: String,
}

fn revoke_msg(r: &Revocation) -> H256 {
    hash(REVOKE_DOMAIN, &[r.genesis.as_bytes(), r.old_pk.as_bytes(), r.new_pk.as_bytes(), r.recovery_pk.as_bytes(), &r.ts_ms.to_le_bytes()])
}

pub fn recovery_commit(pk: &[u8]) -> String {
    to_hex(&hash(RECOVERY_DOMAIN, &[pk]))
}

impl Revocation {
    pub fn by_identity(genesis: &str, old: &SigningKey, new: Option<&SigningKey>, ts_ms: u64) -> Revocation {
        let mut r = Revocation { genesis: genesis.into(), old_pk: hex::encode(old.public_key()), new_pk: new.map(|k| hex::encode(k.public_key())).unwrap_or_default(), ts_ms, ..Default::default() };
        r.sig = hex::encode(old.sign(&revoke_msg(&r)));
        if let Some(k) = new {
            r.new_sig = hex::encode(k.sign(&revoke_msg(&r)));
        }
        r
    }

    pub fn by_recovery(genesis: &str, old_pk: &str, recovery: &SigningKey, new: Option<&SigningKey>, ts_ms: u64) -> Revocation {
        let mut r = Revocation { genesis: genesis.into(), old_pk: old_pk.into(), new_pk: new.map(|k| hex::encode(k.public_key())).unwrap_or_default(), recovery_pk: hex::encode(recovery.public_key()), ts_ms, ..Default::default() };
        r.sig = hex::encode(recovery.sign(&revoke_msg(&r)));
        if let Some(k) = new {
            r.new_sig = hex::encode(k.sign(&revoke_msg(&r)));
        }
        r
    }

    fn verify(&self, genesis: &str) -> Result<(), &'static str> {
        if self.old_pk.len() > 4_000 || self.new_pk.len() > 4_000 || self.recovery_pk.len() > 4_000 || self.sig.len() > 7_000 || self.new_sig.len() > 7_000 {
            return Err("oversized revocation");
        }
        if self.genesis != genesis {
            return Err("genesis mismatch");
        }
        let signer = if self.recovery_pk.is_empty() { &self.old_pk } else { &self.recovery_pk };
        if !signed_by(signer, &revoke_msg(self), &self.sig) {
            return Err("bad signature");
        }
        if !self.new_pk.is_empty() && !signed_by(&self.new_pk, &revoke_msg(self), &self.new_sig) {
            return Err("the new key did not accept");
        }
        Ok(())
    }
}

/// What this node itself has seen of one other node.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub addr: String,
    pub first_seen_ms: u64,
    /// start of the current uninterrupted observation (0 = none)
    pub window_start_ms: u64,
    pub required_ms: u64,
    pub last_ok_ms: u64,
    /// remembered proven uptime, capped at `full_credit_ms`
    pub credit_ms: u64,
    pub ok: u32,
    pub fail: u32,
    /// results of the last `challenges` challenges, oldest first (true = correct answer)
    pub answers: VecDeque<bool>,
    /// correct answers needed in the current window
    pub need: u32,
    pub promoted: bool,
    pub promoted_ms: u64,
    pub was_promoted: bool,
    /// reason, if this key lied ("" = clean). Never cleared.
    pub evicted: String,
    /// reason, if the operator revoked this key
    pub revoked: String,
    pub revoked_by_recovery: bool,
    pub rotated_to: String,
    pub recovery: String,
    pub height: u64,
    pub version: String,
    pub latency_ms: u64,
    /// last good answer came over an authenticated, encrypted channel
    pub authenticated: bool,
    pub note: String,
    /// witness network group -> last time it reported this node up
    pub witnesses: BTreeMap<String, u64>,
    #[serde(skip)]
    pub recent: Vec<Statement>,
}

impl Record {
    pub fn banned(&self) -> bool {
        !self.evicted.is_empty() || !self.revoked.is_empty()
    }

    pub fn misses(&self) -> u32 {
        self.answers.iter().filter(|a| !**a).count() as u32
    }

    fn answer(&mut self, ok: bool, keep: u32) {
        self.answers.push_back(ok);
        while self.answers.len() > keep.max(1) as usize {
            self.answers.pop_front();
        }
    }

    fn restart(&mut self) {
        self.window_start_ms = 0;
        self.ok = 0;
        self.fail = 0;
        self.answers.clear();
        self.promoted = false;
    }

    /// Public status in the entry registry.
    pub fn status(&self) -> &'static str {
        if self.banned() {
            "EXPELLED"
        } else if self.promoted {
            "TRUSTED"
        } else if self.window_start_ms > 0 {
            "QUARANTINE"
        } else {
            "UNTRUSTED"
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Promoted(String, String),
    Demoted(String, String),
    Evicted(String, String),
}

/// Diversity group for promotion: IPv4 /16, IPv6 /32, else the registrable-looking DNS suffix.
pub fn trust_group(addr: &str) -> String {
    let rest = addr.split("://").nth(1).unwrap_or(addr);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let rest = rest.split('/').next().unwrap_or(rest);
    if let Some(v6) = rest.strip_prefix('[') {
        let ip = v6.split(']').next().unwrap_or("");
        return match ip.parse::<std::net::Ipv6Addr>() {
            Ok(a) => format!("ip6:{:x}:{:x}", a.segments()[0], a.segments()[1]),
            Err(_) => "ip6".into(),
        };
    }
    let host = rest.split(':').next().unwrap_or(rest).to_ascii_lowercase();
    if let Ok(a) = host.parse::<std::net::Ipv4Addr>() {
        return format!("ip4:{}.{}", a.octets()[0], a.octets()[1]);
    }
    let parts: Vec<&str> = host.split('.').collect();
    match parts.as_slice() {
        [.., "onion"] => "onion".into(),
        [.., "i2p"] => "i2p".into(),
        [.., a, b] => format!("dns:{a}.{b}"),
        _ => format!("dns:{host}"),
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Saved {
    saved_ms: u64,
    records: BTreeMap<String, Record>,
    proofs: Vec<Proof>,
    revocations: Vec<Revocation>,
    hints: BTreeSet<String>,
}

pub struct Store {
    pub params: Params,
    pub genesis: String,
    pub records: BTreeMap<String, Record>,
    pub proofs: Vec<Proof>,
    pub revocations: Vec<Revocation>,
    /// promoted addresses other nodes told us about: bootstrap hints, never trusted by themselves
    pub hints: BTreeSet<String>,
    /// proofs that name a tip we do not have yet
    pending: VecDeque<Proof>,
    /// what other nodes say about this one, so its operator can see the score and what is missing
    pub seen_by: Vec<SeenBy>,
    strangers: VecDeque<String>,
    /// revocations made on this computer, to be told to other nodes
    pub own: Vec<Revocation>,
    new_promotions: VecDeque<u64>,
    path: Option<PathBuf>,
    clock_file: Option<PathBuf>,
    pub recovery: String,
    pub rejected: u64,
}

impl Default for Store {
    fn default() -> Store {
        Store { params: Params::standard(), genesis: String::new(), records: BTreeMap::new(), proofs: vec![], seen_by: vec![], revocations: vec![], hints: BTreeSet::new(), pending: VecDeque::new(), strangers: VecDeque::new(), own: vec![], new_promotions: VecDeque::new(), path: None, clock_file: None, recovery: String::new(), rejected: 0 }
    }
}

impl Store {
    /// Load the memory of other nodes. Time this node itself was switched off is not held against
    /// anyone, but every continuous window starts again: trust is first-hand.
    pub fn open(data_dir: &Path, genesis: &str, mainnet: bool) -> Store {
        let mut s = Store { genesis: genesis.to_string(), path: Some(data_dir.join("trust.json")), ..Default::default() };
        if !mainnet {
            if let Some(scale) = std::env::var("QV_TRUST_SCALE").ok().and_then(|v| v.parse::<u64>().ok()) {
                s.params = Params::scaled(scale);
            }
            s.clock_file = std::env::var("QV_TRUST_CLOCK_FILE").ok().map(PathBuf::from);
        }
        s.recovery = std::fs::read_to_string(data_dir.join("recovery.pub")).ok().map(|x| x.trim().to_string()).filter(|x| x.len() == 64).unwrap_or_default();
        let saved: Saved = s.path.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let down = if saved.saved_ms > 0 { s.now().saturating_sub(saved.saved_ms) } else { 0 };
        s.records = saved.records;
        for r in s.records.values_mut() {
            if r.last_ok_ms > 0 {
                r.last_ok_ms += down;
            }
            r.window_start_ms = 0;
            r.witnesses.clear();
        }
        s.proofs = saved.proofs;
        s.revocations = saved.revocations;
        s.hints = saved.hints;
        s.strangers = s.records.iter().filter(|(_, r)| r.first_seen_ms == 0).map(|(k, _)| k.clone()).collect();
        // revocations written by the `identity` command on this computer
        let own: Vec<Revocation> = std::fs::read(data_dir.join("identity_revocations.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        for r in own {
            if r.verify(genesis).is_ok() {
                s.own.push(r.clone());
                if !s.revocations.contains(&r) {
                    s.revocations.push(r.clone());
                    s.apply_revocation(&r);
                }
            }
        }
        s
    }

    pub fn now(&self) -> u64 {
        let jump: u64 = self.clock_file.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|x| x.trim().parse().ok()).unwrap_or(0);
        now_ms() + jump
    }

    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let saved = Saved { saved_ms: self.now(), records: self.records.clone(), proofs: self.proofs.clone(), revocations: self.revocations.clone(), hints: self.hints.clone() };
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec(&saved).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    pub fn is_banned(&self, id: &str) -> bool {
        self.records.get(id).is_some_and(Record::banned)
    }

    pub fn evict(&mut self, id: &str, reason: &str) -> bool {
        let r = self.records.entry(id.to_string()).or_default();
        if !r.evicted.is_empty() {
            return false;
        }
        r.evicted = reason.to_string();
        r.promoted = false;
        r.window_start_ms = 0;
        r.credit_ms = 0;
        let next = r.rotated_to.clone();
        if !next.is_empty() && next != id {
            self.evict(&next, reason);
        }
        true
    }

    /// Keep the table small without ever forgetting a banned or once-promoted node first.
    fn make_room(&mut self, addr: &str) -> bool {
        let group = trust_group(addr);
        let fresh = |r: &Record| !r.banned() && !r.was_promoted;
        if self.records.values().filter(|r| fresh(r) && trust_group(&r.addr) == group).count() >= MAX_UNPROMOTED_PER_GROUP {
            return false;
        }
        if self.records.len() >= MAX_RECORDS {
            let victim = self.records.iter().filter(|(_, r)| fresh(r)).min_by_key(|(_, r)| (r.credit_ms, r.last_ok_ms)).map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.records.remove(&k);
                }
                None => return false,
            }
        }
        true
    }

    fn remember_stranger(&mut self, id: &str) {
        if self.records.get(id).is_none_or(|r| r.first_seen_ms != 0) || self.strangers.iter().any(|x| x == id) {
            return;
        }
        self.strangers.push_back(id.to_string());
        while self.strangers.len() > MAX_STRANGERS {
            let Some(old) = self.strangers.pop_front() else { break };
            if self.records.get(&old).is_some_and(|r| r.first_seen_ms == 0) {
                self.records.remove(&old);
                self.proofs.retain(|p| id_of_pk(p.accused()) != old);
                self.revocations.retain(|r| id_of_pk(&r.old_pk) != old);
            }
        }
    }

    /// Compare a fresh statement with earlier ones from the same key.
    pub fn note_statement(&mut self, id: &str, s: &Statement, chain: &dyn ChainView) -> Option<Event> {
        let earlier = self.records.get(id).map(|r| r.recent.clone()).unwrap_or_default();
        for old in earlier {
            let proof = Proof::Equivocation { a: Box::new(old), b: Box::new(s.clone()) };
            if proof.check(&self.genesis, chain) == Ok(Verdict::Proven(id.to_string())) {
                return self.add_proof(proof, chain).ok().flatten();
            }
        }
        if let Some(r) = self.records.get_mut(id) {
            r.recent.push(s.clone());
            if r.recent.len() > RECENT_STATEMENTS {
                r.recent.remove(0);
            }
        }
        None
    }

    /// A good answer to our challenge.
    pub fn observe_ok(&mut self, id: &str, s: &Statement, addr: &str, authenticated: bool, latency_ms: u64, now: u64) {
        if self.is_banned(id) {
            return;
        }
        if !self.records.contains_key(id) && !self.make_room(addr) {
            return;
        }
        let p = self.params;
        let r = self.records.entry(id.to_string()).or_default();
        if r.first_seen_ms == 0 {
            r.first_seen_ms = now;
        }
        let gap = if r.last_ok_ms == 0 { 0 } else { now.saturating_sub(r.last_ok_ms) };
        if r.window_start_ms == 0 || gap > p.max_gap_ms {
            if gap > p.max_gap_ms {
                r.credit_ms = p.decay(r.credit_ms, gap);
            }
            r.window_start_ms = now;
            r.required_ms = p.required_window(r.credit_ms, r.was_promoted);
            r.need = p.required_answers(r.required_ms);
            r.ok = 0;
            r.fail = 0;
            r.answers.clear();
        } else {
            r.credit_ms = (r.credit_ms + gap).min(p.full_credit_ms);
        }
        r.ok = r.ok.saturating_add(1);
        r.answer(true, p.challenges);
        r.last_ok_ms = now;
        r.addr = addr.to_string();
        r.height = s.height;
        r.version = s.version.clone();
        r.latency_ms = latency_ms;
        r.authenticated = authenticated;
        r.note.clear();
        // the first recovery key we saw stays; a thief cannot swap it later
        if r.recovery.is_empty() {
            r.recovery = s.recovery.clone();
        }
    }

    /// A challenge that got no good answer (silence, lag, another fork). Never a lie by itself.
    pub fn observe_fail(&mut self, id: &str, why: &str, restart: bool) -> Option<Event> {
        let p = self.params;
        let r = self.records.get_mut(id)?;
        r.fail = r.fail.saturating_add(1);
        r.note = why.to_string();
        if r.window_start_ms == 0 {
            return None;
        }
        r.answer(false, p.challenges);
        let n = r.answers.len() as u32;
        let ok = n - r.misses();
        let was = r.promoted;
        let reason = if restart {
            Some(why.to_string())
        } else if !was && r.misses() > p.allowed_misses(p.challenges) {
            Some(format!("quarantine restarts: {} of the last {n} challenges failed", r.misses()))
        } else if was && n >= 20 && ok * 100 < p.keep_pct * n {
            Some(format!("only {ok} of the last {n} challenges answered"))
        } else {
            None
        };
        let reason = reason?;
        r.restart();
        r.note = reason.clone();
        was.then(|| Event::Demoted(id.to_string(), reason))
    }

    pub fn witness(&mut self, id: &str, group: &str, now: u64) {
        let Some(r) = self.records.get_mut(id) else { return };
        if group == trust_group(&r.addr) {
            return; // a node's own neighbourhood cannot vouch for it
        }
        if r.witnesses.len() < MAX_WITNESSES || r.witnesses.contains_key(group) {
            r.witnesses.insert(group.to_string(), now);
        }
    }

    /// Why a node is not (yet) promoted, in plain words. Empty = eligible now.
    pub fn blocker(&self, r: &Record, now: u64) -> String {
        let p = &self.params;
        if !r.evicted.is_empty() {
            return format!("evicted: {}", r.evicted);
        }
        if !r.revoked.is_empty() {
            return format!("revoked: {}", r.revoked);
        }
        if r.window_start_ms == 0 || now.saturating_sub(r.last_ok_ms) > p.max_gap_ms {
            return "no current observation".into();
        }
        let have = now.saturating_sub(r.window_start_ms);
        if have < r.required_ms {
            return format!("observing: {} of {} s", have / 1000, r.required_ms / 1000);
        }
        let n = r.answers.len() as u32;
        if n < r.need {
            return format!("challenges: {n} of {} answered", r.need);
        }
        if r.misses() > p.allowed_misses(n) {
            return format!("too many failed challenges: {} of the last {n}", r.misses());
        }
        if !r.authenticated {
            return "needs an authenticated encrypted address (pq://, https:// or wss://)".into();
        }
        let witnesses = r.witnesses.values().filter(|t| now.saturating_sub(**t) <= p.stale_ms).count();
        if witnesses < p.min_witnesses {
            return format!("waiting for witnesses: {witnesses} of {}", p.min_witnesses);
        }
        String::new()
    }

    pub fn evaluate(&mut self, now: u64) -> Vec<Event> {
        let p = self.params;
        let mut events = vec![];
        for (id, r) in self.records.iter_mut() {
            if r.promoted && (r.banned() || now.saturating_sub(r.last_ok_ms) > p.stale_ms) {
                r.promoted = false;
                events.push(Event::Demoted(id.clone(), "no good answer for too long".into()));
            }
        }
        while self.new_promotions.front().is_some_and(|t| now.saturating_sub(*t) > p.rate_span_ms) {
            self.new_promotions.pop_front();
        }
        let mut eligible: Vec<(bool, u64, u64, String)> = self.records.iter().filter(|(_, r)| !r.promoted && self.blocker(r, now).is_empty()).map(|(id, r)| (!r.was_promoted, u64::MAX - r.credit_ms, r.first_seen_ms, id.clone())).collect();
        eligible.sort();
        for (newcomer, _, _, id) in eligible {
            let group = trust_group(&self.records[&id].addr);
            let promoted = self.records.values().filter(|r| r.promoted).count();
            let in_group = self.records.values().filter(|r| r.promoted && trust_group(&r.addr) == group).count();
            if newcomer && self.new_promotions.len() >= p.max_new_per_span {
                continue;
            }
            if promoted >= p.max_promoted || in_group >= p.max_per_group {
                // a full table is not first come, first served: a clearly longer clean record
                // replaces the weakest holder (in the same range when the range is full)
                let mine = self.records[&id].credit_ms;
                let full_range = in_group >= p.max_per_group;
                let victim = self.records.iter().filter(|(_, r)| r.promoted && (!full_range || trust_group(&r.addr) == group)).min_by_key(|(k, r)| (r.credit_ms, r.promoted_ms, (*k).clone())).map(|(k, r)| (k.clone(), r.credit_ms));
                match victim {
                    Some((v, theirs)) if mine >= theirs + (p.full_credit_ms / 24).max(1) => {
                        self.records.get_mut(&v).unwrap().promoted = false;
                        events.push(Event::Demoted(v, "replaced by a node with a longer clean record".into()));
                    }
                    _ => continue,
                }
            }
            if newcomer {
                self.new_promotions.push_back(now);
            }
            let r = self.records.get_mut(&id).unwrap();
            r.promoted = true;
            r.was_promoted = true;
            r.promoted_ms = now;
            let how = format!("after {} s of observation ({})", now.saturating_sub(r.window_start_ms) / 1000, if newcomer { "newcomer" } else { "returning node" });
            events.push(Event::Promoted(id, how));
        }
        events
    }

    pub fn add_proof(&mut self, proof: Proof, chain: &dyn ChainView) -> Result<Option<Event>, &'static str> {
        match proof.check(&self.genesis, chain) {
            Ok(Verdict::Proven(id)) => {
                let reason = match proof {
                    Proof::Equivocation { .. } => "signed two different facts about one block",
                    Proof::FalseHistory { .. } => "signed a false chain history",
                    Proof::FalseWork { .. } => "signed a false height or chain work",
                };
                if !self.evict(&id, reason) {
                    return Ok(None);
                }
                if self.proofs.len() >= MAX_PROOFS {
                    self.proofs.remove(0);
                }
                self.proofs.push(proof);
                self.remember_stranger(&id);
                Ok(Some(Event::Evicted(id, reason.into())))
            }
            Ok(Verdict::Unknown) => {
                if !self.pending.contains(&proof) {
                    self.pending.push_back(proof);
                    if self.pending.len() > 32 {
                        self.pending.pop_front();
                    }
                }
                Ok(None)
            }
            Err(e) => {
                self.rejected += 1;
                Err(e)
            }
        }
    }

    pub fn retry_pending(&mut self, chain: &dyn ChainView) -> Vec<Event> {
        let waiting: Vec<Proof> = self.pending.drain(..).collect();
        waiting.into_iter().filter_map(|p| self.add_proof(p, chain).ok().flatten()).collect()
    }

    pub fn add_revocation(&mut self, r: Revocation) -> Result<bool, &'static str> {
        if let Err(e) = r.verify(&self.genesis) {
            self.rejected += 1;
            return Err(e);
        }
        if self.revocations.contains(&r) {
            return Ok(false);
        }
        let old = id_of_pk(&r.old_pk);
        if r.recovery_pk.is_empty() {
            if self.records.get(&old).is_some_and(|x| x.revoked_by_recovery) {
                return Err("already revoked with the recovery key");
            }
        } else {
            let known = self.records.get(&old).map(|x| x.recovery.clone()).unwrap_or_default();
            if known.is_empty() || recovery_commit(&hex::decode(&r.recovery_pk).unwrap_or_default()) != known {
                return Err("this is not the recovery key this node announced");
            }
        }
        if self.revocations.len() >= MAX_REVOCATIONS {
            return Err("too many revocations");
        }
        self.apply_revocation(&r);
        let new = (!r.new_pk.is_empty()).then(|| id_of_pk(&r.new_pk));
        self.revocations.push(r);
        self.remember_stranger(&old);
        if let Some(new) = new {
            self.remember_stranger(&new);
        }
        Ok(true)
    }

    fn apply_revocation(&mut self, r: &Revocation) {
        let old = id_of_pk(&r.old_pk);
        let recovery = !r.recovery_pk.is_empty();
        let rec = self.records.entry(old.clone()).or_default();
        let stolen_heirs = if recovery { rec.rotated_to.clone() } else { String::new() };
        rec.revoked = if recovery { "with the offline recovery key".into() } else { "by its operator".into() };
        rec.revoked_by_recovery |= recovery;
        rec.promoted = false;
        rec.window_start_ms = 0;
        let inherit = rec.clone();
        if !r.new_pk.is_empty() {
            let new = id_of_pk(&r.new_pk);
            rec.rotated_to = new.clone();
            // same operator, same history: reputation and any eviction move to the new key
            let n = self.records.entry(new).or_default();
            n.credit_ms = n.credit_ms.max(inherit.credit_ms);
            n.was_promoted |= inherit.was_promoted;
            if n.evicted.is_empty() {
                n.evicted = inherit.evicted.clone();
            }
            if n.first_seen_ms == 0 {
                n.first_seen_ms = inherit.first_seen_ms;
                n.addr = inherit.addr.clone();
                n.last_ok_ms = inherit.last_ok_ms;
            }
        }
        // the recovery key overrides whatever the stolen identity key rotated to
        if !stolen_heirs.is_empty() && stolen_heirs != id_of_pk(&r.new_pk) && stolen_heirs != old {
            if let Some(h) = self.records.get_mut(&stolen_heirs) {
                h.revoked = "rotated from a stolen key".into();
                h.revoked_by_recovery = true;
                h.promoted = false;
                h.window_start_ms = 0;
            }
        }
    }

    pub fn hint(&mut self, addr: &str) {
        if !seeds::valid_address(addr) {
            return;
        }
        // a full list makes room at random, so one peer cannot occupy it for good
        if !self.hints.contains(addr) && self.hints.len() >= MAX_HINTS {
            if let Some(x) = self.hints.iter().nth(rand_below(self.hints.len() as u64) as usize).cloned() {
                self.hints.remove(&x);
            }
        }
        self.hints.insert(addr.to_string());
    }

    /// Addresses worth dialling first: our own promoted nodes, then hints from others.
    pub fn bootstrap(&self) -> Vec<String> {
        let mut v: Vec<String> = self.records.values().filter(|r| r.was_promoted && !r.banned()).map(|r| r.addr.clone()).collect();
        v.extend(self.hints.iter().cloned());
        v
    }

    /// Public view: what we have seen. No secrets.
    pub fn view(&self, only: Option<&str>) -> serde_json::Value {
        let now = self.now();
        let nodes: Vec<serde_json::Value> = self
            .records
            .iter()
            .filter(|(id, _)| only.is_none_or(|o| o == id.as_str()))
            .map(|(id, r)| {
                let up = if r.window_start_ms == 0 || now.saturating_sub(r.last_ok_ms) > self.params.max_gap_ms { 0 } else { now.saturating_sub(r.window_start_ms) };
                serde_json::json!({
                    "id": id, "address": r.addr, "promoted": r.promoted, "up_s": up / 1000, "required_s": r.required_ms / 1000,
                    "reputation_s": r.credit_ms / 1000, "height": r.height, "version": r.version, "latency_ms": r.latency_ms,
                    "encrypted": r.authenticated, "status": if r.promoted { "promoted".to_string() } else { self.blocker(r, now) },
                    "last_ok_ms": r.last_ok_ms, "state": r.status(), "challenges": r.answers.len(), "failed": r.misses(), "need": r.need,
                })
            })
            .collect();
        serde_json::json!({"nodes": nodes, "params": self.params, "evidence": self.proofs.len(), "revocations": self.revocations.len(), "rejected": self.rejected})
    }

    /// Sent to other nodes: who we currently see up, plus checkable evidence.
    pub fn gossip(&self) -> Gossip {
        let now = self.now();
        let seen = self
            .records
            .iter()
            .filter(|(_, r)| !r.banned() && r.window_start_ms > 0 && now.saturating_sub(r.last_ok_ms) <= self.params.max_gap_ms && now.saturating_sub(r.window_start_ms) >= self.params.min_window_ms)
            .take(64)
            .map(|(id, r)| Seen { id: id.clone(), addr: r.addr.clone(), promoted: r.promoted })
            .collect();
        Gossip { seen, proofs: self.proofs.iter().rev().take(16).cloned().collect(), revocations: self.revocations.iter().rev().take(16).cloned().collect() }
    }
}

/// Another node's view of this one. It is their word, shown to the operator and used for nothing.
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SeenBy {
    pub by: String,
    pub promoted: bool,
    pub up_s: u64,
    pub required_s: u64,
    pub status: String,
}

/// Ask one node what it has recorded about us.
fn ask_about(target: &str, me: &str) -> Option<SeenBy> {
    let (status, bytes) = veylon_net::request(target, "GET", &format!("/p2p/trust/about?id={me}"), None, Duration::from_secs(8)).ok()?;
    if status != 200 || bytes.len() > 16_000 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let n = v["nodes"].get(0)?;
    Some(SeenBy {
        by: target.to_string(),
        promoted: n["promoted"].as_bool().unwrap_or(false),
        up_s: n["up_s"].as_u64().unwrap_or(0),
        required_s: n["required_s"].as_u64().unwrap_or(0),
        status: n["status"].as_str().unwrap_or("").chars().take(120).collect(),
    })
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Seen {
    pub id: String,
    pub addr: String,
    pub promoted: bool,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Gossip {
    pub seen: Vec<Seen>,
    pub proofs: Vec<Proof>,
    pub revocations: Vec<Revocation>,
}

#[derive(Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: String,
    pub probe: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Notice {
    pub proof: Option<Proof>,
    pub revocation: Option<Revocation>,
}

/// Fault injection for drills. It only ever makes the local node lie about itself, and it is off
/// on mainnet.
fn drill_lie(mainnet: bool) -> Option<String> {
    if mainnet {
        return None;
    }
    let p = std::env::var("QV_TRUST_LIE_FILE").ok()?;
    std::fs::read_to_string(p).ok().map(|x| x.trim().to_string())
}

/// `/p2p/trust*` requests.
pub fn handle(net: &Arc<Net>, chain: &dyn ChainView, req: &Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/p2p/trust/challenge") => {
            let Ok(c) = serde_json::from_slice::<Challenge>(&req.body) else { return Response::error(400, "bad challenge") };
            if c.nonce.len() > 64 {
                return Response::error(400, "bad challenge");
            }
            let (height, tip, work, block) = chain.snapshot(c.probe);
            let (genesis, recovery, mainnet) = {
                let t = net.trust.lock().unwrap();
                (t.genesis.clone(), t.recovery.clone(), net.mainnet.load(std::sync::atomic::Ordering::Relaxed))
            };
            let mut block = block.map(|b| to_hex(&b)).unwrap_or_default();
            let mut work = work;
            match drill_lie(mainnet).as_deref() {
                Some("work") => work = work.saturating_mul(2).max(1),
                Some(_) if !block.is_empty() => block = to_hex(&hash("veylon.trust.drill-lie", &[block.as_bytes()])),
                _ => {}
            }
            let s = Statement { genesis, nonce: c.nonce, ts_ms: now_ms(), height, tip: to_hex(&tip), work: work.to_string(), probe: c.probe, block, addr: net.me().clone(), recovery, version: env!("CARGO_PKG_VERSION").into(), ..Default::default() };
            Response::json(&s.signed(&net.identity))
        }
        ("GET", "/p2p/trust") => Response::json(&net.trust.lock().unwrap().gossip()),
        ("GET", "/p2p/trust/about") => Response::json(&net.trust.lock().unwrap().view(Some(req.q("id").unwrap_or("")))),
        ("POST", "/p2p/trust/notice") => {
            let Ok(n) = serde_json::from_slice::<Notice>(&req.body) else { return Response::error(400, "bad notice") };
            let mut t = net.trust.lock().unwrap();
            let mut accepted = false;
            if let Some(p) = n.proof {
                match t.add_proof(p, chain) {
                    Ok(e) => accepted |= e.is_some(),
                    Err(e) => return Response::error(400, e),
                }
            }
            if let Some(r) = n.revocation {
                match t.add_revocation(r) {
                    Ok(x) => accepted |= x,
                    Err(e) => return Response::error(400, e),
                }
            }
            if accepted {
                t.save();
            }
            Response::json(&serde_json::json!({ "accepted": accepted }))
        }
        _ => Response::error(404, "unknown trust request"),
    }
}

/// How to reach a node for a challenge: the channel tied to its key first.
fn dial_urls(addr: &str, id: &str) -> Vec<(String, bool)> {
    if addr.starts_with("pq://") || addr.starts_with("https://") || addr.starts_with("wss://") {
        return vec![(addr.to_string(), true)];
    }
    if addr.starts_with("nat://") {
        return vec![];
    }
    // behind NAT: the answer is signed by the node and bound to our nonce, so the relay cannot fake
    // it; the hop to the relay is encrypted and pinned when the relay is wss:// or pq://
    if let Some((_, inner)) = crate::seeds::relay_parts(addr) {
        return vec![(addr.to_string(), inner.starts_with("pq://") || inner.starts_with("wss://"))];
    }
    let rest = addr.split("://").nth(1).unwrap_or(addr);
    let hostport = rest.split('/').next().unwrap_or(rest);
    let mut v = vec![];
    if hostport.contains(':') && id.len() >= 16 {
        v.push((format!("pq://{}@{hostport}", &id[..16]), true));
    }
    v.push((addr.to_string(), false));
    v
}

fn rand_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    u64::from_le_bytes(random32()[..8].try_into().unwrap()) % n
}

/// Which of the due nodes to challenge now (`due` is oldest first). Nodes this one already trusts go
/// first and keep room in flight that strangers cannot take, so no number of strangers can delay them
/// past their observation window. Strangers still get a few places on every tick.
fn pick_due(due: Vec<(String, String)>, trusted: &BTreeSet<String>, asking: &BTreeSet<String>) -> Vec<(String, String)> {
    let (mut first, mut rest): (Vec<_>, Vec<_>) = due.into_iter().partition(|(id, _)| trusted.contains(id));
    let free = (2 * PROBES_PER_TICK).saturating_sub(asking.len());
    let strangers = asking.iter().filter(|id| !trusted.contains(*id)).count();
    let room = STRANGERS_IN_FLIGHT.saturating_sub(strangers).min(rest.len());
    first.truncate(free.min(PROBES_PER_TICK - room.min(STRANGERS_PER_TICK)));
    rest.truncate(room.min(PROBES_PER_TICK - first.len()).min(free - first.len()));
    first.extend(rest);
    first
}

/// Whom to ask for news this round, from three lists: nodes already trusted, nodes this one chose to
/// dial, and all others. Each is picked at random, so a crowd of strangers cannot keep the trusted or
/// the chosen ones out of the round.
fn gossip_targets(mut lists: [Vec<String>; 3]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    // the first pass gives each list its share, the second fills what is left
    for shares in [[GOSSIP_ROUND / 2, GOSSIP_ROUND - 4, GOSSIP_ROUND], [GOSSIP_ROUND; 3]] {
        for (list, upto) in lists.iter_mut().zip(shares) {
            while out.len() < upto && !list.is_empty() {
                let a = list.swap_remove(rand_below(list.len() as u64) as usize);
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

enum Probe {
    Answer(Box<Statement>, bool, u64),
    Silent,
    Forged(&'static str),
    Unsupported,
}

fn probe(genesis: &str, id: &str, addr: &str, height: u64, timeout: Duration) -> Probe {
    let c = Challenge { nonce: to_hex(&random32()), probe: height };
    let body = serde_json::to_vec(&c).unwrap_or_default();
    let mut result = Probe::Silent;
    for (url, authenticated) in dial_urls(addr, id) {
        if seeds::test_blocked(&url) || seeds::test_blocked(addr) {
            continue;
        }
        let t0 = Instant::now();
        let Ok((status, bytes)) = veylon_net::request(&url, "POST", "/p2p/trust/challenge", Some(&body), timeout) else { continue };
        if status == 404 {
            return Probe::Unsupported;
        }
        if status != 200 {
            continue;
        }
        let Ok(s) = serde_json::from_slice::<Statement>(&bytes) else {
            result = Probe::Forged("unreadable answer");
            continue;
        };
        return match s.verify(genesis) {
            Ok(got) if got != id => Probe::Forged("a different key answers at this address"),
            Ok(_) if s.nonce != c.nonce || s.probe != c.probe => Probe::Forged("answer to another challenge"),
            Ok(_) if s.ts_ms.abs_diff(now_ms()) > CLOCK_SKEW_MS => Probe::Forged("stale answer"),
            Ok(_) => Probe::Answer(Box::new(s), authenticated, t0.elapsed().as_millis() as u64),
            Err(e) => Probe::Forged(e),
        };
    }
    result
}

/// Judge one probe result and remember it. Returns what changed.
fn record(store: &mut Store, chain: &dyn ChainView, my_height: u64, id: &str, addr: &str, result: Probe) -> Vec<Event> {
    let now = store.now();
    let mut events = vec![];
    match result {
        Probe::Answer(s, authenticated, latency) => {
            let (at_tip, at_probe) = chain.pair(s.height, s.probe);
            let tip_known = at_tip.is_some_and(|t| to_hex(&t) == s.tip);
            let wrong_block = at_probe.is_some_and(|b| !s.block.is_empty() && to_hex(&b) != s.block);
            if tip_known && wrong_block && s.probe < s.height {
                events.extend(store.add_proof(Proof::FalseHistory { s: s.clone() }, chain).ok().flatten());
                return events;
            }
            let false_work = Proof::FalseWork { s: s.clone() };
            if matches!(false_work.check(&store.genesis, chain), Ok(Verdict::Proven(_))) {
                events.extend(store.add_proof(false_work, chain).ok().flatten());
                return events;
            }
            if from_hex32(&s.tip).is_ok_and(|t| chain.invalid(&t)) {
                // our own consensus check refused that chain; others judge it themselves
                if store.evict(id, "signed the tip of an invalid chain") {
                    events.push(Event::Evicted(id.to_string(), "signed the tip of an invalid chain".into()));
                }
                return events;
            }
            if let Some(e) = store.note_statement(id, &s, chain) {
                events.push(e);
                return events;
            }
            if s.height + store.params.max_lag < my_height {
                events.extend(store.observe_fail(id, "behind the network", false));
            } else if wrong_block {
                events.extend(store.observe_fail(id, "on a different chain", true));
            } else if s.probe > 0 && s.block.is_empty() && s.probe < s.height {
                events.extend(store.observe_fail(id, "cannot serve its history", false));
            } else {
                store.observe_ok(id, &s, addr, authenticated, latency, now);
                // keep the statement for later comparison (first contact has no record before this)
                if let Some(r) = store.records.get_mut(id) {
                    if r.recent.last() != Some(&*s) {
                        r.recent.push(*s);
                    }
                }
            }
        }
        Probe::Silent => events.extend(store.observe_fail(id, "no answer", false)),
        Probe::Forged(why) => {
            store.rejected += 1;
            events.extend(store.observe_fail(id, why, true));
        }
        Probe::Unsupported => {}
    }
    events
}

/// Background work: challenge known nodes, collect witnesses and evidence, promote and demote.
pub fn start(net: Arc<Net>, chain: Arc<dyn ChainView>) {
    for a in net.trust.lock().unwrap().bootstrap() {
        net.learn_from(&a, "promoted", "trust");
    }
    // Gossip and probes never wait for each other: one dead address must not open a gap in the
    // observation of every other node.
    {
        let (net, chain) = (net.clone(), chain.clone());
        std::thread::spawn(move || {
            let mut told: BTreeSet<String> = BTreeSet::new();
            loop {
                let events = pull_gossip(&net, chain.as_ref(), &mut told);
                if !events.is_empty() {
                    net.trust.lock().unwrap().save();
                }
                for e in events {
                    apply(&net, e);
                }
                let every = net.trust.lock().unwrap().params.probe_every_ms;
                std::thread::sleep(Duration::from_millis((every / 2).max(1_000)));
            }
        });
    }
    std::thread::spawn(move || {
        let mut next: BTreeMap<String, Instant> = BTreeMap::new();
        let mut ticks = 0u64;
        let (done, results) = std::sync::mpsc::channel::<(String, String, Probe)>();
        let mut asking: BTreeSet<String> = BTreeSet::new();
        loop {
            let params = net.trust.lock().unwrap().params;
            std::thread::sleep(Duration::from_millis((params.probe_every_ms / 4).clamp(250, 5_000)));
            ticks += 1;
            let genesis = net.genesis_hex.clone();
            let me = net.my_address();
            // candidates: announced public nodes, nodes we have dialled, and nodes we remember
            let mut todo: BTreeMap<String, String> = BTreeMap::new();
            for (id, a) in net.ads.lock().unwrap().iter() {
                if a.caps & seeds::CAP_INBOUND != 0 {
                    todo.insert(id.clone(), a.addr.clone());
                }
            }
            for p in net.peers.lock().unwrap().values() {
                if !p.node_address.is_empty() && p.source != "inbound" && p.successes > 0 {
                    todo.entry(p.node_address.clone()).or_insert_with(|| p.addr.clone());
                }
            }
            let trusted: BTreeSet<String>;
            {
                let t = net.trust.lock().unwrap();
                for (id, r) in &t.records {
                    if !r.addr.is_empty() {
                        todo.entry(id.clone()).or_insert_with(|| r.addr.clone());
                    }
                }
                todo.retain(|id, _| *id != me && !t.is_banned(id));
                // trusted now, or trusted before and still answering
                let at = t.now();
                trusted = t.records.iter().filter(|(_, r)| r.promoted || (r.was_promoted && at.saturating_sub(r.last_ok_ms) <= t.params.max_gap_ms)).map(|(id, _)| id.clone()).collect();
            }
            let now = Instant::now();
            next.retain(|id, _| todo.contains_key(id));
            let mut due: Vec<(String, String)> = todo.into_iter().filter(|(id, _)| !asking.contains(id) && next.get(id).is_none_or(|t| *t <= now)).collect();
            due.sort_by_key(|(id, _)| next.get(id).copied());
            let due = pick_due(due, &trusted, &asking);
            let (my_height, _, _, _) = chain.snapshot(0);
            let timeout = Duration::from_millis(params.probe_every_ms.clamp(3_000, 8_000));
            for (id, addr) in due {
                let known = net.trust.lock().unwrap().records.get(&id).map(|r| r.height).unwrap_or(0);
                let top = if known > 0 { known.min(my_height) } else { my_height };
                let height = if top > 1 { 1 + rand_below(top - 1) } else { 0 };
                let (genesis, done) = (genesis.clone(), done.clone());
                next.insert(id.clone(), now + Duration::from_millis(params.next_probe_ms()));
                asking.insert(id.clone());
                let key = id.clone();
                if !crate::p2p::spawn_worker(move || {
                    let result = probe(&genesis, &id, &addr, height, timeout);
                    let _ = done.send((id, addr, result));
                }) {
                    asking.remove(&key);
                }
            }
            let mut events = vec![];
            for (id, addr, result) in results.try_iter() {
                asking.remove(&id);
                let forged = match &result {
                    Probe::Forged(why) => Some(*why),
                    _ => None,
                };
                if let Some(why) = forged {
                    log(&net.name, &format!("trust: REJECTED {addr} for node {}: {why}", short(&id)));
                }
                events.extend(record(&mut net.trust.lock().unwrap(), chain.as_ref(), my_height, &id, &addr, result));
            }
            {
                let mut t = net.trust.lock().unwrap();
                events.extend(t.retry_pending(chain.as_ref()));
                let now = t.now();
                events.extend(t.evaluate(now));
                if !events.is_empty() || ticks % 8 == 0 {
                    t.save();
                }
            }
            for e in events {
                apply(&net, e);
            }
            if ticks % 4 == 1 {
                keep_the_door_open(&net);
            }
        }
    });
}

fn pull_gossip(net: &Arc<Net>, chain: &dyn ChainView, told: &mut BTreeSet<String>) -> Vec<Event> {
    let promoted: Vec<String> = net.trust.lock().unwrap().records.values().filter(|r| r.promoted).map(|r| r.addr.clone()).collect();
    let (mut chosen, mut others) = (vec![], vec![]);
    for p in net.peers.lock().unwrap().values().filter(|p| p.up && (p.outbound || p.inbound)) {
        if p.outbound { chosen.push(p.addr.clone()) } else { others.push(p.addr.clone()) }
    }
    let mut events = vec![];
    let mut seen_by = vec![];
    let me = net.my_address();
    for t in gossip_targets([promoted, chosen, others]) {
        if seeds::test_blocked(&t) {
            continue;
        }
        seen_by.extend(ask_about(&t, &me));
        let Ok((200, bytes)) = veylon_net::request(&t, "GET", "/p2p/trust", None, Duration::from_secs(8)) else { continue };
        let Ok(g) = serde_json::from_slice::<Gossip>(&bytes) else { continue };
        // tell each node once about a key this operator revoked
        if !told.contains(&t) {
            let own = net.trust.lock().unwrap().own.clone();
            for r in own {
                let body = serde_json::to_vec(&Notice { proof: None, revocation: Some(r) }).unwrap_or_default();
                let _ = veylon_net::request(&t, "POST", "/p2p/trust/notice", Some(&body), Duration::from_secs(8));
            }
            told.insert(t.clone());
        }
        let group = trust_group(&t);
        let mut hints = vec![];
        {
            let mut s = net.trust.lock().unwrap();
            let now = s.now();
            // only a node we have watched ourselves may act as a witness
            let trusted_witness = s.records.values().any(|r| r.addr == t && r.window_start_ms > 0 && now.saturating_sub(r.window_start_ms) >= s.params.min_window_ms);
            for seen in g.seen.iter().take(64) {
                if trusted_witness {
                    s.witness(&seen.id, &group, now);
                }
                if seen.promoted && !s.is_banned(&seen.id) {
                    s.hint(&seen.addr);
                    hints.push(seen.addr.clone());
                }
            }
            for p in g.proofs.into_iter().take(16) {
                events.extend(s.add_proof(p, chain).ok().flatten());
            }
            for r in g.revocations.into_iter().take(16) {
                let old = id_of_pk(&r.old_pk);
                if s.add_revocation(r) == Ok(true) {
                    events.push(Event::Evicted(old, "identity revoked".into()));
                }
            }
        }
        for h in hints {
            net.learn_from(&h, "promoted", &t);
        }
    }
    net.trust.lock().unwrap().seen_by = seen_by;
    events
}

/// Proven and operator-chosen peers keep a way in when the listener is overloaded.
fn keep_the_door_open(net: &Arc<Net>) {
    let ip_of = |addr: &str| {
        let rest = addr.split("://").nth(1).unwrap_or(addr);
        let rest = rest.rsplit('@').next().unwrap_or(rest);
        rest.split('/').next().unwrap_or(rest).parse::<std::net::SocketAddr>().ok().map(|a| a.ip())
    };
    let mut ips: std::collections::HashSet<std::net::IpAddr> = net.peers.lock().unwrap().values().filter(|p| p.promoted || p.anchor || matches!(p.source.as_str(), "builtin" | "config" | "manual" | "node")).filter_map(|p| ip_of(&p.addr)).collect();
    ips.extend(net.trust.lock().unwrap().records.values().filter(|r| r.promoted).filter_map(|r| ip_of(&r.addr)));
    veylon_net::limits::set_priority(ips);
}

fn short(id: &str) -> &str {
    &id[..id.len().min(16)]
}

fn log(name: &str, msg: &str) {
    println!("[{name}] {msg}");
}

fn apply(net: &Arc<Net>, e: Event) {
    match e {
        Event::Promoted(id, how) => {
            let addr = net.trust.lock().unwrap().records.get(&id).map(|r| r.addr.clone()).unwrap_or_default();
            net.learn_from(&addr, "promoted", "trust");
            if let Some(p) = net.peers.lock().unwrap().get_mut(&addr) {
                p.promoted = true;
            }
            log(&net.name, &format!("trust: PROMOTED node {} at {addr} {how}", short(&id)));
        }
        Event::Demoted(id, why) => {
            for p in net.peers.lock().unwrap().values_mut() {
                if p.node_address == id {
                    p.promoted = false;
                }
            }
            log(&net.name, &format!("trust: demoted node {}: {why}", short(&id)));
        }
        Event::Evicted(id, why) => {
            net.ads.lock().unwrap().remove(&id);
            net.peers.lock().unwrap().retain(|_, p| p.node_address != id || p.source == "manual");
            log(&net.name, &format!("trust: EVICTED node {}: {why}", short(&id)));
        }
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
