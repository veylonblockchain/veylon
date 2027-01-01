//! The swap board: signed BTC <-> VEY offers and the messages that follow them, kept and passed on
//! by every node. A node only relays. It cannot change a message (each one carries its sender's
//! ML-DSA-65 signature) and it never holds anyone's coins. None of this is consensus data.
//!
//! `POST /api/swap/send` takes one signed message; `GET /api/swap/offers`, `/api/swap/inbox/<account>`
//! and `/api/swap/msg/<id>` read the board; `GET /api/htlc/<id>` reads a Veylon lock from the chain.
//! Nodes pass new messages to each other on `/p2p/swap/`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use veylon_btcswap::msg::{Body, Message, Signed, LOCKED_KEEP_SECS};
use veylon_btcswap::timing::TakerPays;
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_crypto::H256;
use veylon_net::{Request, Response};
use veylon_types::UNIT;

use crate::p2p::Net;
use crate::pownode::Shared;

/// One message on the wire: a 3.3 KB signature and a 2 KB key, both as hex, and at most 1 KB of text.
pub const MAX_WIRE: usize = 16 * 1024;
/// A cancel for an offer this node has not seen yet waits this long for it.
const EARLY_CANCEL_SECS: u64 = 3_600;
/// A message a peer offered and this node refused is not fetched again for this long.
const REFUSED_SECS: u64 = 600;
const SEND_PER_WINDOW: u32 = 30;
const GOSSIP_PER_WINDOW: u32 = 200;
const SYNC_EVERY: Duration = Duration::from_secs(60);
const SYNC_PEERS: usize = 3;
const SYNC_MESSAGES: usize = 200;
const PEER_TIMEOUT: Duration = Duration::from_secs(5);

/// What one node keeps at most, in all and from one account.
#[derive(Clone, Debug)]
pub struct Limits {
    pub offers: usize,
    /// an account that holds less than 1 VEY can add an offer to buy VEY only while there are fewer
    /// offers to buy than this, so the other places stay for accounts that have something to lose
    pub unfunded: usize,
    pub takes: usize,
    pub accepts: usize,
    pub locked: usize,
    pub cancels: usize,
    pub offers_each: usize,
    pub unfunded_each: usize,
    pub takes_each: usize,
    pub takes_per_offer: usize,
    pub accepts_per_offer: usize,
    pub notes_each: usize,
    pub early_cancels_each: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            offers: 500,
            unfunded: 100,
            takes: 1_000,
            accepts: 1_000,
            locked: 2_000,
            cancels: 500,
            offers_each: 20,
            unfunded_each: 2,
            takes_each: 20,
            takes_per_offer: 50,
            accepts_per_offer: 10,
            notes_each: 4,
            early_cancels_each: 5,
        }
    }
}

/// What the chain says about the sender of a message.
#[derive(Clone, Copy, Debug)]
pub struct Sender {
    pub balance: u64,
    /// the account moved to a new key
    pub moved: bool,
    pub min_fee: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    // the order matters: a message is only accepted after the ones it points to
    Offer,
    Take,
    Accept,
    Locked,
    Cancel,
}

struct Entry {
    signed: Signed,
    msg: Message,
    kind: Kind,
    keep_until: u64,
    /// maker of the offer this belongs to
    maker: H256,
    /// taker, when the message belongs to one take
    taker: Option<H256>,
    offer: String,
    take: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub why: String,
}

fn no(status: u16, why: &str) -> Refused {
    Refused { status, why: why.to_string() }
}

#[derive(Serialize, Deserialize)]
struct OnDisk {
    keep_until: u64,
    signed: Signed,
}

pub struct Book {
    chain: String,
    dir: Option<PathBuf>,
    limits: Limits,
    entries: BTreeMap<String, Entry>,
    refused: HashMap<String, u64>,
}

impl Book {
    pub fn new(chain: &str, dir: Option<PathBuf>, limits: Limits, now: u64) -> Book {
        let mut b = Book { chain: chain.to_string(), dir, limits, entries: BTreeMap::new(), refused: HashMap::new() };
        b.load(now);
        b
    }

    pub fn holds(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub fn get(&self, id: &str) -> Option<&Signed> {
        self.entries.get(id).map(|e| &e.signed)
    }

    /// Everything held, in an order in which another node can accept it.
    pub fn ids(&self) -> Vec<(Kind, String)> {
        let mut v: Vec<(Kind, String)> = self.entries.iter().map(|(id, e)| (e.kind, id.clone())).collect();
        v.sort();
        v
    }

    /// Who an entry belongs to, from the entries it points to.
    fn place(&self, msg: &Message) -> Result<(Kind, H256, Option<H256>, String, Option<String>), Refused> {
        let of_take = |take: &str| -> Result<&Entry, Refused> {
            self.entries.get(take).filter(|e| e.kind == Kind::Take).ok_or_else(|| no(404, "this node does not know that take"))
        };
        Ok(match &msg.body {
            Body::Offer { .. } => (Kind::Offer, msg.from, None, msg.id.clone(), None),
            Body::Take { offer, .. } => {
                let o = self.entries.get(offer).filter(|e| e.kind == Kind::Offer).ok_or_else(|| no(404, "this node does not know that offer"))?;
                if o.maker == msg.from {
                    return Err(no(400, "you cannot take your own offer"));
                }
                (Kind::Take, o.maker, Some(msg.from), offer.clone(), Some(msg.id.clone()))
            }
            Body::Accept { take, .. } => {
                let t = of_take(take)?;
                if msg.from != t.maker {
                    return Err(no(403, "only the maker of the offer can accept it"));
                }
                (Kind::Accept, t.maker, t.taker, t.offer.clone(), Some(take.clone()))
            }
            Body::Locked { take, .. } => {
                let t = of_take(take)?;
                if msg.from != t.maker && Some(msg.from) != t.taker {
                    return Err(no(403, "only the two sides of a swap report its locks"));
                }
                (Kind::Locked, t.maker, t.taker, t.offer.clone(), Some(take.clone()))
            }
            Body::Cancel { offer } => {
                if let Some(o) = self.entries.get(offer).filter(|e| e.kind == Kind::Offer) {
                    if o.maker != msg.from {
                        return Err(no(403, "only the maker can cancel an offer"));
                    }
                }
                (Kind::Cancel, msg.from, None, offer.clone(), None)
            }
        })
    }

    fn count(&self, f: impl Fn(&Entry) -> bool) -> usize {
        self.entries.values().filter(|e| f(e)).count()
    }

    fn cancelled(&self, offer: &str, maker: &H256) -> bool {
        self.entries.values().any(|e| e.kind == Kind::Cancel && e.offer == offer && e.maker == *maker)
    }

    /// An offer that is being swapped: its maker accepted a take that is still open, or has locked.
    fn busy(&self, offer: &str, now: u64) -> bool {
        self.entries.values().any(|e| {
            e.offer == offer
                && match &e.msg.body {
                    Body::Accept { expires, .. } => *expires > now,
                    // the maker locks second, so only after seeing the taker's lock
                    Body::Locked { .. } => e.msg.from == e.maker,
                    _ => false,
                }
        })
    }

    fn open_offer(&self, id: &str, e: &Entry, now: u64) -> bool {
        e.kind == Kind::Offer && matches!(&e.msg.body, Body::Offer { expires, .. } if *expires > now) && !self.cancelled(id, &e.maker) && !self.busy(id, now)
    }

    /// Add one message whose signature the caller has checked (`msg` is `signed.open()`).
    /// `Ok(false)`: it was already here.
    pub fn add(&mut self, signed: &Signed, msg: Message, who: Sender, now: u64) -> Result<bool, Refused> {
        if self.holds(&msg.id) {
            return Ok(false);
        }
        msg.body.check_time(now).map_err(|e| no(400, &e.to_string()))?;
        if who.moved {
            return Err(no(403, "this account has moved to a new key; use the new one"));
        }
        self.prune(now);
        let (kind, maker, taker, offer, take) = self.place(&msg)?;
        let l = self.limits.clone();
        let mine = |e: &Entry, k: Kind| e.kind == k && e.msg.from == msg.from;
        let full = |what: &str| Err(no(429, what));
        let mut keep_until = msg.body.keep_until();
        match &msg.body {
            Body::Offer { pays, vey, .. } => {
                if *vey <= who.min_fee {
                    return Err(no(400, "the VEY amount is below the network fee"));
                }
                if self.count(|e| mine(e, Kind::Offer)) >= l.offers_each {
                    return full("you have too many offers here; cancel one first");
                }
                if self.count(|e| e.kind == Kind::Offer) >= l.offers {
                    return full("the board on this node is full");
                }
                match pays {
                    TakerPays::Btc => {
                        // the same coins cannot be offered twice
                        let offered: u128 = self
                            .entries
                            .iter()
                            .filter(|(id, e)| e.msg.from == msg.from && self.open_offer(id, e, now))
                            .filter_map(|(_, e)| match &e.msg.body {
                                Body::Offer { pays: TakerPays::Btc, vey, .. } => Some(u128::from(*vey)),
                                _ => None,
                            })
                            .sum();
                        if offered + u128::from(*vey) > u128::from(who.balance) {
                            return Err(no(402, "your wallet does not hold that much VEY"));
                        }
                    }
                    TakerPays::Vey => {
                        if who.balance < UNIT {
                            if self.count(|e| mine(e, Kind::Offer)) >= l.unfunded_each {
                                return full("an empty wallet can keep only a few offers");
                            }
                            if self.count(|e| matches!(e.msg.body, Body::Offer { pays: TakerPays::Vey, .. })) >= l.unfunded {
                                return full("too many offers to buy VEY right now; take one of the offers to sell instead");
                            }
                        }
                    }
                }
            }
            Body::Take { .. } => {
                if !self.entries.get(&offer).is_some_and(|o| self.open_offer(&offer, o, now)) {
                    return Err(no(409, "this offer is no longer open"));
                }
                if self.count(|e| mine(e, Kind::Take)) >= l.takes_each {
                    return full("you have too many takes waiting");
                }
                if self.count(|e| e.kind == Kind::Take && e.offer == offer) >= l.takes_per_offer || self.count(|e| e.kind == Kind::Take) >= l.takes {
                    return full("too many people are waiting on this offer");
                }
                // whoever pays with VEY has to lock it first, so they must have it
                if let Some(Body::Offer { pays: TakerPays::Vey, vey, .. }) = self.entries.get(&offer).map(|o| &o.msg.body) {
                    if who.balance < *vey {
                        return Err(no(402, "your wallet does not hold that much VEY"));
                    }
                }
            }
            Body::Accept { .. } => {
                if self.count(|e| e.kind == Kind::Accept && e.offer == offer) >= l.accepts_per_offer || self.count(|e| e.kind == Kind::Accept) >= l.accepts {
                    return full("too many accepts for this offer");
                }
                if self.cancelled(&offer, &maker) {
                    return Err(no(409, "this offer is cancelled"));
                }
            }
            Body::Locked { .. } => {
                if self.count(|e| mine(e, Kind::Locked) && e.take == take) >= l.notes_each || self.count(|e| e.kind == Kind::Locked) >= l.locked {
                    return full("too many lock notes");
                }
            }
            Body::Cancel { .. } => {
                if self.count(|e| e.kind == Kind::Cancel) >= l.cancels {
                    return full("too many cancels");
                }
                match self.entries.get(&offer).map(|o| o.keep_until) {
                    Some(until) => keep_until = until,
                    None => {
                        if self.count(|e| mine(e, Kind::Cancel) && !self.holds(&e.offer)) >= l.early_cancels_each {
                            return full("too many cancels for offers this node has not seen");
                        }
                        keep_until = now + EARLY_CANCEL_SECS;
                    }
                }
            }
        }
        let id = msg.id.clone();
        self.entries.insert(id.clone(), Entry { signed: signed.clone(), msg, kind, keep_until, maker, taker, offer: offer.clone(), take: take.clone() });
        self.save(&id);
        match kind {
            // an accepted swap goes on after the offer would have run out
            Kind::Accept => {
                self.extend(&offer, keep_until + LOCKED_KEEP_SECS);
                if let Some(t) = take {
                    self.extend(&t, keep_until + LOCKED_KEEP_SECS);
                }
                self.extend(&id, keep_until + LOCKED_KEEP_SECS);
            }
            // a cancel that came first now lives as long as its offer
            Kind::Offer => {
                let early: Vec<String> = self.entries.iter().filter(|(_, e)| e.kind == Kind::Cancel && e.offer == id && e.maker == maker).map(|(k, _)| k.clone()).collect();
                for c in early {
                    self.extend(&c, keep_until);
                }
            }
            _ => {}
        }
        Ok(true)
    }

    fn extend(&mut self, id: &str, until: u64) {
        let Some(e) = self.entries.get_mut(id) else { return };
        if e.keep_until < until {
            e.keep_until = until;
            self.save(id);
        }
    }

    pub fn prune(&mut self, now: u64) {
        let old: Vec<String> = self.entries.iter().filter(|(_, e)| e.keep_until <= now).map(|(k, _)| k.clone()).collect();
        for id in old {
            self.entries.remove(&id);
            if let Some(d) = &self.dir {
                let _ = std::fs::remove_file(d.join(format!("{id}.json")));
            }
        }
        self.refused.retain(|_, until| *until > now);
    }

    fn save(&self, id: &str) {
        let (Some(d), Some(e)) = (&self.dir, self.entries.get(id)) else { return };
        let Ok(bytes) = serde_json::to_vec(&OnDisk { keep_until: e.keep_until, signed: e.signed.clone() }) else { return };
        let tmp = d.join(format!("{id}.tmp"));
        if std::fs::create_dir_all(d).and_then(|_| std::fs::write(&tmp, bytes)).and_then(|_| std::fs::rename(&tmp, d.join(format!("{id}.json")))).is_err() {
            let _ = std::fs::remove_file(tmp);
        }
    }

    /// Read the board back after a restart. Every signature is checked again.
    fn load(&mut self, now: u64) {
        let Some(dir) = self.dir.clone() else { return };
        let Ok(list) = std::fs::read_dir(&dir) else { return };
        let mut found: Vec<(Kind, u64, Signed, Message)> = vec![];
        for f in list.flatten() {
            let path = f.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") || f.metadata().map_or(true, |m| m.len() > MAX_WIRE as u64 + 256) {
                continue;
            }
            let read = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<OnDisk>(&b).ok());
            let Some((rec, msg)) = read.and_then(|r| r.signed.open(&self.chain).ok().map(|m| (r, m))) else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if rec.keep_until <= now {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let kind = match msg.body {
                Body::Offer { .. } => Kind::Offer,
                Body::Take { .. } => Kind::Take,
                Body::Accept { .. } => Kind::Accept,
                Body::Locked { .. } => Kind::Locked,
                Body::Cancel { .. } => Kind::Cancel,
            };
            found.push((kind, rec.keep_until, rec.signed, msg));
        }
        found.sort_by_key(|x| x.0);
        for (_, keep_until, signed, msg) in found {
            let Ok((kind, maker, taker, offer, take)) = self.place(&msg) else { continue };
            self.entries.insert(msg.id.clone(), Entry { signed, msg, kind, keep_until, maker, taker, offer, take });
        }
    }

    /// Offers that can be taken now, best price first. `balance` hides offers to sell coins that
    /// are no longer there.
    pub fn offers(&self, now: u64, limit: usize, balance: impl Fn(&H256) -> u64) -> Value {
        let mut sell: Vec<(u64, u64, Value)> = vec![];
        let mut buy: Vec<(u64, u64, Value)> = vec![];
        for (id, e) in &self.entries {
            if !self.open_offer(id, e, now) {
                continue;
            }
            let Body::Offer { pays, vey, sats, btc_network, expires, .. } = &e.msg.body else { continue };
            if *pays == TakerPays::Btc && balance(&e.maker) < *vey {
                continue;
            }
            let takes = self.count(|t| t.kind == Kind::Take && t.offer == *id);
            let row = json!({"id": id, "maker": to_hex(&e.maker), "pays": pays, "vey": vey.to_string(), "sats": sats, "btc_network": btc_network, "expires": expires, "takes": takes});
            if *pays == TakerPays::Btc { &mut sell } else { &mut buy }.push((*sats, *vey, row));
        }
        // price = sats / vey, compared without rounding
        let price = |a: &(u64, u64, Value), b: &(u64, u64, Value)| (u128::from(a.0) * u128::from(b.1)).cmp(&(u128::from(b.0) * u128::from(a.1)));
        sell.sort_by(price); // cheapest VEY first
        buy.sort_by(|a, b| price(b, a)); // best paying first
        let take = |v: Vec<(u64, u64, Value)>| v.into_iter().take(limit).map(|x| x.2).collect::<Vec<_>>();
        json!({"sell": take(sell), "buy": take(buy)})
    }

    /// The messages that concern one account, in the order a wallet can read them.
    pub fn inbox(&self, account: &H256) -> Vec<(Kind, String)> {
        let mut v: Vec<(Kind, String)> = self.entries.iter().filter(|(_, e)| e.maker == *account || e.taker == Some(*account)).map(|(id, e)| (e.kind, id.clone())).collect();
        v.sort();
        v
    }

    fn remember_refused(&mut self, id: String, now: u64) {
        if self.refused.len() < 4_096 {
            self.refused.insert(id, now + REFUSED_SECS);
        }
    }

    fn wanted(&self, id: &str, now: u64) -> bool {
        !self.holds(id) && self.refused.get(id).is_none_or(|until| *until <= now)
    }
}

fn now_s() -> u64 {
    crate::genesis_builder::now_ms() / 1000
}

/// The board of the node that keeps its data in `data_dir`.
fn book_of(data_dir: &Path, chain: &str) -> Arc<Mutex<Book>> {
    static BOOKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<Book>>>>> = OnceLock::new();
    let mut all = BOOKS.get_or_init(Default::default).lock().unwrap();
    all.entry(data_dir.to_path_buf()).or_insert_with(|| Arc::new(Mutex::new(Book::new(chain, Some(data_dir.join("swapbook")), Limits::default(), now_s())))).clone()
}

fn board(node: &Shared) -> (Arc<Mutex<Book>>, String) {
    let (dir, chain) = {
        let n = node.lock().unwrap();
        (n.cfg.data_dir.clone(), n.chain.genesis.chain_id.clone())
    };
    (book_of(&dir, &chain), chain)
}

fn sender(node: &Shared, account: &H256) -> Sender {
    let n = node.lock().unwrap();
    let s = &n.chain.state;
    Sender { balance: s.accounts.get(account).map_or(0, |a| a.available), moved: s.migrations.contains_key(account), min_fee: n.chain.genesis.params.min_fee }
}

/// Check one message, keep it and pass it on. Returns its id.
fn submit(node: &Shared, net: &Arc<Net>, signed: Signed, from: Option<&str>) -> Result<String, Refused> {
    let (book, chain) = board(node);
    if let Some(id) = signed.id() {
        if book.lock().unwrap().holds(&id) {
            return Ok(id);
        }
    }
    let msg = signed.open(&chain).map_err(|e| no(400, &e.to_string()))?;
    let id = msg.id.clone();
    let who = sender(node, &msg.from);
    if book.lock().unwrap().add(&signed, msg, who, now_s())? {
        if let Ok(body) = serde_json::to_vec(&json!({"from": net.me(), "msg": signed})) {
            net.post_all("/p2p/swap/msg", body, from);
        }
    }
    Ok(id)
}

fn limited(net: &Arc<Net>, req: &Request, what: &str, max: u32) -> bool {
    veylon_net::limits::source(req.peer.ip(), req.forwarded())
        .is_some_and(|who| !net.guard.lock().unwrap().allow_up_to(&format!("{what}:{who}"), crate::genesis_builder::now_ms(), max))
}

fn message(node: &Shared, id: &str) -> Response {
    let (book, _) = board(node);
    let found = book.lock().unwrap().get(id).cloned();
    match found {
        Some(s) => Response::json(&s),
        None => Response::error(404, "not on this node"),
    }
}

/// `/api/swap/...` and `/api/htlc/<id>`.
pub(crate) fn api(node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let seg: Vec<&str> = req.path.trim_start_matches("/api/").split('/').collect();
    match (req.method.as_str(), seg.as_slice()) {
        ("GET", ["htlc", id]) => {
            let Ok(h) = from_hex32(id) else { return Response::error(400, "bad lock id") };
            let n = node.lock().unwrap();
            let Some(lock) = n.chain.state.htlcs.get(&h) else { return Response::error(404, "no such lock") };
            let Ok(mut v) = serde_json::to_value(lock) else { return Response::error(500, "cannot show this lock") };
            v["height"] = json!(n.chain.height());
            Response::json(&v)
        }
        ("GET", ["swap", "offers"]) => {
            let (book, _) = board(node);
            let limit = req.q("limit").and_then(|x| x.parse::<usize>().ok()).unwrap_or(50).min(200);
            // balances first: the board is never locked while the node is
            let balances: HashMap<H256, u64> = {
                let makers: Vec<H256> = book.lock().unwrap().entries.values().filter(|e| e.kind == Kind::Offer).map(|e| e.maker).collect();
                let n = node.lock().unwrap();
                makers.into_iter().map(|a| (a, n.chain.state.accounts.get(&a).map_or(0, |x| x.available))).collect()
            };
            let book = book.lock().unwrap();
            Response::json(&book.offers(now_s(), limit, |a| balances.get(a).copied().unwrap_or(0)))
        }
        ("GET", ["swap", "inbox", account]) => {
            let Ok(a) = from_hex32(account) else { return Response::error(400, "bad account id") };
            let (book, _) = board(node);
            let mut book = book.lock().unwrap();
            book.prune(now_s());
            let list: Vec<Value> = book.inbox(&a).into_iter().map(|(kind, id)| json!({"id": id, "kind": kind})).collect();
            Response::json(&json!({"messages": list}))
        }
        ("GET", ["swap", "msg", id]) => message(node, id),
        ("POST", ["swap", "send"]) => {
            if limited(net, req, "swap", SEND_PER_WINDOW) {
                return Response::error(429, "too many swap messages from this source; slow down");
            }
            if req.body.len() > MAX_WIRE {
                return Response::error(413, "the message is too large");
            }
            let Ok(signed) = serde_json::from_slice::<Signed>(&req.body) else { return Response::error(400, "not a signed swap message") };
            match submit(node, net, signed, None) {
                Ok(id) => Response::json(&json!({"id": id})),
                Err(r) => Response::error(r.status, &r.why),
            }
        }
        _ => Response::error(404, "unknown swap endpoint"),
    }
}

#[derive(Deserialize)]
struct Gossip {
    from: String,
    msg: Signed,
}

/// `/p2p/swap/...`
pub(crate) fn p2p(node: &Shared, net: &Arc<Net>, req: &Request) -> Response {
    let rest = req.path.trim_start_matches("/p2p/swap/");
    match (req.method.as_str(), rest) {
        ("POST", "msg") => {
            if limited(net, req, "swapg", GOSSIP_PER_WINDOW) {
                return Response::error(429, "too many swap messages; slow down");
            }
            if req.body.len() > MAX_WIRE + 512 {
                return Response::error(413, "the message is too large");
            }
            let Ok(g) = serde_json::from_slice::<Gossip>(&req.body) else { return Response::error(400, "bad swap msg") };
            match submit(node, net, g.msg, Some(&g.from)) {
                Ok(id) => Response::json(&json!({"ok": true, "id": id})),
                Err(r) => Response::error(r.status, &r.why),
            }
        }
        ("GET", "ids") => {
            let (book, _) = board(node);
            let mut book = book.lock().unwrap();
            book.prune(now_s());
            Response::json(&book.ids())
        }
        ("GET", path) => match path.strip_prefix("msg/") {
            Some(id) => message(node, id),
            None => Response::error(404, "unknown swap endpoint"),
        },
        _ => Response::error(404, "unknown swap endpoint"),
    }
}

/// Fetch what a peer holds and this node does not (a node that was off, or new).
fn pull(node: &Shared, net: &Arc<Net>, peer: &str) {
    let Ok((200, body)) = veylon_net::request(peer, "GET", "/p2p/swap/ids", None, PEER_TIMEOUT) else { return };
    if body.len() > 1024 * 1024 {
        return;
    }
    let Ok(mut ids) = serde_json::from_slice::<Vec<(Kind, String)>>(&body) else { return };
    ids.sort();
    let (book, _) = board(node);
    let wanted: Vec<String> = {
        let b = book.lock().unwrap();
        let now = now_s();
        ids.into_iter().map(|x| x.1).filter(|id| from_hex32(id).is_ok() && b.wanted(id, now)).take(SYNC_MESSAGES).collect()
    };
    for id in wanted {
        let path = format!("/p2p/swap/msg/{id}");
        let Ok((200, body)) = veylon_net::request(peer, "GET", &path, None, PEER_TIMEOUT) else { return };
        let signed = (body.len() <= MAX_WIRE).then(|| serde_json::from_slice::<Signed>(&body).ok()).flatten().filter(|s| s.id().as_deref() == Some(id.as_str()));
        if signed.is_none_or(|s| submit(node, net, s, Some(peer)).is_err()) {
            book.lock().unwrap().remember_refused(id, now_s());
        }
    }
}

pub(crate) fn start_sync(node: Shared, net: Arc<Net>) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(15));
        let mut round = 0usize;
        loop {
            let peers = net.peer_addrs();
            for i in 0..peers.len().min(SYNC_PEERS) {
                pull(&node, &net, &peers[(round + i) % peers.len()]);
            }
            round = round.wrapping_add(SYNC_PEERS);
            std::thread::sleep(SYNC_EVERY);
        }
    });
}

#[cfg(test)]
mod tests;
