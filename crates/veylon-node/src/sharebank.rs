//! The public pool as one pool for the whole network. Every pool node holds the same shares and works
//! out the same balances from them and from the chain, so no node is special and no work is lost when
//! a node stops. No consensus rule changes.
//!
//! * A share is a proof anyone can check (`Receipt`): the block header the miner worked on (with the
//!   nonce), the transaction hashes and the coinbase. The coinbase extra carries a 32-byte tag: the
//!   pool, the share difficulty and the miner's account. The PoW covers the tag, so nobody can move
//!   work to another account or claim more of it.
//! * Shares travel between nodes (`/p2p/pool/share`), like blocks do.
//! * Balances are never sent around. Each node replays shares and pool blocks of the chain in the same
//!   order (by block height, then share id), so equal inputs give equal books.
//! * A reorg up to `KEEP` blocks deep is handled by replaying from the older settled state.
//! * Every full node keeps the books, also one that serves no pool. A new node, or one that was away,
//!   copies them from a node that has kept them longer: two peers must agree, or one the owner or the
//!   network list named.
//! * Missed shares are found by comparing share ids, so only the missing ones are downloaded.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use veylon_chain::poolledger::{Ledger, LedgerParams};
use veylon_chain::PowChain;
use veylon_crypto::hash::{from_hex32, hash, to_hex, H256};
use veylon_crypto::keys::Address;
use veylon_types::miningpool::MiningPool;
use veylon_pow::Algo;
use veylon_types::{cbtag, tx_root, verify_tx_inclusion, PowBlock, PowHeader, Tx};

/// Blocks replayed on top of the settled books (deeper reorgs are not rewound).
pub const KEEP: u64 = 16;
/// A share is passed between nodes only while its block is this close to the tip.
pub const GOSSIP_AGE: u64 = 8;
const MAX_PER_HEIGHT: usize = 5_000;
/// The most share ids one node tells or compares.
pub const MAX_SYNC: usize = MAX_PER_HEIGHT * (KEEP as usize + 1);

/// The smallest share every node accepts from another: it keeps checking cheaper than spamming.
pub fn floor(network_diff: u64) -> u64 {
    (network_diff >> 12).max(16).min(network_diff.max(1))
}

/// Id of the one public pool of this chain.
pub fn net_id(chain_id: &str) -> [u8; 6] {
    cbtag::public_pool_net(chain_id)
}

fn tag(net: &[u8; 6], share_diff: u64, account: &H256) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..2].copy_from_slice(cbtag::POOL_TAG);
    t[2..8].copy_from_slice(net);
    t[8..16].copy_from_slice(&share_diff.to_le_bytes());
    t[16..].copy_from_slice(&account[..16]);
    t
}

/// The pool a coinbase extra belongs to, when it ends in a pool tag.
pub fn tag_net(extra: &[u8]) -> Option<[u8; 6]> {
    let t = extra.get(extra.len().checked_sub(32)?..)?;
    let net: [u8; 6] = t[2..8].try_into().ok()?;
    (t[..2] == cbtag::POOL_TAG[..]).then_some(net)
}

/// (share difficulty, first 16 bytes of the miner's account) when the coinbase extra ends in our tag.
pub fn read_tag(net: &[u8; 6], extra: &[u8]) -> Option<(u64, [u8; 16])> {
    cbtag::read_pool_tag(net, extra)
}

/// Put the tag into the block of a pool job. A pool block carries no treasury votes (the work is the
/// miners', not the node owner's); the epoch commitment, when due, stays in front.
pub fn tag_block(block: &mut PowBlock, net: &[u8; 6], share_diff: u64, account: &H256, max_extra: usize) {
    let Some(Tx::Coinbase { extra, .. }) = block.txs.last_mut() else { return };
    let (commit, name) = cbtag::split_extra(extra);
    let mut new = commit.to_vec();
    // the finder's machine name stays when there is room; the pool tag always comes last
    if commit.len() + name.len() + 32 <= max_extra {
        new.extend_from_slice(name);
    }
    new.extend_from_slice(&tag(net, share_diff, account));
    if new.len() > max_extra {
        return;
    }
    *extra = new;
    block.header.tx_root = tx_root(&block.txs);
}

/// One share, as it travels between nodes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub header: PowHeader,
    pub tx_hashes: Vec<String>,
    pub coinbase: Tx,
    pub miner: String,
}

impl Receipt {
    pub fn from_block(b: &PowBlock, miner: &str) -> Option<Receipt> {
        Some(Receipt { header: b.header.clone(), tx_hashes: b.txs.iter().map(|t| to_hex(&t.hash())).collect(), coinbase: b.txs.last()?.clone(), miner: miner.into() })
    }

    pub fn id(&self) -> H256 {
        hash("veylon.pool.receipt.v1", &[&self.header.pre_hash(), &self.header.nonce.to_le_bytes()])
    }

    /// Everything that can be checked without the PoW hash. Returns the share difficulty.
    pub fn check(&self, chain: &PowChain, net: &[u8; 6]) -> Result<u64, String> {
        let h = &self.header;
        if h.chain_id != chain.genesis.chain_id {
            return Err("share of another chain".into());
        }
        let ph = h.height.checked_sub(1).ok_or("bad height")?;
        if chain.best.get(ph as usize) != Some(&h.parent) {
            return Err("share does not build on a block of this node's chain".into());
        }
        if ph + KEEP < chain.height() {
            return Err("share is too old".into());
        }
        let algo = Algo::from_u8(h.algo).ok_or("bad algo")?;
        if h.difficulty != chain.required_difficulty(&h.parent, algo, h.timestamp_ms) {
            return Err("share header carries the wrong network difficulty".into());
        }
        if self.tx_hashes.is_empty() || self.tx_hashes.len() > chain.genesis.params.max_block_txs as usize + 1 || self.miner.len() > 4096 {
            return Err("oversized share".into());
        }
        let hashes: Vec<H256> = self.tx_hashes.iter().map(|x| from_hex32(x)).collect::<Result<_, _>>().map_err(|_| "bad transaction list")?;
        if !verify_tx_inclusion(&h.tx_root, &hashes, hashes.len() - 1, &self.coinbase.hash()) {
            return Err("the coinbase is not in the header".into());
        }
        let Tx::Coinbase { height, extra, .. } = &self.coinbase else { return Err("no coinbase".into()) };
        let (sd, prefix) = read_tag(net, extra).ok_or("not a share of the public pool")?;
        if *height != h.height || sd < floor(h.difficulty) || sd > h.difficulty {
            return Err("bad share difficulty".into());
        }
        let account = Address::decode(&self.miner).map_err(|e| format!("bad miner address: {e}"))?.account_id;
        if account[..16] != prefix {
            return Err("the work was done for another address".into());
        }
        Ok(sd)
    }
}

/// The settled books plus the recent shares.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bank {
    /// every block up to `base_height` and every share under it
    pub base: Ledger,
    pub base_height: u64,
    pub started: bool,
    /// parent height of the oldest share these books ever held (or were copied with)
    #[serde(default)]
    pub since: Option<u64>,
    /// chain height and clock time when the running node last looked at these books
    #[serde(default)]
    pub seen: u64,
    #[serde(default)]
    pub seen_ms: u64,
    /// parent height -> share id -> share
    shares: BTreeMap<u64, BTreeMap<String, Receipt>>,
    #[serde(skip)]
    names: HashMap<H256, String>,
    #[serde(skip)]
    pub version: u64,
    /// a private pool counts only the shares of its members; None = anyone (the public pool)
    #[serde(skip)]
    pub roster: Option<MiningPool>,
}

impl Bank {
    pub fn new(params: LedgerParams) -> Result<Bank, String> {
        Ok(Bank { base: Ledger::new(params)?, base_height: 0, started: false, since: None, seen: 0, seen_ms: 0, shares: BTreeMap::new(), names: HashMap::new(), version: 0, roster: None })
    }

    /// After loading from disk: learn the addresses again.
    pub fn reindex(&mut self) {
        let mut all: Vec<String> = self.base.balances.keys().cloned().collect();
        all.extend(self.base.shares.iter().map(|s| s.addr.clone()));
        all.extend(self.shares.values().flat_map(|m| m.values().map(|r| r.miner.clone())));
        for a in all {
            self.learn(&a);
        }
    }

    pub fn learn(&mut self, address: &str) {
        if let Ok(a) = Address::decode(address) {
            self.names.entry(a.account_id).or_insert_with(|| address.to_string());
        }
    }

    pub fn has(&self, r: &Receipt) -> bool {
        r.header.height.checked_sub(1).and_then(|h| self.shares.get(&h)).is_some_and(|m| m.contains_key(&to_hex(&r.id())))
    }

    /// Keep a share that already passed `check` and the PoW test. False = known or too old.
    pub fn insert(&mut self, r: Receipt) -> bool {
        let Some(h) = r.header.height.checked_sub(1) else { return false };
        if self.started && h < self.base_height {
            return false;
        }
        let id = to_hex(&r.id());
        let m = self.shares.entry(h).or_default();
        if m.len() >= MAX_PER_HEIGHT || m.contains_key(&id) {
            return false;
        }
        let miner = r.miner.clone();
        m.insert(id, r);
        self.since = Some(self.since.map_or(h, |s| s.min(h)));
        self.learn(&miner);
        self.version += 1;
        true
    }

    /// No share and no balance: nobody has mined here.
    pub fn idle(&self) -> bool {
        self.shares.is_empty() && self.base.balances.is_empty()
    }

    /// May this share, built on block `parent_height`, count here?
    fn counts(&self, r: &Receipt, parent_height: u64) -> bool {
        self.roster.as_ref().map_or(true, |p| Address::decode(&r.miner).is_ok_and(|a| p.counts(&a.account_id, parent_height)))
    }

    fn apply_height(&self, l: &mut Ledger, chain: &PowChain, net: &[u8; 6], h: u64) {
        if let (Some(m), Some(parent)) = (self.shares.get(&h), chain.best.get(h as usize)) {
            for r in m.values().filter(|r| r.header.parent == *parent && self.counts(r, h)) {
                if let Tx::Coinbase { extra, .. } = &r.coinbase {
                    if let Some((sd, _)) = read_tag(net, extra) {
                        let _ = l.add_share(&r.miner, sd as u128);
                    }
                }
            }
        }
        if h < chain.height() {
            if let Some(b) = chain.block_at(h + 1) {
                self.settle(l, &b, net);
            }
        }
    }

    /// A pool block of the chain (found through any node): book its reward and what its coinbase paid.
    fn settle(&self, l: &mut Ledger, b: &PowBlock, net: &[u8; 6]) {
        let Some(Tx::Coinbase { payouts, extra, .. }) = b.txs.last() else { return };
        let Some((_, prefix)) = read_tag(net, extra) else { return };
        let Some(finder) = payouts.iter().find(|p| p.account[..16] == prefix).map(|p| p.account) else { return };
        let name = |a: &H256| self.names.get(a).cloned().unwrap_or_else(|| format!("acct:{}", to_hex(a)));
        let paid: Vec<(String, u64)> = payouts.iter().map(|p| (name(&p.account), p.amount)).collect();
        let total: u64 = paid.iter().map(|x| x.1).sum();
        let finder = name(&finder);
        if l.settle_block(total, b.header.difficulty as u128, &finder, &paid).is_ok() {
            l.forgive(&paid, &finder);
        }
    }

    /// Call before `advance`. A node that was away (or jumped ahead while catching up) may miss shares of
    /// that time, so from then on the books of a node that stayed count as better than its own.
    pub fn touch(&mut self, height: u64, now_ms: u64, block_ms: u64) {
        let quiet = (KEEP / 2 * block_ms).max(60_000);
        if self.seen_ms > 0 && (height > self.seen + KEEP || now_ms.saturating_sub(self.seen_ms) > quiet) {
            if let Some(s) = self.since.as_mut() {
                *s = (*s).max(self.seen + KEEP);
                self.version += 1;
            }
        }
        self.seen = height;
        self.seen_ms = now_ms;
    }

    /// Move old heights into the settled books. True when something changed.
    pub fn advance(&mut self, chain: &PowChain, net: &[u8; 6]) -> bool {
        let tip = chain.height();
        if !self.started {
            self.started = true;
            self.base_height = tip.saturating_sub(KEEP);
            self.shares = self.shares.split_off(&self.base_height);
            self.version += 1;
        }
        let mut changed = false;
        while self.base_height + KEEP < tip {
            let h = self.base_height;
            let mut l = self.base.clone();
            self.apply_height(&mut l, chain, net, h);
            self.base = l;
            self.shares.remove(&h);
            self.base_height += 1;
            self.version += 1;
            changed = true;
        }
        changed
    }

    /// The books as of now.
    pub fn view(&self, chain: &PowChain, net: &[u8; 6]) -> Ledger {
        let mut l = self.base.clone();
        for h in self.base_height..=chain.height() {
            self.apply_height(&mut l, chain, net, h);
        }
        l
    }

    /// Ids of the shares on parents from height `from` that build on `best`, newest first.
    pub fn ids(&self, best: &[H256], from: u64) -> Vec<String> {
        let on_chain = |h: u64, r: &Receipt| best.get(h as usize) == Some(&r.header.parent);
        self.shares.range(from..).rev().flat_map(|(h, m)| m.iter().filter(move |(_, r)| on_chain(*h, r))).map(|(id, _)| id.clone()).take(MAX_SYNC).collect()
    }

    /// Which of these shares this node does not have.
    pub fn lacks(&self, ids: &[String]) -> Vec<String> {
        ids.iter().filter(|i| !self.shares.values().any(|m| m.contains_key(*i))).cloned().collect()
    }

    /// The shares another node asked for by id.
    pub fn get(&self, ids: &[String]) -> Vec<Receipt> {
        self.shares.values().flat_map(|m| ids.iter().filter_map(|i| m.get(i))).cloned().collect()
    }

    /// A private pool's books may name only its members and its fee address. A copy that names
    /// anybody else is another pool's books.
    fn foreign(&self, l: &Ledger) -> bool {
        let Some(p) = &self.roster else { return false };
        let member = |a: &str| Address::decode(a).is_ok_and(|x| p.members.contains(&x.account_id) || p.removed.iter().any(|r| r.account == x.account_id));
        l.shares.iter().any(|s| !member(&s.addr)) || l.balances.iter().any(|(a, b)| b.owed > 0 && *a != p.fee_address && !member(a))
    }

    /// Take the settled books of a node that has kept them longer. The recent shares stay.
    pub fn adopt(&mut self, base: Ledger, base_height: u64, since: u64) -> bool {
        if base.params != self.base.params || self.since.is_some_and(|s| s <= since) {
            return false;
        }
        // a private pool never takes books of strangers, nor books that settled fewer of its blocks
        if self.foreign(&base) || (self.roster.is_some() && base.seq < self.base.seq) {
            return false;
        }
        self.shares = self.shares.split_off(&base_height);
        self.base = base;
        self.base_height = base_height;
        self.started = true;
        self.since = Some(since);
        self.reindex();
        self.version += 1;
        true
    }

    /// The network's pool as it looks now, from the shares every node holds: who mines, how fast, and
    /// which part of the recent work is whose. A share of difficulty d stands for d hashes on average.
    pub fn live(&self, chain: &PowChain, net: &[u8; 6], now_ms: u64) -> serde_json::Value {
        let from = chain.height().saturating_sub(KEEP);
        let mut work: BTreeMap<&str, (u128, u64)> = BTreeMap::new();
        for (h, m) in self.shares.range(from..) {
            let Some(parent) = chain.best.get(*h as usize) else { continue };
            for r in m.values().filter(|r| r.header.parent == *parent && self.counts(r, *h)) {
                let Tx::Coinbase { extra, .. } = &r.coinbase else { continue };
                let Some((sd, _)) = read_tag(net, extra) else { continue };
                let e = work.entry(r.miner.as_str()).or_default();
                e.0 += sd as u128;
                e.1 += 1;
            }
        }
        let first = chain.header_at(from.max(1)).map(|h| h.timestamp_ms).unwrap_or(now_ms);
        let secs = (now_ms.saturating_sub(first) as f64 / 1000.0).max((KEEP * chain.pp.target_block_ms) as f64 / 1000.0).max(1.0);
        let total: u128 = work.values().map(|x| x.0).sum();
        let mut members: Vec<(&str, u128, u64)> = work.iter().map(|(a, x)| (*a, x.0, x.1)).collect();
        members.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let round = |x: f64| (x * 100.0).round() / 100.0;
        let rows: Vec<serde_json::Value> = members
            .iter()
            .take(100)
            .map(|(a, w, n)| serde_json::json!({"address": a, "shares": n, "share_pct": round(*w as f64 * 100.0 / total.max(1) as f64), "hashrate": round(*w as f64 / secs)}))
            .collect();
        serde_json::json!({"members": members.len(), "hashrate": round(total as f64 / secs), "shares": members.iter().map(|m| m.2).sum::<u64>(), "window_s": secs.round(), "list": rows})
    }

    pub fn recent_count(&self) -> usize {
        self.shares.values().map(|m| m.len()).sum()
    }
}
