//! Private invite pools (QIP-0044). A pool is a record signed by its owner (name, fee, members,
//! invites). Every node keeps the records it has seen, passes them to its peers and writes the newest
//! version into the chain, so a pool lives on without its creator's computer. Work and money are
//! counted like in the public pool: shares travel between nodes and every node replays them.
//!
//! Off switch: `QV_NO_PRIVATE_POOLS=1` takes no records and gives no pool work. The chain rules stay
//! as they are, so a node with the switch on never leaves the chain.

use crate::poolsrv::PoolServer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use veylon_chain::PowChain;
use veylon_crypto::hash::to_hex;
use veylon_crypto::keys::Address;
use veylon_crypto::serde_hex::bytes;
use veylon_types::miningpool::*;
use veylon_crypto::hash::H256;
use veylon_types::Tx;

/// Records a node keeps in all. The chain takes one a block, so this is also its practical limit.
pub const MAX_POOLS: usize = 5_000;
/// Of those, records the chain does not hold (yet): these cost a proof of work but no block.
pub const MAX_PENDING: usize = 200;
const MAX_JOINS: usize = 32;
const JOIN_TTL_MS: u64 = 24 * 3600 * 1000;
/// Records written into the chain in one round.
const ANCHORS_PER_ROUND: usize = 4;

/// "Let me in": the holder of an invite code signs their own account with the invite key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Join {
    /// pool id, hex
    pub pool: String,
    /// the address that wants to mine in the pool
    pub address: String,
    #[serde(with = "bytes")]
    pub invite_pk: Vec<u8>,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
    #[serde(default)]
    pub ts_ms: u64,
}

pub struct Entry {
    pub object: SignedPool,
    pub server: PoolServer,
    /// waiting for the owner, by address
    pub joins: BTreeMap<String, Join>,
}

#[derive(Default)]
pub struct PrivatePools {
    dir: Option<PathBuf>,
    node: String,
    /// by pool id (hex)
    pub pools: BTreeMap<String, Entry>,
}

pub fn off() -> bool {
    std::env::var("QV_NO_PRIVATE_POOLS").is_ok_and(|v| v == "1")
}

const SWITCHED_OFF: &str = "private pools are switched off on this node";

/// Everything a record must prove, whether it came from a peer or from disk.
fn check(chain: &PowChain, o: &SignedPool) -> Result<(), String> {
    let p = &o.pool;
    p.check_shape()?;
    if !p.fee_address.is_empty() {
        Address::decode(&p.fee_address).map_err(|e| format!("invalid fee address: {e}"))?;
    }
    let chain_id = &chain.genesis.chain_id;
    if !o.pow_ok(chain_id) {
        return Err("not enough proof of work on the pool record".into());
    }
    if !chain.state.sig_ok(&p.owner_pk, &p.message(chain_id), &o.sig) {
        return Err("bad pool signature".into());
    }
    Ok(())
}

impl PrivatePools {
    pub fn new(dir: Option<PathBuf>, node: &str) -> PrivatePools {
        PrivatePools { dir, node: node.into(), pools: BTreeMap::new() }
    }

    /// The records kept from before a restart.
    pub fn load(&mut self, chain: &PowChain) {
        let Some(dir) = self.dir.clone() else { return };
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        for e in rd.flatten() {
            let f = e.path().join("pool.json");
            if let Some(o) = std::fs::read(&f).ok().and_then(|b| serde_json::from_slice::<SignedPool>(&b).ok()) {
                let _ = self.accept(chain, o);
            }
        }
    }

    /// Take a record after checking it. True = new here, or newer than ours (pass it on).
    pub fn accept(&mut self, chain: &PowChain, object: SignedPool) -> Result<bool, String> {
        if off() {
            return Err(SWITCHED_OFF.into());
        }
        let chain_id = chain.genesis.chain_id.clone();
        if !veylon_types::fastpay::public_payout_active(&chain_id, chain.height() + 1) {
            return Err("this chain has no pool payouts".into());
        }
        let id = to_hex(&object.pool.id(&chain_id));
        if self.pools.get(&id).is_some_and(|e| object.pool.seq <= e.object.pool.seq) {
            return Ok(false);
        }
        check(chain, &object)?;
        if !self.pools.contains_key(&id) {
            let in_chain = |k: &str| chain.state.mining_pools.contains_key(k);
            let owner = object.pool.owner();
            if let Some(other) = self.pools.iter().find(|(_, e)| e.object.pool.owner() == owner).map(|(k, _)| k.clone()) {
                if !in_chain(&id) || in_chain(&other) {
                    return Err("this wallet already has a pool".into());
                }
                self.pools.remove(&other);
            }
            self.make_room(chain, &id)?;
        }
        match self.pools.get_mut(&id) {
            Some(e) => {
                e.server.set_object(&object.pool);
                e.object = object;
            }
            None => {
                let d = self.dir.as_ref().map(|d| d.join(&id));
                if let Some(d) = &d {
                    std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
                }
                let server = PoolServer::private(&object.pool, &chain_id, &self.node, d.as_deref())?;
                self.pools.insert(id.clone(), Entry { object, server, joins: BTreeMap::new() });
            }
        }
        if let Some(e) = self.pools.get_mut(&id) {
            // answered by this version: approved, or their invite is gone
            let p = &e.object.pool;
            let pid = p.id(&chain_id);
            e.joins.retain(|_, j| {
                let h = invite_hash(&pid, &j.invite_pk);
                p.invites.iter().any(|i| i.code_hash == h) && Address::decode(&j.address).is_ok_and(|a| !p.members.contains(&a.account_id))
            });
        }
        self.save(&id);
        Ok(true)
    }

    /// A record gives its place to a new one only when the chain does not hold it and nobody has mined
    /// in it, so neither a pool in the chain nor anybody's balance can be pushed out.
    fn make_room(&mut self, chain: &PowChain, new: &str) -> Result<(), String> {
        let in_chain = |k: &str| chain.state.mining_pools.contains_key(k);
        let pending = self.pools.keys().filter(|k| !in_chain(k)).count();
        if self.pools.len() < MAX_POOLS && (in_chain(new) || pending < MAX_PENDING) {
            return Ok(());
        }
        let idle = self.pools.iter().find(|(k, e)| !in_chain(k) && e.server.idle()).map(|(k, _)| k.clone());
        let Some(old) = idle else { return Err("this node keeps as many pools as it can".into()) };
        self.pools.remove(&old);
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir_all(d.join(&old));
        }
        Ok(())
    }

    fn save(&self, id: &str) {
        let (Some(dir), Some(e)) = (&self.dir, self.pools.get(id)) else { return };
        let file = dir.join(id).join("pool.json");
        if let Ok(b) = serde_json::to_vec(&e.object) {
            let tmp = file.with_extension("tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(&tmp, &file);
            }
        }
    }

    /// The chain is the long memory: take the records it holds that we lack, or hold older.
    pub fn sync_chain(&mut self, chain: &PowChain) {
        if off() {
            return;
        }
        let newer: Vec<SignedPool> = chain
            .state
            .mining_pools
            .iter()
            .filter(|(id, r)| self.pools.get(*id).map_or(true, |e| r.object.pool.seq > e.object.pool.seq))
            .map(|(_, r)| r.object.clone())
            .collect();
        for o in newer {
            let _ = self.accept(chain, o);
        }
    }

    /// Records the chain does not hold yet, ready to be queued for a block.
    pub fn anchors(&self, chain: &PowChain) -> Vec<Tx> {
        if off() || !chain.state.mining_pools_enabled() {
            return vec![];
        }
        let h = chain.height();
        let mut waiting: Vec<&Entry> = self
            .pools
            .iter()
            .filter(|(id, e)| {
                let owner = e.object.pool.owner();
                !chain.state.migrations.contains_key(&owner)
                    && match chain.state.mining_pools.get(*id) {
                        Some(r) => e.object.pool.seq > r.object.pool.seq && h >= r.updated_height + POOL_UPDATE_COOLDOWN,
                        None => !chain.state.mining_pool_owners.contains_key(&to_hex(&owner)),
                    }
            })
            .map(|(_, e)| e)
            .collect();
        // start somewhere else each block, so a record the chain refuses never holds up the others
        let start = (h as usize).checked_rem(waiting.len()).unwrap_or(0);
        waiting.rotate_left(start);
        waiting.into_iter().take(ANCHORS_PER_ROUND).map(|e| Tx::MiningPool { object: e.object.clone() }).collect()
    }

    /// A join request. Any node can check it; only the owner can grant it. True = new here.
    pub fn join(&mut self, chain: &PowChain, mut j: Join, now: u64) -> Result<bool, String> {
        if off() {
            return Err(SWITCHED_OFF.into());
        }
        let e = self.pools.get_mut(&j.pool).ok_or("no such pool")?;
        let p = &e.object.pool;
        let account = Address::decode(&j.address).map_err(|e| format!("invalid address: {e}"))?.account_id;
        if p.members.contains(&account) {
            return Ok(false);
        }
        let id = p.id(&chain.genesis.chain_id);
        let h = invite_hash(&id, &j.invite_pk);
        if !p.invites.iter().any(|i| i.code_hash == h && chain.height() < i.until) {
            return Err("this invite was used, has expired or was revoked".into());
        }
        if !veylon_crypto::mldsa::verify(&j.invite_pk, &join_message(&id, &account), &j.sig) {
            return Err("bad invite signature".into());
        }
        e.joins.retain(|_, x| x.ts_ms + JOIN_TTL_MS > now);
        if e.joins.contains_key(&j.address) {
            return Ok(false);
        }
        if e.joins.len() >= MAX_JOINS {
            return Err("too many people are waiting; the owner has to answer first".into());
        }
        j.ts_ms = now;
        e.joins.insert(j.address.clone(), j);
        Ok(true)
    }

    pub fn by_net(&mut self, net: &[u8; 6]) -> Option<&mut Entry> {
        self.pools.values_mut().find(|e| e.server.net == *net)
    }

    pub fn by_job(&mut self, job_id: &str) -> Option<&mut Entry> {
        self.pools.values_mut().find(|e| e.server.has_job(job_id))
    }

    /// The pools `address` belongs to.
    pub fn of(&self, chain: &PowChain, address: &str) -> Vec<Value> {
        let Ok(a) = Address::decode(address) else { return vec![] };
        self.pools
            .iter()
            .filter(|(_, e)| e.object.pool.members.contains(&a.account_id))
            .map(|(id, e)| {
                let p = &e.object.pool;
                let owner = p.owner() == a.account_id;
                json!({"id": id, "name": p.name, "fee_bps": p.fee_bps, "members": p.members.len(), "owner": owner, "waiting": if owner { e.joins.len() } else { 0 },
                    "in_chain": chain.state.mining_pools.contains_key(id)})
            })
            .collect()
    }

    /// One pool as anyone may see it; with `address` also that miner's own numbers.
    pub fn view(&mut self, chain: &PowChain, id: &str, address: Option<&str>, now: u64) -> Option<Value> {
        let e = self.pools.get_mut(id)?;
        e.server.refresh(chain);
        let p = &e.object.pool;
        let status = e.server.status(chain, None, now);
        let you = address.map(|a| e.server.ledger_view(Some(a))["you"].clone());
        // shares and balances are kept by address; a member is an account inside an address
        let account_of = |a: &str| Address::decode(a).ok().map(|x| x.account_id);
        let live: Vec<(H256, &Value)> = status["network"]["list"].as_array().into_iter().flatten().filter_map(|r| Some((account_of(r["address"].as_str()?)?, r))).collect();
        let owed: Vec<(H256, u64)> = e.server.owed_all().into_iter().filter_map(|(a, x)| Some((account_of(&a)?, x))).collect();
        let table: Vec<Value> = p
            .members
            .iter()
            .map(|m| {
                let row = live.iter().find(|r| r.0 == *m).map(|r| r.1);
                let field = |k: &str| row.map_or(json!(0), |r| r[k].clone());
                json!({"account": to_hex(m), "owner": *m == p.owner(), "address": row.map(|r| r["address"].clone()),
                    "share_pct": field("share_pct"), "hashrate": field("hashrate"), "shares": field("shares"),
                    "owed": owed.iter().filter(|r| r.0 == *m).map(|r| r.1).sum::<u64>().to_string()})
            })
            .collect();
        Some(json!({
            "id": id, "chain_id": chain.genesis.chain_id, "name": p.name, "fee_bps": p.fee_bps, "fee_address": p.fee_address, "seq": p.seq, "owner": to_hex(&p.owner()), "height": chain.height(),
            "members": table,
            "in_chain_seq": chain.state.mining_pools.get(id).map(|r| r.object.pool.seq),
            // the owner signs the next version from this one
            "record": e.object,
            "waiting": e.joins.values().map(|j| json!({"address": j.address, "invite_pk": to_hex_bytes(&j.invite_pk), "sig": to_hex_bytes(&j.sig), "ts_ms": j.ts_ms})).collect::<Vec<_>>(),
            "network": status["network"], "payout_queue": status["payout_queue"], "ledger": status["ledger"], "you": you,
        }))
    }

    /// (pool id, version) of the records the chain does not hold yet, for the peers to compare. The
    /// others every node reads in its own chain.
    pub fn versions(&self, chain: &PowChain) -> Vec<(String, u32)> {
        self.pools
            .iter()
            .filter(|(id, e)| chain.state.mining_pools.get(*id).map_or(true, |r| e.object.pool.seq > r.object.pool.seq))
            .map(|(id, e)| (id.clone(), e.object.pool.seq))
            .collect()
    }
}

fn to_hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_chain::pow_genesis;
    use veylon_crypto::keys::account_id;
    use veylon_pow::PowParams;
    use veylon_wallet_core::Wallet;

    fn chain() -> PowChain {
        let pp = PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [64, 64], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_future_ms: 3_600_000, ..PowParams::mainnet_default() };
        PowChain::new(pow_genesis("veylon-devnet-flex", 1_990_000, pp)).unwrap() // pool payouts are valid from the first block
    }

    fn signed(chain: &PowChain, w: &Wallet, pool: MiningPool) -> SignedPool {
        let msg = pool.message(&chain.genesis.chain_id);
        SignedPool { sig: w.account_signer().unwrap().sign(&msg), pow_nonce: pool_pow_solve(&msg), pool }
    }

    fn new_pool(w: &Wallet) -> MiningPool {
        let owner_pk = w.account_pk().unwrap();
        let me = account_id(&owner_pk);
        MiningPool { owner_pk, salt: 1, name: "friends".into(), fee_bps: 0, fee_address: String::new(), members: vec![me], removed: vec![], invites: vec![], seq: 0 }
    }

    #[test]
    fn invite_join_approve_and_hostile_requests() {
        let c = chain();
        let (owner, friend, stranger) = (Wallet::generate(), Wallet::generate(), Wallet::generate());
        let mut reg = PrivatePools::new(None, "test");
        let mut pool = new_pool(&owner);
        let pid = pool.id(&c.genesis.chain_id);
        let key = invite_key(b"a 16 byte code!!");
        pool.invites.push(Invite { code_hash: invite_hash(&pid, key.public_key()), until: 1_000 });
        assert!(reg.accept(&c, signed(&c, &owner, pool.clone())).unwrap());
        // the same version again is not news
        assert!(!reg.accept(&c, signed(&c, &owner, pool.clone())).unwrap());
        // somebody else cannot sign the next version
        let mut theft = pool.clone();
        theft.seq = 1;
        theft.members.push(stranger.account_id());
        let forged = signed(&c, &stranger, theft);
        assert!(reg.accept(&c, forged).unwrap_err().contains("signature"));

        let id = to_hex(&pid);
        let addr = friend.address().unwrap();
        let join = Join { pool: id.clone(), address: addr.clone(), invite_pk: key.public_key().to_vec(), sig: key.sign(&join_message(&pid, &friend.account_id())), ts_ms: 0 };
        // the same request cannot be turned into one for another address
        let mut moved = join.clone();
        moved.address = stranger.address().unwrap();
        assert!(reg.join(&c, moved, 1).unwrap_err().contains("signature"));
        // a code nobody signed into the record is refused
        let other = invite_key(b"another code....");
        let bad = Join { invite_pk: other.public_key().to_vec(), sig: other.sign(&join_message(&pid, &friend.account_id())), ..join.clone() };
        assert!(reg.join(&c, bad, 1).unwrap_err().contains("invite"));
        assert!(reg.join(&c, join.clone(), 1).unwrap());
        assert!(!reg.join(&c, join.clone(), 2).unwrap());

        // a stranger gets no work, and the friend none before the owner approves
        let now = 2_000_000;
        let server = &mut reg.pools.get_mut(&id).unwrap().server;
        assert!(server.new_job(&c, &[], &addr, None, None, now).unwrap_err().contains("member"));
        assert!(server.new_job(&c, &[], &owner.address().unwrap(), None, None, now).is_ok());

        pool.seq = 1;
        pool.members.push(friend.account_id());
        pool.invites.clear();
        assert!(reg.accept(&c, signed(&c, &owner, pool)).unwrap());
        let e = reg.pools.get_mut(&id).unwrap();
        assert!(e.joins.is_empty());
        assert!(e.server.new_job(&c, &[], &addr, None, None, now).is_ok());
        assert!(e.server.new_job(&c, &[], &stranger.address().unwrap(), None, None, now).unwrap_err().contains("member"));
        // the used code works no more
        assert!(reg.join(&c, Join { address: stranger.address().unwrap(), sig: key.sign(&join_message(&pid, &stranger.account_id())), ..join }, 3).unwrap_err().contains("invite"));
    }

    #[test]
    fn a_private_pool_never_takes_the_books_of_strangers() {
        use veylon_chain::poolledger::Balance;
        let c = chain();
        let (owner, stranger) = (Wallet::generate(), Wallet::generate());
        let mut reg = PrivatePools::new(None, "test");
        let pool = new_pool(&owner);
        let id = to_hex(&pool.id(&c.genesis.chain_id));
        reg.accept(&c, signed(&c, &owner, pool)).unwrap();
        let bank = reg.pools.get_mut(&id).unwrap().server.bank.as_mut().unwrap();
        let empty = bank.base.clone();
        // what an older node answers with: the public pool's books, full of other miners
        let mut public = empty.clone();
        public.add_share(&stranger.address().unwrap(), 100).unwrap();
        assert!(!bank.adopt(public, 10, 5));
        let mut owing = empty.clone();
        owing.balances.insert(stranger.address().unwrap(), Balance { owed: 1, since: 0 });
        assert!(!bank.adopt(owing, 10, 5));
        assert!(bank.base.shares.is_empty() && bank.base.balances.is_empty());
        // books that name only members are taken
        let mut ours = empty.clone();
        ours.add_share(&owner.address().unwrap(), 100).unwrap();
        assert!(bank.adopt(ours, 10, 5));
        assert_eq!(bank.base.shares.len(), 1);
    }

    #[test]
    fn one_pool_per_wallet() {
        let c = chain();
        let w = Wallet::generate();
        let mut reg = PrivatePools::new(None, "test");
        assert!(reg.accept(&c, signed(&c, &w, new_pool(&w))).unwrap());
        let mut second = new_pool(&w);
        second.salt = 2;
        assert!(reg.accept(&c, signed(&c, &w, second)).unwrap_err().contains("already"));
    }
}
