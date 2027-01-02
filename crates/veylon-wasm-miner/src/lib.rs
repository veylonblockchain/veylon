//! Browser light miner: QV-RAM v1 in light mode (the 256 MiB epoch cache on mainnet).
//!
//! It is an ordinary client of the public mining API (`/api/mining/template`, `/state`,
//! `/submit`), like `veylon-miner --light`, or of a pool (`/pool/work`, `/pool/submit`),
//! like `veylon-miner --pool`. No consensus rule changes. No key or seed is ever needed:
//! only the public payout address. The block and share JSON stays inside Rust, so no 64-bit
//! number passes through JavaScript floating point.
use std::sync::Arc;
use veylon_crypto::keys::{addr_net_for_chain, set_addr_net, Address};
use veylon_pow::ram::{hash, Cache, RamInput, RamParams, Source};
use veylon_pow::view::{self, ViewSync};
use veylon_types::pooljob::verify_pool_job;
use veylon_types::{tx_root, PowBlock, PowHeader};
use wasm_bindgen::prelude::*;

type H256 = [u8; 32];

/// What a found nonce is for.
enum Work {
    /// Mining alone: a whole block, sent once.
    Solo(Box<PowBlock>),
    /// Mining in a pool: shares, many per job.
    Pool { job_id: String, address: String, worker: String, key: String },
}

struct Job {
    work: Work,
    pre: H256,
    difficulty: u64,
    ram_seed: H256,
    state_id: String,
}

#[derive(Default)]
struct Core {
    params: Option<RamParams>,
    cache: Option<(H256, Arc<Source>)>,
    state: Arc<Vec<H256>>,
    state_id: String,
    /// what already arrived of the state view, so only new entries are downloaded
    held: ViewSync,
    job: Option<Job>,
    nonce: u64,
    hashes: u64,
}

fn h32(s: &str) -> Result<H256, String> {
    let v = hex::decode(s).map_err(|_| "bad hex from node".to_string())?;
    v.try_into().map_err(|_| "bad hash length from node".to_string())
}

/// Check that `addr` is a valid payout address for the chain `chain_id`.
fn check(addr: &str, chain_id: &str) -> Result<(), String> {
    set_addr_net(addr_net_for_chain(chain_id, true));
    Address::decode(addr).map(|_| ())
}

impl Core {
    /// Take a `/api/mining/template` reply.
    fn set_job(&mut self, template: &str) -> Result<(), String> {
        let t: serde_json::Value = serde_json::from_str(template).map_err(|_| "the node sent an unreadable job")?;
        let block: PowBlock = serde_json::from_value(t["block"].clone()).map_err(|_| "the node sent an unreadable block (is the app out of date?)")?;
        let params: RamParams = serde_json::from_value(t["pow"]["ram"].clone()).map_err(|_| "this network does not use QV-RAM")?;
        params.validate()?;
        // The header must commit to exactly the transactions we were given.
        if tx_root(&block.txs) != block.header.tx_root {
            return Err("job rejected: transaction list does not match the block header".into());
        }
        let pre = block.header.pre_hash();
        let ram_seed = h32(t["ram_seed"].as_str().ok_or("job without a RAM seed (node too old)")?)?;
        let state_id = t["state_id"].as_str().unwrap_or("").to_string();
        let difficulty = block.header.difficulty;
        self.params = Some(params);
        self.job = Some(Job { work: Work::Solo(Box::new(block)), pre, difficulty, ram_seed, state_id });
        Ok(())
    }

    /// Take a `/pool/work` reply. Refuses a job that does not pay `address` as the pool says.
    /// Returns the percent of the reward that goes to `address` if this job finds the block.
    fn set_pool_job(&mut self, job: &str, address: &str, worker: &str, key: &str, chain_id: &str) -> Result<f64, String> {
        self.job = None; // never keep hashing an older job after a refused one
        let t: serde_json::Value = serde_json::from_str(job).map_err(|_| "the pool sent an unreadable job")?;
        check(address, chain_id)?;
        let pct = verify_pool_job(&t, address)?;
        let header: PowHeader = serde_json::from_value(t["header"].clone()).map_err(|_| "the pool did not send the block header")?;
        if header.chain_id != chain_id {
            return Err(format!("this pool works on another network ({})", header.chain_id));
        }
        let params: RamParams = serde_json::from_value(t["ram"].clone()).map_err(|_| "this pool's network does not use QV-RAM")?;
        params.validate()?;
        // a job must not be able to make a phone run out of memory or hang on one hash
        let max = RamParams::mainnet();
        if params.cache_mib > max.cache_mib || params.accesses > max.accesses.saturating_mul(4) || params.item_rounds > max.item_rounds.saturating_mul(4) {
            return Err("the pool asks for more work memory than the network uses".into());
        }
        let job_id = t["job_id"].as_str().filter(|s| !s.is_empty() && s.len() <= 64).ok_or("job without an id")?.to_string();
        let ram_seed = h32(t["ram_seed"].as_str().ok_or("job without a RAM seed (pool node too old)")?)?;
        let state_id = t["state_id"].as_str().unwrap_or("").to_string();
        let difficulty = t["share_difficulty"].as_u64().filter(|d| *d > 0).ok_or("job without a share difficulty")?;
        self.params = Some(params);
        let work = Work::Pool { job_id, address: address.to_string(), worker: worker.to_string(), key: key.to_string() };
        self.job = Some(Job { work, pre: header.pre_hash(), difficulty, ram_seed, state_id });
        Ok(pct)
    }

    fn need_cache(&self) -> bool {
        match (&self.job, &self.cache) {
            (Some(j), Some((s, _))) => *s != j.ram_seed,
            (Some(_), None) => true,
            _ => false,
        }
    }

    fn need_state(&self) -> bool {
        self.job.as_ref().is_some_and(|j| j.state_id != self.state_id)
    }

    fn build_cache(&mut self) -> Result<(), String> {
        let (seed, p) = match (&self.job, &self.params) {
            (Some(j), Some(p)) => (j.ram_seed, p.clone()),
            _ => return Err("no job yet".into()),
        };
        self.cache = None; // free the old epoch first: a phone cannot hold two
        self.cache = Some((seed, Arc::new(Source::Light(Arc::new(Cache::new(&seed, &p))))));
        Ok(())
    }

    /// Take a `/api/mining/state` reply: a binary part, or the whole list as JSON from a node without parts.
    /// Returns false when the state has to be asked (again): more parts to come, or the tip moved.
    fn take_state(&mut self, reply: &[u8]) -> Result<bool, String> {
        let done = match view::decode(reply) {
            Some(part) => {
                let id = part.id;
                self.held.part(part)?.map(|list| (id, list))
            }
            None => {
                let v: serde_json::Value = serde_json::from_slice(reply).map_err(|_| "unreadable state from node")?;
                let id = h32(v["state_id"].as_str().unwrap_or(""))?;
                let list = v["state"].as_array().ok_or("unreadable state from node")?;
                let list = list.iter().map(|x| h32(x.as_str().unwrap_or(""))).collect::<Result<Vec<_>, _>>()?;
                Some((id, self.held.whole(&id, list)?))
            }
        };
        let Some((id, list)) = done else { return Ok(false) };
        self.state = Arc::new(list);
        self.state_id = hex::encode(id);
        Ok(!self.need_state())
    }

    /// Try `count` nonces. Returns the submit body when one meets the difficulty
    /// (the block when mining alone, a share when mining in a pool).
    fn mine(&mut self, count: u32) -> Result<Option<String>, String> {
        if self.need_cache() || self.need_state() {
            return Err("job not ready".into());
        }
        let (Some(j), Some(p), Some((_, src))) = (&self.job, &self.params, &self.cache) else {
            return Err("job not ready".into());
        };
        let inp = RamInput { src: src.clone(), state: self.state.clone() };
        for _ in 0..count {
            self.nonce = self.nonce.wrapping_add(1);
            self.hashes += 1;
            if veylon_pow::meets(&hash(p, &inp, &j.pre, self.nonce), j.difficulty) {
                let body = match &j.work {
                    Work::Solo(block) => {
                        let mut b = block.clone();
                        b.header.nonce = self.nonce;
                        serde_json::json!({ "block": b })
                    }
                    Work::Pool { job_id, address, worker, key } => {
                        let mut share = serde_json::json!({"job_id": job_id, "address": address, "worker": worker, "nonce": self.nonce});
                        if !key.is_empty() {
                            share["key"] = serde_json::json!(key);
                        }
                        share
                    }
                };
                let body = serde_json::to_string(&body).map_err(|e| e.to_string())?;
                if matches!(j.work, Work::Solo(_)) {
                    self.job = None; // one block per job
                }
                return Ok(Some(body));
            }
        }
        Ok(None)
    }
}

/// Valid payout address for this chain? Returns an empty string, or the reason in plain words.
#[wasm_bindgen]
pub fn address_problem(addr: &str, chain_id: &str) -> String {
    check(addr.trim(), chain_id).err().unwrap_or_default()
}

#[wasm_bindgen]
pub struct LightMiner(Core);

#[wasm_bindgen]
impl LightMiner {
    /// `hi`/`lo`: random start of the nonce range, so two devices do not repeat work.
    #[wasm_bindgen(constructor)]
    pub fn new(hi: u32, lo: u32) -> LightMiner {
        LightMiner(Core { nonce: ((hi as u64) << 32) | lo as u64, ..Default::default() })
    }
    pub fn set_job(&mut self, template: &str) -> Result<(), JsValue> {
        self.0.set_job(template).map_err(|e| JsValue::from_str(&e))
    }
    /// Take a `/pool/work` reply; returns the percent of the reward this job pays to `address`.
    pub fn set_pool_job(&mut self, job: &str, address: &str, worker: &str, key: &str, chain_id: &str) -> Result<f64, JsValue> {
        self.0.set_pool_job(job, address, worker, key, chain_id).map_err(|e| JsValue::from_str(&e))
    }
    /// Forget the job (after Stop), so an old one is never hashed for a new run.
    pub fn drop_job(&mut self) {
        self.0.job = None;
    }
    pub fn has_job(&self) -> bool {
        self.0.job.is_some()
    }
    pub fn need_cache(&self) -> bool {
        self.0.need_cache()
    }
    /// Id of the state view the current job needs.
    pub fn wanted_state(&self) -> String {
        self.0.job.as_ref().map_or_else(String::new, |j| j.state_id.clone())
    }
    /// Hashes tried since the start (a count, safe as a JavaScript number).
    pub fn hashes(&self) -> f64 {
        self.0.hashes as f64
    }
    pub fn need_state(&self) -> bool {
        self.0.need_state()
    }
    pub fn cache_mib(&self) -> u32 {
        self.0.params.as_ref().map_or(0, |p| p.cache_mib)
    }
    pub fn build_cache(&mut self) -> Result<(), JsValue> {
        self.0.build_cache().map_err(|e| JsValue::from_str(&e))
    }
    /// The query of the next `/api/mining/state` request (without the `?`).
    pub fn state_query(&self) -> String {
        self.0.held.query()
    }
    pub fn take_state(&mut self, reply: &[u8]) -> Result<bool, JsValue> {
        self.0.take_state(reply).map_err(|e| JsValue::from_str(&e))
    }
    pub fn mine(&mut self, count: u32) -> Result<Option<String>, JsValue> {
        self.0.mine(count).map_err(|e| JsValue::from_str(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_crypto::keys::AddrNet;
    use veylon_types::PowHeader;

    fn template(difficulty: u64) -> String {
        let header = PowHeader {
            chain_id: "veylon-devnet".into(),
            version: 1,
            height: 5,
            parent: [1; 32],
            tx_root: tx_root(&[]),
            timestamp_ms: 1_800_000_000_000,
            algo: 0,
            difficulty,
            nonce: 0,
        };
        let p = RamParams { cache_mib: 1, dataset_mib: 4, accesses: 64, ..RamParams::devnet() };
        serde_json::json!({"block": PowBlock { header, txs: vec![] }, "pow": {"ram": p}, "ram_seed": hex::encode([7u8; 32]), "state_id": view_of(9)}).to_string()
    }

    /// The id of the state view with one commitment `[x; 32]`.
    fn view_of(x: u8) -> String {
        hex::encode(view::state_id(&[[x; 32]]))
    }

    /// The JSON reply of a node that sends the whole view with one commitment `[x; 32]`.
    fn whole(x: u8) -> Vec<u8> {
        serde_json::json!({"state_id": view_of(x), "state": [hex::encode([x; 32])]}).to_string().into_bytes()
    }

    #[test]
    fn full_round_and_submitted_block_really_meets_difficulty() {
        let mut c = Core::default();
        c.set_job(&template(16)).unwrap();
        assert!(c.need_cache() && c.need_state());
        assert!(c.mine(1).is_err(), "no hashing before the cache and state are ready");
        c.build_cache().unwrap();
        assert!(!c.take_state(&whole(8)).unwrap(), "state of another view: ask again");
        assert!(c.need_state() && c.mine(1).is_err());
        let lie = serde_json::json!({"state_id": view_of(9), "state": [hex::encode([8u8; 32])]}).to_string();
        assert!(c.take_state(lie.as_bytes()).is_err(), "entries that do not match the id are refused");
        // in parts: the view is usable only when all of it is here
        let both = [[9u8; 32]];
        assert_eq!(c.held.query(), "after=1&limit=32768&bin=1");
        c.held = ViewSync::default();
        assert!(c.take_state(&view::encode(&view::state_id(&both), 1, 0, &both)).unwrap());
        let body = (0..200).find_map(|_| c.mine(16).unwrap()).expect("a nonce at difficulty 16");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let b: PowBlock = serde_json::from_value(v["block"].clone()).unwrap();
        let p = c.params.clone().unwrap();
        let (_, src) = c.cache.clone().unwrap();
        let h = hash(&p, &RamInput { src, state: c.state.clone() }, &b.header.pre_hash(), b.header.nonce);
        assert!(veylon_pow::meets(&h, 16));
    }

    /// A `/pool/work` reply that pays `me` 30% and `other` 70%.
    fn pool_job(me: &str, other: &str, chain_id: &str, share: u64, cache_mib: u32) -> String {
        use veylon_types::{Payout, Tx};
        // decode_for, not the global address network: tests run in parallel
        let account = |a: &str| Address::decode_for(a, AddrNet::Testnet).unwrap().account_id;
        let pay = [(me, 300u64), (other, 700)];
        let cb = Tx::Coinbase { height: 5, outputs: vec![], extra: vec![], payouts: pay.iter().map(|(a, x)| Payout { account: account(a), amount: *x }).collect() };
        let header = PowHeader { chain_id: chain_id.into(), version: 1, height: 5, parent: [1; 32], tx_root: tx_root(std::slice::from_ref(&cb)), timestamp_ms: 9, algo: 0, difficulty: u64::MAX / 2, nonce: 0 };
        let p = RamParams { cache_mib, dataset_mib: cache_mib * 4, accesses: 64, ..RamParams::devnet() };
        serde_json::json!({"header": header, "header_pre_hex": hex::encode(header.pre_hash()), "height": 5,
            "tx_hashes": [hex::encode(cb.hash())], "coinbase": cb, "payouts": pay.iter().map(|(a, x)| serde_json::json!({"address": a, "amount": x})).collect::<Vec<_>>(),
            "job_id": "j1", "share_difficulty": share, "ram": p, "ram_seed": hex::encode([7u8; 32]), "state_id": view_of(9)})
        .to_string()
    }

    fn address() -> String {
        let a = veylon_wallet_core::Wallet::generate().address().unwrap();
        // the wallet writes the address for whatever network another test set last (or none yet)
        let parsed = [AddrNet::Testnet, AddrNet::Mainnet, AddrNet::Legacy].into_iter().find_map(|n| Address::decode_for(&a, n).ok()).unwrap();
        parsed.encode_for(AddrNet::Testnet)
    }

    #[test]
    fn pool_shares_keep_the_job_and_carry_the_exact_nonce() {
        let (me, other) = (address(), address());
        let mut c = Core { nonce: u64::MAX - 1_000_000, ..Default::default() };
        let pct = c.set_pool_job(&pool_job(&me, &other, "veylon-devnet", 4, 1), &me, "phone", "friends-only-key-0123456789", "veylon-devnet").unwrap();
        assert!((pct - 30.0).abs() < 1e-9, "{pct}");
        c.build_cache().unwrap();
        assert!(c.take_state(&whole(9)).unwrap());
        let mut nonces = vec![];
        for _ in 0..3 {
            let body = (0..200).find_map(|_| c.mine(16).unwrap()).expect("a share at difficulty 4");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!((v["job_id"].as_str(), v["address"].as_str(), v["worker"].as_str(), v["key"].as_str()), (Some("j1"), Some(me.as_str()), Some("phone"), Some("friends-only-key-0123456789")));
            assert!(v.get("block").is_none());
            nonces.push(v["nonce"].as_u64().expect("a whole 64-bit number"));
        }
        assert!(nonces.windows(2).all(|w| w[0] < w[1]), "{nonces:?}");
        assert!(c.job.is_some(), "the job stays for the next share");
    }

    #[test]
    fn pool_jobs_that_do_not_pay_us_or_are_unsafe_are_refused() {
        let (me, other, stranger) = (address(), address(), address());
        let job = pool_job(&me, &other, "veylon-devnet", 4, 1);
        let mut c = Core::default();
        c.set_pool_job(&job, &me, "phone", "", "veylon-devnet").unwrap();
        // a refused job also drops the previous one
        let e = c.set_pool_job(&job, &stranger, "phone", "", "veylon-devnet").unwrap_err();
        assert!(e.contains("pays nothing to your address"), "{e}");
        assert!(c.job.is_none());
        let e = c.set_pool_job(&job, &me, "phone", "", "veylon-devnet-other").unwrap_err();
        assert!(e.contains("another network"), "{e}");
        let e = c.set_pool_job(&pool_job(&me, &other, "veylon-devnet", 4, 512), &me, "phone", "", "veylon-devnet").unwrap_err();
        assert!(e.contains("more work memory"), "{e}");
        assert!(c.set_pool_job(&pool_job(&me, &other, "veylon-devnet", 0, 1), &me, "phone", "", "veylon-devnet").is_err());
    }

    #[test]
    fn tampered_job_and_bad_address_are_refused() {
        let mut t: serde_json::Value = serde_json::from_str(&template(16)).unwrap();
        t["block"]["header"]["tx_root"] = serde_json::json!(hex::encode([3u8; 32]));
        assert!(Core::default().set_job(&t.to_string()).is_err());
        assert!(!address_problem("vey1notanaddress", "veylon-devnet").is_empty());
    }
}
