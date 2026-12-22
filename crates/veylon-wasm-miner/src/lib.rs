//! Browser light miner: QV-RAM v1 in light mode (the 256 MiB epoch cache on mainnet).
//!
//! It is an ordinary client of the public mining API (`/api/mining/template`, `/state`,
//! `/submit`), like `veylon-miner --light`. No consensus rule changes. No key or seed is
//! ever needed: only the public payout address. The block JSON stays inside Rust, so no
//! 64-bit number passes through JavaScript floating point.
use std::sync::Arc;
use veylon_crypto::keys::{addr_net_for_chain, set_addr_net, Address};
use veylon_pow::ram::{hash, Cache, RamInput, RamParams, Source};
use veylon_types::{tx_root, PowBlock};
use wasm_bindgen::prelude::*;

type H256 = [u8; 32];

struct Job {
    block: PowBlock,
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
        self.job = Some(Job { block, pre, difficulty, ram_seed, state_id });
        Ok(())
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

    /// Take a `/api/mining/state` reply. Returns false if it is for another view (tip moved).
    fn set_state(&mut self, state: &str) -> Result<bool, String> {
        let v: serde_json::Value = serde_json::from_str(state).map_err(|_| "unreadable state from node")?;
        let id = v["state_id"].as_str().unwrap_or("");
        if self.job.as_ref().is_none_or(|j| j.state_id != id) {
            return Ok(false);
        }
        let list = v["state"].as_array().ok_or("unreadable state from node")?;
        let mut out = Vec::with_capacity(list.len());
        for x in list {
            out.push(h32(x.as_str().unwrap_or(""))?);
        }
        self.state = Arc::new(out);
        self.state_id = id.to_string();
        Ok(true)
    }

    /// Try `count` nonces. Returns the submit body when one meets the difficulty.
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
                let mut b = j.block.clone();
                b.header.nonce = self.nonce;
                let body = serde_json::to_string(&serde_json::json!({ "block": b })).map_err(|e| e.to_string())?;
                self.job = None; // one block per job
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
    pub fn set_state(&mut self, state: &str) -> Result<bool, JsValue> {
        self.0.set_state(state).map_err(|e| JsValue::from_str(&e))
    }
    pub fn mine(&mut self, count: u32) -> Result<Option<String>, JsValue> {
        self.0.mine(count).map_err(|e| JsValue::from_str(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        serde_json::json!({"block": PowBlock { header, txs: vec![] }, "pow": {"ram": p}, "ram_seed": hex::encode([7u8; 32]), "state_id": "s1"}).to_string()
    }

    #[test]
    fn full_round_and_submitted_block_really_meets_difficulty() {
        let mut c = Core::default();
        c.set_job(&template(16)).unwrap();
        assert!(c.need_cache() && c.need_state());
        assert!(c.mine(1).is_err(), "no hashing before the cache and state are ready");
        c.build_cache().unwrap();
        assert!(!c.set_state(r#"{"state_id":"old","state":[]}"#).unwrap(), "state of another view is refused");
        assert!(c.set_state(&format!(r#"{{"state_id":"s1","state":["{}"]}}"#, hex::encode([9u8; 32]))).unwrap());
        let body = (0..200).find_map(|_| c.mine(16).unwrap()).expect("a nonce at difficulty 16");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let b: PowBlock = serde_json::from_value(v["block"].clone()).unwrap();
        let p = c.params.clone().unwrap();
        let (_, src) = c.cache.clone().unwrap();
        let h = hash(&p, &RamInput { src, state: c.state.clone() }, &b.header.pre_hash(), b.header.nonce);
        assert!(veylon_pow::meets(&h, 16));
    }

    #[test]
    fn tampered_job_and_bad_address_are_refused() {
        let mut t: serde_json::Value = serde_json::from_str(&template(16)).unwrap();
        t["block"]["header"]["tx_root"] = serde_json::json!(hex::encode([3u8; 32]));
        assert!(Core::default().set_job(&t.to_string()).is_err());
        assert!(!address_problem("vey1notanaddress", "veylon-mainnet").is_empty());
    }
}
