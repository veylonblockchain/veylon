//! Decentralized pools ("Veylon Pool" and community pools): a P2Pool-style SHARE CHAIN.
//!
//! * No operator, no custody, no admin key: every member node keeps the same share chain and
//!   verifies every share. Payouts are paid DIRECTLY in the main-chain coinbase (PPLNS over the
//!   last `window` shares, weighted by share difficulty), so nobody holds pool funds.
//! * A share is a full main-chain block candidate mined at a lower "share difficulty"
//!   (`main difficulty / ratio`). Its coinbase must be exactly the deterministic PPLNS payout of
//!   the share chain at `prev_share`, and the coinbase `extra` commits to
//!   (pool, prev_share, miner, endpoint) — so the proof of work binds who gets credit.
//! * Coinbase notes in pool blocks are built deterministically (ML-KEM-768 encapsulation from a
//!   seed derived from public share data) so every member can recompute them bit for bit.
//!   Trade-off (documented in docs/POOLS.md): pool payout addresses are visible inside the share
//!   chain; amounts are public anyway (coinbase). Use a dedicated mining address.
//! * Members announce an optional public `endpoint`; miners keep the list (plus PEX) and fail over
//!   to any member, so the pool survives losing any subset of members.
use crate::PowChain;
use veylon_crypto::hash::{hash, H256, ZERO};
use veylon_crypto::keys::Address;
use veylon_crypto::note::{encrypt_note_from_seed, Note};
use veylon_pow::Algo;
use veylon_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolParams {
    /// e.g. "veylon-pool-1" or "<name>-<8 hex>"
    pub pool_id: String,
    /// share difficulty = main difficulty / ratio
    pub ratio: u64,
    /// PPLNS window (shares)
    pub window: usize,
    /// Pool fee: 0 by default (OPEN OWNER DECISION). Not implemented beyond 0 on purpose.
    pub fee_bps: u64,
}

impl PoolParams {
    pub fn new(pool_id: &str) -> PoolParams {
        PoolParams { pool_id: pool_id.into(), ratio: 20, window: 60, fee_bps: 0 }
    }
    /// Invite string: `qvpool:<pool_id>@<endpoint>,<endpoint>`.
    pub fn invite(&self, endpoints: &[String]) -> String {
        format!("qvpool:{}@{}", self.pool_id, endpoints.join(","))
    }
    pub fn parse_invite(s: &str) -> Result<(String, Vec<String>), String> {
        let rest = s.trim().strip_prefix("qvpool:").ok_or("invite must start with qvpool:")?;
        let (id, eps) = rest.split_once('@').unwrap_or((rest, ""));
        if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("bad pool id".into());
        }
        Ok((id.to_string(), eps.split(',').filter(|e| !e.is_empty()).map(|e| e.to_string()).collect()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub pool_id: String,
    #[serde(with = "veylon_crypto::serde_hex::h256")]
    pub prev_share: H256,
    pub share_height: u64,
    /// payout address (vey1...)
    pub miner: String,
    /// optional public RPC/P2P endpoint of the member node that produced this share
    #[serde(default)]
    pub endpoint: String,
    pub block: PowBlock,
}

pub fn share_extra(pool_id: &str, prev: &H256, height: u64, miner: &str, endpoint: &str) -> Vec<u8> {
    hash("veylon.share.extra.v1", &[pool_id.as_bytes(), prev, &height.to_le_bytes(), miner.as_bytes(), endpoint.as_bytes()]).to_vec()
}

impl Share {
    pub fn hash(&self) -> H256 {
        hash("veylon.share.v1", &[&self.block.hash(), self.pool_id.as_bytes()])
    }
}

#[derive(Clone, Debug)]
struct Node {
    share: Share,
    work: u128,
    share_difficulty: u64,
}

pub struct ShareChain {
    pub params: PoolParams,
    shares: HashMap<H256, Node>,
    pub tip: H256,
    pub found_blocks: Vec<(u64, H256)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShareAdded {
    Tip,
    Side,
    Duplicate,
}

impl ShareChain {
    pub fn new(params: PoolParams) -> ShareChain {
        ShareChain { params, shares: HashMap::new(), tip: ZERO, found_blocks: vec![] }
    }
    pub fn height(&self) -> u64 {
        self.shares.get(&self.tip).map(|n| n.share.share_height).unwrap_or(0)
    }
    pub fn len(&self) -> usize {
        self.shares.len()
    }
    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }
    pub fn get(&self, h: &H256) -> Option<&Share> {
        self.shares.get(h).map(|n| &n.share)
    }
    /// Shares of the best share chain, newest first.
    pub fn window_from(&self, from: &H256, n: usize) -> Vec<&Share> {
        let mut out = vec![];
        let mut cur = *from;
        while out.len() < n {
            match self.shares.get(&cur) {
                Some(x) => {
                    out.push(&x.share);
                    cur = x.share.prev_share;
                }
                None => break,
            }
        }
        out
    }
    pub fn share_difficulty(&self, main_difficulty: u64) -> u64 {
        (main_difficulty / self.params.ratio.max(1)).max(1)
    }

    /// PPLNS weights for a new share by `miner` on top of `prev`: (address, weight) sorted by weight
    /// desc then address, at most 16 entries (the smallest are folded into the 16th).
    pub fn payout_weights(&self, prev: &H256, miner: &str, own_difficulty: u64) -> Vec<(String, u128)> {
        let mut w: BTreeMap<String, u128> = BTreeMap::new();
        *w.entry(miner.to_string()).or_default() += own_difficulty as u128;
        let mut cur = *prev;
        for _ in 1..self.params.window {
            let Some(n) = self.shares.get(&cur) else { break };
            *w.entry(n.share.miner.clone()).or_default() += n.share_difficulty as u128;
            cur = n.share.prev_share;
        }
        let mut v: Vec<(String, u128)> = w.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if v.len() > MAX_COINBASE_OUTPUTS {
            let rest: u128 = v[MAX_COINBASE_OUTPUTS - 1..].iter().map(|x| x.1).sum();
            v.truncate(MAX_COINBASE_OUTPUTS - 1);
            // the remainder goes to the share's own miner (keeps the output count bounded)
            v.push((miner.to_string(), rest));
            let mut m: BTreeMap<String, u128> = BTreeMap::new();
            for (a, x) in v {
                *m.entry(a).or_default() += x;
            }
            v = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        }
        v
    }

    /// Deterministic coinbase outputs (anyone can recompute them from public share data).
    pub fn expected_outputs(&self, chain_id: &str, prev: &H256, miner: &str, own_difficulty: u64, height: u64, total: u64) -> Result<Vec<CoinbaseOutput>, String> {
        let weights = self.payout_weights(prev, miner, own_difficulty);
        let wsum: u128 = weights.iter().map(|x| x.1).sum();
        let mut out = vec![];
        let mut paid = 0u64;
        for (i, (a, w)) in weights.iter().enumerate() {
            let amt = if i + 1 == weights.len() { total - paid } else { (total as u128 * w / wsum.max(1)) as u64 };
            paid += amt;
            if amt == 0 {
                continue;
            }
            let addr = Address::decode(a)?;
            let seed = hash("veylon.pool.coinbase.v1", &[self.params.pool_id.as_bytes(), prev, a.as_bytes(), &height.to_le_bytes(), &(i as u64).to_le_bytes(), &amt.to_le_bytes(), chain_id.as_bytes()]);
            let note = Note { value: amt, owner_tag: addr.owner_tag, rho: hash("veylon.pool.rho.v1", &[&seed]), r: hash("veylon.pool.r.v1", &[&seed]) };
            let enc = encrypt_note_from_seed(&addr.ek, &note, &format!("pool {} block {height}", self.params.pool_id), &seed).ok_or("encryption failed")?;
            out.push(CoinbaseOutput { amount: amt, inner: note.inner(), output: OutputNote { cm: note.commitment(), enc } });
        }
        Ok(out)
    }

    /// Share template on the current main tip and share tip. Mine it until the PoW meets
    /// `share_difficulty(block.header.difficulty)`; if it also meets the main difficulty it is a block.
    pub fn template(&self, chain: &PowChain, miner: &str, endpoint: &str, algo: Algo, mempool: &[Tx], now_ms: u64) -> Result<Share, String> {
        let addr = Address::decode(miner)?;
        let mut b = chain.template(&[(addr, 1)], algo, mempool, now_ms, 0)?;
        let Some(Tx::Coinbase { outputs, .. }) = b.txs.pop() else { return Err("template without coinbase".into()) };
        let total: u64 = outputs.iter().map(|o| o.amount).sum();
        let height = b.header.height;
        let prev = self.tip;
        let sh = self.height() + 1;
        let sd = self.share_difficulty(b.header.difficulty);
        let outs = self.expected_outputs(&chain.genesis.chain_id, &prev, miner, sd, height, total)?;
        b.txs.push(Tx::Coinbase { height, outputs: outs, extra: share_extra(&self.params.pool_id, &prev, sh, miner, endpoint), payouts: vec![] });
        b.header.tx_root = tx_root(&b.txs);
        Ok(Share { pool_id: self.params.pool_id.clone(), prev_share: prev, share_height: sh, miner: miner.into(), endpoint: endpoint.into(), block: b })
    }

    /// Verify and add a share. `chain` is this member's view of the main chain: the share's
    /// main parent must be one of the last 8 best blocks and its header must carry the right
    /// main difficulty.
    pub fn add_share(&mut self, s: Share, chain: &PowChain, verify_pow: bool) -> Result<ShareAdded, String> {
        let h = s.hash();
        if self.shares.contains_key(&h) {
            return Ok(ShareAdded::Duplicate);
        }
        if s.pool_id != self.params.pool_id {
            return Err("share for another pool".into());
        }
        if s.miner.len() > 4096 || s.endpoint.len() > 200 {
            return Err("oversized share fields".into());
        }
        let hd = &s.block.header;
        let ph = hd.height.checked_sub(1).ok_or("bad height")?;
        if chain.best.get(ph as usize) != Some(&hd.parent) || ph + 8 < chain.height() {
            return Err("share does not build on a recent main-chain block".into());
        }
        let algo = Algo::from_u8(hd.algo).ok_or("bad algo")?;
        if hd.difficulty != chain.required_difficulty(&hd.parent, algo, hd.timestamp_ms) {
            return Err("share header carries the wrong main difficulty".into());
        }
        let (prev_h, prev_work) = if s.prev_share == ZERO {
            (0, 0)
        } else {
            let p = self.shares.get(&s.prev_share).ok_or("unknown previous share")?;
            (p.share.share_height, p.work)
        };
        if s.share_height != prev_h + 1 {
            return Err("bad share height".into());
        }
        if hd.tx_root != tx_root(&s.block.txs) {
            return Err("tx_root mismatch".into());
        }
        let Some(Tx::Coinbase { height, outputs, extra, .. }) = s.block.txs.last() else { return Err("no coinbase".into()) };
        if *height != hd.height || *extra != share_extra(&s.pool_id, &s.prev_share, s.share_height, &s.miner, &s.endpoint) {
            return Err("coinbase does not commit to this share".into());
        }
        let total: u64 = outputs.iter().map(|o| o.amount).sum();
        let sd = self.share_difficulty(hd.difficulty);
        let expect = self.expected_outputs(&chain.genesis.chain_id, &s.prev_share, &s.miner, sd, hd.height, total)?;
        if *outputs != expect {
            return Err("coinbase is not the share chain's PPLNS payout".into());
        }
        if verify_pow && !veylon_pow::meets(&chain.pow_of(hd)?, sd) {
            return Err("share below share difficulty".into());
        }
        let work = prev_work + sd as u128;
        let best = self.shares.get(&self.tip).map(|n| n.work).unwrap_or(0);
        self.shares.insert(h, Node { share: s, work, share_difficulty: sd });
        self.prune();
        if work > best {
            self.tip = h;
            Ok(ShareAdded::Tip)
        } else {
            Ok(ShareAdded::Side)
        }
    }

    fn prune(&mut self) {
        let keep = self.params.window * 4;
        if self.shares.len() <= keep * 2 {
            return;
        }
        let tip_h = self.height();
        self.shares.retain(|_, n| n.share.share_height + keep as u64 > tip_h);
    }

    /// Members seen in the PPLNS window: endpoint -> (shares, last share height).
    pub fn members(&self) -> Vec<(String, u64, u64)> {
        let mut m: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for s in self.window_from(&self.tip, self.params.window) {
            if !s.endpoint.is_empty() {
                let e = m.entry(s.endpoint.clone()).or_default();
                e.0 += 1;
                e.1 = e.1.max(s.share_height);
            }
        }
        m.into_iter().map(|(k, v)| (k, v.0, v.1)).collect()
    }
    pub fn miners(&self) -> Vec<(String, u128)> {
        self.payout_weights(&self.tip, "", 0).into_iter().filter(|x| !x.0.is_empty()).collect()
    }
    /// Shares on the best share chain from height `from` (for syncing members).
    pub fn shares_from(&self, from: u64, limit: usize) -> Vec<Share> {
        let mut v: Vec<Share> = self.window_from(&self.tip, self.params.window * 4).into_iter().filter(|s| s.share_height >= from).cloned().collect();
        v.reverse();
        v.truncate(limit);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{pow_genesis, Added};
    use veylon_pow::PowParams;
    use veylon_wallet_core::Wallet;

    fn pp() -> PowParams {
        PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [40, 40], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_future_ms: 3_600_000, ..PowParams::mainnet_default() }
    }

    fn mine_share(pool: &ShareChain, chain: &PowChain, miner: &str, ep: &str, now: u64, seed: u64) -> Share {
        let mut s = pool.template(chain, miner, ep, Algo::Cpu, &[], now).unwrap();
        let sd = pool.share_difficulty(s.block.header.difficulty);
        let mut hasher = veylon_pow::Hasher::new(&chain.pp, Algo::Cpu);
        let pre = s.block.header.pre_hash();
        let mut n = seed << 40;
        while !veylon_pow::meets(&hasher.hash(&pre, n), sd) {
            n += 1;
        }
        s.block.header.nonce = n;
        s
    }

    /// 4 members (2 "ours", 2 community) mine shares; payouts follow PPLNS; then "our" members
    /// stop and the 2 community members keep producing shares and main blocks that pay everyone
    /// in the window — no operator involved.
    #[test]
    fn share_chain_pplns_and_survives_losing_members() {
        let g = pow_genesis("veylon-devnet-pool", 1_000_000, pp());
        let mut chains: Vec<PowChain> = (0..4).map(|_| PowChain::new(g.clone()).unwrap()).collect();
        let mut pools: Vec<ShareChain> = (0..4).map(|_| ShareChain::new(PoolParams { ratio: 4, window: 20, ..PoolParams::new("veylon-pool-1") })).collect();
        let wallets: Vec<Wallet> = (0..4).map(|_| Wallet::generate()).collect();
        let addrs: Vec<String> = wallets.iter().map(|w| w.address().unwrap()).collect();
        let eps = ["wss://ours-a/p2p/ws", "wss://ours-b/p2p/ws", "nat://community-1", "nat://community-2"];
        let mut now = 1_000_000;
        let mut alive = [true; 4];
        let mut blocks_found = 0;
        for round in 0..120u64 {
            if round == 60 {
                alive[0] = false; // all of "our" nodes die
                alive[1] = false;
            }
            let who = (round % 4) as usize;
            if !alive[who] {
                continue;
            }
            now += 300;
            let s = mine_share(&pools[who], &chains[who], &addrs[who], eps[who], now, round);
            let is_block = veylon_pow::meets(&veylon_pow::pow_hash(&chains[who].pp, Algo::Cpu, &s.block.header.pre_hash(), s.block.header.nonce), s.block.header.difficulty);
            for i in 0..4 {
                if !alive[i] {
                    continue;
                }
                pools[i].add_share(s.clone(), &chains[i], true).unwrap();
                if is_block {
                    assert!(matches!(chains[i].add_block(s.block.clone(), now, true).unwrap(), Added::Tip | Added::Reorg { .. } | Added::Duplicate));
                }
            }
            if is_block {
                blocks_found += 1;
            }
        }
        // the surviving members agree on the share chain and main chain
        assert_eq!(pools[2].tip, pools[3].tip);
        assert_eq!(chains[2].tip(), chains[3].tip());
        assert!(pools[2].height() > 40, "share chain kept growing: {}", pools[2].height());
        assert!(blocks_found >= 2, "pool found main blocks: {blocks_found}");
        assert!(chains[2].height() >= 2);
        // payouts went directly to several members' addresses via the coinbase (no custody)
        let last = chains[2].block_at(chains[2].height()).unwrap();
        let Some(Tx::Coinbase { outputs, .. }) = last.txs.last() else { panic!() };
        assert!(outputs.len() >= 2, "PPLNS split across members");
        // member list comes from the share chain itself
        let members: Vec<String> = pools[2].members().into_iter().map(|m| m.0).collect();
        assert!(members.contains(&"nat://community-1".to_string()));
        // a share that pays a different split is rejected
        let mut bad = mine_share(&pools[2], &chains[2], &addrs[2], eps[2], now + 100, 999);
        if let Some(Tx::Coinbase { outputs, .. }) = bad.block.txs.last_mut() {
            outputs.truncate(1);
        }
        bad.block.header.tx_root = tx_root(&bad.block.txs);
        assert!(pools[3].add_share(bad, &chains[3], false).is_err());
    }

    #[test]
    fn invite_round_trip() {
        let p = PoolParams::new("veylon-pool-1");
        let inv = p.invite(&["wss://a/p2p/ws".into(), "https://b".into()]);
        let (id, eps) = PoolParams::parse_invite(&inv).unwrap();
        assert_eq!(id, "veylon-pool-1");
        assert_eq!(eps.len(), 2);
        assert!(PoolParams::parse_invite("qvpool:bad id@x").is_err());
    }
}
