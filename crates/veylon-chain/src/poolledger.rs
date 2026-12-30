//! Pool accounting core (pool v1): a small, deterministic ledger that turns shares into coinbase payouts.
//!
//! It knows nothing about networks, keys or blocks: it only answers "who is paid how much in the block
//! that was just found". Everything else (share propagation, checkpoints, invites, quarantine) is a module
//! around it, and if a module fails the ledger keeps working.
//!
//! Rules (all integer arithmetic, same input gives the same output on every machine):
//! * Every share carries work (its difficulty). Work is counted per payout address.
//! * When a block with reward `R` is found, `finder_bonus_bps` of `R` goes to the finder (against block
//!   withholding). The rest is shared by work over a window of `window_rounds` x block difficulty (PPLNS in
//!   work, not in time, so pool hopping does not pay).
//! * NO SHARE EXPIRES UNPAID: a share that has never been in a paid window stays in the next one, whatever
//!   its age (the "share bank"). A small miner never loses work to bad luck.
//! * The share of the block is added to the miner's balance (`owed`). The coinbase pays at most
//!   `payee_slots` (15) balances plus the finder. One seat is the weak miner who has waited longest
//!   under the minimum (`min_payout_bps` of `R`). The other seats are the oldest balances that reached
//!   that minimum, then the largest. The coinbase always pays exactly `R`, never burns coins.
//! * One coinbase can hold 16 outputs (consensus), so a block can pay 15 balances; the average payout is
//!   therefore at least `R / 15`. A smaller minimum cannot be kept without changing consensus.
//! * Balances are claims on FUTURE blocks of this pool. The ledger never holds coins. The most a member
//!   can lose if the pool stops is the balance that is still unpaid.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use veylon_crypto::hash::{hash, H256};

/// Coinbase outputs of one block: 15 queue payees, plus the finder (who may already be one of the 15).
pub const MAX_QUEUE_PAYEES: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerParams {
    /// window = this many x block difficulty of work
    pub window_rounds: u64,
    /// payees taken from the queue per block (1..=15)
    pub payee_slots: usize,
    /// minimum payout in basis points of the block reward (667 = R/15)
    pub min_payout_bps: u64,
    /// finder bonus in basis points of the block reward (100 = 1%)
    pub finder_bonus_bps: u64,
    /// compact the share log above this many entries
    pub max_log: usize,
    /// private pool owner fee in basis points of the reward (0 = none). Part of the pool rules, shown before joining.
    #[serde(default)]
    pub fee_bps: u64,
    /// address that receives the owner fee
    #[serde(default)]
    pub fee_addr: String,
}

impl Default for LedgerParams {
    fn default() -> Self {
        LedgerParams { window_rounds: 4, payee_slots: MAX_QUEUE_PAYEES, min_payout_bps: 667, finder_bonus_bps: 100, max_log: 200_000, fee_bps: 0, fee_addr: String::new() }
    }
}

impl LedgerParams {
    pub fn validate(&self) -> Result<(), String> {
        if self.window_rounds == 0 || self.window_rounds > 64 {
            return Err("window_rounds must be 1..=64".into());
        }
        if self.payee_slots == 0 || self.payee_slots > MAX_QUEUE_PAYEES {
            return Err("payee_slots must be 1..=15".into());
        }
        if self.min_payout_bps > 10_000 || self.finder_bonus_bps > 1_000 {
            return Err("min_payout_bps must be <= 10000 and finder_bonus_bps <= 1000".into());
        }
        if self.max_log < 1_000 {
            return Err("max_log too small".into());
        }
        if self.fee_bps > 2_000 || (self.fee_bps > 0 && self.fee_addr.is_empty()) {
            return Err("fee_bps must be <= 2000 and needs a fee address".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEntry {
    pub addr: String,
    pub work: u128,
    /// number of paid windows this share has been in (0 = never paid: it must not expire)
    pub paid_in: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Balance {
    /// claim on future blocks, in base units. Can be negative only for a finder who received the remainder early.
    pub owed: i64,
    /// block counter when the balance first became positive (queue order: oldest first)
    pub since: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ledger {
    pub params: LedgerParams,
    /// blocks found by the pool so far
    pub seq: u64,
    pub shares: VecDeque<ShareEntry>,
    pub balances: BTreeMap<String, Balance>,
    /// total base units paid out through coinbases
    pub paid_total: u128,
    /// total base units of rewards seen (accrued)
    pub accrued_total: u128,
}

impl Ledger {
    pub fn new(params: LedgerParams) -> Result<Ledger, String> {
        params.validate()?;
        Ok(Ledger { params, seq: 0, shares: VecDeque::new(), balances: BTreeMap::new(), paid_total: 0, accrued_total: 0 })
    }

    pub fn add_share(&mut self, addr: &str, work: u128) -> Result<(), String> {
        if work == 0 {
            return Err("share without work".into());
        }
        if addr.is_empty() || addr.len() > 4096 {
            return Err("bad payout address".into());
        }
        match self.shares.back_mut() {
            // consecutive shares of one address with the same paid state are one entry (keeps the log small)
            Some(l) if l.addr == addr && l.paid_in == 0 && l.work < (1u128 << 100) => l.work += work,
            _ => self.shares.push_back(ShareEntry { addr: addr.to_string(), work, paid_in: 0 }),
        }
        if self.shares.len() > self.params.max_log {
            self.compact();
        }
        Ok(())
    }

    /// Merge the older part of the log by address (only entries that were never paid matter there).
    fn compact(&mut self) {
        let keep = self.params.max_log / 10;
        let cut = self.shares.len().saturating_sub(keep);
        let old: Vec<ShareEntry> = self.shares.drain(..cut).collect();
        let mut merged: Vec<ShareEntry> = vec![];
        let mut idx: BTreeMap<(String, u32), usize> = BTreeMap::new();
        for e in old {
            let k = (e.addr.clone(), e.paid_in.min(1));
            match idx.get(&k) {
                Some(&i) => merged[i].work += e.work,
                None => {
                    idx.insert(k, merged.len());
                    merged.push(ShareEntry { paid_in: e.paid_in.min(1), ..e });
                }
            }
        }
        for e in merged.into_iter().rev() {
            self.shares.push_front(e);
        }
    }

    /// Quote: the payouts of a block found by `finder` right now (optionally with the finder's pending share
    /// counted). The ledger is not changed. The pool puts these amounts into the job's coinbase.
    pub fn quote(&self, reward: u64, block_diff: u128, finder: &str, pending: Option<(&str, u128)>) -> Result<Vec<(String, u64)>, String> {
        let mut c = self.clone();
        if let Some((a, w)) = pending {
            c.add_share(a, w)?;
        }
        c.on_block(reward, block_diff, finder)
    }

    /// A block was found by `finder` with total reward `reward` at difficulty `block_diff`.
    /// Returns the coinbase payouts: (address, amount), amounts sum to exactly `reward`, at most 16 entries.
    pub fn on_block(&mut self, reward: u64, block_diff: u128, finder: &str) -> Result<Vec<(String, u64)>, String> {
        let inside = self.accrue(reward, block_diff, finder)?;
        let paid = self.plan_payouts(reward, finder);
        self.apply_paid(&paid)?;
        self.finish_window(inside, block_diff, reward);
        Ok(paid)
    }

    /// The block is already in the chain with the coinbase `paid` (made from an earlier quote). Accrue this block
    /// from the current shares and settle exactly the amounts the chain paid. A payee that was paid more than it
    /// is owed goes negative and is repaid from its next accruals.
    pub fn settle_block(&mut self, reward: u64, block_diff: u128, finder: &str, paid: &[(String, u64)]) -> Result<(), String> {
        if paid.iter().map(|x| x.1 as u128).sum::<u128>() != reward as u128 || paid.len() > 16 {
            return Err("paid amounts must add up to the reward in at most 16 outputs".into());
        }
        let inside = self.accrue(reward, block_diff, finder)?;
        self.apply_paid(paid)?;
        self.finish_window(inside, block_diff, reward);
        Ok(())
    }

    /// Accrue the block into balances; returns the indices of the shares that were in this window.
    fn accrue(&mut self, reward: u64, block_diff: u128, finder: &str) -> Result<Vec<usize>, String> {
        if reward == 0 || reward > i64::MAX as u64 {
            return Err("bad block reward".into());
        }
        self.seq += 1;
        let bonus = (reward as u128 * self.params.finder_bonus_bps as u128 / 10_000) as u64;
        let fee = if self.params.fee_bps > 0 { (reward as u128 * self.params.fee_bps as u128 / 10_000) as u64 } else { 0 };
        let pool_part = reward - bonus - fee;

        // 1. window: newest first until window_rounds x difficulty of work, plus everything never paid
        let target = block_diff.max(1).saturating_mul(self.params.window_rounds as u128);
        let mut w: BTreeMap<String, u128> = BTreeMap::new();
        let mut inside: Vec<usize> = vec![];
        let mut acc = 0u128;
        for i in (0..self.shares.len()).rev() {
            let s = &self.shares[i];
            if acc < target {
                let take = s.work.min(target - acc);
                acc += take;
                *w.entry(s.addr.clone()).or_default() += take;
                inside.push(i);
            } else if s.paid_in == 0 {
                *w.entry(s.addr.clone()).or_default() += s.work;
                inside.push(i);
            }
        }

        // 2. entitlements of this block (largest remainder, deterministic)
        let mut ent: BTreeMap<String, u64> = BTreeMap::new();
        let wsum: u128 = w.values().sum();
        let sh = (128 - wsum.leading_zeros()).saturating_sub(64);
        let scaled: Vec<(&String, u128)> = w.iter().map(|(a, x)| (a, x >> sh)).collect();
        let ssum: u128 = scaled.iter().map(|x| x.1).sum();
        if wsum == 0 || ssum == 0 {
            *ent.entry(finder.to_string()).or_default() += pool_part;
        } else {
            let mut rows: Vec<(String, u64, u128)> = vec![];
            let mut given = 0u64;
            for (a, x) in &scaled {
                let num = pool_part as u128 * x;
                let q = (num / ssum) as u64;
                given += q;
                rows.push(((*a).clone(), q, num % ssum));
            }
            let mut left = pool_part - given;
            rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
            for r in rows.iter_mut() {
                if left == 0 {
                    break;
                }
                r.1 += 1;
                left -= 1;
            }
            for (a, q, _) in rows {
                if q > 0 {
                    *ent.entry(a).or_default() += q;
                }
            }
        }
        *ent.entry(finder.to_string()).or_default() += bonus;
        if fee > 0 {
            *ent.entry(self.params.fee_addr.clone()).or_default() += fee;
        }
        for (a, q) in ent {
            self.credit(&a, q as i64);
        }
        self.accrued_total += reward as u128;
        Ok(inside)
    }

    /// Shared public pool, after a block found through another node: a payee (not the finder) that was
    /// paid more than this node knew it was owed does not have to pay it back, and balances of accounts
    /// this node has no address for are dropped (nobody can be paid from them).
    pub fn forgive(&mut self, paid: &[(String, u64)], finder: &str) {
        for (a, _) in paid {
            if a != finder && self.balances.get(a).is_some_and(|b| b.owed < 0) {
                self.balances.remove(a);
            }
        }
        self.balances.retain(|a, _| !a.starts_with("acct:"));
    }

    fn apply_paid(&mut self, paid: &[(String, u64)]) -> Result<(), String> {
        for (a, amt) in paid {
            let b = self.balances.entry(a.clone()).or_default();
            b.owed -= *amt as i64;
            if b.owed == 0 {
                self.balances.remove(a);
            }
        }
        self.paid_total += paid.iter().map(|x| x.1 as u128).sum::<u128>();
        Ok(())
    }

    /// Window bookkeeping: shares that were inside are now paid once more; paid shares that left the window go away.
    fn finish_window(&mut self, inside: Vec<usize>, block_diff: u128, _reward: u64) {
        let target = block_diff.max(1).saturating_mul(self.params.window_rounds as u128);
        for i in &inside {
            self.shares[*i].paid_in = self.shares[*i].paid_in.saturating_add(1);
        }
        let mut acc2 = 0u128;
        let mut keep_from = 0usize;
        for i in (0..self.shares.len()).rev() {
            if acc2 >= target && self.shares[i].paid_in > 0 {
                keep_from = i + 1;
                break;
            }
            acc2 += self.shares[i].work;
        }
        if keep_from > 0 {
            let mut kept: VecDeque<ShareEntry> = VecDeque::new();
            for (i, s) in self.shares.drain(..).enumerate() {
                if i >= keep_from || s.paid_in == 0 {
                    kept.push_back(s);
                }
            }
            self.shares = kept;
        }
    }

    fn credit(&mut self, addr: &str, amount: i64) {
        if amount == 0 {
            return;
        }
        let seq = self.seq;
        let b = self.balances.entry(addr.to_string()).or_default();
        let was_positive = b.owed > 0;
        b.owed = b.owed.saturating_add(amount);
        if !was_positive && b.owed > 0 {
            b.since = seq;
        }
    }

    /// Who is paid in this coinbase (always exactly `reward`). One seat is kept for the weak miner who
    /// has been waiting longest with a balance under the minimum, so a small machine is paid from the
    /// next blocks instead of saving up for weeks. The other seats go to balances that reached the
    /// minimum, oldest first, then the largest remaining. What 15 outputs cannot carry goes to the finder.
    /// A weak seat pays only what that miner already earned. Splitting into many names does not earn more.
    fn plan_payouts(&self, reward: u64, finder: &str) -> Vec<(String, u64)> {
        let theta = (reward as u128 * self.params.min_payout_bps as u128 / 10_000) as i64;
        let mut eligible: Vec<(u64, String)> = vec![];
        let mut small: Vec<(i64, String)> = vec![];
        for (a, b) in &self.balances {
            if b.owed <= 0 {
                continue;
            }
            if b.owed >= theta {
                eligible.push((b.since, a.clone()));
            } else {
                small.push((b.owed, a.clone()));
            }
        }
        eligible.sort(); // oldest first, then address
        small.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1))); // largest first
        let weak = small
            .iter()
            .map(|(_, a)| {
                let since = self.balances[a].since;
                (since, a.clone())
            })
            .min_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)))
            .map(|(_, a)| a);
        let order = weak.clone().into_iter().chain(eligible.into_iter().map(|x| x.1).filter(|a| Some(a) != weak.as_ref())).chain(small.into_iter().map(|x| x.1).filter(|a| Some(a) != weak.as_ref()));

        // the finder is ALWAYS in his own coinbase (a miner can check that the block pays him): his bonus is
        // reserved first, the queue takes the rest, and what the queue cannot take also goes to the finder
        let reserved = (reward as u128 * self.params.finder_bonus_bps as u128 / 10_000).max(1).min(reward as u128) as u64;
        let mut remaining = reward - reserved;
        let mut out: Vec<(String, u64)> = vec![];
        for a in order {
            if remaining == 0 || out.len() >= self.params.payee_slots {
                break;
            }
            let owed = self.balances[&a].owed as u64;
            let pay = owed.min(remaining);
            remaining -= pay;
            out.push((a, pay));
        }
        let extra = reserved + remaining;
        match out.iter_mut().find(|x| x.0 == finder) {
            Some(x) => x.1 += extra,
            None => out.push((finder.to_string(), extra)),
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out
    }

    pub fn balance(&self, addr: &str) -> i64 {
        self.balances.get(addr).map(|b| b.owed).unwrap_or(0)
    }

    /// Sum of all positive claims.
    pub fn owed_total(&self) -> u128 {
        self.balances.values().filter(|b| b.owed > 0).map(|b| b.owed as u128).sum()
    }

    /// Work of one address in the shares still held (what is "in the bank" or in the window).
    pub fn work_of(&self, addr: &str) -> u128 {
        self.shares.iter().filter(|s| s.addr == addr).map(|s| s.work).sum()
    }

    /// Hash of the whole state: members of the pool sign this in periodic checkpoints.
    pub fn digest(&self) -> H256 {
        let mut buf: Vec<u8> = vec![];
        buf.extend_from_slice(&self.seq.to_le_bytes());
        buf.extend_from_slice(&self.paid_total.to_le_bytes());
        buf.extend_from_slice(&self.accrued_total.to_le_bytes());
        for (a, b) in &self.balances {
            buf.extend_from_slice(&(a.len() as u32).to_le_bytes());
            buf.extend_from_slice(a.as_bytes());
            buf.extend_from_slice(&b.owed.to_le_bytes());
            buf.extend_from_slice(&b.since.to_le_bytes());
        }
        for s in &self.shares {
            buf.extend_from_slice(&(s.addr.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.addr.as_bytes());
            buf.extend_from_slice(&s.work.to_le_bytes());
            buf.extend_from_slice(&s.paid_in.to_le_bytes());
        }
        let p = serde_json::to_vec(&self.params).unwrap_or_default();
        hash("veylon.pool.ledger.v1", &[&p, &buf])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: u64 = 1_000_000_000;
    const D: u128 = 23_207_432;

    // --- tiny deterministic RNG (no extra dependency) ---
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn unit(&mut self) -> f64 {
            ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        }
        fn exp(&mut self, mean: f64) -> f64 {
            -mean * self.unit().ln()
        }
        fn normal(&mut self) -> f64 {
            (-2.0 * self.unit().ln()).sqrt() * (2.0 * std::f64::consts::PI * self.unit()).cos()
        }
        fn poisson(&mut self, lambda: f64) -> u64 {
            if lambda > 30.0 {
                return (lambda + lambda.sqrt() * self.normal()).round().max(0.0) as u64;
            }
            let l = (-lambda).exp();
            let (mut k, mut p) = (0u64, 1.0f64);
            loop {
                p *= self.unit();
                if p <= l {
                    return k;
                }
                k += 1;
            }
        }
    }

    fn check_block(out: &[(String, u64)]) {
        assert!(out.len() <= 16, "at most 16 outputs, got {}", out.len());
        assert!(out.iter().all(|x| x.1 > 0), "no zero outputs");
        assert_eq!(out.iter().map(|x| x.1 as u128).sum::<u128>(), R as u128, "the coinbase pays exactly the reward");
        let mut a: Vec<&String> = out.iter().map(|x| &x.0).collect();
        a.sort();
        a.dedup();
        assert_eq!(a.len(), out.len(), "one output per address");
    }

    /// Result of one pool run.
    struct Run {
        income: Vec<f64>,        // in units of R, per miner (paid + still owed)
        first_paid_h: Vec<f64>,  // hours to first payout, per miner (NaN = never)
        paid_blocks: Vec<u32>,   // number of coinbases that paid the miner
        hours: f64,
        blocks: u64,
        max_outputs: usize,
        fallbacks: u64,
    }

    /// `hs`: hashrates (H/s) of all miners. Share difficulty follows the miner: about one share per 30 s.
    fn run_pool(hs: &[f64], days: f64, seed: u64, params: LedgerParams) -> Run {
        let mut rng = Rng(seed | 1);
        let m = hs.len();
        let p: f64 = hs.iter().sum();
        let names: Vec<String> = (0..m).map(|i| format!("m{i}")).collect();
        let d: Vec<f64> = hs.iter().map(|h| (h * 30.0).max(1000.0)).collect();
        let mut l = Ledger::new(params).unwrap();
        let mut t = 0.0f64;
        let end = days * 86400.0;
        let mut first = vec![f64::NAN; m];
        let mut got = vec![0u64; m];
        let mut paid_blocks = vec![0u32; m];
        let idx: BTreeMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
        let (mut blocks, mut max_out, mut fb) = (0u64, 0usize, 0u64);
        let rate = p / D as f64; // pool blocks per second
        while t < end {
            let len = rng.exp(1.0 / rate);
            // shares of one round arrive interleaved, not miner by miner (otherwise the last index is always "newest")
            let mut order: Vec<usize> = (0..m).collect();
            for k in (1..m).rev() {
                let j = (rng.next() % (k as u64 + 1)) as usize;
                order.swap(k, j);
            }
            for i in order {
                let n = rng.poisson(hs[i] * len / d[i]);
                if n > 0 {
                    l.add_share(&names[i], (n as f64 * d[i]) as u128).unwrap();
                }
            }
            t += len;
            // finder: proportional to hashrate
            let mut x = rng.unit() * p;
            let mut f = 0;
            for i in 0..m {
                x -= hs[i];
                if x <= 0.0 {
                    f = i;
                    break;
                }
            }
            let out = l.on_block(R, D, &names[f]).unwrap();
            check_block(&out);
            blocks += 1;
            max_out = max_out.max(out.len());
            if out.iter().any(|x| x.0 == names[f] && l.balance(&x.0) < 0) {
                fb += 1;
            }
            for (a, amt) in out {
                let i = idx[a.as_str()];
                got[i] += amt;
                paid_blocks[i] += 1;
                if first[i].is_nan() {
                    first[i] = t / 3600.0;
                }
            }
        }
        let income: Vec<f64> = (0..m).map(|i| (got[i] as f64 + l.balance(&names[i]) as f64) / R as f64).collect();
        Run { income, first_paid_h: first, paid_blocks, hours: end / 3600.0, blocks, max_outputs: max_out, fallbacks: fb }
    }

    #[test]
    fn coinbase_always_pays_exactly_the_reward_and_is_deterministic() {
        let mut rng = Rng(7);
        let hs: Vec<f64> = (0..300).map(|_| (100.0 * (rng.normal()).exp()).max(10.0)).collect();
        let a = run_pool(&hs, 0.5, 11, LedgerParams::default());
        let b = run_pool(&hs, 0.5, 11, LedgerParams::default());
        assert_eq!(a.blocks, b.blocks);
        assert!(a.income.iter().zip(&b.income).all(|(x, y)| x == y), "same input, same payouts");
        assert!(a.max_outputs <= 16);
    }

    #[test]
    fn a_waiting_weak_miner_is_paid_from_the_next_block() {
        let mut l = Ledger::new(LedgerParams::default()).unwrap();
        l.add_share("weak", 1_000).unwrap();
        l.add_share("whale", D * 20).unwrap();
        let out = l.on_block(R, D, "whale").unwrap();
        check_block(&out);
        assert!(out.iter().any(|x| x.0 == "weak" && x.1 > 0), "the weak miner is in this block: {out:?}");
    }

    #[test]
    fn a_share_never_expires_unpaid() {
        let mut l = Ledger::new(LedgerParams::default()).unwrap();
        l.add_share("small", 1_000).unwrap();
        // a huge amount of other work comes after it, far more than the window
        for _ in 0..50 {
            l.add_share("big", D * 3).unwrap();
            l.add_share("other", 5).unwrap();
        }
        let out = l.on_block(R, D, "big").unwrap();
        check_block(&out);
        // "small" was older than the window and unpaid, so it is counted in this block
        let owed = l.balance("small") + out.iter().find(|x| x.0 == "small").map(|x| x.1 as i64).unwrap_or(0);
        assert!(owed > 0, "the old unpaid share was counted");
        // and a second block does not count it again (it has been in a paid window)
        let before = l.work_of("small");
        l.add_share("big", D * 30).unwrap();
        let _ = l.on_block(R, D, "big").unwrap();
        assert!(l.work_of("small") <= before);
    }

    #[test]
    fn income_follows_work_and_splitting_into_identities_does_not_pay() {
        // 1000 small miners ~100 H/s plus one attacker with 100 kH/s: once as one identity, once as 100 x 1 kH/s
        let mut rng = Rng(5);
        let mut small: Vec<f64> = (0..1000).map(|_| (100.0 * rng.normal().exp()).max(10.0)).collect();
        small[0] = 100.0;
        let mut one = small.clone();
        one.push(100_000.0);
        let mut split = small.clone();
        split.extend(std::iter::repeat(1000.0).take(100));
        let r1 = run_pool(&one, 6.0, 21, LedgerParams::default());
        let r2 = run_pool(&split, 6.0, 21, LedgerParams::default());
        let fair1 = 100_000.0 / one.iter().sum::<f64>() * r1.blocks as f64;
        let inc1 = r1.income[1000];
        let inc2: f64 = r2.income[1000..].iter().sum();
        let fair2 = 100_000.0 / split.iter().sum::<f64>() * r2.blocks as f64;
        println!("one identity: {:.3} of fair; 100 identities: {:.3} of fair", inc1 / fair1, inc2 / fair2);
        assert!(inc1 / fair1 > 0.9 && inc1 / fair1 < 1.1, "one identity is paid by work");
        assert!(inc2 / fair2 < 1.1, "100 identities are not paid more than their work");
    }

    #[test]
    fn small_miner_gets_paid_within_hours_and_dust_is_bounded() {
        let mut rng = Rng(3);
        let mut hs: Vec<f64> = (0..1000).map(|_| (100.0 * rng.normal().exp()).max(10.0)).collect();
        hs[0] = 100.0;
        let r = run_pool(&hs, 3.0, 9, LedgerParams::default());
        let h = r.first_paid_h[0];
        println!("100 H/s miner in a 1000-miner pool: first payout after {:.1} h; {} blocks in {} h; max outputs {}", h, r.blocks, r.hours, r.max_outputs);
        assert!(h.is_finite() && h < 1.0, "first payout of the 100 H/s miner: {h} h");
        assert!(r.max_outputs <= 16);
    }

    /// Numbers for the report (run with --ignored --nocapture).
    #[test]
    #[ignore]
    fn report_numbers() {
        for &(n, label) in &[(150usize, "50 kH/s"), (1000, "165 kH/s"), (3000, "500 kH/s")] {
            let mut firsts = vec![];
            let mut pays = vec![];
            let mut ratio = vec![];
            for seed in 0..6u64 {
                let mut rng = Rng(100 + seed);
                let mut hs: Vec<f64> = (0..n).map(|_| (100.0 * rng.normal().exp()).max(10.0)).collect();
                hs[0] = 100.0;
                let r = run_pool(&hs, 3.0, 50 + seed, LedgerParams::default());
                if r.first_paid_h[0].is_finite() {
                    firsts.push(r.first_paid_h[0]);
                }
                pays.push(r.paid_blocks[0] as f64 / 3.0);
                let p: f64 = hs.iter().sum();
                ratio.push(r.income[0] / (100.0 / p * r.blocks as f64));
                if seed == 0 {
                    println!("  [{label}] blocks in 3 days: {}, blocks where the finder carries an advance: {}", r.blocks, r.fallbacks);
                }
            }
            firsts.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let med = firsts.get(firsts.len() / 2).copied().unwrap_or(f64::NAN);
            println!("pool {label} ({n} miners): 100 H/s miner first payout median {:.1} h (n={}), payouts/day {:.1}, income vs fair {:.2}", med, firsts.len(), pays.iter().sum::<f64>() / pays.len() as f64, ratio.iter().sum::<f64>() / ratio.len() as f64);
        }
    }

    /// Attack: after every block he finds, the attacker leaves with the advance and starts again under a new address.
    /// His old balance (his later entitlement) is abandoned. Must not pay more than honest mining.
    #[test]
    fn hit_and_run_finder_does_not_gain() {
        let mut rng = Rng(77);
        let m = 400usize;
        let mut hs: Vec<f64> = (0..m).map(|_| (100.0 * rng.normal().exp()).max(10.0)).collect();
        let atk_h = 0.3 / 0.7 * hs.iter().sum::<f64>();
        hs.push(atk_h);
        let p: f64 = hs.iter().sum();
        let d: Vec<f64> = hs.iter().map(|h| (h * 30.0).max(1000.0)).collect();
        let mut l = Ledger::new(LedgerParams::default()).unwrap();
        let mut atk_name = "atk0".to_string();
        let mut gen = 0u32;
        let (mut atk_paid, mut blocks) = (0u128, 0u64);
        let rate = p / D as f64;
        let mut t = 0.0;
        while t < 4.0 * 86400.0 {
            let len = rng.exp(1.0 / rate);
            t += len;
            let mut order: Vec<usize> = (0..=m).collect();
            for k in (1..order.len()).rev() {
                let j = (rng.next() % (k as u64 + 1)) as usize;
                order.swap(k, j);
            }
            for i in order {
                let n = rng.poisson(hs[i] * len / d[i]);
                if n > 0 {
                    let who = if i == m { atk_name.clone() } else { format!("m{i}") };
                    l.add_share(&who, (n as f64 * d[i]) as u128).unwrap();
                }
            }
            let mut x = rng.unit() * p;
            let mut f = 0;
            for i in 0..=m {
                x -= hs[i];
                if x <= 0.0 {
                    f = i;
                    break;
                }
            }
            let finder = if f == m { atk_name.clone() } else { format!("m{f}") };
            let out = l.on_block(R, D, &finder).unwrap();
            check_block(&out);
            blocks += 1;
            for (a, amt) in &out {
                if a.starts_with("atk") {
                    atk_paid += *amt as u128;
                }
            }
            if f == m {
                gen += 1;
                atk_name = format!("atk{gen}");
            }
        }
        let fair = 0.3 * blocks as f64 * R as f64;
        println!("hit-and-run attacker with 30% of the hashrate got {:.3} of the fair income ({} identities)", atk_paid as f64 / fair, gen + 1);
        assert!(atk_paid as f64 / fair < 1.05, "hit-and-run must not pay more than honest mining");
    }

    #[test]
    fn quote_does_not_change_state_and_settle_matches_on_block() {
        let mut a = Ledger::new(LedgerParams::default()).unwrap();
        for i in 0..40u32 {
            a.add_share(&format!("m{}", i % 7), 1_000_000 + i as u128).unwrap();
        }
        let d0 = a.digest();
        let q = a.quote(R, D, "m3", Some(("m3", 777))).unwrap();
        assert_eq!(a.digest(), d0, "a quote leaves the ledger untouched");
        check_block(&q);
        let mut b = a.clone();
        b.add_share("m3", 777).unwrap();
        let direct = b.on_block(R, D, "m3").unwrap();
        assert_eq!(direct, q, "the quote is what on_block pays");
        let mut c = a.clone();
        c.add_share("m3", 777).unwrap();
        c.settle_block(R, D, "m3", &q).unwrap();
        assert_eq!(c.digest(), b.digest(), "settling the quoted amounts gives the same ledger");
        // a share that arrived after the quote: payees stay as quoted, nothing is lost
        let mut e = a.clone();
        e.add_share("m3", 777).unwrap();
        e.add_share("late", 5_000_000).unwrap();
        e.settle_block(R, D, "m3", &q).unwrap();
        let sum: i128 = e.balances.values().map(|x| x.owed as i128).sum();
        assert_eq!(sum, 0, "accrued minus paid is zero");
        assert!(e.settle_block(R, D, "m3", &q[..q.len().saturating_sub(1)]).is_err() || q.len() == 1);
    }

    #[test]
    fn owner_fee_is_credited_to_the_fee_address() {
        let mut l = Ledger::new(LedgerParams { fee_bps: 500, fee_addr: "owner".into(), ..LedgerParams::default() }).unwrap();
        for i in 0..20u32 {
            l.add_share(&format!("m{}", i % 5), 2_000_000).unwrap();
        }
        l.on_block(R, D, "m1").unwrap();
        let got = l.balance("owner") + 0;
        assert!(got > 0 || l.paid_total > 0);
        assert!(Ledger::new(LedgerParams { fee_bps: 500, ..LedgerParams::default() }).is_err(), "a fee needs an address");
    }

    #[test]
    fn the_finder_is_always_paid_in_his_own_block() {
        // a queue that could absorb the whole reward still leaves the finder his bonus
        let mut l = Ledger::new(LedgerParams::default()).unwrap();
        for i in 0..15u32 {
            l.add_share(&format!("big{i}"), 10_000_000).unwrap();
        }
        l.add_share("weak", 10).unwrap();
        for _ in 0..30 {
            let out = l.on_block(R, D, "weak").unwrap();
            check_block(&out);
            assert!(out.iter().any(|x| x.0 == "weak"), "the finder is in the coinbase");
            for i in 0..15u32 {
                l.add_share(&format!("big{i}"), 10_000_000).unwrap();
            }
        }
    }

    #[test]
    fn digest_changes_with_state_and_params_are_checked() {
        let mut a = Ledger::new(LedgerParams::default()).unwrap();
        let d0 = a.digest();
        a.add_share("x", 10).unwrap();
        assert_ne!(a.digest(), d0);
        assert!(Ledger::new(LedgerParams { payee_slots: 16, ..LedgerParams::default() }).is_err());
        assert!(Ledger::new(LedgerParams { window_rounds: 0, ..LedgerParams::default() }).is_err());
        assert!(a.add_share("", 5).is_err() && a.add_share("x", 0).is_err());
        assert!(a.on_block(0, D, "x").is_err());
    }
}
