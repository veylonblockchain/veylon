//! Chained (pipelined) HotStuff-style BFT with ML-DSA-65 signed proposals and votes.
//!
//! Implemented: leader rotation, proposal validation, signed votes, stake-weighted QC
//! formation and verification, the chained-HotStuff lock rule (2-chain) and commit rule
//! (3-chain of direct parents), equivocation detection (double votes -> evidence).
//! Simplified / TODO (see docs/IMPLEMENTATION_PLAN.md M2):
//!  * pacemaker: timeouts are driven by the node's driver loop; no signed timeout
//!    certificates (TCs) / NewView messages yet;
//!  * validator set is fixed at genesis (no epoch reconfiguration);
//!  * no block sync protocol for lagging replicas (followers poll committed blocks).
use veylon_crypto::hash::{H256, ZERO};
use veylon_crypto::mldsa::{verify, SigningKey};
use veylon_types::*;
use std::collections::{BTreeMap, HashMap, HashSet};

/// One epoch's active validator set. `members[i]` is the global validator index
/// (as used in votes and block proposers); `pks[i]`/`powers[i]` belong to it.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatorSet {
    pub members: Vec<u32>,
    pub pks: Vec<Vec<u8>>,
    pub powers: Vec<u64>,
}

impl ValidatorSet {
    pub fn from_genesis(g: &Genesis) -> Self {
        ValidatorSet {
            members: (0..g.validators.len() as u32).collect(),
            pks: g.validators.iter().map(|v| v.pk.clone()).collect(),
            powers: g.validators.iter().map(|v| v.self_stake.max(1)).collect(),
        }
    }
    pub fn position(&self, global: u32) -> Option<usize> {
        self.members.iter().position(|m| *m == global)
    }
    pub fn len(&self) -> usize {
        self.pks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pks.is_empty()
    }
    pub fn total(&self) -> u64 {
        self.powers.iter().sum()
    }
    /// Strictly more than 2/3 of total voting power.
    pub fn quorum(&self) -> u64 {
        self.total() * 2 / 3 + 1
    }
    /// Round-robin leader (global validator index) for a view.
    pub fn leader(&self, view: u64) -> u32 {
        self.members[(view % self.members.len() as u64) as usize]
    }
}

pub fn verify_qc(qc: &QC, set: &ValidatorSet, chain_id: &str, genesis_hash: &H256) -> Result<(), String> {
    if qc.view == 0 {
        return if &qc.block_hash == genesis_hash && qc.votes.is_empty() { Ok(()) } else { Err("bad genesis QC".into()) };
    }
    let msg = vote_msg(chain_id, qc.view, &qc.block_hash);
    let mut seen = HashSet::new();
    let mut power = 0u64;
    for v in &qc.votes {
        let pos = set.position(v.voter).ok_or("QC: voter not in active set")?;
        if !seen.insert(v.voter) {
            return Err("QC: duplicate voter".into());
        }
        if !verify(&set.pks[pos], &msg, &v.sig) {
            return Err(format!("QC: bad signature from validator {}", v.voter));
        }
        power += set.powers[pos];
    }
    if power < set.quorum() {
        return Err(format!("QC: insufficient power {power} < {}", set.quorum()));
    }
    Ok(())
}

pub fn sign_vote(key: &SigningKey, chain_id: &str, view: u64, block_hash: H256, voter: u32) -> Vote {
    Vote { view, block_hash, voter, sig: key.sign(&vote_msg(chain_id, view, &block_hash)) }
}

/// Stateless checks a follower (non-validator full node) applies to a committed block.
/// `set` = active set for `b.header.height`, `parent_set` = active set for height-1.
pub fn verify_block_signatures(
    b: &Block,
    set: &ValidatorSet,
    parent_set: &ValidatorSet,
    chain_id: &str,
    genesis_hash: &H256,
) -> Result<(), String> {
    if b.header.chain_id != chain_id {
        return Err("wrong chain id".into());
    }
    if b.header.protocol_version > SUPPORTED_PROTOCOL_VERSION {
        return Err(format!(
            "UPGRADE REQUIRED: block uses protocol v{} but this binary supports up to v{}",
            b.header.protocol_version, SUPPORTED_PROTOCOL_VERSION
        ));
    }
    if b.header.proposer != set.leader(b.header.view) {
        return Err("proposer is not the leader of this view".into());
    }
    let pos = set.position(b.header.proposer).ok_or("proposer not in set")?;
    if !verify(&set.pks[pos], &b.header.hash(), &b.proposer_sig) {
        return Err("bad proposer signature".into());
    }
    verify_qc(&b.header.justify, parent_set, chain_id, genesis_hash)?;
    if b.header.parent != b.header.justify.block_hash {
        return Err("parent must equal justify.block_hash".into());
    }
    if b.header.tx_root != tx_root(&b.txs) {
        return Err("tx_root mismatch".into());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct Meta {
    parent: H256,
    height: u64,
    view: u64,
    justify_hash: H256,
}

pub struct Replica {
    /// Global validator index if this node is a validator.
    pub idx: Option<u32>,
    key: Option<SigningKey>,
    /// epoch -> set (fed by the node from committed state)
    pub sets: BTreeMap<u64, ValidatorSet>,
    pub epoch_length: u64,
    pub chain_id: String,
    pub genesis_hash: H256,
    metas: HashMap<H256, Meta>,
    blocks: HashMap<H256, Block>,
    pub high_qc: QC,
    pub locked_hash: H256,
    pub locked_view: u64,
    pub last_voted_view: u64,
    pub committed_hash: H256,
    pub committed_height: u64,
    votes: HashMap<(u64, H256), BTreeMap<u32, Vec<u8>>>,
    formed: HashSet<(u64, H256)>,
    seen_votes: HashMap<(u32, u64), Vote>,
    pub evidence: Vec<(Vote, Vote)>,
}

impl Replica {
    pub fn new(
        idx: Option<u32>,
        key: Option<SigningKey>,
        genesis_set: ValidatorSet,
        epoch_length: u64,
        chain_id: String,
        genesis_hash: H256,
    ) -> Self {
        let mut sets = BTreeMap::new();
        sets.insert(0, genesis_set.clone());
        sets.insert(1, genesis_set);
        let mut metas = HashMap::new();
        metas.insert(genesis_hash, Meta { parent: ZERO, height: 0, view: 0, justify_hash: genesis_hash });
        Replica {
            idx,
            key,
            sets,
            epoch_length,
            chain_id,
            genesis_hash,
            metas,
            blocks: HashMap::new(),
            high_qc: QC::genesis(genesis_hash),
            locked_hash: genesis_hash,
            locked_view: 0,
            last_voted_view: 0,
            committed_hash: genesis_hash,
            committed_height: 0,
            votes: HashMap::new(),
            formed: HashSet::new(),
            seen_votes: HashMap::new(),
            evidence: vec![],
        }
    }

    pub fn set_for_height(&self, h: u64) -> &ValidatorSet {
        let e = h / self.epoch_length;
        self.sets.range(..=e).next_back().map(|x| x.1).expect("genesis set")
    }

    pub fn has_block(&self, h: &H256) -> bool {
        self.metas.contains_key(h)
    }

    pub fn get_block(&self, h: &H256) -> Option<&Block> {
        self.blocks.get(h)
    }

    /// Drop full blocks, votes and equivocation-tracking older than `keep` heights/views behind the
    /// committed tip / high QC (block metadata is kept: ~80 bytes per block). Committed blocks are
    /// stored by the node's block store.
    pub fn prune(&mut self, keep: u64) {
        let min_h = self.committed_height.saturating_sub(keep);
        let ch = self.committed_hash;
        self.blocks.retain(|h, b| b.header.height >= min_h || *h == ch);
        let min_view = self.high_qc.view.saturating_sub(keep);
        self.votes.retain(|(v, _), _| *v >= min_view);
        self.formed.retain(|(v, _)| *v >= min_view);
        self.seen_votes.retain(|(_, v), _| *v >= min_view);
    }

    pub fn set_key(&mut self, idx: u32, key: SigningKey) {
        self.idx = Some(idx);
        self.key = Some(key);
    }

    pub fn is_validator(&self) -> bool {
        self.key.is_some()
    }

    /// Height the next proposal (on top of high_qc) will have.
    pub fn next_height(&self) -> u64 {
        self.metas[&self.high_qc.block_hash].height + 1
    }

    /// Am I the leader of `view` for the next height?
    pub fn is_leader(&self, view: u64) -> bool {
        match self.idx {
            Some(i) => self.set_for_height(self.next_height()).leader(view) == i,
            None => false,
        }
    }

    /// Adopt a QC learned from a NewView message (must reference a known block).
    pub fn update_high_qc(&mut self, qc: &QC) -> Result<(), String> {
        if qc.view <= self.high_qc.view {
            return Ok(());
        }
        let h = self.metas.get(&qc.block_hash).ok_or("unknown block")?.height;
        verify_qc(qc, self.set_for_height(h), &self.chain_id, &self.genesis_hash)?;
        self.high_qc = qc.clone();
        Ok(())
    }

    pub fn height_of(&self, h: &H256) -> Option<u64> {
        self.metas.get(h).map(|m| m.height)
    }

    pub fn propose(&self, view: u64, protocol_version: u32, txs: Vec<Tx>, timestamp_ms: u64) -> Option<Block> {
        let key = self.key.as_ref()?;
        let parent = self.high_qc.block_hash;
        let height = self.metas[&parent].height + 1;
        let header = BlockHeader {
            chain_id: self.chain_id.clone(),
            protocol_version,
            height,
            view,
            parent,
            justify: self.high_qc.clone(),
            proposer: self.idx?,
            tx_root: tx_root(&txs),
            timestamp_ms,
        };
        let proposer_sig = key.sign(&header.hash());
        Some(Block { header, txs, proposer_sig })
    }

    /// Blocks after the last committed block up to and including `tip`, oldest first.
    pub fn uncommitted_chain(&self, tip: &H256) -> Vec<Block> {
        let mut out = vec![];
        let mut cur = *tip;
        while cur != self.committed_hash {
            match self.blocks.get(&cur) {
                Some(b) => {
                    out.push(b.clone());
                    cur = b.header.parent;
                }
                None => break,
            }
        }
        out.reverse();
        out
    }

    fn extends(&self, from: &H256, ancestor: &H256) -> bool {
        let target_h = match self.metas.get(ancestor) {
            Some(m) => m.height,
            None => return false,
        };
        let mut cur = *from;
        loop {
            if &cur == ancestor {
                return true;
            }
            match self.metas.get(&cur) {
                Some(m) if m.height > target_h => cur = m.parent,
                _ => return false,
            }
        }
    }

    /// Process a proposal: validate structure/signatures, update high QC, lock and commit.
    /// Returns newly committed blocks (oldest first). Voting is a separate step (`vote`)
    /// so the caller can execute committed blocks before validating the proposal's txs.
    pub fn on_proposal(&mut self, b: &Block) -> Result<Vec<Block>, String> {
        let h = b.hash();
        if self.metas.contains_key(&h) {
            return Err("duplicate proposal".into());
        }
        let parent = self.metas.get(&b.header.parent).ok_or("unknown parent")?.clone();
        verify_block_signatures(
            b,
            self.set_for_height(b.header.height),
            self.set_for_height(parent.height),
            &self.chain_id,
            &self.genesis_hash,
        )?;
        if b.header.height != parent.height + 1 {
            return Err("bad height".into());
        }
        if b.header.view <= b.header.justify.view {
            return Err("view must exceed justify view".into());
        }
        self.metas.insert(h, Meta { parent: b.header.parent, height: b.header.height, view: b.header.view, justify_hash: b.header.justify.block_hash });
        self.blocks.insert(h, b.clone());
        if b.header.justify.view > self.high_qc.view {
            self.high_qc = b.header.justify.clone();
        }
        // chained HotStuff: b2 = justify.node, b1 = b2.justify.node, b0 = b1.justify.node
        let b2h = b.header.justify.block_hash;
        let b2 = self.metas[&b2h].clone();
        let b1h = b2.justify_hash;
        let b1 = self.metas[&b1h].clone();
        if b1.view > self.locked_view || (b1.view == 0 && self.locked_view == 0) {
            self.locked_hash = b1h;
            self.locked_view = b1.view;
        }
        let b0h = b1.justify_hash;
        let mut committed = vec![];
        if b2h != self.genesis_hash && b1h != self.genesis_hash && b2.parent == b1h && b1.parent == b0h {
            let b0_height = self.metas[&b0h].height;
            if b0_height > self.committed_height {
                if !self.extends(&b0h, &self.committed_hash) {
                    return Err("SAFETY VIOLATION: commit does not extend committed chain".into());
                }
                committed = self.uncommitted_chain(&b0h);
                self.committed_hash = b0h;
                self.committed_height = b0_height;
            }
        }
        Ok(committed)
    }

    /// Safety rule + sign. Call only after the caller validated the block's transactions.
    pub fn vote(&mut self, b: &Block) -> Option<Vote> {
        let h = b.hash();
        if b.header.view <= self.last_voted_view {
            return None;
        }
        let safe = self.extends(&h, &self.locked_hash) || b.header.justify.view > self.locked_view;
        if !safe {
            return None;
        }
        let idx = self.idx?;
        self.set_for_height(b.header.height).position(idx)?;
        let key = self.key.as_ref()?;
        self.last_voted_view = b.header.view;
        Some(sign_vote(key, &self.chain_id, b.header.view, h, idx))
    }

    /// Collect a vote (as the next leader). Returns a QC once quorum is reached.
    /// Returns None if the block is unknown (caller may retry after receiving it).
    pub fn on_vote(&mut self, v: &Vote) -> Option<QC> {
        let height = self.metas.get(&v.block_hash)?.height;
        let set = self.set_for_height(height).clone();
        let pos = set.position(v.voter)?;
        if !verify(&set.pks[pos], &vote_msg(&self.chain_id, v.view, &v.block_hash), &v.sig) {
            return None;
        }
        if let Some(prev) = self.seen_votes.get(&(v.voter, v.view)) {
            if prev.block_hash != v.block_hash {
                self.evidence.push((prev.clone(), v.clone()));
            }
            return None;
        }
        self.seen_votes.insert((v.voter, v.view), v.clone());
        let key = (v.view, v.block_hash);
        let entry = self.votes.entry(key).or_default();
        entry.insert(v.voter, v.sig.clone());
        let power: u64 = entry.keys().filter_map(|i| set.position(*i)).map(|p| set.powers[p]).sum();
        if power >= set.quorum() && !self.formed.contains(&key) {
            self.formed.insert(key);
            let qc = QC {
                view: v.view,
                block_hash: v.block_hash,
                votes: entry.iter().map(|(voter, sig)| VoteSig { voter: *voter, sig: sig.clone() }).collect(),
            };
            if qc.view > self.high_qc.view && self.metas.contains_key(&qc.block_hash) {
                self.high_qc = qc.clone();
            }
            return Some(qc);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(n: usize) -> (Vec<Replica>, ValidatorSet, H256) {
        let keys: Vec<SigningKey> = (0..n).map(|i| SigningKey::from_seed(&[i as u8 + 1; 32])).collect();
        let set = ValidatorSet {
            members: (0..n as u32).collect(),
            pks: keys.iter().map(|k| k.public_key().to_vec()).collect(),
            powers: vec![10; n],
        };
        let gh = [9u8; 32];
        let reps = keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| Replica::new(Some(i as u32), Some(k), set.clone(), 1_000_000, "test".into(), gh))
            .collect();
        (reps, set, gh)
    }

    #[test]
    fn qc_verification() {
        let (reps, set, gh) = setup(4);
        let bh = [1u8; 32];
        let mk = |ids: &[usize]| QC {
            view: 5,
            block_hash: bh,
            votes: ids.iter().map(|&i| VoteSig { voter: i as u32, sig: reps[i].key.as_ref().unwrap().sign(&vote_msg("test", 5, &bh)) }).collect(),
        };
        assert!(verify_qc(&mk(&[0, 1, 2]), &set, "test", &gh).is_ok()); // 3 of 4
        assert!(verify_qc(&mk(&[0, 1, 2, 3]), &set, "test", &gh).is_ok());
        assert!(verify_qc(&mk(&[0, 1]), &set, "test", &gh).unwrap_err().contains("insufficient"));
        assert!(verify_qc(&mk(&[0, 0, 1]), &set, "test", &gh).unwrap_err().contains("duplicate"));
        let mut bad = mk(&[0, 1, 2]);
        bad.votes[1].sig[5] ^= 0xff;
        assert!(verify_qc(&bad, &set, "test", &gh).unwrap_err().contains("bad signature"));
        let mut wrong_view = mk(&[0, 1, 2]);
        wrong_view.view = 6;
        assert!(verify_qc(&wrong_view, &set, "test", &gh).is_err());
        assert!(verify_qc(&QC::genesis(gh), &set, "test", &gh).is_ok());
    }

    /// Drive 4 replicas (one offline) and check they commit the same chain.
    fn run(n: usize, offline: &[usize], views: u64) -> Vec<Replica> {
        let (mut reps, set, _) = setup(n);
        let mut committed: Vec<Vec<H256>> = vec![vec![]; n];
        for view in 1..=views {
            let leader = set.leader(view) as usize;
            if offline.contains(&leader) {
                continue;
            }
            let b = reps[leader].propose(view, 1, vec![], view).unwrap();
            let mut votes = vec![];
            for i in 0..n {
                if offline.contains(&i) {
                    continue;
                }
                let c = reps[i].on_proposal(&b).unwrap();
                committed[i].extend(c.iter().map(|x| x.hash()));
                if let Some(v) = reps[i].vote(&b) {
                    votes.push(v);
                }
            }
            let next = set.leader(view + 1) as usize;
            if !offline.contains(&next) {
                for v in &votes {
                    reps[next].on_vote(v);
                }
            }
        }
        let online: Vec<usize> = (0..n).filter(|i| !offline.contains(i)).collect();
        for w in online.windows(2) {
            let (a, b) = (&committed[w[0]], &committed[w[1]]);
            let m = a.len().min(b.len());
            assert_eq!(a[..m], b[..m], "replicas diverged");
        }
        reps
    }

    #[test]
    fn four_validators_commit() {
        let reps = run(4, &[], 20);
        assert!(reps[0].committed_height >= 15, "committed {}", reps[0].committed_height);
    }

    #[test]
    fn tolerates_one_offline_validator() {
        let reps = run(4, &[3], 40);
        assert!(reps[0].committed_height >= 5, "committed {}", reps[0].committed_height);
    }

    #[test]
    fn no_progress_with_two_offline() {
        let reps = run(4, &[2, 3], 40);
        assert_eq!(reps[0].committed_height, 0);
    }

    #[test]
    fn follower_without_key_commits_same_chain() {
        let (mut reps, set, gh) = setup(4);
        let mut follower = Replica::new(None, None, set.clone(), 1_000_000, "test".into(), gh);
        let mut fc = vec![];
        let mut vc = vec![];
        for view in 1..=12u64 {
            let leader = set.leader(view) as usize;
            let b = reps[leader].propose(view, 1, vec![], view).unwrap();
            let mut votes = vec![];
            for (i, r) in reps.iter_mut().enumerate() {
                let c = r.on_proposal(&b).unwrap();
                if i == 0 {
                    vc.extend(c.iter().map(|x| x.hash()));
                }
                votes.extend(r.vote(&b));
            }
            fc.extend(follower.on_proposal(&b).unwrap().iter().map(|x| x.hash()));
            assert!(follower.vote(&b).is_none());
            let next = set.leader(view + 1) as usize;
            for v in &votes {
                reps[next].on_vote(v);
            }
        }
        assert_eq!(fc, vc);
        assert!(fc.len() >= 8);
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let (mut reps, _, _) = setup(4);
        let b = reps[1].propose(1, SUPPORTED_PROTOCOL_VERSION + 1, vec![], 1).unwrap();
        assert!(reps[0].on_proposal(&b).unwrap_err().contains("UPGRADE REQUIRED"));
    }

    #[test]
    fn detects_double_vote() {
        let (mut reps, _, _) = setup(4);
        let b = reps[1].propose(1, 1, vec![], 1).unwrap();
        reps[0].on_proposal(&b).unwrap();
        let _ = b;
        let bh = b.hash();
        let b2 = reps[1].propose(5, 1, vec![], 2).unwrap();
        reps[0].on_proposal(&b2).unwrap();
        let v1 = sign_vote(&SigningKey::from_seed(&[2u8; 32]), "test", 3, bh, 1);
        let v2 = sign_vote(&SigningKey::from_seed(&[2u8; 32]), "test", 3, b2.hash(), 1);
        reps[0].on_vote(&v1);
        reps[0].on_vote(&v2);
        assert_eq!(reps[0].evidence.len(), 1);
    }
}
