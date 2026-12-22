//! QIP-0028 and QIP-0029: the Genesis Treasury. Its balance is an ordinary account that no key can
//! sign for, so the supply invariant needs no new term. This file holds the only ways money leaves
//! it: a spend the three circles passed, or a sale on a card lane the three circles opened.
use crate::state::State;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use veylon_crypto::hash::{from_hex32, to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_storage::Manifest;
use veylon_types::*;

/// Purchases kept for the explorer.
const RECENT: usize = 50;
/// Finished proposals kept for the explorer.
const KEPT: usize = 20;
const TITLE_MAX: usize = 96;
const MAX_ATTESTORS: usize = 7;

/// VEY a buyer is owed and the daily limit has not let out yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owed {
    pub buyer: String,
    pub amount: u64,
    pub receipt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purchase {
    pub height: u64,
    pub buyer: String,
    pub currency: String,
    pub paid_cents: u64,
    pub vey: u64,
    pub fee: u64,
    pub receipt: String,
}

/// Who may confirm card payments, and until when. Only a passed proposal sets it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneGrant {
    pub attestors: Vec<String>,
    pub quorum: u8,
    pub until: u64,
    pub proposal: u32,
}

/// A registered node identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRec {
    pub since: u64,
    pub last_epoch: u64,
    /// heartbeats without a gap longer than `beat_valid` epochs
    pub beats: u64,
    pub bond: u64,
}

/// What each circle said when the voting window closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub window: u64,
    pub miner_yes: u64,
    pub node_yes: u64,
    pub node_total: u64,
    pub node_count: u64,
    pub node_yes_count: u64,
    pub holder_yes: u64,
    pub holder_no: u64,
    pub circulating: u64,
    pub miners_ok: bool,
    pub nodes_ok: bool,
    pub holders_ok: bool,
}

impl Tally {
    pub fn passed(&self) -> bool {
        self.miners_ok && self.nodes_ok && self.holders_ok
    }
}

/// Balances right before and after a spend: what left the vault arrived, and no coin appeared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendReceipt {
    pub height: u64,
    pub vault_before: u64,
    pub vault_after: u64,
    pub to_before: u64,
    pub to_after: u64,
    pub supply_before: u64,
    pub supply_after: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Voting,
    /// passed, waiting for its execution height
    Locked,
    Executed,
    Rejected,
    /// passed, but the vault no longer allowed it at execution
    Failed,
}

impl Status {
    pub fn is_open(self) -> bool {
        matches!(self, Status::Voting | Status::Locked)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: u32,
    pub action: TreasuryAction,
    pub title: String,
    pub evidence: String,
    pub proposer: String,
    pub deposit: u64,
    pub opened: u64,
    pub closes: u64,
    pub execute_at: u64,
    pub status: Status,
    pub miner_yes: u64,
    /// node weights frozen when the proposal opened; cleared after the tally
    pub roll: BTreeMap<String, u64>,
    pub node_votes: BTreeMap<String, bool>,
    /// balances when the proposal opened, so coins bought during a vote weigh nothing; cleared after the tally
    pub held: BTreeMap<String, u64>,
    /// coins outside the vault and escrow when the proposal opened
    pub circulating: u64,
    /// vote and the voter's balance when it was cast; cleared after the tally
    pub holder_votes: BTreeMap<String, (bool, u64)>,
    pub tally: Option<Tally>,
    pub receipt: Option<SpendReceipt>,
}

/// Counters, the release queue, proposals and node identities. Left out of snapshots while nothing
/// has happened.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Treasury {
    /// ".vey" payments received, whole
    pub domain_in: u64,
    /// VEY that would have been burned before the treasury: token creation, forfeited purse bonds
    pub other_in: u64,
    pub domain_payments: u64,
    /// plain transfers anyone sent to the vault
    pub donated: u64,
    /// VEY sold (with fees); this moves the price curve
    pub sold: u64,
    /// VEY the sale lane has paid out to buyers
    pub released: u64,
    /// the current sale window, what it sold, and what each buyer paid in it
    pub window_index: u64,
    pub window_cents: u64,
    pub window_buyers: BTreeMap<String, u64>,
    pub fees_paid: u64,
    pub purchases: u64,
    /// money reported paid, in cents, per currency
    pub paid_cents: BTreeMap<String, u64>,
    pub receipts: BTreeSet<String>,
    pub queue: VecDeque<Owed>,
    /// what the breathing limit still allows, and when it was last refilled
    pub bucket: u64,
    pub bucket_height: u64,
    pub frozen: bool,
    pub freeze_seq: u64,
    pub recent: VecDeque<Purchase>,
    /// VEY the three circles spent
    pub spent: u64,
    /// deposits of rejected proposals
    pub forfeited: u64,
    pub next_proposal: u32,
    pub proposals: Vec<Proposal>,
    pub nodes: BTreeMap<String, NodeRec>,
    pub lane: Option<LaneGrant>,
    /// height of the last spend
    pub last_exec: u64,
    /// the latest committed snapshot and its manifest root
    pub snapshot: Option<TreasurySnapshot>,
    pub snapshot_root: String,
}

impl Treasury {
    pub fn is_unused(&self) -> bool {
        *self == Treasury::default()
    }

    pub fn owed(&self) -> u64 {
        self.queue.iter().map(|o| o.amount).sum()
    }
}

/// The snapshot split into 6 fragments of which any 4 rebuild it.
pub fn snapshot_fragments(snap: &TreasurySnapshot) -> (Manifest, Vec<Vec<u8>>) {
    let label = format!("{}/treasury/{}", snap.chain_id, snap.height);
    let bytes = serde_json::to_vec(snap).expect("snapshot encodes");
    veylon_storage::encode(&label, &bytes, 4, 6).expect("4 of 6 is valid")
}

/// Rebuilds a snapshot from fragments and checks it against the root written in the chain.
/// Returns the snapshot and the indexes of the forged fragments that were thrown away.
pub fn rebuild_snapshot(root: &H256, manifest: &Manifest, fragments: Vec<Option<Vec<u8>>>) -> Result<(TreasurySnapshot, Vec<usize>), String> {
    if manifest.manifest_root != *root {
        return Err("this manifest is not the one the chain committed to".into());
    }
    let (bytes, rejected) = veylon_storage::reconstruct(manifest, fragments).map_err(|e| e.to_string())?;
    let snap = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok((snap, rejected))
}

/// `x` is at least `bps` hundredths of a percent of `of`.
fn part(x: u64, bps: u64, of: u64) -> bool {
    x as u128 * 10_000 >= of as u128 * bps as u128
}

impl State {
    /// L1 VEY is never burned once the treasury is active: what the older rules destroyed goes to
    /// the vault. The caller has already taken `amount` out of where it was.
    pub(crate) fn burn_or_keep(&mut self, amount: u64) {
        if treasury_active(&self.chain_id, self.height) {
            self.accounts.entry(treasury_id(&self.chain_id)).or_default().available += amount;
            self.treasury.other_in += amount;
        } else {
            self.total_burned += amount;
        }
    }

    pub fn treasury_balance(&self) -> u64 {
        self.account_balance(&treasury_id(&self.chain_id))
    }

    fn account_balance(&self, id: &H256) -> u64 {
        self.accounts.get(id).map_or(0, |a| a.available)
    }

    fn total_supply(&self) -> u64 {
        self.supply_breakdown().iter().map(|x| x.1).sum()
    }

    fn hrt(&self) -> Result<HrtRules, String> {
        if !treasury_active(&self.chain_id, self.height) {
            return Err("the treasury is not active on this chain yet".into());
        }
        hrt_rules(&self.chain_id).ok_or_else(|| "nothing can leave the treasury on this chain".into())
    }

    /// The most one proposal may spend now.
    pub fn spend_cap(&self, r: &HrtRules) -> u64 {
        let free = self.treasury_balance().saturating_sub(self.treasury.owed());
        (free as u128 * r.max_spend_bps as u128 / 10_000) as u64
    }

    // ------------------------------------------------------------ snapshot and heartbeat

    /// At the first block of an epoch: the figures the coinbase of block `height` must commit to.
    pub fn snapshot_due(&self, height: u64) -> Option<(TreasurySnapshot, H256)> {
        let r = hrt_rules(&self.chain_id)?;
        if height == 0 || height % r.epoch != 0 || !treasury_active(&self.chain_id, height) {
            return None;
        }
        let t = &self.treasury;
        let snap = TreasurySnapshot {
            chain_id: self.chain_id.clone(),
            height,
            vault: self.treasury_balance(),
            domain_in: t.domain_in,
            other_in: t.other_in,
            domain_payments: t.domain_payments,
            donated: t.donated,
            sold: t.sold,
            released: t.released,
            spent: t.spent,
            fees_paid: t.fees_paid,
            owed: t.owed(),
            forfeited: t.forfeited,
            previous: t.snapshot_root.clone(),
        };
        let root = snapshot_fragments(&snap).0.manifest_root;
        Some((snap, root))
    }

    /// What node `node` must answer in the current epoch: (epoch, answer).
    pub fn beat_for(&self, node: &H256) -> Option<(u64, String)> {
        let r = hrt_rules(&self.chain_id)?;
        let snap = self.treasury.snapshot.as_ref()?;
        let epoch = snap.height / r.epoch;
        if epoch != self.height / r.epoch {
            return None;
        }
        let (_, fragments) = snapshot_fragments(snap);
        Some((epoch, to_hex(&beat_answer(node, &fragments[beat_fragment(node, epoch)]))))
    }

    /// The node identities a proposal opened now would count, with their weights.
    pub fn node_roll(&self) -> BTreeMap<String, u64> {
        let Some(r) = hrt_rules(&self.chain_id) else { return BTreeMap::new() };
        let epoch = self.height / r.epoch;
        self.treasury
            .nodes
            .iter()
            .filter(|(_, n)| self.height.saturating_sub(n.since) >= r.node_age && n.beats > 0 && epoch.saturating_sub(n.last_epoch) <= r.beat_valid)
            .map(|(id, n)| (id.clone(), n.beats.min(r.weight_cap)))
            .collect()
    }

    /// Proposals a miner may approve in block `height`.
    pub fn open_proposals(&self, height: u64) -> Vec<u32> {
        self.treasury
            .proposals
            .iter()
            .filter(|p| p.status == Status::Voting && height > p.opened && height <= p.closes)
            .map(|p| p.id)
            .collect()
    }

    // ------------------------------------------------------------ account-signed transactions

    /// Checks fee, nonce and signature, then charges the fee and moves `lock` into escrow. Call it
    /// after every other check: once it succeeds nothing may fail.
    #[allow(clippy::too_many_arguments)]
    fn charge_act(&mut self, tx: &Tx, pk: &[u8], fee: u64, nonce: u64, sig: &[u8], lock: u64) -> Result<(), String> {
        let id = account_id(pk);
        if self.migrations.contains_key(&id) {
            return Err("this account key was migrated; sign with the new key".into());
        }
        if fee < self.params.min_fee {
            return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
        }
        let (balance, expected) = self.accounts.get(&id).map_or((0, 0), |a| (a.available, a.nonce));
        if nonce != expected {
            return Err(format!("nonce {nonce} but account expects {expected}"));
        }
        let need = fee.checked_add(lock).ok_or("overflow")?;
        if balance < need {
            return Err(format!("this needs {}, the account holds {}", fmt_qvl(need), fmt_qvl(balance)));
        }
        let msg = tx.account_sighash(&self.chain_id).ok_or("not signable")?;
        if !self.sig_ok(pk, &msg, sig) {
            return Err("bad signature".into());
        }
        let a = self.accounts.entry(id).or_default();
        a.available -= need;
        a.nonce += 1;
        if lock > 0 {
            self.accounts.entry(escrow_id(&self.chain_id)).or_default().available += lock;
        }
        self.credit_fee(u32::MAX, fee);
        Ok(())
    }

    fn from_escrow(&mut self, to: H256, amount: u64) {
        self.accounts.entry(escrow_id(&self.chain_id)).or_default().available -= amount;
        self.accounts.entry(to).or_default().available += amount;
    }

    fn apply_propose(&mut self, tx: &Tx) -> Result<(), String> {
        let Tx::TreasuryPropose { pk, action, title, evidence, fee, nonce, sig } = tx else { return Err("not a proposal".into()) };
        let r = self.hrt()?;
        if title.is_empty() || title.len() > TITLE_MAX {
            return Err(format!("the title is 1 to {TITLE_MAX} bytes"));
        }
        if self.treasury.proposals.iter().filter(|p| p.status.is_open()).count() >= r.max_open {
            return Err("too many proposals are open".into());
        }
        let canonical = |s: &str| from_hex32(s).ok().filter(|id| to_hex(id) == s);
        match action {
            TreasuryAction::Spend { to, amount } => {
                let id = canonical(to).ok_or("the recipient must be a lowercase 64-character account id")?;
                if id == treasury_id(&self.chain_id) || id == escrow_id(&self.chain_id) {
                    return Err("the recipient cannot be the treasury or its escrow".into());
                }
                if *amount == 0 || *amount > self.spend_cap(&r) {
                    return Err(format!("one proposal may spend up to {} now", fmt_qvl(self.spend_cap(&r))));
                }
            }
            TreasuryAction::Lane { attestors, quorum, .. } => {
                if attestors.len() > MAX_ATTESTORS {
                    return Err(format!("at most {MAX_ATTESTORS} attestors"));
                }
                let distinct: BTreeSet<&String> = attestors.iter().collect();
                if distinct.len() != attestors.len() || attestors.iter().any(|a| canonical(a).is_none()) {
                    return Err("attestors must be distinct account ids".into());
                }
                if !attestors.is_empty() && (*quorum < 2 || *quorum as usize > attestors.len()) {
                    return Err("the quorum is at least 2 and at most the number of attestors".into());
                }
            }
        }
        let roll = self.node_roll();
        self.charge_act(tx, pk, *fee, *nonce, sig, r.deposit)?;
        self.treasury.next_proposal += 1;
        self.treasury.proposals.push(Proposal {
            id: self.treasury.next_proposal,
            action: action.clone(),
            title: title.clone(),
            evidence: to_hex(evidence),
            proposer: to_hex(&account_id(pk)),
            deposit: r.deposit,
            opened: self.height,
            closes: self.height + r.window,
            execute_at: 0,
            status: Status::Voting,
            miner_yes: 0,
            roll,
            node_votes: BTreeMap::new(),
            held: BTreeMap::new(),
            circulating: 0,
            holder_votes: BTreeMap::new(),
            tally: None,
            receipt: None,
        });
        // taken after the deposit moved to escrow, so escrowed coins carry no weight
        let (held, circulating) = self.holder_snapshot(r.holder_min);
        let p = self.treasury.proposals.last_mut().expect("pushed above");
        p.held = held;
        p.circulating = circulating;
        Ok(())
    }

    fn apply_vote(&mut self, tx: &Tx) -> Result<(), String> {
        let Tx::TreasuryVote { pk, proposal, approve, node, fee, nonce, sig } = tx else { return Err("not a vote".into()) };
        self.hrt()?;
        let voter_id = account_id(pk);
        let voter = to_hex(&voter_id);
        let i = self.treasury.proposals.iter().position(|p| p.id == *proposal).ok_or("no such proposal")?;
        let p = &self.treasury.proposals[i];
        if p.status != Status::Voting || self.height > p.closes {
            return Err("voting on this proposal is closed".into());
        }
        if *node {
            if !p.roll.contains_key(&voter) {
                return Err("this key is not in the node roll of this proposal".into());
            }
            if p.node_votes.contains_key(&voter) {
                return Err("this node already voted".into());
            }
        } else if p.holder_votes.contains_key(&voter) {
            return Err("this account already voted".into());
        } else if !p.held.contains_key(&voter) {
            return Err("this account held no VEY that counts when the proposal opened".into());
        }
        let at_open = if *node { 0 } else { p.held[&voter] };
        self.charge_act(tx, pk, *fee, *nonce, sig, 0)?;
        let weight = self.account_balance(&voter_id).min(at_open);
        let p = &mut self.treasury.proposals[i];
        if *node {
            p.node_votes.insert(voter, *approve);
        } else {
            p.holder_votes.insert(voter, (*approve, weight));
        }
        Ok(())
    }

    fn apply_node(&mut self, tx: &Tx) -> Result<(), String> {
        let Tx::TreasuryNode { pk, op, fee, nonce, sig } = tx else { return Err("not a node transaction".into()) };
        let r = self.hrt()?;
        let id = account_id(pk);
        let hex = to_hex(&id);
        match op {
            NodeOp::Join => {
                if self.treasury.nodes.contains_key(&hex) {
                    return Err("this key is already a node identity".into());
                }
                self.charge_act(tx, pk, *fee, *nonce, sig, r.node_bond)?;
                self.treasury.nodes.insert(hex, NodeRec { since: self.height, last_epoch: 0, beats: 0, bond: r.node_bond });
            }
            NodeOp::Beat { epoch, answer } => {
                let n = self.treasury.nodes.get(&hex).ok_or("this key is not a node identity")?;
                if *epoch != self.height / r.epoch {
                    return Err("the heartbeat is for another epoch".into());
                }
                if n.beats > 0 && n.last_epoch == *epoch {
                    return Err("this node already answered in this epoch".into());
                }
                if self.beat_for(&id) != Some((*epoch, answer.clone())) {
                    return Err("wrong answer about this epoch's fragment".into());
                }
                self.charge_act(tx, pk, *fee, *nonce, sig, 0)?;
                let n = self.treasury.nodes.get_mut(&hex).expect("checked above");
                if *epoch - n.last_epoch > r.beat_valid {
                    n.beats = 0;
                }
                n.beats += 1;
                n.last_epoch = *epoch;
            }
            NodeOp::Leave => {
                let bond = self.treasury.nodes.get(&hex).ok_or("this key is not a node identity")?.bond;
                if self.treasury.proposals.iter().any(|p| p.status == Status::Voting && p.roll.contains_key(&hex)) {
                    return Err("this node is counted in an open vote".into());
                }
                self.charge_act(tx, pk, *fee, *nonce, sig, 0)?;
                self.treasury.nodes.remove(&hex);
                self.from_escrow(id, bond);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ tally and execution

    /// Balances of at least `min` and their total, without the vault and the escrow.
    fn holder_snapshot(&self, min: u64) -> (BTreeMap<String, u64>, u64) {
        let (vault, escrow) = (treasury_id(&self.chain_id), escrow_id(&self.chain_id));
        let mut total = 0;
        let held = self
            .accounts
            .iter()
            .filter(|(id, a)| **id != vault && **id != escrow && a.available >= min)
            .map(|(id, a)| {
                total += a.available;
                (to_hex(id), a.available)
            })
            .collect();
        (held, total)
    }

    fn count_circles(&self, p: &Proposal, r: &HrtRules) -> Tally {
        let circulating = p.circulating;
        let cap = (circulating as u128 * r.holder_cap_bps as u128 / 10_000) as u64;
        // a coin counts where it still is: the lowest of the balance at opening, at the vote and at
        // the tally; and no account weighs more than the cap
        let (mut holder_yes, mut holder_no) = (0u64, 0u64);
        for (voter, (approve, at_vote)) in &p.holder_votes {
            let now = from_hex32(voter).map_or(0, |id| self.account_balance(&id));
            *(if *approve { &mut holder_yes } else { &mut holder_no }) += now.min(*at_vote).min(cap);
        }
        let node_total: u64 = p.roll.values().sum();
        let yes_weights: Vec<u64> = p.node_votes.iter().filter(|(_, yes)| **yes).filter_map(|(id, _)| p.roll.get(id).copied()).collect();
        let node_yes: u64 = yes_weights.iter().sum();
        let cast = holder_yes + holder_no;
        Tally {
            window: r.window,
            miner_yes: p.miner_yes,
            node_yes,
            node_total,
            node_count: p.roll.len() as u64,
            node_yes_count: yes_weights.len() as u64,
            holder_yes,
            holder_no,
            circulating,
            miners_ok: part(p.miner_yes, r.miner_bps, r.window),
            // one key is never enough: at least `min_nodes` identities must say yes
            nodes_ok: yes_weights.len() >= r.min_nodes && part(node_yes, r.node_bps, node_total),
            holders_ok: cast > 0 && part(cast, r.quorum_bps, circulating) && part(holder_yes, r.holder_bps, cast),
        }
    }

    fn close_vote(&mut self, i: usize, r: &HrtRules) {
        let tally = self.count_circles(&self.treasury.proposals[i], r);
        let passed = tally.passed();
        let height = self.height;
        let p = &mut self.treasury.proposals[i];
        p.tally = Some(tally);
        p.roll.clear();
        p.node_votes.clear();
        p.holder_votes.clear();
        p.held.clear();
        p.status = if passed { Status::Locked } else { Status::Rejected };
        if passed {
            p.execute_at = height + r.wait;
        }
        let deposit = p.deposit;
        let proposer = from_hex32(&p.proposer).expect("written by apply_propose");
        if passed {
            let to = self.resolve_account(&proposer);
            self.from_escrow(to, deposit);
        } else {
            self.from_escrow(treasury_id(&self.chain_id), deposit);
            self.treasury.forfeited += deposit;
        }
    }

    fn execute(&mut self, i: usize, r: &HrtRules) {
        let h = self.height;
        match self.treasury.proposals[i].action.clone() {
            TreasuryAction::Spend { to, amount } => {
                // one spend per window, so a captured vote cannot empty the vault at once
                let next = self.treasury.last_exec + r.window;
                if self.treasury.last_exec != 0 && h < next {
                    self.treasury.proposals[i].execute_at = next;
                    return;
                }
                let dest = from_hex32(&to).ok().filter(|_| amount <= self.spend_cap(r));
                let Some(dest) = dest else {
                    self.treasury.proposals[i].status = Status::Failed;
                    return;
                };
                let dest = self.resolve_account(&dest);
                let (vault_before, to_before, supply_before) = (self.treasury_balance(), self.account_balance(&dest), self.total_supply());
                self.accounts.entry(treasury_id(&self.chain_id)).or_default().available -= amount;
                self.accounts.entry(dest).or_default().available += amount;
                let receipt = SpendReceipt {
                    height: h,
                    vault_before,
                    vault_after: self.treasury_balance(),
                    to_before,
                    to_after: self.account_balance(&dest),
                    supply_before,
                    supply_after: self.total_supply(),
                };
                self.treasury.spent += amount;
                self.treasury.last_exec = h;
                let p = &mut self.treasury.proposals[i];
                p.receipt = Some(receipt);
                p.status = Status::Executed;
            }
            TreasuryAction::Lane { attestors, quorum, until } => {
                let proposal = self.treasury.proposals[i].id;
                self.treasury.lane = (!attestors.is_empty()).then_some(LaneGrant { attestors, quorum, until, proposal });
                self.treasury.frozen = false;
                self.treasury.proposals[i].status = Status::Executed;
            }
        }
    }

    /// Runs at the end of every block: counts the miner's approval, closes finished votes and
    /// executes what is due. Nobody has to ask and nobody can hold it back.
    pub(crate) fn step_treasury(&mut self, miner_yes: &[u32]) {
        let Some(r) = hrt_rules(&self.chain_id) else { return };
        let h = self.height;
        for i in 0..self.treasury.proposals.len() {
            let p = &mut self.treasury.proposals[i];
            if p.status == Status::Voting && h > p.opened && h <= p.closes && miner_yes.contains(&p.id) {
                p.miner_yes += 1;
            }
            if p.status == Status::Voting && h >= p.closes {
                self.close_vote(i, &r);
            }
            let p = &self.treasury.proposals[i];
            if p.status == Status::Locked && h >= p.execute_at {
                self.execute(i, &r);
            }
        }
        let mut finished = self.treasury.proposals.iter().filter(|p| !p.status.is_open()).count();
        self.treasury.proposals.retain(|p| {
            let drop = !p.status.is_open() && finished > KEPT;
            finished -= drop as usize;
            !drop
        });
    }

    // ------------------------------------------------------------ card lane

    /// Distinct attestors of the open lane that signed `msg`.
    fn attested(&self, grant: &LaneGrant, msg: &H256, attest: &[Attestation]) -> Result<usize, String> {
        if attest.len() > grant.attestors.len() {
            return Err("too many attestations".into());
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for a in attest {
            let id = to_hex(&account_id(&a.pk));
            if !grant.attestors.contains(&id) {
                return Err("signer is not an attestor of this lane".into());
            }
            if !self.sig_ok(&a.pk, msg, &a.sig) {
                return Err("bad attestor signature".into());
            }
            if !seen.insert(id) {
                return Err("an attestor signed twice".into());
            }
        }
        Ok(seen.len())
    }

    fn lane(&self) -> Result<(CardLane, LaneGrant), String> {
        self.hrt()?;
        let lane = card_lane(&self.chain_id).ok_or("releases are not enabled on this chain")?;
        let grant = self
            .treasury
            .lane
            .clone()
            .filter(|g| g.until >= self.height)
            .ok_or("the card lane is closed: miners, nodes and holders have not opened it")?;
        Ok((lane, grant))
    }

    pub(crate) fn apply_treasury(&mut self, tx: &Tx) -> Result<(), String> {
        let vault = treasury_id(&self.chain_id);
        match tx {
            Tx::TreasuryPropose { .. } => self.apply_propose(tx)?,
            Tx::TreasuryVote { .. } => self.apply_vote(tx)?,
            Tx::TreasuryNode { .. } => self.apply_node(tx)?,
            Tx::TreasuryRelease { buyer, currency, paid_cents, receipt, min_vey, fee, attest } => {
                let (lane, grant) = self.lane()?;
                if self.treasury.frozen {
                    return Err("releases are frozen".into());
                }
                if currency != "EUR" {
                    return Err("only EUR is priced".into());
                }
                if *paid_cents < lane.min_cents || *paid_cents > lane.max_cents {
                    return Err(format!("a purchase is from {} to {} cents", lane.min_cents, lane.max_cents));
                }
                let receipt_hex = to_hex(receipt);
                if self.treasury.receipts.contains(&receipt_hex) {
                    return Err("this payment was already released".into());
                }
                if *buyer == vault || *buyer == escrow_id(&self.chain_id) {
                    return Err("bad buyer".into());
                }
                if *fee < self.params.min_fee {
                    return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
                }
                let window = self.height / (lane.window_ms / self.params.block_time_ms.max(1)).max(1);
                let (window_cents, buyer_cents) = if window == self.treasury.window_index {
                    (self.treasury.window_cents, self.treasury.window_buyers.get(&to_hex(buyer)).copied().unwrap_or(0))
                } else {
                    (0, 0)
                };
                if buyer_cents + paid_cents > lane.buyer_window_cents {
                    return Err(format!("one buyer may pay up to {} cents a day", lane.buyer_window_cents));
                }
                let msg = release_msg(&self.chain_id, buyer, currency, *paid_cents, receipt, *min_vey, *fee);
                if self.attested(&grant, &msg, attest)? < grant.quorum as usize {
                    return Err(format!("{} attestors must sign", grant.quorum));
                }
                let vey = lane.buy(self.treasury.sold, *paid_cents);
                if vey <= *fee || vey < *min_vey {
                    return Err(format!("this payment buys {} now, below what was asked", fmt_qvl(vey)));
                }
                let free = self.treasury_balance().saturating_sub(self.treasury.owed());
                if vey > free {
                    return Err(format!("the vault holds {} free, not enough for {}", fmt_qvl(free), fmt_qvl(vey)));
                }
                // checks done: from here on nothing fails
                self.accounts.entry(vault).or_default().available -= fee;
                self.credit_fee(u32::MAX, *fee);
                let t = &mut self.treasury;
                t.sold += vey;
                t.fees_paid += fee;
                if window != t.window_index {
                    t.window_index = window;
                    t.window_buyers.clear();
                }
                t.window_cents = window_cents + paid_cents;
                t.window_buyers.insert(to_hex(buyer), buyer_cents + paid_cents);
                // unusual demand: keep the payment queued and stop paying until the quorum looks
                if t.window_cents > lane.anomaly_cents {
                    t.frozen = true;
                    t.freeze_seq += 1;
                }
                t.purchases += 1;
                *t.paid_cents.entry(currency.clone()).or_default() += paid_cents;
                t.receipts.insert(receipt_hex.clone());
                let buyer_hex = to_hex(buyer);
                t.queue.push_back(Owed { buyer: buyer_hex.clone(), amount: vey - fee, receipt: receipt_hex.clone() });
                t.recent.push_back(Purchase { height: self.height, buyer: buyer_hex, currency: currency.clone(), paid_cents: *paid_cents, vey: vey - fee, fee: *fee, receipt: receipt_hex });
                if t.recent.len() > RECENT {
                    t.recent.pop_front();
                }
                self.drain_treasury();
            }
            Tx::TreasuryFreeze { freeze, seq, fee, attest } => {
                let (_, grant) = self.lane()?;
                if *seq != self.treasury.freeze_seq || *freeze == self.treasury.frozen {
                    return Err("stale freeze request".into());
                }
                if *fee < self.params.min_fee || *fee > self.params.min_fee.saturating_mul(10) || *fee > self.treasury_balance().saturating_sub(self.treasury.owed()) {
                    return Err("bad freeze fee".into());
                }
                let need = if *freeze { 1 } else { grant.quorum as usize };
                let msg = freeze_msg(&self.chain_id, *freeze, *seq, *fee);
                if self.attested(&grant, &msg, attest)? < need {
                    return Err(format!("{need} attestor(s) must sign"));
                }
                self.accounts.entry(vault).or_default().available -= fee;
                self.credit_fee(u32::MAX, *fee);
                self.treasury.fees_paid += fee;
                self.treasury.frozen = *freeze;
                self.treasury.freeze_seq += 1;
            }
            _ => return Err("not a treasury transaction".into()),
        }
        Ok(())
    }

    /// The breathing limit: refill for the blocks that passed, then pay the queue in order. Runs
    /// after every release and at the end of every block, so nobody has to ask. Buyers who already
    /// paid are paid even after the lane closes.
    pub(crate) fn drain_treasury(&mut self) {
        if self.treasury.frozen || self.treasury.queue.is_empty() {
            return;
        }
        let Some(lane) = card_lane(&self.chain_id) else { return };
        let vault = treasury_id(&self.chain_id);
        let balance = self.treasury_balance();
        let cap = ((balance as u128 * lane.limit_bps as u128 / 10_000) as u64).max(lane.limit_floor);
        let window = (lane.window_ms / self.params.block_time_ms.max(1)).max(1);
        let t = &mut self.treasury;
        t.bucket = if t.bucket_height == 0 {
            cap
        } else {
            let gained = cap as u128 * self.height.saturating_sub(t.bucket_height) as u128 / window as u128;
            (t.bucket as u128 + gained).min(cap as u128) as u64
        };
        t.bucket_height = self.height;
        let mut left = balance;
        let mut pays = vec![];
        while let Some(front) = t.queue.front_mut() {
            let amount = front.amount.min(t.bucket).min(left);
            if amount == 0 {
                break;
            }
            front.amount -= amount;
            t.bucket -= amount;
            left -= amount;
            pays.push((front.buyer.clone(), amount));
            if front.amount == 0 {
                t.queue.pop_front();
            }
        }
        for (buyer, amount) in pays {
            let Ok(id) = from_hex32(&buyer) else { continue };
            self.accounts.entry(vault).or_default().available -= amount;
            self.accounts.entry(id).or_default().available += amount;
            self.treasury.released += amount;
        }
    }
}
