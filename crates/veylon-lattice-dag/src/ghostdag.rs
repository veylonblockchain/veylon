//! Deterministic PHANTOM GHOSTDAG (`k`-cluster) PoW BlockDAG consensus engine.

use crate::error::DagError;
use crate::types::{
    ConfirmationMetrics, ConflictResolution, DagBlockHeader, DagTransaction, GhostdagData, Hash,
    DEFAULT_K, MAX_CLOCK_SKEW_MS, MAX_FUTURE_DRIFT_MS, MAX_PARENTS,
};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

/// Internal node entry stored in the BlockDAG.
#[derive(Debug, Clone)]
struct DagNode {
    header: DagBlockHeader,
    ghostdag: GhostdagData,
}

/// Internal result of running GHOSTDAG coloring for a candidate parent set.
struct ComputedGhostdag {
    selected_parent: Hash,
    mergeset_blues: Vec<Hash>,
    mergeset_reds: Vec<Hash>,
    blue_score: u64,
    blue_work: u128,
}

/// Deterministic GHOSTDAG BlockDAG engine.
#[derive(Debug, Clone)]
pub struct LatticeDag {
    k: usize,
    genesis_id: Hash,
    nodes: HashMap<Hash, DagNode>,
    tips: BTreeSet<Hash>,
}

impl LatticeDag {
    /// Creates a new `LatticeDag` initialized with the given genesis block and `k`-cluster bound.
    pub fn new(genesis: DagBlockHeader, k: usize) -> Result<Self, DagError> {
        if !genesis.parents.is_empty() {
            return Err(DagError::GenesisHasParents(genesis.id));
        }
        let genesis_id = genesis.id;
        let ghostdag = GhostdagData {
            block_id: genesis_id,
            selected_parent: None,
            mergeset_blues: Vec::new(),
            mergeset_reds: Vec::new(),
            blue_score: 0,
            blue_work: genesis.work,
            topo_height: 0,
        };
        let mut nodes = HashMap::new();
        nodes.insert(
            genesis_id,
            DagNode {
                header: genesis,
                ghostdag,
            },
        );
        let mut tips = BTreeSet::new();
        tips.insert(genesis_id);
        Ok(Self {
            k,
            genesis_id,
            nodes,
            tips,
        })
    }

    /// Creates a new `LatticeDag` using `DEFAULT_K` (18).
    pub fn with_default_k(genesis: DagBlockHeader) -> Result<Self, DagError> {
        Self::new(genesis, DEFAULT_K)
    }

    /// Returns the configured `k`-cluster parameter.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Returns the genesis block ID.
    pub fn genesis_id(&self) -> Hash {
        self.genesis_id
    }

    /// Returns the total number of blocks in the DAG.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the DAG contains no blocks (always `false` after construction).
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a block header by ID.
    pub fn header(&self, id: &Hash) -> Option<&DagBlockHeader> {
        self.nodes.get(id).map(|n| &n.header)
    }

    /// Looks up GHOSTDAG metadata for a block by ID.
    pub fn ghostdag(&self, id: &Hash) -> Option<&GhostdagData> {
        self.nodes.get(id).map(|n| &n.ghostdag)
    }

    /// Returns all current DAG tips (blocks with no children) sorted deterministically.
    pub fn tips(&self) -> Vec<Hash> {
        self.tips.iter().copied().collect()
    }

    /// Returns the current selected tip (highest `blue_work`, tie-broken by lowest hash).
    pub fn selected_tip(&self) -> Hash {
        self.select_best_parent(&self.tips())
            .expect("DAG always has at least one tip")
    }

    /// Validates and inserts a new block into the DAG, computing its GHOSTDAG coloring.
    pub fn insert_block(&mut self, header: DagBlockHeader) -> Result<GhostdagData, DagError> {
        self.validate_header(&header)?;

        let computed =
            self.compute_ghostdag_for_parents(&header.id, &header.parents, header.work)?;

        let max_parent_height = header
            .parents
            .iter()
            .map(|p| self.nodes[p].ghostdag.topo_height)
            .max()
            .unwrap_or(0);

        let data = GhostdagData {
            block_id: header.id,
            selected_parent: Some(computed.selected_parent),
            mergeset_blues: computed.mergeset_blues,
            mergeset_reds: computed.mergeset_reds,
            blue_score: computed.blue_score,
            blue_work: computed.blue_work,
            topo_height: max_parent_height + 1,
        };

        for p in &header.parents {
            self.tips.remove(p);
        }
        self.tips.insert(header.id);
        self.nodes.insert(
            header.id,
            DagNode {
                header,
                ghostdag: data.clone(),
            },
        );

        Ok(data)
    }

    /// Validates structural, DoS, and timestamp invariants for a candidate block header.
    fn validate_header(&self, header: &DagBlockHeader) -> Result<(), DagError> {
        if self.nodes.contains_key(&header.id) {
            return Err(DagError::DuplicateBlock(header.id));
        }
        if header.parents.is_empty() {
            return Err(DagError::MissingParents(header.id));
        }
        if header.parents.len() > MAX_PARENTS {
            return Err(DagError::TooManyParents {
                block_id: header.id,
                count: header.parents.len(),
                max: MAX_PARENTS,
            });
        }
        if header.work == 0 {
            return Err(DagError::ZeroWork(header.id));
        }

        let mut seen_parents = HashSet::with_capacity(header.parents.len());
        let mut max_parent_ts: u64 = 0;

        for &parent_id in &header.parents {
            if parent_id == header.id {
                return Err(DagError::SelfParent(header.id));
            }
            if !seen_parents.insert(parent_id) {
                return Err(DagError::DuplicateParent {
                    block_id: header.id,
                    parent_id,
                });
            }
            let Some(parent_node) = self.nodes.get(&parent_id) else {
                return Err(DagError::UnknownParent {
                    block_id: header.id,
                    parent_id,
                });
            };
            max_parent_ts = max_parent_ts.max(parent_node.header.timestamp_ms);
        }

        let min_allowed_ts = max_parent_ts.saturating_sub(MAX_CLOCK_SKEW_MS);
        let max_allowed_ts = max_parent_ts.saturating_add(MAX_FUTURE_DRIFT_MS);
        if header.timestamp_ms == 0
            || header.timestamp_ms < min_allowed_ts
            || header.timestamp_ms > max_allowed_ts
        {
            return Err(DagError::InvalidTimestamp {
                block_id: header.id,
                timestamp_ms: header.timestamp_ms,
                max_parent_ts_ms: max_parent_ts,
            });
        }

        Ok(())
    }

    /// Selects the parent with highest `blue_work`, tie-broken deterministically by lowest hash.
    fn select_best_parent(&self, candidates: &[Hash]) -> Option<Hash> {
        candidates
            .iter()
            .copied()
            .max_by(|a, b| self.compare_work_priority(a, b))
    }

    /// Ordering where greater means higher priority: higher `blue_work`, then lower `Hash`.
    fn compare_work_priority(&self, a: &Hash, b: &Hash) -> Ordering {
        let wa = self.nodes[a].ghostdag.blue_work;
        let wb = self.nodes[b].ghostdag.blue_work;
        wa.cmp(&wb).then_with(|| b.cmp(a))
    }

    /// Runs the core GHOSTDAG mergeset + k-cluster coloring for a block (or virtual block)
    /// referencing `parents` with block work `own_work`.
    fn compute_ghostdag_for_parents(
        &self,
        block_id: &Hash,
        parents: &[Hash],
        own_work: u128,
    ) -> Result<ComputedGhostdag, DagError> {
        let selected_parent = self
            .select_best_parent(parents)
            .ok_or(DagError::MissingParents(*block_id))?;

        let sp_past = self.compute_past_inclusive(&[selected_parent]);
        let mergeset_ordered = self.compute_sorted_mergeset(parents, &sp_past);

        let mut tentative_blue_set = self.blue_set_of(&selected_parent);
        let mut mergeset_blues = vec![selected_parent];
        let mut mergeset_reds = Vec::new();

        for candidate in mergeset_ordered {
            if self.is_k_cluster_blue_candidate(&candidate, &tentative_blue_set) {
                tentative_blue_set.insert(candidate);
                mergeset_blues.push(candidate);
            } else {
                mergeset_reds.push(candidate);
            }
        }

        let sp_data = &self.nodes[&selected_parent].ghostdag;
        let blue_score = sp_data.blue_score + mergeset_blues.len() as u64;

        let mut blue_work = sp_data.blue_work;
        for b in &mergeset_blues {
            if *b == selected_parent {
                continue;
            }
            blue_work = blue_work
                .checked_add(self.nodes[b].header.work)
                .ok_or(DagError::WorkOverflow(*block_id))?;
        }
        blue_work = blue_work
            .checked_add(own_work)
            .ok_or(DagError::WorkOverflow(*block_id))?;

        Ok(ComputedGhostdag {
            selected_parent,
            mergeset_blues,
            mergeset_reds,
            blue_score,
            blue_work,
        })
    }

    /// Computes `past(roots) U roots` via BFS.
    fn compute_past_inclusive(&self, roots: &[Hash]) -> HashSet<Hash> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for &r in roots {
            if visited.insert(r) {
                queue.push_back(r);
            }
        }
        while let Some(cur) = queue.pop_front() {
            for &p in &self.nodes[&cur].header.parents {
                if visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        visited
    }

    /// Computes `mergeset(B) = (past(B) \ past_inclusive(selected_parent))` in deterministic
    /// topological order using Kahn's algorithm with a `(blue_work, Hash)` tie-breaker.
    fn compute_sorted_mergeset(
        &self,
        parents: &[Hash],
        sp_past_inclusive: &HashSet<Hash>,
    ) -> Vec<Hash> {
        let mut mergeset = HashSet::new();
        let mut queue = VecDeque::new();

        for &p in parents {
            if !sp_past_inclusive.contains(&p) && mergeset.insert(p) {
                queue.push_back(p);
            }
        }

        while let Some(cur) = queue.pop_front() {
            for &gp in &self.nodes[&cur].header.parents {
                if !sp_past_inclusive.contains(&gp) && mergeset.insert(gp) {
                    queue.push_back(gp);
                }
            }
        }

        if mergeset.is_empty() {
            return Vec::new();
        }

        // Build in-degree and children map restricted to `mergeset`.
        let mut in_degree: HashMap<Hash, usize> = HashMap::with_capacity(mergeset.len());
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::with_capacity(mergeset.len());

        for &id in &mergeset {
            let mut deg = 0usize;
            for &p in &self.nodes[&id].header.parents {
                if mergeset.contains(&p) {
                    deg += 1;
                    children.entry(p).or_default().push(id);
                }
            }
            in_degree.insert(id, deg);
        }

        // Deterministic min-heap via BTreeSet ordered by (blue_work ascending, Hash ascending).
        let mut ready: BTreeSet<(u128, Hash)> = BTreeSet::new();
        for (&id, &deg) in &in_degree {
            if deg == 0 {
                ready.insert((self.nodes[&id].ghostdag.blue_work, id));
            }
        }

        let mut ordered = Vec::with_capacity(mergeset.len());
        while let Some((_, id)) = ready.pop_first() {
            ordered.push(id);
            if let Some(ch_list) = children.get(&id) {
                for &ch in ch_list {
                    let deg = in_degree.get_mut(&ch).expect("child in mergeset");
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert((self.nodes[&ch].ghostdag.blue_work, ch));
                    }
                }
            }
        }

        ordered
    }

    /// Collects the full blue set of `block_id` (including `block_id` itself and `genesis`)
    /// by walking its selected-parent chain.
    fn blue_set_of(&self, block_id: &Hash) -> HashSet<Hash> {
        let mut blues = HashSet::new();
        blues.insert(*block_id);
        let mut cur = *block_id;
        loop {
            let data = &self.nodes[&cur].ghostdag;
            for &b in &data.mergeset_blues {
                blues.insert(b);
            }
            match data.selected_parent {
                Some(sp) => cur = sp,
                None => {
                    blues.insert(cur);
                    break;
                }
            }
        }
        blues
    }

    /// Checks whether adding `candidate` to `blue_set` preserves the exact GHOSTDAG `k`-cluster
    /// invariant: every vertex `v` in `blue_set U {candidate}` has `|anticone(v) ∩ blue| <= k`.
    fn is_k_cluster_blue_candidate(&self, candidate: &Hash, blue_set: &HashSet<Hash>) -> bool {
        let mut cand_anticone = Vec::new();
        for &b in blue_set {
            if b == *candidate {
                continue;
            }
            if !self.is_ancestor(&b, candidate) && !self.is_ancestor(candidate, &b) {
                cand_anticone.push(b);
                if cand_anticone.len() > self.k {
                    return false;
                }
            }
        }

        for u in &cand_anticone {
            let mut u_anticone = 0usize;
            for &y in blue_set {
                if y == *u {
                    continue;
                }
                if !self.is_ancestor(&y, u) && !self.is_ancestor(u, &y) {
                    u_anticone += 1;
                    if u_anticone + 1 > self.k {
                        return false;
                    }
                }
            }
        }

        true
    }

    /// Returns `true` if `ancestor` is in `past(descendant)` (strict ancestor).
    ///
    /// Uses `topo_height` pruning for soundness and speed.
    pub fn is_ancestor(&self, ancestor: &Hash, descendant: &Hash) -> bool {
        if ancestor == descendant {
            return false;
        }
        let Some(anc_node) = self.nodes.get(ancestor) else {
            return false;
        };
        let Some(desc_node) = self.nodes.get(descendant) else {
            return false;
        };
        let anc_height = anc_node.ghostdag.topo_height;
        if desc_node.ghostdag.topo_height <= anc_height {
            return false;
        }

        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for &p in &desc_node.header.parents {
            if p == *ancestor {
                return true;
            }
            if self.nodes[&p].ghostdag.topo_height > anc_height && visited.insert(p) {
                queue.push_back(p);
            }
        }

        while let Some(cur) = queue.pop_front() {
            for &p in &self.nodes[&cur].header.parents {
                if p == *ancestor {
                    return true;
                }
                if self.nodes[&p].ghostdag.topo_height > anc_height && visited.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        false
    }

    /// Returns the selected-parent chain from `genesis` to `tip` (inclusive).
    pub fn selected_chain(&self, tip: &Hash) -> Option<Vec<Hash>> {
        if !self.nodes.contains_key(tip) {
            return None;
        }
        let mut chain = Vec::new();
        let mut cur = *tip;
        loop {
            chain.push(cur);
            match self.nodes[&cur].ghostdag.selected_parent {
                Some(sp) => cur = sp,
                None => break,
            }
        }
        chain.reverse();
        Some(chain)
    }

    /// Produces the deterministic canonical linear ordering of `past(tip) U {tip}`.
    pub fn ordered_blocks_for_tip(&self, tip: &Hash) -> Option<Vec<Hash>> {
        let chain = self.selected_chain(tip)?;
        let mut ordered = Vec::new();
        let mut emitted = HashSet::new();

        for block_id in chain {
            let data = &self.nodes[&block_id].ghostdag;
            for &b in &data.mergeset_blues {
                if emitted.insert(b) {
                    ordered.push(b);
                }
            }
            for &r in &data.mergeset_reds {
                if emitted.insert(r) {
                    ordered.push(r);
                }
            }
            if emitted.insert(block_id) {
                ordered.push(block_id);
            }
        }

        Some(ordered)
    }

    /// Produces the deterministic canonical linear ordering of ALL blocks currently in the DAG,
    /// using a virtual block referencing all current tips.
    ///
    /// Two independent DAG instances holding the same set of blocks always produce the
    /// exact same sequence regardless of block arrival order.
    pub fn ordered_blocks(&self) -> Vec<Hash> {
        let tips = self.tips();
        if tips.len() == 1 {
            return self
                .ordered_blocks_for_tip(&tips[0])
                .expect("single tip exists");
        }

        let virtual_id = [0xffu8; 32];
        let computed = self
            .compute_ghostdag_for_parents(&virtual_id, &tips, 0)
            .expect("virtual block over valid tips must succeed");

        let mut ordered = self
            .ordered_blocks_for_tip(&computed.selected_parent)
            .expect("selected tip exists");
        let mut emitted: HashSet<Hash> = ordered.iter().copied().collect();

        for b in computed.mergeset_blues {
            if emitted.insert(b) {
                ordered.push(b);
            }
        }
        for r in computed.mergeset_reds {
            if emitted.insert(r) {
                ordered.push(r);
            }
        }

        ordered
    }

    /// Deterministically resolves double-spend conflicts across concurrent DAG blocks by
    /// executing transactions in canonical `ordered_blocks()` sequence.
    pub fn resolve_conflicts(
        &self,
        block_txs: &HashMap<Hash, Vec<DagTransaction>>,
    ) -> ConflictResolution {
        let mut spent_inputs: HashSet<Hash> = HashSet::new();
        let mut accepted = Vec::new();
        let mut rejected_double_spends = Vec::new();

        for block_id in self.ordered_blocks() {
            let Some(txs) = block_txs.get(&block_id) else {
                continue;
            };
            for tx in txs {
                if let Some(&conflict) = tx
                    .spent_inputs
                    .iter()
                    .find(|inp| spent_inputs.contains(*inp))
                {
                    rejected_double_spends.push((block_id, tx.tx_id, conflict));
                } else {
                    for &inp in &tx.spent_inputs {
                        spent_inputs.insert(inp);
                    }
                    accepted.push((block_id, tx.tx_id));
                }
            }
        }

        ConflictResolution {
            accepted,
            rejected_double_spends,
        }
    }

    /// Computes the selected-chain reorganization depth when switching from `old_tip` to `new_tip`.
    ///
    /// Returns the number of selected-chain blocks rolled back above the lowest common ancestor.
    pub fn reorg_depth(&self, old_tip: &Hash, new_tip: &Hash) -> Option<usize> {
        let old_chain = self.selected_chain(old_tip)?;
        let new_chain = self.selected_chain(new_tip)?;
        let common_prefix = old_chain
            .iter()
            .zip(new_chain.iter())
            .take_while(|(a, b)| a == b)
            .count();
        Some(old_chain.len().saturating_sub(common_prefix))
    }

    /// Computes anti-reorg finality metrics for `block_id` relative to the current `selected_tip()`.
    pub fn confirmation_metrics(&self, block_id: &Hash) -> Option<ConfirmationMetrics> {
        let target = self.nodes.get(block_id)?;
        let tip = self.selected_tip();
        let tip_data = &self.nodes[&tip].ghostdag;

        let chain = self.selected_chain(&tip)?;
        let is_in_selected_chain = chain.contains(block_id);
        let tip_blues = self.blue_set_of(&tip);
        let is_blue_from_tip = tip_blues.contains(block_id);

        let confirming_blue_score = if is_blue_from_tip {
            tip_data
                .blue_score
                .saturating_sub(target.ghostdag.blue_score)
        } else {
            0
        };
        let confirming_blue_work = if is_blue_from_tip {
            tip_data.blue_work.saturating_sub(target.ghostdag.blue_work)
        } else {
            0
        };
        let confirmation_blue_work_ratio =
            confirming_blue_work as f64 / tip_data.blue_work.max(1) as f64;
        let estimated_finalized = is_blue_from_tip && confirming_blue_score >= (2 * self.k) as u64;

        Some(ConfirmationMetrics {
            block_id: *block_id,
            selected_tip: tip,
            is_in_selected_chain,
            is_blue_from_tip,
            confirming_blue_score,
            confirming_blue_work,
            confirmation_blue_work_ratio,
            estimated_finalized,
        })
    }
}
