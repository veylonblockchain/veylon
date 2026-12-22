//! Optimistic Block-STM Parallel Execution Engine.
//!
//! Executes a block of deterministic EVM-style state-machine transactions
//! (full-value transfers, nonce checks, gas accounting, and contract storage
//! read/write operations) speculatively across multiple threads using a
//! multi-version in-memory store (`MVMemory`), validates per-transaction read
//! sets, and deterministically re-executes any conflicting transactions.
//!
//! Strict invariant: parallel execution ALWAYS produces the exact same final
//! BLAKE3 state root, account states, gas usage, and transaction receipts as
//! sequential execution.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

/// Canonical 20-byte EVM account address.
pub type Address = [u8; 20];
/// Canonical 32-byte contract storage slot key.
pub type StorageKey = [u8; 32];
/// Canonical 32-byte BLAKE3 hash.
pub type Hash32 = [u8; 32];

/// Base gas cost of a value transfer transaction.
pub const BASE_TX_GAS: u64 = 21_000;
/// Gas cost per storage slot write/update operation.
pub const STORAGE_OP_GAS: u64 = 5_000;

/// Single account state (balance, nonce, and deterministic sorted storage slots).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountState {
    pub balance: u128,
    pub nonce: u64,
    pub storage: BTreeMap<StorageKey, u128>,
}

/// Deterministic world state with canonical BLAKE3 state root computation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldState {
    pub accounts: BTreeMap<Address, AccountState>,
}

impl WorldState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_balance(&mut self, addr: Address, balance: u128) {
        self.accounts.entry(addr).or_default().balance = balance;
    }

    pub fn balance_of(&self, addr: &Address) -> u128 {
        self.accounts.get(addr).map_or(0, |a| a.balance)
    }

    pub fn nonce_of(&self, addr: &Address) -> u64 {
        self.accounts.get(addr).map_or(0, |a| a.nonce)
    }

    pub fn storage_of(&self, addr: &Address, key: &StorageKey) -> u128 {
        self.accounts
            .get(addr)
            .and_then(|a| a.storage.get(key))
            .copied()
            .unwrap_or(0)
    }

    /// Compute canonical domain-separated BLAKE3 state root over all non-empty accounts.
    pub fn state_root(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(b"veylon.evm.world_state_root.v1");
        for (addr, acct) in &self.accounts {
            if acct.balance == 0 && acct.nonce == 0 && acct.storage.values().all(|&v| v == 0) {
                continue;
            }
            h.update(addr);
            h.update(&acct.balance.to_le_bytes());
            h.update(&acct.nonce.to_le_bytes());
            let non_zero_slots = acct.storage.iter().filter(|(_, &v)| v != 0).count() as u64;
            h.update(&non_zero_slots.to_le_bytes());
            for (slot, &val) in &acct.storage {
                if val != 0 {
                    h.update(slot);
                    h.update(&val.to_le_bytes());
                }
            }
        }
        *h.finalize().as_bytes()
    }
}

/// Deterministic state-machine operation carried by an `EvmTx`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxOp {
    /// Pure native value transfer (supports full `u128` value, fixing the legacy `value: 0` limit).
    Transfer,
    /// Write a value into contract `to`'s storage slot.
    StorageWrite { key: StorageKey, value: u128 },
    /// Read contract `to`'s storage slot and add `delta` (saturating/checked).
    StorageAdd { key: StorageKey, delta: u128 },
    /// Move `amount` between two storage slots inside contract `to`.
    StorageTransferSlot {
        from_key: StorageKey,
        to_key: StorageKey,
        amount: u128,
    },
}

/// Deterministic EVM-compatible transaction for Block-STM execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmTx {
    pub sender: Address,
    pub to: Address,
    pub nonce: u64,
    /// Full native transfer value (no `value: 0` restriction).
    pub value: u128,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub op: TxOp,
}

/// Execution outcome of a single transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionStatus {
    Success,
    InvalidNonce,
    InsufficientBalance,
    OutOfGas,
    StorageUnderflow,
    Overflow,
}

/// Receipt emitted for each executed transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxReceipt {
    pub tx_index: usize,
    pub status: ExecutionStatus,
    pub gas_used: u64,
    pub fee_paid: u128,
}

/// Result of executing a full block of transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockExecutionResult {
    pub receipts: Vec<TxReceipt>,
    pub state_root: Hash32,
    pub total_gas_used: u64,
    pub total_fees_collected: u128,
    /// Number of speculative conflict re-executions performed (0 for sequential).
    pub reexecutions: usize,
}

/// Fine-grained state key used by Block-STM multi-version memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum StateLocation {
    Balance(Address),
    Nonce(Address),
    Storage(Address, StorageKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VersionEntry {
    incarnation: u32,
    value: u128,
}

type ReadVersion = Option<(usize, u32)>;

/// Single speculative execution outcome for transaction `tx_idx`.
#[derive(Clone, Debug)]
struct SpeculativeOutcome {
    receipt: TxReceipt,
    read_set: Vec<(StateLocation, ReadVersion)>,
    write_set: BTreeMap<StateLocation, u128>,
}

/// Multi-version in-memory state (`MVMemory`) indexed by `StateLocation` and `tx_idx`.
struct MvMemory {
    versions: RwLock<BTreeMap<StateLocation, BTreeMap<usize, VersionEntry>>>,
}

impl MvMemory {
    fn new() -> Self {
        Self {
            versions: RwLock::new(BTreeMap::new()),
        }
    }

    /// Read the highest version written by any transaction strictly before `tx_idx`.
    fn read_before(
        &self,
        initial: &WorldState,
        loc: StateLocation,
        tx_idx: usize,
    ) -> (u128, ReadVersion) {
        let guard = self.versions.read().expect("MVMemory read lock poisoned");
        if let Some(loc_map) = guard.get(&loc) {
            if let Some((&writer_idx, entry)) = loc_map.range(..tx_idx).next_back() {
                return (entry.value, Some((writer_idx, entry.incarnation)));
            }
        }
        (read_base(initial, loc), None)
    }

    /// Replace all writes for `tx_idx` from its previous incarnation with `new_writes`.
    fn replace_writes(
        &self,
        tx_idx: usize,
        incarnation: u32,
        prev_written_locs: &BTreeSet<StateLocation>,
        new_writes: &BTreeMap<StateLocation, u128>,
    ) {
        let mut guard = self.versions.write().expect("MVMemory write lock poisoned");
        for loc in prev_written_locs {
            if !new_writes.contains_key(loc) {
                if let Some(loc_map) = guard.get_mut(loc) {
                    loc_map.remove(&tx_idx);
                }
            }
        }
        for (&loc, &value) in new_writes {
            guard
                .entry(loc)
                .or_default()
                .insert(tx_idx, VersionEntry { incarnation, value });
        }
    }

    /// Validate that every location in `read_set` still resolves to the exact same version before `tx_idx`.
    fn validate_read_set(&self, tx_idx: usize, read_set: &[(StateLocation, ReadVersion)]) -> bool {
        let guard = self.versions.read().expect("MVMemory read lock poisoned");
        for &(loc, expected_version) in read_set {
            let actual_version = guard
                .get(&loc)
                .and_then(|loc_map| loc_map.range(..tx_idx).next_back())
                .map(|(&writer_idx, entry)| (writer_idx, entry.incarnation));
            if actual_version != expected_version {
                return false;
            }
        }
        true
    }

    /// Materialize all final validated versions on top of `initial` and credit block fees to `coinbase`.
    fn materialize(&self, initial: &WorldState, coinbase: Address, total_fees: u128) -> WorldState {
        let mut final_state = initial.clone();
        let guard = self.versions.read().expect("MVMemory read lock poisoned");
        for (&loc, loc_map) in guard.iter() {
            if let Some((_, entry)) = loc_map.iter().next_back() {
                apply_location(&mut final_state, loc, entry.value);
            }
        }
        if total_fees > 0 {
            let cb = final_state.accounts.entry(coinbase).or_default();
            cb.balance = cb.balance.saturating_add(total_fees);
        }
        final_state
    }
}

fn read_base(state: &WorldState, loc: StateLocation) -> u128 {
    match loc {
        StateLocation::Balance(addr) => state.balance_of(&addr),
        StateLocation::Nonce(addr) => u128::from(state.nonce_of(&addr)),
        StateLocation::Storage(addr, key) => state.storage_of(&addr, &key),
    }
}

fn apply_location(state: &mut WorldState, loc: StateLocation, value: u128) {
    match loc {
        StateLocation::Balance(addr) => {
            state.accounts.entry(addr).or_default().balance = value;
        }
        StateLocation::Nonce(addr) => {
            state.accounts.entry(addr).or_default().nonce = value as u64;
        }
        StateLocation::Storage(addr, key) => {
            let acct = state.accounts.entry(addr).or_default();
            if value == 0 {
                acct.storage.remove(&key);
            } else {
                acct.storage.insert(key, value);
            }
        }
    }
}

fn required_gas(op: &TxOp) -> u64 {
    match op {
        TxOp::Transfer => BASE_TX_GAS,
        TxOp::StorageWrite { .. } | TxOp::StorageAdd { .. } => BASE_TX_GAS + STORAGE_OP_GAS,
        TxOp::StorageTransferSlot { .. } => BASE_TX_GAS + 2 * STORAGE_OP_GAS,
    }
}

/// Execute a single transaction against a closure providing versioned reads.
fn execute_tx_with_reader<F>(tx_index: usize, tx: &EvmTx, mut read_fn: F) -> SpeculativeOutcome
where
    F: FnMut(StateLocation) -> (u128, ReadVersion),
{
    let mut read_set: Vec<(StateLocation, ReadVersion)> = Vec::new();
    let mut local_writes: BTreeMap<StateLocation, u128> = BTreeMap::new();

    let mut get = |writes: &BTreeMap<StateLocation, u128>, loc: StateLocation| -> u128 {
        if let Some(&v) = writes.get(&loc) {
            return v;
        }
        let (val, ver) = read_fn(loc);
        read_set.push((loc, ver));
        val
    };

    let gas_needed = required_gas(&tx.op);
    if tx.gas_limit < gas_needed {
        return SpeculativeOutcome {
            receipt: TxReceipt {
                tx_index,
                status: ExecutionStatus::OutOfGas,
                gas_used: 0,
                fee_paid: 0,
            },
            read_set,
            write_set: local_writes,
        };
    }

    let expected_nonce = get(&local_writes, StateLocation::Nonce(tx.sender)) as u64;
    if tx.nonce != expected_nonce {
        return SpeculativeOutcome {
            receipt: TxReceipt {
                tx_index,
                status: ExecutionStatus::InvalidNonce,
                gas_used: 0,
                fee_paid: 0,
            },
            read_set,
            write_set: local_writes,
        };
    }

    let Some(fee) = u128::from(gas_needed).checked_mul(tx.gas_price) else {
        return SpeculativeOutcome {
            receipt: TxReceipt {
                tx_index,
                status: ExecutionStatus::Overflow,
                gas_used: 0,
                fee_paid: 0,
            },
            read_set,
            write_set: local_writes,
        };
    };

    let Some(total_debit) = tx.value.checked_add(fee) else {
        return SpeculativeOutcome {
            receipt: TxReceipt {
                tx_index,
                status: ExecutionStatus::Overflow,
                gas_used: 0,
                fee_paid: 0,
            },
            read_set,
            write_set: local_writes,
        };
    };

    let sender_bal = get(&local_writes, StateLocation::Balance(tx.sender));
    if sender_bal < total_debit {
        return SpeculativeOutcome {
            receipt: TxReceipt {
                tx_index,
                status: ExecutionStatus::InsufficientBalance,
                gas_used: 0,
                fee_paid: 0,
            },
            read_set,
            write_set: local_writes,
        };
    }

    // Apply balance transfer & nonce increment into local write buffer.
    local_writes.insert(
        StateLocation::Nonce(tx.sender),
        u128::from(expected_nonce + 1),
    );
    local_writes.insert(StateLocation::Balance(tx.sender), sender_bal - total_debit);

    if tx.value > 0 {
        let to_bal = get(&local_writes, StateLocation::Balance(tx.to));
        let Some(new_to_bal) = to_bal.checked_add(tx.value) else {
            return SpeculativeOutcome {
                receipt: TxReceipt {
                    tx_index,
                    status: ExecutionStatus::Overflow,
                    gas_used: 0,
                    fee_paid: 0,
                },
                read_set,
                write_set: BTreeMap::new(),
            };
        };
        local_writes.insert(StateLocation::Balance(tx.to), new_to_bal);
    }

    // Execute contract storage operation (if any).
    match tx.op {
        TxOp::Transfer => {}
        TxOp::StorageWrite { key, value } => {
            local_writes.insert(StateLocation::Storage(tx.to, key), value);
        }
        TxOp::StorageAdd { key, delta } => {
            let cur = get(&local_writes, StateLocation::Storage(tx.to, key));
            let Some(next) = cur.checked_add(delta) else {
                return SpeculativeOutcome {
                    receipt: TxReceipt {
                        tx_index,
                        status: ExecutionStatus::Overflow,
                        gas_used: 0,
                        fee_paid: 0,
                    },
                    read_set,
                    write_set: BTreeMap::new(),
                };
            };
            local_writes.insert(StateLocation::Storage(tx.to, key), next);
        }
        TxOp::StorageTransferSlot {
            from_key,
            to_key,
            amount,
        } => {
            let from_val = get(&local_writes, StateLocation::Storage(tx.to, from_key));
            if from_val < amount {
                return SpeculativeOutcome {
                    receipt: TxReceipt {
                        tx_index,
                        status: ExecutionStatus::StorageUnderflow,
                        gas_used: 0,
                        fee_paid: 0,
                    },
                    read_set,
                    write_set: BTreeMap::new(),
                };
            }
            local_writes.insert(StateLocation::Storage(tx.to, from_key), from_val - amount);
            let to_val = get(&local_writes, StateLocation::Storage(tx.to, to_key));
            let Some(new_to_val) = to_val.checked_add(amount) else {
                return SpeculativeOutcome {
                    receipt: TxReceipt {
                        tx_index,
                        status: ExecutionStatus::Overflow,
                        gas_used: 0,
                        fee_paid: 0,
                    },
                    read_set,
                    write_set: BTreeMap::new(),
                };
            };
            local_writes.insert(StateLocation::Storage(tx.to, to_key), new_to_val);
        }
    }

    SpeculativeOutcome {
        receipt: TxReceipt {
            tx_index,
            status: ExecutionStatus::Success,
            gas_used: gas_needed,
            fee_paid: fee,
        },
        read_set,
        write_set: local_writes,
    }
}

/// Deterministic sequential reference executor.
pub fn execute_sequential(
    initial_state: &WorldState,
    txs: &[EvmTx],
    coinbase: Address,
) -> (WorldState, BlockExecutionResult) {
    let mut state = initial_state.clone();
    let mut receipts = Vec::with_capacity(txs.len());
    let mut total_gas_used = 0u64;
    let mut total_fees = 0u128;

    for (idx, tx) in txs.iter().enumerate() {
        let outcome = execute_tx_with_reader(idx, tx, |loc| (read_base(&state, loc), None));
        for (loc, val) in outcome.write_set {
            apply_location(&mut state, loc, val);
        }
        total_gas_used = total_gas_used.saturating_add(outcome.receipt.gas_used);
        total_fees = total_fees.saturating_add(outcome.receipt.fee_paid);
        receipts.push(outcome.receipt);
    }

    if total_fees > 0 {
        let cb = state.accounts.entry(coinbase).or_default();
        cb.balance = cb.balance.saturating_add(total_fees);
    }

    let state_root = state.state_root();
    (
        state,
        BlockExecutionResult {
            receipts,
            state_root,
            total_gas_used,
            total_fees_collected: total_fees,
            reexecutions: 0,
        },
    )
}

/// Optimistic Block-STM parallel executor using `std::thread::scope` and `MVMemory`.
///
/// Wave 0 speculatively executes all transactions in parallel across `num_threads`
/// worker threads. Subsequent validation rounds verify every transaction's read set
/// against `MVMemory` and re-execute only conflicted transactions until all `0..n`
/// validate cleanly, guaranteeing byte-identical output to `execute_sequential`.
pub fn execute_parallel_block_stm(
    initial_state: &WorldState,
    txs: &[EvmTx],
    coinbase: Address,
    num_threads: usize,
) -> (WorldState, BlockExecutionResult) {
    let n = txs.len();
    if n == 0 {
        let state = initial_state.clone();
        let state_root = state.state_root();
        return (
            state,
            BlockExecutionResult {
                receipts: Vec::new(),
                state_root,
                total_gas_used: 0,
                total_fees_collected: 0,
                reexecutions: 0,
            },
        );
    }

    let workers = num_threads.max(1).min(n);
    let mv = MvMemory::new();
    let mut incarnations = vec![0u32; n];
    let mut written_locs: Vec<BTreeSet<StateLocation>> = vec![BTreeSet::new(); n];
    let mut outcomes: Vec<Option<SpeculativeOutcome>> = vec![None; n];
    let mut reexecutions = 0usize;

    // Initial parallel speculative execution wave across all transactions.
    let mut to_execute: Vec<usize> = (0..n).collect();

    loop {
        if !to_execute.is_empty() {
            let chunk_size = to_execute.len().div_ceil(workers);
            let wave_results: Vec<(usize, SpeculativeOutcome)> = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in to_execute.chunks(chunk_size) {
                    let mv_ref = &mv;
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for &tx_idx in chunk {
                            let outcome = execute_tx_with_reader(tx_idx, &txs[tx_idx], |loc| {
                                mv_ref.read_before(initial_state, loc, tx_idx)
                            });
                            local.push((tx_idx, outcome));
                        }
                        local
                    }));
                }
                let mut merged = Vec::with_capacity(to_execute.len());
                for h in handles {
                    merged.extend(h.join().expect("Block-STM worker panicked"));
                }
                merged
            });

            // Commit wave results into MVMemory in deterministic tx order.
            for (tx_idx, outcome) in wave_results {
                let inc = incarnations[tx_idx];
                mv.replace_writes(tx_idx, inc, &written_locs[tx_idx], &outcome.write_set);
                written_locs[tx_idx] = outcome.write_set.keys().copied().collect();
                outcomes[tx_idx] = Some(outcome);
            }
        }

        // Deterministic validation pass: check read sets in order 0..n.
        to_execute.clear();
        for (tx_idx, maybe_outcome) in outcomes.iter().enumerate() {
            let outcome = maybe_outcome.as_ref().expect("tx executed");
            if !mv.validate_read_set(tx_idx, &outcome.read_set) {
                incarnations[tx_idx] += 1;
                reexecutions += 1;
                to_execute.push(tx_idx);
            }
        }

        if to_execute.is_empty() {
            break;
        }
    }

    let mut receipts = Vec::with_capacity(n);
    let mut total_gas_used = 0u64;
    let mut total_fees = 0u128;
    for outcome in outcomes.into_iter().flatten() {
        total_gas_used = total_gas_used.saturating_add(outcome.receipt.gas_used);
        total_fees = total_fees.saturating_add(outcome.receipt.fee_paid);
        receipts.push(outcome.receipt);
    }

    let final_state = mv.materialize(initial_state, coinbase, total_fees);
    let state_root = final_state.state_root();
    (
        final_state,
        BlockExecutionResult {
            receipts,
            state_root,
            total_gas_used,
            total_fees_collected: total_fees,
            reexecutions,
        },
    )
}
