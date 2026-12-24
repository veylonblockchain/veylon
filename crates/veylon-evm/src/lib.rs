//! veylon-evm: sandboxed, deterministic, gas-metered EVM execution (T9).
//!
//! ISOLATED ADD-ON. Not wired into L1 consensus, block validation or the node RPC: nothing on
//! the Veylon chain executes EVM code yet. Pure function: bytecode + calldata + gas limit +
//! in-memory state view in; result + deterministic storage diff out. Built on revm.
//!
//! Sandbox guarantees:
//! * No host access: the database is an in-memory CacheDB<EmptyDB> built from the caller's
//!   StateView; no filesystem, network or system clock. The block context (number, timestamp,
//!   coinbase, prevrandao, base fee) is FIXED, so every run is bit-for-bit reproducible.
//! * Exact Ethereum gas accounting (revm, pinned hard fork SPEC), intrinsic gas included.
//! * Hard caps: gas <= MAX_GAS_LIMIT (also bounds executed steps: every opcode except STOP
//!   costs >= 1 gas), code <= MAX_CODE_SIZE, calldata <= MAX_CALLDATA, memory <= MEMORY_LIMIT,
//!   call depth 1024.
//! * Failures never panic the host: halts come back as Status::Halt; an unexpected engine
//!   panic is caught and returned as EvmError::Internal. Non-successful calls return an EMPTY
//!   diff; the input state is only read, never mutated.
#![forbid(unsafe_code)]

use revm::context::result::{ExecutionResult, Output};
use revm::context::{Context, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, Bytes, TxKind, B256, U256};
use revm::state::{AccountInfo, Bytecode};
use revm::{ExecuteEvm, MainBuilder, MainContext};
use std::collections::BTreeMap;

pub use revm::primitives::{address, keccak256, Address as EvmAddress, U256 as EvmU256};

/// Pinned hard fork: the gas schedule and opcode set never change under the caller.
pub const SPEC: SpecId = SpecId::PRAGUE;
pub const MAX_GAS_LIMIT: u64 = 30_000_000;
/// EIP-170 runtime code size limit.
pub const MAX_CODE_SIZE: usize = 24_576;
pub const MAX_CALLDATA: usize = 128 * 1024;
pub const MEMORY_LIMIT: u64 = 16 * 1024 * 1024;
/// Chain id reported by CHAINID inside the sandbox ("VEYL").
pub const SANDBOX_CHAIN_ID: u64 = 0x5645_594c;
/// Address where the code passed to execute_call is installed.
pub const SANDBOX_CONTRACT: Address = address!("0x0000000000000000000000000000000000005645");
/// Fixed msg.sender / tx.origin.
pub const SANDBOX_CALLER: Address = address!("0x00000000000000000000000000000000000c0ffe");

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    pub balance: U256,
    pub nonce: u64,
    pub code: Vec<u8>,
    pub storage: BTreeMap<U256, U256>,
}

/// Read-only input state (ordered maps => deterministic iteration).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateView {
    pub accounts: BTreeMap<Address, AccountState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotChange {
    pub old: U256,
    pub new: U256,
}

/// Deterministic diff of a successful call (sorted by address, then slot).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateDiff {
    pub storage: BTreeMap<(Address, U256), SlotChange>,
    /// Newly created contracts: address -> runtime code.
    pub created: BTreeMap<Address, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Success,
    /// REVERT opcode: unused gas returned, output = revert data.
    Revert,
    /// Exceptional halt (out of gas, invalid opcode, stack under/overflow, bad jump...): all gas
    /// consumed. The string is revm's halt reason.
    Halt(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallOutcome {
    pub status: Status,
    /// Gas charged (receipt value: intrinsic + execution - refund).
    pub gas_used: u64,
    pub gas_refunded: u64,
    pub output: Vec<u8>,
    pub logs: usize,
    /// Empty unless status == Success.
    pub diff: StateDiff,
    pub created_address: Option<Address>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmError {
    /// Rejected before execution (limits, gas below intrinsic cost, ...).
    Invalid(String),
    /// Unexpected engine failure (caught panic / db error). Never a host crash.
    Internal(String),
}

impl std::fmt::Display for EvmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvmError::Invalid(s) => write!(f, "invalid call: {s}"),
            EvmError::Internal(s) => write!(f, "evm internal error: {s}"),
        }
    }
}
impl std::error::Error for EvmError {}

impl StateView {
    /// Apply the diff of a successful call (to chain sandboxed calls).
    pub fn apply(&mut self, diff: &StateDiff) {
        for (addr, code) in &diff.created {
            let a = self.accounts.entry(*addr).or_default();
            a.code = code.clone();
            a.nonce = a.nonce.max(1);
        }
        for ((addr, slot), ch) in &diff.storage {
            let a = self.accounts.entry(*addr).or_default();
            if ch.new.is_zero() {
                a.storage.remove(slot);
            } else {
                a.storage.insert(*slot, ch.new);
            }
        }
    }
    pub fn sload(&self, addr: &Address, slot: U256) -> U256 {
        self.accounts.get(addr).and_then(|a| a.storage.get(&slot).copied()).unwrap_or(U256::ZERO)
    }
}

fn check_limits(code_len: usize, data_len: usize, gas_limit: u64) -> Result<(), EvmError> {
    if gas_limit > MAX_GAS_LIMIT {
        return Err(EvmError::Invalid(format!("gas limit {gas_limit} exceeds sandbox cap {MAX_GAS_LIMIT}")));
    }
    if code_len > MAX_CODE_SIZE {
        return Err(EvmError::Invalid(format!("code size {code_len} exceeds {MAX_CODE_SIZE} bytes (EIP-170)")));
    }
    if data_len > MAX_CALLDATA {
        return Err(EvmError::Invalid(format!("calldata {data_len} bytes exceeds {MAX_CALLDATA}")));
    }
    Ok(())
}

fn build_db(state: &StateView) -> Result<CacheDB<EmptyDB>, EvmError> {
    let mut db = CacheDB::<EmptyDB>::default();
    for (addr, acc) in &state.accounts {
        if acc.code.len() > MAX_CODE_SIZE {
            return Err(EvmError::Invalid(format!("account {addr} code exceeds {MAX_CODE_SIZE} bytes")));
        }
        let mut info = AccountInfo::from_balance(acc.balance);
        info.nonce = acc.nonce;
        if !acc.code.is_empty() {
            info = info.with_code(Bytecode::new_raw(Bytes::copy_from_slice(&acc.code)));
        }
        db.insert_account_info(*addr, info);
        for (k, v) in &acc.storage {
            db.insert_account_storage(*addr, *k, *v).map_err(|e| EvmError::Internal(format!("{e:?}")))?;
        }
    }
    Ok(db)
}

/// Execution environment of one call (the sandbox uses fixed values, see SANDBOX_ENV).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecEnv {
    pub caller: Address,
    pub caller_nonce: u64,
    pub block_number: u64,
    pub timestamp: u64,
    pub chain_id: u64,
}

const SANDBOX_ENV: ExecEnv = ExecEnv { caller: SANDBOX_CALLER, caller_nonce: 0, block_number: 1, timestamp: 1_765_400_000, chain_id: SANDBOX_CHAIN_ID };

/// One event log (LOG0..LOG4) emitted by a successful call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
}

/// Full result of an on-chain (T9 testnet) EVM transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutcome {
    pub outcome: CallOutcome,
    /// Logs of a successful call (empty otherwise: reverted logs are discarded, as on Ethereum).
    pub log_entries: Vec<LogEntry>,
    /// New nonces of touched accounts (caller and contracts that ran CREATE), success only.
    pub nonces: BTreeMap<Address, u64>,
    /// Final balance of every touched account, success only (only meaningful when `value` was
    /// sent or contracts hold coins: L2 uses it to move coins between accounts).
    pub balances: BTreeMap<Address, U256>,
}

/// T9 (testnet, gated by PowParams::evm_enabled in the chain): execute one transaction from
/// `env.caller` (a Veylon PQ account mapped to a 20-byte EVM address; the transaction itself is
/// authorised by an ML-DSA-65 signature on the Veylon layer, never by ECDSA). `to = None` deploys
/// `data` as init code. Deterministic: same env + state -> same outcome. `state` is only read.
pub fn execute_tx(env: ExecEnv, to: Option<Address>, data: &[u8], gas_limit: u64, state: &StateView) -> Result<TxOutcome, EvmError> {
    check_limits(0, data.len(), gas_limit)?;
    let mut view = state.clone();
    let c = view.accounts.entry(env.caller).or_default();
    c.nonce = env.caller_nonce;
    c.balance = U256::ZERO;
    let kind = match to {
        Some(a) => TxKind::Call(a),
        None => TxKind::Create,
    };
    run_full(build_db(&view)?, env, kind, data.to_vec(), U256::ZERO, gas_limit, true)
}

/// L2 variant: like `execute_tx`, but the caller keeps the balance found in `state`, `value`
/// coins move with the call (checked by the engine: balance >= value) and the outcome lists the
/// final balance of every touched account. Gas price stays 0: the L2 charges fees itself.
pub fn execute_tx_value(env: ExecEnv, to: Option<Address>, data: &[u8], value: U256, gas_limit: u64, state: &StateView) -> Result<TxOutcome, EvmError> {
    check_limits(0, data.len(), gas_limit)?;
    let mut view = state.clone();
    let c = view.accounts.entry(env.caller).or_default();
    c.nonce = env.caller_nonce;
    let kind = match to {
        Some(a) => TxKind::Call(a),
        None => TxKind::Create,
    };
    run_full(build_db(&view)?, env, kind, data.to_vec(), value, gas_limit, true)
}

fn run(db: CacheDB<EmptyDB>, kind: TxKind, data: Vec<u8>, gas_limit: u64) -> Result<CallOutcome, EvmError> {
    run_full(db, SANDBOX_ENV, kind, data, U256::ZERO, gas_limit, false).map(|t| t.outcome)
}

fn run_full(db: CacheDB<EmptyDB>, env: ExecEnv, kind: TxKind, data: Vec<u8>, value: U256, gas_limit: u64, onchain: bool) -> Result<TxOutcome, EvmError> {
    let exec = move || -> Result<TxOutcome, EvmError> {
        let ctx = Context::mainnet()
            .modify_cfg_chained(|c| {
                c.set_spec_and_mainnet_gas_params(SPEC);
                c.chain_id = env.chain_id;
                c.memory_limit = MEMORY_LIMIT;
            })
            .modify_block_chained(|b| {
                b.number = U256::from(env.block_number);
                b.timestamp = U256::from(env.timestamp);
                b.gas_limit = MAX_GAS_LIMIT;
                b.basefee = 0;
                b.beneficiary = Address::ZERO;
                b.difficulty = U256::ZERO;
                b.prevrandao = Some(B256::ZERO);
            })
            .with_db(db);
        let mut evm = ctx.build_mainnet();
        let tx = TxEnv::builder()
            .caller(env.caller)
            .kind(kind)
            .data(Bytes::from(data))
            .gas_limit(gas_limit)
            .value(value)
            .gas_price(0)
            .chain_id(Some(env.chain_id))
            .nonce(env.caller_nonce)
            .build()
            .map_err(|e| EvmError::Invalid(format!("tx: {e:?}")))?;
        let res = evm.transact(tx).map_err(|e| EvmError::Invalid(format!("{e}")))?;
        let mut full = TxOutcome { outcome: CallOutcome { status: Status::Success, gas_used: 0, gas_refunded: 0, output: vec![], logs: 0, diff: StateDiff::default(), created_address: None }, log_entries: vec![], nonces: BTreeMap::new(), balances: BTreeMap::new() };
        let mut out = CallOutcome { status: Status::Success, gas_used: 0, gas_refunded: 0, output: vec![], logs: 0, diff: StateDiff::default(), created_address: None };
        match res.result {
            ExecutionResult::Success { gas, logs, output, .. } => {
                out.gas_used = gas.tx_gas_used();
                out.gas_refunded = gas.inner_refunded();
                out.logs = logs.len();
                full.log_entries = logs.iter().map(|l| LogEntry { address: l.address, topics: l.data.topics().to_vec(), data: l.data.data.to_vec() }).collect();
                match output {
                    Output::Call(b) => out.output = b.to_vec(),
                    Output::Create(b, a) => {
                        out.output = b.to_vec();
                        out.created_address = a;
                    }
                }
                for (addr, acc) in res.state.iter() {
                    if onchain && acc.is_touched() {
                        full.nonces.insert(*addr, acc.info.nonce);
                        full.balances.insert(*addr, acc.info.balance);
                    }
                    if *addr == env.caller {
                        continue;
                    }
                    if acc.is_created() {
                        if let Some(code) = acc.info.code.as_ref() {
                            out.diff.created.insert(*addr, code.original_bytes().to_vec());
                        }
                    }
                    for (slot, s) in acc.storage.iter() {
                        if s.original_value != s.present_value {
                            out.diff.storage.insert((*addr, *slot), SlotChange { old: s.original_value, new: s.present_value });
                        }
                    }
                }
            }
            ExecutionResult::Revert { gas, logs, output } => {
                out.status = Status::Revert;
                out.gas_used = gas.tx_gas_used();
                out.logs = logs.len();
                out.output = output.to_vec();
            }
            ExecutionResult::Halt { reason, gas, logs } => {
                out.status = Status::Halt(format!("{reason:?}"));
                out.gas_used = gas.tx_gas_used();
                out.logs = logs.len();
            }
        }
        full.outcome = out;
        Ok(full)
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(exec)) {
        Ok(r) => r,
        Err(p) => {
            let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into());
            Err(EvmError::Internal(msg))
        }
    }
}

/// Execute code installed at SANDBOX_CONTRACT (its storage taken from state) with calldata and
/// gas_limit. state is only read; persist a successful call with StateView::apply.
pub fn execute_call(code: &[u8], calldata: &[u8], gas_limit: u64, state: &StateView) -> Result<CallOutcome, EvmError> {
    check_limits(code.len(), calldata.len(), gas_limit)?;
    let mut view = state.clone();
    view.accounts.entry(SANDBOX_CONTRACT).or_default().code = code.to_vec();
    view.accounts.remove(&SANDBOX_CALLER);
    run(build_db(&view)?, TxKind::Call(SANDBOX_CONTRACT), calldata.to_vec(), gas_limit)
}

/// Call a contract that already exists in state (e.g. created by deploy).
pub fn call_contract(to: Address, calldata: &[u8], gas_limit: u64, state: &StateView) -> Result<CallOutcome, EvmError> {
    check_limits(0, calldata.len(), gas_limit)?;
    let mut view = state.clone();
    view.accounts.remove(&SANDBOX_CALLER);
    run(build_db(&view)?, TxKind::Call(to), calldata.to_vec(), gas_limit)
}

/// Run init code (CREATE from SANDBOX_CALLER, nonce 0).
pub fn deploy(initcode: &[u8], gas_limit: u64, state: &StateView) -> Result<CallOutcome, EvmError> {
    check_limits(0, initcode.len(), gas_limit)?;
    let mut view = state.clone();
    view.accounts.remove(&SANDBOX_CALLER);
    run(build_db(&view)?, TxKind::Create, initcode.to_vec(), gas_limit)
}

#[cfg(test)]
mod tests;
