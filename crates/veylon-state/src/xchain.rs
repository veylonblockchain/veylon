//! T9 testnet EVM + B1-B3 testnet bridges / HTLCs: state and transition rules.
//! Gated by PowParams::evm_enabled / bridges_enabled (both true on MAINNET v2.0.0, owner decision 2026-12-12).
//! TESTNET ONLY — federated/custodial relayer set until light-client verification and external audit.
use crate::state::{State, TokenInfo};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_types::*;

/// One EVM account (contract code + storage, or an EOA nonce).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct EvmAccount {
    #[serde(with = "hexser")]
    pub code: Vec<u8>,
    pub nonce: u64,
    #[serde(skip)]
    pub storage: BTreeMap<[u8; 32], [u8; 32]>,
}

mod hexser {
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmWorld {
    pub accounts: BTreeMap<[u8; 20], EvmAccount>,
}

/// T6 snapshot encoding of one EVM account: (address, code, nonce, storage), all hex, sorted.
type EvmAccountSnap = (String, String, u64, Vec<(String, String)>);

fn hex_fixed<const N: usize, E: serde::de::Error>(s: &str) -> Result<[u8; N], E> {
    let v = hex::decode(s.trim_start_matches("0x")).map_err(E::custom)?;
    v.try_into().map_err(|_| E::custom("bad hex length"))
}

/// Full (code + nonce + storage) encoding used by T6 pruned-node state snapshots. The RPC view
/// (EvmAccount's own Serialize) keeps storage hidden.
impl Serialize for EvmWorld {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.accounts.iter().map(|(a, acc)| -> EvmAccountSnap {
            (hex::encode(a), hex::encode(&acc.code), acc.nonce, acc.storage.iter().map(|(k, v)| (hex::encode(k), hex::encode(v))).collect())
        }))
    }
}

impl<'de> Deserialize<'de> for EvmWorld {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<EvmAccountSnap>::deserialize(d)?;
        let mut accounts = BTreeMap::new();
        for (a, code, nonce, st) in v {
            let mut storage = BTreeMap::new();
            for (k, val) in st {
                storage.insert(hex_fixed::<32, D::Error>(&k)?, hex_fixed::<32, D::Error>(&val)?);
            }
            let code = hex::decode(code).map_err(serde::de::Error::custom)?;
            accounts.insert(hex_fixed::<20, D::Error>(&a)?, EvmAccount { code, nonce, storage });
        }
        Ok(EvmWorld { accounts })
    }
}

/// Input of the pluggable EVM executor (veylon-chain installs the revm-based veylon-evm one).
#[derive(Clone, Debug)]
pub struct EvmRequest {
    pub caller: [u8; 20],
    pub caller_nonce: u64,
    pub to: Option<[u8; 20]>,
    pub data: Vec<u8>,
    pub gas_limit: u64,
    pub block_number: u64,
    pub timestamp: u64,
    pub chain_id: u64,
}

/// (contract address, topics, data) of one EVM log as returned by the executor.
pub type EvmRawLog = ([u8; 20], Vec<[u8; 32]>, Vec<u8>);

#[derive(Clone, Debug, Default)]
pub struct EvmExecResult {
    pub success: bool,
    pub status_detail: String,
    pub gas_used: u64,
    pub output: Vec<u8>,
    pub logs: Vec<EvmRawLog>,
    pub created: Option<[u8; 20]>,
    pub created_code: Vec<([u8; 20], Vec<u8>)>,
    pub storage: Vec<([u8; 20], [u8; 32], [u8; 32])>,
    pub nonces: Vec<([u8; 20], u64)>,
}

/// Deterministic EVM engine. Err = invalid tx (rejected); Ok with success=false = reverted /
/// halted (included, fee charged, no state change).
pub type EvmExecutor = fn(&EvmRequest, &EvmWorld) -> Result<EvmExecResult, String>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    pub block_height: u64,
    pub tx_hash: String,
    pub log_index: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmReceipt {
    pub tx_hash: String,
    pub block_height: u64,
    pub from: String,
    pub to: Option<String>,
    pub contract_address: Option<String>,
    /// 1 = success, 0 = reverted / halted
    pub status: u8,
    pub status_detail: String,
    pub gas_used: u64,
    pub gas_limit: u64,
    pub fee: u64,
    pub output: String,
    pub logs: Vec<EvmLog>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTicket {
    pub id: String,
    pub chain: BridgeChain,
    pub owner: String,
    pub amount: u64,
    pub dest: String,
    pub created_height: u64,
    pub forced_exit_height: u64,
    /// "pending" | "released" | "forced_exit"
    pub status: String,
    pub release_tx: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Htlc {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub hash_alg: HashLock,
    pub hashlock: String,
    pub refund_height: u64,
    pub created_height: u64,
    /// "locked" | "claimed" | "refunded"
    pub status: String,
    /// revealed preimage (hex) once claimed: the counterparty uses it on the other chain
    pub preimage: String,
}

/// Bridge committee as resolved from the genesis parameters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Committee {
    pub chain: BridgeChain,
    pub threshold: u32,
    pub members: Vec<Vec<u8>>,
    pub forced_exit_blocks: u64,
}

pub fn h20(b: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(b))
}
fn h32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

/// Parse and validate the bridge committees of a genesis (only when bridges are enabled).
pub fn committees_from(pp: &veylon_pow::PowParams) -> Result<BTreeMap<BridgeChain, Committee>, String> {
    let mut out = BTreeMap::new();
    if !pp.bridges_enabled {
        return Ok(out);
    }
    for c in &pp.bridge_committees {
        let chain = BridgeChain::parse(&c.chain).ok_or_else(|| format!("unknown bridge chain {}", c.chain))?;
        let n = c.members_pk_hex.len() as u32;
        // no single relayer can mint: threshold >= 2 and a strict majority of the members
        if c.threshold < 2 || c.threshold > n || 2 * c.threshold <= n {
            return Err(format!("bridge {}: threshold {} of {} must be >= 2 and a strict majority", c.chain, c.threshold, n));
        }
        if c.forced_exit_blocks == 0 {
            return Err("bridge forced_exit_blocks must be > 0".into());
        }
        let mut members = vec![];
        for m in &c.members_pk_hex {
            let pk = hex::decode(m).map_err(|_| "bad committee key hex")?;
            if pk.len() != veylon_crypto::mldsa::PK_LEN {
                return Err("bridge committee keys must be ML-DSA-65 public keys".into());
            }
            if members.contains(&pk) {
                return Err("duplicate committee key".into());
            }
            members.push(pk);
        }
        if out.insert(chain, Committee { chain, threshold: c.threshold, members, forced_exit_blocks: c.forced_exit_blocks }).is_some() {
            return Err("duplicate bridge committee".into());
        }
    }
    Ok(out)
}

impl State {
    pub fn evm_enabled(&self) -> bool {
        self.pow.as_ref().map(|p| p.evm_enabled).unwrap_or(false)
    }
    pub fn bridges_enabled(&self) -> bool {
        self.pow.as_ref().map(|p| p.bridges_enabled).unwrap_or(false)
    }

    /// Register the wrapped-asset tokens (supply 0) of the enabled committees.
    pub(crate) fn init_bridges(&mut self) -> Result<(), String> {
        let pp = match &self.pow {
            Some(p) => p.clone(),
            None => return Ok(()),
        };
        self.committees = committees_from(&pp)?;
        for chain in self.committees.keys() {
            let id = wrapped_token_id(*chain);
            self.tokens.insert(id, TokenInfo { id: to_hex(&id), symbol: chain.wrapped_symbol().into(), name: format!("Wrapped {} (bridge, testnet)", chain.name()), decimals: 9, supply: 0, creator: "bridge".into(), created_height: 0 });
        }
        Ok(())
    }

    /// Bytes of persistent EVM contract state: code + 64 bytes per storage slot + 8 per nonce.
    pub fn evm_state_bytes(&self) -> u64 {
        self.evm.accounts.values().map(|a| a.code.len() as u64 + 64 * a.storage.len() as u64 + 8).sum()
    }
    /// Bytes of receipts + logs (JSON).
    pub fn evm_receipt_bytes(&self) -> u64 {
        self.evm_receipts.values().map(|r| serde_json::to_vec(r).map(|v| v.len() as u64).unwrap_or(0)).sum()
    }
    pub fn evm_logs(&self, from: u64, to: u64, address: Option<&str>, topic0: Option<&str>) -> Vec<EvmLog> {
        let mut out = vec![];
        for h in &self.evm_receipt_order {
            let Some(r) = self.evm_receipts.get(h) else { continue };
            if r.block_height < from || r.block_height > to {
                continue;
            }
            for l in &r.logs {
                if address.map(|a| a.eq_ignore_ascii_case(&l.address)).unwrap_or(true) && topic0.map(|t| l.topics.first().map(|x| x.eq_ignore_ascii_case(t)).unwrap_or(false)).unwrap_or(true) {
                    out.push(l.clone());
                }
            }
        }
        out
    }
    /// Read-only EVM call against the current state (eth_call). Never changes state.
    pub fn evm_view_call(&self, from: [u8; 20], to: [u8; 20], data: Vec<u8>, gas_limit: u64) -> Result<EvmExecResult, String> {
        if !self.evm_enabled() {
            return Err("EVM is DISABLED on this network (evm_enabled = false)".into());
        }
        let exec = self.evm_exec.ok_or("no EVM engine in this build")?;
        let nonce = self.evm.accounts.get(&from).map(|a| a.nonce).unwrap_or(0);
        exec(&EvmRequest { caller: from, caller_nonce: nonce, to: Some(to), data, gas_limit, block_number: self.height, timestamp: self.block_ts_ms / 1000, chain_id: evm_chain_id(&self.chain_id) }, &self.evm)
    }

    /// Common checks of an account-signed tx; returns the account id. Mutates nothing.
    pub(crate) fn acct_check(&self, tx: &Tx, pk: &[u8], sig: &[u8], nonce: u64, need: u64) -> Result<H256, String> {
        let fee = tx.account_fee().unwrap_or(0);
        if fee < self.params.min_fee {
            return Err(format!("fee must be >= {}", fmt_qvl(self.params.min_fee)));
        }
        let id = account_id(pk);
        if self.migrations.contains_key(&id) {
            return Err("this account key was migrated; sign with the new key".into());
        }
        let acc = self.accounts.get(&id).cloned().unwrap_or_default();
        if nonce != acc.nonce {
            return Err(format!("bad nonce {nonce} (expected {})", acc.nonce));
        }
        if acc.available < need {
            return Err(format!("insufficient balance {} (need {})", fmt_qvl(acc.available), fmt_qvl(need)));
        }
        let m = tx.account_sighash(&self.chain_id).ok_or("not an account tx")?;
        if !self.sig_ok(pk, &m, sig) {
            return Err(format!("bad {} signature (post-quantum account signature required)", tx.kind()));
        }
        Ok(id)
    }
    pub(crate) fn acct_charge(&mut self, tx: &Tx, id: &H256, debit: u64, fee: u64) {
        let a = self.accounts.entry(*id).or_default();
        a.available -= debit;
        a.nonce += 1;
        self.credit_fee(u32::MAX, fee); // -> reserve, claimed by this block's coinbase
        self.tree.append(hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
    }

    fn verify_attestations(&self, chain: BridgeChain, digest: &H256, atts: &[RelayerSig]) -> Result<usize, String> {
        let c = self.committees.get(&chain).ok_or_else(|| format!("no {} bridge committee on this network", chain.name()))?;
        let mut seen = std::collections::BTreeSet::new();
        let mut ok = 0usize;
        for a in atts {
            if !seen.insert(a.index) {
                return Err("duplicate relayer index in attestations".into());
            }
            let pk = c.members.get(a.index as usize).ok_or("relayer index out of range")?;
            if !veylon_crypto::mldsa::verify(pk, digest, &a.sig) {
                return Err(format!("invalid ML-DSA-65 relayer signature (index {})", a.index));
            }
            ok += 1;
        }
        if ok < c.threshold as usize {
            return Err(format!("insufficient relayer attestations: {ok} of required {} (no single relayer can mint or release)", c.threshold));
        }
        Ok(ok)
    }

    pub(crate) fn apply_xchain(&mut self, tx: &Tx) -> Result<(), String> {
        let is_evm = matches!(tx, Tx::EvmDeploy { .. } | Tx::EvmCall { .. });
        if is_evm && !self.evm_enabled() {
            return Err(format!("{} rejected: EVM is DISABLED on this network (evm_enabled = false)", tx.kind()));
        }
        if !is_evm && !self.bridges_enabled() {
            return Err(format!("{} rejected: bridges / HTLCs are DISABLED on this network (bridges_enabled = false on this network)", tx.kind()));
        }
        let fee = tx.account_fee().unwrap_or(0);
        match tx {
            Tx::EvmDeploy { from_pk, bytecode, gas_limit, value, nonce, sig, .. } | Tx::EvmCall { from_pk, calldata: bytecode, gas_limit, value, nonce, sig, .. } => {
                let to = match tx {
                    Tx::EvmCall { to, .. } => {
                        let a: [u8; 20] = to.as_slice().try_into().map_err(|_| "EVM 'to' must be a 20-byte address")?;
                        if self.evm.accounts.get(&a).map(|x| x.code.is_empty()).unwrap_or(true) {
                            return Err(format!("no contract at {}", h20(&a)));
                        }
                        Some(a)
                    }
                    _ => None,
                };
                if *value != 0 {
                    return Err("EVM value transfers are not enabled yet (value must be 0)".into());
                }
                if to.is_none() && bytecode.is_empty() {
                    return Err("empty init code".into());
                }
                let min = self.params.min_fee.max(gas_limit.saturating_mul(EVM_GAS_PRICE_VEILS));
                if fee < min {
                    return Err(format!("EVM fee must be >= {} (gas_limit x {} veil/gas, min fee)", fmt_qvl(min), EVM_GAS_PRICE_VEILS));
                }
                if self.evm_block_gas.0 != self.height {
                    self.evm_block_gas = (self.height, 0);
                }
                if self.evm_block_gas.1 + gas_limit > EVM_BLOCK_GAS_LIMIT {
                    return Err(format!("block EVM gas limit {EVM_BLOCK_GAS_LIMIT} reached"));
                }
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let exec = self.evm_exec.ok_or("no EVM engine in this build")?;
                let caller = evm_address(&id);
                let cnonce = self.evm.accounts.get(&caller).map(|a| a.nonce).unwrap_or(0);
                let req = EvmRequest { caller, caller_nonce: cnonce, to, data: bytecode.clone(), gas_limit: *gas_limit, block_number: self.height, timestamp: self.block_ts_ms / 1000, chain_id: evm_chain_id(&self.chain_id) };
                let res = exec(&req, &self.evm)?;
                // valid: apply
                self.evm_block_gas.1 += gas_limit;
                self.acct_charge(tx, &id, fee, fee);
                let th = tx.hash();
                let txh = h32(&th);
                let mut logs = vec![];
                if res.success {
                    for (a, code) in &res.created_code {
                        self.evm.accounts.entry(*a).or_default().code = code.clone();
                    }
                    for (a, k, v) in &res.storage {
                        let acc = self.evm.accounts.entry(*a).or_default();
                        if v == &[0u8; 32] {
                            acc.storage.remove(k);
                        } else {
                            acc.storage.insert(*k, *v);
                        }
                    }
                    for (a, n) in &res.nonces {
                        let acc = self.evm.accounts.entry(*a).or_default();
                        acc.nonce = acc.nonce.max(*n);
                    }
                    for (i, (a, topics, data)) in res.logs.iter().enumerate() {
                        logs.push(EvmLog { address: h20(a), topics: topics.iter().map(h32).collect(), data: format!("0x{}", hex::encode(data)), block_height: self.height, tx_hash: txh.clone(), log_index: i as u64 });
                    }
                }
                let c = self.evm.accounts.entry(caller).or_default();
                c.nonce = c.nonce.max(cnonce + 1);
                let rec = EvmReceipt {
                    tx_hash: txh,
                    block_height: self.height,
                    from: h20(&caller),
                    to: to.as_ref().map(h20),
                    contract_address: if res.success { res.created.as_ref().map(h20) } else { None },
                    status: res.success as u8,
                    status_detail: res.status_detail.clone(),
                    gas_used: res.gas_used,
                    gas_limit: *gas_limit,
                    fee,
                    output: format!("0x{}", hex::encode(&res.output)),
                    logs,
                };
                self.evm_receipts.insert(th, rec);
                self.evm_receipt_order.push(th);
            }
            Tx::BridgeDeposit { submitter_pk, message, attestations, nonce, sig, .. } => {
                if message.amount == 0 {
                    return Err("zero bridge amount".into());
                }
                if message.emitter_chain != message.chain.wormhole_chain_id() {
                    return Err("emitter_chain does not match the bridge chain".into());
                }
                if message.buy_min_vey > 0 && !veylon_types::bridge_buy_active(&self.chain_id, self.height) {
                    return Err("automatic purchase with a bridge deposit is not switched on on this network".into());
                }
                let key = message.replay_key();
                if self.bridge_seen.contains(&key) {
                    return Err("bridge message already processed (replay rejected)".into());
                }
                self.verify_attestations(message.chain, &message.digest(&self.chain_id), attestations)?;
                let id = self.acct_check(tx, submitter_pk, sig, *nonce, fee)?;
                let tok = wrapped_token_id(message.chain);
                let info = self.tokens.get(&tok).ok_or("wrapped token missing")?;
                info.supply.checked_add(message.amount).ok_or("wrapped supply overflow")?;
                self.acct_charge(tx, &id, fee, fee);
                self.bridge_seen.insert(key);
                self.tokens.get_mut(&tok).expect("checked").supply += message.amount;
                let rcpt = self.resolve_account(&message.recipient);
                *self.token_balances.entry((tok, rcpt)).or_default() += message.amount;
                // automatic purchase: the buyer's wrapped coin goes straight into the pool for VEY.
                // If the pool cannot give the promised minimum, the buyer keeps the wrapped coin.
                if message.buy_min_vey > 0 {
                    let _ = self.dex_auto_buy(&tok, &rcpt, message.amount, message.buy_min_vey);
                }
            }
            Tx::BridgeWithdraw { from_pk, chain, amount, dest, nonce, sig, .. } => {
                let c = self.committees.get(chain).ok_or_else(|| format!("no {} bridge committee", chain.name()))?;
                let feb = c.forced_exit_blocks;
                if *amount == 0 || dest.len() != chain.dest_len() {
                    return Err(format!("amount must be > 0 and dest must be a {}-byte {} address", chain.dest_len(), chain.name()));
                }
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let tok = wrapped_token_id(*chain);
                let bal = self.token_balances.get(&(tok, id)).copied().unwrap_or(0);
                if bal < *amount {
                    return Err(format!("insufficient {} balance {bal}", chain.wrapped_symbol()));
                }
                self.acct_charge(tx, &id, fee, fee);
                if bal == *amount {
                    self.token_balances.remove(&(tok, id));
                } else {
                    self.token_balances.insert((tok, id), bal - amount);
                }
                self.tokens.get_mut(&tok).expect("token").supply -= amount;
                let tid = bridge_ticket_id(&self.chain_id, &id, *nonce);
                self.bridge_tickets.insert(tid, BridgeTicket { id: to_hex(&tid), chain: *chain, owner: to_hex(&id), amount: *amount, dest: hex::encode(dest), created_height: self.height, forced_exit_height: self.height + feb, status: "pending".into(), release_tx: String::new() });
            }
            Tx::BridgeRelease { submitter_pk, ticket, release_tx, attestations, nonce, sig, .. } => {
                let t = self.bridge_tickets.get(ticket).ok_or("unknown withdrawal ticket")?.clone();
                if t.status != "pending" {
                    return Err(format!("ticket is {}", t.status));
                }
                if self.height >= t.forced_exit_height {
                    return Err("release attestation too late: forced-exit window is open".into());
                }
                self.verify_attestations(t.chain, &bridge_release_digest(&self.chain_id, ticket, release_tx), attestations)?;
                let id = self.acct_check(tx, submitter_pk, sig, *nonce, fee)?;
                self.acct_charge(tx, &id, fee, fee);
                let tm = self.bridge_tickets.get_mut(ticket).expect("ticket");
                tm.status = "released".into();
                tm.release_tx = hex::encode(release_tx);
            }
            Tx::BridgeForcedExit { from_pk, ticket, nonce, sig, .. } => {
                let t = self.bridge_tickets.get(ticket).ok_or("unknown withdrawal ticket")?.clone();
                if t.status != "pending" {
                    return Err(format!("ticket is {}", t.status));
                }
                if self.height < t.forced_exit_height {
                    return Err(format!("forced exit only from block {} (timelock)", t.forced_exit_height));
                }
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                if to_hex(&id) != t.owner {
                    return Err("only the ticket owner can force-exit".into());
                }
                self.acct_charge(tx, &id, fee, fee);
                let tok = wrapped_token_id(t.chain);
                self.tokens.get_mut(&tok).expect("token").supply += t.amount;
                *self.token_balances.entry((tok, id)).or_default() += t.amount;
                self.bridge_tickets.get_mut(ticket).expect("ticket").status = "forced_exit".into();
            }
            Tx::HtlcCreate { from_pk, recipient, amount, hash_alg, hashlock, refund_height, nonce, sig, .. } => {
                if *amount <= self.params.min_fee {
                    return Err("HTLC amount must exceed the min fee (claim/refund fees come out of it)".into());
                }
                if hashlock.len() != hash_alg.lock_len() {
                    return Err(format!("{:?} hashlock must be {} bytes", hash_alg, hash_alg.lock_len()));
                }
                if *refund_height <= self.height || *refund_height > self.height + HTLC_MAX_LOCK_BLOCKS {
                    return Err(format!("refund_height must be in ({}, {}]", self.height, self.height + HTLC_MAX_LOCK_BLOCKS));
                }
                let need = amount.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                let hid = htlc_id(&self.chain_id, &id, *nonce);
                if self.htlcs.contains_key(&hid) {
                    return Err("HTLC id exists".into());
                }
                self.acct_charge(tx, &id, need, fee);
                self.htlc_locked += amount;
                self.htlcs.insert(hid, Htlc { id: to_hex(&hid), sender: to_hex(&id), recipient: to_hex(&self.resolve_account(recipient)), amount: *amount, hash_alg: *hash_alg, hashlock: hex::encode(hashlock), refund_height: *refund_height, created_height: self.height, status: "locked".into(), preimage: String::new() });
            }
            Tx::HtlcClaim { claimer_pk, htlc, preimage, nonce, sig, .. } => {
                let h = self.htlcs.get(htlc).ok_or("unknown HTLC")?.clone();
                if h.status != "locked" {
                    return Err(format!("HTLC is {}", h.status));
                }
                if self.height >= h.refund_height {
                    return Err(format!("HTLC expired at block {} (claim window closed; only refund)", h.refund_height));
                }
                if fee >= h.amount {
                    return Err("fee must be below the HTLC amount".into());
                }
                if preimage.len() != HTLC_PREIMAGE_LEN || hex::encode(h.hash_alg.digest(preimage)) != h.hashlock {
                    return Err("wrong preimage (hashlock mismatch)".into());
                }
                let id = self.acct_check(tx, claimer_pk, sig, *nonce, 0)?;
                if to_hex(&id) != h.recipient {
                    return Err("only the HTLC recipient can claim".into());
                }
                self.acct_charge(tx, &id, 0, 0);
                self.htlc_locked -= h.amount;
                self.accounts.entry(id).or_default().available += h.amount - fee;
                self.credit_fee(u32::MAX, fee);
                let m = self.htlcs.get_mut(htlc).expect("htlc");
                m.status = "claimed".into();
                m.preimage = hex::encode(preimage);
            }
            Tx::HtlcRefund { sender_pk, htlc, nonce, sig, .. } => {
                let h = self.htlcs.get(htlc).ok_or("unknown HTLC")?.clone();
                if h.status != "locked" {
                    return Err(format!("HTLC is {}", h.status));
                }
                if self.height < h.refund_height {
                    return Err(format!("HTLC timelock: refund only from block {} (now {})", h.refund_height, self.height));
                }
                if fee >= h.amount {
                    return Err("fee must be below the HTLC amount".into());
                }
                let id = self.acct_check(tx, sender_pk, sig, *nonce, 0)?;
                if to_hex(&id) != h.sender {
                    return Err("only the HTLC sender can refund".into());
                }
                self.acct_charge(tx, &id, 0, 0);
                self.htlc_locked -= h.amount;
                self.accounts.entry(id).or_default().available += h.amount - fee;
                self.credit_fee(u32::MAX, fee);
                self.htlcs.get_mut(htlc).expect("htlc").status = "refunded".into();
            }
            _ => return Err("not a cross-chain tx".into()),
        }
        Ok(())
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    #[test]
    fn evm_world_snapshot_roundtrip_keeps_storage() {
        let mut w = EvmWorld::default();
        let mut acc = EvmAccount { code: vec![0x60, 0x00, 0xf3], nonce: 7, storage: BTreeMap::new() };
        acc.storage.insert([1u8; 32], [2u8; 32]);
        w.accounts.insert([9u8; 20], acc);
        let j = serde_json::to_vec(&w).unwrap();
        let back: EvmWorld = serde_json::from_slice(&j).unwrap();
        assert_eq!(back, w);
    }
}
