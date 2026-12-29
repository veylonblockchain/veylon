//! Veylon L2 rollup v1 (TESTNET PROTOTYPE, local execution layer).
//!
//! What this is: a small deterministic Layer 2 ledger whose batches are anchored on Veylon L1.
//!  * State: accounts `(balance, nonce)` plus a queue of pending withdrawals; fixed total allocation.
//!  * Transactions: signed with ML-DSA-65 account keys (`veylon_crypto::mldsa`), replay protected by
//!    per-account nonces. A transfer moves value between L2 accounts; a withdrawal request moves value
//!    from an L2 account into the pending withdrawal queue.
//!  * Batch: encoded as one binary data blob (fits in `L2_MAX_DATA`, 32 KiB) with the expected previous
//!    height and the next height. Anyone can decode the blob from L1, replay it on a fresh state with
//!    the same genesis allocation and must arrive at the same `state_root`.
//!  * L1 anchor: the sequencer wallet sends `Tx::L2Commit { rollup, l2_height, state_root, data }`
//!    (`veylon_wallet_core::Wallet::build_l2_commit`); L1 stores the root and the BLAKE3 hash of the blob.
//!  * Account proofs: a Merkle proof against the anchored root (balance + nonce of one account).
//!
//! What this is NOT yet (honest limits):
//!  * no STARK/VALIDITY PROOF: L1 stores the root; it does not check the state transition. Replay from
//!    the blob lets anyone check a batch, but a lying sequencer is not slashed by L1 yet;
//!  * an L1 lock can be credited with kind `deposit` and paid back by `Tx::L2ExitClaim` on a test
//!    chain. Faucet coins have no lock, so a withdrawal of those coins still only queues;
//!  * one sequencer per rollup id (enforced by L1 on `L2Commit`). Test chains only for now.
use std::collections::{BTreeMap, BTreeSet};

use veylon_crypto::hash::{hash, H256};
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::{verify as mldsa_verify, SigningKey, PK_LEN, SIG_LEN};
use veylon_types::L2_MAX_DATA;

pub const L2_BATCH_MAGIC: &[u8; 4] = b"VYL2";
pub const L2_BATCH_VERSION: u8 = 1;
pub const TX_TRANSFER: u8 = 1;
pub const TX_WITHDRAW: u8 = 2;
/// Credits an account by `amount` and raises the L2 supply by the same amount.
/// `to` is the id of the L1 lock. A second credit of the same lock is refused.
pub const TX_DEPOSIT: u8 = 3;
/// Reverses an unspent deposit credit after the same lock was refunded on L1 (silence exit).
/// Signed by the sequencer; debits the account that received the deposit credit, lowers the L2
/// supply and refuses to touch coins that were already moved. Anyone replaying the blob checks
/// the signature, the lock record and the supply invariant, so the reversal is deterministic.
pub const TX_REVOKE_DEPOSIT: u8 = 4;
/// Hard cap on transactions per batch (the 32 KiB blob allows about 5 full ML-DSA-65 transactions).
pub const L2_MAX_TXS_PER_BATCH: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct L2Account {
    pub balance: u64,
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub index: u32,
    pub account: H256,
    pub amount: u64,
    pub height: u64,
}

/// One signed L2 transaction. `from` is derived from `pk` (`account_id(pk)`), never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollupTx {
    pub kind: u8,
    pub pk: Vec<u8>,
    pub to: H256,
    pub amount: u64,
    pub nonce: u64,
    pub sig: Vec<u8>,
}

impl RollupTx {
    pub fn transfer(rollup: u32, signer: &SigningKey, to: H256, amount: u64, nonce: u64) -> Self {
        let mut tx = RollupTx { kind: TX_TRANSFER, pk: signer.public_key().to_vec(), to, amount, nonce, sig: Vec::new() };
        tx.sig = signer.sign(&tx.sighash(rollup));
        tx
    }

    pub fn withdraw(rollup: u32, signer: &SigningKey, amount: u64, nonce: u64) -> Self {
        let mut tx = RollupTx { kind: TX_WITHDRAW, pk: signer.public_key().to_vec(), to: [0u8; 32], amount, nonce, sig: Vec::new() };
        tx.sig = signer.sign(&tx.sighash(rollup));
        tx
    }

    /// Credit `amount` against an L1 lock id. The signer is the account that receives the credit.
    pub fn deposit(rollup: u32, signer: &SigningKey, lock: H256, amount: u64, nonce: u64) -> Self {
        let mut tx = RollupTx { kind: TX_DEPOSIT, pk: signer.public_key().to_vec(), to: lock, amount, nonce, sig: Vec::new() };
        tx.sig = signer.sign(&tx.sighash(rollup));
        tx
    }

    /// Reverse a deposit credit whose L1 lock was refunded. Signed by the sequencer.
    pub fn revoke_deposit(rollup: u32, sequencer: &SigningKey, lock: H256, amount: u64, nonce: u64) -> Self {
        let mut tx = RollupTx { kind: TX_REVOKE_DEPOSIT, pk: sequencer.public_key().to_vec(), to: lock, amount, nonce, sig: Vec::new() };
        tx.sig = sequencer.sign(&tx.sighash(rollup));
        tx
    }

    /// Plain JSON form for the wallet and the node API (all binary fields as hex).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": match self.kind {
                TX_WITHDRAW => "withdraw",
                TX_DEPOSIT => "deposit",
                TX_REVOKE_DEPOSIT => "revoke",
                _ => "transfer",
            },
            "pk": hex::encode(&self.pk), "to": hex::encode(self.to), "amount": self.amount.to_string(),
            "nonce": self.nonce, "sig": hex::encode(&self.sig),
        })
    }

    /// Stable display name of a transaction kind.
    pub fn kind_name(kind: u8) -> &'static str {
        match kind {
            TX_WITHDRAW => "withdraw",
            TX_DEPOSIT => "deposit",
            TX_REVOKE_DEPOSIT => "revoke",
            _ => "transfer",
        }
    }

    pub fn from_json(v: &serde_json::Value) -> Result<Self, String> {
        let hexf = |k: &str| -> Result<Vec<u8>, String> {
            hex::decode(v.get(k).and_then(|x| x.as_str()).ok_or(format!("missing field {k}"))?.trim()).map_err(|_| format!("{k} is not hex"))
        };
        let kind = match v.get("kind").and_then(|x| x.as_str()) {
            Some("transfer") => TX_TRANSFER,
            Some("withdraw") => TX_WITHDRAW,
            Some("deposit") => TX_DEPOSIT,
            Some("revoke") => TX_REVOKE_DEPOSIT,
            _ => return Err("kind must be transfer, withdraw, deposit or revoke".into()),
        };
        let to: H256 = if kind == TX_WITHDRAW { [0u8; 32] } else { hexf("to")?.try_into().map_err(|_| "to must be 32 bytes of hex")? };
        let num = |k: &str| -> Result<u64, String> {
            match v.get(k) {
                Some(x) if x.is_u64() => Ok(x.as_u64().unwrap()),
                Some(x) if x.is_string() => x.as_str().unwrap().trim().parse().map_err(|_| format!("{k} must be a whole number")),
                _ => Err(format!("missing field {k}")),
            }
        };
        Ok(RollupTx { kind, pk: hexf("pk")?, to, amount: num("amount")?, nonce: num("nonce")?, sig: hexf("sig")? })
    }

    pub fn from_account(&self) -> H256 {
        account_id(&self.pk)
    }

    pub fn sighash(&self, rollup: u32) -> H256 {
        let mut msg = Vec::with_capacity(64 + self.pk.len());
        msg.extend_from_slice(b"veylon.l2.tx.v1");
        msg.extend_from_slice(&rollup.to_le_bytes());
        msg.push(self.kind);
        msg.extend_from_slice(&self.pk);
        msg.extend_from_slice(&self.to);
        msg.extend_from_slice(&self.amount.to_le_bytes());
        msg.extend_from_slice(&self.nonce.to_le_bytes());
        hash("veylon.l2.tx_sighash.v1", &[&msg])
    }

    pub fn id(&self) -> H256 {
        let mut b = Vec::with_capacity(5400);
        self.encode(&mut b);
        hash("veylon.l2.tx_id.v1", &[&b])
    }

    pub fn verify(&self, rollup: u32) -> bool {
        self.pk.len() == PK_LEN && self.sig.len() == SIG_LEN && mldsa_verify(&self.pk, &self.sighash(rollup), &self.sig)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.extend_from_slice(&self.to);
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&(self.pk.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.pk);
        out.extend_from_slice(&(self.sig.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sig);
    }

    fn decode(b: &[u8], at: &mut usize) -> Result<Self, String> {
        fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], String> {
            let end = at.checked_add(n).ok_or("L2 batch overflow")?;
            if end > b.len() {
                return Err("L2 batch is cut short".into());
            }
            let s = &b[*at..end];
            *at = end;
            Ok(s)
        }
        let kind = take(b, at, 1)?[0];
        if kind != TX_TRANSFER && kind != TX_WITHDRAW && kind != TX_DEPOSIT && kind != TX_REVOKE_DEPOSIT {
            return Err(format!("unknown L2 transaction kind {kind}"));
        }
        let to = H256::try_from(take(b, at, 32)?).map_err(|_| "L2 batch bad address length")?;
        let amount = u64::from_le_bytes(take(b, at, 8)?.try_into().unwrap());
        let nonce = u64::from_le_bytes(take(b, at, 8)?.try_into().unwrap());
        let pk_len = u16::from_le_bytes(take(b, at, 2)?.try_into().unwrap()) as usize;
        if pk_len != PK_LEN {
            return Err(format!("L2 transaction public key must be {PK_LEN} bytes, got {pk_len}"));
        }
        let pk = take(b, at, pk_len)?.to_vec();
        let sig_len = u16::from_le_bytes(take(b, at, 2)?.try_into().unwrap()) as usize;
        if sig_len != SIG_LEN {
            return Err(format!("L2 transaction signature must be {SIG_LEN} bytes, got {sig_len}"));
        }
        let sig = take(b, at, sig_len)?.to_vec();
        Ok(RollupTx { kind, pk, to, amount, nonce, sig })
    }
}

/// One L2 batch, as published in the L1 `L2Commit` data blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub rollup: u32,
    pub prev_height: u64,
    pub l2_height: u64,
    pub txs: Vec<RollupTx>,
}

impl Batch {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.txs.len() > L2_MAX_TXS_PER_BATCH {
            return Err(format!("L2 batch has more than {L2_MAX_TXS_PER_BATCH} transactions"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(L2_BATCH_MAGIC);
        out.push(L2_BATCH_VERSION);
        out.extend_from_slice(&self.rollup.to_le_bytes());
        out.extend_from_slice(&self.prev_height.to_le_bytes());
        out.extend_from_slice(&self.l2_height.to_le_bytes());
        out.extend_from_slice(&(self.txs.len() as u16).to_le_bytes());
        for tx in &self.txs {
            tx.encode(&mut out);
        }
        if out.len() > L2_MAX_DATA {
            return Err(format!("L2 batch is {} bytes; L1 data blob allows at most {L2_MAX_DATA}", out.len()));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > L2_MAX_DATA {
            return Err(format!("L2 data blob is {} bytes; L1 allows at most {L2_MAX_DATA}", bytes.len()));
        }
        if bytes.len() < 4 + 1 + 4 + 8 + 8 + 2 || &bytes[0..4] != L2_BATCH_MAGIC {
            return Err("not an L2 batch blob".into());
        }
        if bytes[4] != L2_BATCH_VERSION {
            return Err(format!("unsupported L2 batch version {}", bytes[4]));
        }
        let rollup = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
        let prev_height = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
        let l2_height = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
        let count = u16::from_le_bytes(bytes[25..27].try_into().unwrap()) as usize;
        if count > L2_MAX_TXS_PER_BATCH {
            return Err(format!("L2 batch has more than {L2_MAX_TXS_PER_BATCH} transactions"));
        }
        let mut at = 27;
        let mut txs = Vec::with_capacity(count);
        for _ in 0..count {
            txs.push(RollupTx::decode(bytes, &mut at)?);
        }
        if at != bytes.len() {
            return Err("trailing bytes after L2 batch".into());
        }
        Ok(Batch { rollup, prev_height, l2_height, txs })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSummary {
    pub l2_height: u64,
    pub state_root: H256,
    pub withdrawals_root: H256,
    pub txs_applied: usize,
    pub encoded_bytes: usize,
}

mod h256_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let b = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
        b.try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes of hex"))
    }
}

mod h256_vec_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(hex::encode))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.into_iter().map(|s| {
            let b = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
            b.try_into().map_err(|_| serde::de::Error::custom("expected 32 bytes of hex"))
        }).collect()
    }
}

/// Inclusion proof of one account in the L2 state root anchored on L1.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountProof {
    #[serde(with = "h256_hex")]
    pub account: H256,
    pub balance: u64,
    pub nonce: u64,
    pub rollup: u32,
    pub l2_height: u64,
    #[serde(with = "h256_hex")]
    pub withdrawals_root: H256,
    pub total_allocated: u64,
    pub leaf_index: u32,
    #[serde(with = "h256_vec_hex")]
    pub siblings: Vec<H256>,
}

impl AccountProof {
    /// Recompute the L2 state root from this proof and compare it with the root stored on L1.
    pub fn verify(&self, state_root: &H256) -> bool {
        let mut h = account_leaf(&self.account, self.balance, self.nonce);
        let mut i = self.leaf_index as usize;
        for sib in &self.siblings {
            h = if i % 2 == 0 { node_hash(&h, sib) } else { node_hash(sib, &h) };
            i /= 2;
        }
        let root = state_root_hash(self.rollup, self.l2_height, &h, &self.withdrawals_root, self.total_allocated);
        i == 0 && root == *state_root
    }
}

fn node_hash(a: &H256, b: &H256) -> H256 {
    hash("veylon.l2.merkle_node.v1", &[a, b])
}

fn account_leaf(account: &H256, balance: u64, nonce: u64) -> H256 {
    hash("veylon.l2.account_leaf.v1", &[account, &balance.to_le_bytes(), &nonce.to_le_bytes()])
}

fn empty_leaf() -> H256 {
    hash("veylon.l2.empty_leaf.v1", &[])
}

fn state_root_hash(rollup: u32, height: u64, accounts_root: &H256, withdrawals_root: &H256, total_allocated: u64) -> H256 {
    hash(
        "veylon.l2.state_root.v1",
        &[&rollup.to_le_bytes(), &height.to_le_bytes(), accounts_root, withdrawals_root, &total_allocated.to_le_bytes()],
    )
}

/// Deterministic L2 state. Clone to try a batch atomically.
#[derive(Clone, Debug)]
pub struct RollupState {
    pub rollup: u32,
    pub height: u64,
    pub total_allocated: u64,
    accounts: BTreeMap<H256, L2Account>,
    withdrawals: Vec<Withdrawal>,
    /// L1 lock ids already credited. Not part of the state root. Replay of the same blobs fills it again.
    locks: BTreeSet<H256>,
    /// Open deposit credits: lock id -> (account that received the credit, amount). Rebuilt on replay.
    deposits: BTreeMap<H256, (H256, u64)>,
    /// Deposit credits reversed after an L1 refund. Kept so the same credit cannot be revived.
    revoked: BTreeSet<H256>,
    /// The account allowed to sign a refund reversal: the first entry of the genesis allocation.
    /// Zero when the genesis allocation is empty; then no reversal is accepted.
    sequencer: H256,
}

impl RollupState {
    /// Empty L2 at height 0 with a fixed allocation (total VEY on L2, base units).
    /// The first allocated account is the rollup's sequencer: only it may sign the reversal of a
    /// deposit credit after the matching L1 lock was refunded.
    pub fn genesis(rollup: u32, alloc: &[(H256, u64)]) -> Self {
        let mut accounts: BTreeMap<H256, L2Account> = BTreeMap::new();
        let mut total = 0u64;
        let mut sequencer = [0u8; 32];
        for (id, amount) in alloc {
            if *amount == 0 {
                continue;
            }
            if sequencer == [0u8; 32] {
                sequencer = *id;
            }
            total = total.checked_add(*amount).expect("L2 genesis allocation overflows u64");
            let a = accounts.entry(*id).or_default();
            a.balance = a.balance.checked_add(*amount).expect("L2 genesis balance overflows u64");
        }
        RollupState { rollup, height: 0, total_allocated: total, accounts, withdrawals: Vec::new(), locks: BTreeSet::new(), deposits: BTreeMap::new(), revoked: BTreeSet::new(), sequencer }
    }

    pub fn account(&self, id: &H256) -> L2Account {
        self.accounts.get(id).copied().unwrap_or_default()
    }

    /// The account holding an open deposit credit for an L1 lock, with its amount.
    pub fn deposit_of(&self, lock: &H256) -> Option<(H256, u64)> {
        self.deposits.get(lock).copied()
    }

    /// Number of deposit credits reversed after an L1 refund.
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    pub fn pending_withdrawals(&self) -> &[Withdrawal] {
        &self.withdrawals
    }

    /// Sum of active L2 balances plus pending withdrawals: always equals `total_allocated`.
    pub fn total_value(&self) -> u128 {
        let active: u128 = self.accounts.values().map(|a| a.balance as u128).sum();
        let pending: u128 = self.withdrawals.iter().map(|w| w.amount as u128).sum();
        active + pending
    }

    /// Sorted account ids with a non-zero balance or nonce, in leaf order.
    pub fn active_accounts(&self) -> Vec<H256> {
        self.accounts.iter().filter(|(_, a)| a.balance > 0 || a.nonce > 0).map(|(k, _)| *k).collect()
    }

    pub fn accounts_root(&self) -> H256 {
        let leaves: Vec<H256> = self.active_accounts().iter().map(|id| {
            let a = self.accounts.get(id).copied().unwrap_or_default();
            account_leaf(id, a.balance, a.nonce)
        }).collect();
        merkle_root(&leaves)
    }

    pub fn withdrawals_root(&self) -> H256 {
        let mut h = hash("veylon.l2.withdrawals_empty.v1", &[]);
        for w in &self.withdrawals {
            h = hash(
                "veylon.l2.withdrawal.v1",
                &[&h, &w.index.to_le_bytes(), w.account.as_slice(), &w.amount.to_le_bytes(), &w.height.to_le_bytes()],
            );
        }
        h
    }

    pub fn root(&self) -> H256 {
        state_root_hash(self.rollup, self.height, &self.accounts_root(), &self.withdrawals_root(), self.total_allocated)
    }

    pub fn check_supply(&self) -> Result<(), String> {
        if self.total_value() != self.total_allocated as u128 {
            return Err(format!("L2 supply invariant broken: {} != {}", self.total_value(), self.total_allocated));
        }
        Ok(())
    }

    /// Encode a batch of signed transactions to publish in the next `L2Commit`.
    pub fn encode_batch(&self, txs: &[RollupTx]) -> Result<Vec<u8>, String> {
        Batch { rollup: self.rollup, prev_height: self.height, l2_height: self.height + 1, txs: txs.to_vec() }.encode()
    }

    /// Validate and apply one batch blob. On error the state is unchanged.
    /// `sequencer` is the account id allowed to claim a withdrawal? (no fees on L2: the sequencer is
    /// checked on L1 by `L2Commit`, not here).
    pub fn apply_batch(&mut self, bytes: &[u8]) -> Result<BatchSummary, String> {
        let batch = Batch::decode(bytes)?;
        if batch.rollup != self.rollup {
            return Err(format!("batch is for rollup {}, this state is rollup {}", batch.rollup, self.rollup));
        }
        if batch.prev_height != self.height {
            return Err(format!("batch expects previous L2 height {}, state is at {}", batch.prev_height, self.height));
        }
        if batch.l2_height != self.height + 1 {
            return Err(format!("batch height must be {}, got {}", self.height + 1, batch.l2_height));
        }
        let mut next = self.clone();
        next.height = batch.l2_height;
        for (i, tx) in batch.txs.iter().enumerate() {
            let from = tx.from_account();
            if !tx.verify(self.rollup) {
                return Err(format!("transaction {i}: bad ML-DSA-65 signature for account {}", veylon_crypto::hash::to_hex(&from)));
            }
            let acc = next.accounts.get(&from).copied().unwrap_or_default();
            if tx.nonce != acc.nonce {
                return Err(format!("transaction {i}: bad nonce {}, expected {}", tx.nonce, acc.nonce));
            }
            if tx.amount == 0 {
                return Err(format!("transaction {i}: amount must be above 0"));
            }
            let debits_signer = tx.kind == TX_TRANSFER || tx.kind == TX_WITHDRAW;
            if debits_signer && acc.balance < tx.amount {
                return Err(format!("transaction {i}: insufficient L2 balance"));
            }
            match tx.kind {
                TX_TRANSFER => {
                    if tx.to == from {
                        return Err(format!("transaction {i}: transfer to the same account is not allowed"));
                    }
                    let mut to_acc = next.accounts.get(&tx.to).copied().unwrap_or_default();
                    let mut from_acc = acc;
                    from_acc.balance -= tx.amount;
                    from_acc.nonce += 1;
                    to_acc.balance = to_acc.balance.checked_add(tx.amount).ok_or("L2 balance overflow")?;
                    next.accounts.insert(from, from_acc);
                    next.accounts.insert(tx.to, to_acc);
                }
                TX_WITHDRAW => {
                    let mut from_acc = acc;
                    from_acc.balance -= tx.amount;
                    from_acc.nonce += 1;
                    next.accounts.insert(from, from_acc);
                    let index = u32::try_from(next.withdrawals.len()).map_err(|_| "too many pending withdrawals")?;
                    next.withdrawals.push(Withdrawal { index, account: from, amount: tx.amount, height: next.height });
                }
                TX_DEPOSIT => {
                    if tx.to == [0u8; 32] {
                        return Err(format!("transaction {i}: a deposit needs the L1 lock id"));
                    }
                    if next.locks.contains(&tx.to) {
                        return Err(format!("transaction {i}: this L1 lock is already credited"));
                    }
                    let mut from_acc = acc;
                    from_acc.balance = from_acc.balance.checked_add(tx.amount).ok_or("L2 balance overflow")?;
                    from_acc.nonce += 1;
                    next.total_allocated = next.total_allocated.checked_add(tx.amount).ok_or("L2 supply overflow")?;
                    next.accounts.insert(from, from_acc);
                    next.locks.insert(tx.to);
                    next.deposits.insert(tx.to, (from, tx.amount));
                }
                TX_REVOKE_DEPOSIT => {
                    if next.sequencer == [0u8; 32] || from != next.sequencer {
                        return Err(format!("transaction {i}: only the rollup sequencer can reverse a deposit credit"));
                    }
                    let Some(&(owner, credited)) = next.deposits.get(&tx.to) else {
                        return Err(format!("transaction {i}: this L1 lock has no open deposit credit on L2"));
                    };
                    if credited != tx.amount {
                        return Err(format!("transaction {i}: the reversal amount does not match the deposit"));
                    }
                    let mut seq_acc = acc;
                    seq_acc.nonce += 1;
                    next.accounts.insert(from, seq_acc);
                    let mut owner_acc = next.accounts.get(&owner).copied().unwrap_or_default();
                    if owner_acc.balance < tx.amount {
                        return Err(format!("transaction {i}: the credited coins were already moved"));
                    }
                    owner_acc.balance -= tx.amount;
                    owner_acc.nonce += 1;
                    next.accounts.insert(owner, owner_acc);
                    next.total_allocated = next.total_allocated.checked_sub(tx.amount).ok_or("L2 supply underflow")?;
                    next.deposits.remove(&tx.to);
                    next.revoked.insert(tx.to);
                }
                _ => return Err(format!("transaction {i}: unknown kind {}", tx.kind)),
            }
        }
        if next.total_value() != next.total_allocated as u128 {
            return Err("L2 supply invariant broken by batch".into());
        }
        let summary = BatchSummary {
            l2_height: next.height,
            state_root: next.root(),
            withdrawals_root: next.withdrawals_root(),
            txs_applied: batch.txs.len(),
            encoded_bytes: bytes.len(),
        };
        *self = next;
        Ok(summary)
    }

    /// Merkle proof of one account's balance and nonce against `root()`.
    /// Returns None if the account is not active (balance 0 and nonce 0).
    pub fn proof(&self, id: &H256) -> Option<AccountProof> {
        let ids = self.active_accounts();
        let pos = ids.iter().position(|x| x == id)?;
        let a = self.account(id);
        let leaf_at = |i: usize| ids.get(i).map(|x| { let v = self.account(x); account_leaf(x, v.balance, v.nonce) }).unwrap_or_else(empty_leaf);
        let mut n = 1usize;
        while n < ids.len() {
            n *= 2;
        }
        let mut level: Vec<H256> = (0..n).map(leaf_at).collect();
        let mut siblings = Vec::new();
        let mut idx = pos;
        while level.len() > 1 {
            siblings.push(level[idx ^ 1]);
            let mut up = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                up.push(node_hash(&pair[0], &pair[1]));
            }
            level = up;
            idx /= 2;
        }
        Some(AccountProof {
            account: *id, balance: a.balance, nonce: a.nonce, rollup: self.rollup, l2_height: self.height,
            withdrawals_root: self.withdrawals_root(), total_allocated: self.total_allocated, leaf_index: pos as u32, siblings,
        })
    }
}

fn merkle_root(leaves: &[H256]) -> H256 {
    if leaves.is_empty() {
        return empty_leaf();
    }
    let mut n = 1usize;
    while n < leaves.len() {
        n *= 2;
    }
    let mut level: Vec<H256> = (0..n).map(|i| leaves.get(i).copied().unwrap_or_else(empty_leaf)).collect();
    while level.len() > 1 {
        let mut up = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            up.push(node_hash(&pair[0], &pair[1]));
        }
        level = up;
    }
    level[0]
}

pub mod engine;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod engine_tests;
