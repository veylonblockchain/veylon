//! Veylon L2 v2 engine (TESTNET): the compact, optimistic rollup state machine of QIP-0040.
//!
//! What it does (all deterministic, no clock, no randomness):
//!  * accounts get a small index (`u32`) on first sight; a transaction names its sender by index, so a
//!    payment is about 15-25 bytes on the wire instead of 5 KB. The 1,952-byte ML-DSA-65 public key is
//!    posted ONCE per account (first spend), the 3,309-byte signature is NEVER posted: the batch carries
//!    `sig_root`, the Merkle root of all signature hashes, and the signatures are served off-chain;
//!  * assets: VEY (asset 0, comes in by L1 deposit, goes out by withdrawal) and native L2 tokens
//!    (fixed, capped-mint, burnable, NFT), created with one transaction;
//!  * pools: constant-product token/VEY pools with the SAME rules as L1 (`veylon_types::dex`): 0.30 %
//!    fee, 1/6 of the fee growth as shares to the Genesis Treasury, 30 % trade limit, first 1,000
//!    shares locked for ever, `min_out > 0` and a deadline on every swap, optional share lock;
//!  * anti-rug: a token whose mint right is still open cannot open a pool; the creator must lock
//!    (renounce) the mint right first;
//!  * disputes: anyone holding the previous state and the batch data can run `check_batch`; it returns
//!    `Fraud` for a bad signature, a bad `sig_root`, an invalid transaction, or a wrong state root. The
//!    cheap proofs an L1 contract can judge alone (`SigLeafProof`) are provided;
//!  * exits: `StateProof` proves a balance or LP shares against a state root, for the escape hatch.
//!
//! Honest limits (not built): the L1 side (deposit / exit / bond / challenge transactions), a
//! stateless one-step re-execution proof for a wrong state root (today a wrong root is judged by
//! replay, which every full node can do but L1 itself cannot), EVM, token exit to L1.
use std::collections::BTreeMap;

use veylon_crypto::hash::{hash, H256};
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::{verify as mldsa_verify, SigningKey, PK_LEN, SIG_LEN};
use veylon_types::dex::{isqrt, swap_out, DEX_MAX_TRADE_PERCENT, DEX_MIN_LIQUIDITY, DEX_MIN_POOL_VEY};

pub const VEY: u32 = 0;
/// Flat fee of every L2 transaction, in veils (0.0001 VEY), paid to the sequencer account.
pub const L2_FEE: u64 = 100_000;
/// Fee to create a token: 1 VEY, paid to the Genesis Treasury (never burned).
pub const TOKEN_CREATE_FEE: u64 = veylon_types::UNIT;
pub const MAX_LOCK_AHEAD: u64 = 50_000_000;
pub const MAX_DEADLINE_AHEAD: u64 = 100_000;
pub const BATCH_MAGIC: &[u8; 4] = b"VYL3";
pub const MAX_TXS: usize = 4096;
/// The L1 data blob limit (`veylon_types::L2_MAX_DATA`) is 32 KiB.
pub const MAX_DATA: usize = veylon_types::L2_MAX_DATA;
/// Size limits that keep the whole state small enough for a challenger to post it on L1 (the L1
/// judge of a wrong state root re-executes the batch from a state snapshot, see `snapshot`).
pub const MAX_ACCOUNTS: usize = 8192;
pub const MAX_TOKENS: usize = 1024;
pub const MAX_BAL_ENTRIES: usize = 32_768;
pub const MAX_SHARE_ENTRIES: usize = 16_384;
pub const MAX_EXITS: usize = 32_768;

// ---- reserved accounts (genesis creates them in this order) ----
pub const IDX_LOCKED: u32 = 0;
pub const IDX_TREASURY: u32 = 1;
pub const IDX_SEQUENCER: u32 = 2;

fn locked_id() -> H256 {
    hash("veylon.l2.locked.v1", &[])
}

// ---- varints (canonical LEB128) ----
fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_var(b: &[u8], at: &mut usize) -> Result<u64, String> {
    let mut v = 0u64;
    let mut sh = 0u32;
    loop {
        let x = *b.get(*at).ok_or("L2 data is cut short")?;
        *at += 1;
        if sh == 63 && x > 1 {
            return Err("L2 number does not fit 64 bits".into());
        }
        v |= ((x & 0x7f) as u64) << sh;
        if x & 0x80 == 0 {
            if x == 0 && sh > 0 {
                return Err("L2 number is not in its shortest form".into());
            }
            return Ok(v);
        }
        sh += 7;
        if sh > 63 {
            return Err("L2 number is too long".into());
        }
    }
}

fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(n).ok_or("L2 data overflow")?;
    if end > b.len() {
        return Err("L2 data is cut short".into());
    }
    let s = &b[*at..end];
    *at = end;
    Ok(s)
}

// ---- transactions ----

/// A receiver: an existing account by index, or a brand-new account by id (32 bytes, once).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToRef {
    Idx(u32),
    New(H256),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Transfer { to: ToRef, asset: u32, amount: u64 },
    Withdraw { asset: u32, amount: u64 },
    /// `nft`: supply is exactly 1, indivisible, no pool. `mintable`: creator may mint up to `cap`.
    TokenCreate { ticker: [u8; 8], supply: u64, cap: u64, mintable: bool, burnable: bool, nft: bool },
    Mint { asset: u32, to: ToRef, amount: u64 },
    MintLock { asset: u32 },
    Burn { asset: u32, amount: u64 },
    PoolCreate { asset: u32, vey: u64, tok: u64 },
    PoolAdd { asset: u32, vey: u64, tok_max: u64, min_shares: u64 },
    PoolRemove { asset: u32, shares: u64, min_vey: u64, min_tok: u64 },
    PoolSwap { asset: u32, vey_in: bool, amount_in: u64, min_out: u64, deadline: u64 },
    PoolLock { asset: u32, shares: u64, until: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2Tx {
    pub from: u32,
    pub nonce: u64,
    pub body: Body,
    /// the sender's public key, present exactly on the account's first spend
    pub pk: Option<Vec<u8>>,
    /// never part of the posted data; served off-chain and committed by `sig_root`
    pub sig: Vec<u8>,
}

fn put_to(out: &mut Vec<u8>, to: &ToRef) {
    match to {
        ToRef::Idx(i) => {
            out.push(0);
            put_var(out, *i as u64);
        }
        ToRef::New(id) => {
            out.push(1);
            out.extend_from_slice(id);
        }
    }
}

fn get_to(b: &[u8], at: &mut usize) -> Result<ToRef, String> {
    match take(b, at, 1)?[0] {
        0 => Ok(ToRef::Idx(u32::try_from(get_var(b, at)?).map_err(|_| "L2 index too large")?)),
        1 => Ok(ToRef::New(H256::try_from(take(b, at, 32)?).unwrap())),
        _ => Err("bad receiver tag".into()),
    }
}

fn get_u32(b: &[u8], at: &mut usize) -> Result<u32, String> {
    u32::try_from(get_var(b, at)?).map_err(|_| "L2 number too large".into())
}

impl L2Tx {
    fn kind(&self) -> u8 {
        match self.body {
            Body::Transfer { .. } => 1,
            Body::Withdraw { .. } => 2,
            Body::TokenCreate { .. } => 3,
            Body::Mint { .. } => 4,
            Body::MintLock { .. } => 5,
            Body::Burn { .. } => 6,
            Body::PoolCreate { .. } => 7,
            Body::PoolAdd { .. } => 8,
            Body::PoolRemove { .. } => 9,
            Body::PoolSwap { .. } => 10,
            Body::PoolLock { .. } => 11,
        }
    }

    /// Compact bytes WITHOUT the key and the signature: what the sender signs (with the rollup id).
    fn core_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(32);
        o.push(self.kind());
        put_var(&mut o, self.from as u64);
        put_var(&mut o, self.nonce);
        match &self.body {
            Body::Transfer { to, asset, amount } => {
                put_to(&mut o, to);
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *amount);
            }
            Body::Withdraw { asset, amount } | Body::Burn { asset, amount } => {
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *amount);
            }
            Body::TokenCreate { ticker, supply, cap, mintable, burnable, nft } => {
                o.extend_from_slice(ticker);
                put_var(&mut o, *supply);
                put_var(&mut o, *cap);
                o.push((*mintable as u8) | ((*burnable as u8) << 1) | ((*nft as u8) << 2));
            }
            Body::Mint { asset, to, amount } => {
                put_var(&mut o, *asset as u64);
                put_to(&mut o, to);
                put_var(&mut o, *amount);
            }
            Body::MintLock { asset } => put_var(&mut o, *asset as u64),
            Body::PoolCreate { asset, vey, tok } => {
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *vey);
                put_var(&mut o, *tok);
            }
            Body::PoolAdd { asset, vey, tok_max, min_shares } => {
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *vey);
                put_var(&mut o, *tok_max);
                put_var(&mut o, *min_shares);
            }
            Body::PoolRemove { asset, shares, min_vey, min_tok } => {
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *shares);
                put_var(&mut o, *min_vey);
                put_var(&mut o, *min_tok);
            }
            Body::PoolSwap { asset, vey_in, amount_in, min_out, deadline } => {
                put_var(&mut o, *asset as u64);
                o.push(*vey_in as u8);
                put_var(&mut o, *amount_in);
                put_var(&mut o, *min_out);
                put_var(&mut o, *deadline);
            }
            Body::PoolLock { asset, shares, until } => {
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *shares);
                put_var(&mut o, *until);
            }
        }
        o
    }

    /// What goes on L1: core bytes, flag byte for "key follows", and the key on first spend.
    pub fn data_bytes(&self) -> Vec<u8> {
        let mut o = self.core_bytes();
        match &self.pk {
            Some(pk) => {
                o.push(1);
                o.extend_from_slice(pk);
            }
            None => o.push(0),
        }
        o
    }

    pub fn sighash(&self, rollup: u32) -> H256 {
        hash("veylon.l2.v2.tx.sighash", &[&rollup.to_le_bytes(), &self.core_bytes()])
    }

    pub fn sig_leaf(&self) -> H256 {
        hash("veylon.l2.v2.sigleaf", &[&self.core_bytes(), &self.sig])
    }

    /// Build and sign. `with_pk` must be true on the account's first spend only.
    pub fn signed(rollup: u32, key: &SigningKey, from: u32, nonce: u64, body: Body, with_pk: bool) -> Self {
        let mut tx = L2Tx { from, nonce, body, pk: if with_pk { Some(key.public_key().to_vec()) } else { None }, sig: Vec::new() };
        tx.sig = key.sign(&tx.sighash(rollup));
        tx
    }

    fn decode(b: &[u8], at: &mut usize) -> Result<Self, String> {
        let kind = take(b, at, 1)?[0];
        let from = get_u32(b, at)?;
        let nonce = get_var(b, at)?;
        let body = match kind {
            1 => {
                let to = get_to(b, at)?;
                Body::Transfer { to, asset: get_u32(b, at)?, amount: get_var(b, at)? }
            }
            2 => Body::Withdraw { asset: get_u32(b, at)?, amount: get_var(b, at)? },
            3 => {
                let ticker: [u8; 8] = take(b, at, 8)?.try_into().unwrap();
                let supply = get_var(b, at)?;
                let cap = get_var(b, at)?;
                let f = take(b, at, 1)?[0];
                if f > 7 {
                    return Err("bad token flags".into());
                }
                Body::TokenCreate { ticker, supply, cap, mintable: f & 1 != 0, burnable: f & 2 != 0, nft: f & 4 != 0 }
            }
            4 => {
                let asset = get_u32(b, at)?;
                let to = get_to(b, at)?;
                Body::Mint { asset, to, amount: get_var(b, at)? }
            }
            5 => Body::MintLock { asset: get_u32(b, at)? },
            6 => Body::Burn { asset: get_u32(b, at)?, amount: get_var(b, at)? },
            7 => Body::PoolCreate { asset: get_u32(b, at)?, vey: get_var(b, at)?, tok: get_var(b, at)? },
            8 => Body::PoolAdd { asset: get_u32(b, at)?, vey: get_var(b, at)?, tok_max: get_var(b, at)?, min_shares: get_var(b, at)? },
            9 => Body::PoolRemove { asset: get_u32(b, at)?, shares: get_var(b, at)?, min_vey: get_var(b, at)?, min_tok: get_var(b, at)? },
            10 => {
                let asset = get_u32(b, at)?;
                let d = take(b, at, 1)?[0];
                if d > 1 {
                    return Err("bad swap direction".into());
                }
                Body::PoolSwap { asset, vey_in: d == 1, amount_in: get_var(b, at)?, min_out: get_var(b, at)?, deadline: get_var(b, at)? }
            }
            11 => Body::PoolLock { asset: get_u32(b, at)?, shares: get_var(b, at)?, until: get_var(b, at)? },
            k => return Err(format!("unknown L2 transaction kind {k}")),
        };
        let pk = match take(b, at, 1)?[0] {
            0 => None,
            1 => Some(take(b, at, PK_LEN)?.to_vec()),
            _ => return Err("bad key flag".into()),
        };
        Ok(L2Tx { from, nonce, body, pk, sig: Vec::new() })
    }
}

// ---- batches ----

/// The public part of a batch: what the sequencer commits to on L1 next to the blob hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub rollup: u32,
    pub prev_height: u64,
    pub height: u64,
    /// the L1 block the batch was made at: time for share locks and swap deadlines
    pub l1_height: u64,
    /// the first `forced` transactions of the batch are requests that users posted on L1 (forced
    /// inclusion): they are applied "best effort": an invalid one changes nothing
    pub forced: u32,
    pub prev_root: H256,
    pub new_root: H256,
    pub sig_root: H256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub header: Header,
    /// L1 deposits taken into this batch, in L1 order: (account id, VEY base units)
    pub deposits: Vec<(H256, u64)>,
    pub txs: Vec<L2Tx>,
}

impl Batch {
    /// The bytes posted to L1 (<= 32 KiB): everything except signatures and the new root's content.
    pub fn data(&self) -> Result<Vec<u8>, String> {
        if self.txs.len() > MAX_TXS || self.deposits.len() > MAX_TXS {
            return Err("too many items in one L2 batch".into());
        }
        let h = &self.header;
        let mut o = Vec::new();
        o.extend_from_slice(BATCH_MAGIC);
        o.extend_from_slice(&h.rollup.to_le_bytes());
        put_var(&mut o, h.prev_height);
        put_var(&mut o, h.height);
        put_var(&mut o, h.l1_height);
        put_var(&mut o, h.forced as u64);
        o.extend_from_slice(&h.prev_root);
        o.extend_from_slice(&h.new_root);
        o.extend_from_slice(&h.sig_root);
        put_var(&mut o, self.deposits.len() as u64);
        for (id, amt) in &self.deposits {
            o.extend_from_slice(id);
            put_var(&mut o, *amt);
        }
        put_var(&mut o, self.txs.len() as u64);
        for tx in &self.txs {
            o.extend_from_slice(&tx.data_bytes());
        }
        if o.len() > MAX_DATA {
            return Err(format!("L2 batch is {} bytes; the L1 data blob allows {MAX_DATA}", o.len()));
        }
        Ok(o)
    }

    /// Decode the posted data. Signatures are empty until `attach_sigs`.
    pub fn from_data(b: &[u8]) -> Result<Self, String> {
        if b.len() > MAX_DATA {
            return Err("L2 data blob is too big".into());
        }
        let mut at = 0usize;
        if take(b, &mut at, 4)? != BATCH_MAGIC {
            return Err("not an L2 v2 batch".into());
        }
        let rollup = u32::from_le_bytes(take(b, &mut at, 4)?.try_into().unwrap());
        let prev_height = get_var(b, &mut at)?;
        let height = get_var(b, &mut at)?;
        let l1_height = get_var(b, &mut at)?;
        let forced = u32::try_from(get_var(b, &mut at)?).map_err(|_| "bad forced count")?;
        let prev_root: H256 = take(b, &mut at, 32)?.try_into().unwrap();
        let new_root: H256 = take(b, &mut at, 32)?.try_into().unwrap();
        let sig_root: H256 = take(b, &mut at, 32)?.try_into().unwrap();
        let nd = get_var(b, &mut at)? as usize;
        if nd > MAX_TXS {
            return Err("too many deposits".into());
        }
        let mut deposits = Vec::with_capacity(nd);
        for _ in 0..nd {
            let id: H256 = take(b, &mut at, 32)?.try_into().unwrap();
            deposits.push((id, get_var(b, &mut at)?));
        }
        let nt = get_var(b, &mut at)? as usize;
        if nt > MAX_TXS {
            return Err("too many transactions".into());
        }
        let mut txs = Vec::with_capacity(nt);
        for _ in 0..nt {
            txs.push(L2Tx::decode(b, &mut at)?);
        }
        if at != b.len() {
            return Err("trailing bytes after L2 batch".into());
        }
        if forced as usize > txs.len() {
            return Err("more forced transactions than transactions".into());
        }
        Ok(Batch { header: Header { rollup, prev_height, height, l1_height, forced, prev_root, new_root, sig_root }, deposits, txs })
    }

    pub fn sigs(&self) -> Vec<Vec<u8>> {
        self.txs.iter().map(|t| t.sig.clone()).collect()
    }

    pub fn attach_sigs(&mut self, sigs: &[Vec<u8>]) -> Result<(), String> {
        if sigs.len() != self.txs.len() {
            return Err(format!("{} signatures for {} transactions", sigs.len(), self.txs.len()));
        }
        for (t, s) in self.txs.iter_mut().zip(sigs) {
            t.sig = s.clone();
        }
        Ok(())
    }

    pub fn compute_sig_root(&self) -> H256 {
        merkle_root(&self.txs.iter().map(|t| t.sig_leaf()).collect::<Vec<_>>())
    }
}

// ---- Merkle helpers ----

fn node(a: &H256, b: &H256) -> H256 {
    hash("veylon.l2.v2.node", &[a, b])
}

fn empty() -> H256 {
    hash("veylon.l2.v2.empty", &[])
}

pub fn merkle_root(leaves: &[H256]) -> H256 {
    merkle_levels(leaves).last().map(|l| l[0]).unwrap_or_else(empty)
}

fn merkle_levels(leaves: &[H256]) -> Vec<Vec<H256>> {
    if leaves.is_empty() {
        return vec![vec![empty()]];
    }
    let mut n = 1usize;
    while n < leaves.len() {
        n *= 2;
    }
    let mut level: Vec<H256> = (0..n).map(|i| leaves.get(i).copied().unwrap_or_else(empty)).collect();
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
        levels.push(level.clone());
    }
    levels
}

fn merkle_proof(leaves: &[H256], pos: usize) -> Vec<H256> {
    let levels = merkle_levels(leaves);
    let mut idx = pos;
    let mut out = Vec::new();
    for l in &levels[..levels.len() - 1] {
        out.push(l[idx ^ 1]);
        idx /= 2;
    }
    out
}

fn merkle_check(leaf: &H256, pos: usize, siblings: &[H256], root: &H256) -> bool {
    let mut h = *leaf;
    let mut i = pos;
    for s in siblings {
        h = if i % 2 == 0 { node(&h, s) } else { node(s, &h) };
        i /= 2;
    }
    i == 0 && h == *root
}

/// Proof that one signature belongs to a batch (what an L1 contract judges alone).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigLeafProof {
    pub index: usize,
    pub siblings: Vec<H256>,
}

pub fn sig_leaf_proof(batch: &Batch, index: usize) -> Option<SigLeafProof> {
    if index >= batch.txs.len() {
        return None;
    }
    let leaves: Vec<H256> = batch.txs.iter().map(|t| t.sig_leaf()).collect();
    Some(SigLeafProof { index, siblings: merkle_proof(&leaves, index) })
}

/// L1-side check of a "this signature is bad" challenge, using only the posted data: the tx bytes (from
/// the blob), the public key (from the blob or from an earlier blob) and the signature + Merkle path
/// served by the sequencer. True means the sequencer lied: the signature is in `sig_root` and does NOT
/// verify. A challenge with a signature that is not under `sig_root` proves nothing and returns false.
pub fn judge_bad_signature(rollup: u32, header: &Header, tx: &L2Tx, pk: &[u8], proof: &SigLeafProof) -> bool {
    if !merkle_check(&tx.sig_leaf(), proof.index, &proof.siblings, &header.sig_root) {
        return false;
    }
    let ok = pk.len() == PK_LEN && tx.sig.len() == SIG_LEN && mldsa_verify(pk, &tx.sighash(rollup), &tx.sig);
    !ok
}

// ---- state ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenInfo {
    pub creator: u32,
    pub ticker: [u8; 8],
    pub supply: u64,
    pub cap: u64,
    pub mintable: bool,
    pub mint_locked: bool,
    pub burnable: bool,
    pub nft: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Pool {
    pub vey: u64,
    pub tok: u64,
    pub shares: u64,
    pub root_k_last: u64,
    pub swaps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub index: u32,
    pub idx: u32,
    /// the L1 account that is paid (the account id of `idx`)
    pub id: H256,
    pub asset: u32,
    /// ticker of an L2 token (zeros for VEY): L1 needs it to create the wrapped token
    pub ticker: [u8; 8],
    pub amount: u64,
    pub height: u64,
}

impl Exit {
    pub fn leaf(&self) -> H256 {
        hash("veylon.l2.v2.exit", &[&self.index.to_le_bytes(), &self.idx.to_le_bytes(), &self.id, &self.asset.to_le_bytes(), &self.ticker, &self.amount.to_le_bytes(), &self.height.to_le_bytes()])
    }
}

#[derive(Clone, Debug)]
struct Acct {
    id: H256,
    nonce: u64,
    pk: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct L2State {
    pub rollup: u32,
    pub height: u64,
    pub deposits_total: u64,
    pub vey_exited: u64,
    accts: Vec<Acct>,
    by_id: BTreeMap<H256, u32>,
    bal: BTreeMap<(u32, u32), u64>,
    tokens: Vec<TokenInfo>,
    pools: BTreeMap<u32, Pool>,
    shares: BTreeMap<(u32, u32), u64>,
    locks: BTreeMap<(u32, u32), (u64, u64)>,
    exits: Vec<Exit>,
}

enum RunErr {
    Deposit(String),
    Tx(usize, String),
    Supply(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub height: u64,
    pub root: H256,
    pub txs: usize,
    pub data_bytes: usize,
}

/// Verdict of `check_batch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Honest,
    Fraud(Fraud),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fraud {
    /// the header does not follow the state the challenger holds
    WrongPrevious(String),
    /// `sig_root` is not the Merkle root of the served signatures
    BadSigRoot,
    /// transaction `index` could not have been applied: why
    InvalidTx(usize, String),
    /// every transaction is valid but the committed `new_root` differs from the real one
    WrongRoot { claimed: H256, real: H256 },
    /// a deposit does not match what L1 recorded (checked by L1 against its queue)
    BadDeposit(String),
}

impl L2State {
    /// New empty L2: accounts 0 (locked pool shares), 1 (Genesis Treasury), 2 (sequencer).
    pub fn genesis(rollup: u32, treasury: H256, sequencer: H256) -> Self {
        let mut s = L2State {
            rollup, height: 0, deposits_total: 0, vey_exited: 0, accts: Vec::new(), by_id: BTreeMap::new(),
            bal: BTreeMap::new(), tokens: Vec::new(), pools: BTreeMap::new(), shares: BTreeMap::new(),
            locks: BTreeMap::new(), exits: Vec::new(),
        };
        for id in [locked_id(), treasury, sequencer] {
            s.new_account(id).expect("reserved accounts are distinct");
        }
        s
    }

    fn new_account(&mut self, id: H256) -> Result<u32, String> {
        if self.by_id.contains_key(&id) {
            return Err("account already exists".into());
        }
        // L2 transfers stop at MAX_ACCOUNTS; deposits may go on up to twice that (a deposit that
        // cannot be taken would block the L1 queue), and the price of those slots is the L1 minimum
        if self.accts.len() >= 2 * MAX_ACCOUNTS {
            return Err("the L2 account list is full".into());
        }
        let idx = u32::try_from(self.accts.len()).map_err(|_| "too many L2 accounts")?;
        self.accts.push(Acct { id, nonce: 0, pk: None });
        self.by_id.insert(id, idx);
        Ok(idx)
    }

    pub fn index_of(&self, id: &H256) -> Option<u32> {
        self.by_id.get(id).copied()
    }
    pub fn id_of(&self, idx: u32) -> Option<H256> {
        self.accts.get(idx as usize).map(|a| a.id)
    }
    pub fn nonce(&self, idx: u32) -> u64 {
        self.accts.get(idx as usize).map_or(0, |a| a.nonce)
    }
    pub fn key_known(&self, idx: u32) -> bool {
        self.accts.get(idx as usize).map_or(false, |a| a.pk.is_some())
    }
    pub fn balance(&self, idx: u32, asset: u32) -> u64 {
        self.bal.get(&(idx, asset)).copied().unwrap_or(0)
    }
    pub fn token(&self, asset: u32) -> Option<&TokenInfo> {
        asset.checked_sub(1).and_then(|i| self.tokens.get(i as usize))
    }
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
    pub fn pool(&self, asset: u32) -> Option<&Pool> {
        self.pools.get(&asset)
    }
    pub fn shares_of(&self, asset: u32, idx: u32) -> u64 {
        self.shares.get(&(asset, idx)).copied().unwrap_or(0)
    }
    pub fn exits(&self) -> &[Exit] {
        &self.exits
    }

    fn locked_shares(&self, asset: u32, idx: u32, now: u64) -> u64 {
        match self.locks.get(&(asset, idx)) {
            Some((n, until)) if *until > now => *n,
            _ => 0,
        }
    }

    fn credit(&mut self, idx: u32, asset: u32, n: u64) -> Result<(), String> {
        let e = self.bal.entry((idx, asset)).or_default();
        *e = e.checked_add(n).ok_or("L2 balance overflow")?;
        Ok(())
    }

    fn debit(&mut self, idx: u32, asset: u32, n: u64) -> Result<(), String> {
        let have = self.balance(idx, asset);
        if have < n {
            return Err(format!("insufficient balance of asset {asset}: {have} < {n}"));
        }
        if have == n {
            self.bal.remove(&(idx, asset));
        } else {
            self.bal.insert((idx, asset), have - n);
        }
        Ok(())
    }

    fn asset_exists(&self, asset: u32) -> bool {
        asset == VEY || self.token(asset).is_some()
    }

    fn resolve(&mut self, to: &ToRef) -> Result<u32, String> {
        match to {
            ToRef::Idx(i) => {
                if (*i as usize) < self.accts.len() {
                    Ok(*i)
                } else {
                    Err("unknown receiver index".into())
                }
            }
            ToRef::New(id) => self.new_account(*id).map_err(|_| "the receiver already has an index: use it".to_string()),
        }
    }

    /// An L1 deposit: VEY appears on L2 for `id` (account is created if new).
    pub fn deposit(&mut self, id: &H256, amount: u64) -> Result<(), String> {
        if amount == 0 {
            return Err("deposit of zero".into());
        }
        let idx = match self.by_id.get(id) {
            Some(i) => *i,
            None => self.new_account(*id)?,
        };
        self.deposits_total = self.deposits_total.checked_add(amount).ok_or("deposit total overflow")?;
        self.credit(idx, VEY, amount)
    }

    // ---- roots ----

    fn acct_leaf(idx: u32, id: &H256, nonce: u64, has_pk: bool) -> H256 {
        hash("veylon.l2.v2.acct", &[&idx.to_le_bytes(), id, &nonce.to_le_bytes(), &[has_pk as u8]])
    }
    fn leaves_accounts(&self) -> Vec<H256> {
        self.accts.iter().enumerate().map(|(i, a)| Self::acct_leaf(i as u32, &a.id, a.nonce, a.pk.is_some())).collect()
    }
    fn token_leaf(asset: u32, t: &TokenInfo) -> H256 {
        hash("veylon.l2.v2.token", &[
            &asset.to_le_bytes(), &t.creator.to_le_bytes(), &t.ticker, &t.supply.to_le_bytes(), &t.cap.to_le_bytes(),
            &[t.mintable as u8 | (t.mint_locked as u8) << 1 | (t.burnable as u8) << 2 | (t.nft as u8) << 3],
        ])
    }
    fn pool_leaf(a: u32, p: &Pool) -> H256 {
        hash("veylon.l2.v2.pool", &[&a.to_le_bytes(), &p.vey.to_le_bytes(), &p.tok.to_le_bytes(), &p.shares.to_le_bytes(), &p.root_k_last.to_le_bytes(), &p.swaps.to_le_bytes()])
    }
    fn bal_leaf(idx: u32, asset: u32, n: u64) -> H256 {
        hash("veylon.l2.v2.bal", &[&idx.to_le_bytes(), &asset.to_le_bytes(), &n.to_le_bytes()])
    }
    fn leaves_balances(&self) -> Vec<H256> {
        self.bal.iter().map(|((i, a), n)| Self::bal_leaf(*i, *a, *n)).collect()
    }
    fn leaves_tokens(&self) -> Vec<H256> {
        self.tokens.iter().enumerate().map(|(i, t)| Self::token_leaf(i as u32 + 1, t)).collect()
    }
    fn leaves_pools(&self) -> Vec<H256> {
        self.pools.iter().map(|(a, p)| Self::pool_leaf(*a, p)).collect()
    }
    fn share_leaf(asset: u32, idx: u32, n: u64, lock: (u64, u64)) -> H256 {
        hash("veylon.l2.v2.share", &[&asset.to_le_bytes(), &idx.to_le_bytes(), &n.to_le_bytes(), &lock.0.to_le_bytes(), &lock.1.to_le_bytes()])
    }
    fn leaves_shares(&self) -> Vec<H256> {
        self.shares.iter().map(|((a, i), n)| Self::share_leaf(*a, *i, *n, self.locks.get(&(*a, *i)).copied().unwrap_or((0, 0)))).collect()
    }
    fn leaves_exits(&self) -> Vec<H256> {
        self.exits.iter().map(|e| e.leaf()).collect()
    }

    fn roots(&self) -> [H256; 6] {
        [merkle_root(&self.leaves_accounts()), merkle_root(&self.leaves_balances()), merkle_root(&self.leaves_tokens()), merkle_root(&self.leaves_pools()), merkle_root(&self.leaves_shares()), merkle_root(&self.leaves_exits())]
    }

    fn root_of(&self, roots: &[H256; 6]) -> H256 {
        hash("veylon.l2.v2.root", &[&self.rollup.to_le_bytes(), &self.height.to_le_bytes(), &self.deposits_total.to_le_bytes(), &self.vey_exited.to_le_bytes(), &roots[0], &roots[1], &roots[2], &roots[3], &roots[4], &roots[5]])
    }

    pub fn root(&self) -> H256 {
        self.root_of(&self.roots())
    }

    /// Every unit is somewhere: VEY = deposits - exited; each token = its supply. Err names the break.
    pub fn check_supply(&self) -> Result<(), String> {
        let mut vey: u128 = self.bal.iter().filter(|((_, a), _)| *a == VEY).map(|(_, n)| *n as u128).sum();
        vey += self.pools.values().map(|p| p.vey as u128).sum::<u128>();
        vey += self.exits.iter().filter(|e| e.asset == VEY).map(|e| e.amount as u128).sum::<u128>();
        if vey != self.deposits_total as u128 {
            return Err(format!("VEY supply broken: {vey} != {}", self.deposits_total));
        }
        for (i, t) in self.tokens.iter().enumerate() {
            let a = i as u32 + 1;
            let mut n: u128 = self.bal.iter().filter(|((_, x), _)| *x == a).map(|(_, n)| *n as u128).sum();
            n += self.pools.get(&a).map_or(0, |p| p.tok as u128);
            n += self.exits.iter().filter(|e| e.asset == a).map(|e| e.amount as u128).sum::<u128>();
            if n != t.supply as u128 {
                return Err(format!("token {a} supply broken: {n} != {}", t.supply));
            }
            if t.supply > t.cap {
                return Err(format!("token {a} is above its cap"));
            }
        }
        Ok(())
    }

    // ---- executing ----

    fn mint_protocol_share(&mut self, asset: u32) {
        let treasury = IDX_TREASURY;
        let Some(p) = self.pools.get(&asset).cloned() else { return };
        let root_k = isqrt(p.vey as u128 * p.tok as u128) as u64;
        if p.root_k_last > 0 && root_k > p.root_k_last {
            let num = p.shares as u128 * (root_k - p.root_k_last) as u128;
            let den = root_k as u128 * 5 + p.root_k_last as u128;
            let liq = (num / den) as u64;
            if liq > 0 {
                self.pools.get_mut(&asset).unwrap().shares += liq;
                *self.shares.entry((asset, treasury)).or_default() += liq;
            }
        }
    }

    fn set_k(&mut self, asset: u32) {
        let p = self.pools.get_mut(&asset).unwrap();
        p.root_k_last = isqrt(p.vey as u128 * p.tok as u128) as u64;
    }

    fn pool_asset(&self, asset: u32) -> Result<&TokenInfo, String> {
        let t = self.token(asset).ok_or("pools exist only for L2 tokens")?;
        if t.nft {
            return Err("an NFT cannot have a pool".into());
        }
        Ok(t)
    }

    fn apply_tx(&mut self, tx: &L2Tx, l1_height: u64) -> Result<(), String> {
        self.apply_tx_mode(tx, l1_height, true)
    }

    /// The size caps keep a full state snapshot small enough for one L1 transaction (a fraud proof
    /// needs it): a transaction that would grow the state past a cap is invalid.
    fn check_caps(&self) -> Result<(), String> {
        if self.accts.len() > MAX_ACCOUNTS + MAX_ACCOUNTS
            || self.tokens.len() > MAX_TOKENS
            || self.bal.len() > MAX_BAL_ENTRIES
            || self.shares.len() > MAX_SHARE_ENTRIES
            || self.exits.len() > MAX_EXITS
        {
            return Err("the L2 state is at its size limit".into());
        }
        Ok(())
    }

    fn apply_tx_mode(&mut self, tx: &L2Tx, l1_height: u64, verify_sigs: bool) -> Result<(), String> {
        self.apply_tx_inner(tx, l1_height, verify_sigs)?;
        self.check_caps()?;
        if matches!(tx.body, Body::Transfer { to: ToRef::New(_), .. } | Body::Mint { to: ToRef::New(_), .. }) && self.accts.len() > MAX_ACCOUNTS {
            return Err("the L2 account list is full".into());
        }
        Ok(())
    }

    fn apply_tx_inner(&mut self, tx: &L2Tx, l1_height: u64, verify_sigs: bool) -> Result<(), String> {
        let from = tx.from;
        let acct = self.accts.get(from as usize).ok_or("unknown sender index")?.clone();
        if tx.nonce != acct.nonce {
            return Err(format!("bad nonce {}, expected {}", tx.nonce, acct.nonce));
        }
        // key: shown exactly once, and it must hash to the account id
        match (&acct.pk, &tx.pk) {
            (None, Some(pk)) => {
                if pk.len() != PK_LEN || account_id(pk) != acct.id {
                    return Err("the public key does not match the account".into());
                }
                self.accts[from as usize].pk = Some(pk.clone());
            }
            (None, None) => return Err("first spend of this account must carry its public key".into()),
            (Some(_), Some(_)) => return Err("the public key is already known: do not post it again".into()),
            (Some(_), None) => {}
        }
        if verify_sigs {
            let pk = self.accts[from as usize].pk.clone().unwrap();
            if tx.sig.len() != SIG_LEN || !mldsa_verify(&pk, &tx.sighash(self.rollup), &tx.sig) {
                return Err("bad ML-DSA-65 signature".into());
            }
        }
        self.accts[from as usize].nonce += 1;
        // flat fee to the sequencer
        self.debit(from, VEY, L2_FEE)?;
        self.credit(IDX_SEQUENCER, VEY, L2_FEE)?;

        match &tx.body {
            Body::Transfer { to, asset, amount } => {
                if *amount == 0 {
                    return Err("amount must be above 0".into());
                }
                if !self.asset_exists(*asset) {
                    return Err("unknown asset".into());
                }
                if let Some(t) = self.token(*asset) {
                    if t.nft && *amount != 1 {
                        return Err("an NFT moves one at a time".into());
                    }
                }
                let to = self.resolve(to)?;
                if to == from {
                    return Err("transfer to the same account".into());
                }
                self.debit(from, *asset, *amount)?;
                self.credit(to, *asset, *amount)?;
            }
            Body::Withdraw { asset, amount } => {
                if *amount == 0 {
                    return Err("amount must be above 0".into());
                }
                if !self.asset_exists(*asset) {
                    return Err("unknown asset".into());
                }
                self.debit(from, *asset, *amount)?;
                if self.exits.len() >= MAX_EXITS {
                    return Err("too many open exits: wait until they are paid out on L1".into());
                }
                let index = u32::try_from(self.exits.len()).map_err(|_| "too many exits")?;
                let ticker = self.token(*asset).map_or([0u8; 8], |t| t.ticker);
                self.exits.push(Exit { index, idx: from, id: acct.id, asset: *asset, ticker, amount: *amount, height: self.height });
                if *asset == VEY {
                    self.vey_exited = self.vey_exited.checked_add(*amount).ok_or("overflow")?;
                }
            }
            Body::TokenCreate { ticker, supply, cap, mintable, burnable, nft } => {
                if !ticker.iter().any(|b| *b != 0) || ticker.iter().any(|b| *b != 0 && !(b.is_ascii_uppercase() || b.is_ascii_digit())) {
                    return Err("ticker: 1-8 characters A-Z, 0-9, padded with zeros".into());
                }
                let first_zero = ticker.iter().position(|b| *b == 0).unwrap_or(8);
                if ticker[first_zero..].iter().any(|b| *b != 0) {
                    return Err("ticker padding must be zeros".into());
                }
                if *supply == 0 {
                    return Err("supply must be above 0".into());
                }
                if *nft && (*supply != 1 || *mintable || *burnable || *cap != 1) {
                    return Err("an NFT has supply 1, cap 1, no mint, no burn".into());
                }
                if *mintable && *cap < *supply {
                    return Err("a mintable token needs a cap of at least its first supply".into());
                }
                if !*mintable && cap != supply && !*nft {
                    return Err("a fixed token has cap = supply".into());
                }
                self.debit(from, VEY, TOKEN_CREATE_FEE)?;
                self.credit(IDX_TREASURY, VEY, TOKEN_CREATE_FEE)?;
                let asset = u32::try_from(self.tokens.len() + 1).map_err(|_| "too many tokens")?;
                self.tokens.push(TokenInfo { creator: from, ticker: *ticker, supply: *supply, cap: *cap, mintable: *mintable, mint_locked: false, burnable: *burnable, nft: *nft });
                self.credit(from, asset, *supply)?;
            }
            Body::Mint { asset, to, amount } => {
                let t = self.token(*asset).ok_or("unknown token")?.clone();
                if t.creator != from {
                    return Err("only the creator may mint".into());
                }
                if !t.mintable || t.mint_locked {
                    return Err("this token cannot be minted (fixed or mint right locked)".into());
                }
                if *amount == 0 {
                    return Err("amount must be above 0".into());
                }
                let ns = t.supply.checked_add(*amount).ok_or("overflow")?;
                if ns > t.cap {
                    return Err(format!("minting would pass the cap {}", t.cap));
                }
                let to = self.resolve(to)?;
                self.tokens[*asset as usize - 1].supply = ns;
                self.credit(to, *asset, *amount)?;
            }
            Body::MintLock { asset } => {
                let t = self.token(*asset).ok_or("unknown token")?;
                if t.creator != from {
                    return Err("only the creator may lock the mint right".into());
                }
                if !t.mintable {
                    return Err("this token has no mint right".into());
                }
                self.tokens[*asset as usize - 1].mint_locked = true;
            }
            Body::Burn { asset, amount } => {
                let t = self.token(*asset).ok_or("unknown token")?;
                if !t.burnable {
                    return Err("this token was not made burnable".into());
                }
                if *amount == 0 {
                    return Err("amount must be above 0".into());
                }
                self.debit(from, *asset, *amount)?;
                let t = &mut self.tokens[*asset as usize - 1];
                t.supply -= *amount;
            }
            Body::PoolCreate { asset, vey, tok } => {
                let t = self.pool_asset(*asset)?.clone();
                if self.pools.contains_key(asset) {
                    return Err("this token already has a pool".into());
                }
                if t.mintable && !t.mint_locked {
                    return Err("the mint right is still open: lock it before opening a pool".into());
                }
                if *vey < DEX_MIN_POOL_VEY || *tok == 0 {
                    return Err("pool opens with at least 1 VEY and some tokens".into());
                }
                let shares = isqrt(*vey as u128 * *tok as u128) as u64;
                if shares <= DEX_MIN_LIQUIDITY {
                    return Err("deposit too small for a pool".into());
                }
                self.debit(from, VEY, *vey)?;
                self.debit(from, *asset, *tok)?;
                self.pools.insert(*asset, Pool { vey: *vey, tok: *tok, shares, root_k_last: shares, swaps: 0 });
                *self.shares.entry((*asset, IDX_LOCKED)).or_default() += DEX_MIN_LIQUIDITY;
                *self.shares.entry((*asset, from)).or_default() += shares - DEX_MIN_LIQUIDITY;
            }
            Body::PoolAdd { asset, vey, tok_max, min_shares } => {
                if !self.pools.contains_key(asset) {
                    return Err("no pool for this token".into());
                }
                if *vey == 0 {
                    return Err("nothing to add".into());
                }
                self.mint_protocol_share(*asset);
                let p = self.pools[asset].clone();
                let tok_need = ((*vey as u128 * p.tok as u128 + p.vey as u128 - 1) / p.vey as u128) as u64;
                let shares = (*vey as u128 * p.shares as u128 / p.vey as u128) as u64;
                if tok_need == 0 || shares == 0 {
                    return Err("amount too small".into());
                }
                if tok_need > *tok_max {
                    return Err("the price moved: the pool needs more tokens than your limit".into());
                }
                if shares < *min_shares {
                    return Err("would give fewer shares than your minimum".into());
                }
                self.debit(from, VEY, *vey)?;
                self.debit(from, *asset, tok_need)?;
                let p = self.pools.get_mut(asset).unwrap();
                p.vey += *vey;
                p.tok += tok_need;
                p.shares += shares;
                self.set_k(*asset);
                *self.shares.entry((*asset, from)).or_default() += shares;
            }
            Body::PoolRemove { asset, shares, min_vey, min_tok } => {
                if !self.pools.contains_key(asset) {
                    return Err("no pool for this token".into());
                }
                if *shares == 0 {
                    return Err("nothing to remove".into());
                }
                let held = self.shares_of(*asset, from);
                let locked = self.locked_shares(*asset, from, l1_height);
                if held < *shares {
                    return Err("you hold fewer shares".into());
                }
                if held - locked < *shares {
                    return Err("those shares are locked".into());
                }
                self.mint_protocol_share(*asset);
                let p = self.pools[asset].clone();
                let vo = (*shares as u128 * p.vey as u128 / p.shares as u128) as u64;
                let to_ = (*shares as u128 * p.tok as u128 / p.shares as u128) as u64;
                if vo < *min_vey || to_ < *min_tok {
                    return Err("would give less than your minimum".into());
                }
                if vo == 0 && to_ == 0 {
                    return Err("amount too small".into());
                }
                let pm = self.pools.get_mut(asset).unwrap();
                pm.vey -= vo;
                pm.tok -= to_;
                pm.shares -= *shares;
                self.set_k(*asset);
                self.credit(from, VEY, vo)?;
                self.credit(from, *asset, to_)?;
                let left = held - *shares;
                if left == 0 {
                    self.shares.remove(&(*asset, from));
                } else {
                    self.shares.insert((*asset, from), left);
                }
            }
            Body::PoolSwap { asset, vey_in, amount_in, min_out, deadline } => {
                let p = self.pools.get(asset).cloned().ok_or("no pool for this token")?;
                if *amount_in == 0 {
                    return Err("nothing to swap".into());
                }
                if *min_out == 0 {
                    return Err("min_out must be above 0: a swap without a price limit is not allowed".into());
                }
                if l1_height > *deadline {
                    return Err("the swap's deadline has passed".into());
                }
                if *deadline > l1_height + MAX_DEADLINE_AHEAD {
                    return Err("deadline too far ahead".into());
                }
                let (rin, rout) = if *vey_in { (p.vey, p.tok) } else { (p.tok, p.vey) };
                if *amount_in as u128 * 100 > rin as u128 * DEX_MAX_TRADE_PERCENT {
                    return Err("one swap may put in at most 30% of the pool's input side".into());
                }
                let out = swap_out(*amount_in, rin, rout);
                if out == 0 || out >= rout {
                    return Err("amount too small".into());
                }
                if out < *min_out {
                    return Err("price moved: below your minimum".into());
                }
                if *vey_in {
                    self.debit(from, VEY, *amount_in)?;
                    self.credit(from, *asset, out)?;
                } else {
                    self.debit(from, *asset, *amount_in)?;
                    self.credit(from, VEY, out)?;
                }
                let pm = self.pools.get_mut(asset).unwrap();
                if *vey_in {
                    pm.vey += *amount_in;
                    pm.tok -= out;
                } else {
                    pm.tok += *amount_in;
                    pm.vey -= out;
                }
                pm.swaps += 1;
                self.mint_protocol_share(*asset);
                self.set_k(*asset);
            }
            Body::PoolLock { asset, shares, until } => {
                if !self.pools.contains_key(asset) {
                    return Err("no pool for this token".into());
                }
                if *shares == 0 {
                    return Err("nothing to lock".into());
                }
                if *until <= l1_height || *until > l1_height + MAX_LOCK_AHEAD {
                    return Err("the lock must end after now and at most 50,000,000 blocks ahead".into());
                }
                let held = self.shares_of(*asset, from);
                let (old_n, old_until) = self.locks.get(&(*asset, from)).copied().filter(|(_, u)| *u > l1_height).unwrap_or((0, 0));
                let new_n = old_n.checked_add(*shares).ok_or("overflow")?;
                if new_n > held {
                    return Err("you do not hold that many unlocked shares".into());
                }
                self.locks.insert((*asset, from), (new_n, (*until).max(old_until)));
            }
        }
        Ok(())
    }

    /// Run the transactions in order on a copy; return the copy. Pure function of (state, batch).
    fn run(&self, batch: &Batch) -> Result<L2State, RunErr> {
        self.run_mode(batch, true)
    }

    /// `verify_sigs = false` is the L1 judge's mode: signatures are judged separately (a bad
    /// signature is its own, stateless, proof), so a state snapshot without public keys is enough.
    fn run_mode(&self, batch: &Batch, verify_sigs: bool) -> Result<L2State, RunErr> {
        let mut next = self.clone();
        next.height = batch.header.height;
        for (id, amt) in batch.deposits.iter() {
            next.deposit(id, *amt).map_err(RunErr::Deposit)?;
        }
        let forced = batch.header.forced as usize;
        for (i, tx) in batch.txs.iter().enumerate() {
            if i < forced {
                // a request that users posted on L1: if it cannot run (bad nonce, no money) it is
                // skipped and changes nothing; the sequencer may not drop it any other way
                let mut trial = next.clone();
                if trial.apply_tx_mode(tx, batch.header.l1_height, verify_sigs).is_ok() {
                    next = trial;
                }
            } else {
                next.apply_tx_mode(tx, batch.header.l1_height, verify_sigs).map_err(|e| RunErr::Tx(i, e))?;
            }
        }
        next.check_supply().map_err(RunErr::Supply)?;
        Ok(next)
    }

    /// Sequencer side: build the next batch (signed transactions in order), fill `sig_root` and
    /// `new_root`, and return the batch with the state AFTER it. The state itself is not changed.
    pub fn build_batch(&self, l1_height: u64, deposits: Vec<(H256, u64)>, txs: Vec<L2Tx>) -> Result<(Batch, L2State), String> {
        self.build_batch_forced(l1_height, deposits, 0, txs)
    }

    /// Like `build_batch`, with `forced` leading transactions that come from the L1 request queue.
    pub fn build_batch_forced(&self, l1_height: u64, deposits: Vec<(H256, u64)>, forced: u32, txs: Vec<L2Tx>) -> Result<(Batch, L2State), String> {
        if forced as usize > txs.len() {
            return Err("more forced transactions than transactions".into());
        }
        let mut b = Batch {
            header: Header { rollup: self.rollup, prev_height: self.height, height: self.height + 1, l1_height, forced, prev_root: self.root(), new_root: [0u8; 32], sig_root: [0u8; 32] },
            deposits,
            txs,
        };
        b.header.sig_root = b.compute_sig_root();
        let next = self.run(&b).map_err(|e| match e {
            RunErr::Tx(i, e) => format!("transaction {i}: {e}"),
            RunErr::Deposit(e) | RunErr::Supply(e) => format!("batch: {e}"),
        })?;
        b.header.new_root = next.root();
        b.data()?; // size check
        Ok((b, next))
    }

    /// Follower side: take a batch (posted data + served signatures) and move to its state, or refuse.
    pub fn apply_batch(&mut self, data: &[u8], sigs: &[Vec<u8>]) -> Result<Summary, String> {
        let mut b = Batch::from_data(data)?;
        b.attach_sigs(sigs)?;
        match self.check_batch(&b) {
            Verdict::Honest => {}
            Verdict::Fraud(f) => return Err(format!("batch refused: {f:?}")),
        }
        let next = self.run(&b).map_err(|e| match e {
            RunErr::Tx(i, e) => format!("transaction {i}: {e}"),
            RunErr::Deposit(e) | RunErr::Supply(e) => e,
        })?;
        *self = next;
        Ok(Summary { height: self.height, root: self.root(), txs: b.txs.len(), data_bytes: data.len() })
    }

    /// The challenger's tool: replay `batch` on `self` (the state it claims to extend).
    pub fn check_batch(&self, batch: &Batch) -> Verdict {
        let h = &batch.header;
        if h.rollup != self.rollup {
            return Verdict::Fraud(Fraud::WrongPrevious("other rollup".into()));
        }
        if h.prev_height != self.height || h.height != self.height + 1 {
            return Verdict::Fraud(Fraud::WrongPrevious("height does not follow".into()));
        }
        if h.prev_root != self.root() {
            return Verdict::Fraud(Fraud::WrongPrevious("previous root differs".into()));
        }
        if batch.compute_sig_root() != h.sig_root {
            return Verdict::Fraud(Fraud::BadSigRoot);
        }
        match self.run(batch) {
            Err(RunErr::Deposit(e)) => Verdict::Fraud(Fraud::BadDeposit(e)),
            Err(RunErr::Tx(i, e)) => Verdict::Fraud(Fraud::InvalidTx(i, e)),
            Err(RunErr::Supply(e)) => Verdict::Fraud(Fraud::InvalidTx(batch.txs.len(), e)),
            Ok(next) => {
                let real = next.root();
                if real != h.new_root {
                    Verdict::Fraud(Fraud::WrongRoot { claimed: h.new_root, real })
                } else {
                    Verdict::Honest
                }
            }
        }
    }

    // ---- proofs for exits ----

    /// Proof of one balance against `root()`; used by the escape hatch when the sequencer stops.
    pub fn prove_balance(&self, idx: u32, asset: u32) -> Option<StateProof> {
        let n = self.balance(idx, asset);
        let pos = self.bal.keys().position(|k| *k == (idx, asset))?;
        let leaves = self.leaves_balances();
        Some(self.proof_parts(StateLeaf::Balance { idx, asset, amount: n }, 1, pos, &leaves))
    }

    pub fn prove_shares(&self, asset: u32, idx: u32) -> Option<StateProof> {
        let n = self.shares_of(asset, idx);
        let pos = self.shares.keys().position(|k| *k == (asset, idx))?;
        let lock = self.locks.get(&(asset, idx)).copied().unwrap_or((0, 0));
        let leaves = self.leaves_shares();
        Some(self.proof_parts(StateLeaf::Shares { asset, idx, shares: n, lock }, 4, pos, &leaves))
    }

    fn proof_parts(&self, leaf: StateLeaf, tree: usize, pos: usize, leaves: &[H256]) -> StateProof {
        StateProof {
            leaf, tree, pos, siblings: merkle_proof(leaves, pos), rollup: self.rollup, height: self.height,
            deposits_total: self.deposits_total, vey_exited: self.vey_exited, roots: self.roots(),
        }
    }
}

// ---- more proofs, snapshot and the L1 judge's helpers ----

impl L2State {
    pub fn prove_account(&self, idx: u32) -> Option<StateProof> {
        let a = self.accts.get(idx as usize)?;
        let leaves = self.leaves_accounts();
        Some(self.proof_parts(StateLeaf::Account { idx, id: a.id, nonce: a.nonce, has_pk: a.pk.is_some() }, 0, idx as usize, &leaves))
    }

    pub fn prove_token(&self, asset: u32) -> Option<StateProof> {
        let t = self.token(asset)?.clone();
        let leaves = self.leaves_tokens();
        Some(self.proof_parts(StateLeaf::Token { asset, info: t }, 2, asset as usize - 1, &leaves))
    }

    pub fn prove_pool(&self, asset: u32) -> Option<StateProof> {
        let p = self.pools.get(&asset)?.clone();
        let pos = self.pools.keys().position(|k| *k == asset)?;
        let leaves = self.leaves_pools();
        Some(self.proof_parts(StateLeaf::Pool { asset, pool: p }, 3, pos, &leaves))
    }

    pub fn prove_exit(&self, index: u32) -> Option<StateProof> {
        let e = self.exits.get(index as usize)?.clone();
        let leaves = self.leaves_exits();
        Some(self.proof_parts(StateLeaf::Exit(e), 5, index as usize, &leaves))
    }

    /// The whole state without public keys (a key is replaced by an empty placeholder: the root only
    /// commits "key known"). The challenger posts it on L1; the root it reproduces is the check.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut o = Vec::new();
        put_var(&mut o, self.rollup as u64);
        put_var(&mut o, self.height);
        put_var(&mut o, self.deposits_total);
        put_var(&mut o, self.vey_exited);
        put_var(&mut o, self.accts.len() as u64);
        for a in &self.accts {
            o.extend_from_slice(&a.id);
            put_var(&mut o, a.nonce);
            o.push(a.pk.is_some() as u8);
        }
        put_var(&mut o, self.tokens.len() as u64);
        for t in &self.tokens {
            put_var(&mut o, t.creator as u64);
            o.extend_from_slice(&t.ticker);
            put_var(&mut o, t.supply);
            put_var(&mut o, t.cap);
            o.push(t.mintable as u8 | (t.mint_locked as u8) << 1 | (t.burnable as u8) << 2 | (t.nft as u8) << 3);
        }
        put_var(&mut o, self.pools.len() as u64);
        for (a, p) in &self.pools {
            put_var(&mut o, *a as u64);
            for v in [p.vey, p.tok, p.shares, p.root_k_last, p.swaps] {
                put_var(&mut o, v);
            }
        }
        put_var(&mut o, self.bal.len() as u64);
        for ((i, a), n) in &self.bal {
            put_var(&mut o, *i as u64);
            put_var(&mut o, *a as u64);
            put_var(&mut o, *n);
        }
        put_var(&mut o, self.shares.len() as u64);
        for ((a, i), n) in &self.shares {
            put_var(&mut o, *a as u64);
            put_var(&mut o, *i as u64);
            put_var(&mut o, *n);
        }
        put_var(&mut o, self.locks.len() as u64);
        for ((a, i), (n, u)) in &self.locks {
            put_var(&mut o, *a as u64);
            put_var(&mut o, *i as u64);
            put_var(&mut o, *n);
            put_var(&mut o, *u);
        }
        put_var(&mut o, self.exits.len() as u64);
        for e in &self.exits {
            put_var(&mut o, e.index as u64);
            put_var(&mut o, e.idx as u64);
            o.extend_from_slice(&e.id);
            put_var(&mut o, e.asset as u64);
            o.extend_from_slice(&e.ticker);
            put_var(&mut o, e.amount);
            put_var(&mut o, e.height);
        }
        o
    }

    /// Rebuild a state from `snapshot()` bytes. Sizes are bounded by the engine caps, so a hostile
    /// snapshot cannot make the judge allocate without limit. The caller compares `root()`.
    pub fn from_snapshot(b: &[u8]) -> Result<Self, String> {
        let mut at = 0usize;
        let rollup = get_u32(b, &mut at)?;
        let height = get_var(b, &mut at)?;
        let deposits_total = get_var(b, &mut at)?;
        let vey_exited = get_var(b, &mut at)?;
        let n = get_var(b, &mut at)? as usize;
        if n > 2 * MAX_ACCOUNTS {
            return Err("snapshot: too many accounts".into());
        }
        let mut accts = Vec::with_capacity(n);
        let mut by_id = BTreeMap::new();
        for i in 0..n {
            let id = H256::try_from(take(b, &mut at, 32)?).unwrap();
            let nonce = get_var(b, &mut at)?;
            let has = take(b, &mut at, 1)?[0];
            if has > 1 || by_id.insert(id, i as u32).is_some() {
                return Err("snapshot: bad account".into());
            }
            accts.push(Acct { id, nonce, pk: if has == 1 { Some(Vec::new()) } else { None } });
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_TOKENS {
            return Err("snapshot: too many tokens".into());
        }
        let mut tokens = Vec::with_capacity(n);
        for _ in 0..n {
            let creator = get_u32(b, &mut at)?;
            let ticker: [u8; 8] = take(b, &mut at, 8)?.try_into().unwrap();
            let supply = get_var(b, &mut at)?;
            let cap = get_var(b, &mut at)?;
            let f = take(b, &mut at, 1)?[0];
            if f > 15 {
                return Err("snapshot: bad token flags".into());
            }
            tokens.push(TokenInfo { creator, ticker, supply, cap, mintable: f & 1 != 0, mint_locked: f & 2 != 0, burnable: f & 4 != 0, nft: f & 8 != 0 });
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_TOKENS {
            return Err("snapshot: too many pools".into());
        }
        let mut pools = BTreeMap::new();
        for _ in 0..n {
            let a = get_u32(b, &mut at)?;
            let p = Pool { vey: get_var(b, &mut at)?, tok: get_var(b, &mut at)?, shares: get_var(b, &mut at)?, root_k_last: get_var(b, &mut at)?, swaps: get_var(b, &mut at)? };
            if pools.insert(a, p).is_some() {
                return Err("snapshot: duplicate pool".into());
            }
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_BAL_ENTRIES {
            return Err("snapshot: too many balances".into());
        }
        let mut bal = BTreeMap::new();
        for _ in 0..n {
            let k = (get_u32(b, &mut at)?, get_u32(b, &mut at)?);
            if bal.insert(k, get_var(b, &mut at)?).is_some() {
                return Err("snapshot: duplicate balance".into());
            }
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_SHARE_ENTRIES {
            return Err("snapshot: too many share entries".into());
        }
        let mut shares = BTreeMap::new();
        for _ in 0..n {
            let k = (get_u32(b, &mut at)?, get_u32(b, &mut at)?);
            if shares.insert(k, get_var(b, &mut at)?).is_some() {
                return Err("snapshot: duplicate shares".into());
            }
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_SHARE_ENTRIES {
            return Err("snapshot: too many locks".into());
        }
        let mut locks = BTreeMap::new();
        for _ in 0..n {
            let k = (get_u32(b, &mut at)?, get_u32(b, &mut at)?);
            let v = (get_var(b, &mut at)?, get_var(b, &mut at)?);
            if locks.insert(k, v).is_some() {
                return Err("snapshot: duplicate lock".into());
            }
        }
        let n = get_var(b, &mut at)? as usize;
        if n > MAX_EXITS {
            return Err("snapshot: too many exits".into());
        }
        let mut exits = Vec::with_capacity(n);
        for _ in 0..n {
            let index = get_u32(b, &mut at)?;
            let idx = get_u32(b, &mut at)?;
            let id = H256::try_from(take(b, &mut at, 32)?).unwrap();
            let asset = get_u32(b, &mut at)?;
            let ticker: [u8; 8] = take(b, &mut at, 8)?.try_into().unwrap();
            exits.push(Exit { index, idx, id, asset, ticker, amount: get_var(b, &mut at)?, height: get_var(b, &mut at)? });
        }
        if at != b.len() {
            return Err("snapshot: trailing bytes".into());
        }
        Ok(L2State { rollup, height, deposits_total, vey_exited, accts, by_id, bal, tokens, pools, shares, locks, exits })
    }

    /// What the L1 judge does for a "wrong state" challenge: `self` is the previous state (from a
    /// snapshot whose root equals the previous committed root), `batch` is the posted data with
    /// zero-filled signatures. Signatures are NOT checked here (a bad signature has its own proof).
    /// `Some(why)` = the commit is wrong; `None` = the commit is right.
    pub fn judge_state(&self, batch: &Batch) -> Option<String> {
        let h = &batch.header;
        if h.rollup != self.rollup || h.prev_height != self.height || h.height != self.height + 1 || h.prev_root != self.root() {
            return Some("the batch does not follow the committed state".into());
        }
        match self.run_mode(batch, false) {
            Err(RunErr::Deposit(e)) => Some(format!("bad deposit: {e}")),
            Err(RunErr::Tx(i, e)) => Some(format!("transaction {i} is invalid: {e}")),
            Err(RunErr::Supply(e)) => Some(format!("supply broken: {e}")),
            Ok(next) if next.root() != h.new_root => Some("the committed root is not the real result".into()),
            Ok(_) => None,
        }
    }

    pub fn account_pk_known(&self, idx: u32) -> bool {
        self.key_known(idx)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateLeaf {
    Account { idx: u32, id: H256, nonce: u64, has_pk: bool },
    Balance { idx: u32, asset: u32, amount: u64 },
    Token { asset: u32, info: TokenInfo },
    Pool { asset: u32, pool: Pool },
    Shares { asset: u32, idx: u32, shares: u64, lock: (u64, u64) },
    Exit(Exit),
}

impl StateLeaf {
    fn tree(&self) -> usize {
        match self {
            StateLeaf::Account { .. } => 0,
            StateLeaf::Balance { .. } => 1,
            StateLeaf::Token { .. } => 2,
            StateLeaf::Pool { .. } => 3,
            StateLeaf::Shares { .. } => 4,
            StateLeaf::Exit(_) => 5,
        }
    }
    fn hash(&self) -> H256 {
        match self {
            StateLeaf::Account { idx, id, nonce, has_pk } => L2State::acct_leaf(*idx, id, *nonce, *has_pk),
            StateLeaf::Balance { idx, asset, amount } => L2State::bal_leaf(*idx, *asset, *amount),
            StateLeaf::Token { asset, info } => L2State::token_leaf(*asset, info),
            StateLeaf::Pool { asset, pool } => L2State::pool_leaf(*asset, pool),
            StateLeaf::Shares { asset, idx, shares, lock } => L2State::share_leaf(*asset, *idx, *shares, *lock),
            StateLeaf::Exit(e) => e.leaf(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateProof {
    pub leaf: StateLeaf,
    tree: usize,
    pos: usize,
    siblings: Vec<H256>,
    pub rollup: u32,
    pub height: u64,
    pub deposits_total: u64,
    pub vey_exited: u64,
    roots: [H256; 6],
}

impl StateProof {
    pub fn verify(&self, state_root: &H256) -> bool {
        if self.tree != self.leaf.tree() || self.siblings.len() > 20 || !merkle_check(&self.leaf.hash(), self.pos, &self.siblings, &self.roots[self.tree]) {
            return false;
        }
        let r = &self.roots;
        let root = hash("veylon.l2.v2.root", &[&self.rollup.to_le_bytes(), &self.height.to_le_bytes(), &self.deposits_total.to_le_bytes(), &self.vey_exited.to_le_bytes(), &r[0], &r[1], &r[2], &r[3], &r[4], &r[5]]);
        root == *state_root
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match &self.leaf {
            StateLeaf::Account { idx, id, nonce, has_pk } => {
                o.push(0);
                put_var(&mut o, *idx as u64);
                o.extend_from_slice(id);
                put_var(&mut o, *nonce);
                o.push(*has_pk as u8);
            }
            StateLeaf::Balance { idx, asset, amount } => {
                o.push(1);
                put_var(&mut o, *idx as u64);
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *amount);
            }
            StateLeaf::Token { asset, info: t } => {
                o.push(2);
                put_var(&mut o, *asset as u64);
                put_var(&mut o, t.creator as u64);
                o.extend_from_slice(&t.ticker);
                put_var(&mut o, t.supply);
                put_var(&mut o, t.cap);
                o.push(t.mintable as u8 | (t.mint_locked as u8) << 1 | (t.burnable as u8) << 2 | (t.nft as u8) << 3);
            }
            StateLeaf::Pool { asset, pool: p } => {
                o.push(3);
                put_var(&mut o, *asset as u64);
                for v in [p.vey, p.tok, p.shares, p.root_k_last, p.swaps] {
                    put_var(&mut o, v);
                }
            }
            StateLeaf::Shares { asset, idx, shares, lock } => {
                o.push(4);
                put_var(&mut o, *asset as u64);
                put_var(&mut o, *idx as u64);
                put_var(&mut o, *shares);
                put_var(&mut o, lock.0);
                put_var(&mut o, lock.1);
            }
            StateLeaf::Exit(e) => {
                o.push(5);
                put_var(&mut o, e.index as u64);
                put_var(&mut o, e.idx as u64);
                o.extend_from_slice(&e.id);
                put_var(&mut o, e.asset as u64);
                o.extend_from_slice(&e.ticker);
                put_var(&mut o, e.amount);
                put_var(&mut o, e.height);
            }
        }
        put_var(&mut o, self.pos as u64);
        put_var(&mut o, self.siblings.len() as u64);
        for s in &self.siblings {
            o.extend_from_slice(s);
        }
        put_var(&mut o, self.rollup as u64);
        put_var(&mut o, self.height);
        put_var(&mut o, self.deposits_total);
        put_var(&mut o, self.vey_exited);
        for r in &self.roots {
            o.extend_from_slice(r);
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, String> {
        let mut at = 0usize;
        let tag = take(b, &mut at, 1)?[0];
        let leaf = match tag {
            0 => {
                let idx = get_u32(b, &mut at)?;
                let id = H256::try_from(take(b, &mut at, 32)?).unwrap();
                let nonce = get_var(b, &mut at)?;
                let f = take(b, &mut at, 1)?[0];
                if f > 1 {
                    return Err("bad proof flag".into());
                }
                StateLeaf::Account { idx, id, nonce, has_pk: f == 1 }
            }
            1 => StateLeaf::Balance { idx: get_u32(b, &mut at)?, asset: get_u32(b, &mut at)?, amount: get_var(b, &mut at)? },
            2 => {
                let asset = get_u32(b, &mut at)?;
                let creator = get_u32(b, &mut at)?;
                let ticker: [u8; 8] = take(b, &mut at, 8)?.try_into().unwrap();
                let supply = get_var(b, &mut at)?;
                let cap = get_var(b, &mut at)?;
                let f = take(b, &mut at, 1)?[0];
                if f > 15 {
                    return Err("bad proof flags".into());
                }
                StateLeaf::Token { asset, info: TokenInfo { creator, ticker, supply, cap, mintable: f & 1 != 0, mint_locked: f & 2 != 0, burnable: f & 4 != 0, nft: f & 8 != 0 } }
            }
            3 => {
                let asset = get_u32(b, &mut at)?;
                StateLeaf::Pool { asset, pool: Pool { vey: get_var(b, &mut at)?, tok: get_var(b, &mut at)?, shares: get_var(b, &mut at)?, root_k_last: get_var(b, &mut at)?, swaps: get_var(b, &mut at)? } }
            }
            4 => StateLeaf::Shares { asset: get_u32(b, &mut at)?, idx: get_u32(b, &mut at)?, shares: get_var(b, &mut at)?, lock: (get_var(b, &mut at)?, get_var(b, &mut at)?) },
            5 => {
                let index = get_u32(b, &mut at)?;
                let idx = get_u32(b, &mut at)?;
                let id = H256::try_from(take(b, &mut at, 32)?).unwrap();
                let asset = get_u32(b, &mut at)?;
                let ticker: [u8; 8] = take(b, &mut at, 8)?.try_into().unwrap();
                StateLeaf::Exit(Exit { index, idx, id, asset, ticker, amount: get_var(b, &mut at)?, height: get_var(b, &mut at)? })
            }
            _ => return Err("bad proof tag".into()),
        };
        let pos = get_var(b, &mut at)? as usize;
        let n = get_var(b, &mut at)? as usize;
        if n > 20 {
            return Err("proof path too long".into());
        }
        let mut siblings = Vec::with_capacity(n);
        for _ in 0..n {
            siblings.push(H256::try_from(take(b, &mut at, 32)?).unwrap());
        }
        let rollup = get_u32(b, &mut at)?;
        let height = get_var(b, &mut at)?;
        let deposits_total = get_var(b, &mut at)?;
        let vey_exited = get_var(b, &mut at)?;
        let mut roots = [[0u8; 32]; 6];
        for r in roots.iter_mut() {
            *r = H256::try_from(take(b, &mut at, 32)?).unwrap();
        }
        if at != b.len() {
            return Err("trailing bytes in proof".into());
        }
        let tree = leaf.tree();
        Ok(StateProof { leaf, tree, pos, siblings, rollup, height, deposits_total, vey_exited, roots })
    }
}

impl SigLeafProof {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        put_var(&mut o, self.index as u64);
        put_var(&mut o, self.siblings.len() as u64);
        for s in &self.siblings {
            o.extend_from_slice(s);
        }
        o
    }
    pub fn decode(b: &[u8]) -> Result<Self, String> {
        let mut at = 0usize;
        let index = get_var(b, &mut at)? as usize;
        let n = get_var(b, &mut at)? as usize;
        if n > 20 {
            return Err("proof path too long".into());
        }
        let mut siblings = Vec::with_capacity(n);
        for _ in 0..n {
            siblings.push(H256::try_from(take(b, &mut at, 32)?).unwrap());
        }
        if at != b.len() {
            return Err("trailing bytes in proof".into());
        }
        Ok(SigLeafProof { index, siblings })
    }
}

impl L2Tx {
    pub fn encode_for_l1(&self) -> Vec<u8> {
        self.data_bytes()
    }
}

impl L2Tx {
    /// One transaction as it appears in posted data (`data_bytes`); the signature is attached by the caller.
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let mut at = 0usize;
        let tx = L2Tx::decode(b, &mut at)?;
        if at != b.len() {
            return Err("trailing bytes after the transaction".into());
        }
        Ok(tx)
    }
}
