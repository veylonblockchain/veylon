//! Binary wire encoding of peer messages (`wire=1`). Transport only.
//!
//! A peer message is the same JSON as before, re-packed: hex strings become raw bytes, field names become
//! small numbers, and a value that already appeared in the message becomes a reference. A sender key the
//! other side already has is sent as its 32-byte account id. `decode` gives back the original JSON text
//! byte for byte, so every hash, signature and consensus rule sees exactly what it saw before.
//!
//! Nodes that do not speak it get plain JSON: a request asks for it with `?wire=1`, and a node says it can
//! read it in `/p2p/pow/status` (`"wire": 1`).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const VERSION: u64 = 1;
pub const MAGIC: [u8; 4] = [0, b'V', b'W', 1];

/// An ML-DSA-65 public key.
const KEY_BYTES: usize = 1952;
/// Keys kept for references. 20 000 keys are about 40 MB.
const KEY_CACHE: usize = 20_000;
/// A key is sent as a reference only when it was first seen at least this long ago, so that the gossip
/// which carried it has reached the other nodes.
pub const KEY_SETTLE: Duration = Duration::from_secs(10);
/// Hex values of one message that later ones may point back to.
const TABLE_MAX: usize = 4096;
const MAX_DEPTH: usize = 128;

const NULL: u8 = 0;
const FALSE: u8 = 1;
const TRUE: u8 = 2;
const UINT: u8 = 3;
const NINT: u8 = 4;
const NUMRAW: u8 = 5;
const STR: u8 = 6;
const HEX: u8 = 7;
const BACKREF: u8 = 8;
const KEYREF: u8 = 9;
const ARR: u8 = 10;
const OBJ: u8 = 11;
const END: u8 = 12;
const WORD: u8 = 13;
const BYTEARR: u8 = 14;

/// Field names and type names of version 1. The position is the number on the wire: never reorder or
/// remove; a new list needs a new version.
const WORDS: &[&str] = &[
    "height", "cm", "enc", "kem_ct", "ciphertext", "type", "outputs", "amount", "nonce", "header",
    "chain_id", "version", "parent", "tx_root", "timestamp_ms", "algo", "difficulty", "txs", "output",
    "inner", "anchor", "fee", "bundle", "nullifiers", "public_out", "proof", "system", "bytes",
    "binding_pk", "binding_sig", "account", "payouts", "extra", "to", "owner_pk", "name", "sig", "tier",
    "counter", "address", "pow_nonce", "terms", "price", "from_pk", "from", "block", "tx", "blocks",
    "account_pk", "validator", "account_sig", "pk", "commission_bps", "target_version",
    "activation_height", "proposal_id", "creator_pk", "symbol", "decimals", "supply", "token", "rollup",
    "l2_height", "state_root", "data", "sequencer_pk", "old_pk", "new_pk", "sig_old", "sig_new",
    "label", "target", "bytecode", "gas_limit", "value", "calldata", "submitter_pk", "message",
    "attestations", "chain", "dest", "ticket", "release_tx", "recipient", "hash_alg", "hashlock",
    "refund_height", "claimer_pk", "htlc", "preimage", "sender_pk", "active", "seq", "bond", "members",
    "expiry", "redeem_until", "purse", "payee", "total", "cheque", "payee_pk", "buyer", "currency",
    "paid_cents", "receipt", "min_vey", "attest", "freeze", "action", "title", "evidence", "proposal",
    "approve", "node", "op", "vey_amount", "token_amount", "token_max", "min_shares", "shares",
    "min_token", "vey_in", "amount_in", "min_out", "deadline", "until", "days", "position",
    "lock_until", "lock", "withdraw_blob", "logo_hash", "creator_bps", "sniper", "max_trade_bps",
    "token_in", "share", "shares_list", "notes", "cum_notes", "pool_id", "miner", "work",
    // type names
    "Coinbase", "Shielded", "Transfer", "TokenCreate", "TokenTransfer", "Unshield", "HandleClaim",
    "HandleUpdate", "DomainRegister", "DomainSubdomain", "L2Commit", "L2Deposit", "L2DepositRefund",
    "L2ExitClaim", "PoolCreate", "PoolAdd", "PoolRemove", "PoolSwap", "PoolLock", "VaultLock",
    "VaultClaim", "VaultExit", "TokenLaunch", "CurveCreate", "CurveBuy", "CurveSell", "HtlcCreate",
    "HtlcClaim", "HtlcRefund", "PurseOpen", "PurseRedeem", "PurseClose", "KeyMigrate",
    "BridgeDeposit", "BridgeWithdraw", "BridgeRelease", "BridgeForcedExit", "Stake", "Unstake",
    "Withdraw", "Evidence", "RegisterValidator", "GovPropose", "GovVote", "Unjail", "EvmDeploy",
    "EvmCall", "TreasuryRelease", "TreasuryFreeze", "TreasuryPropose", "TreasuryVote", "TreasuryNode",
    "veylon-mainnet", "veylon-stark-v2-rp128",
    // appended later (the index of a word never changes)
    "MiningPool", "object", "pool", "salt", "fee_bps", "fee_address", "removed", "invites", "code_hash", "at",
];

fn word(s: &[u8]) -> Option<u64> {
    static MAP: std::sync::OnceLock<HashMap<&'static [u8], u64>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| WORDS.iter().enumerate().rev().map(|(i, w)| (w.as_bytes(), i as u64)).collect()).get(s).copied()
}

/// Sender keys this node has seen, by account id.
#[derive(Default)]
pub struct KeyCache {
    map: HashMap<[u8; 32], (Vec<u8>, Instant)>,
    order: VecDeque<[u8; 32]>,
}

impl KeyCache {
    pub fn id(pk: &[u8]) -> [u8; 32] {
        veylon_crypto::keys::account_id(pk)
    }
    pub fn remember(&mut self, pk: &[u8]) {
        if pk.len() != KEY_BYTES {
            return;
        }
        let id = Self::id(pk);
        if self.map.contains_key(&id) {
            return;
        }
        if self.order.len() >= KEY_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(id);
        self.map.insert(id, (pk.to_vec(), Instant::now()));
    }
    fn get(&self, id: &[u8; 32]) -> Option<&[u8]> {
        self.map.get(id).map(|(k, _)| k.as_slice())
    }
    /// The id to send instead of `pk`, when the others are expected to have the key.
    fn settled(&self, pk: &[u8], age: Duration) -> Option<[u8; 32]> {
        let id = Self::id(pk);
        self.map.get(&id).filter(|(_, at)| at.elapsed() >= age).map(|_| id)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    /// a key reference to a key this node does not have: the sender must send the full key
    NeedKey,
    Bad(&'static str),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::NeedKey => f.write_str("need the full sender key"),
            WireError::Bad(s) => write!(f, "bad wire message: {s}"),
        }
    }
}

pub fn is_wire(body: &[u8]) -> bool {
    body.starts_with(&MAGIC)
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Lower-case hex of even length back to bytes; anything else stays a string.
fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() < 8 || s.len() % 2 != 0 {
        return None;
    }
    s.chunks_exact(2).map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?)).collect()
}

fn canonical_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s[0] == b'0') || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

struct Encoder<'a> {
    src: &'a [u8],
    pos: usize,
    out: Vec<u8>,
    table: HashMap<Vec<u8>, u64>,
    keys: Option<(&'a KeyCache, Duration)>,
    seen: Vec<Vec<u8>>,
}

impl<'a> Encoder<'a> {
    fn peek(&mut self) -> Option<u8> {
        while matches!(self.src.get(self.pos), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
        self.src.get(self.pos).copied()
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek()? == c).then(|| self.pos += 1)
    }
    /// The text between the quotes, escapes untouched.
    fn string(&mut self) -> Option<&'a [u8]> {
        self.eat(b'"')?;
        let start = self.pos;
        loop {
            match *self.src.get(self.pos)? {
                b'"' => break,
                b'\\' => self.pos += 2,
                _ => self.pos += 1,
            }
        }
        let s = &self.src[start..self.pos];
        self.pos += 1;
        Some(s)
    }
    fn scalar(&mut self) -> &'a [u8] {
        let start = self.pos;
        while matches!(self.src.get(self.pos), Some(c) if !matches!(c, b',' | b']' | b'}' | b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
        &self.src[start..self.pos]
    }
    /// `[1,2,…]` of at least 16 bytes and nothing else (an array without a hex encoding).
    fn byte_array(&mut self) -> bool {
        let (mut i, mut bytes) = (self.pos + 1, Vec::new());
        loop {
            let start = i;
            while self.src.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            match canonical_u64(&self.src[start..i]) {
                Some(v) if v <= 255 => bytes.push(v as u8),
                _ => return false,
            }
            match self.src.get(i) {
                Some(b',') => i += 1,
                Some(b']') => break,
                _ => return false,
            }
        }
        if bytes.len() < 16 {
            return false;
        }
        self.pos = i + 1;
        self.out.push(BYTEARR);
        put_bytes(&mut self.out, &bytes);
        true
    }
    fn hex_value(&mut self, b: Vec<u8>) {
        if b.len() == KEY_BYTES {
            self.seen.push(b.clone());
        }
        if let Some(i) = self.table.get(&b) {
            self.out.push(BACKREF);
            put_varint(&mut self.out, *i);
            return;
        }
        let reference = match self.keys {
            Some((cache, age)) if b.len() == KEY_BYTES => cache.settled(&b, age),
            _ => None,
        };
        match reference {
            Some(id) => {
                self.out.push(KEYREF);
                self.out.extend_from_slice(&id);
            }
            None => {
                self.out.push(HEX);
                put_bytes(&mut self.out, &b);
            }
        }
        if b.len() >= 32 && self.table.len() < TABLE_MAX {
            let n = self.table.len() as u64;
            self.table.insert(b, n);
        }
    }
    fn value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                self.out.push(OBJ);
                let mut first = true;
                loop {
                    if self.eat(b'}').is_some() {
                        break;
                    }
                    if !first {
                        self.eat(b',')?;
                    }
                    first = false;
                    let k = self.string()?;
                    match word(k) {
                        Some(i) => put_varint(&mut self.out, i + 2),
                        None => {
                            put_varint(&mut self.out, 1);
                            put_bytes(&mut self.out, k);
                        }
                    }
                    self.eat(b':')?;
                    self.value(depth + 1)?;
                }
                put_varint(&mut self.out, 0);
            }
            b'[' => {
                if !self.byte_array() {
                    self.pos += 1;
                    self.out.push(ARR);
                    let mut first = true;
                    loop {
                        if self.eat(b']').is_some() {
                            break;
                        }
                        if !first {
                            self.eat(b',')?;
                        }
                        first = false;
                        self.value(depth + 1)?;
                    }
                    self.out.push(END);
                }
            }
            b'"' => {
                let s = self.string()?;
                if let Some(b) = unhex(s) {
                    self.hex_value(b);
                } else if let Some(i) = word(s) {
                    self.out.push(WORD);
                    put_varint(&mut self.out, i);
                } else {
                    self.out.push(STR);
                    put_bytes(&mut self.out, s);
                }
            }
            _ => {
                let s = self.scalar();
                match s {
                    b"null" => self.out.push(NULL),
                    b"true" => self.out.push(TRUE),
                    b"false" => self.out.push(FALSE),
                    _ => {
                        if let Some(v) = canonical_u64(s) {
                            self.out.push(UINT);
                            put_varint(&mut self.out, v);
                        } else if let Some(v) = s.strip_prefix(b"-").and_then(canonical_u64).filter(|v| *v > 0) {
                            self.out.push(NINT);
                            put_varint(&mut self.out, v);
                        } else if !s.is_empty() && s.iter().all(|c| b"0123456789+-.eE".contains(c)) {
                            self.out.push(NUMRAW);
                            put_bytes(&mut self.out, s);
                        } else {
                            return None;
                        }
                    }
                }
            }
        }
        Some(())
    }
}

/// Encoded form of a JSON message and the sender keys it holds. `keys` lets keys that are older than the
/// given age go as references; `None` gives a self-contained message. `None` as a result: not JSON.
pub fn encode(json: &[u8], keys: Option<(&KeyCache, Duration)>) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut e = Encoder { src: json, pos: 0, out: Vec::with_capacity(json.len() / 2 + 8), table: HashMap::new(), keys, seen: vec![] };
    e.out.extend_from_slice(&MAGIC);
    e.value(0)?;
    if e.peek().is_some() {
        return None;
    }
    Some((e.out, e.seen))
}

struct Decoder<'a> {
    src: &'a [u8],
    pos: usize,
    out: Vec<u8>,
    max: usize,
    table: Vec<Vec<u8>>,
    keys: Option<&'a KeyCache>,
    seen: Vec<Vec<u8>>,
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Result<u8, WireError> {
        let b = *self.src.get(self.pos).ok_or(WireError::Bad("cut short"))?;
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.src.len()).ok_or(WireError::Bad("cut short"))?;
        let s = &self.src[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn varint(&mut self) -> Result<u64, WireError> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(WireError::Bad("number too long"))
    }
    fn chunk(&mut self) -> Result<&'a [u8], WireError> {
        let n = usize::try_from(self.varint()?).map_err(|_| WireError::Bad("length"))?;
        self.take(n)
    }
    fn room(&self, extra: usize) -> Result<(), WireError> {
        if self.out.len().saturating_add(extra) > self.max {
            return Err(WireError::Bad("too large"));
        }
        Ok(())
    }
    fn raw(&mut self, s: &[u8]) -> Result<(), WireError> {
        self.room(s.len())?;
        self.out.extend_from_slice(s);
        Ok(())
    }
    /// A string from another node is copied into JSON text, so it must not be able to end the string.
    fn quoted(&mut self, s: &[u8]) -> Result<(), WireError> {
        let mut i = 0;
        while i < s.len() {
            match s[i] {
                b'\\' if i + 1 < s.len() => i += 2,
                b'\\' | b'"' => return Err(WireError::Bad("string")),
                c if c < 0x20 => return Err(WireError::Bad("string")),
                _ => i += 1,
            }
        }
        self.raw(b"\"")?;
        self.raw(s)?;
        self.raw(b"\"")
    }
    fn hex_out(&mut self, b: &[u8]) -> Result<(), WireError> {
        const HEXDIGITS: &[u8; 16] = b"0123456789abcdef";
        self.room(b.len() * 2 + 2)?;
        self.out.push(b'"');
        for x in b {
            self.out.push(HEXDIGITS[usize::from(x >> 4)]);
            self.out.push(HEXDIGITS[usize::from(x & 15)]);
        }
        self.out.push(b'"');
        Ok(())
    }
    fn blob(&mut self, b: Vec<u8>) -> Result<(), WireError> {
        self.hex_out(&b)?;
        if b.len() == KEY_BYTES {
            self.seen.push(b.clone());
        }
        if b.len() >= 32 && self.table.len() < TABLE_MAX {
            self.table.push(b);
        }
        Ok(())
    }
    fn word(&mut self, i: u64) -> Result<(), WireError> {
        let w = usize::try_from(i).ok().and_then(|i| WORDS.get(i)).ok_or(WireError::Bad("word"))?;
        self.raw(b"\"")?;
        self.raw(w.as_bytes())?;
        self.raw(b"\"")
    }
    fn value(&mut self, tag: u8, depth: usize) -> Result<(), WireError> {
        if depth > MAX_DEPTH {
            return Err(WireError::Bad("too deep"));
        }
        match tag {
            NULL => self.raw(b"null"),
            FALSE => self.raw(b"false"),
            TRUE => self.raw(b"true"),
            UINT => {
                let v = self.varint()?;
                self.raw(v.to_string().as_bytes())
            }
            NINT => {
                let v = self.varint()?;
                self.raw(b"-")?;
                self.raw(v.to_string().as_bytes())
            }
            NUMRAW => {
                let s = self.chunk()?;
                if s.is_empty() || !s.iter().all(|c| b"0123456789+-.eE".contains(c)) {
                    return Err(WireError::Bad("number"));
                }
                self.raw(s)
            }
            STR => {
                let s = self.chunk()?;
                self.quoted(s)
            }
            WORD => {
                let i = self.varint()?;
                self.word(i)
            }
            HEX => {
                let b = self.chunk()?.to_vec();
                self.blob(b)
            }
            BACKREF => {
                let i = usize::try_from(self.varint()?).map_err(|_| WireError::Bad("reference"))?;
                let n = self.table.get(i).ok_or(WireError::Bad("reference"))?.len();
                self.room(n * 2 + 2)?;
                let b = std::mem::take(&mut self.table[i]);
                let r = self.hex_out(&b);
                self.table[i] = b;
                r
            }
            KEYREF => {
                let id: [u8; 32] = self.take(32)?.try_into().map_err(|_| WireError::Bad("key id"))?;
                let pk = self.keys.and_then(|k| k.get(&id)).ok_or(WireError::NeedKey)?.to_vec();
                self.blob(pk)
            }
            BYTEARR => {
                let b = self.chunk()?;
                self.room(b.len() * 4 + 2)?;
                self.out.push(b'[');
                for (i, x) in b.iter().enumerate() {
                    if i > 0 {
                        self.out.push(b',');
                    }
                    self.out.extend_from_slice(x.to_string().as_bytes());
                }
                self.raw(b"]")
            }
            ARR => {
                self.raw(b"[")?;
                let mut first = true;
                loop {
                    let t = self.byte()?;
                    if t == END {
                        break;
                    }
                    if !first {
                        self.raw(b",")?;
                    }
                    first = false;
                    self.value(t, depth + 1)?;
                }
                self.raw(b"]")
            }
            OBJ => {
                self.raw(b"{")?;
                let mut first = true;
                loop {
                    let k = self.varint()?;
                    if k == 0 {
                        break;
                    }
                    if !first {
                        self.raw(b",")?;
                    }
                    first = false;
                    if k == 1 {
                        let s = self.chunk()?;
                        self.quoted(s)?;
                    } else {
                        self.word(k - 2)?;
                    }
                    self.raw(b":")?;
                    let t = self.byte()?;
                    self.value(t, depth + 1)?;
                }
                self.raw(b"}")
            }
            _ => Err(WireError::Bad("unknown tag")),
        }
    }
}

/// The JSON text of a wire message (at most `max` bytes) and the sender keys it holds.
pub fn decode(data: &[u8], max: usize, keys: Option<&KeyCache>) -> Result<(Vec<u8>, Vec<Vec<u8>>), WireError> {
    if !is_wire(data) {
        return Err(WireError::Bad("not a wire message"));
    }
    let mut d = Decoder { src: data, pos: MAGIC.len(), out: Vec::with_capacity((data.len() * 2).min(max)), max, table: vec![], keys, seen: vec![] };
    let t = d.byte()?;
    d.value(t, 0)?;
    if d.pos != data.len() {
        return Err(WireError::Bad("trailing bytes"));
    }
    Ok((d.out, d.seen))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(json: &str) -> Vec<u8> {
        let (w, _) = encode(json.as_bytes(), None).expect("encode");
        let (back, _) = decode(&w, 1 << 20, None).expect("decode");
        assert_eq!(String::from_utf8(back).unwrap(), json);
        w
    }

    #[test]
    fn json_comes_back_byte_for_byte() {
        round(r#"{"type":"Transfer","from_pk":"00ff00ff00ff00ff","to":"ABCDEF0011223344","amount":18446744073709551615,"fee":0}"#);
        round(r#"[null,true,false,-5,0,1.5e-3,340282366920938463463374607431768211455,"a\"b\\c\u0041","абв","",[],{}]"#);
        round(r#"{"unknown_field":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,255],"odd":"abc","short":"ab","upper":"ABABABAB"}"#);
    }

    #[test]
    fn a_repeated_value_is_sent_once() {
        let v = "ab".repeat(1952);
        let json = format!(r#"[{{"from_pk":"{v}"}},{{"from_pk":"{v}"}},{{"from_pk":"{v}"}}]"#);
        let w = round(&json);
        assert!(w.len() < 2_000, "{}", w.len());
    }

    #[test]
    fn a_known_key_goes_as_its_id_and_an_unknown_one_is_asked_for() {
        let pk = vec![7u8; KEY_BYTES];
        let json = format!(r#"{{"from_pk":"{}"}}"#, "07".repeat(KEY_BYTES));
        let mut sender = KeyCache::default();
        sender.remember(&pk);
        // too fresh: the gossip that carried it may not have arrived yet
        let (full, _) = encode(json.as_bytes(), Some((&sender, Duration::from_secs(3600)))).unwrap();
        assert!(full.len() > KEY_BYTES);
        let (short, _) = encode(json.as_bytes(), Some((&sender, Duration::ZERO))).unwrap();
        assert!(short.len() < 60, "{}", short.len());
        assert_eq!(decode(&short, 1 << 20, Some(&KeyCache::default())), Err(WireError::NeedKey));
        assert_eq!(decode(&short, 1 << 20, None), Err(WireError::NeedKey));
        let mut receiver = KeyCache::default();
        receiver.remember(&pk);
        assert_eq!(decode(&short, 1 << 20, Some(&receiver)).unwrap().0, json.as_bytes());
    }

    #[test]
    fn hostile_input_is_refused() {
        let v = "ab".repeat(4000);
        let (w, _) = encode(format!(r#"["{v}"]"#).as_bytes(), None).unwrap();
        // every cut and every flipped byte must end in an error or valid output, never a panic
        for cut in 0..w.len().min(200) {
            assert!(decode(&w[..cut], 1 << 20, None).is_err());
        }
        for i in 4..w.len().min(400) {
            let mut x = w.clone();
            x[i] ^= 0xff;
            let _ = decode(&x, 1 << 20, None);
        }
        // many references to one big value cannot blow up past the limit
        let mut bomb = MAGIC.to_vec();
        bomb.push(ARR);
        bomb.push(HEX);
        put_bytes(&mut bomb, &[1u8; 4096]);
        for _ in 0..100_000 {
            bomb.push(BACKREF);
            put_varint(&mut bomb, 0);
        }
        bomb.push(END);
        assert_eq!(decode(&bomb, 1 << 20, None), Err(WireError::Bad("too large")));
        // nesting, a string that tries to leave its quotes, an unknown key id
        let mut deep = MAGIC.to_vec();
        deep.extend(std::iter::repeat(ARR).take(100_000));
        assert_eq!(decode(&deep, 1 << 20, None), Err(WireError::Bad("too deep")));
        let mut quote = MAGIC.to_vec();
        quote.push(STR);
        put_bytes(&mut quote, br#"a","x":"b"#);
        assert_eq!(decode(&quote, 1 << 20, None), Err(WireError::Bad("string")));
        let mut key = MAGIC.to_vec();
        key.push(KEYREF);
        key.extend_from_slice(&[9; 32]);
        assert_eq!(decode(&key, 1 << 20, Some(&KeyCache::default())), Err(WireError::NeedKey));
    }

    #[test]
    fn the_key_cache_is_bounded() {
        let mut c = KeyCache::default();
        for i in 0..(KEY_CACHE as u32 + 100) {
            let mut pk = vec![0u8; KEY_BYTES];
            pk[..4].copy_from_slice(&i.to_le_bytes());
            c.remember(&pk);
        }
        assert_eq!(c.len(), KEY_CACHE);
    }
}
