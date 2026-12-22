//! Module HANDLE v1: short names of the form `vey1@klomba4821` (docs/QIP-0021-SHORT-HANDLES.md).
//!
//! `vey1` names the chain and the format version; after the `@` comes a generated, pronounceable
//! word and a few digits. The name is derived from the owner's public key (the owner picks among
//! [`HANDLE_MAX_CANDIDATES`] suggestions, never types a name of their choice) and the on-chain
//! registry is the only source of truth: the first valid claim wins. The last digit is a check digit.
//!
//! These rules apply only where the deployment is active, and only on test chains in this release
//! ([`crate::is_test_chain`]). Mainnet activation needs a QIP plus the owner's written decision.

use crate::{tx_root, PowBlock, Tx, H256};
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::hash;
use veylon_crypto::kem::EK_LEN;
use veylon_crypto::keys::{account_id, Address};
use veylon_crypto::serde_hex::{bytes, h256};

pub const HANDLE_PREFIX: &str = "vey1@";
/// BIP9 deployment that switches the module on (test chains only).
pub const HANDLE_DEPLOYMENT: &str = "vey-handle-v1";
pub const HANDLE_DEPLOYMENT_BIT: u32 = 6;
/// Leading zero bits of the claim/update proof of work (about one million hashes on average).
pub const HANDLE_POW_BITS: u32 = 20;
/// Flood protection: when many name requests arrive, the work for the next ones grows.
pub const HANDLE_LOAD_EPOCH: u64 = 100;
/// One more bit (twice the work) for every this many name requests in the previous epoch.
pub const HANDLE_LOAD_STEP: u32 = 20;
pub const HANDLE_POW_MAX_EXTRA_BITS: u32 = 6;

/// Work required after `previous_epoch` name requests were accepted in the epoch before.
pub fn handle_pow_bits_for(previous_epoch: u32) -> u32 {
    HANDLE_POW_BITS + (previous_epoch / HANDLE_LOAD_STEP).min(HANDLE_POW_MAX_EXTRA_BITS)
}
/// Suggestions a wallet can choose from (the `counter` of the derivation).
pub const HANDLE_MAX_CANDIDATES: u32 = 64;
/// Free handle transactions (claims + updates) allowed in one block.
pub const HANDLE_MAX_PER_BLOCK: u32 = 2;
/// Minimum blocks between two changes of the same handle.
pub const HANDLE_UPDATE_COOLDOWN: u64 = 10;
/// A claim/update must reference a state anchor at most this many blocks old.
pub const HANDLE_ANCHOR_DEPTH: usize = 128;

/// One length tier. A new claim must use at least the tier that is open for the current number of
/// claimed handles; earlier names stay valid forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub id: u8,
    pub syllables: u8,
    /// digits including the final check digit
    pub digits: u8,
    /// the tier is open while fewer than this many handles exist
    pub open_until: u64,
}

pub const HANDLE_TIERS: [Tier; 4] = [
    Tier { id: 1, syllables: 2, digits: 4, open_until: 1_000_000 },
    Tier { id: 2, syllables: 2, digits: 5, open_until: 10_000_000 },
    Tier { id: 3, syllables: 3, digits: 4, open_until: 150_000_000 },
    Tier { id: 4, syllables: 3, digits: 6, open_until: u64::MAX },
];

pub fn tier(id: u8) -> Option<Tier> {
    HANDLE_TIERS.iter().copied().find(|t| t.id == id)
}

/// Smallest tier still open when `claimed` handles exist.
pub fn open_tier(claimed: u64) -> Tier {
    HANDLE_TIERS.iter().copied().find(|t| claimed < t.open_until).unwrap_or(HANDLE_TIERS[3])
}

// Letters chosen to be easy to say and to type on a phone: no c, h, j, q, w, x, y.
pub const VOWELS: [&str; 5] = ["a", "e", "i", "o", "u"];
/// Consonants or clusters that may start a word.
pub const ONSETS: [&str; 26] = [
    "b", "d", "f", "g", "k", "l", "m", "n", "p", "r", "s", "t", "v", "z", //
    "bl", "br", "dr", "fl", "fr", "gl", "gr", "kl", "kr", "pl", "pr", "tr",
];
/// Consonants or clusters between two vowels.
pub const MIDS: [&str; 28] = [
    "b", "d", "f", "g", "k", "l", "m", "n", "p", "r", "s", "t", "v", "z", //
    "mb", "mp", "nd", "nt", "ng", "nk", "rd", "rk", "rm", "rn", "lm", "lk", "st", "sk",
];

/// Words containing one of these are never generated: vulgar words in English, Bulgarian, Polish
/// and Russian, and brand or role names that invite impersonation.
pub const BLOCKED_PARTS: [&str; 34] = [
    "veylon", "admin", "support", "binan", "krak", "tron", "bank", "solan", "kasa", "vitalik",
    "kur", "putk", "pizd", "dupa", "anus", "penis", "debil", "idiot", "suka", "pidr", "pedik",
    "peder", "nazi", "negr", "nigr", "fak", "fuk", "sik", "mrd", "govn", "porn", "seks", "gei", "ebal",
];

/// Is this word excluded from generation?
pub fn blocked(word: &str) -> bool {
    BLOCKED_PARTS.iter().any(|b| word.contains(b))
}

// Damm quasigroup of order 10 (detects every single-symbol error and adjacent swap of values).
const DAMM: [[u8; 10]; 10] = [
    [0, 3, 1, 7, 5, 9, 8, 6, 4, 2],
    [7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
    [4, 2, 0, 6, 8, 7, 1, 3, 5, 9],
    [1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
    [6, 1, 2, 3, 0, 4, 5, 9, 7, 8],
    [3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
    [5, 8, 6, 9, 7, 2, 0, 1, 3, 4],
    [8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
    [9, 4, 3, 8, 6, 1, 7, 2, 0, 5],
    [2, 5, 8, 1, 4, 3, 6, 7, 9, 0],
];

/// Value of a symbol for the check digit. Pairs that sound alike when dictated (b/p, d/t, g/k,
/// f/v, s/z, m/n, l/r, b/d, b/v) have different values.
fn symbol_value(c: u8) -> Option<u8> {
    Some(match c {
        b'0'..=b'9' => c - b'0',
        b'a' => 0,
        b'e' => 1,
        b'i' => 2,
        b'o' => 3,
        b'u' => 4,
        b'b' => 5,
        b'p' => 6,
        b'd' => 7,
        b't' => 8,
        b'g' => 9,
        b'k' => 0,
        b'f' => 1,
        b'v' => 2,
        b's' => 3,
        b'z' => 4,
        b'm' => 6,
        b'n' => 7,
        b'r' => 8,
        b'l' => 9,
        _ => return None,
    })
}

fn damm(symbols: &str) -> Option<u8> {
    symbols.bytes().try_fold(0u8, |acc, c| Some(DAMM[acc as usize][symbol_value(c)? as usize]))
}

/// The check digit for a word and its other digits.
pub fn check_digit(body: &str) -> Option<u8> {
    damm(body)
}

/// Is `word` made of exactly `syllables` syllables (onset vowel, then mid vowel ...)?
fn is_word(word: &str, syllables: u8) -> bool {
    fn rest(s: &str, left: u8, table: &[&str]) -> bool {
        if left == 0 {
            return s.is_empty();
        }
        table.iter().any(|c| {
            s.strip_prefix(c)
                .is_some_and(|after| VOWELS.iter().any(|v| after.strip_prefix(v).is_some_and(|t| rest(t, left - 1, &MIDS))))
        })
    }
    rest(word, syllables, &ONSETS)
}

/// A syntactically valid handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// canonical full form, e.g. "vey1@klomba4821"
    pub name: String,
    pub word: String,
    pub digits: String,
    pub tier: Tier,
}

/// Parse and check a handle as a person typed it (case and surrounding spaces are ignored).
pub fn parse_handle(input: &str) -> Result<Parsed, String> {
    let t = input.trim();
    if !t.is_ascii() {
        return Err("a Veylon handle uses only Latin letters and digits".into());
    }
    let lower = t.to_ascii_lowercase();
    let Some(label) = lower.strip_prefix(HANDLE_PREFIX) else {
        return Err(format!("a Veylon handle starts with '{HANDLE_PREFIX}' (for example {HANDLE_PREFIX}klomba4821)"));
    };
    let split = label.find(|c: char| c.is_ascii_digit()).unwrap_or(label.len());
    let (word, digits) = label.split_at(split);
    if word.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err("a handle is a word followed by digits (a digit cannot replace a letter)".into());
    }
    let found = HANDLE_TIERS.iter().find(|t| t.digits as usize == digits.len() && is_word(word, t.syllables));
    let Some(tier) = found.copied() else {
        return Err("not a Veylon handle: check the spelling and the number of digits".into());
    };
    if damm(&format!("{word}{digits}")) != Some(0) {
        return Err("the check digit does not match: there is a typo in this handle".into());
    }
    Ok(Parsed { name: format!("{HANDLE_PREFIX}{label}"), word: word.to_string(), digits: digits.to_string(), tier })
}

/// Candidate number `counter` of an account, or None if the generated word is excluded.
pub fn derive_handle(account_id: &H256, tier_id: u8, counter: u32) -> Option<String> {
    let t = tier(tier_id)?;
    let h = hash("veylon.handle.derive.v1", &[account_id, &[tier_id], &counter.to_le_bytes()]);
    let mut n = [0u32; 8];
    for (i, c) in h.chunks_exact(4).enumerate() {
        n[i] = u32::from_le_bytes(c.try_into().expect("4 bytes"));
    }
    let mut word = String::new();
    let mut k = 0usize;
    for s in 0..t.syllables {
        let table: &[&str] = if s == 0 { &ONSETS } else { &MIDS };
        word.push_str(table[n[k] as usize % table.len()]);
        word.push_str(VOWELS[n[k + 1] as usize % VOWELS.len()]);
        k += 2;
    }
    if blocked(&word) {
        return None;
    }
    let random = t.digits as u32 - 1;
    let digits = format!("{:0width$}", n[k] % 10u32.pow(random), width = random as usize);
    let check = damm(&format!("{word}{digits}"))?;
    Some(format!("{HANDLE_PREFIX}{word}{digits}{check}"))
}

/// Number of different names a tier can produce (words minus excluded ones, times digit values).
/// Three-syllable tiers are counted exactly too (about 2.5 million words).
pub fn namespace_size(tier_id: u8) -> u64 {
    let Some(t) = tier(tier_id) else { return 0 };
    let mut words = 0u64;
    let mut stack = vec![(String::new(), 0u8)];
    while let Some((w, s)) = stack.pop() {
        if s == t.syllables {
            words += u64::from(!blocked(&w));
            continue;
        }
        let table: &[&str] = if s == 0 { &ONSETS } else { &MIDS };
        for c in table {
            for v in VOWELS {
                stack.push((format!("{w}{c}{v}"), s + 1));
            }
        }
    }
    words * 10u64.pow(t.digits as u32 - 1)
}

/// The receiving address stored behind a name: owner tag, account id and ML-KEM key, without the
/// network prefix and checksum of the text form.
pub fn pack_address(a: &Address) -> Vec<u8> {
    let mut b = Vec::with_capacity(64 + EK_LEN);
    b.extend_from_slice(&a.owner_tag);
    b.extend_from_slice(&a.account_id);
    b.extend_from_slice(&a.ek);
    b
}

pub fn unpack_address(b: &[u8]) -> Result<Address, String> {
    if b.len() != 64 + EK_LEN {
        return Err("bad receiving address in a handle".into());
    }
    Ok(Address { owner_tag: b[..32].try_into().expect("32 bytes"), account_id: b[32..64].try_into().expect("32 bytes"), ek: b[64..].to_vec() })
}

/// Message signed by a claim.
pub fn handle_claim_msg(chain_id: &str, owner_pk: &[u8], name: &str, tier_id: u8, counter: u32, address: &[u8], anchor: &H256) -> H256 {
    hash("veylon.handle.claim.v1", &[chain_id.as_bytes(), owner_pk, name.as_bytes(), &[tier_id], &counter.to_le_bytes(), address, anchor])
}

/// Message signed by an update (rotate the address behind the name, disable or re-enable it).
pub fn handle_update_msg(chain_id: &str, owner_pk: &[u8], name: &str, address: &[u8], active: bool, seq: u32, anchor: &H256) -> H256 {
    hash("veylon.handle.update.v1", &[chain_id.as_bytes(), owner_pk, name.as_bytes(), address, &[u8::from(active)], &seq.to_le_bytes(), anchor])
}

/// What the account key actually signs: the message together with its proof-of-work nonce, so
/// nobody else can change the nonce of a signed transaction.
pub fn handle_signed(msg: &H256, pow_nonce: u64) -> H256 {
    hash("veylon.handle.signed.v1", &[msg, &pow_nonce.to_le_bytes()])
}

fn leading_zero_bits(h: &H256) -> u32 {
    let mut bits = 0;
    for b in h {
        bits += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    bits
}

pub fn handle_pow_ok(msg: &H256, nonce: u64, bits: u32) -> bool {
    leading_zero_bits(&hash("veylon.handle.pow.v1", &[msg, &nonce.to_le_bytes()])) >= bits
}

/// Find a proof-of-work nonce (wallet side).
pub fn handle_pow_solve(msg: &H256, bits: u32) -> u64 {
    let bits = bits.clamp(HANDLE_POW_BITS, HANDLE_POW_BITS + HANDLE_POW_MAX_EXTRA_BITS);
    (0..u64::MAX).find(|n| handle_pow_ok(msg, *n, bits)).expect("a nonce exists")
}

/// Short code of the address behind a handle, to compare with the recipient before a first payment.
pub fn handle_fingerprint(address: &[u8]) -> String {
    let h = hash("veylon.handle.fingerprint.v1", &[address]);
    let s: String = h[..6].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}", &s[0..4], &s[4..8], &s[8..12])
}

/// The part of a resolved record a wallet needs to check it (from `GET /api/handle/<name>`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandleProof {
    pub name: String,
    #[serde(with = "h256")]
    pub owner: H256,
    #[serde(with = "h256")]
    pub target: H256,
    pub active: bool,
    pub seq: u32,
    pub claimed_height: u64,
    pub updated_height: u64,
    #[serde(with = "h256")]
    pub tx: H256,
}

fn signature_ok(pk: &[u8], msg: &H256, pow_nonce: u64, sig: &[u8]) -> bool {
    handle_pow_ok(msg, pow_nonce, HANDLE_POW_BITS) && veylon_crypto::agility::verify_any(pk, &handle_signed(msg, pow_nonce), sig, |_| true).is_some()
}

/// Payer-side check of what a node answered for `name`: the claim in block `claimed_height` was
/// signed by the key the name is derived from, and the current address is the one the owner signed in
/// block `updated_height`. Returns that signed address. It cannot prove that no *earlier* claim
/// exists or that the two blocks are on the heaviest chain: that still needs your own node, or trust
/// in the node you asked (compare the fingerprint with the recipient).
pub fn verify_proof(chain_id: &str, name: &str, rec: &HandleProof, claim: &PowBlock, last: &PowBlock) -> Result<Vec<u8>, String> {
    let name = parse_handle(name)?.name;
    if rec.name != name {
        return Err("the node answered for a different name".into());
    }
    for (b, h) in [(claim, rec.claimed_height), (last, rec.updated_height)] {
        if b.header.height != h || b.header.chain_id != chain_id || tx_root(&b.txs) != b.header.tx_root {
            return Err(format!("block {h} does not match its header"));
        }
    }
    let claimed = claim.txs.iter().find_map(|t| match t {
        Tx::HandleClaim { owner_pk, name: n, tier, counter, address, anchor, pow_nonce, sig } if *n == name => Some((t, owner_pk, *tier, *counter, address, anchor, *pow_nonce, sig)),
        _ => None,
    });
    let Some((claim_tx, pk, tier, counter, address, anchor, nonce, sig)) = claimed else { return Err("the claim is not in the block the node named".into()) };
    let owner = account_id(pk);
    if derive_handle(&owner, tier, counter).as_deref() != Some(name.as_str()) || !signature_ok(pk, &handle_claim_msg(chain_id, pk, &name, tier, counter, address, anchor), nonce, sig) {
        return Err("the claim is not signed by the key this name comes from".into());
    }
    if rec.owner != owner {
        return Err("the owner key differs from the claim (key migration): check with your own node".into());
    }
    let signed = if rec.seq == 0 {
        if !rec.active || rec.tx != claim_tx.hash() {
            return Err("the record does not match the signed claim".into());
        }
        address.clone()
    } else {
        let found = last.txs.iter().find_map(|t| match t {
            Tx::HandleUpdate { owner_pk, name: n, address, active, seq, anchor, pow_nonce, sig }
                if t.hash() == rec.tx
                    && *n == name
                    && *active == rec.active
                    && *seq == rec.seq
                    && account_id(owner_pk) == owner
                    && signature_ok(owner_pk, &handle_update_msg(chain_id, owner_pk, n, address, *active, *seq, anchor), *pow_nonce, sig) =>
            {
                Some(address.clone())
            }
            _ => None,
        });
        found.ok_or("the current address is not signed by the owner of this name")?
    };
    if unpack_address(&signed)?.account_id != rec.target {
        return Err("the node answered with an address the owner did not sign".into());
    }
    Ok(signed)
}

/// Offline contact card: the name, the full address and the signature of the key the name comes from.
/// It can be checked without a node, but only the chain shows who registered the name first.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactCard {
    pub veylon_contact: u8,
    pub chain_id: String,
    pub handle: String,
    pub tier: u8,
    pub counter: u32,
    #[serde(with = "bytes")]
    pub owner_pk: Vec<u8>,
    #[serde(with = "bytes")]
    pub address: Vec<u8>,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

impl ContactCard {
    pub fn message(&self) -> H256 {
        hash("veylon.handle.card.v1", &[self.chain_id.as_bytes(), &self.owner_pk, self.handle.as_bytes(), &[self.tier], &self.counter.to_le_bytes(), &self.address])
    }

    /// Is the card intact and signed by the key its name is generated from?
    pub fn verify(&self) -> Result<Address, String> {
        let name = parse_handle(&self.handle)?.name;
        if self.veylon_contact != 1 || name != self.handle {
            return Err("unknown contact card format".into());
        }
        if derive_handle(&account_id(&self.owner_pk), self.tier, self.counter).as_ref() != Some(&name) {
            return Err("this name does not come from the key on the card".into());
        }
        if veylon_crypto::agility::verify_any(&self.owner_pk, &self.message(), &self.sig, |_| true).is_none() {
            return Err("the card signature is wrong: it was changed or forged".into());
        }
        unpack_address(&self.address)
    }
}

/// True when two handles differ by one changed, added, removed or swapped character. Wallets warn
/// when a new recipient is this close to one paid before.
pub fn looks_alike(a: &str, b: &str) -> bool {
    let (a, b): (Vec<u8>, Vec<u8>) = (a.bytes().collect(), b.bytes().collect());
    if a == b {
        return false;
    }
    let (s, l) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    if l.len() - s.len() > 1 {
        return false;
    }
    let p = s.iter().zip(l.iter()).take_while(|(x, y)| x == y).count();
    if s.len() < l.len() {
        return s[p..] == l[p + 1..];
    }
    let changed = s[p + 1..] == l[p + 1..];
    let swapped = p + 1 < s.len() && s[p] == l[p + 1] && s[p + 1] == l[p] && s[p + 2..] == l[p + 2..];
    changed || swapped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> H256 {
        hash("test.account", &[&n.to_le_bytes()])
    }

    #[test]
    fn owner_example_shape() {
        // the owner's example word is valid; only the check digit depends on the other digits
        let d = check_digit("klomba482").unwrap();
        assert!(parse_handle(&format!("vey1@klomba482{d}")).is_ok());
        assert!(parse_handle(&format!("  VEY1@Klomba482{d} ")).is_ok());
        assert!(parse_handle(&format!("vey1@klomba482{}", (d + 1) % 10)).is_err());
        assert!(parse_handle("klomba4821").is_err());
        assert!(parse_handle("vey1@kl0mba4821").is_err());
    }

    #[test]
    fn derived_names_parse_and_are_stable() {
        let mut tries = 0;
        for i in 0..2_000u64 {
            for t in HANDLE_TIERS {
                let Some(n) = derive_handle(&id(i), t.id, 0) else { continue };
                let p = parse_handle(&n).unwrap_or_else(|e| panic!("{n}: {e}"));
                assert_eq!((p.tier.id, p.name.as_str()), (t.id, n.as_str()));
                assert_eq!(derive_handle(&id(i), t.id, 0).as_deref(), Some(n.as_str()));
                tries += 1;
            }
        }
        assert!(tries > 7_900, "{tries}");
    }

    #[test]
    fn look_alikes() {
        assert!(looks_alike("vey1@klomba4821", "vey1@klomba4827"));
        assert!(looks_alike("vey1@klomba4821", "vey1@klomba4281"));
        assert!(looks_alike("vey1@klomba4821", "vey1@komba4821"));
        assert!(looks_alike("vey1@klomba4821", "vey1@klomba48211"));
        assert!(!looks_alike("vey1@klomba4821", "vey1@klomba4821"));
        assert!(!looks_alike("vey1@klomba4821", "vey1@klumba4827"));
    }

    #[test]
    fn tiers_open_in_order() {
        assert_eq!(open_tier(0).id, 1);
        assert_eq!(open_tier(999_999).id, 1);
        assert_eq!(open_tier(1_000_000).id, 2);
        assert_eq!(open_tier(10_000_000).id, 3);
        assert_eq!(open_tier(150_000_000).id, 4);
    }

    #[test]
    fn pow_is_checked() {
        let m = id(7);
        let n = handle_pow_solve(&m, HANDLE_POW_BITS);
        assert!(handle_pow_ok(&m, n, HANDLE_POW_BITS));
        assert!((0..n).all(|x| !handle_pow_ok(&m, x, HANDLE_POW_BITS)));
        assert_eq!(handle_pow_bits_for(0), 20);
        assert_eq!(handle_pow_bits_for(19), 20);
        assert_eq!(handle_pow_bits_for(40), 22);
        assert_eq!(handle_pow_bits_for(200), 26);
    }

    /// Prints the numbers used in the report:
    /// `cargo test --release -p veylon-types handle_numbers -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn handle_numbers() {
        for t in HANDLE_TIERS {
            println!("tier {}: {} syllables + {} digits, namespace {}", t.id, t.syllables, t.digits, namespace_size(t.id));
        }
        // every single-edit typo of random tier-1 names: how many still look valid?
        let letters = "abdefgiklmnoprstuvzchjqwxy0123456789";
        let mut all = [0u64; 4];
        let mut valid = [0u64; 4];
        let mut done = 0;
        let mut i = 0u64;
        while done < 20_000 {
            i += 1;
            let Some(name) = derive_handle(&id(i), 1, 0) else { continue };
            done += 1;
            let label: Vec<char> = name[HANDLE_PREFIX.len()..].chars().collect();
            let mut check = |kind: usize, v: Vec<char>| {
                if v != label {
                    all[kind] += 1;
                    let s: String = v.into_iter().collect();
                    valid[kind] += u64::from(parse_handle(&format!("{HANDLE_PREFIX}{s}")).is_ok());
                }
            };
            for p in 0..label.len() {
                for c in letters.chars() {
                    let mut v = label.clone();
                    v[p] = c;
                    check(0, v);
                }
                if p + 1 < label.len() {
                    let mut v = label.clone();
                    v.swap(p, p + 1);
                    check(1, v);
                }
                let mut v = label.clone();
                v.remove(p);
                check(2, v);
            }
            for p in 0..=label.len() {
                for c in letters.chars() {
                    let mut v = label.clone();
                    v.insert(p, c);
                    check(3, v);
                }
            }
        }
        for (k, what) in ["wrong character", "swapped neighbours", "missing character", "extra character"].iter().enumerate() {
            println!("{what}: {} typos, {} still valid ({:.3} % caught)", all[k], valid[k], 100.0 - 100.0 * valid[k] as f64 / all[k] as f64);
        }
    }
}
