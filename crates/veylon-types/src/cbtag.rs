//! What a coinbase says about who made it, beyond its payouts. No consensus rule reads any of this.
//!
//! * The public-pool tag (last 32 bytes of the coinbase extra): share difficulty and the finder.
//! * The machine name the owner gave his miner, so his wallet history can say "laptop" or "phone".
//!   In hidden rewards it is part of the encrypted memo. In public rewards it sits in the extra,
//!   masked with a key taken from the finder's address: only who has the address can read it.

use veylon_crypto::hash::{hash, H256};

pub const POOL_TAG: &[u8; 2] = b"QP";
const NAME_TAG: &[u8; 2] = b"MN";
/// Longest machine name, in characters.
pub const NAME_MAX: usize = 24;
const MEMO_MINED: &str = "mined block ";
const MEMO_SEP: &str = " on ";

/// Id of the one public pool of a chain.
pub fn public_pool_net(chain_id: &str) -> [u8; 6] {
    let h = hash("veylon.pool.public.v1", &[chain_id.as_bytes()]);
    [h[0], h[1], h[2], h[3], h[4], h[5]]
}

/// (share difficulty, first 16 bytes of the finder's account) when the extra ends in the pool tag.
pub fn read_pool_tag(net: &[u8; 6], extra: &[u8]) -> Option<(u64, [u8; 16])> {
    let t = extra.get(extra.len().checked_sub(32)?..)?;
    if &t[..2] != POOL_TAG || &t[2..8] != net {
        return None;
    }
    Some((u64::from_le_bytes(t[8..16].try_into().ok()?), t[16..].try_into().ok()?))
}

/// Letters, digits, space, - _ . only, at most `NAME_MAX` characters. "default" means unnamed.
pub fn clean_name(s: &str) -> String {
    let kept: String = s.chars().filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')).take(NAME_MAX).collect();
    let mut kept = kept.trim().to_string();
    // the name travels in a small field: 30 bytes is room for any 24 Latin or 15 Cyrillic letters
    while kept.len() > 30 {
        kept.pop();
    }
    let kept = kept.trim_end().to_string();
    if kept.eq_ignore_ascii_case("default") {
        String::new()
    } else {
        kept
    }
}

fn mask(owner_tag: &H256, height: u64, data: &[u8]) -> Vec<u8> {
    let key = hash("veylon.machine.v1", &[owner_tag, &height.to_le_bytes()]);
    data.iter().enumerate().map(|(i, b)| b ^ key[i % 32]).collect()
}

/// The extra bytes that carry a machine name; empty when there is no name.
pub fn name_segment(owner_tag: &H256, height: u64, name: &str) -> Vec<u8> {
    let name = clean_name(name);
    if name.is_empty() {
        return vec![];
    }
    let mut out = NAME_TAG.to_vec();
    out.push(name.len() as u8);
    out.extend(mask(owner_tag, height, name.as_bytes()));
    out
}

/// Is this exactly one name segment?
fn is_segment(s: &[u8]) -> bool {
    s.len() >= 4 && &s[..2] == NAME_TAG && s[2] as usize == s.len() - 3
}

/// (treasury commitment, name segment) of an extra without the pool tag; either may be empty.
pub fn split_extra(extra: &[u8]) -> (&[u8], &[u8]) {
    if is_segment(extra) {
        return (&[], extra);
    }
    if extra.len() < 32 {
        return (&[], &[]);
    }
    let (commit, rest) = extra.split_at(32);
    (commit, if is_segment(rest) { rest } else { &[] })
}

/// The machine name in a public reward's extra, for the owner of `owner_tag`.
pub fn read_name(owner_tag: &H256, height: u64, net: &[u8; 6], extra: &[u8]) -> Option<String> {
    let front = if read_pool_tag(net, extra).is_some() { &extra[..extra.len() - 32] } else { extra };
    let seg = split_extra(front).1;
    let name = String::from_utf8(mask(owner_tag, height, seg.get(3..)?)).ok()?;
    (!name.is_empty() && clean_name(&name) == name).then_some(name)
}

/// Memo of a hidden mining reward.
pub fn mined_memo(height: u64, name: &str) -> String {
    let name = clean_name(name);
    if name.is_empty() {
        format!("{MEMO_MINED}{height}")
    } else {
        format!("{MEMO_MINED}{height}{MEMO_SEP}{name}")
    }
}

/// The machine name in a hidden reward's memo.
pub fn memo_name(memo: &str) -> Option<&str> {
    memo.strip_prefix(MEMO_MINED)?.split_once(MEMO_SEP).map(|x| x.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_name_is_read_only_with_the_owner_tag() {
        let (me, other) = ([7u8; 32], [8u8; 32]);
        let net = public_pool_net("veylon-mainnet");
        let seg = name_segment(&me, 100, "laptop");
        let mut pool = seg.clone();
        let mut tag = [0u8; 32];
        tag[..2].copy_from_slice(POOL_TAG);
        tag[2..8].copy_from_slice(&net);
        pool.extend_from_slice(&tag);
        for extra in [seg.clone(), pool.clone()] {
            assert_eq!(read_name(&me, 100, &net, &extra).as_deref(), Some("laptop"));
            assert_ne!(read_name(&other, 100, &net, &extra).as_deref(), Some("laptop"));
            assert_ne!(read_name(&me, 101, &net, &extra).as_deref(), Some("laptop"));
        }
        let mut epoch = vec![3u8; 32];
        epoch.extend_from_slice(&pool);
        assert!(epoch.len() > 64 || read_name(&me, 100, &net, &epoch).as_deref() == Some("laptop"));
        assert!(!seg.windows(6).any(|w| w == b"laptop"), "the name is not readable on the chain");
        assert_eq!(read_name(&me, 100, &net, &[]), None);
        assert_eq!(read_name(&me, 100, &net, &tag), None);
    }

    #[test]
    fn names_are_cleaned_and_fit() {
        assert_eq!(clean_name("  My <laptop>!  "), "My laptop");
        assert_eq!(clean_name("default"), "");
        assert!(clean_name(&"ж".repeat(40)).len() <= 30);
        assert!(name_segment(&[0; 32], 1, &"x".repeat(100)).len() <= 3 + NAME_MAX);
        assert_eq!(mined_memo(5, ""), "mined block 5");
        assert_eq!(memo_name(&mined_memo(5, "phone")), Some("phone"));
        assert_eq!(memo_name("mined block 5"), None);
        assert_eq!(memo_name("thanks"), None);
    }
}
