//! Domain-separated BLAKE3 hashing.
pub type H256 = [u8; 32];
pub const ZERO: H256 = [0u8; 32];

/// Domain-separated, length-prefixed hash of several byte strings.
pub fn hash(domain: &str, parts: &[&[u8]]) -> H256 {
    let mut h = blake3::Hasher::new_derive_key(domain);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Key derivation (BLAKE3 derive_key mode).
pub fn derive_key(domain: &str, ikm: &[u8]) -> H256 {
    blake3::derive_key(domain, ikm)
}

/// 32 bytes from the OS CSPRNG.
pub fn random32() -> H256 {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    b
}

pub fn to_hex(h: &[u8]) -> String {
    hex::encode(h)
}

pub fn from_hex32(s: &str) -> Result<H256, String> {
    let v = hex::decode(s.trim()).map_err(|e| e.to_string())?;
    v.try_into().map_err(|_| "expected 32 bytes".to_string())
}

pub fn short(h: &H256) -> String {
    hex::encode(&h[..6])
}
