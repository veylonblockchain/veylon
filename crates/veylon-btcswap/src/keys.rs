//! The Bitcoin keys and the secret of a swap come from the wallet's own seed, so the same recovery
//! words bring them back. Each offer and each take uses its own random number, so no key and no
//! secret is ever used twice.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::PublicKey;
use veylon_crypto::hash::{hash, random32};

/// A fresh number for a new offer or take. It stays below 2^53 so that a browser can hold it.
pub fn new_nonce() -> u64 {
    let r = random32();
    u64::from_le_bytes(r[..8].try_into().expect("8 bytes")) >> 11
}

/// The Bitcoin key of one offer or one take.
pub fn btc_key(seed: &[u8; 32], nonce: u64) -> (SecretKey, PublicKey) {
    let mut counter = 0u32;
    loop {
        let bytes = hash("veylon.swap.btc.v1", &[seed, &nonce.to_le_bytes(), &counter.to_le_bytes()]);
        // fails only for a value outside the curve order (about 1 in 2^128)
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            let public = PublicKey::new(secret.public_key(&Secp256k1::signing_only()));
            return (secret, public);
        }
        counter += 1;
    }
}

/// The secret of one take, and its fingerprint.
pub fn swap_secret(seed: &[u8; 32], take_nonce: u64) -> ([u8; 32], [u8; 32]) {
    let secret = hash("veylon.swap.secret.v1", &[seed, &take_nonce.to_le_bytes()]);
    (secret, sha256::Hash::hash(&secret).to_byte_array())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_repeatable_and_never_shared() {
        let seed = [9u8; 32];
        assert_eq!(btc_key(&seed, 1).1, btc_key(&seed, 1).1);
        assert_ne!(btc_key(&seed, 1).1, btc_key(&seed, 2).1);
        assert_ne!(btc_key(&seed, 1).1, btc_key(&[8; 32], 1).1);
        assert_ne!(swap_secret(&seed, 1).0, swap_secret(&seed, 2).0);
        assert_ne!(swap_secret(&seed, 1).0, btc_key(&seed, 1).0.secret_bytes());
        assert!((0..100).all(|_| new_nonce() < (1 << 53)));
    }
}
