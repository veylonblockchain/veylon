//! Wallet key hierarchy and address format.
//!
//! seed (32 bytes, OS RNG)
//!  ├─ account key   : ML-DSA-65 keypair  (staking / withdrawals / validator ops; transparent)
//!  ├─ ask           : shielded spend-authorising secret (proved in-circuit, never published)
//!  ├─ nk            : nullifier key
//!  ├─ owner_tag     : H(ask, nk)  (goes into every note this wallet owns)
//!  └─ (d, z)        : ML-KEM-768 keypair for note encryption
use crate::hash::{derive_key, hash, H256};
use crate::kem::{KemKeypair, EK_LEN};
use crate::mldsa::SigningKey;
use crate::note::owner_tag;
use crate::serde_hex::{bytes, h256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const ADDRESS_VERSION: u8 = 0;
/// Legacy (public-testnet-1, PoS) and mainnet prefix.
pub const ADDRESS_PREFIX: &str = "vey1";
/// testnet-v2 / devnets: a different prefix AND a different checksum domain, so a testnet address
/// can never be pasted into a mainnet wallet (and editing the prefix breaks the checksum).
pub const TESTNET_PREFIX: &str = "veyt1";

/// Which address format this process uses (set once at startup from the chain / --network).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrNet {
    /// public-testnet-1 (PoS, v1): "vey1" + v0 checksum (unchanged, keeps v1 working)
    Legacy = 0,
    Testnet = 1,
    Mainnet = 2,
}
static ADDR_NET: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_addr_net(n: AddrNet) {
    ADDR_NET.store(n as u8, std::sync::atomic::Ordering::SeqCst);
}
pub fn addr_net() -> AddrNet {
    match ADDR_NET.load(std::sync::atomic::Ordering::SeqCst) {
        1 => AddrNet::Testnet,
        2 => AddrNet::Mainnet,
        _ => AddrNet::Legacy,
    }
}
/// Address network for a chain id: "veylon-mainnet*" -> Mainnet, PoW testnets/devnets -> Testnet.
pub fn addr_net_for_chain(chain_id: &str, pow: bool) -> AddrNet {
    if chain_id.contains("mainnet") {
        AddrNet::Mainnet
    } else if pow {
        AddrNet::Testnet
    } else {
        AddrNet::Legacy
    }
}
fn addr_fmt(n: AddrNet) -> (&'static str, &'static str) {
    match n {
        AddrNet::Legacy => (ADDRESS_PREFIX, domains::CHECKSUM_LEGACY),
        AddrNet::Testnet => (TESTNET_PREFIX, domains::CHECKSUM_TESTNET),
        AddrNet::Mainnet => (ADDRESS_PREFIX, domains::CHECKSUM_MAINNET),
    }
}

/// Domain-separation strings (BLAKE3 derive_key / keyed-hash contexts). Every key purpose and every
/// network checksum has its own context, so no derived value can be reused across purposes or
/// networks. These strings are consensus/wallet-compatibility critical: changing one changes every
/// address (the KATs in kat_tests lock them).
///
/// Network separation: the key material is network-independent (one seed = same keys); the
/// network is bound at the address layer (distinct prefix AND distinct checksum domain per network,
/// so a vey1/veyt1 address fails to decode on any other network) and in the encrypted keystore
/// header (authenticated network field).
pub mod domains {
    /// ML-DSA-65 account (signing / spend-authorising transparent account) key seed.
    pub const ACCOUNT_MLDSA65: &str = "veylon.key.account.mldsa65.v0";
    /// Shielded spend-authorising secret.
    pub const SPEND_ASK: &str = "veylon.key.ask.v0";
    /// Nullifier key.
    pub const NULLIFIER_NK: &str = "veylon.key.nk.v0";
    /// ML-KEM-768 (viewing / note-encryption) keypair seed halves.
    pub const VIEW_KEM_D: &str = "veylon.key.kem.d.v0";
    pub const VIEW_KEM_Z: &str = "veylon.key.kem.z.v0";
    /// Address checksum domains, one per network.
    pub const CHECKSUM_LEGACY: &str = "veylon.addr.checksum.v0";
    pub const CHECKSUM_TESTNET: &str = "veylon.addr.checksum.testnet.v2";
    pub const CHECKSUM_MAINNET: &str = "veylon.addr.checksum.mainnet.v1";
    pub const KEY_DOMAINS: [&str; 5] = [ACCOUNT_MLDSA65, SPEND_ASK, NULLIFIER_NK, VIEW_KEM_D, VIEW_KEM_Z];
    pub const CHECKSUM_DOMAINS: [&str; 3] = [CHECKSUM_LEGACY, CHECKSUM_TESTNET, CHECKSUM_MAINNET];
}

pub fn account_id(pk: &[u8]) -> H256 {
    hash("veylon.account.v0", &[pk])
}

pub struct WalletKeys {
    pub seed: H256,
    pub account: SigningKey,
    pub ask: H256,
    pub nk: H256,
    pub owner_tag: H256,
    pub kem: KemKeypair,
}

/// Only the ML-DSA-65 account key of a wallet seed (same derivation as WalletKeys::from_seed).
pub fn account_signing_key(seed: &H256) -> SigningKey {
    let mut a = derive_key(domains::ACCOUNT_MLDSA65, seed);
    let k = SigningKey::from_seed(&a);
    a.zeroize();
    k
}

/// Secret scalars are wiped when the key set is dropped (the ML-DSA / ML-KEM key objects are
/// owned by their crates; fips204 zeroizes its private key on drop).
impl Drop for WalletKeys {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.ask.zeroize();
        self.nk.zeroize();
    }
}

impl WalletKeys {
    pub fn from_seed(seed: H256) -> Self {
        use domains::*;
        let account = account_signing_key(&seed);
        let ask = derive_key(SPEND_ASK, &seed);
        let nk = derive_key(NULLIFIER_NK, &seed);
        let d = derive_key(VIEW_KEM_D, &seed);
        let z = derive_key(VIEW_KEM_Z, &seed);
        WalletKeys { seed, account, ask, nk, owner_tag: owner_tag(&ask, &nk), kem: KemKeypair::from_seed(d, z) }
    }
    pub fn account_id(&self) -> H256 {
        account_id(self.account.public_key())
    }
    pub fn address(&self) -> Address {
        Address { owner_tag: self.owner_tag, account_id: self.account_id(), ek: self.kem.ek.clone() }
    }
    pub fn viewing_key(&self) -> ViewingKey {
        ViewingKey {
            owner_tag: self.owner_tag,
            nk: self.nk,
            account_id: self.account_id(),
            ek: self.kem.ek.clone(),
            dk: self.kem.dk_bytes(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub owner_tag: H256,
    pub account_id: H256,
    pub ek: Vec<u8>,
}

impl Address {
    pub fn encode(&self) -> String {
        let mut b = vec![ADDRESS_VERSION];
        b.extend_from_slice(&self.owner_tag);
        b.extend_from_slice(&self.account_id);
        b.extend_from_slice(&self.ek);
        self.encode_for(addr_net())
    }
    pub fn encode_for(&self, n: AddrNet) -> String {
        let mut b = vec![ADDRESS_VERSION];
        b.extend_from_slice(&self.owner_tag);
        b.extend_from_slice(&self.account_id);
        b.extend_from_slice(&self.ek);
        let (pre, dom) = addr_fmt(n);
        let chk = hash(dom, &[&b]);
        b.extend_from_slice(&chk[..4]);
        format!("{pre}{}", hex::encode(b))
    }
    pub fn decode(s: &str) -> Result<Self, String> {
        Self::decode_for(s, addr_net())
    }
    pub fn decode_for(s: &str, n: AddrNet) -> Result<Self, String> {
        let s = s.trim();
        let (pre, dom) = addr_fmt(n);
        if n != AddrNet::Testnet && s.starts_with(TESTNET_PREFIX) {
            return Err("this is a TESTNET address (veyt1...): it cannot be used on this network".into());
        }
        let Some(h) = s.strip_prefix(pre) else {
            return Err(if n == AddrNet::Testnet && s.starts_with(ADDRESS_PREFIX) {
                "this is not a testnet-v2 address: testnet addresses start with veyt1 (vey1... is mainnet / old testnet-1)".to_string()
            } else {
                format!("address must start with {pre}")
            });
        };
        let b = hex::decode(h).map_err(|e| format!("bad address hex: {e}"))?;
        if b.len() != 1 + 32 + 32 + EK_LEN + 4 {
            return Err(format!("bad address length {}", b.len()));
        }
        let (body, chk) = b.split_at(b.len() - 4);
        if &hash(dom, &[body])[..4] != chk {
            return Err(if n == AddrNet::Mainnet && hash("veylon.addr.checksum.v0", &[body])[..4] == *chk {
                "this is an old testnet-1 address: it cannot be used on mainnet".to_string()
            } else {
                "address checksum mismatch (wrong network or typo)".to_string()
            });
        }
        if body[0] != ADDRESS_VERSION {
            return Err("unsupported address version".into());
        }
        Ok(Address {
            owner_tag: body[1..33].try_into().unwrap(),
            account_id: body[33..65].try_into().unwrap(),
            ek: body[65..].to_vec(),
        })
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;
    #[test]
    fn testnet_and_mainnet_addresses_do_not_mix() {
        let a = WalletKeys::from_seed([7; 32]).address();
        let t = a.encode_for(AddrNet::Testnet);
        let m = a.encode_for(AddrNet::Mainnet);
        let l = a.encode_for(AddrNet::Legacy);
        assert!(t.starts_with("veyt1") && m.starts_with("vey1") && l.starts_with("vey1"));
        assert!(Address::decode_for(&t, AddrNet::Testnet).is_ok());
        assert!(Address::decode_for(&m, AddrNet::Mainnet).is_ok());
        assert!(Address::decode_for(&t, AddrNet::Mainnet).unwrap_err().contains("TESTNET"));
        assert!(Address::decode_for(&m, AddrNet::Testnet).is_err());
        assert!(Address::decode_for(&l, AddrNet::Mainnet).unwrap_err().contains("testnet-1"));
        let forged = format!("vey1{}", &t[5..]);
        assert!(Address::decode_for(&forged, AddrNet::Mainnet).is_err(), "prefix edit breaks checksum");
    }
}

/// Full viewing key: detects incoming notes (owner_tag + KEM dk) and spends (nk).
/// Cannot spend (lacks `ask` and the account signing key).
#[derive(Clone, Serialize, Deserialize)]
pub struct ViewingKey {
    #[serde(with = "h256")]
    pub owner_tag: H256,
    #[serde(with = "h256")]
    pub nk: H256,
    #[serde(with = "h256")]
    pub account_id: H256,
    #[serde(with = "bytes")]
    pub ek: Vec<u8>,
    #[serde(with = "bytes")]
    pub dk: Vec<u8>,
}

impl ViewingKey {
    pub fn kem(&self) -> Option<KemKeypair> {
        KemKeypair::from_bytes(self.ek.clone(), &self.dk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::random32;
    use crate::merkle::{empty_roots, MerklePath, TREE_DEPTH};
    use crate::mldsa::{verify, SigningKey};
    use crate::note::*;

    #[test]
    fn mldsa_roundtrip_and_tamper() {
        let k = SigningKey::from_seed(&[7u8; 32]);
        assert_eq!(k.public_key().len(), crate::mldsa::PK_LEN);
        let sig = k.sign(b"hello veylon");
        assert_eq!(sig.len(), crate::mldsa::SIG_LEN);
        assert!(verify(k.public_key(), b"hello veylon", &sig));
        assert!(!verify(k.public_key(), b"hello quantaveiL", &sig));
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!verify(k.public_key(), b"hello veylon", &bad));
        let other = SigningKey::from_seed(&[8u8; 32]);
        assert!(!verify(other.public_key(), b"hello veylon", &sig));
        // deterministic keygen
        assert_eq!(SigningKey::from_seed(&[7u8; 32]).public_key(), k.public_key());
    }

    #[test]
    fn note_encryption_roundtrip() {
        let alice = WalletKeys::from_seed(random32());
        let eve = WalletKeys::from_seed(random32());
        let note = Note { value: 42, owner_tag: alice.owner_tag, rho: random32(), r: random32() };
        let cm = note.commitment();
        let enc = encrypt_note(&alice.kem.ek, &note, "gm").unwrap();
        let (dec, memo) = try_decrypt_note(&alice.kem, &alice.owner_tag, &enc, &cm).unwrap();
        assert_eq!(dec, note);
        assert_eq!(memo, "gm");
        assert!(try_decrypt_note(&eve.kem, &eve.owner_tag, &enc, &cm).is_none());
        // viewing key can decrypt too
        let vk = alice.viewing_key();
        assert!(try_decrypt_note(&vk.kem().unwrap(), &vk.owner_tag, &enc, &cm).is_some());
    }

    #[test]
    fn address_roundtrip() {
        let w = WalletKeys::from_seed([1u8; 32]);
        let s = w.address().encode();
        assert_eq!(Address::decode(&s).unwrap(), w.address());
        let mut bad = s.clone();
        bad.replace_range(10..11, if &s[10..11] == "0" { "1" } else { "0" });
        assert!(Address::decode(&bad).is_err());
    }

    #[test]
    fn commitments_bind_value_and_nullifiers_bind_key() {
        let n = Note { value: 5, owner_tag: [1; 32], rho: [2; 32], r: [3; 32] };
        let mut n2 = n.clone();
        n2.value = 6;
        assert_ne!(n.commitment(), n2.commitment());
        assert_ne!(n.nullifier(&[9; 32]), n.nullifier(&[10; 32]));
    }

    #[test]
    fn empty_path_root() {
        let p = MerklePath { position: 0, siblings: empty_roots()[..TREE_DEPTH].to_vec() };
        assert_eq!(p.compute_root(&empty_roots()[0]).unwrap(), empty_roots()[TREE_DEPTH]);
    }
}

/// Known-answer vectors: the exact derivation (domains, ML-DSA-65 / ML-KEM-768 keygen, owner tag)
/// and the exact vey1 / veyt1 address strings for fixed, PUBLIC test seeds (never use them for funds).
/// Full addresses are ~2.5 kB, so each one is locked by its length, its first 24 characters and the
/// BLAKE3 digest of the full string. Shared by the crypto KATs and the CLI-vs-WASM cross-check.
pub mod kat {
    use super::AddrNet;

    pub struct Kat {
        pub seed_hex: &'static str,
        /// BLAKE3 of the ML-DSA-65 public key
        pub mldsa_pk_b3: &'static str,
        pub account_id: &'static str,
        pub owner_tag: &'static str,
        /// BLAKE3 of the ML-KEM-768 encapsulation key
        pub kem_ek_b3: &'static str,
        /// (network, length, first 24 chars, BLAKE3 of the full address string)
        pub addrs: [(AddrNet, usize, &'static str, &'static str); 3],
    }

    pub const KATS: [Kat; 3] = [
        Kat {
            seed_hex: "0000000000000000000000000000000000000000000000000000000000000000",
            mldsa_pk_b3: "d797c2c5eb3218b977ea164c08eec272c01e940dce7a27cc420bd1f722d1cb75",
            account_id: "1be82a8a06262e4dd1125c8df3940548ec82e0662923e9aad5a73fa09fad96ea",
            owner_tag: "32bd0e058056f631c4af90ece0857839f2a7bbd6a83b9b928e00cab96ebb5318",
            kem_ek_b3: "cbe4cddce73b4179b7897c6b1d8155e249c106f72f7d2b10db1b6991397d3644",
            addrs: [
                (AddrNet::Testnet, 2511, "veyt10032bd0e058056f631c", "b75decc2ff3ed5daa787ceab2a1b93f9dc1024a74dfb4a13e537f134d0bdffa2"),
                (AddrNet::Mainnet, 2510, "vey10032bd0e058056f631c4", "e22c2376336283f4ebd7129fc45f48b291a9cff8928e2eae0f569725a03f3a5d"),
                (AddrNet::Legacy, 2510, "vey10032bd0e058056f631c4", "c26e4f9508a25c8b0bc3ea6ebacf0d7746dd0243181d94460b853680b95fc35b"),
            ],
        },
        Kat {
            seed_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            mldsa_pk_b3: "cc3f6c751203b5cc428baed8466089bac33177bd5e0ff674d8e111ab3e541dbf",
            account_id: "11658ed76fee07eb8e90bea205a94eeec55d47438cf11fe05220f78305005225",
            owner_tag: "d75ced8375813edb813cc83d930646a76db70f1bf17fe0bed52717e7099dfa88",
            kem_ek_b3: "d6360342ab16f40c33a6ec226aa6b3f8b29f8ac740c885488425b28aa4be497b",
            addrs: [
                (AddrNet::Testnet, 2511, "veyt100d75ced8375813edb8", "d2351b8dcf9e281368c2cadba676ea8c3e2cdf50c87ced7c70329858fdc643a9"),
                (AddrNet::Mainnet, 2510, "vey100d75ced8375813edb81", "45c5e7b3725ad8775df589061c319cb3f8c0b45b199465e00db0f11fc1e5b300"),
                (AddrNet::Legacy, 2510, "vey100d75ced8375813edb81", "2047648af5aab00eea521550abd2a27e7c8125888cec50c5cc189eac370dc4c9"),
            ],
        },
        Kat {
            seed_hex: "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
            mldsa_pk_b3: "406ab52e6d7e9e4a4bc47bb1b1dce099bb49a80e55b9b27ce8152fe71243b950",
            account_id: "324f255e22a76261064a69a5bbf91d5aaa85c8f9ba803fdc9fef1c4c94406d78",
            owner_tag: "37573e9aef1ff73626b1a61d08f04812e67a4a79106233d036db6b01f0dc21a0",
            kem_ek_b3: "b244bbebe8dfbadfbf92fa8f086f54766ec5cbd7bfe829f99539f98992016036",
            addrs: [
                (AddrNet::Testnet, 2511, "veyt10037573e9aef1ff7362", "ecfaa22085d7f19c417f6bfb67d24a878a6337b821512cfabcea8650fb76c67f"),
                (AddrNet::Mainnet, 2510, "vey10037573e9aef1ff73626", "ee5658197714f5de1d010b8b269d8fab20a2a4a54ee8f0a137bee0d006838600"),
                (AddrNet::Legacy, 2510, "vey10037573e9aef1ff73626", "4742652e9ea2613e8738462772f69b1fa2a4cfb6093783304280ceb4fb878cd3"),
            ],
        },
    ];

    pub fn b3_hex(x: &[u8]) -> String {
        blake3::hash(x).to_hex().to_string()
    }

    /// Check an address string against a KAT entry (length, prefix and full-string digest).
    pub fn check_addr(a: &str, len: usize, head: &str, digest: &str) -> Result<(), String> {
        if a.len() != len || &a[..24] != head || b3_hex(a.as_bytes()) != digest {
            return Err(format!("address KAT mismatch: got len {} head {} digest {}", a.len(), &a[..24.min(a.len())], b3_hex(a.as_bytes())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod kat_tests {
    use super::kat::*;
    use super::*;
    use crate::hash::from_hex32;

    #[test]
    fn kat_keys_and_addresses_are_locked() {
        for k in &KATS {
            let w = WalletKeys::from_seed(from_hex32(k.seed_hex).unwrap());
            assert_eq!(b3_hex(w.account.public_key()), k.mldsa_pk_b3, "ML-DSA-65 pk for seed {}", k.seed_hex);
            assert_eq!(hex::encode(w.account_id()), k.account_id);
            assert_eq!(hex::encode(w.owner_tag), k.owner_tag);
            assert_eq!(b3_hex(&w.kem.ek), k.kem_ek_b3, "ML-KEM-768 ek for seed {}", k.seed_hex);
            for (n, len, head, dig) in k.addrs {
                let a = w.address().encode_for(n);
                check_addr(&a, len, head, dig).unwrap();
                assert!(a.starts_with(if n == AddrNet::Testnet { TESTNET_PREFIX } else { ADDRESS_PREFIX }));
                assert_eq!(Address::decode_for(&a, n).unwrap(), w.address(), "roundtrip {n:?}");
            }
        }
    }

    #[test]
    fn domains_are_distinct_and_versioned() {
        let mut all: Vec<&str> = domains::KEY_DOMAINS.iter().chain(domains::CHECKSUM_DOMAINS.iter()).copied().collect();
        // other contexts derived from the same material
        all.extend(["veylon.account.v0", "veylon.owner.v0", "veylon.note.nf.v0", "veylon.note.cm.v0", "veylon.note.aead.v0", "veylon.nodeid.v0"]);
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n, "duplicate domain string");
        for d in &all {
            assert!(d.starts_with("veylon.") && d.contains(".v"), "unversioned domain {d}");
        }
        // agility (QIP-0012): ML-DSA-65 keeps the v0 account derivation; other algorithms get
        // their own context, distinct from every wallet key domain
        let seed = [9u8; 32];
        let a = crate::agility::account_key_from_wallet_seed(crate::agility::AlgId::MlDsa65, &seed).unwrap();
        let tagged = a.public_key();
        assert!(tagged[0] == crate::agility::AlgId::MlDsa65 as u8 && &tagged[1..] == crate::mldsa::SigningKey::from_seed(&derive_key(domains::ACCOUNT_MLDSA65, &seed)).public_key(), "agility ML-DSA-65 must keep the v0 account derivation");
        for id in 2u8..=0x10 {
            let alg_dom = format!("veylon.key.account.alg{id:02x}.v1");
            assert!(!all.contains(&alg_dom.as_str()));
        }
    }

    #[test]
    fn subkeys_are_pairwise_distinct() {
        for k in &KATS {
            let seed = from_hex32(k.seed_hex).unwrap();
            let subs: Vec<H256> = domains::KEY_DOMAINS.iter().map(|d| derive_key(d, &seed)).collect();
            for i in 0..subs.len() {
                assert_ne!(subs[i], seed);
                for j in i + 1..subs.len() {
                    assert_ne!(subs[i], subs[j], "{} vs {}", domains::KEY_DOMAINS[i], domains::KEY_DOMAINS[j]);
                }
            }
        }
    }

    #[test]
    fn no_cross_network_address_confusion() {
        let nets = [AddrNet::Legacy, AddrNet::Testnet, AddrNet::Mainnet];
        for k in &KATS {
            let a = WalletKeys::from_seed(from_hex32(k.seed_hex).unwrap()).address();
            for x in nets {
                let s = a.encode_for(x);
                for y in nets {
                    assert_eq!(Address::decode_for(&s, y).is_ok(), x == y, "{x:?} address decoded on {y:?}");
                }
                // swapping the prefix never yields a valid address on the other network
                let swapped = if x == AddrNet::Testnet { format!("vey1{}", &s[5..]) } else { format!("veyt1{}", &s[4..]) };
                for y in nets {
                    assert!(Address::decode_for(&swapped, y).is_err(), "prefix-swapped {x:?} address accepted on {y:?}");
                }
            }
        }
    }
}
