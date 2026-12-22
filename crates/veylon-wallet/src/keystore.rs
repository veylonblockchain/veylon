//! Encrypted keystore, format "veylon-keystore" v1.
//!
//! ```text
//! key        = Argon2id(password, salt[16], m_cost_kib, t_cost, p_cost) -> 32 bytes
//! aad        = BLAKE3("veylon.keystore.v1.aad", format | version | network | chain_id | address |
//!                     account_id | kdf | salt | m | t | p | cipher)      (length-prefixed)
//! plaintext  = seed[32] || JSON(WalletData)
//! ciphertext = AES-256-GCM(key, nonce[12] random, plaintext, aad)        (16-byte tag appended)
//! ```
//!
//! * The header (network, address, KDF parameters) is authenticated as AAD: editing the network
//!   or address metadata makes decryption fail, so a keystore cannot be silently re-labelled
//!   for another network.
//! * After decryption the address is re-derived from the seed and compared with the header.
//! * Every save uses a fresh random nonce; a password change uses a fresh salt.
//! * The derived key and the plaintext buffer are wrapped in `Zeroizing`.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::path::Path;
use veylon_crypto::keys::AddrNet;
use veylon_wallet_core::{Wallet, WalletData};
use zeroize::{Zeroize, Zeroizing};

pub const FORMAT: &str = "veylon-keystore";
pub const VERSION: u32 = 1;
pub const KDF: &str = "argon2id";
pub const CIPHER: &str = "aes-256-gcm";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Default for new keystores: 64 MiB, 3 passes, 1 lane (RFC 9106 second recommended option,
    /// single lane because the argon2 crate computes lanes sequentially).
    pub const DEFAULT: KdfParams = KdfParams { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 };
    /// Weakest parameters accepted when opening a file (OWASP minimum: 19 MiB, t = 2).
    pub const MIN: KdfParams = KdfParams { m_cost_kib: 19 * 1024, t_cost: 2, p_cost: 1 };
    /// Upper bounds, so a crafted file cannot make the wallet allocate unbounded memory / CPU.
    pub const MAX: KdfParams = KdfParams { m_cost_kib: 4 * 1024 * 1024, t_cost: 64, p_cost: 16 };

    pub fn validate(&self) -> Result<(), String> {
        let (lo, hi) = (Self::MIN, Self::MAX);
        if self.m_cost_kib < lo.m_cost_kib || self.m_cost_kib > hi.m_cost_kib || self.t_cost < lo.t_cost || self.t_cost > hi.t_cost || self.p_cost < lo.p_cost || self.p_cost > hi.p_cost {
            return Err(format!(
                "keystore KDF parameters out of the accepted range (m {}..={} KiB, t {}..={}, p {}..={}): m={} t={} p={}",
                lo.m_cost_kib, hi.m_cost_kib, lo.t_cost, hi.t_cost, lo.p_cost, hi.p_cost, self.m_cost_kib, self.t_cost, self.p_cost
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KdfSection {
    pub salt: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CryptoSection {
    pub kdf: String,
    pub kdfparams: KdfSection,
    pub cipher: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// On-disk JSON. Only public metadata is in clear text; seed and wallet sync data are encrypted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub format: String,
    pub version: u32,
    /// "testnet-v2" | "mainnet" | "testnet-1": the wallet is bound to this network.
    pub network: String,
    #[serde(default)]
    pub chain_id: String,
    pub address: String,
    pub account_id: String,
    pub crypto: CryptoSection,
}

pub fn network_name(n: AddrNet) -> &'static str {
    match n {
        AddrNet::Testnet => "testnet-v2",
        AddrNet::Mainnet => "mainnet",
        AddrNet::Legacy => "testnet-1",
    }
}

pub fn network_from_name(s: &str) -> Result<AddrNet, String> {
    match s {
        "testnet-v2" => Ok(AddrNet::Testnet),
        "mainnet" => Ok(AddrNet::Mainnet),
        "testnet-1" => Ok(AddrNet::Legacy),
        _ => Err(format!("keystore has an unknown network {s:?}")),
    }
}

/// Password-derived key material kept in memory while the wallet is open (zeroized on drop).
pub struct SealKey {
    key: Zeroizing<[u8; 32]>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    b
}

fn derive(password: &str, salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, String> {
    p.validate()?;
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, &mut key[..]).map_err(|e| format!("argon2: {e}"))?;
    Ok(key)
}

impl SealKey {
    /// New salt + key from a password (used for new keystores and password changes).
    pub fn new(password: &str, params: KdfParams) -> Result<SealKey, String> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(format!("password too short: use at least {MIN_PASSWORD_CHARS} characters"));
        }
        let salt = random::<SALT_LEN>();
        Ok(SealKey { key: derive(password, &salt, params)?, salt, params })
    }
    pub fn params(&self) -> KdfParams {
        self.params
    }
}

fn aad(ks: &EncryptedKeystore) -> [u8; 32] {
    let k = &ks.crypto.kdfparams;
    veylon_crypto::hash::hash(
        "veylon.keystore.v1.aad",
        &[
            ks.format.as_bytes(),
            &ks.version.to_le_bytes(),
            ks.network.as_bytes(),
            ks.chain_id.as_bytes(),
            ks.address.as_bytes(),
            ks.account_id.as_bytes(),
            ks.crypto.kdf.as_bytes(),
            k.salt.as_bytes(),
            &k.m_cost_kib.to_le_bytes(),
            &k.t_cost.to_le_bytes(),
            &k.p_cost.to_le_bytes(),
            ks.crypto.cipher.as_bytes(),
        ],
    )
}

/// Encrypt `w` (seed + sync data) under `key` for network `net`.
pub fn seal(w: &Wallet, key: &SealKey, net: AddrNet) -> Result<EncryptedKeystore, String> {
    let keys = w.spend.as_ref().ok_or("view-only wallets have no seed to store")?;
    let mut ks = EncryptedKeystore {
        format: FORMAT.into(),
        version: VERSION,
        network: network_name(net).into(),
        chain_id: w.data.chain_id.clone(),
        address: keys.address().encode_for(net),
        account_id: hex::encode(keys.account_id()),
        crypto: CryptoSection {
            kdf: KDF.into(),
            kdfparams: KdfSection { salt: hex::encode(key.salt), m_cost_kib: key.params.m_cost_kib, t_cost: key.params.t_cost, p_cost: key.params.p_cost },
            cipher: CIPHER.into(),
            nonce: String::new(),
            ciphertext: String::new(),
        },
    };
    let mut pt = Zeroizing::new(Vec::with_capacity(32 + 256));
    pt.extend_from_slice(&keys.seed);
    pt.extend_from_slice(serde_json::to_string(&w.data).map_err(|e| e.to_string())?.as_bytes());
    let nonce = random::<NONCE_LEN>();
    let a = aad(&ks);
    let cipher = Aes256Gcm::new_from_slice(&key.key[..]).map_err(|e| e.to_string())?;
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: &a }).map_err(|_| "encryption failed".to_string())?;
    ks.crypto.nonce = hex::encode(nonce);
    ks.crypto.ciphertext = hex::encode(ct);
    Ok(ks)
}

/// Decrypt with a password. Wrong password, edited header or corrupted file -> clean error.
pub fn unlock(ks: &EncryptedKeystore, password: &str) -> Result<(Wallet, SealKey, AddrNet), String> {
    if ks.format != FORMAT || ks.version != VERSION {
        return Err(format!("unsupported keystore format {:?} v{}", ks.format, ks.version));
    }
    if ks.crypto.kdf != KDF || ks.crypto.cipher != CIPHER {
        return Err(format!("unsupported keystore crypto {} / {}", ks.crypto.kdf, ks.crypto.cipher));
    }
    let net = network_from_name(&ks.network)?;
    let k = &ks.crypto.kdfparams;
    let params = KdfParams { m_cost_kib: k.m_cost_kib, t_cost: k.t_cost, p_cost: k.p_cost };
    let salt: [u8; SALT_LEN] = hex::decode(&k.salt).ok().and_then(|v| v.try_into().ok()).ok_or("bad keystore salt")?;
    let nonce: [u8; NONCE_LEN] = hex::decode(&ks.crypto.nonce).ok().and_then(|v| v.try_into().ok()).ok_or("bad keystore nonce")?;
    let ct = hex::decode(&ks.crypto.ciphertext).map_err(|_| "bad keystore ciphertext")?;
    let key = derive(password, &salt, params)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| e.to_string())?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad(ks) })
            .map_err(|_| "wrong password (or the keystore file was modified / corrupted)".to_string())?,
    );
    if pt.len() < 32 {
        return Err("keystore plaintext too short".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&pt[..32]);
    let data: WalletData = serde_json::from_slice(&pt[32..]).map_err(|e| format!("keystore wallet data: {e}"))?;
    let mut w = Wallet::from_seed(seed);
    seed.zeroize();
    w.data = data;
    let keys = w.spend.as_ref().expect("seed wallet");
    if keys.address().encode_for(net) != ks.address || hex::encode(keys.account_id()) != ks.account_id {
        return Err("keystore address metadata does not match the decrypted key: refusing to use it".into());
    }
    Ok((w, SealKey { key, salt, params }, net))
}

/// Write a secret file atomically: temp file created with mode 0600 (Unix), fsync, rename.
pub fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(contents).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn is_encrypted(json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(json).ok().map(|v| v["format"] == FORMAT).unwrap_or(false)
}
