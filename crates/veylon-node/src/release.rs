//! Signed releases + update check. Release artefacts are listed in SHA256SUMS, which is signed
//! with the project's ML-DSA-65 release key (post-quantum). The node only *checks* for updates
//! and tells the operator. Installing is `selfupdate.rs` (mainnet, on by default, `auto_update = false` or
//! QV_NO_AUTO_UPDATE=1 turns it off): only a release signed by this key, with the signed SHA-256, ever installs.
use veylon_crypto::agility::{verify_any, AlgId};
use veylon_crypto::hash::to_hex;
use veylon_crypto::mldsa::SigningKey;
use serde::{Deserialize, Serialize};

/// Public release key (ML-DSA-65, 1952 bytes hex). The private seed is kept offline by the
/// release manager; rotating it is a new binary release signed by the old key.
pub const RELEASE_PK_HEX: &str = include_str!("release_pk.hex");

pub const MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/aegisai-sol/quantaveil-releases/main/v2/release-manifest.json",
    "https://aegisai-sol.github.io/veylon-site/v2/release-manifest.json",
];

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    pub channel: String,
    pub released_utc: String,
    /// contents of SHA256SUMS (artefact -> sha256)
    pub sha256sums: String,
    pub notes: String,
    /// git commit the release was built from. Bound to the signature through `notes`
    /// (which must end with "commit <hash>"), so clients that do not know this field still verify.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_commit: String,
    /// ML-DSA-65 signature (hex) over manifest_msg()
    pub sig: String,
}

fn manifest_msg(m: &Manifest) -> [u8; 32] {
    veylon_crypto::hash::hash("veylon.release.manifest.v1", &[m.product.as_bytes(), m.version.as_bytes(), m.channel.as_bytes(), m.released_utc.as_bytes(), m.sha256sums.as_bytes(), m.notes.as_bytes()])
}

fn file_msg(data: &[u8]) -> [u8; 32] {
    veylon_crypto::hash::hash("veylon.release.file.v1", &[data])
}

fn key_from_seed_file(path: &str) -> Result<SigningKey, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(SigningKey::from_seed(&veylon_crypto::hash::from_hex32(s.trim())?))
}

pub fn keygen(out: &str) -> Result<(), String> {
    if std::path::Path::new(out).exists() {
        return Err(format!("{out} exists; refusing to overwrite"));
    }
    let seed = veylon_crypto::hash::random32();
    std::fs::write(out, to_hex(&seed)).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600));
    }
    println!("{}", hex::encode(SigningKey::from_seed(&seed).public_key()));
    Ok(())
}

pub fn sign_file(key: &str, file: &str) -> Result<(), String> {
    let k = key_from_seed_file(key)?;
    let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let sig = hex::encode(k.sign(&file_msg(&data)));
    std::fs::write(format!("{file}.mldsa65.sig"), &sig).map_err(|e| e.to_string())?;
    println!("wrote {file}.mldsa65.sig");
    Ok(())
}

/// True if `sig_hex` is a release-key (ML-DSA-65) signature of `data` (same format as sign_file).
pub fn verify_bytes(data: &[u8], sig_hex: &str) -> bool {
    let (Ok(pk), Ok(s)) = (hex::decode(RELEASE_PK_HEX.trim()), hex::decode(sig_hex.trim())) else { return false };
    verify_any(&pk, &file_msg(data), &s, |a| a == AlgId::MlDsa65).is_some()
}

pub fn verify_file(file: &str, sig: &str, pk_hex: Option<&str>) -> Result<(), String> {
    let pk = hex::decode(pk_hex.unwrap_or(RELEASE_PK_HEX).trim()).map_err(|_| "bad pk hex")?;
    let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let s = hex::decode(std::fs::read_to_string(sig).map_err(|e| format!("{sig}: {e}"))?.trim()).map_err(|_| "bad sig hex")?;
    match verify_any(&pk, &file_msg(&data), &s, |a| a == AlgId::MlDsa65) {
        Some(_) => {
            println!("OK: {file} is signed by the Veylon release key (ML-DSA-65)");
            Ok(())
        }
        None => Err(format!("BAD SIGNATURE for {file} — do not install")),
    }
}

pub fn make_manifest(key: &str, version: &str, sums: &str, channel: &str, notes: &str, commit: &str, out: &str) -> Result<(), String> {
    let commit = commit.trim();
    if commit.len() < 12 || !commit.chars().all(|c| c.is_ascii_hexdigit()) { return Err("--commit must be the git commit hash (at least 12 hex characters)".into()); }
    let notes = format!("{notes} commit {commit}");
    let k = key_from_seed_file(key)?;
    let mut m = Manifest {
        product: "veylon".into(),
        version: version.into(),
        channel: channel.into(),
        released_utc: std::env::var("RELEASE_DATE").unwrap_or_else(|_| format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())),
        sha256sums: std::fs::read_to_string(sums).map_err(|e| format!("{sums}: {e}"))?,
        notes,
        git_commit: commit.into(),
        sig: String::new(),
    };
    m.sig = hex::encode(k.sign(&manifest_msg(&m)));
    std::fs::write(out, serde_json::to_string_pretty(&m).unwrap()).map_err(|e| e.to_string())?;
    println!("wrote {out} (version {version})");
    Ok(())
}

pub fn verify_manifest(m: &Manifest, pk_hex: &str) -> bool {
    if !m.git_commit.is_empty() && !m.notes.ends_with(&format!("commit {}", m.git_commit)) { return false; }
    let (Ok(pk), Ok(sig)) = (hex::decode(pk_hex.trim()), hex::decode(&m.sig)) else { return false };
    verify_any(&pk, &manifest_msg(m), &sig, |a| a == AlgId::MlDsa65).is_some()
}

/// Comparable version key: numeric core, then pre-release rank (alpha 1 < beta 2 < rc 3 < final 9)
/// and its number, so 2.0.0-beta.1 < 2.0.0-rc.1 < 2.0.0 < 2.0.1.
pub(crate) fn parse_ver(v: &str) -> Vec<u64> {
    let v = v.trim_start_matches('v');
    let (core, pre) = v.split_once('-').unwrap_or((v, ""));
    let mut k: Vec<u64> = core.split('.').map(|x| x.parse().unwrap_or(0)).collect();
    while k.len() < 3 {
        k.push(0);
    }
    if pre.is_empty() {
        k.extend([9, 0]);
    } else {
        let p = pre.to_ascii_lowercase();
        let rank = if p.starts_with("alpha") { 1 } else if p.starts_with("beta") { 2 } else if p.starts_with("rc") { 3 } else { 0 };
        let n: u64 = p.chars().filter(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0);
        k.extend([rank, n]);
    }
    k
}

/// Fetch the signed manifest from the mirrors; returns a human message.
pub fn update_check(urls: &[String]) -> Result<String, String> {
    let current = env!("CARGO_PKG_VERSION");
    let mut errs = vec![];
    for u in urls {
        match crate::pownode::fetch(u).and_then(|b| serde_json::from_slice::<Manifest>(&b).map_err(|e| e.to_string())) {
            Ok(m) => {
                if !verify_manifest(&m, RELEASE_PK_HEX) {
                    errs.push(format!("{u}: manifest signature INVALID (ignored)"));
                    continue;
                }
                return Ok(if parse_ver(&m.version) > parse_ver(current) {
                    format!("UPDATE AVAILABLE: {} (you run {current}). Signed manifest from {u}. A mainnet node installs it by itself (auto_update); otherwise download it from the website and verify SHA256SUMS.", m.version)
                } else {
                    format!("up to date ({current}; latest signed release {})", m.version)
                });
            }
            Err(e) => errs.push(format!("{u}: {e}")),
        }
    }
    Err(format!("update check failed: {}", errs.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_sign_verify_and_versions() {
        let k = SigningKey::from_seed(&[5; 32]);
        let mut m = Manifest { product: "veylon".into(), version: "0.2.0".into(), channel: "testnet-v2".into(), released_utc: "1".into(), sha256sums: "abc  veylon-node\n".into(), notes: String::new(), git_commit: String::new(), sig: String::new() };
        m.sig = hex::encode(k.sign(&manifest_msg(&m)));
        let pk = hex::encode(k.public_key());
        assert!(verify_manifest(&m, &pk));
        let mut t = m.clone();
        t.sha256sums = "evil  veylon-node\n".into();
        assert!(!verify_manifest(&t, &pk));
        // a manifest with a git_commit bound through notes verifies; swapping the commit does not
        let mut c = Manifest { notes: "x commit abcdef123456".into(), git_commit: "abcdef123456".into(), ..m.clone() };
        c.sig = hex::encode(k.sign(&manifest_msg(&c)));
        assert!(verify_manifest(&c, &pk));
        c.git_commit = "000000000000".into();
        assert!(!verify_manifest(&c, &pk));
        assert!(parse_ver("0.10.0") > parse_ver("0.9.9"));
        assert!(parse_ver("2.0.0-rc.1") > parse_ver("2.0.0-beta.1"));
        assert!(parse_ver("2.0.0") > parse_ver("2.0.0-rc.1"));
        assert!(parse_ver("v2.0.1") > parse_ver("2.0.0"));
        assert!(parse_ver("2.0.0-rc.2") > parse_ver("2.0.0-rc.1"));
        assert!(parse_ver("2.0.0-rc.3") > parse_ver("2.0.0-rc.2"));
        assert!(RELEASE_PK_HEX.trim().len() == 1952 * 2);
    }
}
