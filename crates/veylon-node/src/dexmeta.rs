//! Token page text and picture for curve tokens (description, links, a small image).
//!
//! The chain keeps only the SHA-256 of one JSON bundle (`CurveCreate.logo_hash`). A node keeps the
//! bytes and hands them out, so a creator writes once and nobody can change the text later without
//! changing the hash. This is not consensus data: a node without a bundle shows the token without it.
//!
//! A node only ever stores a bundle that a curve on its own chain names, so this cannot be used as
//! free storage. Peers are asked for a missing bundle and their answer is checked against the hash.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Whole bundle, bytes.
pub const MAX_META: usize = 64 * 1024;
const MAX_IMAGE_TEXT: usize = 48 * 1024;
const MAX_DESCRIPTION: usize = 500;
const MAX_LINKS: usize = 4;
const MAX_LINK: usize = 200;
/// A bundle nobody had is not asked for again for this long.
const RETRY_AFTER: Duration = Duration::from_secs(60);
const ASK_PEERS: usize = 4;
const PEER_TIMEOUT: Duration = Duration::from_secs(3);

pub const P2P_PREFIX: &str = "/p2p/dexmeta/";

pub fn hash_of(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn link_ok(s: &str) -> bool {
    s.len() <= MAX_LINK
        && s.starts_with("https://")
        && s.len() > "https://".len()
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | '`'))
}

/// Raster pictures only. SVG can carry script, so it is never accepted.
fn image_ok(s: &str) -> bool {
    if s.len() > MAX_IMAGE_TEXT {
        return false;
    }
    let body = ["data:image/webp;base64,", "data:image/png;base64,", "data:image/jpeg;base64,"]
        .iter()
        .find_map(|p| s.strip_prefix(p));
    match body {
        Some(b) => !b.is_empty() && b.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')),
        None => false,
    }
}

/// `{"v":1,"description":"…","links":["https://…"],"image":"data:image/webp;base64,…"}`; no other keys.
pub fn validate(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() > MAX_META {
        return Err("too large: 64 KB at most");
    }
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "not JSON")?;
    let map = v.as_object().ok_or("not a JSON object")?;
    if map.keys().any(|k| !matches!(k.as_str(), "v" | "description" | "links" | "image")) {
        return Err("unknown field");
    }
    if map.get("v").and_then(|x| x.as_u64()) != Some(1) {
        return Err("unknown version");
    }
    if let Some(d) = map.get("description") {
        let d = d.as_str().ok_or("description must be text")?;
        if d.chars().count() > MAX_DESCRIPTION {
            return Err("description: 500 characters at most");
        }
    }
    if let Some(l) = map.get("links") {
        let l = l.as_array().ok_or("links must be a list")?;
        if l.len() > MAX_LINKS || !l.iter().all(|x| x.as_str().is_some_and(link_ok)) {
            return Err("links: at most 4 addresses that start with https://");
        }
    }
    if let Some(i) = map.get("image") {
        if !i.as_str().is_some_and(image_ok) {
            return Err("image: a small webp, png or jpeg");
        }
    }
    Ok(())
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("dexmeta")
}

/// A stored bundle, only if its bytes still match the name.
pub fn load(data_dir: &Path, hash: &[u8; 32]) -> Option<Vec<u8>> {
    let path = dir(data_dir).join(hex::encode(hash));
    if std::fs::metadata(&path).ok()?.len() > MAX_META as u64 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    (hash_of(&bytes) == *hash).then_some(bytes)
}

/// Keep a bundle under its own hash. The caller has checked that the chain names this hash.
pub fn store(data_dir: &Path, bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    validate(bytes)?;
    let hash = hash_of(bytes);
    let d = dir(data_dir);
    std::fs::create_dir_all(&d).map_err(|_| "cannot save on this node")?;
    let name = hex::encode(hash);
    let tmp = d.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, d.join(&name))).map_err(|_| "cannot save on this node")?;
    Ok(hash)
}

fn misses() -> &'static Mutex<HashMap<[u8; 32], Instant>> {
    static M: OnceLock<Mutex<HashMap<[u8; 32], Instant>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Ask a few peers for a bundle this node does not have yet. No node lock may be held here.
pub fn pull(data_dir: &Path, hash: &[u8; 32], peers: &[String]) -> Option<Vec<u8>> {
    {
        let mut m = misses().lock().unwrap();
        m.retain(|_, t| t.elapsed() < RETRY_AFTER);
        if m.contains_key(hash) || m.len() >= 1024 {
            return None;
        }
        // marked before asking, so a burst of page loads asks the peers once
        m.insert(*hash, Instant::now());
    }
    let path = format!("{P2P_PREFIX}{}", hex::encode(hash));
    for peer in peers.iter().take(ASK_PEERS) {
        let Ok((200, body)) = veylon_net::request(peer, "GET", &path, None, PEER_TIMEOUT) else { continue };
        if hash_of(&body) == *hash && store(data_dir, &body).is_ok() {
            misses().lock().unwrap().remove(hash);
            return Some(body);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"{"v":1,"description":"A test coin","links":["https://example.org/x"],"image":"data:image/webp;base64,UklGRg=="}"#;

    #[test]
    fn a_good_bundle_is_stored_and_read_back_by_its_hash() {
        let d = std::env::temp_dir().join(format!("veylon-dexmeta-{}", std::process::id()));
        let h = store(&d, OK.as_bytes()).unwrap();
        assert_eq!(h, hash_of(OK.as_bytes()));
        assert_eq!(load(&d, &h).unwrap(), OK.as_bytes());
        // a changed file is not served under the old name
        std::fs::write(dir(&d).join(hex::encode(h)), b"{\"v\":1}").unwrap();
        assert!(load(&d, &h).is_none());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn hostile_bundles_are_refused() {
        for bad in [
            "not json",
            "[]",
            r#"{"v":2}"#,
            r#"{"v":1,"extra":1}"#,
            r#"{"v":1,"description":7}"#,
            r#"{"v":1,"links":["http://example.org"]}"#,
            r#"{"v":1,"links":["javascript:alert(1)"]}"#,
            r#"{"v":1,"links":["https://a b"]}"#,
            r#"{"v":1,"links":["https://a\"onmouseover=x"]}"#,
            r#"{"v":1,"links":["https://1","https://2","https://3","https://4","https://5"]}"#,
            r#"{"v":1,"image":"data:image/svg+xml;base64,PHN2Zz4="}"#,
            r#"{"v":1,"image":"https://example.org/a.png"}"#,
            r#"{"v":1,"image":"data:image/png;base64,AA\"><script>"}"#,
        ] {
            assert!(validate(bad.as_bytes()).is_err(), "accepted: {bad}");
        }
        assert!(validate(&vec![b' '; MAX_META + 1]).is_err());
        let long = format!(r#"{{"v":1,"description":"{}"}}"#, "я".repeat(MAX_DESCRIPTION + 1));
        assert!(validate(long.as_bytes()).is_err());
        let fits = format!(r#"{{"v":1,"description":"{}"}}"#, "я".repeat(MAX_DESCRIPTION));
        assert!(validate(fits.as_bytes()).is_ok());
    }
}
