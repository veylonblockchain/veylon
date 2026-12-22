//! Websites on `.vey` names. The chain says who owns a name; the owner signs a record that names the
//! site's content; the content travels as N-of-K fragments. Nothing here trusts the server that
//! delivered the bytes: the reader checks every signature and hash itself.
//!
//! No consensus change: the record lives off chain and is valid only while its signer owns the name.

use serde::{Deserialize, Serialize};
use veylon_crypto::mldsa::{self, SigningKey};
use veylon_storage::Manifest;
use veylon_types::{domain_msg, domain_sub_msg, normalize_domain_path, PowHeader, Tx};

#[cfg(target_arch = "wasm32")]
mod wasm;

pub const SITE_KIND: &str = "vey-site-v1";
pub const DATA_SHARDS: usize = 4;
pub const TOTAL_SHARDS: usize = 8;
/// One site, all files together (header included).
pub const MAX_BUNDLE: usize = 2 * 1024 * 1024;
pub const MAX_FILES: usize = 200;
const MAGIC: &[u8; 5] = b"VEYS1";

pub fn hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    veylon_crypto::hash::hash(domain, parts)
}

/// `name.vey` for any accepted spelling of a name.
pub fn full_name(input: &str) -> Result<String, String> {
    Ok(format!("{}.vey", normalize_domain_path(input)?))
}

// ------------------------------------------------------------------ the site bundle

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    p: String,
    n: u64,
}

/// Relative, plain ASCII, no `..`: a path can never leave the site.
pub fn safe_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/'))
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
}

pub fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" | "md" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Deterministic: the same files always give the same bytes.
pub fn pack(mut files: Vec<File>) -> Result<Vec<u8>, String> {
    files.sort_by(|a, b| a.path.cmp(&b.path));
    if files.len() > MAX_FILES {
        return Err(format!("a site has at most {MAX_FILES} files"));
    }
    if files.windows(2).any(|w| w[0].path == w[1].path) {
        return Err("the same path twice".into());
    }
    if let Some(f) = files.iter().find(|f| !safe_path(&f.path)) {
        return Err(format!("file name not allowed: {}", f.path));
    }
    if !files.iter().any(|f| f.path == "index.html") {
        return Err("a site needs index.html".into());
    }
    let header = serde_json::to_vec(&files.iter().map(|f| Entry { p: f.path.clone(), n: f.data.len() as u64 }).collect::<Vec<_>>()).map_err(|e| e.to_string())?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    for f in &files {
        out.extend_from_slice(&f.data);
    }
    if out.len() > MAX_BUNDLE {
        return Err(format!("the site is {} bytes; the limit is {MAX_BUNDLE}", out.len()));
    }
    Ok(out)
}

pub fn unpack(bundle: &[u8]) -> Result<Vec<File>, String> {
    let bad = || "not a .vey site bundle".to_string();
    if bundle.len() > MAX_BUNDLE || bundle.len() < 9 || &bundle[..5] != MAGIC {
        return Err(bad());
    }
    let n = u32::from_le_bytes(bundle[5..9].try_into().unwrap()) as usize;
    let header = bundle.get(9..9usize.checked_add(n).ok_or_else(bad)?).ok_or_else(bad)?;
    let entries: Vec<Entry> = serde_json::from_slice(header).map_err(|_| bad())?;
    if entries.len() > MAX_FILES {
        return Err(bad());
    }
    let mut at = 9 + n;
    let mut files = Vec::with_capacity(entries.len());
    for e in entries {
        let end = at.checked_add(usize::try_from(e.n).map_err(|_| bad())?).ok_or_else(bad)?;
        let data = bundle.get(at..end).ok_or_else(bad)?.to_vec();
        if !safe_path(&e.p) {
            return Err(bad());
        }
        files.push(File { path: e.p, data });
        at = end;
    }
    if at != bundle.len() {
        return Err(bad());
    }
    Ok(files)
}

pub fn split(name: &str, bundle: &[u8]) -> Result<(Manifest, Vec<Vec<u8>>), String> {
    veylon_storage::encode(&format!("vey/{name}"), bundle, DATA_SHARDS, TOTAL_SHARDS).map_err(|e| e.to_string())
}

/// The manifest is the one the record names, and has the only shape a site may have.
pub fn check_manifest(m: &Manifest, record: &SiteRecord) -> Result<(), String> {
    m.verify().map_err(|e| e.to_string())?;
    if !m.id_hex().eq_ignore_ascii_case(&record.root) {
        return Err("fragments belong to other content than the owner signed".into());
    }
    if m.payload_len != record.size || m.data_shards as usize != DATA_SHARDS || m.total_shards as usize != TOTAL_SHARDS || record.size > MAX_BUNDLE as u64 {
        return Err("unexpected fragment layout".into());
    }
    Ok(())
}

/// Any [`DATA_SHARDS`] good fragments give the site back; bad ones are dropped, never used.
pub fn open_site(record: &SiteRecord, m: &Manifest, shards: Vec<(usize, Vec<u8>)>) -> Result<(Vec<File>, usize), String> {
    check_manifest(m, record)?;
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; TOTAL_SHARDS];
    let mut refused = 0;
    for (i, d) in shards {
        if i < TOTAL_SHARDS && m.verify_shard(i, &d, &m.proof(i)).is_ok() {
            slots[i] = Some(d);
        } else {
            refused += 1;
        }
    }
    let (bundle, _) = veylon_storage::reconstruct(m, slots).map_err(|e| format!("{e} ({refused} refused)"))?;
    Ok((unpack(&bundle)?, refused))
}

// ------------------------------------------------------------------ the owner's record

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteRecord {
    pub kind: String,
    pub chain_id: String,
    pub name: String,
    /// manifest root (hex): the content
    pub root: String,
    /// bundle bytes
    pub size: u64,
    /// a newer record of the same owner has a higher number
    pub seq: u64,
    pub issued_ms: u64,
    pub owner_pk: String,
    pub sig: String,
}

impl SiteRecord {
    fn message(&self) -> [u8; 32] {
        hash(
            "veylon.vey.site.v1",
            &[self.kind.as_bytes(), self.chain_id.as_bytes(), self.name.as_bytes(), self.root.as_bytes(), &self.size.to_le_bytes(), &self.seq.to_le_bytes(), &self.issued_ms.to_le_bytes()],
        )
    }

    pub fn sign(key: &SigningKey, chain_id: &str, name: &str, m: &Manifest, seq: u64, issued_ms: u64) -> SiteRecord {
        let mut r = SiteRecord {
            kind: SITE_KIND.into(),
            chain_id: chain_id.into(),
            name: name.into(),
            root: m.id_hex(),
            size: m.payload_len,
            seq,
            issued_ms,
            owner_pk: hex::encode(key.public_key()),
            sig: String::new(),
        };
        r.sig = hex::encode(key.sign(&r.message()));
        r
    }

    /// The signature is good and the signer is the account `owner` (hex).
    pub fn verify(&self, chain_id: &str, name: &str, owner: &str) -> Result<(), String> {
        if self.kind != SITE_KIND || self.chain_id != chain_id || self.name != name {
            return Err("the site record is for another name or network".into());
        }
        let pk = hex::decode(&self.owner_pk).map_err(|_| "site record: bad key".to_string())?;
        if hex::encode(veylon_crypto::keys::account_id(&pk)) != owner {
            return Err("the site record is not signed by the owner of the name".into());
        }
        let sig = hex::decode(&self.sig).map_err(|_| "site record: bad signature".to_string())?;
        if !mldsa::verify(&pk, &self.message(), &sig) {
            return Err("site record: bad signature".into());
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ resolver answers

/// The block that holds the registration: the reader can see that the owner really signed it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnershipProof {
    pub height: u64,
    pub header: PowHeader,
    pub tx: Tx,
    pub tx_hashes: Vec<String>,
}

impl OwnershipProof {
    /// Returns the account that registered the name in that block.
    pub fn verify(&self, chain_id: &str, label: &str) -> Result<String, String> {
        let bad = |s: &str| Err(format!("ownership proof: {s}"));
        // a name under a name is proved by the parent owner's signature and belongs to `target`
        let (path, signed, owner) = match &self.tx {
            Tx::DomainRegister { owner_pk, name, terms, price, fee, nonce, sig } => (
                name.clone(),
                mldsa::verify(owner_pk, &domain_msg(chain_id, owner_pk, name, *terms, *price, *fee, *nonce), sig),
                veylon_crypto::keys::account_id(owner_pk),
            ),
            Tx::DomainSubdomain { owner_pk, parent, label: child, target, fee, nonce, sig } if *target != [0u8; 32] => (
                format!("{child}.{parent}"),
                mldsa::verify(owner_pk, &domain_sub_msg(chain_id, owner_pk, parent, child, target, *fee, *nonce), sig),
                *target,
            ),
            _ => return bad("not a name registration"),
        };
        if path != label {
            return bad("registers another name");
        }
        if self.header.chain_id != chain_id || self.header.height != self.height {
            return bad("block of another network or height");
        }
        if !signed {
            return bad("registration signature is wrong");
        }
        let hashes: Vec<u8> = self.tx_hashes.iter().flat_map(|h| hex::decode(h).unwrap_or_default()).collect();
        if hashes.len() != self.tx_hashes.len() * 32 || hash("veylon.txroot.v0", &[&hashes]) != self.header.tx_root {
            return bad("transaction list does not match the block");
        }
        let id = hex::encode(self.tx.hash());
        if !self.tx_hashes.contains(&id) {
            return bad("registration is not in the block");
        }
        Ok(hex::encode(owner))
    }
}

/// What a resolver says about a name. It travels as a string so that the signature covers the exact
/// bytes the reader parses.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Body {
    pub v: u32,
    pub chain_id: String,
    pub name: String,
    /// the reader's random number: an old answer cannot be replayed
    pub nonce: String,
    /// resolver's chain tip
    pub height: u64,
    pub tip: String,
    /// account that controls the name now
    pub owner: String,
    /// account written in the chain's name record
    pub registered_owner: String,
    pub registered_height: u64,
    pub expires_at_height: u64,
    pub active: bool,
    pub site: Option<SiteRecord>,
    pub proof: Option<OwnershipProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Answer {
    pub body: String,
    pub resolver_pk: String,
    pub sig: String,
}

fn answer_msg(body: &str) -> [u8; 32] {
    hash("veylon.vey.answer.v1", &[body.as_bytes()])
}

impl Answer {
    pub fn sign(key: &SigningKey, body: &Body) -> Answer {
        let body = serde_json::to_string(body).expect("answer json");
        let sig = hex::encode(key.sign(&answer_msg(&body)));
        Answer { body, resolver_pk: hex::encode(key.public_key()), sig }
    }

    /// Everything a reader can check on its own. `nonce` is the number it sent.
    pub fn verify(&self, chain_id: &str, name: &str, nonce: &str) -> Result<Checked, String> {
        let name = full_name(name)?;
        let pk = hex::decode(&self.resolver_pk).map_err(|_| "resolver key is not readable".to_string())?;
        let sig = hex::decode(&self.sig).map_err(|_| "resolver signature is not readable".to_string())?;
        if !mldsa::verify(&pk, &answer_msg(&self.body), &sig) {
            return Err("the resolver's signature does not match the answer".into());
        }
        let b: Body = serde_json::from_str(&self.body).map_err(|e| format!("answer: {e}"))?;
        if b.v != 1 || b.chain_id != chain_id || b.name != name || b.nonce != nonce {
            return Err("the answer is for another question".into());
        }
        if !b.active || b.expires_at_height <= b.height {
            return Err("the name has expired".into());
        }
        let proven = match &b.proof {
            Some(p) => {
                let account = p.verify(chain_id, name.trim_end_matches(".vey"))?;
                if account != b.registered_owner || p.height != b.registered_height {
                    return Err("the ownership proof does not match the answer".into());
                }
                // A moved account (key migration) is the resolver's word only.
                b.owner == b.registered_owner
            }
            None => false,
        };
        if let Some(s) = &b.site {
            s.verify(chain_id, &name, &b.owner)?;
        }
        Ok(Checked { resolver_id: resolver_id(&pk), proven, body: b })
    }
}

/// One answer proves who signed a registration, not that its block is on the real chain. So a reader
/// asks several resolvers and takes nothing unless all of them tell the same ownership; among equal
/// owners the newest site record wins (a lagging resolver is not a liar).
pub fn agree(answers: &[Checked], need: usize) -> Result<&Checked, String> {
    let mut ids: Vec<&str> = answers.iter().map(|a| a.resolver_id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() < need.max(1) {
        return Err(format!("{} independent answer(s); {} needed", ids.len(), need.max(1)));
    }
    let first = &answers[0].body;
    let block = |a: &Checked| a.body.proof.as_ref().map(|p| (p.header.height, p.header.tx_root));
    let seen = answers.iter().find_map(block);
    for a in answers {
        let b = &a.body;
        if b.owner != first.owner || b.registered_owner != first.registered_owner || b.registered_height != first.registered_height || block(a).is_some_and(|x| Some(x) != seen) {
            return Err("resolvers disagree about who owns the name".into());
        }
    }
    Ok(answers.iter().max_by_key(|a| (a.body.site.as_ref().map_or(0, |s| s.seq), a.proven)).expect("not empty"))
}

/// Short permanent id of the node that signed (the same as in its node address).
pub fn resolver_id(pk: &[u8]) -> String {
    hex::encode(&hash("veylon.nodeid.v0", &[pk])[..20])
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checked {
    pub resolver_id: String,
    /// the registration signature and its block were checked
    pub proven: bool,
    pub body: Body,
}

#[cfg(test)]
mod tests;
