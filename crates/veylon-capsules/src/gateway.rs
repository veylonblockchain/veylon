//! `.vey` static site bundle packer and hardened HTTP/DNS gateway resolver.
//!
//! Packs static web assets (`index.html`, JS, CSS, WASM, media) into a deterministic
//! integrity-checked bundle stored inside a Veylon Capsule, and resolves `name.vey` + HTTP path
//! requests (both direct and via community gateways like `demo.vey.fthelper.app`) while strictly
//! blocking path traversal, null-byte injection, and malformed domain names.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::chunker::{
    encode_public_capsule, reconstruct_full_capsule, CapsuleConfig, EncodedCapsule,
};
use crate::error::CapsuleError;
use crate::manifest::Hash;

/// MIME type for a packed Veylon static site bundle Capsule.
pub const SITE_BUNDLE_MIME: &str = "application/vnd.veylon.site.v1";

const BUNDLE_MAGIC: &[u8; 8] = b"VEYSITE1";
const MAX_BUNDLE_FILES: usize = 4096;
const MAX_PATH_LEN: usize = 512;

/// A single static file inside a `.vey` site bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteFile {
    /// Clean relative path (e.g., `index.html`, `assets/app.js`).
    pub path: String,
    /// Explicit MIME content type.
    pub content_type: String,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
}

/// Deterministic archive of static site files packed into a Capsule.
#[derive(Debug, Clone, Default)]
pub struct SiteBundle {
    files: BTreeMap<String, SiteFile>,
}

/// Verified asset returned by `VeyGateway::resolve_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAsset {
    pub domain: String,
    pub normalized_path: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub capsule_id: Hash,
    pub content_hash: Hash,
}

/// Infer a safe MIME type from a file path extension.
pub fn infer_mime_type(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Validate and normalize a `.vey` domain name (e.g. `demo.vey` or `sub.demo.vey`).
pub fn normalize_vey_domain(domain: &str) -> Result<String, CapsuleError> {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !trimmed.ends_with(".vey") || trimmed.len() <= 4 || trimmed.len() > 253 {
        return Err(CapsuleError::InvalidDomain(format!(
            "domain '{domain}' must be a valid .vey name"
        )));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CapsuleError::InvalidDomain(format!(
                "invalid label '{label}' in domain '{domain}'"
            )));
        }
    }
    Ok(trimmed)
}

/// Extract a `.vey` domain from either a direct host (`demo.vey`) or a community gateway host
/// (e.g. `demo.vey.fthelper.app` when `gateway_suffix = "fthelper.app"`).
pub fn parse_gateway_host(host: &str, gateway_suffix: &str) -> Result<String, CapsuleError> {
    let host_no_port = host
        .split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .to_ascii_lowercase();
    let suffix = format!(
        ".{}",
        gateway_suffix
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
    );
    if let Some(stripped) = host_no_port.strip_suffix(&suffix) {
        normalize_vey_domain(stripped)
    } else {
        normalize_vey_domain(&host_no_port)
    }
}

/// Strictly validate and normalize an HTTP request path for static site lookup.
///
/// Rejects path traversal (`..`), percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`),
/// backslashes, null bytes, control characters, and symlink-like escapes.
pub fn sanitize_http_path(raw_path: &str) -> Result<String, CapsuleError> {
    // Strip query string and fragment before path validation.
    let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);

    if path_only.len() > MAX_PATH_LEN {
        return Err(CapsuleError::PathTraversal(
            "path exceeds maximum length".to_string(),
        ));
    }
    if path_only.contains('\0') || path_only.contains('\\') {
        return Err(CapsuleError::PathTraversal(
            "null byte or backslash forbidden".to_string(),
        ));
    }
    if path_only.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CapsuleError::PathTraversal(
            "control characters forbidden".to_string(),
        ));
    }
    let lower = path_only.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(CapsuleError::PathTraversal(
            "percent-encoded traversal sequence forbidden".to_string(),
        ));
    }

    // Reject Windows drive prefixes or scheme-like colons.
    if path_only.contains(':') {
        return Err(CapsuleError::PathTraversal(
            "colon forbidden in site path".to_string(),
        ));
    }

    let is_dir_request = path_only.is_empty() || path_only == "/" || path_only.ends_with('/');
    let trimmed = path_only.trim_start_matches('/');

    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            if !trimmed.is_empty() && !is_dir_request {
                return Err(CapsuleError::PathTraversal(
                    "empty path segment forbidden".to_string(),
                ));
            }
            continue;
        }
        if seg == "." || seg == ".." || seg.contains("..") {
            return Err(CapsuleError::PathTraversal(format!(
                "traversal segment '{seg}' forbidden"
            )));
        }
        clean_segments.push(seg);
    }

    if is_dir_request {
        clean_segments.push("index.html");
    }

    Ok(clean_segments.join("/"))
}

impl SiteBundle {
    /// Create an empty static site bundle.
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }

    /// Add a static file to the bundle after strictly validating its relative path.
    pub fn add_file(
        &mut self,
        relative_path: &str,
        bytes: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(), CapsuleError> {
        if relative_path.starts_with('/') {
            return Err(CapsuleError::PathTraversal(
                "bundle file path must be relative, not absolute".to_string(),
            ));
        }
        let normalized = sanitize_http_path(relative_path)?;
        if self.files.len() >= MAX_BUNDLE_FILES {
            return Err(CapsuleError::InvalidBundle(
                "bundle file count limit exceeded".to_string(),
            ));
        }
        let mime = content_type
            .map(str::to_string)
            .unwrap_or_else(|| infer_mime_type(&normalized).to_string());
        self.files.insert(
            normalized.clone(),
            SiteFile {
                path: normalized,
                content_type: mime,
                bytes,
            },
        );
        Ok(())
    }

    /// Serialize the bundle into a deterministic binary format with per-file BLAKE3 hashes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CapsuleError> {
        let mut out = Vec::new();
        out.extend_from_slice(BUNDLE_MAGIC);
        let count = u32::try_from(self.files.len())
            .map_err(|_| CapsuleError::InvalidBundle("too many files".to_string()))?;
        out.extend_from_slice(&count.to_le_bytes());

        for file in self.files.values() {
            let path_bytes = file.path.as_bytes();
            let mime_bytes = file.content_type.as_bytes();
            let file_hash = blake3::hash(&file.bytes);

            out.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(path_bytes);
            out.extend_from_slice(&(mime_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(mime_bytes);
            out.extend_from_slice(file_hash.as_bytes());
            let data_len = u32::try_from(file.bytes.len())
                .map_err(|_| CapsuleError::InvalidBundle("file exceeds u32::MAX".to_string()))?;
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(&file.bytes);
        }
        Ok(out)
    }

    /// Deserialize and verify every file's path safety and BLAKE3 integrity hash.
    pub fn from_bytes(data: &[u8]) -> Result<Self, CapsuleError> {
        if data.len() < 12 || &data[..8] != BUNDLE_MAGIC {
            return Err(CapsuleError::InvalidBundle(
                "missing or invalid VEYSITE1 magic header".to_string(),
            ));
        }
        let mut cursor = 8usize;
        let count = u32::from_le_bytes(
            data[cursor..cursor + 4]
                .try_into()
                .map_err(|_| CapsuleError::InvalidBundle("truncated file count".to_string()))?,
        ) as usize;
        cursor += 4;
        if count > MAX_BUNDLE_FILES {
            return Err(CapsuleError::InvalidBundle(
                "bundle exceeds MAX_BUNDLE_FILES".to_string(),
            ));
        }

        let mut bundle = Self::new();
        for _ in 0..count {
            let path_len = read_u16(data, &mut cursor)? as usize;
            let path_slice = read_slice(data, &mut cursor, path_len)?;
            let path_str = std::str::from_utf8(path_slice)
                .map_err(|_| CapsuleError::InvalidBundle("non-UTF-8 file path".to_string()))?;
            let normalized = sanitize_http_path(path_str)?;

            let mime_len = read_u16(data, &mut cursor)? as usize;
            let mime_slice = read_slice(data, &mut cursor, mime_len)?;
            let mime_str = std::str::from_utf8(mime_slice)
                .map_err(|_| CapsuleError::InvalidBundle("non-UTF-8 MIME type".to_string()))?;

            let expected_hash = read_slice(data, &mut cursor, 32)?;
            let data_len = read_u32(data, &mut cursor)? as usize;
            let file_bytes = read_slice(data, &mut cursor, data_len)?;

            let actual_hash = blake3::hash(file_bytes);
            if actual_hash.as_bytes() != expected_hash {
                return Err(CapsuleError::InvalidBundle(format!(
                    "BLAKE3 hash mismatch for file '{normalized}'"
                )));
            }

            bundle.files.insert(
                normalized.clone(),
                SiteFile {
                    path: normalized,
                    content_type: mime_str.to_string(),
                    bytes: file_bytes.to_vec(),
                },
            );
        }

        if cursor != data.len() {
            return Err(CapsuleError::InvalidBundle(
                "trailing unparsed bytes in site bundle".to_string(),
            ));
        }
        Ok(bundle)
    }

    /// Encode this static site bundle into a public holographic Veylon Capsule.
    pub fn encode_capsule(
        &self,
        mut config: CapsuleConfig,
    ) -> Result<EncodedCapsule, CapsuleError> {
        config.content_type = SITE_BUNDLE_MIME.to_string();
        let bytes = self.to_bytes()?;
        encode_public_capsule(&bytes, &config)
    }

    /// Lookup a file by already-sanitized relative path.
    pub fn get(&self, normalized_path: &str) -> Option<&SiteFile> {
        self.files.get(normalized_path)
    }
}

fn read_u16(data: &[u8], cursor: &mut usize) -> Result<u16, CapsuleError> {
    let slice = read_slice(data, cursor, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], cursor: &mut usize) -> Result<u32, CapsuleError> {
    let slice = read_slice(data, cursor, 4)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_slice<'a>(
    data: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], CapsuleError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| CapsuleError::InvalidBundle("integer overflow".to_string()))?;
    if end > data.len() {
        return Err(CapsuleError::InvalidBundle(
            "unexpected EOF in site bundle".to_string(),
        ));
    }
    let slice = &data[*cursor..end];
    *cursor = end;
    Ok(slice)
}

/// Community `.vey` static site gateway resolver.
///
/// Maps registered `.vey` domain names to their holographic `EncodedCapsule` and resolves
/// HTTP paths with full `BLAKE3` verification and strict path-traversal protection.
#[derive(Debug, Default)]
pub struct VeyGateway {
    gateway_suffix: String,
    sites: BTreeMap<String, EncodedCapsule>,
}

impl VeyGateway {
    /// Create a new gateway with a community DNS suffix (e.g., `"fthelper.app"`).
    pub fn new(gateway_suffix: impl Into<String>) -> Self {
        Self {
            gateway_suffix: gateway_suffix.into(),
            sites: BTreeMap::new(),
        }
    }

    /// Register a `.vey` domain pointing to a verified static site Capsule.
    pub fn register_site(
        &mut self,
        domain: &str,
        capsule: EncodedCapsule,
    ) -> Result<String, CapsuleError> {
        let normalized = normalize_vey_domain(domain)?;
        capsule.manifest.verify()?;
        if capsule.manifest.content_type != SITE_BUNDLE_MIME {
            return Err(CapsuleError::InvalidBundle(format!(
                "capsule content_type '{}' is not '{SITE_BUNDLE_MIME}'",
                capsule.manifest.content_type
            )));
        }
        self.sites.insert(normalized.clone(), capsule);
        Ok(normalized)
    }

    /// Resolve a `.vey` host (direct or `<name>.vey.<gateway_suffix>`) and HTTP path
    /// into verified asset bytes + MIME type.
    pub fn resolve_request(
        &self,
        host: &str,
        http_path: &str,
    ) -> Result<ResolvedAsset, CapsuleError> {
        let domain = parse_gateway_host(host, &self.gateway_suffix)?;
        let normalized_path = sanitize_http_path(http_path)?;

        let capsule = self.sites.get(&domain).ok_or_else(|| {
            CapsuleError::NotFound(format!("no capsule registered for '{domain}'"))
        })?;

        let raw_bundle = reconstruct_full_capsule(capsule, None)?;
        let bundle = SiteBundle::from_bytes(&raw_bundle)?;

        let file = bundle.get(&normalized_path).ok_or_else(|| {
            CapsuleError::NotFound(format!("asset '{normalized_path}' not found on '{domain}'"))
        })?;

        Ok(ResolvedAsset {
            domain,
            normalized_path,
            mime_type: file.content_type.clone(),
            content_hash: *blake3::hash(&file.bytes).as_bytes(),
            bytes: file.bytes.clone(),
            capsule_id: capsule.manifest.capsule_id,
        })
    }
}
